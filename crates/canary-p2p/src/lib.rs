#![allow(unreachable_code)]
//! Peer sync.
//!
//! Block and transaction announcements go out on gossipsub topics
//! `canary-blocks` and `canary-txs`. The announcement is a short header
//! (`b'B'` or `b'T'` plus a hash). The body is still pulled, or pushed to
//! peers that are already connected, over `/canary/sync/1.0.0`. Gossipsub
//! here is anonymous: messages are not signed, so the score below is this
//! crate's own counter, not libp2p's signed peer score.
//!
//! A peer with more cumulative work is asked for headers before bodies.
//! Height alone does not start a sync. Consensus still checks every block.
//! BLAKE3 is only a frame checksum.
//!
//! Status replies may carry `work` as lowercase hex. An older peer omits it.
//! This node still talks to that peer: a different tip is enough to ask for
//! headers, including when the older peer is shorter. After the bodies
//! arrive, fork choice uses cumulative work.

use canary_primitives::blake3_32;
use futures::StreamExt;
use libp2p::gossipsub::{self, IdentTopic, MessageAuthenticity};
use libp2p::multiaddr::Protocol;
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{noise, ping, tcp, yamux, Multiaddr, PeerId, StreamProtocol, SwarmBuilder};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Semaphore};

/// Default peer cap for a desktop or home node.
pub const DEFAULT_MAX_PEERS: usize = 16;
/// Default inbound connections allowed from one remote IP.
pub const DEFAULT_MAX_PEERS_PER_IP: usize = 8;
const MAX_PEERS_CAP: usize = 1024;
/// Same ceiling as `MAX_PEERS_CAP`. A proxy that hides client source IPs
/// can make every inbound peer appear as one address; raise the per-IP cap
/// in that case.
const MAX_PER_IP_CAP: usize = 1024;
const MAX_PER_SEC: u32 = 40;
const BAN_AT: i32 = -100;
/// Status poll while the node is synced and idle.
pub const STATUS_IDLE: Duration = Duration::from_secs(5);
/// Status and catch-up work while syncing or after a block announcement.
pub const STATUS_BUSY: Duration = Duration::from_millis(400);
/// Block and transaction checks running at once. Extra requests wait for a slot.
const VALIDATE_SLOTS: usize = 8;
/// Requests waiting for a validation slot. Past this the peer is dropped.
const VALIDATE_QUEUE: usize = 32;
/// Minimum gap between block pulls started by a `b'B'` announcement.
const BLOCK_PULL_GAP: Duration = Duration::from_secs(1);

fn block_pull_due(last: Instant, now: Instant) -> bool {
    now.duration_since(last) >= BLOCK_PULL_GAP
}

/// Connection caps for one node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerLimits {
    pub max_peers: usize,
    pub max_per_ip: usize,
}

impl Default for PeerLimits {
    fn default() -> Self {
        Self {
            max_peers: DEFAULT_MAX_PEERS,
            max_per_ip: DEFAULT_MAX_PEERS_PER_IP,
        }
    }
}

impl PeerLimits {
    /// `0` selects the default. Values above the hard cap are clamped.
    pub fn new(max_peers: usize, max_per_ip: usize) -> Self {
        Self {
            max_peers: if max_peers == 0 {
                DEFAULT_MAX_PEERS
            } else {
                max_peers.clamp(1, MAX_PEERS_CAP)
            },
            max_per_ip: if max_per_ip == 0 {
                DEFAULT_MAX_PEERS_PER_IP
            } else {
                max_per_ip.clamp(1, MAX_PER_IP_CAP)
            },
        }
    }
}

/// `connected` is the peer count after the new connection arrived.
/// `inbound_from_ip` is the inbound count from that IP after the new connection.
pub fn connection_allowed(
    connected: usize,
    max_peers: usize,
    inbound: bool,
    inbound_from_ip: usize,
    max_per_ip: usize,
) -> bool {
    if connected > max_peers {
        return false;
    }
    if inbound && inbound_from_ip > max_per_ip {
        return false;
    }
    true
}

/// Idle nodes poll Status every 5s. Catch-up and a fresh block announcement
/// keep the faster 400ms loop so sync still starts promptly.
pub fn status_poll_interval(catching_up: bool, urgent: bool) -> Duration {
    if catching_up || urgent {
        STATUS_BUSY
    } else {
        STATUS_IDLE
    }
}

/// Peers that must report the same external address before it is advertised.
/// Votes must also come from distinct IPv4 /24 or IPv6 /48 networks.
const EXTERNAL_VOTES: usize = 3;

#[derive(Clone, Debug, Serialize, Deserialize)]
enum Req {
    Status,
    Block { checksum: [u8; 32], body: Vec<u8> },
    Tx { checksum: [u8; 32], body: Vec<u8> },
    GetBlock { height: u64 },
    GetHeaders { from: u64, count: u16 },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum Resp {
    Status {
        network: u32,
        genesis: [u8; 32],
        tip: [u8; 32],
        height: u64,
        /// How this node sees the remote peer. Older nodes omit it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seen: Option<String>,
        /// Address this node can be dialed at, when it has one. Older nodes omit it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reach: Option<String>,
        /// Cumulative tip work as lowercase hex. Older nodes omit it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        work: Option<String>,
    },
    Ack,
    Missing,
    Block {
        checksum: [u8; 32],
        body: Vec<u8>,
    },
    Headers {
        items: Vec<Vec<u8>>,
    },
}

#[allow(unreachable_code)]
#[derive(NetworkBehaviour)]
struct NetBehaviour {
    ping: ping::Behaviour,
    proto: request_response::cbor::Behaviour<Req, Resp>,
    gossip: gossipsub::Behaviour,
}

/// A header batch from a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderPlan {
    /// The bytes are not a linked header chain, or they break a checkpoint.
    Reject,
    /// Linked headers whose parent we have not stored. Ask further back.
    Earlier,
    /// Download the block at this height on the peer's chain.
    Fetch(u64),
}

/// What the node did with a block body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockTake {
    /// Stored, including a side branch that does not replace the tip yet.
    Saved,
    /// Kept aside because its parent is not here yet.
    NeedParent,
    /// Failed validation. The peer is banned.
    Rejected,
}

#[derive(Clone, Debug)]
pub struct Tip {
    pub network: u32,
    pub genesis: [u8; 32],
    pub hash: [u8; 32],
    pub height: u64,
    /// Cumulative work of `hash`, lowercase hex. Empty only in tests that
    /// do not exercise sync.
    pub work: String,
}

/// What the node did with a transaction body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxTake {
    /// Accepted, already known, or refused by relay policy.
    Kept,
    /// Failed decoding or consensus checks. The peer is banned.
    Rejected,
}

/// True when this node should ask `peer` for headers.
///
/// When the peer reports work, only more work (or equal work and a different
/// tip) starts a sync. A taller chain with less work does not. When the peer
/// omits work, any different tip starts a sync so a node that followed a
/// tall low-work chain can still learn a shorter honest chain.
pub fn should_request_headers(
    local_tip: [u8; 32],
    local_work: &str,
    remote_tip: [u8; 32],
    remote_work: Option<&str>,
) -> bool {
    if remote_tip == local_tip {
        return false;
    }
    match remote_work {
        Some(remote) if !remote.is_empty() && !local_work.is_empty() => {
            work_cmp(remote, local_work) != std::cmp::Ordering::Less
        }
        _ => true,
    }
}

fn work_cmp(left: &str, right: &str) -> std::cmp::Ordering {
    let left = left.trim_start_matches('0');
    let right = right.trim_start_matches('0');
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

/// Outbound slots kept free so inbound peers cannot fill every connection.
pub fn outbound_reserve(max_peers: usize) -> usize {
    (max_peers / 4)
        .clamp(1, 8)
        .min(max_peers.saturating_sub(1).max(1))
}

#[derive(Clone)]
pub struct Hooks {
    pub on_block: Arc<dyn Fn(Vec<u8>) -> BlockTake + Send + Sync>,
    pub on_tx: Arc<dyn Fn(Vec<u8>) -> TxTake + Send + Sync>,
    pub tip: Arc<dyn Fn() -> Tip + Send + Sync>,
    pub block_at: Arc<dyn Fn(u64) -> Option<Vec<u8>> + Send + Sync>,
    /// Encoded headers from `from`, at most `count`.
    pub headers_at: Arc<dyn Fn(u64, u16) -> Vec<Vec<u8>> + Send + Sync>,
    /// What to do with a header batch. A competing branch is not a ban.
    pub check_headers: Arc<dyn Fn(&[Vec<u8>]) -> HeaderPlan + Send + Sync>,
    /// Dialable peer addresses learned from the network. The node stores them.
    pub on_addrs: Arc<dyn Fn(&[String]) + Send + Sync>,
    pub stop: Arc<AtomicBool>,
}

pub enum Cmd {
    Dial(String),
    AnnounceBlock(Vec<u8>),
    AnnounceTx(Vec<u8>),
}

pub struct Net {
    pub cmd: mpsc::UnboundedSender<Cmd>,
    pub listen: String,
    pub peers: Arc<Mutex<Vec<String>>>,
    pub banned: Arc<AtomicU64>,
    /// Highest height any connected peer has reported. Zero until a peer
    /// answers Status. This is a real reported height, not a percent.
    pub best_peer_height: Arc<AtomicU64>,
    /// Set while a connected peer reports more work than the local tip.
    pub peer_ahead: Arc<AtomicBool>,
}

/// Load the libp2p key at `path`, or create it on the first start.
/// A later start reads the same file, so the peer id does not change.
/// A file that is not a key is left in place and returned as an error.
pub fn load_or_create_keypair(path: &Path) -> Result<libp2p::identity::Keypair, String> {
    if path.exists() {
        let bytes =
            std::fs::read(path).map_err(|e| format!("p2p identity {}: {e}", path.display()))?;
        return libp2p::identity::Keypair::from_protobuf_encoding(&bytes).map_err(|e| {
            format!(
                "p2p identity {} is not a key ({e}). It was not replaced.",
                path.display()
            )
        });
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("p2p identity dir {}: {e}", parent.display()))?;
    }
    let keypair = libp2p::identity::Keypair::generate_ed25519();
    let bytes = keypair
        .to_protobuf_encoding()
        .map_err(|e| format!("p2p identity encode: {e}"))?;
    write_identity(path, &bytes)?;
    Ok(keypair)
}

fn write_identity(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| format!("p2p identity {}: {e}", path.display()))?;
    file.write_all(bytes)
        .map_err(|e| format!("p2p identity {}: {e}", path.display()))?;
    Ok(())
}

pub fn spawn(
    hooks: Hooks,
    peers: Arc<Mutex<Vec<String>>>,
    banned: Arc<AtomicU64>,
    listen_on: &str,
    identity_path: &Path,
    public_addr: Option<String>,
    best_peer_height: Arc<AtomicU64>,
    peer_ahead: Arc<AtomicBool>,
    limits: PeerLimits,
) -> Result<Net, String> {
    let keypair = load_or_create_keypair(identity_path)?;
    let listen_on = listen_on.to_string();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let peers_thread = peers.clone();
    let banned_thread = banned.clone();
    let best_thread = best_peer_height.clone();
    let ahead_thread = peer_ahead.clone();
    let ready_err = ready_tx.clone();
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(err) => {
                let _ = ready_err.send(Err(err.to_string()));
                return;
            }
        };
        if let Err(err) = rt.block_on(run(
            hooks,
            cmd_rx,
            peers_thread,
            banned_thread,
            best_thread,
            ahead_thread,
            ready_tx,
            &listen_on,
            keypair,
            public_addr,
            limits,
        )) {
            let _ = ready_err.send(Err(err));
        }
    });
    match ready_rx.recv_timeout(Duration::from_secs(20)) {
        Ok(Ok(listen)) => Ok(Net {
            cmd: cmd_tx,
            listen,
            peers,
            banned,
            best_peer_height,
            peer_ahead,
        }),
        Ok(Err(err)) => Err(err),
        Err(_) => Err("p2p listen timed out".into()),
    }
}

const BAN_TTL: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_BANS: usize = 4_096;

struct PeerBook {
    heights: HashMap<PeerId, u64>,
    work: HashMap<PeerId, Option<String>>,
    tips: HashMap<PeerId, [u8; 32]>,
    score: HashMap<PeerId, i32>,
    banned: HashMap<PeerId, Instant>,
    banned_nets: HashMap<String, Instant>,
    rate: HashMap<PeerId, (Instant, u32)>,
    /// Consecutive one-second windows in which the peer stayed over budget.
    over_streak: HashMap<PeerId, u32>,
    banned_count: Arc<AtomicU64>,
}

impl PeerBook {
    fn expire_bans(&mut self) {
        let now = Instant::now();
        self.banned
            .retain(|_, until| now.duration_since(*until) < BAN_TTL);
        self.banned_nets
            .retain(|_, until| now.duration_since(*until) < BAN_TTL);
        self.trim_bans();
    }

    fn trim_bans(&mut self) {
        while self.banned.len() > MAX_BANS {
            if let Some(oldest) = self
                .banned
                .iter()
                .min_by_key(|(_, at)| *at)
                .map(|(peer, _)| *peer)
            {
                self.banned.remove(&oldest);
            } else {
                break;
            }
        }
        while self.banned_nets.len() > MAX_BANS {
            if let Some(oldest) = self
                .banned_nets
                .iter()
                .min_by_key(|(_, at)| *at)
                .map(|(net, _)| net.clone())
            {
                self.banned_nets.remove(&oldest);
            } else {
                break;
            }
        }
    }

    fn is_banned(&mut self, peer: PeerId, ip: Option<IpAddr>) -> bool {
        self.expire_bans();
        if self.banned.contains_key(&peer) {
            return true;
        }
        ip.and_then(ban_key)
            .map(|key| self.banned_nets.contains_key(&key))
            .unwrap_or(false)
    }

    fn note(&mut self, peer: PeerId) -> bool {
        if self.banned.contains_key(&peer) {
            return false;
        }
        let now = Instant::now();
        let entry = self.rate.entry(peer).or_insert((now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(1) {
            let previous_over = entry.1 > MAX_PER_SEC;
            *entry = (now, 1);
            let streak = self.over_streak.entry(peer).or_insert(0);
            if previous_over {
                *streak = streak.saturating_add(1);
            } else {
                *streak = 0;
            }
            return true;
        }
        entry.1 += 1;
        entry.1 <= MAX_PER_SEC
    }

    fn first_over_limit(&self, peer: PeerId) -> bool {
        self.rate
            .get(&peer)
            .is_some_and(|(_, count)| *count == MAX_PER_SEC + 1)
    }

    /// A short burst is normal while a peer catches up or a miner announces
    /// several blocks. Score the peer only after the flood lasts several seconds.
    fn sustained_flood(&self, peer: PeerId) -> bool {
        self.first_over_limit(peer) && self.over_streak.get(&peer).copied().unwrap_or(0) >= 8
    }

    fn punish(&mut self, peer: PeerId, by: i32, ip: Option<IpAddr>) {
        let score = self.score.entry(peer).or_insert(0);
        *score -= by;
        if *score <= BAN_AT {
            let now = Instant::now();
            self.banned.insert(peer, now);
            if let Some(key) = ip.and_then(ban_key) {
                self.banned_nets.insert(key, now);
            }
            self.banned_count.fetch_add(1, Ordering::Relaxed);
            self.trim_bans();
        }
    }
}

fn ban_key(ip: IpAddr) -> Option<String> {
    match ip {
        IpAddr::V4(ip) => {
            let o = ip.octets();
            Some(format!("{}.{}.{}.0/24", o[0], o[1], o[2]))
        }
        IpAddr::V6(ip) => {
            let o = ip.octets();
            Some(format!(
                "{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}/48",
                o[0], o[1], o[2], o[3], o[4], o[5]
            ))
        }
    }
}

fn peer_ip(links: &HashMap<PeerId, Link>, peer: PeerId) -> Option<IpAddr> {
    links.get(&peer).and_then(|link| listen_ip(&link.remote))
}

fn refresh_best_peer_height(book: &PeerBook, best: &AtomicU64) {
    let height = book.heights.values().copied().max().unwrap_or(0);
    best.store(height, Ordering::Relaxed);
}

fn refresh_peer_ahead(book: &PeerBook, local: &Tip, ahead: &AtomicBool) {
    let mut any = false;
    for (peer, tip) in &book.tips {
        let remote_work = book.work.get(peer).and_then(|work| work.as_deref());
        if should_request_headers(local.hash, &local.work, *tip, remote_work) {
            if let Some(remote) = remote_work {
                if work_cmp(remote, &local.work) == std::cmp::Ordering::Greater {
                    any = true;
                    break;
                }
            } else if book.heights.get(peer).copied().unwrap_or(0) > local.height {
                any = true;
                break;
            }
        }
    }
    ahead.store(any, Ordering::Relaxed);
}

async fn run(
    hooks: Hooks,
    mut cmd_rx: mpsc::UnboundedReceiver<Cmd>,
    peers: Arc<Mutex<Vec<String>>>,
    banned_count: Arc<AtomicU64>,
    best_peer_height: Arc<AtomicU64>,
    peer_ahead: Arc<AtomicBool>,
    ready: std::sync::mpsc::Sender<Result<String, String>>,
    listen_on: &str,
    keypair: libp2p::identity::Keypair,
    public_addr: Option<String>,
    limits: PeerLimits,
) -> Result<(), String> {
    let limits = PeerLimits::new(limits.max_peers, limits.max_per_ip);
    let codec = request_response::cbor::codec::Codec::<Req, Resp>::default()
        .set_request_size_maximum(4 * 1024 * 1024)
        .set_response_size_maximum(4 * 1024 * 1024);
    let proto = request_response::Behaviour::with_codec(
        codec,
        [(
            StreamProtocol::new("/canary/sync/1.0.0"),
            ProtocolSupport::Full,
        )],
        request_response::Config::default().with_request_timeout(Duration::from_secs(30)),
    );
    let gossip_config = gossipsub::ConfigBuilder::default()
        .max_transmit_size(64 * 1024)
        .validation_mode(gossipsub::ValidationMode::Permissive)
        .build()
        .map_err(|e| e.to_string())?;
    let mut gossip = gossipsub::Behaviour::new(MessageAuthenticity::Anonymous, gossip_config)
        .map_err(|e| e.to_string())?;
    let blocks_topic = IdentTopic::new("canary-blocks");
    let txs_topic = IdentTopic::new("canary-txs");
    let peers_topic = IdentTopic::new("canary-peers");
    gossip.subscribe(&blocks_topic).map_err(|e| e.to_string())?;
    gossip.subscribe(&txs_topic).map_err(|e| e.to_string())?;
    gossip.subscribe(&peers_topic).map_err(|e| e.to_string())?;

    let mut swarm = SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            noise::Config::new,
            yamux::Config::default,
        )
        .map_err(|e| e.to_string())?
        .with_behaviour(|_| NetBehaviour {
            ping: ping::Behaviour::new(ping::Config::new()),
            proto,
            gossip,
        })
        .unwrap()
        .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(60 * 60)))
        .build();
    let addr: Multiaddr = listen_on
        .parse()
        .map_err(|e: libp2p::multiaddr::Error| e.to_string())?;
    swarm.listen_on(addr).map_err(|e| e.to_string())?;

    let mut book = PeerBook {
        heights: HashMap::new(),
        work: HashMap::new(),
        tips: HashMap::new(),
        score: HashMap::new(),
        banned: HashMap::new(),
        banned_nets: HashMap::new(),
        rate: HashMap::new(),
        over_streak: HashMap::new(),
        banned_count,
    };
    let (dns_tx, dns_rx) = std::sync::mpsc::channel::<String>();
    let (resolved_tx, mut resolved_rx) = mpsc::unbounded_channel::<(String, Vec<String>)>();
    std::thread::spawn(move || {
        while let Ok(text) = dns_rx.recv() {
            let expanded = expand_for_dial(&text);
            let _ = resolved_tx.send((text, expanded));
        }
    });
    let mut announced = false;
    let mut self_listen: Option<String> = None;
    let mut known: Vec<String> = Vec::new();
    let mut candidates: Vec<String> = Vec::new();
    let mut hints: Vec<DialHint> = Vec::new();
    let mut links: HashMap<PeerId, Link> = HashMap::new();
    let mut learned_external: Option<String> = None;
    let mut external_reports: HashMap<String, HashMap<PeerId, Option<String>>> = HashMap::new();
    let mut stable_listen = false;
    let mut header_wait: HashMap<PeerId, HeaderAsk> = HashMap::new();
    let mut block_cursor: HashMap<PeerId, BlockAsk> = HashMap::new();
    let mut next_peers = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut next_status = tokio::time::Instant::now() + STATUS_BUSY;
    let mut last_status = Instant::now()
        .checked_sub(STATUS_IDLE)
        .unwrap_or_else(Instant::now);
    let mut urgent_sync = true;
    let mut last_block_pull = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    let (validated_tx, mut validated_rx) = mpsc::unbounded_channel::<Validated>();
    let validate_slots = Arc::new(Semaphore::new(VALIDATE_SLOTS));
    let validate_waiting = Arc::new(AtomicU64::new(0));
    loop {
        tokio::select! {
            done = validated_rx.recv() => {
                let Some(done) = done else { break };
                match done {
                    Validated::Request { peer, channel, resp, bad } => {
                        let _ = swarm.behaviour_mut().proto.send_response(channel, resp);
                        if bad {
                            book.punish(peer, 100, peer_ip(&links, peer));
                            let _ = swarm.disconnect_peer_id(peer);
                        }
                    }
                    Validated::Block { peer, take } => {
                        let local = (hooks.tip)();
                        let ip = peer_ip(&links, peer);
                        match take {
                            BlockTake::Saved => {
                                if let Some(ask) = block_cursor.get(&peer).copied() {
                                    let next = ask.height.saturating_add(1);
                                    let remote = book.heights.get(&peer).copied().unwrap_or(0);
                                    if remote >= next {
                                        request_block(&mut swarm, &mut block_cursor, peer, next);
                                    } else {
                                        block_cursor.remove(&peer);
                                    }
                                }
                            }
                            BlockTake::NeedParent => {
                                let height = block_cursor
                                    .get(&peer)
                                    .map(|ask| ask.height)
                                    .unwrap_or(local.height.saturating_add(1));
                                block_cursor.remove(&peer);
                                if height > 1 {
                                    request_headers(
                                        &mut swarm,
                                        &mut header_wait,
                                        peer,
                                        height.saturating_sub(32).max(1),
                                    );
                                }
                            }
                            BlockTake::Rejected => {
                                book.punish(peer, 100, ip);
                                let _ = swarm.disconnect_peer_id(peer);
                            }
                        }
                    }
                }
            }
            event = swarm.select_next_some() => {
                match event {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        let mut full = address;
                        full.push(Protocol::P2p(*swarm.local_peer_id()));
                        self_listen = Some(full.to_string());
                        stable_listen = advertised_listen(listen_on, self_listen.as_deref().unwrap_or(""));
                        if !announced {
                            let _ = ready.send(Ok(full.to_string()));
                            announced = true;
                        }
                    }
                    SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                        let inbound = !endpoint.is_dialer();
                        let remote_ip = listen_ip(&endpoint.get_remote_address().to_string());
                        let inbound_from_ip = remote_ip
                            .map(|ip| inbound_count_for_ip(&links, ip) + usize::from(inbound))
                            .unwrap_or(0);
                        let inbound_now = links.values().filter(|link| !link.outgoing).count()
                            + usize::from(inbound);
                        let inbound_cap = limits
                            .max_peers
                            .saturating_sub(outbound_reserve(limits.max_peers));
                        if book.is_banned(peer_id, remote_ip)
                            || !connection_allowed(
                                swarm.connected_peers().count(),
                                limits.max_peers,
                                inbound,
                                inbound_from_ip,
                                limits.max_per_ip,
                            )
                            || (inbound && inbound_now > inbound_cap)
                        {
                            let _ = swarm.disconnect_peer_id(peer_id);
                        } else {
                            remember(&peers, peer_id, true);
                            let remote = endpoint.get_remote_address().to_string();
                            let dialed = hints
                                .iter()
                                .find(|hint| hint_matches(hint, &remote))
                                .map(|hint| hint.original.clone());
                            links.insert(
                                peer_id,
                                Link {
                                    outgoing: endpoint.is_dialer(),
                                    remote: remote.clone(),
                                    dialed: dialed.clone(),
                                },
                            );
                            if endpoint.is_dialer() {
                                let remember = remembered_after_dial(&hints, &remote, peer_id);
                                hints.retain(|hint| !hint_matches(hint, &remote));
                                prove_addr(
                                    &mut swarm,
                                    &hooks,
                                    &mut known,
                                    &mut candidates,
                                    &remember,
                                );
                            }
                            swarm.behaviour_mut().proto.send_request(&peer_id, Req::Status);
                        }
                    }
                    SwarmEvent::ConnectionClosed { peer_id, .. } => {
                        remember(&peers, peer_id, false);
                        book.heights.remove(&peer_id);
                        book.work.remove(&peer_id);
                        book.tips.remove(&peer_id);
                        refresh_best_peer_height(&book, &best_peer_height);
                        refresh_peer_ahead(&book, &(hooks.tip)(), &peer_ahead);
                        header_wait.remove(&peer_id);
                        block_cursor.remove(&peer_id);
                        links.remove(&peer_id);
                    }
                    SwarmEvent::Behaviour(NetBehaviourEvent::Proto(request_response::Event::Message { peer, message, .. })) => {
                        if book.is_banned(peer, peer_ip(&links, peer)) {
                            let _ = swarm.disconnect_peer_id(peer);
                            continue;
                        }
                        if !book.note(peer) {
                            // Keep handling the message. Dropping a block reply
                            // or a block request leaves the follower behind
                            // even though the connection stays up.
                            if book.sustained_flood(peer) {
                                book.punish(peer, 20, peer_ip(&links, peer));
                            }
                        }
                        match message {
                            request_response::Message::Request { request, channel, .. } => {
                                let (seen, reach) = if matches!(request, Req::Status) {
                                    let seen = links.get(&peer).map(seen_for_peer);
                                    let discovered = if public_addr.is_none()
                                        && learned_external.is_none()
                                    {
                                        discovered_ip()
                                    } else {
                                        None
                                    };
                                    let reach = self_listen.as_deref().and_then(|listen| {
                                        advertise_self(
                                            listen,
                                            discovered,
                                            public_addr.as_deref(),
                                            learned_external.as_deref(),
                                            stable_listen,
                                        )
                                        .into_iter()
                                        .next()
                                    });
                                    (seen, reach)
                                } else {
                                    (None, None)
                                };
                                if matches!(request, Req::Block { .. } | Req::Tx { .. }) {
                                    if validate_waiting.load(Ordering::Relaxed)
                                        >= VALIDATE_QUEUE as u64
                                    {
                                        book.punish(peer, 100, peer_ip(&links, peer));
                                        let _ = swarm.disconnect_peer_id(peer);
                                    } else {
                                        let hooks = hooks.clone();
                                        let done = validated_tx.clone();
                                        let slots = validate_slots.clone();
                                        let waiting = validate_waiting.clone();
                                        waiting.fetch_add(1, Ordering::Relaxed);
                                        tokio::spawn(async move {
                                            let permit = slots.acquire_owned().await;
                                            let checked = tokio::task::spawn_blocking(move || {
                                                answer(&hooks, request, seen, reach)
                                            })
                                            .await;
                                            waiting.fetch_sub(1, Ordering::Relaxed);
                                            drop(permit);
                                            if let Ok((resp, bad)) = checked {
                                                let _ = done.send(Validated::Request {
                                                    peer,
                                                    channel,
                                                    resp,
                                                    bad,
                                                });
                                            }
                                        });
                                    }
                                } else {
                                    let (resp, bad) = answer(&hooks, request, seen, reach);
                                    let _ = swarm.behaviour_mut().proto.send_response(channel, resp);
                                    if bad {
                                        book.punish(peer, 100, peer_ip(&links, peer));
                                        let _ = swarm.disconnect_peer_id(peer);
                                    }
                                }
                            }
                            request_response::Message::Response {
                                response: Resp::Block { checksum, body },
                                ..
                            } => {
                                let hooks = hooks.clone();
                                let done = validated_tx.clone();
                                let slots = validate_slots.clone();
                                let waiting = validate_waiting.clone();
                                waiting.fetch_add(1, Ordering::Relaxed);
                                tokio::spawn(async move {
                                    let permit = slots.acquire_owned().await;
                                    let checked = tokio::task::spawn_blocking(move || {
                                        if body.len() <= 4 * 1024 * 1024
                                            && blake3_32(&body) == checksum
                                        {
                                            (hooks.on_block)(body)
                                        } else {
                                            BlockTake::Rejected
                                        }
                                    })
                                    .await;
                                    waiting.fetch_sub(1, Ordering::Relaxed);
                                    drop(permit);
                                    if let Ok(take) = checked {
                                        let _ = done.send(Validated::Block { peer, take });
                                    }
                                });
                            }
                            request_response::Message::Response { response, .. } => {
                                if !handle_response(
                                    &hooks,
                                    &mut swarm,
                                    &mut book,
                                    &best_peer_height,
                                    &peer_ahead,
                                    &mut header_wait,
                                    &mut block_cursor,
                                    &mut known,
                                    &mut candidates,
                                    &links,
                                    &mut hints,
                                    &mut learned_external,
                                    &mut external_reports,
                                    stable_listen,
                                    self_listen.as_deref(),
                                    peer,
                                    response,
                                    limits.max_peers,
                                    &dns_tx,
                                ) {
                                    let _ = swarm.disconnect_peer_id(peer);
                                } else if !header_wait.is_empty() || !block_cursor.is_empty() {
                                    // Catch-up started from this reply. Do not wait out the idle poll.
                                    next_status = tokio::time::Instant::now();
                                }
                            }
                        }
                    }
                    SwarmEvent::Behaviour(NetBehaviourEvent::Gossip(gossipsub::Event::Message { message, propagation_source, .. })) => {
                        if !book.note(propagation_source) {
                            if book.sustained_flood(propagation_source) {
                                book.punish(
                                    propagation_source,
                                    20,
                                    peer_ip(&links, propagation_source),
                                );
                            }
                            continue;
                        }
                        if message.topic == peers_topic.hash() {
                            let addrs = parse_peer_announcement(&message.data);
                            hear_addrs(
                                &mut swarm,
                                &known,
                                &mut candidates,
                                &mut hints,
                                addrs,
                                limits.max_peers,
                                &dns_tx,
                            );
                        } else {
                            if message.data.first() == Some(&b'B') {
                                let now = Instant::now();
                                if block_pull_due(last_block_pull, now) {
                                    last_block_pull = now;
                                    on_gossip(&hooks, &mut swarm, &message.data);
                                    urgent_sync = true;
                                    next_status = tokio::time::Instant::now();
                                }
                            } else {
                                on_gossip(&hooks, &mut swarm, &message.data);
                            }
                        }
                    }
                    _ => {}
                }
            }
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break };
                match cmd {
                    Cmd::Dial(text) => {
                        if swarm.connected_peers().count() >= limits.max_peers {
                            continue;
                        }
                        if let Some(addr) = shareable_peer(&text) {
                            let local = *swarm.local_peer_id();
                            if peer_in_addr(&addr) != Some(local)
                                && !known.iter().any(|have| have == &addr)
                                && !candidates.iter().any(|have| have == &addr)
                            {
                                candidates.push(addr);
                            }
                        }
                        note_dial(&mut hints, &text);
                        dial_text(&mut swarm, &text, &dns_tx);
                    }
                    Cmd::AnnounceBlock(body) => {
                        if let Some(hash) = announce_id(&body) {
                            let mut data = vec![b'B'];
                            data.extend_from_slice(&hash);
                            let _ = swarm.behaviour_mut().gossip.publish(blocks_topic.clone(), data);
                        }
                        push_all(&mut swarm, true, body);
                        urgent_sync = true;
                        next_status = tokio::time::Instant::now();
                    }
                    Cmd::AnnounceTx(body) => {
                        let hash = blake3_32(&body);
                        let mut data = vec![b'T'];
                        data.extend_from_slice(&hash);
                        let _ = swarm.behaviour_mut().gossip.publish(txs_topic.clone(), data);
                        push_all(&mut swarm, false, body);
                    }
                }
            }
            resolved = resolved_rx.recv() => {
                if let Some((original, addrs)) = resolved {
                    if let Some(hint) = hints.iter_mut().find(|hint| hint.original == original) {
                        hint.expanded = addrs.clone();
                    }
                    for link in links.values_mut() {
                        if link.dialed.is_none()
                            && addrs.iter().any(|addr| {
                                socket_of(addr).is_some() && socket_of(addr) == socket_of(&link.remote)
                            })
                        {
                            link.dialed = Some(original.clone());
                        }
                    }
                    for addr in addrs {
                        if let Ok(multi) = addr.parse::<Multiaddr>() {
                            let _ = swarm.dial(multi);
                        }
                    }
                }
            }
            _ = tokio::time::sleep_until(next_peers) => {
                next_peers = tokio::time::Instant::now() + Duration::from_secs(30);
                publish_peers(
                    &mut swarm,
                    &peers_topic,
                    self_listen.as_deref(),
                    public_addr.as_deref(),
                    learned_external.as_deref(),
                    &known,
                    stable_listen,
                );
                redial(
                    &mut swarm,
                    &known,
                    &candidates,
                    &hints,
                    limits.max_peers,
                    &dns_tx,
                );
            }
            _ = tokio::time::sleep_until(next_status) => {
                if hooks.stop.load(Ordering::Relaxed) {
                    break;
                }
                let local = (hooks.tip)();
                let catching_up = !block_cursor.is_empty()
                    || !header_wait.is_empty()
                    || peer_ahead.load(Ordering::Relaxed)
                    || book.tips.iter().any(|(peer, tip)| {
                        should_request_headers(
                            local.hash,
                            &local.work,
                            *tip,
                            book.work.get(peer).and_then(|work| work.as_deref()),
                        )
                    });
                let interval = status_poll_interval(catching_up, urgent_sync);
                let poll_status = urgent_sync || last_status.elapsed() >= interval;
                let peers_now: Vec<PeerId> = swarm.connected_peers().copied().collect();
                for peer in peers_now {
                    if book.is_banned(peer, peer_ip(&links, peer)) {
                        let _ = swarm.disconnect_peer_id(peer);
                        continue;
                    }
                    let remote = book.heights.get(&peer).copied().unwrap_or(0);
                    if let Some(ask) = block_cursor.get(&peer).copied() {
                        if remote >= ask.height && ask.sent.elapsed() >= Duration::from_secs(5) {
                            request_block(&mut swarm, &mut block_cursor, peer, ask.height);
                        }
                        continue;
                    }
                    if let Some(remote_tip) = book.tips.get(&peer).copied() {
                        let remote_work = book.work.get(&peer).and_then(|work| work.as_deref());
                        if should_request_headers(local.hash, &local.work, remote_tip, remote_work)
                        {
                            let from = local.height.saturating_sub(31).max(1);
                            request_headers(&mut swarm, &mut header_wait, peer, from);
                        } else if poll_status {
                            swarm.behaviour_mut().proto.send_request(&peer, Req::Status);
                        }
                    } else if poll_status {
                        swarm.behaviour_mut().proto.send_request(&peer, Req::Status);
                    }
                }
                if poll_status {
                    last_status = Instant::now();
                    urgent_sync = false;
                }
                next_status = tokio::time::Instant::now() + interval;
            }
        }
    }
    Ok(())
}

enum Validated {
    Request {
        peer: PeerId,
        channel: request_response::ResponseChannel<Resp>,
        resp: Resp,
        bad: bool,
    },
    Block {
        peer: PeerId,
        take: BlockTake,
    },
}

fn announce_id(body: &[u8]) -> Option<[u8; 32]> {
    if body.len() < 32 {
        None
    } else {
        Some(blake3_32(body))
    }
}

fn on_gossip(hooks: &Hooks, swarm: &mut libp2p::Swarm<NetBehaviour>, data: &[u8]) {
    if data.len() != 33 {
        return;
    }
    let local = (hooks.tip)();
    if data[0] == b'B' {
        let peers: Vec<PeerId> = swarm.connected_peers().copied().collect();
        for peer in peers {
            swarm.behaviour_mut().proto.send_request(
                &peer,
                Req::GetBlock {
                    height: local.height + 1,
                },
            );
        }
    }
}

struct Link {
    outgoing: bool,
    remote: String,
    /// Hostname we dialed, when the connected socket is only its resolved IP.
    dialed: Option<String>,
}

struct DialHint {
    original: String,
    expanded: Vec<String>,
}

fn note_dial(hints: &mut Vec<DialHint>, text: &str) {
    let Ok(addr) = text.parse::<Multiaddr>() else {
        return;
    };
    let dns = addr.iter().any(|proto| {
        matches!(
            proto,
            Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_)
        )
    });
    if !dns {
        return;
    }
    if hints.iter().any(|hint| hint.original == text) {
        return;
    }
    // DNS is resolved on the lookup thread. Filling `expanded` here would
    // block the swarm.
    hints.push(DialHint {
        original: text.to_string(),
        expanded: Vec::new(),
    });
    if hints.len() > 32 {
        let drop_n = hints.len() - 32;
        hints.drain(0..drop_n);
    }
}

fn hint_matches(hint: &DialHint, remote: &str) -> bool {
    let Some(remote) = socket_of(remote) else {
        return false;
    };
    hint.expanded
        .iter()
        .chain(std::iter::once(&hint.original))
        .any(|addr| socket_of(addr) == Some(remote))
}

fn remembered_after_dial(hints: &[DialHint], remote: &str, peer: PeerId) -> String {
    let matched = hints.iter().find(|hint| hint_matches(hint, remote));
    let base = matched.map(|hint| hint.original.as_str()).unwrap_or(remote);
    with_peer(base, peer)
}

fn with_peer(addr: &str, peer: PeerId) -> String {
    if peer_in_addr(addr).is_some() {
        addr.to_string()
    } else {
        format!("{addr}/p2p/{peer}")
    }
}

fn seen_for_peer(link: &Link) -> String {
    if link.outgoing {
        if let Some(name) = &link.dialed {
            return name.clone();
        }
    }
    link.remote.clone()
}

/// True when `bound` is the port `requested` asked for. A request for port 0
/// binds an OS-chosen port, and that port must not be published.
fn advertised_listen(requested: &str, bound: &str) -> bool {
    match (tcp_port(requested), tcp_port(bound)) {
        (Some(asked), Some(got)) if asked != 0 && asked == got => true,
        _ => false,
    }
}

/// Record one peer's observation. The learned address changes only when
/// enough distinct peers from distinct networks agree on it.
fn note_seen(
    reports: &mut HashMap<String, HashMap<PeerId, Option<String>>>,
    learned: &mut Option<String>,
    peer: PeerId,
    voter_net: Option<String>,
    addr: &str,
) {
    reports.retain(|have, voters| {
        if have == addr {
            true
        } else {
            voters.remove(&peer);
            !voters.is_empty()
        }
    });
    let voters = reports.entry(addr.to_string()).or_default();
    voters.insert(peer, voter_net);
    let mut nets = HashSet::new();
    for net in voters.values() {
        if let Some(net) = net {
            nets.insert(net.clone());
        }
    }
    if voters.len() >= EXTERNAL_VOTES && nets.len() >= EXTERNAL_VOTES {
        *learned = Some(addr.to_string());
    }
}

/// The address one peer observed. An outgoing connection's port is the
/// ephemeral source port, so the listen port is kept. An incoming connection
/// reached a real listen port, so both the address and the port are kept.
/// Private addresses are not returned. DNS names from a peer observation
/// are ignored. One observation is not enough to advertise; `note_seen`
/// waits for several peers on different networks to report the same address.
pub fn external_from_observation(
    seen: &str,
    outgoing: bool,
    listen_port: u16,
    peer: &PeerId,
) -> Option<String> {
    let (host, port) = host_and_port(seen)?;
    if port == 0 || port == 18621 || port == 18622 {
        return None;
    }
    let port = if outgoing { listen_port } else { port };
    if port == 0 || port == 18621 || port == 18622 {
        return None;
    }
    let built = match host {
        Host::Ip(ip) => {
            if !globally_routable(&ip) {
                return None;
            }
            format_ip_addr(ip, port, peer)
        }
        Host::Dns(_) => return None,
    };
    let shared = shareable_peer(&built)?;
    if peer_in_addr(&shared) != Some(*peer) {
        return None;
    }
    Some(shared)
}

enum Host {
    Ip(IpAddr),
    #[allow(dead_code)]
    Dns(String),
}

fn host_and_port(text: &str) -> Option<(Host, u16)> {
    if let Ok(addr) = text.parse::<Multiaddr>() {
        let mut host = None;
        let mut port = None;
        for proto in addr.iter() {
            match proto {
                Protocol::Ip4(ip) => host = Some(Host::Ip(IpAddr::V4(ip))),
                Protocol::Ip6(ip) => host = Some(Host::Ip(IpAddr::V6(ip))),
                Protocol::Dns(name) | Protocol::Dns4(name) | Protocol::Dns6(name) => {
                    host = Some(Host::Dns(name.into_owned()));
                }
                Protocol::Tcp(value) => port = Some(value),
                Protocol::P2p(_) => {}
                _ => return None,
            }
        }
        return Some((host?, port?));
    }
    let (host, port) = split_host_port(text)?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        Some((Host::Ip(ip), port))
    } else if dns_name_ok(host) {
        Some((Host::Dns(host.to_string()), port))
    } else {
        None
    }
}

fn socket_of(text: &str) -> Option<(IpAddr, u16)> {
    match host_and_port(text)? {
        (Host::Ip(ip), port) => Some((ip, port)),
        (Host::Dns(_), _) => None,
    }
}

fn prove_addr(
    swarm: &libp2p::Swarm<NetBehaviour>,
    hooks: &Hooks,
    known: &mut Vec<String>,
    candidates: &mut Vec<String>,
    addr: &str,
) {
    let Some(addr) = stage_proven(known, candidates, addr, swarm.local_peer_id()) else {
        return;
    };
    (hooks.on_addrs)(&[addr]);
}

/// A listen address a peer claims for itself. It stays a candidate until an
/// outbound connection to that address succeeds.
fn unproven_claim(addr: &str, speaker: &PeerId) -> Option<String> {
    let addr = shareable_peer(addr)?;
    if peer_in_addr(&addr) == Some(*speaker) {
        Some(addr)
    } else {
        None
    }
}

/// Keep `addr` as a candidate. Returns whether it was newly stored.
fn stage_candidate(known: &[String], candidates: &mut Vec<String>, addr: &str) -> bool {
    let Some(addr) = shareable_peer(addr) else {
        return false;
    };
    if known.iter().any(|have| have == &addr) || candidates.iter().any(|have| have == &addr) {
        return false;
    }
    candidates.push(addr);
    if candidates.len() > 64 {
        let drop_n = candidates.len() - 64;
        candidates.drain(0..drop_n);
    }
    true
}

/// Move `addr` into the proven set after an outbound connection succeeded.
/// Returns the address when it is newly proven, which is the only time it is
/// written to `peers.txt`.
fn stage_proven(
    known: &mut Vec<String>,
    candidates: &mut Vec<String>,
    addr: &str,
    local: &PeerId,
) -> Option<String> {
    let addr = shareable_peer(addr)?;
    if peer_in_addr(&addr) == Some(*local) {
        return None;
    }
    if let Some(id) = peer_in_addr(&addr) {
        candidates.retain(|have| peer_in_addr(have) != Some(id));
    } else {
        candidates.retain(|have| have != &addr);
    }
    if known.iter().any(|have| have == &addr) {
        return None;
    }
    known.push(addr.clone());
    if known.len() > 64 {
        let drop_n = known.len() - 64;
        known.drain(0..drop_n);
    }
    Some(addr)
}

fn inbound_count_for_ip(links: &HashMap<PeerId, Link>, ip: IpAddr) -> usize {
    links
        .values()
        .filter(|link| !link.outgoing && listen_ip(&link.remote) == Some(ip))
        .count()
}

fn hear_addrs(
    swarm: &mut libp2p::Swarm<NetBehaviour>,
    known: &[String],
    candidates: &mut Vec<String>,
    hints: &mut Vec<DialHint>,
    addrs: Vec<String>,
    max_peers: usize,
    dns_tx: &std::sync::mpsc::Sender<String>,
) {
    let local = *swarm.local_peer_id();
    let mut fresh = Vec::new();
    for addr in addrs {
        let Some(addr) = shareable_peer(&addr) else {
            continue;
        };
        if peer_in_addr(&addr) == Some(local) {
            continue;
        }
        if stage_candidate(known, candidates, &addr) {
            fresh.push(addr);
        }
    }
    let room = max_peers.saturating_sub(swarm.connected_peers().count());
    for addr in fresh.into_iter().take(room.min(2)) {
        note_dial(hints, &addr);
        dial_text(swarm, &addr, dns_tx);
    }
}

fn publish_peers(
    swarm: &mut libp2p::Swarm<NetBehaviour>,
    topic: &IdentTopic,
    listen: Option<&str>,
    public_addr: Option<&str>,
    learned: Option<&str>,
    known: &[String],
    stable: bool,
) {
    let mut addrs = Vec::new();
    if let Some(listen) = listen {
        addrs.extend(advertise_self(
            listen,
            discovered_ip(),
            public_addr,
            learned,
            stable,
        ));
    }
    for addr in known.iter().take(8) {
        if let Some(addr) = shareable_peer(addr) {
            if !addrs.contains(&addr) {
                addrs.push(addr);
            }
        }
    }
    if addrs.is_empty() {
        return;
    }
    let mut body = String::from("v1\n");
    for addr in addrs.iter().take(8) {
        body.push_str(addr);
        body.push('\n');
    }
    let _ = swarm
        .behaviour_mut()
        .gossip
        .publish(topic.clone(), body.into_bytes());
}

fn redial(
    swarm: &mut libp2p::Swarm<NetBehaviour>,
    known: &[String],
    candidates: &[String],
    hints: &[DialHint],
    max_peers: usize,
    dns_tx: &std::sync::mpsc::Sender<String>,
) {
    let connected: HashSet<PeerId> = swarm.connected_peers().copied().collect();
    if connected.len() >= max_peers {
        return;
    }
    let local = *swarm.local_peer_id();
    let mut started = 0;
    for addr in known.iter().chain(candidates.iter()) {
        if started == 2 || connected.len() + started >= max_peers {
            break;
        }
        if peer_in_addr(addr) == Some(local) {
            continue;
        }
        if let Some(id) = peer_in_addr(addr) {
            if connected.contains(&id) {
                continue;
            }
        }
        dial_text(swarm, addr, dns_tx);
        started += 1;
    }
    for hint in hints {
        if started == 2 || connected.len() + started >= max_peers {
            break;
        }
        dial_text(swarm, &hint.original, dns_tx);
        started += 1;
    }
}

fn dial_text(
    swarm: &mut libp2p::Swarm<NetBehaviour>,
    text: &str,
    dns_tx: &std::sync::mpsc::Sender<String>,
) {
    if needs_dns(text) {
        let _ = dns_tx.send(text.to_string());
        return;
    }
    for addr in expand_for_dial(text) {
        if let Ok(multi) = addr.parse::<Multiaddr>() {
            let _ = swarm.dial(multi);
        }
    }
}

fn needs_dns(text: &str) -> bool {
    let Ok(addr) = text.parse::<Multiaddr>() else {
        return false;
    };
    let mut dns = false;
    let mut ip = false;
    for proto in addr.iter() {
        match proto {
            Protocol::Ip4(_) | Protocol::Ip6(_) => ip = true,
            Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) => dns = true,
            _ => {}
        }
    }
    dns && !ip
}

/// Addresses this node is willing to tell other nodes to dial.
/// An operator address is used as given. Otherwise only a public address on
/// this machine is used, with the port this process actually bound. A private
/// or carrier-grade address is not advertised: the UDP path to 1.1.1.1
/// returns that address on a home LAN and inside a container. `stable` is
/// false when the listen port was chosen by the OS because the network port
/// was busy; that port is not advertised.
fn advertise_self(
    listen: &str,
    discovered: Option<IpAddr>,
    public_addr: Option<&str>,
    learned: Option<&str>,
    stable: bool,
) -> Vec<String> {
    let Some(peer) = peer_in_addr(listen) else {
        return Vec::new();
    };
    if let Some(set) = public_addr.map(str::trim).filter(|text| !text.is_empty()) {
        return operator_address(set, &peer).into_iter().collect();
    }
    if !stable {
        return Vec::new();
    }
    if let Some(learned) = learned.and_then(shareable_peer) {
        if peer_in_addr(&learned) == Some(peer) {
            return vec![learned];
        }
    }
    if listen.contains("/ip4/127.") || listen.contains("/ip6/::1") {
        return Vec::new();
    }
    let port = tcp_port(listen);
    let Some(port) = port else {
        return Vec::new();
    };
    let ip = listen_ip(listen).filter(globally_routable).or_else(|| {
        let unspecified = listen_ip(listen)
            .map(|ip| ip.is_unspecified())
            .unwrap_or(true);
        if unspecified {
            discovered.filter(globally_routable)
        } else {
            None
        }
    });
    let Some(ip) = ip else {
        return Vec::new();
    };
    shareable_peer(&format_ip_addr(ip, port, &peer))
        .into_iter()
        .collect()
}

fn operator_address(text: &str, peer: &PeerId) -> Option<String> {
    let text = text.trim();
    let with_peer = if text.starts_with('/') {
        if text.contains("/p2p/") {
            text.to_string()
        } else {
            format!("{text}/p2p/{peer}")
        }
    } else {
        let (host, port) = split_host_port(text)?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            format_ip_addr(ip, port, peer)
        } else if dns_name_ok(host) {
            format!("/dns4/{host}/tcp/{port}/p2p/{peer}")
        } else {
            return None;
        }
    };
    let shared = shareable_peer(&with_peer)?;
    if peer_in_addr(&shared) != Some(*peer) {
        return None;
    }
    Some(shared)
}

fn discovered_ip() -> Option<IpAddr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("1.1.1.1:80").ok()?;
    let ip = socket.local_addr().ok()?.ip();
    if globally_routable(&ip) {
        Some(ip)
    } else {
        None
    }
}

fn expand_for_dial(text: &str) -> Vec<String> {
    let Ok(addr) = text.parse::<Multiaddr>() else {
        return Vec::new();
    };
    let mut dns = None;
    let mut port = None;
    let mut peer = None;
    let mut ip = false;
    for proto in addr.iter() {
        match proto {
            Protocol::Ip4(_) | Protocol::Ip6(_) => ip = true,
            Protocol::Dns(name) | Protocol::Dns4(name) | Protocol::Dns6(name) => {
                dns = Some(name.into_owned());
            }
            Protocol::Tcp(value) => port = Some(value),
            Protocol::P2p(id) => peer = Some(id),
            _ => {}
        }
    }
    if ip || dns.is_none() {
        return vec![text.to_string()];
    }
    let (Some(host), Some(port)) = (dns, port) else {
        return Vec::new();
    };
    let Ok(found) = (host.as_str(), port).to_socket_addrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for socket in found.take(4) {
        if !globally_routable(&socket.ip()) {
            continue;
        }
        let built = match peer {
            Some(id) => format_ip_addr(socket.ip(), port, &id),
            None => match socket.ip() {
                IpAddr::V4(ip) => format!("/ip4/{ip}/tcp/{port}"),
                IpAddr::V6(ip) => format!("/ip6/{ip}/tcp/{port}"),
            },
        };
        if peer.is_none() || shareable_peer(&built).is_some() {
            out.push(built);
        }
    }
    out
}

/// Peer addresses from a `canary-peers` announcement. Private, loopback, and
/// carrier-grade addresses are dropped, and so are the wallet and explorer ports.
pub fn parse_peer_announcement(data: &[u8]) -> Vec<String> {
    let Ok(text) = std::str::from_utf8(data) else {
        return Vec::new();
    };
    let mut lines = text.lines();
    if lines.next().map(str::trim) != Some("v1") {
        return Vec::new();
    }
    let mut out = Vec::new();
    for line in lines {
        if out.len() == 8 {
            break;
        }
        if let Some(addr) = shareable_peer(line) {
            out.push(addr);
        }
    }
    out
}

/// An address other nodes on the internet can dial. A private, link-local,
/// loopback, or carrier-grade address is refused. A DNS name is kept when it
/// is a real hostname; the dial path resolves it.
pub fn shareable_peer(text: &str) -> Option<String> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let addr: Multiaddr = text.parse().ok()?;
    let mut saw_host = false;
    let mut saw_tcp = false;
    let mut saw_peer = false;
    for proto in addr.iter() {
        match proto {
            Protocol::Ip4(ip) => {
                if !globally_routable_v4(ip) {
                    return None;
                }
                saw_host = true;
            }
            Protocol::Ip6(ip) => {
                if !globally_routable_v6(&ip) {
                    return None;
                }
                saw_host = true;
            }
            Protocol::Dns(name) | Protocol::Dns4(name) | Protocol::Dns6(name) => {
                if !dns_name_ok(&name) {
                    return None;
                }
                saw_host = true;
            }
            Protocol::Tcp(port) => {
                if port == 18621 || port == 18622 || port == 0 {
                    return None;
                }
                saw_tcp = true;
            }
            Protocol::P2p(_) => saw_peer = true,
            _ => return None,
        }
    }
    if saw_host && saw_tcp && saw_peer {
        Some(addr.to_string())
    } else {
        None
    }
}

fn globally_routable(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => globally_routable_v4(*ip),
        IpAddr::V6(ip) => globally_routable_v6(ip),
    }
}

fn globally_routable_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if o[0] == 0 || o[0] == 10 || o[0] == 127 || o[0] >= 224 {
        return false;
    }
    if o[0] == 100 && (o[1] & 0xc0) == 0x40 {
        return false;
    }
    if o[0] == 169 && o[1] == 254 {
        return false;
    }
    if o[0] == 172 && (o[1] & 0xf0) == 16 {
        return false;
    }
    if o[0] == 192 && o[1] == 168 {
        return false;
    }
    if o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2) {
        return false;
    }
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    if o[0] == 198 && o[1] == 51 && o[2] == 100 {
        return false;
    }
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return false;
    }
    true
}

fn globally_routable_v6(ip: &Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let seg = ip.segments();
    if seg[0] & 0xffc0 == 0xfe80 || seg[0] & 0xfe00 == 0xfc00 || seg[0] & 0xffc0 == 0xfec0 {
        return false;
    }
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return false;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return globally_routable_v4(v4);
    }
    true
}

/// A hostname that can be shared. `localhost` and single-label names are refused.
pub fn acceptable_dns_name(name: &str) -> bool {
    dns_name_ok(name)
}

fn dns_name_ok(name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if name.len() < 3 || name.len() > 253 || !name.contains('.') {
        return false;
    }
    if name == "localhost" || name.ends_with(".local") || name.ends_with(".localhost") {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn tcp_port(text: &str) -> Option<u16> {
    let addr: Multiaddr = text.parse().ok()?;
    addr.iter().find_map(|proto| match proto {
        Protocol::Tcp(port) => Some(port),
        _ => None,
    })
}

fn listen_ip(text: &str) -> Option<IpAddr> {
    let addr: Multiaddr = text.parse().ok()?;
    addr.iter().find_map(|proto| match proto {
        Protocol::Ip4(ip) => Some(IpAddr::V4(ip)),
        Protocol::Ip6(ip) => Some(IpAddr::V6(ip)),
        _ => None,
    })
}

fn format_ip_addr(ip: IpAddr, port: u16, peer: &PeerId) -> String {
    match ip {
        IpAddr::V4(ip) => format!("/ip4/{ip}/tcp/{port}/p2p/{peer}"),
        IpAddr::V6(ip) => format!("/ip6/{ip}/tcp/{port}/p2p/{peer}"),
    }
}

fn split_host_port(text: &str) -> Option<(&str, u16)> {
    let (host, port) = text.rsplit_once(':')?;
    let host = host.trim().trim_matches(['[', ']']);
    let port: u16 = port.trim().parse().ok()?;
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host, port))
}

fn peer_in_addr(text: &str) -> Option<PeerId> {
    let addr: Multiaddr = text.parse().ok()?;
    addr.iter().find_map(|proto| match proto {
        Protocol::P2p(id) => Some(id),
        _ => None,
    })
}

fn remember(peers: &Mutex<Vec<String>>, peer: PeerId, add: bool) {
    let mut list = peers.lock().unwrap();
    let text = peer.to_string();
    if add {
        if !list.contains(&text) {
            list.push(text);
        }
    } else {
        list.retain(|item| item != &text);
    }
}

fn answer(
    hooks: &Hooks,
    request: Req,
    seen: Option<String>,
    reach: Option<String>,
) -> (Resp, bool) {
    match request {
        Req::Status => {
            let tip = (hooks.tip)();
            let work = if tip.work.is_empty() {
                None
            } else {
                Some(tip.work)
            };
            (
                Resp::Status {
                    network: tip.network,
                    genesis: tip.genesis,
                    tip: tip.hash,
                    height: tip.height,
                    seen,
                    reach,
                    work,
                },
                false,
            )
        }
        Req::GetBlock { height } => match (hooks.block_at)(height) {
            Some(body) => (
                Resp::Block {
                    checksum: blake3_32(&body),
                    body,
                },
                false,
            ),
            None => (Resp::Missing, false),
        },
        Req::GetHeaders { from, count } => {
            let count = count.min(32);
            (
                Resp::Headers {
                    items: (hooks.headers_at)(from, count),
                },
                false,
            )
        }
        Req::Block { checksum, body } => {
            let bad = if body.len() <= 4 * 1024 * 1024 && blake3_32(&body) == checksum {
                matches!((hooks.on_block)(body), BlockTake::Rejected)
            } else {
                true
            };
            (Resp::Ack, bad)
        }
        Req::Tx { checksum, body } => {
            let bad = if body.len() <= 100_000 && blake3_32(&body) == checksum {
                matches!((hooks.on_tx)(body), TxTake::Rejected)
            } else {
                true
            };
            (Resp::Ack, bad)
        }
    }
}

#[derive(Clone, Copy)]
struct HeaderAsk {
    sent: Instant,
    from: u64,
}

#[derive(Clone, Copy)]
struct BlockAsk {
    sent: Instant,
    height: u64,
}

fn request_headers(
    swarm: &mut libp2p::Swarm<NetBehaviour>,
    waiting: &mut HashMap<PeerId, HeaderAsk>,
    peer: PeerId,
    from: u64,
) {
    if let Some(ask) = waiting.get(&peer) {
        if ask.sent.elapsed() < Duration::from_secs(5) {
            return;
        }
    }
    swarm
        .behaviour_mut()
        .proto
        .send_request(&peer, Req::GetHeaders { from, count: 32 });
    waiting.insert(
        peer,
        HeaderAsk {
            sent: Instant::now(),
            from,
        },
    );
}

fn request_block(
    swarm: &mut libp2p::Swarm<NetBehaviour>,
    cursor: &mut HashMap<PeerId, BlockAsk>,
    peer: PeerId,
    height: u64,
) {
    swarm
        .behaviour_mut()
        .proto
        .send_request(&peer, Req::GetBlock { height });
    cursor.insert(
        peer,
        BlockAsk {
            sent: Instant::now(),
            height,
        },
    );
}

fn handle_response(
    hooks: &Hooks,
    swarm: &mut libp2p::Swarm<NetBehaviour>,
    book: &mut PeerBook,
    best_peer_height: &AtomicU64,
    peer_ahead: &AtomicBool,
    header_wait: &mut HashMap<PeerId, HeaderAsk>,
    block_cursor: &mut HashMap<PeerId, BlockAsk>,
    known: &mut Vec<String>,
    candidates: &mut Vec<String>,
    links: &HashMap<PeerId, Link>,
    hints: &mut Vec<DialHint>,
    learned: &mut Option<String>,
    reports: &mut HashMap<String, HashMap<PeerId, Option<String>>>,
    stable: bool,
    listen: Option<&str>,
    peer: PeerId,
    response: Resp,
    max_peers: usize,
    dns_tx: &std::sync::mpsc::Sender<String>,
) -> bool {
    let local = (hooks.tip)();
    let ip = peer_ip(links, peer);
    match response {
        Resp::Status {
            network,
            genesis,
            tip,
            height,
            seen,
            reach,
            work,
        } => {
            if network != local.network || genesis != local.genesis {
                book.punish(peer, 100, ip);
                return false;
            }
            if stable {
                if let (Some(seen), Some(listen), Some(link)) = (seen, listen, links.get(&peer)) {
                    if let Some(port) = tcp_port(listen) {
                        if let Some(addr) = external_from_observation(
                            &seen,
                            link.outgoing,
                            port,
                            swarm.local_peer_id(),
                        ) {
                            let voter_net = ip.and_then(ban_key);
                            note_seen(reports, learned, peer, voter_net, &addr);
                        }
                    }
                }
            }
            if let Some(addr) = reach
                .as_deref()
                .and_then(|addr| unproven_claim(addr, &peer))
            {
                hear_addrs(
                    swarm,
                    known,
                    candidates,
                    hints,
                    vec![addr],
                    max_peers,
                    dns_tx,
                );
            }
            book.heights.insert(peer, height);
            book.tips.insert(peer, tip);
            book.work.insert(peer, work.clone());
            refresh_best_peer_height(book, best_peer_height);
            refresh_peer_ahead(book, &local, peer_ahead);
            if should_request_headers(local.hash, &local.work, tip, work.as_deref()) {
                let from = local.height.saturating_sub(31).max(1);
                request_headers(swarm, header_wait, peer, from);
            }
            true
        }
        Resp::Headers { items } => {
            let asked = header_wait
                .remove(&peer)
                .map(|ask| ask.from)
                .unwrap_or(local.height.saturating_add(1));
            match (hooks.check_headers)(&items) {
                HeaderPlan::Reject => {
                    book.punish(peer, 100, ip);
                    return false;
                }
                HeaderPlan::Earlier => {
                    if asked <= 1 {
                        book.punish(peer, 100, ip);
                        return false;
                    }
                    request_headers(swarm, header_wait, peer, asked.saturating_sub(32).max(1));
                }
                HeaderPlan::Fetch(height) => {
                    request_block(swarm, block_cursor, peer, height);
                }
            }
            true
        }
        Resp::Block { .. } => true,
        Resp::Ack | Resp::Missing => {
            block_cursor.remove(&peer);
            true
        }
    }
}

fn push_all(swarm: &mut libp2p::Swarm<NetBehaviour>, block: bool, body: Vec<u8>) {
    if body.len() > 4 * 1024 * 1024 {
        return;
    }
    let checksum = blake3_32(&body);
    let peers: Vec<PeerId> = swarm.connected_peers().copied().collect();
    for peer in peers {
        let req = if block {
            Req::Block {
                checksum,
                body: body.clone(),
            }
        } else {
            Req::Tx {
                checksum,
                body: body.clone(),
            }
        };
        swarm.behaviour_mut().proto.send_request(&peer, req);
    }
}

#[cfg(test)]
mod tests {
    use super::load_or_create_keypair;

    #[test]
    fn a_block_announcement_pulls_at_most_once_a_second() {
        let start = std::time::Instant::now();
        assert!(!super::block_pull_due(
            start,
            start + std::time::Duration::from_millis(999)
        ));
        assert!(super::block_pull_due(
            start,
            start + std::time::Duration::from_secs(1)
        ));
    }

    #[test]
    fn rate_window_flags_only_the_first_message_past_the_budget() {
        let mut book = super::PeerBook {
            heights: std::collections::HashMap::new(),
            work: std::collections::HashMap::new(),
            tips: std::collections::HashMap::new(),
            score: std::collections::HashMap::new(),
            banned: std::collections::HashMap::new(),
            banned_nets: std::collections::HashMap::new(),
            rate: std::collections::HashMap::new(),
            over_streak: std::collections::HashMap::new(),
            banned_count: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };
        let peer = libp2p::PeerId::random();
        for _ in 0..super::MAX_PER_SEC {
            assert!(book.note(peer));
            assert!(!book.first_over_limit(peer));
        }
        assert!(!book.note(peer));
        assert!(book.first_over_limit(peer));
        assert!(!book.sustained_flood(peer));
        assert!(!book.note(peer));
        assert!(!book.first_over_limit(peer));
    }

    #[test]
    fn peer_id_is_stable_across_loads() {
        let dir = std::env::temp_dir().join(format!("canary-p2p-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p2p.key");
        let first = load_or_create_keypair(&path).unwrap();
        let second = load_or_create_keypair(&path).unwrap();
        assert_eq!(first.public().to_peer_id(), second.public().to_peer_id());
        let other = load_or_create_keypair(&dir.join("other.key")).unwrap();
        assert_ne!(first.public().to_peer_id(), other.public().to_peer_id());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let id = first.public().to_peer_id();
        let good = format!("/ip4/1.1.1.1/tcp/18620/p2p/{id}");
        let body = format!(
            "v1\n/ip4/127.0.0.1/tcp/18620/p2p/{id}\n/ip4/10.0.0.8/tcp/18620/p2p/{id}\n/ip4/1.1.1.1/tcp/18621/p2p/{id}\n/ip4/1.1.1.1/tcp/18622/p2p/{id}\n{good}\n"
        );
        let got = super::parse_peer_announcement(body.as_bytes());
        assert_eq!(got, vec![good]);
        assert!(super::parse_peer_announcement(b"nope").is_empty());
        std::fs::write(&path, b"not-a-key").unwrap();
        let broken = load_or_create_keypair(&path);
        assert!(broken.is_err(), "a bad identity file must not be replaced");
        assert_eq!(std::fs::read(&path).unwrap(), b"not-a-key");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_private_address_is_not_shared_and_a_public_one_is() {
        let dir = std::env::temp_dir().join(format!("canary-p2p-addr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let id = load_or_create_keypair(&dir.join("p2p.key"))
            .unwrap()
            .public()
            .to_peer_id();
        let other = load_or_create_keypair(&dir.join("other.key"))
            .unwrap()
            .public()
            .to_peer_id();
        let listen = format!("/ip4/0.0.0.0/tcp/18620/p2p/{id}");
        let lan = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 20));
        let container = std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 1, 2, 3));
        let carrier = std::net::IpAddr::V4(std::net::Ipv4Addr::new(100, 64, 0, 8));
        let public = std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));
        assert!(super::advertise_self(&listen, Some(lan), None, None, true).is_empty());
        assert!(super::advertise_self(&listen, Some(container), None, None, true).is_empty());
        assert!(super::advertise_self(&listen, Some(carrier), None, None, true).is_empty());
        let announced = super::advertise_self(&listen, Some(public), None, None, true);
        assert_eq!(announced.len(), 1, "{announced:?}");
        assert!(announced[0].contains("/ip4/8.8.8.8/tcp/18620/"));
        assert!(announced[0].contains(&id.to_string()));

        let seed = super::advertise_self(
            &listen,
            Some(container),
            Some("iriguchi.proxy.rlwy.net:29867"),
            Some(&format!("/ip4/8.8.8.8/tcp/18620/p2p/{id}")),
            true,
        );
        assert_eq!(seed.len(), 1, "{seed:?}");
        assert!(seed[0].contains("/dns4/iriguchi.proxy.rlwy.net/tcp/29867/"));
        assert!(seed[0].contains(&id.to_string()));
        assert!(!seed[0].contains("/tcp/18620"));
        assert!(
            super::advertise_self(&listen, Some(public), Some("10.0.0.5:18620"), None, true)
                .is_empty()
        );
        assert!(
            super::advertise_self(&listen, Some(public), Some("127.0.0.1:18620"), None, true)
                .is_empty()
        );
        assert!(super::advertise_self(
            &listen,
            Some(public),
            Some("iriguchi.proxy.rlwy.net:18621"),
            None,
            true,
        )
        .is_empty());
        let wrong = format!("iriguchi.proxy.rlwy.net:29867");
        let mismatched = super::operator_address(&wrong, &id);
        assert!(mismatched.as_ref().unwrap().contains(&id.to_string()));
        let claimed = format!("/dns4/iriguchi.proxy.rlwy.net/tcp/29867/p2p/{other}");
        assert!(super::operator_address(&claimed, &id).is_none());

        let body = format!(
            "v1\n/ip4/10.0.0.8/tcp/18620/p2p/{id}\n/ip4/192.168.1.9/tcp/18620/p2p/{id}\n/ip4/172.16.4.4/tcp/18620/p2p/{id}\n/ip4/100.64.1.1/tcp/18620/p2p/{id}\n/ip4/169.254.1.1/tcp/18620/p2p/{id}\n/dns4/localhost/tcp/18620/p2p/{id}\n/dns4/iriguchi.proxy.rlwy.net/tcp/29867/p2p/{id}\n/ip4/1.1.1.1/tcp/18620/p2p/{id}\n"
        );
        let got = super::parse_peer_announcement(body.as_bytes());
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got
            .iter()
            .any(|addr| addr.contains("/ip4/1.1.1.1/tcp/18620")));
        assert!(got
            .iter()
            .any(|addr| addr.contains("iriguchi.proxy.rlwy.net")));
        assert!(got
            .iter()
            .all(|addr| !addr.contains("10.0.0.8") && !addr.contains("192.168")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_observed_address_keeps_the_listen_port_and_a_reached_port() {
        let dir = std::env::temp_dir().join(format!("canary-p2p-seen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let id = load_or_create_keypair(&dir.join("p2p.key"))
            .unwrap()
            .public()
            .to_peer_id();
        let outgoing =
            super::external_from_observation("/ip4/8.8.8.8/tcp/54321", true, 18620, &id).unwrap();
        assert!(outgoing.contains("/ip4/8.8.8.8/tcp/18620/"));
        assert!(!outgoing.contains("54321"));
        assert!(
            super::external_from_observation("/ip4/192.168.1.9/tcp/54321", true, 18620, &id)
                .is_none()
        );
        assert!(
            super::external_from_observation("/ip4/10.1.2.3/tcp/54321", true, 18620, &id).is_none()
        );
        assert!(
            super::external_from_observation("/ip4/100.64.0.8/tcp/40000", true, 18620, &id)
                .is_none()
        );
        let incoming =
            super::external_from_observation("/ip4/8.8.8.8/tcp/18620", false, 18620, &id).unwrap();
        assert!(incoming.contains("/ip4/8.8.8.8/tcp/18620/"));
        assert!(super::external_from_observation(
            "/dns4/iriguchi.proxy.rlwy.net/tcp/29867",
            false,
            18620,
            &id,
        )
        .is_none());
        assert!(super::external_from_observation(
            "/dns4/iriguchi.proxy.rlwy.net/tcp/29867",
            true,
            18620,
            &id,
        )
        .is_none());
        assert!(
            super::external_from_observation("/ip4/8.8.8.8/tcp/18621", false, 18620, &id).is_none()
        );

        let mut noted = Vec::new();
        super::note_dial(&mut noted, "/dns4/iriguchi.proxy.rlwy.net/tcp/29867");
        assert_eq!(noted.len(), 1);
        assert!(
            noted[0].expanded.is_empty(),
            "DNS for a dial hint is filled in after the lookup thread returns"
        );

        let hints = vec![super::DialHint {
            original: "/dns4/iriguchi.proxy.rlwy.net/tcp/29867".into(),
            expanded: vec!["/ip4/1.2.3.4/tcp/29867".into()],
        }];
        let remembered = super::remembered_after_dial(&hints, "/ip4/1.2.3.4/tcp/29867", id);
        assert!(remembered.starts_with("/dns4/iriguchi.proxy.rlwy.net/tcp/29867/p2p/"));
        assert!(!remembered.contains("/ip4/1.2.3.4"));
        let link = super::Link {
            outgoing: true,
            remote: "/ip4/1.2.3.4/tcp/29867".into(),
            dialed: Some("/dns4/iriguchi.proxy.rlwy.net/tcp/29867".into()),
        };
        assert_eq!(
            super::seen_for_peer(&link),
            "/dns4/iriguchi.proxy.rlwy.net/tcp/29867"
        );

        let learned = format!("/ip4/1.1.1.1/tcp/18620/p2p/{id}");
        let listen = format!("/ip4/0.0.0.0/tcp/18620/p2p/{id}");
        let from_peer = super::advertise_self(
            &listen,
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 5))),
            None,
            Some(&learned),
            true,
        );
        assert_eq!(from_peer, vec![learned]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_claimed_address_is_not_saved_until_a_dial_succeeds() {
        let dir = std::env::temp_dir().join(format!("canary-p2p-claim-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let local = load_or_create_keypair(&dir.join("local.key"))
            .unwrap()
            .public()
            .to_peer_id();
        let remote = load_or_create_keypair(&dir.join("remote.key"))
            .unwrap()
            .public()
            .to_peer_id();
        let claimed = format!("/ip4/8.8.8.8/tcp/18620/p2p/{remote}");
        let mut known = Vec::new();
        let mut candidates = Vec::new();
        let fresh = super::unproven_claim(&claimed, &remote).unwrap();
        assert!(super::stage_candidate(&known, &mut candidates, &fresh));
        assert!(known.is_empty(), "{known:?}");
        assert_eq!(candidates, vec![fresh.clone()]);
        assert!(super::unproven_claim(&claimed, &local).is_none());
        assert!(super::unproven_claim("/ip4/10.0.0.8/tcp/18620", &remote).is_none());
        let proven = super::stage_proven(&mut known, &mut candidates, &fresh, &local).unwrap();
        assert_eq!(known, vec![proven]);
        assert!(candidates.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_learned_address_needs_three_networks() {
        let dir = std::env::temp_dir().join(format!("canary-p2p-votes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let first = load_or_create_keypair(&dir.join("a.key"))
            .unwrap()
            .public()
            .to_peer_id();
        let second = load_or_create_keypair(&dir.join("b.key"))
            .unwrap()
            .public()
            .to_peer_id();
        let local = load_or_create_keypair(&dir.join("local.key"))
            .unwrap()
            .public()
            .to_peer_id();
        let seen = super::external_from_observation("/ip4/8.8.8.8/tcp/40000", true, 18620, &local)
            .unwrap();
        let other = super::external_from_observation("/ip4/1.1.1.1/tcp/40000", true, 18620, &local)
            .unwrap();
        let mut reports = std::collections::HashMap::new();
        let mut learned = None;
        super::note_seen(
            &mut reports,
            &mut learned,
            first,
            Some("203.0.113.0/24".into()),
            &seen,
        );
        assert!(learned.is_none());
        super::note_seen(
            &mut reports,
            &mut learned,
            first,
            Some("203.0.113.0/24".into()),
            &seen,
        );
        assert!(learned.is_none());
        super::note_seen(
            &mut reports,
            &mut learned,
            second,
            Some("198.51.100.0/24".into()),
            &other,
        );
        assert!(learned.is_none());
        super::note_seen(
            &mut reports,
            &mut learned,
            second,
            Some("198.51.100.0/24".into()),
            &seen,
        );
        assert!(learned.is_none());
        let third = load_or_create_keypair(&dir.join("c.key"))
            .unwrap()
            .public()
            .to_peer_id();
        super::note_seen(
            &mut reports,
            &mut learned,
            third,
            Some("192.0.2.0/24".into()),
            &seen,
        );
        assert_eq!(learned.as_deref(), Some(seen.as_str()));
        super::note_seen(
            &mut reports,
            &mut learned,
            third,
            Some("192.0.2.0/24".into()),
            &other,
        );
        assert_eq!(learned.as_deref(), Some(seen.as_str()));
        super::note_seen(
            &mut reports,
            &mut learned,
            first,
            Some("203.0.113.0/24".into()),
            &other,
        );
        super::note_seen(
            &mut reports,
            &mut learned,
            second,
            Some("198.51.100.0/24".into()),
            &other,
        );
        assert_eq!(learned.as_deref(), Some(other.as_str()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_fallback_listen_port_is_not_advertised() {
        let dir = std::env::temp_dir().join(format!("canary-p2p-port-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let id = load_or_create_keypair(&dir.join("p2p.key"))
            .unwrap()
            .public()
            .to_peer_id();
        let bound = format!("/ip4/0.0.0.0/tcp/54321/p2p/{id}");
        assert!(!super::advertised_listen("/ip4/0.0.0.0/tcp/0", &bound));
        assert!(super::advertised_listen(
            "/ip4/0.0.0.0/tcp/18620",
            &format!("/ip4/0.0.0.0/tcp/18620/p2p/{id}")
        ));
        let public = std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));
        let learned = format!("/ip4/8.8.8.8/tcp/54321/p2p/{id}");
        assert!(
            super::advertise_self(&bound, Some(public), None, Some(&learned), false).is_empty()
        );
        let operator = super::advertise_self(
            &bound,
            Some(public),
            Some("iriguchi.proxy.rlwy.net:29867"),
            Some(&learned),
            false,
        );
        assert_eq!(operator.len(), 1, "{operator:?}");
        assert!(operator[0].contains("/tcp/29867/"));
        assert!(!operator[0].contains("54321"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_old_status_reply_still_decodes() {
        #[derive(serde::Serialize, serde::Deserialize)]
        enum OldResp {
            Status {
                network: u32,
                genesis: [u8; 32],
                tip: [u8; 32],
                height: u64,
            },
            Ack,
        }
        let old = OldResp::Status {
            network: 1,
            genesis: [2; 32],
            tip: [3; 32],
            height: 4,
        };
        let bytes = cbor4ii::serde::to_vec(Vec::new(), &old).unwrap();
        let decoded: super::Resp = cbor4ii::serde::from_slice(&bytes).unwrap();
        match decoded {
            super::Resp::Status {
                height,
                seen,
                reach,
                work,
                ..
            } => {
                assert_eq!(height, 4);
                assert!(seen.is_none());
                assert!(reach.is_none());
                assert!(work.is_none());
            }
            other => panic!("old status decoded as {other:?}"),
        }
        let newer = super::Resp::Status {
            network: 1,
            genesis: [2; 32],
            tip: [3; 32],
            height: 9,
            seen: Some("/ip4/8.8.8.8/tcp/54321".into()),
            reach: Some("/ip4/8.8.8.8/tcp/18620".into()),
            work: Some("ff".into()),
        };
        let bytes = cbor4ii::serde::to_vec(Vec::new(), &newer).unwrap();
        let decoded: OldResp = cbor4ii::serde::from_slice(&bytes).unwrap();
        match decoded {
            OldResp::Status { height, .. } => assert_eq!(height, 9),
            OldResp::Ack => panic!("status became ack"),
        }
    }

    #[test]
    fn peer_limits_default_clamp_and_keep_a_seed_cap() {
        let defaults = super::PeerLimits::default();
        assert_eq!(defaults.max_peers, 16);
        assert_eq!(defaults.max_per_ip, 8);
        assert_eq!(super::PeerLimits::new(0, 0), defaults);
        let seed = super::PeerLimits::new(256, 256);
        assert_eq!(seed.max_peers, 256);
        assert_eq!(seed.max_per_ip, 256);
        let clamped = super::PeerLimits::new(10_000, 10_000);
        assert_eq!(clamped.max_peers, 1024);
        assert_eq!(clamped.max_per_ip, 1024);
    }

    #[test]
    fn max_peers_rejects_the_connection_past_the_cap() {
        assert!(super::connection_allowed(16, 16, false, 0, 8));
        assert!(!super::connection_allowed(17, 16, false, 0, 8));
        assert!(super::connection_allowed(128, 128, true, 1, 8));
        assert!(!super::connection_allowed(129, 128, true, 1, 8));
    }

    #[test]
    fn one_ip_cannot_take_every_inbound_slot() {
        assert!(super::connection_allowed(8, 16, true, 8, 8));
        assert!(!super::connection_allowed(9, 16, true, 9, 8));
        // Outbound dials are not counted against the per-IP inbound cap.
        assert!(super::connection_allowed(9, 16, false, 9, 8));
        assert!(!super::connection_allowed(4, 16, true, 5, 4));
    }

    #[test]
    fn inbound_count_is_per_remote_ip() {
        let mut links = std::collections::HashMap::new();
        let id_a = libp2p::PeerId::random();
        let id_b = libp2p::PeerId::random();
        let id_c = libp2p::PeerId::random();
        let id_d = libp2p::PeerId::random();
        links.insert(
            id_a,
            super::Link {
                outgoing: false,
                remote: "/ip4/203.0.113.9/tcp/40001".into(),
                dialed: None,
            },
        );
        links.insert(
            id_b,
            super::Link {
                outgoing: false,
                remote: "/ip4/203.0.113.9/tcp/40002".into(),
                dialed: None,
            },
        );
        links.insert(
            id_c,
            super::Link {
                outgoing: true,
                remote: "/ip4/203.0.113.9/tcp/40003".into(),
                dialed: None,
            },
        );
        links.insert(
            id_d,
            super::Link {
                outgoing: false,
                remote: "/ip4/198.51.100.4/tcp/40004".into(),
                dialed: None,
            },
        );
        let ip: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(super::inbound_count_for_ip(&links, ip), 2);
    }

    #[test]
    fn status_poll_is_calm_when_idle_and_prompt_when_catching_up() {
        assert_eq!(
            super::status_poll_interval(false, false),
            super::STATUS_IDLE
        );
        assert_eq!(super::STATUS_IDLE, std::time::Duration::from_secs(5));
        assert_eq!(super::status_poll_interval(true, false), super::STATUS_BUSY);
        assert_eq!(super::status_poll_interval(false, true), super::STATUS_BUSY);
        assert_eq!(super::STATUS_BUSY, std::time::Duration::from_millis(400));
    }

    #[test]
    fn sync_follows_work_and_old_peers_still_ask() {
        let local = [1u8; 32];
        let remote = [2u8; 32];
        assert!(!super::should_request_headers(
            local,
            "aa",
            local,
            Some("ff")
        ));
        assert!(super::should_request_headers(
            local,
            "aa",
            remote,
            Some("bb")
        ));
        assert!(super::should_request_headers(
            local,
            "aa",
            remote,
            Some("aa")
        ));
        assert!(!super::should_request_headers(
            local,
            "bb",
            remote,
            Some("aa")
        ));
        // An older peer omits work. A different tip, including a shorter one,
        // still starts a header request.
        assert!(super::should_request_headers(local, "bb", remote, None));
        assert!(!super::should_request_headers(local, "bb", local, None));
    }

    #[test]
    fn a_ban_covers_the_subnet_and_outbound_slots_stay_free() {
        let ip: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(super::ban_key(ip).as_deref(), Some("203.0.113.0/24"));
        assert_eq!(super::outbound_reserve(16), 4);
        assert_eq!(super::outbound_reserve(1), 1);
        assert!(super::needs_dns("/dns4/iriguchi.proxy.rlwy.net/tcp/29867"));
        assert!(!super::needs_dns("/ip4/1.1.1.1/tcp/18620"));
    }
}

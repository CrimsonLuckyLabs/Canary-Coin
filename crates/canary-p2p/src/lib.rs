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
//! A peer more than one block ahead is asked for headers before bodies.
//! Consensus still checks every block. BLAKE3 is only a frame checksum.

use canary_primitives::blake3_32;
use futures::StreamExt;
use libp2p::gossipsub::{self, IdentTopic, MessageAuthenticity};
use libp2p::multiaddr::Protocol;
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{noise, ping, tcp, yamux, Multiaddr, PeerId, StreamProtocol, SwarmBuilder};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// Default peer cap for a desktop or home node.
pub const DEFAULT_MAX_PEERS: usize = 16;
/// Default inbound connections allowed from one remote IP.
pub const DEFAULT_MAX_PEERS_PER_IP: usize = 8;
const MAX_PEERS_CAP: usize = 1024;
/// Same ceiling as `MAX_PEERS_CAP`. A Railway TCP proxy hides client source
/// IPs, so a public seed has to allow one address to fill every peer slot.
const MAX_PER_IP_CAP: usize = 1024;
const MAX_PER_SEC: u32 = 40;
const BAN_AT: i32 = -100;
/// Status poll while the node is synced and idle.
pub const STATUS_IDLE: Duration = Duration::from_secs(5);
/// Status and catch-up work while syncing or after a block announcement.
pub const STATUS_BUSY: Duration = Duration::from_millis(400);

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
/// `inbound_connected` is the inbound count after the new connection.
/// `inbound_from_ip` is the inbound count from that IP after the new connection.
/// Inbound peers cannot take the slots reserved for outbound dials.
pub fn connection_allowed(
    connected: usize,
    inbound_connected: usize,
    max_peers: usize,
    inbound: bool,
    inbound_from_ip: usize,
    max_per_ip: usize,
) -> bool {
    if connected > max_peers {
        return false;
    }
    if inbound {
        let inbound_cap =
            max_peers.saturating_sub(RESERVED_OUTBOUND.min(max_peers.saturating_sub(1)));
        if inbound_connected > inbound_cap.max(1) {
            return false;
        }
        if inbound_from_ip > max_per_ip {
            return false;
        }
    }
    true
}

/// True when this node should ask `remote` for headers.
///
/// When the peer sends cumulative work, the decision follows that work, then
/// the tip hash. An older peer that omits work still syncs by height, which
/// keeps the previous handshake working. A taller peer with less work does
/// not pull this node off a shorter, heavier chain.
pub fn peer_is_ahead(
    local_height: u64,
    local_tip: [u8; 32],
    local_work: &str,
    remote_height: u64,
    remote_tip: [u8; 32],
    remote_work: Option<&str>,
) -> bool {
    if let Some(remote_work) = remote_work.and_then(normalized_work) {
        let local = normalized_work(local_work).unwrap_or_else(|| "0".to_string());
        return match cmp_work(&remote_work, &local) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Equal => remote_tip != local_tip,
            std::cmp::Ordering::Less => false,
        };
    }
    remote_height > local_height || (remote_height == local_height && remote_tip != local_tip)
}

fn normalized_work(work: &str) -> Option<String> {
    let work = work.trim();
    if work.is_empty() || !work.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(work.to_ascii_lowercase())
}

fn cmp_work(left: &str, right: &str) -> std::cmp::Ordering {
    let left = left.trim_start_matches('0');
    let right = right.trim_start_matches('0');
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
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

/// Distinct subnets that must report the same external address before it is advertised.
const EXTERNAL_VOTES: usize = 3;
/// Outbound slots kept free so inbound peers cannot fill every connection.
const RESERVED_OUTBOUND: usize = 4;
const BAN_TTL: Duration = Duration::from_secs(60 * 60);
const MAX_NET_BANS: usize = 4_096;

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
    /// Cumulative tip work as lowercase hex.
    pub work: String,
}

pub struct Hooks {
    pub on_block: Arc<dyn Fn(Vec<u8>) -> BlockTake + Send + Sync>,
    /// `false` when the body is not a transaction this node will relay.
    pub on_tx: Arc<dyn Fn(Vec<u8>) -> bool + Send + Sync>,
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
    best_peer_ahead: Arc<AtomicBool>,
    limits: PeerLimits,
) -> Result<Net, String> {
    let keypair = load_or_create_keypair(identity_path)?;
    let listen_on = listen_on.to_string();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let peers_thread = peers.clone();
    let banned_thread = banned.clone();
    let best_thread = best_peer_height.clone();
    let ahead_thread = best_peer_ahead.clone();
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
        }),
        Ok(Err(err)) => Err(err),
        Err(_) => Err("p2p listen timed out".into()),
    }
}

struct PeerBook {
    heights: HashMap<PeerId, u64>,
    work: HashMap<PeerId, Option<String>>,
    tips: HashMap<PeerId, [u8; 32]>,
    score: HashMap<PeerId, i32>,
    banned: HashSet<PeerId>,
    ips: HashMap<PeerId, IpAddr>,
    banned_nets: HashMap<IpAddr, Instant>,
    rate: HashMap<PeerId, (Instant, u32)>,
    banned_count: Arc<AtomicU64>,
}

impl PeerBook {
    fn note(&mut self, peer: PeerId) -> bool {
        self.expire_bans();
        if self.banned.contains(&peer) {
            return false;
        }
        if let Some(ip) = self.ips.get(&peer) {
            if self.net_banned(*ip) {
                return false;
            }
        }
        let now = Instant::now();
        let entry = self.rate.entry(peer).or_insert((now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(1) {
            *entry = (now, 1);
            return true;
        }
        entry.1 += 1;
        entry.1 <= MAX_PER_SEC
    }

    fn punish(&mut self, peer: PeerId, by: i32) {
        let score = self.score.entry(peer).or_insert(0);
        *score -= by;
        if *score <= BAN_AT {
            self.ban_peer(peer);
        }
    }

    fn ban_peer(&mut self, peer: PeerId) {
        if self.banned.insert(peer) {
            self.banned_count.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(ip) = self.ips.get(&peer).copied() {
            self.ban_net(ip);
        }
    }

    fn remember_ip(&mut self, peer: PeerId, ip: Option<IpAddr>) {
        if let Some(ip) = ip {
            self.ips.insert(peer, ip);
        }
    }

    fn peer_blocked(&mut self, peer: PeerId, ip: Option<IpAddr>) -> bool {
        self.expire_bans();
        if self.banned.contains(&peer) {
            return true;
        }
        ip.map(|ip| self.net_banned(ip)).unwrap_or(false)
    }

    fn ban_net(&mut self, ip: IpAddr) {
        self.expire_bans();
        if self.banned_nets.len() >= MAX_NET_BANS {
            if let Some(oldest) = self
                .banned_nets
                .iter()
                .min_by_key(|(_, at)| *at)
                .map(|(ip, _)| *ip)
            {
                self.banned_nets.remove(&oldest);
            }
        }
        self.banned_nets.insert(subnet_key(ip), Instant::now());
        self.banned_nets.insert(ip, Instant::now());
    }

    fn net_banned(&self, ip: IpAddr) -> bool {
        self.banned_nets.contains_key(&ip) || self.banned_nets.contains_key(&subnet_key(ip))
    }

    fn expire_bans(&mut self) {
        let now = Instant::now();
        self.banned_nets
            .retain(|_, at| now.duration_since(*at) < BAN_TTL);
    }
}

fn subnet_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            IpAddr::V4(Ipv4Addr::new(o[0], o[1], o[2], 0))
        }
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            for byte in o.iter_mut().skip(8) {
                *byte = 0;
            }
            IpAddr::V6(Ipv6Addr::from(o))
        }
    }
}

fn refresh_best_peer_height(book: &PeerBook, best: &AtomicU64) {
    let height = book.heights.values().copied().max().unwrap_or(0);
    best.store(height, Ordering::Relaxed);
}

fn refresh_best_peer_ahead(book: &PeerBook, local: &Tip, ahead: &AtomicBool) {
    let any = book.heights.iter().any(|(peer, height)| {
        let tip = book.tips.get(peer).copied().unwrap_or([0; 32]);
        let work = book.work.get(peer).and_then(|item| item.as_deref());
        peer_is_ahead(local.height, local.hash, &local.work, *height, tip, work)
    });
    ahead.store(any, Ordering::Relaxed);
}

async fn run(
    hooks: Hooks,
    mut cmd_rx: mpsc::UnboundedReceiver<Cmd>,
    peers: Arc<Mutex<Vec<String>>>,
    banned_count: Arc<AtomicU64>,
    best_peer_height: Arc<AtomicU64>,
    best_peer_ahead: Arc<AtomicBool>,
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
        banned: HashSet::new(),
        ips: HashMap::new(),
        banned_nets: HashMap::new(),
        rate: HashMap::new(),
        banned_count,
    };
    let mut announced = false;
    let mut self_listen: Option<String> = None;
    let mut known: Vec<String> = Vec::new();
    let mut candidates: Vec<String> = Vec::new();
    let mut hints: Vec<DialHint> = Vec::new();
    let mut links: HashMap<PeerId, Link> = HashMap::new();
    let mut learned_external: Option<String> = None;
    let mut external_reports: HashMap<String, HashSet<IpAddr>> = HashMap::new();
    let mut stable_listen = false;
    let mut header_wait: HashMap<PeerId, HeaderAsk> = HashMap::new();
    let mut block_cursor: HashMap<PeerId, BlockAsk> = HashMap::new();
    let mut next_peers = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut next_status = tokio::time::Instant::now() + STATUS_BUSY;
    let mut last_status = Instant::now()
        .checked_sub(STATUS_IDLE)
        .unwrap_or_else(Instant::now);
    let mut urgent_sync = true;
    loop {
        tokio::select! {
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
                        let inbound_connected =
                            links.values().filter(|link| !link.outgoing).count() + usize::from(inbound);
                        if book.peer_blocked(peer_id, remote_ip)
                            || !connection_allowed(
                                swarm.connected_peers().count(),
                                inbound_connected,
                                limits.max_peers,
                                inbound,
                                inbound_from_ip,
                                limits.max_per_ip,
                            )
                        {
                            let _ = swarm.disconnect_peer_id(peer_id);
                        } else {
                            book.remember_ip(peer_id, remote_ip);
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
                        book.ips.remove(&peer_id);
                        refresh_best_peer_height(&book, &best_peer_height);
                        refresh_best_peer_ahead(&book, &(hooks.tip)(), &best_peer_ahead);
                        header_wait.remove(&peer_id);
                        block_cursor.remove(&peer_id);
                        links.remove(&peer_id);
                    }
                    SwarmEvent::Behaviour(NetBehaviourEvent::Proto(request_response::Event::Message { peer, message, .. })) => {
                        if !book.note(peer) {
                            book.punish(peer, 20);
                            let _ = swarm.disconnect_peer_id(peer);
                            continue;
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
                                let (resp, bad) = answer(&hooks, request, seen, reach);
                                let _ = swarm.behaviour_mut().proto.send_response(channel, resp);
                                if bad {
                                    book.punish(peer, 100);
                                    let _ = swarm.disconnect_peer_id(peer);
                                }
                            }
                            request_response::Message::Response { response, .. } => {
                                if !handle_response(
                                    &hooks,
                                    &mut swarm,
                                    &mut book,
                                    &best_peer_height,
                                    &best_peer_ahead,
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
                                )
                                .await
                                {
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
                            book.punish(propagation_source, 20);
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
                            )
                            .await;
                        } else {
                            on_gossip(&hooks, &mut swarm, &message.data);
                            if message.data.first() == Some(&b'B') {
                                urgent_sync = true;
                                next_status = tokio::time::Instant::now();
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
                        note_dial(&mut hints, &text).await;
                        dial_text(&mut swarm, &text).await;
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
                redial(&mut swarm, &known, &candidates, &hints, limits.max_peers).await;
            }
            _ = tokio::time::sleep_until(next_status) => {
                if hooks.stop.load(Ordering::Relaxed) {
                    break;
                }
                let local = (hooks.tip)();
                refresh_best_peer_ahead(&book, &local, &best_peer_ahead);
                let catching_up = !block_cursor.is_empty()
                    || !header_wait.is_empty()
                    || best_peer_ahead.load(Ordering::Relaxed);
                let interval = status_poll_interval(catching_up, urgent_sync);
                let poll_status = urgent_sync || last_status.elapsed() >= interval;
                let peers_now: Vec<PeerId> = swarm.connected_peers().copied().collect();
                for peer in peers_now {
                    if book.banned.contains(&peer) {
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
                    let remote_tip = book.tips.get(&peer).copied().unwrap_or([0; 32]);
                    let remote_work = book.work.get(&peer).and_then(|item| item.as_deref());
                    if peer_is_ahead(
                        local.height,
                        local.hash,
                        &local.work,
                        remote,
                        remote_tip,
                        remote_work,
                    ) {
                        let from = local.height.saturating_sub(31).max(1);
                        request_headers(&mut swarm, &mut header_wait, peer, from);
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

async fn note_dial(hints: &mut Vec<DialHint>, text: &str) {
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
    hints.push(DialHint {
        original: text.to_string(),
        expanded: expand_for_dial(text).await,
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

/// Record one observation. The learned address changes only when enough
/// distinct subnets currently agree on it.
fn note_seen(
    reports: &mut HashMap<String, HashSet<IpAddr>>,
    learned: &mut Option<String>,
    voter: IpAddr,
    addr: &str,
) {
    let voter = subnet_key(voter);
    reports.retain(|have, voters| {
        if have == addr {
            true
        } else {
            voters.remove(&voter);
            !voters.is_empty()
        }
    });
    let voters = reports.entry(addr.to_string()).or_default();
    voters.insert(voter);
    if voters.len() >= EXTERNAL_VOTES {
        *learned = Some(addr.to_string());
    }
}

/// The address one peer observed. An outgoing connection's port is the
/// ephemeral source port, so the listen port is kept. An incoming connection
/// reached a real listen port, so both the address and the port are kept.
/// Private addresses are not returned. One observation is not enough to
/// advertise; `note_seen` waits for a second peer to report the same address.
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
        Host::Dns(name) => {
            // A reported DNS name would send this node through the resolver
            // on a peer's say-so. Only a numeric address is learned.
            let _ = name;
            let _ = outgoing;
            return None;
        }
    };
    let shared = shareable_peer(&built)?;
    if peer_in_addr(&shared) != Some(*peer) {
        return None;
    }
    Some(shared)
}

enum Host {
    Ip(IpAddr),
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

async fn hear_addrs(
    swarm: &mut libp2p::Swarm<NetBehaviour>,
    known: &[String],
    candidates: &mut Vec<String>,
    hints: &mut Vec<DialHint>,
    addrs: Vec<String>,
    max_peers: usize,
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
        note_dial(hints, &addr).await;
        dial_text(swarm, &addr).await;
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

async fn redial(
    swarm: &mut libp2p::Swarm<NetBehaviour>,
    known: &[String],
    candidates: &[String],
    hints: &[DialHint],
    max_peers: usize,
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
        dial_text(swarm, addr).await;
        started += 1;
    }
    for hint in hints {
        if started == 2 || connected.len() + started >= max_peers {
            break;
        }
        dial_text(swarm, &hint.original).await;
        started += 1;
    }
}

async fn dial_text(swarm: &mut libp2p::Swarm<NetBehaviour>, text: &str) {
    for addr in expand_for_dial(text).await {
        if let Ok(multi) = addr.parse::<Multiaddr>() {
            let _ = swarm.dial(multi);
        }
    }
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

async fn expand_for_dial(text: &str) -> Vec<String> {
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
    let Ok(found) = tokio::net::lookup_host((host.as_str(), port)).await else {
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
            (
                Resp::Status {
                    network: tip.network,
                    genesis: tip.genesis,
                    tip: tip.hash,
                    height: tip.height,
                    seen,
                    reach,
                    work: Some(tip.work),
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
            if body.len() > 4 * 1024 * 1024 || blake3_32(&body) != checksum {
                return (Resp::Ack, true);
            }
            let bad = matches!((hooks.on_block)(body), BlockTake::Rejected);
            (Resp::Ack, bad)
        }
        Req::Tx { checksum, body } => {
            if body.len() > 100_000 || blake3_32(&body) != checksum {
                return (Resp::Ack, true);
            }
            let ok = (hooks.on_tx)(body);
            (Resp::Ack, !ok)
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

async fn handle_response(
    hooks: &Hooks,
    swarm: &mut libp2p::Swarm<NetBehaviour>,
    book: &mut PeerBook,
    best_peer_height: &AtomicU64,
    best_peer_ahead: &AtomicBool,
    header_wait: &mut HashMap<PeerId, HeaderAsk>,
    block_cursor: &mut HashMap<PeerId, BlockAsk>,
    known: &mut Vec<String>,
    candidates: &mut Vec<String>,
    links: &HashMap<PeerId, Link>,
    hints: &mut Vec<DialHint>,
    learned: &mut Option<String>,
    reports: &mut HashMap<String, HashSet<IpAddr>>,
    stable: bool,
    listen: Option<&str>,
    peer: PeerId,
    response: Resp,
    max_peers: usize,
) -> bool {
    let local = (hooks.tip)();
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
                book.punish(peer, 100);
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
                            if let Some(ip) = listen_ip(&link.remote) {
                                note_seen(reports, learned, ip, &addr);
                            }
                        }
                    }
                }
            }
            if let Some(addr) = reach
                .as_deref()
                .and_then(|addr| unproven_claim(addr, &peer))
            {
                hear_addrs(swarm, known, candidates, hints, vec![addr], max_peers).await;
            }
            book.heights.insert(peer, height);
            book.tips.insert(peer, tip);
            book.work.insert(peer, work.clone());
            refresh_best_peer_height(book, best_peer_height);
            refresh_best_peer_ahead(book, &local, best_peer_ahead);
            if peer_is_ahead(
                local.height,
                local.hash,
                &local.work,
                height,
                tip,
                work.as_deref(),
            ) {
                let from = if height > local.height && tip == local.hash {
                    local.height + 1
                } else {
                    local.height.saturating_sub(31).max(1)
                };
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
                    book.punish(peer, 100);
                    return false;
                }
                HeaderPlan::Earlier => {
                    if asked <= 1 {
                        book.punish(peer, 100);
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
        Resp::Block { checksum, body } => {
            let take = if body.len() <= 4 * 1024 * 1024 && blake3_32(&body) == checksum {
                (hooks.on_block)(body)
            } else {
                BlockTake::Rejected
            };
            match take {
                BlockTake::Saved => {
                    if let Some(ask) = block_cursor.get(&peer).copied() {
                        let next = ask.height.saturating_add(1);
                        let remote = book.heights.get(&peer).copied().unwrap_or(0);
                        if remote >= next {
                            request_block(swarm, block_cursor, peer, next);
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
                        request_headers(swarm, header_wait, peer, height.saturating_sub(32).max(1));
                    }
                }
                BlockTake::Rejected => {
                    book.punish(peer, 100);
                    return false;
                }
            }
            true
        }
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
    fn a_learned_address_needs_three_subnets() {
        let dir = std::env::temp_dir().join(format!("canary-p2p-votes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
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
        let a: std::net::IpAddr = "203.0.113.10".parse().unwrap();
        let same: std::net::IpAddr = "203.0.113.11".parse().unwrap();
        let b: std::net::IpAddr = "198.51.100.4".parse().unwrap();
        let c: std::net::IpAddr = "192.0.2.8".parse().unwrap();
        super::note_seen(&mut reports, &mut learned, a, &seen);
        assert!(learned.is_none());
        super::note_seen(&mut reports, &mut learned, same, &seen);
        assert!(learned.is_none(), "two peers in one /24 are one vote");
        super::note_seen(&mut reports, &mut learned, b, &other);
        assert!(learned.is_none());
        super::note_seen(&mut reports, &mut learned, b, &seen);
        assert!(learned.is_none());
        super::note_seen(&mut reports, &mut learned, c, &seen);
        assert_eq!(learned.as_deref(), Some(seen.as_str()));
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
        assert!(super::connection_allowed(16, 0, 16, false, 0, 8));
        assert!(!super::connection_allowed(17, 0, 16, false, 0, 8));
        assert!(super::connection_allowed(128, 1, 128, true, 1, 8));
        assert!(!super::connection_allowed(129, 1, 128, true, 1, 8));
    }

    #[test]
    fn one_ip_cannot_take_every_inbound_slot() {
        assert!(super::connection_allowed(8, 8, 16, true, 8, 8));
        assert!(!super::connection_allowed(9, 9, 16, true, 9, 8));
        // Outbound dials are not counted against the per-IP inbound cap.
        assert!(super::connection_allowed(9, 8, 16, false, 9, 8));
        assert!(!super::connection_allowed(4, 4, 16, true, 5, 4));
    }

    #[test]
    fn inbound_peers_cannot_take_the_reserved_outbound_slots() {
        // 16 slots, 4 reserved: the 13th inbound connection is refused.
        assert!(super::connection_allowed(12, 12, 16, true, 1, 8));
        assert!(!super::connection_allowed(13, 13, 16, true, 1, 8));
        assert!(super::connection_allowed(13, 12, 16, false, 0, 8));
    }

    #[test]
    fn sync_follows_work_and_falls_back_to_height() {
        let local_tip = [1u8; 32];
        let remote_tip = [2u8; 32];
        assert!(super::peer_is_ahead(
            10,
            local_tip,
            "aa",
            9,
            remote_tip,
            Some("bb")
        ));
        assert!(!super::peer_is_ahead(
            10,
            local_tip,
            "bb",
            40,
            remote_tip,
            Some("aa")
        ));
        assert!(super::peer_is_ahead(
            10, local_tip, "aa", 11, remote_tip, None
        ));
        assert!(!super::peer_is_ahead(
            10,
            local_tip,
            "aa",
            10,
            local_tip,
            Some("aa")
        ));
    }

    #[test]
    fn a_banned_subnet_blocks_a_rotated_peer_id() {
        let mut book = super::PeerBook {
            heights: std::collections::HashMap::new(),
            work: std::collections::HashMap::new(),
            tips: std::collections::HashMap::new(),
            score: std::collections::HashMap::new(),
            banned: std::collections::HashSet::new(),
            ips: std::collections::HashMap::new(),
            banned_nets: std::collections::HashMap::new(),
            rate: std::collections::HashMap::new(),
            banned_count: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };
        let first = libp2p::PeerId::random();
        let second = libp2p::PeerId::random();
        let ip: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        let same_subnet: std::net::IpAddr = "203.0.113.40".parse().unwrap();
        book.remember_ip(first, Some(ip));
        book.punish(first, 100);
        assert!(book.peer_blocked(second, Some(same_subnet)));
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
}

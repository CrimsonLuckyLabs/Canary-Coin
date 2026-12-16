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
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const MAX_PEERS: usize = 16;
const MAX_PER_SEC: u32 = 40;
const BAN_AT: i32 = -100;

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
}

pub struct Hooks {
    pub on_block: Arc<dyn Fn(Vec<u8>) -> BlockTake + Send + Sync>,
    pub on_tx: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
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
}

/// Load the libp2p key at `path`, or create it on the first start.
/// A later start reads the same file, so the peer id does not change.
/// A file that is not a key is left in place and returned as an error.
pub fn load_or_create_keypair(path: &Path) -> Result<libp2p::identity::Keypair, String> {
    if path.exists() {
        let bytes = std::fs::read(path)
            .map_err(|e| format!("p2p identity {}: {e}", path.display()))?;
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
) -> Result<Net, String> {
    let keypair = load_or_create_keypair(identity_path)?;
    let listen_on = listen_on.to_string();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let peers_thread = peers.clone();
    let banned_thread = banned.clone();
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
            ready_tx,
            &listen_on,
            keypair,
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
        }),
        Ok(Err(err)) => Err(err),
        Err(_) => Err("p2p listen timed out".into()),
    }
}

struct PeerBook {
    heights: HashMap<PeerId, u64>,
    score: HashMap<PeerId, i32>,
    banned: HashSet<PeerId>,
    rate: HashMap<PeerId, (Instant, u32)>,
    banned_count: Arc<AtomicU64>,
}

impl PeerBook {
    fn note(&mut self, peer: PeerId) -> bool {
        if self.banned.contains(&peer) {
            return false;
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
            self.banned.insert(peer);
            self.banned_count.fetch_add(1, Ordering::Relaxed);
        }
    }
}

async fn run(
    hooks: Hooks,
    mut cmd_rx: mpsc::UnboundedReceiver<Cmd>,
    peers: Arc<Mutex<Vec<String>>>,
    banned_count: Arc<AtomicU64>,
    ready: std::sync::mpsc::Sender<Result<String, String>>,
    listen_on: &str,
    keypair: libp2p::identity::Keypair,
) -> Result<(), String> {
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
        score: HashMap::new(),
        banned: HashSet::new(),
        rate: HashMap::new(),
        banned_count,
    };
    let mut announced = false;
    let mut self_listen: Option<String> = None;
    let mut known: Vec<String> = Vec::new();
    let mut header_wait: HashMap<PeerId, HeaderAsk> = HashMap::new();
    let mut block_cursor: HashMap<PeerId, BlockAsk> = HashMap::new();
    let mut next_peers = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        tokio::select! {
            event = swarm.select_next_some() => {
                match event {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        let mut full = address;
                        full.push(Protocol::P2p(*swarm.local_peer_id()));
                        self_listen = Some(full.to_string());
                        if !announced {
                            let _ = ready.send(Ok(full.to_string()));
                            announced = true;
                        }
                    }
                    SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                        if book.banned.contains(&peer_id) || swarm.connected_peers().count() > MAX_PEERS {
                            let _ = swarm.disconnect_peer_id(peer_id);
                        } else {
                            remember(&peers, peer_id, true);
                            if endpoint.is_dialer() {
                                let mut addr = endpoint.get_remote_address().clone();
                                if !addr.iter().any(|proto| matches!(proto, Protocol::P2p(_))) {
                                    addr.push(Protocol::P2p(peer_id));
                                }
                                learn(&mut swarm, &hooks, &mut known, vec![addr.to_string()], false);
                            }
                            swarm.behaviour_mut().proto.send_request(&peer_id, Req::Status);
                        }
                    }
                    SwarmEvent::ConnectionClosed { peer_id, .. } => {
                        remember(&peers, peer_id, false);
                        book.heights.remove(&peer_id);
                        header_wait.remove(&peer_id);
                        block_cursor.remove(&peer_id);
                    }
                    SwarmEvent::Behaviour(NetBehaviourEvent::Proto(request_response::Event::Message { peer, message, .. })) => {
                        if !book.note(peer) {
                            book.punish(peer, 20);
                            let _ = swarm.disconnect_peer_id(peer);
                            continue;
                        }
                        match message {
                            request_response::Message::Request { request, channel, .. } => {
                                let resp = answer(&hooks, request);
                                let _ = swarm.behaviour_mut().proto.send_response(channel, resp);
                            }
                            request_response::Message::Response { response, .. } => {
                                if !handle_response(
                                    &hooks,
                                    &mut swarm,
                                    &mut book,
                                    &mut header_wait,
                                    &mut block_cursor,
                                    peer,
                                    response,
                                ) {
                                    let _ = swarm.disconnect_peer_id(peer);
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
                            learn(&mut swarm, &hooks, &mut known, addrs, true);
                        } else {
                            on_gossip(&hooks, &mut swarm, &message.data);
                        }
                    }
                    _ => {}
                }
            }
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { break };
                match cmd {
                    Cmd::Dial(text) => {
                        if swarm.connected_peers().count() >= MAX_PEERS {
                            continue;
                        }
                        if let Ok(addr) = text.parse::<Multiaddr>() {
                            learn(&mut swarm, &hooks, &mut known, vec![text], false);
                            let _ = swarm.dial(addr);
                        }
                    }
                    Cmd::AnnounceBlock(body) => {
                        if let Some(hash) = announce_id(&body) {
                            let mut data = vec![b'B'];
                            data.extend_from_slice(&hash);
                            let _ = swarm.behaviour_mut().gossip.publish(blocks_topic.clone(), data);
                        }
                        push_all(&mut swarm, true, body);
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
                publish_peers(&mut swarm, &peers_topic, self_listen.as_deref(), &known);
                redial(&mut swarm, &known);
            }
            _ = tokio::time::sleep(Duration::from_millis(400)) => {
                if hooks.stop.load(Ordering::Relaxed) {
                    break;
                }
                let local = (hooks.tip)();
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
                    if remote > local.height {
                        let from = local.height.saturating_sub(31).max(1);
                        request_headers(&mut swarm, &mut header_wait, peer, from);
                    } else {
                        swarm.behaviour_mut().proto.send_request(&peer, Req::Status);
                    }
                }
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

fn learn(
    swarm: &mut libp2p::Swarm<NetBehaviour>,
    hooks: &Hooks,
    known: &mut Vec<String>,
    addrs: Vec<String>,
    dial: bool,
) {
    let local = *swarm.local_peer_id();
    let mut fresh = Vec::new();
    for addr in addrs {
        let Some(addr) = acceptable_peer(&addr) else {
            continue;
        };
        if peer_in_addr(&addr) == Some(local) {
            continue;
        }
        if known.iter().any(|have| have == &addr) {
            continue;
        }
        known.push(addr.clone());
        fresh.push(addr);
    }
    if known.len() > 64 {
        let drop_n = known.len() - 64;
        known.drain(0..drop_n);
    }
    if !fresh.is_empty() {
        (hooks.on_addrs)(&fresh);
    }
    if !dial {
        return;
    }
    let room = MAX_PEERS.saturating_sub(swarm.connected_peers().count());
    for addr in fresh.into_iter().take(room.min(2)) {
        if let Ok(multi) = addr.parse::<Multiaddr>() {
            let _ = swarm.dial(multi);
        }
    }
}

fn publish_peers(
    swarm: &mut libp2p::Swarm<NetBehaviour>,
    topic: &IdentTopic,
    listen: Option<&str>,
    known: &[String],
) {
    let mut addrs = Vec::new();
    if let Some(listen) = listen {
        addrs.extend(advertise_self(listen));
    }
    for addr in known.iter().take(8) {
        if !addrs.contains(addr) {
            addrs.push(addr.clone());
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

fn redial(swarm: &mut libp2p::Swarm<NetBehaviour>, known: &[String]) {
    let connected: HashSet<PeerId> = swarm.connected_peers().copied().collect();
    if connected.len() >= MAX_PEERS {
        return;
    }
    let local = *swarm.local_peer_id();
    let mut started = 0;
    for addr in known {
        if started == 2 || connected.len() + started >= MAX_PEERS {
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
        if let Ok(multi) = addr.parse::<Multiaddr>() {
            if swarm.dial(multi).is_ok() {
                started += 1;
            }
        }
    }
}

fn advertise_self(listen: &str) -> Vec<String> {
    if listen.contains("/ip4/127.0.0.1") || listen.contains("/ip6/::1") {
        return Vec::new();
    }
    let Ok(addr) = listen.parse::<Multiaddr>() else {
        return Vec::new();
    };
    let port = addr.iter().find_map(|proto| match proto {
        Protocol::Tcp(port) => Some(port),
        _ => None,
    });
    let Some(port) = port else {
        return Vec::new();
    };
    let Some(ip) = routable_ip() else {
        return Vec::new();
    };
    let mut out = Multiaddr::empty();
    match ip {
        std::net::IpAddr::V4(ip) => out.push(Protocol::Ip4(ip)),
        std::net::IpAddr::V6(ip) => out.push(Protocol::Ip6(ip)),
    }
    out.push(Protocol::Tcp(port));
    if let Some(Protocol::P2p(id)) = addr.iter().find(|proto| matches!(proto, Protocol::P2p(_))) {
        out.push(Protocol::P2p(id));
    }
    acceptable_peer(&out.to_string()).into_iter().collect()
}

fn routable_ip() -> Option<std::net::IpAddr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("1.1.1.1:80").ok()?;
    match socket.local_addr().ok()?.ip() {
        ip if ip.is_loopback() || ip.is_unspecified() => None,
        ip => Some(ip),
    }
}

/// Peer addresses from a `canary-peers` announcement. Loopback, the wallet
/// RPC port, and the explorer port are dropped.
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
        if let Some(addr) = acceptable_peer(line) {
            out.push(addr);
        }
    }
    out
}

fn acceptable_peer(text: &str) -> Option<String> {
    let text = text.trim();
    if text.is_empty() || text.contains("/tcp/18621") || text.contains("/tcp/18622") {
        return None;
    }
    let addr: Multiaddr = text.parse().ok()?;
    let mut saw_ip = false;
    let mut saw_tcp = false;
    let mut saw_peer = false;
    for proto in addr.iter() {
        match proto {
            Protocol::Ip4(ip) => {
                if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                    return None;
                }
                saw_ip = true;
            }
            Protocol::Ip6(ip) => {
                if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                    return None;
                }
                saw_ip = true;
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
    if saw_ip && saw_tcp && saw_peer {
        Some(addr.to_string())
    } else {
        None
    }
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

fn answer(hooks: &Hooks, request: Req) -> Resp {
    match request {
        Req::Status => {
            let tip = (hooks.tip)();
            Resp::Status {
                network: tip.network,
                genesis: tip.genesis,
                tip: tip.hash,
                height: tip.height,
            }
        }
        Req::GetBlock { height } => match (hooks.block_at)(height) {
            Some(body) => Resp::Block {
                checksum: blake3_32(&body),
                body,
            },
            None => Resp::Missing,
        },
        Req::GetHeaders { from, count } => {
            let count = count.min(32);
            Resp::Headers {
                items: (hooks.headers_at)(from, count),
            }
        }
        Req::Block { checksum, body } => {
            if body.len() <= 4 * 1024 * 1024 && blake3_32(&body) == checksum {
                let _ = (hooks.on_block)(body);
            }
            Resp::Ack
        }
        Req::Tx { checksum, body } => {
            if body.len() <= 100_000 && blake3_32(&body) == checksum {
                (hooks.on_tx)(body);
            }
            Resp::Ack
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
    header_wait: &mut HashMap<PeerId, HeaderAsk>,
    block_cursor: &mut HashMap<PeerId, BlockAsk>,
    peer: PeerId,
    response: Resp,
) -> bool {
    let local = (hooks.tip)();
    match response {
        Resp::Status {
            network,
            genesis,
            tip,
            height,
        } => {
            if network != local.network || genesis != local.genesis {
                book.punish(peer, 100);
                return false;
            }
            book.heights.insert(peer, height);
            let different = tip != local.hash;
            if height > local.height || (height == local.height && different) {
                let from = if height > local.height && !different {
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
        let good = format!("/ip4/10.0.0.8/tcp/18620/p2p/{id}");
        let body = format!(
            "v1\n/ip4/127.0.0.1/tcp/18620/p2p/{id}\n/ip4/10.0.0.8/tcp/18621/p2p/{id}\n/ip4/10.0.0.8/tcp/18622/p2p/{id}\n{good}\n"
        );
        let got = super::parse_peer_announcement(body.as_bytes());
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].contains("/ip4/10.0.0.8/tcp/18620"));
        assert!(super::parse_peer_announcement(b"nope").is_empty());
        std::fs::write(&path, b"not-a-key").unwrap();
        let broken = load_or_create_keypair(&path);
        assert!(broken.is_err(), "a bad identity file must not be replaced");
        assert_eq!(std::fs::read(&path).unwrap(), b"not-a-key");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#![allow(unreachable_code)]
//! Compact sync for a handful of peers.
//!
//! Frames carry a BLAKE3 checksum so a torn buffer is dropped before it is
//! decoded. Consensus does not use BLAKE3: the node re-checks the block with
//! SHA3-256, the Merkle root, and the lattice proof. Gossipsub fanout is not
//! built; every connected peer is a direct request. That is enough for the
//! three-node devnet and is the wrong shape for a public network.

use canary_primitives::blake3_32;
use futures::StreamExt;
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{noise, ping, tcp, yamux, Multiaddr, PeerId, StreamProtocol, SwarmBuilder};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

#[derive(Clone, Debug, Serialize, Deserialize)]
enum Req {
    Status,
    Block { checksum: [u8; 32], body: Vec<u8> },
    Tx { checksum: [u8; 32], body: Vec<u8> },
    GetBlock { height: u64 },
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
}

// The swarm derive emits an unreachable branch for a behaviour event this
// build does not produce. The three-node devnet still exchanges blocks.
#[allow(unreachable_code)]
#[derive(NetworkBehaviour)]
struct NetBehaviour {
    ping: ping::Behaviour,
    proto: request_response::cbor::Behaviour<Req, Resp>,
}

#[derive(Clone, Debug)]
pub struct Tip {
    pub network: u32,
    pub genesis: [u8; 32],
    pub hash: [u8; 32],
    pub height: u64,
}

pub struct Hooks {
    pub on_block: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
    pub on_tx: Arc<dyn Fn(Vec<u8>) + Send + Sync>,
    pub tip: Arc<dyn Fn() -> Tip + Send + Sync>,
    pub block_at: Arc<dyn Fn(u64) -> Option<Vec<u8>> + Send + Sync>,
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
}

pub fn spawn(hooks: Hooks, peers: Arc<Mutex<Vec<String>>>) -> Result<Net, String> {
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let peers_thread = peers.clone();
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
        if let Err(err) = rt.block_on(run(hooks, cmd_rx, peers_thread, ready_tx)) {
            let _ = ready_err.send(Err(err));
        }
    });
    match ready_rx.recv_timeout(Duration::from_secs(15)) {
        Ok(Ok(listen)) => Ok(Net {
            cmd: cmd_tx,
            listen,
            peers,
        }),
        Ok(Err(err)) => Err(err),
        Err(_) => Err("p2p listen timed out".into()),
    }
}

async fn run(
    hooks: Hooks,
    mut cmd_rx: mpsc::UnboundedReceiver<Cmd>,
    peers: Arc<Mutex<Vec<String>>>,
    ready: std::sync::mpsc::Sender<Result<String, String>>,
) -> Result<(), String> {
    let codec = request_response::cbor::codec::Codec::<Req, Resp>::default()
        .set_request_size_maximum(8 * 1024 * 1024)
        .set_response_size_maximum(8 * 1024 * 1024);
    let proto = request_response::Behaviour::with_codec(
        codec,
        [(
            StreamProtocol::new("/canary/sync/1.0.0"),
            ProtocolSupport::Full,
        )],
        request_response::Config::default().with_request_timeout(Duration::from_secs(30)),
    );
    let mut swarm = SwarmBuilder::with_new_identity()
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
        })
        .unwrap()
        .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(60 * 60)))
        .build();
    swarm
        .listen_on(
            "/ip4/127.0.0.1/tcp/0"
                .parse()
                .map_err(|e: libp2p::multiaddr::Error| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;

    let mut announced = false;
    let mut heights: HashMap<PeerId, u64> = HashMap::new();
    loop {
        tokio::select! {
            event = swarm.select_next_some() => {
                match event {
                    SwarmEvent::NewListenAddr { address, .. } => {
                        if !announced {
                            let mut full = address;
                            full.push(libp2p::multiaddr::Protocol::P2p(*swarm.local_peer_id()));
                            let _ = ready.send(Ok(full.to_string()));
                            announced = true;
                        }
                    }
                    SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                        remember(&peers, peer_id, true);
                        swarm.behaviour_mut().proto.send_request(&peer_id, Req::Status);
                    }
                    SwarmEvent::ConnectionClosed { peer_id, .. } => {
                        remember(&peers, peer_id, false);
                        heights.remove(&peer_id);
                    }
                    SwarmEvent::Behaviour(NetBehaviourEvent::Proto(request_response::Event::Message { peer, message, .. })) => {
                        match message {
                            request_response::Message::Request { request, channel, .. } => {
                                let resp = answer(&hooks, request);
                                let _ = swarm.behaviour_mut().proto.send_response(channel, resp);
                            }
                            request_response::Message::Response { response, .. } => {
                                handle_response(&hooks, &mut swarm, &mut heights, peer, response);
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
                        if let Ok(addr) = text.parse::<Multiaddr>() {
                            let _ = swarm.dial(addr);
                        }
                    }
                    Cmd::AnnounceBlock(body) => push_all(&mut swarm, true, body),
                    Cmd::AnnounceTx(body) => push_all(&mut swarm, false, body),
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(400)) => {
                if hooks.stop.load(Ordering::Relaxed) {
                    break;
                }
                let local = (hooks.tip)();
                let peers_now: Vec<PeerId> = swarm.connected_peers().copied().collect();
                for peer in peers_now {
                    let remote = heights.get(&peer).copied().unwrap_or(0);
                    if remote > local.height {
                        swarm.behaviour_mut().proto.send_request(&peer, Req::GetBlock { height: local.height + 1 });
                    } else {
                        swarm.behaviour_mut().proto.send_request(&peer, Req::Status);
                    }
                }
            }
        }
    }
    Ok(())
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
        Req::Block { checksum, body } => {
            if blake3_32(&body) == checksum {
                (hooks.on_block)(body);
            }
            Resp::Ack
        }
        Req::Tx { checksum, body } => {
            if blake3_32(&body) == checksum {
                (hooks.on_tx)(body);
            }
            Resp::Ack
        }
    }
}

fn handle_response(
    hooks: &Hooks,
    swarm: &mut libp2p::Swarm<NetBehaviour>,
    heights: &mut HashMap<PeerId, u64>,
    peer: PeerId,
    response: Resp,
) {
    let local = (hooks.tip)();
    match response {
        Resp::Status {
            network,
            genesis,
            height,
            ..
        } => {
            if network != local.network || genesis != local.genesis {
                let _ = swarm.disconnect_peer_id(peer);
                return;
            }
            heights.insert(peer, height);
            if height > local.height {
                swarm.behaviour_mut().proto.send_request(
                    &peer,
                    Req::GetBlock {
                        height: local.height + 1,
                    },
                );
            }
        }
        Resp::Block { checksum, body } => {
            if blake3_32(&body) == checksum {
                (hooks.on_block)(body);
            }
            let local = (hooks.tip)();
            if heights.get(&peer).copied().unwrap_or(0) > local.height {
                swarm.behaviour_mut().proto.send_request(
                    &peer,
                    Req::GetBlock {
                        height: local.height + 1,
                    },
                );
            }
        }
        Resp::Ack | Resp::Missing => {}
    }
}

fn push_all(swarm: &mut libp2p::Swarm<NetBehaviour>, block: bool, body: Vec<u8>) {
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

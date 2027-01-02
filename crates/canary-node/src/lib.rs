//! Local Canary node.
//!
//! JSON-RPC binds to 127.0.0.1 and requires the cookie in `rpc.cookie`, or the
//! optional password. Seeds are read from `datadir/seeds.txt` by the desktop
//! app and can be added later with `addnode`.

mod explorer_http;
mod http_limit;
mod rpc;
mod rpc_btc;
mod rpc_spend;
mod rpc_wallet;

use canary_consensus::{ApplyResult, Block, Chain, NetworkParams, OutPoint, Script, Tx};
use canary_crypto::KdfParams;
use canary_mempool::Mempool;
use canary_mempool::MempoolError;
use canary_p2p::{spawn, BlockTake, Cmd, HeaderPlan, Hooks, Net, PeerLimits, Tip, TxTake};
use canary_primitives::Hash;
use canary_storage::Store;
use canary_wallet::{script_from_address, Wallet};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Wallet secrets are dropped after this much time with no wallet RPC.
pub const AUTOLOCK: Duration = Duration::from_secs(10 * 60);

/// Result of one migrate call. `complete` is false when coins remain on a
/// tripped or disabled scheme.
#[derive(Clone, Debug)]
pub struct MigrateReport {
    pub txid: String,
    pub address: String,
    pub txids: Vec<String>,
    pub moved_feathers: u64,
    pub left_feathers: u64,
    pub left: Vec<serde_json::Value>,
    pub complete: bool,
    pub note: String,
}

pub struct NodeConfig {
    pub datadir: PathBuf,
    /// Bind port. Zero picks a free port. The address is always 127.0.0.1.
    pub rpc_port: u16,
    pub params: NetworkParams,
    /// Test KDF. The CLI uses the recommended Argon2id parameters.
    pub fast_kdf: bool,
    /// Optional second RPC secret. The cookie file is always written.
    pub rpc_password: Option<String>,
    /// Multiaddrs, `host:port`, or DNS names. Empty is fine.
    pub seeds: Vec<String>,
    /// Listen for peers on `0.0.0.0` and the network's p2p port.
    pub listen_public: bool,
    /// Worker threads. Zero selects physical cores minus one, at least one.
    pub threads: usize,
    /// Sleep after each ticket so the process uses about a quarter of a core.
    pub eco: bool,
    /// Address other nodes can dial, when this machine's own address is not
    /// public. A Railway seed sets the proxy host and its public port.
    /// Empty means this node advertises itself only if a public interface
    /// address exists.
    pub public_addr: Option<String>,
    /// Connected peer cap. Zero selects the desktop default of 16.
    /// Public seeds typically set 256 or higher.
    pub max_peers: usize,
    /// Inbound connections allowed from one remote IP. Zero selects 8.
    /// A seed behind a TCP proxy that hides client IPs can raise this to
    /// `max_peers`.
    pub max_peers_per_ip: usize,
}

struct MinerStats {
    attempts: u64,
    tickets: u64,
    blocks: u64,
    /// Wall time the miner has been running, not the sum of thread time.
    mining_ms: u64,
    last_interval_ms: Option<u64>,
    last_block_at: Option<Instant>,
}

struct Shared {
    params: NetworkParams,
    chain: Mutex<Chain>,
    mempool: Mutex<Mempool>,
    store: Store,
    wallet: Mutex<Option<Wallet>>,
    wallet_path: PathBuf,
    payout: Mutex<Option<Script>>,
    mining: AtomicBool,
    stop: Arc<AtomicBool>,
    extra: AtomicU64,
    note: Mutex<String>,
    fast_kdf: bool,
    cmd: Mutex<Option<tokio::sync::mpsc::UnboundedSender<Cmd>>>,
    peers: Arc<Mutex<Vec<String>>>,
    pending_phrase: Mutex<Option<Zeroizing<String>>>,
    last_activity: Mutex<Instant>,
    rpc_cookie: String,
    rpc_password: Option<String>,
    autolock_secs: AtomicU64,
    /// Set by `walletpassphrase`: lock at this time even if the wallet is in use.
    unlock_deadline: Mutex<Option<Instant>>,
    miner_stats: Mutex<MinerStats>,
    threads: AtomicUsize,
    eco: AtomicBool,
    listen: Mutex<String>,
    banned: Arc<AtomicU64>,
    /// Last failed chain save. Cleared after a save succeeds.
    save_error: Mutex<Option<String>>,
    /// Wall time after which a quiet chain should rescan a wallet that is behind.
    rescan_due_ms: AtomicU64,
    scan_running: AtomicBool,
    /// Highest height reported by a connected peer. Zero until Status arrives.
    best_peer_height: Arc<AtomicU64>,
    /// True when a connected peer has more cumulative work than this node.
    peer_ahead: Arc<AtomicBool>,
    /// When true, hashing pauses at 0 peers and resumes when a peer connects.
    pause_without_peers: AtomicBool,
    /// User asked to mine. Distinct from hashing, which may be paused.
    mine_requested: AtomicBool,
    /// When non-zero, hashing stops once the chain reaches this height.
    /// Tests use it so a fast miner cannot run past a requested height.
    mine_until: AtomicU64,
    /// When this node started, for `uptime`.
    started: Instant,
    /// Node data directory (chain, wallet, mempool.dat, lockedunspent.json).
    datadir: PathBuf,
    /// Coins `lockunspent` keeps out of coin selection. `true` = persistent.
    locked: Mutex<HashMap<OutPoint, bool>>,
    /// The mempool changed since it was last written to mempool.dat.
    mempool_dirty: AtomicBool,
    /// Last time the wallet's unconfirmed transactions were announced again.
    resent_at: Mutex<Instant>,
    /// Cached `/api/explorer` body for one tip hash.
    explorer_cache: Mutex<Option<(Hash, String)>>,
}

/// File the mempool is kept in across restarts.
const MEMPOOL_FILE: &str = "mempool.dat";
const MEMPOOL_MAGIC: &[u8; 8] = b"CNRYMEM1";
/// Persistent `lockunspent` locks.
const LOCKS_FILE: &str = "lockedunspent.json";
/// How often the wallet's own unconfirmed transactions are announced again,
/// so a payment survives peers that restarted and forgot it.
const RESEND_EVERY: Duration = Duration::from_secs(10 * 60);
/// First resend after start: long enough for peers to connect.
const RESEND_FIRST: Duration = Duration::from_secs(60);

/// Progress while [`Node::start_with_progress`] opens the local chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeStartEvent {
    /// Replaying stored blocks. `done` and `total` are real heights from disk.
    LoadingChain { done: u64, total: u64 },
    /// Local chain is loaded. P2P and RPC are starting.
    StartingNetwork,
}

pub struct Node {
    shared: Arc<Shared>,
    net: Net,
    rpc: SocketAddr,
}

impl Node {
    pub fn start(config: NodeConfig) -> Result<Self, String> {
        Self::start_with_progress(config, |_| {})
    }

    pub fn start_with_progress(
        config: NodeConfig,
        progress: impl Fn(NodeStartEvent) + Send + Sync,
    ) -> Result<Self, String> {
        if config
            .params
            .honeypot_override
            .iter()
            .any(|key| key.is_some())
        {
            return Err("a honeypot override is test-only and cannot start a node".into());
        }
        if config.params.network_id == canary_consensus::MAINNET_ID
            && !config.params.honeypot_keys_configured()
        {
            return Err(
                "mainnet genesis is missing honeypot public keys. Run `canary honeypot keygen --network mainnet --password-file <path>`, pin the printed public keys in MAINNET_HONEYPOT_PUBLIC, and rebuild."
                    .into(),
            );
        }
        if !config.params.launchable {
            return Err(format!(
                "{} is not launchable. Parameters are unaudited and uncalibrated.",
                config.params.name
            ));
        }
        std::fs::create_dir_all(&config.datadir).map_err(|e| e.to_string())?;
        progress(NodeStartEvent::LoadingChain { done: 0, total: 0 });
        let store = Store::open(&config.datadir.join("chain.redb")).map_err(|e| e.to_string())?;
        let loaded = store
            .load_with_progress(config.params.clone(), |done, total| {
                progress(NodeStartEvent::LoadingChain { done, total });
            })
            .map_err(|e| e.to_string())?;
        progress(NodeStartEvent::StartingNetwork);
        if let Some(msg) = &loaded.stopped {
            eprintln!("replay kept the blocks before the first rejected one: {msg}");
        }
        let chain = loaded.chain;
        let wallet_path = config.datadir.join("wallet.json");
        let watch_path = config.datadir.join("watch.json");
        let wallet = if wallet_path.exists() {
            let mut wallet = Wallet::load(&wallet_path).map_err(|e| e.to_string())?;
            wallet.set_hrp(&config.params.hrp);
            // Older files recorded that a scan happened, but not at which
            // height. Treat that scan as covering the chain already on disk.
            if wallet.scanned() && wallet.scanned_height().is_none() {
                wallet.set_scanned_height(chain.height());
                let _ = wallet.save(&wallet_path);
            }
            Some(wallet)
        } else if watch_path.exists() {
            let text = std::fs::read_to_string(&watch_path).map_err(|e| e.to_string())?;
            let mut wallet = Wallet::from_watch(&text).map_err(|e| e.to_string())?;
            wallet.set_hrp(&config.params.hrp);
            Some(wallet)
        } else {
            None
        };
        let rpc_cookie = random_cookie()?;
        write_cookie(&config.datadir.join("rpc.cookie"), &rpc_cookie)?;
        let shared = Arc::new(Shared {
            params: config.params,
            chain: Mutex::new(chain),
            mempool: Mutex::new(Mempool::new()),
            store,
            wallet: Mutex::new(wallet),
            wallet_path,
            payout: Mutex::new(None),
            mining: AtomicBool::new(false),
            stop: Arc::new(AtomicBool::new(false)),
            extra: AtomicU64::new(1),
            note: Mutex::new(String::new()),
            fast_kdf: config.fast_kdf,
            cmd: Mutex::new(None),
            peers: Arc::new(Mutex::new(Vec::new())),
            pending_phrase: Mutex::new(None),
            last_activity: Mutex::new(Instant::now()),
            started: Instant::now(),
            rpc_cookie,
            rpc_password: config.rpc_password,
            autolock_secs: AtomicU64::new(AUTOLOCK.as_secs()),
            unlock_deadline: Mutex::new(None),
            miner_stats: Mutex::new(MinerStats {
                attempts: 0,
                tickets: 0,
                blocks: 0,
                mining_ms: 0,
                last_interval_ms: None,
                last_block_at: None,
            }),
            threads: AtomicUsize::new(if config.threads == 0 {
                canary_miner::default_threads()
            } else {
                config.threads
            }),
            eco: AtomicBool::new(config.eco),
            listen: Mutex::new(String::new()),
            banned: Arc::new(AtomicU64::new(0)),
            save_error: Mutex::new(None),
            rescan_due_ms: AtomicU64::new(0),
            scan_running: AtomicBool::new(false),
            best_peer_height: Arc::new(AtomicU64::new(0)),
            peer_ahead: Arc::new(AtomicBool::new(false)),
            pause_without_peers: AtomicBool::new(false),
            mine_requested: AtomicBool::new(false),
            mine_until: AtomicU64::new(0),
            datadir: config.datadir.clone(),
            locked: Mutex::new(HashMap::new()),
            mempool_dirty: AtomicBool::new(false),
            resent_at: Mutex::new(Instant::now() - RESEND_EVERY + RESEND_FIRST),
            explorer_cache: Mutex::new(None),
        });
        shared.load_locks();
        let restored = shared.load_mempool();
        if restored.0 + restored.1 > 0 {
            eprintln!(
                "mempool: restored {} transaction(s) from {MEMPOOL_FILE}, dropped {} no longer valid",
                restored.0, restored.1
            );
        }
        let p2p_port = shared.params.p2p_port;
        let identity = config.datadir.join("p2p.key");
        let listen_on = if config.listen_public {
            format!("/ip4/0.0.0.0/tcp/{p2p_port}")
        } else {
            "/ip4/127.0.0.1/tcp/0".to_string()
        };
        let public_addr = config.public_addr.clone();
        let limits = PeerLimits::new(config.max_peers, config.max_peers_per_ip);
        let net = match spawn(
            hooks(shared.clone()),
            shared.peers.clone(),
            shared.banned.clone(),
            &listen_on,
            &identity,
            public_addr.clone(),
            shared.best_peer_height.clone(),
            shared.peer_ahead.clone(),
            limits,
        ) {
            Ok(net) => net,
            // The network port is busy. Listen on an OS-chosen port so this
            // process can still dial out. That port is not advertised.
            Err(err) if config.listen_public => spawn(
                hooks(shared.clone()),
                shared.peers.clone(),
                shared.banned.clone(),
                "/ip4/0.0.0.0/tcp/0",
                &identity,
                public_addr,
                shared.best_peer_height.clone(),
                shared.peer_ahead.clone(),
                limits,
            )
            .map_err(|fallback| format!("{err}; {fallback}"))?,
            Err(err) => return Err(err),
        };
        *shared.listen.lock().unwrap() = net.listen.clone();
        *shared.cmd.lock().unwrap() = Some(net.cmd.clone());
        for seed in &config.seeds {
            if let Some(addr) = resolve_seed(seed, p2p_port) {
                let _ = net.cmd.send(Cmd::Dial(addr));
            }
        }
        let peers_path = config.datadir.join("peers.txt");
        let _ = scrub_peer_file(&peers_path);
        if let Ok(remembered) = read_seed_file(&peers_path) {
            for peer in remembered {
                if let Some(addr) = resolve_seed(&peer, p2p_port) {
                    let _ = net.cmd.send(Cmd::Dial(addr));
                }
            }
        }
        let rpc = rpc::serve(shared.clone(), config.rpc_port)?;
        let miner = shared.clone();
        std::thread::spawn(move || miner_loop(miner));
        let watcher = shared.clone();
        std::thread::spawn(move || autolock_loop(watcher));
        Ok(Self { shared, net, rpc })
    }

    pub fn listen(&self) -> &str {
        &self.net.listen
    }

    pub fn rpc_addr(&self) -> SocketAddr {
        self.rpc
    }

    /// Read-only chain HTTP. Not JSON-RPC, and not the wallet.
    pub fn serve_explorer(&self, addr: SocketAddr) -> Result<SocketAddr, String> {
        explorer_http::serve(self.shared.clone(), addr)
    }

    pub fn rpc(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        rpc::request(
            self.rpc,
            "__cookie__",
            &self.shared.rpc_cookie,
            method,
            params,
        )
    }

    pub fn dial(&self, addr: &str) {
        let _ = self.net.cmd.send(Cmd::Dial(addr.to_string()));
    }

    pub fn peer_count(&self) -> usize {
        self.net.peers.lock().unwrap().len()
    }

    pub fn best_peer_height(&self) -> u64 {
        self.net.best_peer_height.load(Ordering::Relaxed)
    }

    pub fn height(&self) -> u64 {
        self.shared.chain.lock().unwrap().height()
    }

    pub fn create_wallet(&self, password: &str) -> Result<String, String> {
        self.shared.create_wallet(password)
    }

    pub fn new_address(&self) -> Result<String, String> {
        self.shared.new_address()
    }

    pub fn balance(&self) -> Result<u64, String> {
        let wallet = self.shared.wallet.lock().unwrap();
        let wallet = wallet.as_ref().ok_or("no wallet")?;
        let chain = self.shared.chain.lock().unwrap();
        Ok(wallet.balance(&chain))
    }

    pub fn balance_of(&self, address: &str) -> Result<u64, String> {
        let script = script_from_address(address).map_err(|e| e.to_string())?;
        Ok(self.shared.chain.lock().unwrap().balance(&script))
    }

    pub fn send(&self, to: &str, amount: &str) -> Result<String, String> {
        self.shared.send(to, amount)
    }

    pub fn set_mining(&self, on: bool) -> Result<(), String> {
        self.shared.set_mining(on)
    }

    /// Stop hashing once the chain reaches `height`. Used by tests that need
    /// an exact block count. Turning mining off clears the limit.
    pub fn limit_mining_to(&self, height: u64) {
        self.shared.mine_until.store(height, Ordering::Relaxed);
    }

    pub fn set_payout_address(&self, address: &str) -> Result<(), String> {
        self.shared.set_payout_address(address)
    }

    pub fn set_pause_without_peers(&self, on: bool) {
        self.shared.set_pause_without_peers(on);
    }

    pub fn mining_paused_for_peers(&self) -> bool {
        self.shared.paused_for_peers()
    }

    pub fn cookie_path(&self) -> PathBuf {
        self.shared
            .wallet_path
            .parent()
            .unwrap_or(std::path::Path::new("."))
            .join("rpc.cookie")
    }
}

fn parse_scheme_id(name: &str) -> Result<canary_primitives::SchemeId, String> {
    match name {
        "falcon-512" => Ok(canary_primitives::SchemeId::Falcon512),
        "ml-dsa-65" => Ok(canary_primitives::SchemeId::MlDsa65),
        "falcon-1024" => Ok(canary_primitives::SchemeId::Falcon1024),
        "slh-dsa-shake-128s" => Ok(canary_primitives::SchemeId::SlhDsaShake128s),
        _ => Err("unknown scheme".into()),
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Err(err) = self.shared.save_mempool() {
            eprintln!("mempool save failed: {err}");
        }
        self.shared.stop.store(true, Ordering::Relaxed);
        let start = std::time::Instant::now();
        while Arc::strong_count(&self.shared) > 1 && start.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn hooks(shared: Arc<Shared>) -> Hooks {
    let blocks = shared.clone();
    let txs = shared.clone();
    let tip = shared.clone();
    let at = shared.clone();
    let headers = shared.clone();
    let check = shared.clone();
    Hooks {
        on_block: Arc::new(move |body| {
            let Ok(block) = Block::decode(&body) else {
                return BlockTake::Rejected;
            };
            match blocks.accept_block(block) {
                Ok(ApplyResult::Orphan) => BlockTake::NeedParent,
                Ok(_) => BlockTake::Saved,
                Err(_) => BlockTake::Rejected,
            }
        }),
        on_tx: Arc::new(move |body| {
            let Ok(tx) = Tx::decode(&body) else {
                return TxTake::Rejected;
            };
            match txs.accept_tx(tx, false) {
                Ok(_) => TxTake::Kept,
                Err(err)
                    if err == format!("{:?}", MempoolError::Consensus)
                        || err == format!("{:?}", MempoolError::Duplicate)
                        || err == format!("{:?}", MempoolError::LockTime)
                        || err == format!("{:?}", MempoolError::Immature)
                        || err == format!("{:?}", MempoolError::Coinbase) =>
                {
                    TxTake::Rejected
                }
                Err(_) => TxTake::Kept,
            }
        }),
        tip: Arc::new(move || {
            let chain = tip.chain.lock().unwrap();
            Tip {
                network: chain.params().network_id,
                genesis: chain.genesis().0,
                hash: chain.tip().0,
                height: chain.height(),
                work: chain.tip_work_hex(),
            }
        }),
        block_at: Arc::new(move |height| {
            let chain = at.chain.lock().unwrap();
            let hash = chain.canon_hashes().get(height as usize).copied()?;
            chain.block(&hash).map(Block::encode)
        }),
        headers_at: Arc::new(move |from, count| {
            let chain = headers.chain.lock().unwrap();
            let mut out = Vec::new();
            let end = from.saturating_add(u64::from(count));
            for height in from..end {
                let Some(hash) = chain.canon_hashes().get(height as usize).copied() else {
                    break;
                };
                let Some(block) = chain.block(&hash) else {
                    break;
                };
                out.push(block.encode_header());
            }
            out
        }),
        check_headers: Arc::new(move |items| plan_headers(&check, items)),
        on_addrs: {
            let shared = shared.clone();
            Arc::new(move |addrs| {
                let path = shared
                    .wallet_path
                    .parent()
                    .unwrap_or(std::path::Path::new("."))
                    .join("peers.txt");
                let _ = merge_peer_file(&path, addrs);
            })
        },
        stop: shared.stop.clone(),
    }
}

fn plan_headers(shared: &Shared, items: &[Vec<u8>]) -> HeaderPlan {
    let chain = shared.chain.lock().unwrap();
    plan_header_chain(&chain, items)
}

/// Height of a stored block, including one that is only on a side branch.
fn located_height(chain: &Chain, hash: canary_primitives::Hash) -> Option<u64> {
    if let Some(height) = chain.height_of_hash(&hash) {
        return Some(height);
    }
    let mut hash = hash;
    let mut steps = 0u64;
    for _ in 0..64 {
        let block = chain.block(&hash)?;
        let prev = block.header.prev;
        if let Some(height) = chain.height_of_hash(&prev) {
            return Some(height.saturating_add(1).saturating_add(steps));
        }
        hash = prev;
        steps += 1;
    }
    None
}

/// A linked header chain is kept even when it forks off the tip. The next
/// download is the first header we do not already have. Broken bytes, a
/// broken link inside the batch, or a checkpoint miss are rejected.
fn plan_header_chain(chain: &Chain, items: &[Vec<u8>]) -> HeaderPlan {
    if items.is_empty() {
        return HeaderPlan::Fetch(chain.height().saturating_add(1));
    }
    if items.len() > 32 {
        return HeaderPlan::Reject;
    }
    let mut headers = Vec::with_capacity(items.len());
    for raw in items {
        let Ok(header) = Block::decode_header(raw) else {
            return HeaderPlan::Reject;
        };
        if header.network_id != chain.params().network_id {
            return HeaderPlan::Reject;
        }
        if !chain.header_cheap_ok(&header) {
            return HeaderPlan::Reject;
        }
        headers.push(header);
    }
    for pair in headers.windows(2) {
        if pair[1].prev != pair[0].hash() {
            return HeaderPlan::Reject;
        }
    }
    let Some(mut height) = located_height(chain, headers[0].prev) else {
        return HeaderPlan::Earlier;
    };
    let mut fetch = None;
    for header in &headers {
        height = height.saturating_add(1);
        if let Some((_, expect)) = chain
            .params()
            .checkpoints
            .iter()
            .find(|(at, _)| *at == height)
        {
            if &header.hash() != expect {
                return HeaderPlan::Reject;
            }
        }
        if chain.block(&header.hash()).is_none() && fetch.is_none() {
            fetch = Some(height);
        }
    }
    HeaderPlan::Fetch(fetch.unwrap_or_else(|| chain.height().saturating_add(1)))
}

fn autolock_loop(shared: Arc<Shared>) {
    while !shared.stop.load(Ordering::Relaxed) {
        // Wake often so Node::drop can drop the database lock within its 3s wait.
        for _ in 0..25 {
            if shared.stop.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        if shared.mempool_dirty.load(Ordering::Relaxed) {
            if let Err(err) = shared.save_mempool() {
                eprintln!("mempool save failed: {err}");
            }
        }
        let due = shared.resent_at.lock().unwrap().elapsed() >= RESEND_EVERY;
        if due && shared.peer_count_now() > 0 {
            shared.resend_wallet_txs();
        }
        let limit = Duration::from_secs(shared.autolock_secs.load(Ordering::Relaxed).max(1));
        shared.lock_if_idle(limit);
        shared.lock_if_deadline_passed();
        let due = shared.rescan_due_ms.load(Ordering::Relaxed);
        if due > 0 && now_ms() >= due && !shared.scan_running.load(Ordering::Relaxed) {
            shared.rescan_due_ms.store(0, Ordering::Relaxed);
            let shared = shared.clone();
            std::thread::spawn(move || shared.catch_up_scan());
        }
    }
}

fn miner_loop(shared: Arc<Shared>) {
    let mut cursor = 0u64;
    let mut cursor_key = (canary_primitives::Hash::zero(), 0u64);
    while !shared.stop.load(Ordering::Relaxed) {
        if !shared.mining.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        let until = shared.mine_until.load(Ordering::Relaxed);
        if until != 0 && shared.chain.lock().unwrap().height() >= until {
            // Leave the mining flag alone. The caller clears it, and a late
            // clear here can cancel the next mining request.
            std::thread::sleep(Duration::from_millis(20));
            continue;
        }
        if shared.paused_for_peers() {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        let payout = shared.payout.lock().unwrap().clone();
        let Some(payout) = payout else {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        let started = Instant::now();
        let template = match shared.mining_template(payout) {
            Ok(block) => block,
            Err(err) => {
                *shared.note.lock().unwrap() = format!("template {err}");
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
        };
        let key = (template.header.prev, template.header.time);
        if key != cursor_key {
            cursor = 0;
            cursor_key = key;
        }
        let threads = shared.threads.load(Ordering::Relaxed).max(1);
        let eco = shared.eco.load(Ordering::Relaxed);
        let batch = 64u64.saturating_mul(threads as u64);
        let bind = shared.chain.lock().unwrap().reduction_bound();
        let found = canary_miner::search_for(
            &template,
            threads,
            eco,
            cursor,
            batch,
            &shared.stop,
            &shared.mining,
            bind,
        );
        cursor = cursor.saturating_add(found.nonces);
        let elapsed = started.elapsed().as_millis() as u64;
        note_mine(
            &shared,
            found.attempts,
            found.tickets,
            elapsed,
            found.block.is_some(),
        );
        if let Some(block) = found.block {
            cursor = 0;
            let until = shared.mine_until.load(Ordering::Relaxed);
            if until != 0 && shared.chain.lock().unwrap().height() >= until {
                // A block found for the previous request must not extend the
                // chain, and must not turn mining off after the next request.
            } else if let Err(err) = shared.accept_block(block) {
                *shared.note.lock().unwrap() = format!("accept {err}");
            }
        }
    }
}

impl Shared {
    fn announce(&self, cmd: Cmd) {
        if let Some(tx) = self.cmd.lock().unwrap().as_ref() {
            let _ = tx.send(cmd);
        }
    }

    fn accept_block(&self, block: Block) -> Result<ApplyResult, String> {
        let now = validation_now(self.params.wall_clock, now_ms(), block.header.time);
        let hash = block.hash();
        let raw = block.encode();
        let mut chain = self.chain.lock().unwrap();
        let previous = chain.tip();
        let apply = chain.consider(block, now).map_err(|e| e.to_string())?;
        let tip_changed = matches!(apply.result, ApplyResult::Extended | ApplyResult::Reorg);
        let persist = tip_changed || matches!(apply.result, ApplyResult::Side);
        let mut save_failed = None;
        if persist {
            let mut saved = self.store.write_canon(&chain);
            if saved.is_err() {
                saved = self.store.write_canon(&chain);
            }
            match saved {
                Ok(()) => *self.save_error.lock().unwrap() = None,
                Err(err) => {
                    let msg = format!("chain save failed: {err}");
                    eprintln!("{msg}");
                    *self.save_error.lock().unwrap() = Some(msg.clone());
                    save_failed = Some(msg);
                }
            }
            let _ = self
                .store
                .prune_witnesses(&chain, chain.params().prune_witness_depth);
        }
        if let Some(msg) = save_failed {
            // Memory followed the block, but the file did not. Put the tip
            // back so a restart and this process agree, and leave the mempool
            // as it was.
            match apply.result {
                ApplyResult::Extended => {
                    let _ = chain.drop_unsaved_tip(hash);
                }
                ApplyResult::Side => chain.forget_side(&hash),
                ApplyResult::Reorg => {
                    let _ = chain.restore_saved_tip(previous, now);
                }
                _ => {}
            }
            drop(chain);
            return Err(msg);
        }
        if tip_changed {
            let included = chain
                .block(&hash)
                .map(|b| b.txs.clone())
                .unwrap_or_default();
            let mut mem = self.mempool.lock().unwrap();
            mem.remove_conflicts_and_included(&included);
            for tx in apply.disconnected {
                let _ = mem.insert(&chain, tx);
            }
            mem.drop_inactive(&chain);
            drop(mem);
            self.mempool_dirty.store(true, Ordering::Relaxed);
            drop(chain);
            self.note_chain_grew();
            // Side blocks stay local: they are stored, and a later tip save
            // writes them again.
            self.announce(Cmd::AnnounceBlock(raw));
        }
        Ok(apply.result)
    }

    fn accept_tx(&self, tx: Tx, announce: bool) -> Result<Hash, String> {
        let raw = tx.encode();
        let chain = self.chain.lock().unwrap();
        let mut mem = self.mempool.lock().unwrap();
        let id = mem.insert(&chain, tx).map_err(|e| format!("{e:?}"))?;
        drop(mem);
        drop(chain);
        self.mempool_dirty.store(true, Ordering::Relaxed);
        if announce {
            self.announce(Cmd::AnnounceTx(raw));
        }
        Ok(id)
    }

    /// Next block for an outside miner or pool, with the proof left empty.
    /// `payout` is a receive address on this network; empty uses the node's
    /// mining payout. Each call takes a fresh coinbase extra, so two
    /// templates never share a nonce space. Refused with no peer, or while a
    /// peer reports more cumulative work, so a pool does not mine a stale tip.
    fn pool_template(&self, payout: &str) -> Result<Block, String> {
        let script = if payout.trim().is_empty() {
            self.payout
                .lock()
                .unwrap()
                .clone()
                .ok_or("no payout address: pass one, or start the node with --payout")?
        } else {
            let hrp = canary_crypto::address_hrp(payout.trim()).map_err(|e| e.to_string())?;
            if hrp != self.params.hrp {
                return Err("that address is for a different Canary network".into());
            }
            script_from_address(payout.trim()).map_err(|e| e.to_string())?
        };
        if self.peer_count_now() == 0 {
            return Err(
                "no peers connected; a block found now may land on an isolated fork".into(),
            );
        }
        let chain = self.chain.lock().unwrap();
        let peer_height = self.best_peer_height.load(Ordering::Relaxed);
        if self.peer_ahead.load(Ordering::Relaxed) {
            return Err(format!(
                "node is syncing: local height {}, peer height {peer_height}",
                chain.height()
            ));
        }
        drop(chain);
        self.mining_template(script)
    }

    /// Build the next block from mempool candidates. If the set still fails,
    /// drop the transactions that cannot enter a block on their own and try
    /// again. An empty set always builds.
    fn mining_template(&self, payout: Script) -> Result<Block, String> {
        for _ in 0..8 {
            let chain = self.chain.lock().unwrap();
            let mut pool = self.mempool.lock().unwrap();
            let txs = pool.candidates(&chain);
            let extra = self.extra.fetch_add(1, Ordering::Relaxed);
            let time = canary_miner::stamp(&chain);
            match chain.template(payout.clone(), extra, time, txs.clone()) {
                Ok(block) => return Ok(block),
                Err(_) => {
                    let mut dropped = false;
                    for tx in &txs {
                        if chain
                            .template(payout.clone(), extra, time, vec![tx.clone()])
                            .is_err()
                        {
                            pool.evict(&tx.txid());
                            dropped = true;
                        }
                    }
                    if !dropped {
                        return chain
                            .template(payout, extra, time, Vec::new())
                            .map_err(|e| e.to_string());
                    }
                }
            }
        }
        let chain = self.chain.lock().unwrap();
        let extra = self.extra.fetch_add(1, Ordering::Relaxed);
        let time = canary_miner::stamp(&chain);
        chain
            .template(payout, extra, time, Vec::new())
            .map_err(|e| e.to_string())
    }

    fn touch(&self) {
        *self.last_activity.lock().unwrap() = Instant::now();
    }

    fn lock_wallet(&self) {
        let mut slot = self.wallet.lock().unwrap();
        *self.unlock_deadline.lock().unwrap() = None;
        if let Some(wallet) = slot.as_mut() {
            wallet.lock();
        }
    }

    /// Locks the wallet once a `walletpassphrase` timeout has passed. Read
    /// while the wallet is held, like `lock_if_idle`, so a fresh unlock is
    /// never undone by an old deadline.
    /// [`Self::lock_if_deadline_passed`], but takes the wallet only once the
    /// deadline has passed, so RPC calls never wait on an unlock in progress.
    pub(crate) fn lock_if_deadline_due(&self) {
        let due = matches!(*self.unlock_deadline.lock().unwrap(), Some(at) if Instant::now() >= at);
        if due {
            self.lock_if_deadline_passed();
        }
    }

    fn lock_if_deadline_passed(&self) -> bool {
        let mut slot = self.wallet.lock().unwrap();
        let mut deadline = self.unlock_deadline.lock().unwrap();
        match *deadline {
            Some(at) if Instant::now() >= at => {
                *deadline = None;
                if let Some(wallet) = slot.as_mut() {
                    wallet.lock();
                }
                true
            }
            _ => false,
        }
    }

    /// Locks the wallet once it has been idle for `limit`. The idle time is read
    /// while the wallet is held, after any unlock in progress has finished, so an
    /// unlock is never undone by a decision made before it.
    fn lock_if_idle(&self, limit: Duration) -> bool {
        let mut slot = self.wallet.lock().unwrap();
        if self.last_activity.lock().unwrap().elapsed() < limit {
            return false;
        }
        match slot.as_mut() {
            Some(wallet) if wallet.is_unlocked() => {
                wallet.lock();
                *self.unlock_deadline.lock().unwrap() = None;
                true
            }
            _ => false,
        }
    }

    fn wallet_status(&self) -> (bool, bool) {
        match self.wallet.lock().unwrap().as_ref() {
            Some(wallet) => (true, wallet.is_unlocked()),
            None => (false, false),
        }
    }

    fn draft_wallet(&self) -> Result<String, String> {
        if self.wallet_path.exists() {
            return Err("a wallet already exists in this datadir".into());
        }
        let mnemonic = canary_crypto::new_mnemonic().map_err(|e| e.to_string())?;
        let phrase = mnemonic.phrase();
        *self.pending_phrase.lock().unwrap() = Some(Zeroizing::new(phrase.clone()));
        Ok(phrase)
    }

    fn cancel_draft(&self) {
        *self.pending_phrase.lock().unwrap() = None;
    }

    fn seal_wallet(&self, password: &str, passphrase: &str) -> Result<(), String> {
        let pending = self
            .pending_phrase
            .lock()
            .unwrap()
            .take()
            .ok_or("no wallet draft")?;
        let wallet =
            match Wallet::restore_with_passphrase(&pending, password, self.kdf(), passphrase) {
                Ok(mut wallet) => {
                    wallet.set_hrp(&self.params.hrp);
                    wallet
                }
                Err(err) => {
                    *self.pending_phrase.lock().unwrap() = Some(pending);
                    return Err(err.to_string());
                }
            };
        Self::save_wallet(&wallet, &self.wallet_path)?;
        *self.wallet.lock().unwrap() = Some(wallet);
        self.touch();
        Ok(())
    }

    fn unlock_wallet(&self, password: &str, passphrase: &str) -> Result<(), String> {
        let height = self.chain.lock().unwrap().height();
        let mut slot = self.wallet.lock().unwrap();
        let wallet = slot.as_mut().ok_or("no wallet")?;
        wallet
            .unlock_with_passphrase(password, passphrase)
            .map_err(|e| e.to_string())?;
        // A plain unlock uses only the idle auto-lock; `walletpassphrase`
        // sets its own deadline after this returns.
        *self.unlock_deadline.lock().unwrap() = None;
        // Count the unlock as activity before the wallet is released: the rescan
        // below runs unlocked and can take a while.
        self.touch();
        let needs_scan =
            (wallet.known_len() == 0 && !wallet.scanned()) || wallet.scan_is_behind(height);
        drop(slot);
        if needs_scan && height > 0 {
            let (seen, scanned_at) = self.snapshot_outputs();
            let mut slot = self.wallet.lock().unwrap();
            if let Some(wallet) = slot.as_mut() {
                wallet.rescan_scripts(&seen).map_err(|e| e.to_string())?;
                wallet.set_scanned_height(scanned_at);
                Self::save_wallet(wallet, &self.wallet_path)?;
            }
        }
        self.touch();
        Ok(())
    }

    fn snapshot_outputs(&self) -> (HashSet<Script>, u64) {
        let mut seen = HashSet::new();
        let height;
        {
            let chain = self.chain.lock().unwrap();
            height = chain.height();
            for hash in chain.canon_hashes() {
                let Some(block) = chain.block(hash) else {
                    continue;
                };
                for tx in &block.txs {
                    for output in &tx.outputs {
                        seen.insert(output.script.clone());
                    }
                }
            }
        }
        let pool = self.mempool.lock().unwrap();
        for tx in pool.iter() {
            for output in &tx.outputs {
                seen.insert(output.script.clone());
            }
        }
        (seen, height)
    }

    fn migrate(&self, early: bool) -> Result<MigrateReport, String> {
        self.touch();
        let mut txids = Vec::new();
        let mut address = String::new();
        let mut moved_feathers = 0u64;
        let mut stopped = None;
        // One migrate transaction is capped by `MAX_TX_BYTES`. Keep building
        // batches until every sweepable output has been broadcast.
        for step in 0..256 {
            let skip = self.reserved();
            let built = {
                let mut slot = self.wallet.lock().unwrap();
                let wallet = slot.as_mut().ok_or("no wallet")?;
                let chain = self.chain.lock().unwrap();
                let built = wallet.migrate(&chain, false, &skip, early);
                drop(chain);
                match built {
                    Ok((tx, dest)) => {
                        Self::save_wallet(wallet, &self.wallet_path)?;
                        Ok((tx, dest))
                    }
                    Err(err) => Err(err.to_string()),
                }
            };
            match built {
                Ok((tx, dest)) => {
                    let dest_script = canary_wallet::script_from_address(&dest).ok();
                    if let Some(script) = dest_script {
                        moved_feathers = moved_feathers.saturating_add(
                            tx.outputs
                                .iter()
                                .filter(|output| output.script == script)
                                .map(|output| output.value)
                                .sum::<u64>(),
                        );
                    }
                    let id = self.accept_tx(tx, true)?;
                    txids.push(hex::encode(id.0));
                    address = dest;
                }
                Err(err)
                    if err.contains("nothing to migrate")
                        || err.contains("no coins on the active scheme")
                        || err.contains("cannot pay the migration fee")
                        || err.contains("not enough feathers") =>
                {
                    stopped = Some(if txids.is_empty() {
                        "nothing moved".to_string()
                    } else {
                        "fee".to_string()
                    });
                    break;
                }
                Err(err) => return Err(err),
            }
            if step == 255 {
                stopped = Some("batch limit".to_string());
            }
        }
        let skip = self.reserved();
        let left = {
            let slot = self.wallet.lock().unwrap();
            let wallet = slot.as_ref().ok_or("no wallet")?;
            let chain = self.chain.lock().unwrap();
            wallet.migrate_left(&chain, &skip, early)
        };
        if txids.is_empty() && left.is_empty() {
            return Err(if early {
                "no coins on the active scheme to move".to_string()
            } else {
                "nothing to migrate".to_string()
            });
        }
        let mut left_rows = Vec::new();
        let mut left_feathers = 0u64;
        for row in left {
            let reason = if stopped.as_deref() == Some("batch limit") && row.reason == "fee" {
                "batch limit"
            } else {
                row.reason
            };
            left_feathers = left_feathers.saturating_add(row.feathers);
            left_rows.push(serde_json::json!({
                "scheme": row.scheme.to_string(),
                "feathers": row.feathers,
                "reason": reason,
            }));
        }
        let complete = left_rows.is_empty();
        let note = if complete {
            format!("moved {moved_feathers} feathers")
        } else {
            let reasons = left_rows
                .iter()
                .filter_map(|row| row["reason"].as_str())
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "moved {moved_feathers} feathers; {left_feathers} feathers left behind ({reasons})"
            )
        };
        let txid = txids.last().cloned().unwrap_or_default();
        Ok(MigrateReport {
            txid,
            address,
            txids,
            moved_feathers,
            left_feathers,
            left: left_rows,
            complete,
            note,
        })
    }

    fn kdf(&self) -> KdfParams {
        if self.fast_kdf {
            KdfParams::fast_for_tests()
        } else {
            KdfParams::recommended()
        }
    }

    fn note_chain_grew(&self) {
        let height = self.chain.lock().unwrap().height();
        let behind = self
            .wallet
            .lock()
            .unwrap()
            .as_ref()
            .map(|wallet| wallet.is_unlocked() && wallet.scan_is_behind(height))
            .unwrap_or(false);
        if behind {
            self.rescan_due_ms
                .store(now_ms().saturating_add(20_000), Ordering::Relaxed);
        }
    }

    fn catch_up_scan(&self) {
        if self
            .scan_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let result = self.scan_unlocked();
        self.scan_running.store(false, Ordering::Release);
        if let Err(err) = result {
            *self.note.lock().unwrap() = err;
        }
    }

    fn scan_unlocked(&self) -> Result<(), String> {
        let height = self.chain.lock().unwrap().height();
        let behind = self
            .wallet
            .lock()
            .unwrap()
            .as_ref()
            .map(|wallet| wallet.is_unlocked() && wallet.scan_is_behind(height))
            .unwrap_or(false);
        if !behind || height == 0 {
            return Ok(());
        }
        let (seen, scanned_at) = self.snapshot_outputs();
        let mut slot = self.wallet.lock().unwrap();
        let Some(wallet) = slot.as_mut() else {
            return Ok(());
        };
        if !wallet.is_unlocked() || !wallet.scan_is_behind(scanned_at) {
            return Ok(());
        }
        wallet.rescan_scripts(&seen).map_err(|e| e.to_string())?;
        wallet.set_scanned_height(scanned_at);
        Self::save_wallet(wallet, &self.wallet_path)
    }

    fn save_wallet(wallet: &Wallet, path: &Path) -> Result<(), String> {
        if wallet.is_watch_only() {
            let watch = path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("watch.json");
            return wallet.save_watch(&watch).map_err(|e| e.to_string());
        }
        wallet.save(path).map_err(|e| e.to_string())
    }

    fn create_wallet(&self, password: &str) -> Result<String, String> {
        self.create_wallet_with(password, "")
    }

    fn create_wallet_with(&self, password: &str, passphrase: &str) -> Result<String, String> {
        if self.wallet_path.exists() {
            return Err("a wallet already exists in this datadir".into());
        }
        let (mut wallet, phrase) = Wallet::create_with_passphrase(password, self.kdf(), passphrase)
            .map_err(|e| e.to_string())?;
        wallet.set_hrp(&self.params.hrp);
        let scheme = self.chain.lock().unwrap().healthy_scheme();
        wallet.new_address(scheme).map_err(|e| e.to_string())?;
        Self::save_wallet(&wallet, &self.wallet_path)?;
        *self.wallet.lock().unwrap() = Some(wallet);
        self.touch();
        Ok(phrase)
    }

    fn new_address(&self) -> Result<String, String> {
        let scheme = self.chain.lock().unwrap().healthy_scheme();
        let mut slot = self.wallet.lock().unwrap();
        let wallet = slot.as_mut().ok_or("no wallet")?;
        let address = wallet.new_address(scheme).map_err(|e| e.to_string())?;
        Self::save_wallet(wallet, &self.wallet_path)?;
        drop(slot);
        self.touch();
        Ok(address)
    }

    /// Coins a new payment must not take: spent by the mempool, or locked
    /// with `lockunspent`.
    fn spend_skip(&self) -> HashSet<OutPoint> {
        let mut skip = self.reserved();
        skip.extend(self.locked.lock().unwrap().keys().cloned());
        skip
    }

    /// Writes the mempool to `mempool.dat`, parents before children, so a
    /// restart (or a crash after this) does not lose waiting payments. The
    /// file is replaced in one rename.
    fn save_mempool(&self) -> Result<PathBuf, String> {
        self.mempool_dirty.store(false, Ordering::Relaxed);
        let txs: Vec<Tx> = {
            let pool = self.mempool.lock().unwrap();
            let mut left: Vec<Tx> = pool.iter().cloned().collect();
            left.sort_by_key(|tx| tx.txid());
            let mut ordered = Vec::with_capacity(left.len());
            let mut done: HashSet<Hash> = HashSet::new();
            while !left.is_empty() {
                let in_pool: HashSet<Hash> = left.iter().map(|tx| tx.txid()).collect();
                let (ready, wait): (Vec<Tx>, Vec<Tx>) = left.into_iter().partition(|tx| {
                    tx.inputs
                        .iter()
                        .all(|i| !in_pool.contains(&i.prev.txid) || done.contains(&i.prev.txid))
                });
                if ready.is_empty() {
                    // cannot happen in a consistent pool; keep the rest as is
                    ordered.extend(wait);
                    break;
                }
                for tx in ready {
                    done.insert(tx.txid());
                    ordered.push(tx);
                }
                left = wait;
            }
            ordered
        };
        let mut body = Vec::with_capacity(16 + txs.len() * 2048);
        body.extend_from_slice(MEMPOOL_MAGIC);
        body.extend_from_slice(&(txs.len() as u32).to_le_bytes());
        for tx in &txs {
            let raw = tx.encode();
            body.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            body.extend_from_slice(&raw);
        }
        let path = self.datadir.join(MEMPOOL_FILE);
        let tmp = self.datadir.join(format!("{MEMPOOL_FILE}.new"));
        let written = std::fs::write(&tmp, &body).and_then(|_| std::fs::rename(&tmp, &path));
        if let Err(err) = written {
            self.mempool_dirty.store(true, Ordering::Relaxed);
            return Err(err.to_string());
        }
        Ok(path)
    }

    /// Reads `mempool.dat` back through the normal mempool checks. Returns
    /// (restored, dropped): a transaction is dropped when a block already
    /// holds it, it conflicts, or its inputs are gone.
    fn load_mempool(&self) -> (usize, usize) {
        let Ok(body) = std::fs::read(self.datadir.join(MEMPOOL_FILE)) else {
            return (0, 0);
        };
        if body.len() < 12 || &body[..8] != MEMPOOL_MAGIC {
            eprintln!("mempool: {MEMPOOL_FILE} is not a Canary mempool file; ignored");
            return (0, 0);
        }
        let count = u32::from_le_bytes([body[8], body[9], body[10], body[11]]) as usize;
        let mut at = 12;
        let mut txs = Vec::new();
        for _ in 0..count {
            let Some(len) = body.get(at..at + 4) else {
                break;
            };
            let len = u32::from_le_bytes([len[0], len[1], len[2], len[3]]) as usize;
            let Some(raw) = body.get(at + 4..at + 4 + len) else {
                break;
            };
            at += 4 + len;
            if let Ok(tx) = Tx::decode(raw) {
                txs.push(tx);
            }
        }
        let total = txs.len();
        let chain = self.chain.lock().unwrap();
        let mut pool = self.mempool.lock().unwrap();
        // Parents come first in the file; a few passes also cover files
        // written in another order.
        for _ in 0..4 {
            let mut retry = Vec::new();
            for tx in txs {
                if chain.tx_block(&tx.txid()).is_some() {
                    continue;
                }
                if pool.insert(&chain, tx.clone()).is_err() {
                    retry.push(tx);
                }
            }
            if retry.is_empty() {
                break;
            }
            txs = retry;
        }
        let restored = pool.len();
        (restored, total - restored)
    }

    /// The mempool transactions that spend this wallet's coins: payments the
    /// wallet made and has not seen confirmed yet.
    fn wallet_unconfirmed(&self) -> Vec<Tx> {
        let owned: HashSet<Script> = {
            let slot = self.wallet.lock().unwrap();
            let Some(wallet) = slot.as_ref() else {
                return Vec::new();
            };
            wallet.scripts().into_iter().collect()
        };
        let chain = self.chain.lock().unwrap();
        let pool = self.mempool.lock().unwrap();
        let mut out: Vec<Tx> = pool
            .iter()
            .filter(|tx| {
                tx.inputs.iter().any(|input| {
                    crate::explorer_http::resolve_prevout(
                        &chain,
                        Some(&pool),
                        &input.prev.txid,
                        input.prev.vout,
                    )
                    .is_some_and(|(script, _)| owned.contains(&script))
                })
            })
            .cloned()
            .collect();
        out.sort_by_key(|tx| tx.txid());
        out
    }

    /// Announces the wallet's unconfirmed payments to every peer again.
    fn resend_wallet_txs(&self) -> Vec<Hash> {
        *self.resent_at.lock().unwrap() = Instant::now();
        let txs = self.wallet_unconfirmed();
        txs.into_iter()
            .map(|tx| {
                let id = tx.txid();
                self.announce(Cmd::AnnounceTx(tx.encode()));
                id
            })
            .collect()
    }

    fn load_locks(&self) {
        let Ok(text) = std::fs::read_to_string(self.datadir.join(LOCKS_FILE)) else {
            return;
        };
        let Ok(list) = serde_json::from_str::<Vec<serde_json::Value>>(&text) else {
            return;
        };
        let mut locked = self.locked.lock().unwrap();
        for item in list {
            let txid = item["txid"].as_str().and_then(|t| hex::decode(t).ok());
            let vout = item["vout"].as_u64();
            if let (Some(txid), Some(vout)) = (txid, vout) {
                if let Ok(txid) = <[u8; 32]>::try_from(txid) {
                    locked.insert(
                        OutPoint {
                            txid: Hash(txid),
                            vout: vout as u32,
                        },
                        true,
                    );
                }
            }
        }
    }

    fn save_locks(&self) -> Result<(), String> {
        let mut list: Vec<(String, u32)> = self
            .locked
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, persistent)| **persistent)
            .map(|(op, _)| (hex::encode(op.txid.0), op.vout))
            .collect();
        list.sort();
        let body: Vec<serde_json::Value> = list
            .into_iter()
            .map(|(txid, vout)| serde_json::json!({ "txid": txid, "vout": vout }))
            .collect();
        let path = self.datadir.join(LOCKS_FILE);
        let tmp = self.datadir.join(format!("{LOCKS_FILE}.new"));
        std::fs::write(
            &tmp,
            serde_json::to_vec_pretty(&body).map_err(|e| e.to_string())?,
        )
        .and_then(|_| std::fs::rename(&tmp, &path))
        .map_err(|e| e.to_string())
    }

    fn reserved(&self) -> HashSet<OutPoint> {
        let pool = self.mempool.lock().unwrap();
        pool.iter()
            .flat_map(|tx| tx.inputs.iter().map(|input| input.prev.clone()))
            .collect()
    }

    fn send(&self, to: &str, amount: &str) -> Result<String, String> {
        self.send_scheme(to, amount, None)
    }

    fn issue_token(&self, name: &str, ticker: &str, supply: u64) -> Result<String, String> {
        let skip = self.reserved();
        let tx = {
            let mut slot = self.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("no wallet")?;
            let chain = self.chain.lock().unwrap();
            let tx = wallet
                .issue_token(&chain, name, ticker, supply, &skip)
                .map_err(|e| e.to_string())?;
            drop(chain);
            Self::save_wallet(wallet, &self.wallet_path)?;
            tx
        };
        let id = self.accept_tx(tx, true)?;
        self.touch();
        Ok(hex::encode(id.0))
    }

    fn send_token(&self, id: &str, to: &str, amount: u64) -> Result<String, String> {
        let token = parse_token_id(id)?;
        let skip = self.reserved();
        let tx = {
            let mut slot = self.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("no wallet")?;
            let chain = self.chain.lock().unwrap();
            let hrp = canary_crypto::address_hrp(to).map_err(|e| e.to_string())?;
            if hrp != self.params.hrp {
                return Err("that address is for a different Canary network".into());
            }
            let tx = wallet
                .send_token(&chain, token, to, amount, &skip)
                .map_err(|e| e.to_string())?;
            drop(chain);
            Self::save_wallet(wallet, &self.wallet_path)?;
            tx
        };
        let txid = self.accept_tx(tx, true)?;
        self.touch();
        Ok(hex::encode(txid.0))
    }

    fn burn_token(&self, id: &str, amount: u64) -> Result<String, String> {
        let token = parse_token_id(id)?;
        let skip = self.reserved();
        let tx = {
            let mut slot = self.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("no wallet")?;
            let chain = self.chain.lock().unwrap();
            let tx = wallet
                .burn_token(&chain, token, amount, &skip)
                .map_err(|e| e.to_string())?;
            drop(chain);
            Self::save_wallet(wallet, &self.wallet_path)?;
            tx
        };
        let txid = self.accept_tx(tx, true)?;
        self.touch();
        Ok(hex::encode(txid.0))
    }

    fn submit_wallet_tx(&self, tx: canary_consensus::Tx) -> Result<String, String> {
        let raw = hex::encode(tx.encode());
        match self.accept_tx(tx, true) {
            Ok(txid) => {
                self.touch();
                Ok(hex::encode(txid.0))
            }
            Err(err) => Err(format!("{err}; partial {raw}")),
        }
    }

    fn list_contracts(&self) -> Result<serde_json::Value, String> {
        let slot = self.wallet.lock().unwrap();
        let wallet = slot.as_ref().ok_or("no wallet")?;
        let chain = self.chain.lock().unwrap();
        let rows: Vec<_> = wallet
            .list_contracts(&chain)
            .into_iter()
            .map(|row| {
                serde_json::json!({
                    "txid": row.txid,
                    "vout": row.vout,
                    "kind": row.kind,
                    "height": row.height,
                    "feathers": row.feathers,
                    "detail": row.detail,
                    "role": row.role,
                })
            })
            .collect();
        Ok(serde_json::json!({
            "contracts_active": chain.contracts_active(),
            "contracts_activation_mtp_ms": chain.params().contracts_activation_mtp_ms,
            "contracts": rows,
        }))
    }

    fn create_escrow(
        &self,
        buyer: &str,
        seller: &str,
        arbiter: &str,
        amount: u64,
        timeout_blocks: u32,
        claim_blocks: u32,
        token: Option<(Hash, u64)>,
    ) -> Result<String, String> {
        let skip = self.reserved();
        let tx = {
            let mut slot = self.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("no wallet")?;
            let chain = self.chain.lock().unwrap();
            let tx = wallet
                .create_escrow(
                    &chain,
                    buyer,
                    seller,
                    arbiter,
                    amount,
                    token,
                    timeout_blocks,
                    claim_blocks,
                    &skip,
                )
                .map_err(|e| e.to_string())?;
            drop(chain);
            Self::save_wallet(wallet, &self.wallet_path)?;
            tx
        };
        self.submit_wallet_tx(tx)
    }

    fn create_multi(
        &self,
        threshold: u8,
        signers: Vec<String>,
        amount: u64,
        token: Option<(Hash, u64)>,
    ) -> Result<String, String> {
        let skip = self.reserved();
        let tx = {
            let mut slot = self.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("no wallet")?;
            let chain = self.chain.lock().unwrap();
            let tx = wallet
                .create_multi(&chain, threshold, &signers, amount, token, &skip)
                .map_err(|e| e.to_string())?;
            drop(chain);
            Self::save_wallet(wallet, &self.wallet_path)?;
            tx
        };
        self.submit_wallet_tx(tx)
    }

    fn create_swap(
        &self,
        offer_id: Option<&str>,
        offer_amount: u64,
        want_id: Option<&str>,
        want_amount: u64,
        expiry_blocks: u32,
    ) -> Result<String, String> {
        let offer = match offer_id {
            Some(id) if !id.is_empty() && id != "CANARY" => Some(parse_token_id(id)?),
            _ => None,
        };
        let want = match want_id {
            Some(id) if !id.is_empty() && id != "CANARY" => Some(parse_token_id(id)?),
            _ => None,
        };
        let skip = self.reserved();
        let tx = {
            let mut slot = self.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("no wallet")?;
            let chain = self.chain.lock().unwrap();
            let tx = wallet
                .create_swap(
                    &chain,
                    offer,
                    offer_amount,
                    want,
                    want_amount,
                    expiry_blocks,
                    &skip,
                )
                .map_err(|e| e.to_string())?;
            drop(chain);
            Self::save_wallet(wallet, &self.wallet_path)?;
            tx
        };
        self.submit_wallet_tx(tx)
    }

    fn spend_escrow(&self, txid: &str, vout: u32, action: &str) -> Result<String, String> {
        let id = parse_token_id(txid)?;
        let skip = self.reserved();
        let tx = {
            let mut slot = self.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("no wallet")?;
            let chain = self.chain.lock().unwrap();
            let tx = wallet
                .spend_escrow(&chain, id, vout, action, &skip)
                .map_err(|e| e.to_string())?;
            drop(chain);
            Self::save_wallet(wallet, &self.wallet_path)?;
            tx
        };
        self.submit_wallet_tx(tx)
    }

    fn spend_multi(&self, txid: &str, vout: u32, address: &str) -> Result<String, String> {
        let id = parse_token_id(txid)?;
        let skip = self.reserved();
        let tx = {
            let mut slot = self.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("no wallet")?;
            let chain = self.chain.lock().unwrap();
            let hrp = canary_crypto::address_hrp(address).map_err(|e| e.to_string())?;
            if hrp != self.params.hrp {
                return Err("that address is for a different Canary network".into());
            }
            let tx = wallet
                .spend_multi(&chain, id, vout, address, &skip)
                .map_err(|e| e.to_string())?;
            drop(chain);
            Self::save_wallet(wallet, &self.wallet_path)?;
            tx
        };
        self.submit_wallet_tx(tx)
    }

    fn fill_swap(&self, txid: &str, vout: u32) -> Result<String, String> {
        let id = parse_token_id(txid)?;
        let skip = self.reserved();
        let tx = {
            let mut slot = self.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("no wallet")?;
            let chain = self.chain.lock().unwrap();
            let tx = wallet
                .fill_swap(&chain, id, vout, &skip)
                .map_err(|e| e.to_string())?;
            drop(chain);
            Self::save_wallet(wallet, &self.wallet_path)?;
            tx
        };
        self.submit_wallet_tx(tx)
    }

    fn cancel_swap(&self, txid: &str, vout: u32) -> Result<String, String> {
        let id = parse_token_id(txid)?;
        let skip = self.reserved();
        let tx = {
            let mut slot = self.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("no wallet")?;
            let chain = self.chain.lock().unwrap();
            let tx = wallet
                .cancel_swap(&chain, id, vout, &skip)
                .map_err(|e| e.to_string())?;
            drop(chain);
            Self::save_wallet(wallet, &self.wallet_path)?;
            tx
        };
        self.submit_wallet_tx(tx)
    }

    fn export_watch(&self) -> Result<String, String> {
        let mut slot = self.wallet.lock().unwrap();
        let wallet = slot.as_mut().ok_or("no wallet")?;
        let text = wallet.export_watch().map_err(|e| e.to_string())?;
        Self::save_wallet(wallet, &self.wallet_path)?;
        self.touch();
        Ok(text)
    }

    fn load_watch(&self, text: &str) -> Result<(), String> {
        if self.wallet_path.exists() {
            return Err(
                "this datadir has a seed wallet; load a watch file only on a machine without wallet.json"
                    .into(),
            );
        }
        let mut wallet = canary_wallet::Wallet::from_watch(text).map_err(|e| e.to_string())?;
        wallet.set_hrp(&self.params.hrp);
        Self::save_wallet(&wallet, &self.wallet_path)?;
        *self.wallet.lock().unwrap() = Some(wallet);
        self.touch();
        Ok(())
    }

    fn prepare_request(
        &self,
        kind: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let skip = self.reserved();
        let mut slot = self.wallet.lock().unwrap();
        let wallet = slot.as_mut().ok_or("no wallet")?;
        let chain = self.chain.lock().unwrap();
        let request = wallet
            .prepare(&chain, |wallet| {
                prepare_kind(wallet, &chain, kind, args, &skip)
            })
            .map_err(|e| e.to_string())?;
        drop(chain);
        Self::save_wallet(wallet, &self.wallet_path)?;
        serde_json::to_value(request).map_err(|e| e.to_string())
    }

    fn sign_offline(&self, raw: &str, confirm: &str) -> Result<serde_json::Value, String> {
        let request = canary_wallet::request_from_json(raw).map_err(|e| e.to_string())?;
        let mut slot = self.wallet.lock().unwrap();
        let wallet = slot.as_mut().ok_or("no wallet")?;
        let genesis = self.chain.lock().unwrap().genesis();
        let signed = wallet
            .sign_offline(&request, &genesis, confirm)
            .map_err(|e| e.to_string())?;
        self.touch();
        serde_json::to_value(signed).map_err(|e| e.to_string())
    }

    fn submit_signed(&self, raw: &str, signed_hex: &str) -> Result<String, String> {
        let request = canary_wallet::request_from_json(raw).map_err(|e| e.to_string())?;
        let (tx, complete) = {
            let chain = self.chain.lock().unwrap();
            canary_wallet::verify_signed(&chain, &request, signed_hex).map_err(|e| e.to_string())?
        };
        if !complete {
            return Ok(format!("partial {}", hex::encode(tx.encode())));
        }
        let id = self.accept_tx(tx, true)?;
        self.touch();
        Ok(hex::encode(id.0))
    }

    fn sign_contract(&self, raw_hex: &str) -> Result<String, String> {
        let mut slot = self.wallet.lock().unwrap();
        let wallet = slot.as_mut().ok_or("no wallet")?;
        let chain = self.chain.lock().unwrap();
        let tx = wallet
            .sign_contract(&chain, raw_hex)
            .map_err(|e| e.to_string())?;
        Ok(hex::encode(tx.encode()))
    }

    fn send_scheme(&self, to: &str, amount: &str, scheme: Option<&str>) -> Result<String, String> {
        let skip = self.spend_skip();
        let only = match scheme {
            Some(name) if !name.trim().is_empty() => Some(parse_scheme_id(name)?),
            _ => None,
        };
        let tx = {
            let mut slot = self.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("no wallet")?;
            let chain = self.chain.lock().unwrap();
            let hrp = canary_crypto::address_hrp(to).map_err(|e| e.to_string())?;
            if hrp != self.params.hrp {
                return Err("that address is for a different Canary network".into());
            }
            let tx = wallet
                .send_canary_scheme(&chain, to, amount, &skip, only)
                .map_err(|e| e.to_string())?;
            drop(chain);
            Self::save_wallet(wallet, &self.wallet_path)?;
            tx
        };
        let id = self.accept_tx(tx, true)?;
        self.touch();
        Ok(hex::encode(id.0))
    }

    fn set_mining(&self, on: bool) -> Result<(), String> {
        if on {
            if self.payout.lock().unwrap().is_none() {
                let scheme = self.chain.lock().unwrap().healthy_scheme();
                let mut slot = self.wallet.lock().unwrap();
                let wallet = slot.as_mut().ok_or("create a wallet before mining")?;
                if wallet.receive_address().is_none() {
                    wallet.ensure_receive(scheme).map_err(|e| e.to_string())?;
                }
                let script = wallet.mining_script().map_err(|e| e.to_string())?;
                Self::save_wallet(wallet, &self.wallet_path)?;
                *self.payout.lock().unwrap() = Some(script);
            }
        }
        self.mine_requested.store(on, Ordering::Relaxed);
        self.mining.store(on, Ordering::Relaxed);
        if !on {
            self.mine_until.store(0, Ordering::Relaxed);
        }
        self.touch();
        Ok(())
    }

    fn set_payout_address(&self, address: &str) -> Result<(), String> {
        let hrp = canary_crypto::address_hrp(address).map_err(|e| e.to_string())?;
        if hrp != self.params.hrp {
            return Err("that address is for a different Canary network".into());
        }
        let script = canary_wallet::script_from_address(address).map_err(|e| e.to_string())?;
        *self.payout.lock().unwrap() = Some(script);
        if let Some(wallet) = self.wallet.lock().unwrap().as_mut() {
            if wallet.is_unlocked() {
                let _ = wallet.set_mining_payout(address);
                let _ = Self::save_wallet(wallet, &self.wallet_path);
            }
        }
        Ok(())
    }

    fn set_pause_without_peers(&self, on: bool) {
        self.pause_without_peers.store(on, Ordering::Relaxed);
    }

    fn paused_for_peers(&self) -> bool {
        self.pause_without_peers.load(Ordering::Relaxed)
            && self.peers.lock().unwrap().is_empty()
            && self.mine_requested.load(Ordering::Relaxed)
    }

    fn peer_count_now(&self) -> usize {
        self.peers.lock().unwrap().len()
    }

    fn set_miner_config(&self, threads: usize, eco: bool) -> usize {
        let threads = if threads == 0 {
            canary_miner::default_threads()
        } else {
            threads.clamp(1, 64)
        };
        self.threads.store(threads, Ordering::Relaxed);
        self.eco.store(eco, Ordering::Relaxed);
        threads
    }

    fn set_autolock(&self, seconds: u64) -> u64 {
        let seconds = seconds.clamp(60, 86_400);
        self.autolock_secs.store(seconds, Ordering::Relaxed);
        seconds
    }

    fn net_banned(&self) -> u64 {
        self.banned.load(Ordering::Relaxed)
    }
}

fn parse_token_id(text: &str) -> Result<Hash, String> {
    let bytes =
        hex::decode(text.trim()).map_err(|_| "token id must be 64 hex characters".to_string())?;
    if bytes.len() != 32 {
        return Err("token id must be 64 hex characters".into());
    }
    let mut id = [0u8; 32];
    id.copy_from_slice(&bytes);
    Ok(Hash(id))
}

fn arg_text(args: &serde_json::Value, index: usize) -> Result<String, String> {
    args.get(index)
        .and_then(|value| value.as_str())
        .map(str::to_string)
        .ok_or_else(|| format!("missing argument {index}"))
}

fn arg_u64(args: &serde_json::Value, index: usize) -> Result<u64, String> {
    if let Some(value) = args.get(index).and_then(|value| value.as_u64()) {
        return Ok(value);
    }
    arg_text(args, index)?
        .parse()
        .map_err(|_| format!("bad number at {index}"))
}

fn arg_u32(args: &serde_json::Value, index: usize) -> Result<u32, String> {
    let value = arg_u64(args, index)?;
    u32::try_from(value).map_err(|_| format!("bad number at {index}"))
}

fn prepare_kind(
    wallet: &mut Wallet,
    chain: &canary_consensus::Chain,
    kind: &str,
    args: &serde_json::Value,
    skip: &HashSet<OutPoint>,
) -> Result<canary_consensus::Tx, canary_wallet::WalletError> {
    let fail = |message: String| canary_wallet::WalletError::Message(message);
    match kind {
        "send" => wallet.send_canary(
            chain,
            &arg_text(args, 0).map_err(fail)?,
            &arg_text(args, 1).map_err(fail)?,
            skip,
        ),
        "sendtoken" => wallet.send_token(
            chain,
            parse_token_id(&arg_text(args, 0).map_err(fail)?).map_err(fail)?,
            &arg_text(args, 1).map_err(fail)?,
            arg_u64(args, 2).map_err(fail)?,
            skip,
        ),
        "issuetoken" => wallet.issue_token(
            chain,
            &arg_text(args, 0).map_err(fail)?,
            &arg_text(args, 1).map_err(fail)?,
            arg_u64(args, 2).map_err(fail)?,
            skip,
        ),
        "burntoken" => wallet.burn_token(
            chain,
            parse_token_id(&arg_text(args, 0).map_err(fail)?).map_err(fail)?,
            arg_u64(args, 1).map_err(fail)?,
            skip,
        ),
        "createescrow" => {
            let token_id = arg_text(args, 6).unwrap_or_default();
            let token = if token_id.trim().is_empty() {
                None
            } else {
                Some((
                    parse_token_id(&token_id).map_err(fail)?,
                    arg_u64(args, 7).map_err(fail)?,
                ))
            };
            wallet.create_escrow(
                chain,
                &arg_text(args, 0).map_err(fail)?,
                &arg_text(args, 1).map_err(fail)?,
                &arg_text(args, 2).map_err(fail)?,
                arg_u64(args, 3).map_err(fail)?,
                token,
                arg_u32(args, 4).map_err(fail)?,
                arg_u32(args, 5).map_err(fail)?,
                skip,
            )
        }
        "createmulti" => {
            let signers = if let Some(list) = args.get(1).and_then(|value| value.as_array()) {
                list.iter()
                    .map(|item| item.as_str().unwrap_or("").to_string())
                    .collect::<Vec<_>>()
            } else {
                arg_text(args, 1)
                    .map_err(fail)?
                    .split(',')
                    .map(|item| item.trim().to_string())
                    .filter(|item| !item.is_empty())
                    .collect()
            };
            wallet.create_multi(
                chain,
                arg_u64(args, 0).map_err(fail)? as u8,
                &signers,
                arg_u64(args, 2).map_err(fail)?,
                None,
                skip,
            )
        }
        "createswap" => {
            let offer = arg_text(args, 0).unwrap_or_default();
            let want = arg_text(args, 2).unwrap_or_default();
            let offer_id = if offer.is_empty() || offer == "CANARY" {
                None
            } else {
                Some(parse_token_id(&offer).map_err(fail)?)
            };
            let want_id = if want.is_empty() || want == "CANARY" {
                None
            } else {
                Some(parse_token_id(&want).map_err(fail)?)
            };
            wallet.create_swap(
                chain,
                offer_id,
                arg_u64(args, 1).map_err(fail)?,
                want_id,
                arg_u64(args, 3).map_err(fail)?,
                arg_u32(args, 4).map_err(fail)?,
                skip,
            )
        }
        "spendescrow" => wallet.spend_escrow(
            chain,
            parse_token_id(&arg_text(args, 0).map_err(fail)?).map_err(fail)?,
            arg_u32(args, 1).map_err(fail)?,
            &arg_text(args, 2).map_err(fail)?,
            skip,
        ),
        "spendmulti" => wallet.spend_multi(
            chain,
            parse_token_id(&arg_text(args, 0).map_err(fail)?).map_err(fail)?,
            arg_u32(args, 1).map_err(fail)?,
            &arg_text(args, 2).map_err(fail)?,
            skip,
        ),
        "fillswap" => wallet.fill_swap(
            chain,
            parse_token_id(&arg_text(args, 0).map_err(fail)?).map_err(fail)?,
            arg_u32(args, 1).map_err(fail)?,
            skip,
        ),
        "cancelswap" => wallet.cancel_swap(
            chain,
            parse_token_id(&arg_text(args, 0).map_err(fail)?).map_err(fail)?,
            arg_u32(args, 1).map_err(fail)?,
            skip,
        ),
        _ => Err(fail("unknown prepare kind".into())),
    }
}

fn note_mine(shared: &Shared, tries: u64, tickets: u64, elapsed_ms: u64, found: bool) {
    let mut stats = shared.miner_stats.lock().unwrap();
    stats.attempts = stats.attempts.saturating_add(tries);
    stats.tickets = stats.tickets.saturating_add(tickets);
    stats.mining_ms = stats.mining_ms.saturating_add(elapsed_ms);
    if found {
        stats.blocks = stats.blocks.saturating_add(1);
        let now = Instant::now();
        if let Some(prev) = stats.last_block_at {
            stats.last_interval_ms = Some(now.duration_since(prev).as_millis() as u64);
        }
        stats.last_block_at = Some(now);
    }
}

fn random_cookie() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|e| e.to_string())?;
    Ok(hex::encode(bytes))
}

fn write_cookie(path: &Path, cookie: &str) -> Result<(), String> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| e.to_string())?;
    writeln!(file, "__cookie__:{cookie}").map_err(|e| e.to_string())
}

/// Cookie secret from `datadir/rpc.cookie`. The file is `__cookie__:<hex>`.
pub fn read_rpc_cookie(datadir: &Path) -> Result<String, String> {
    let bytes = std::fs::read(datadir.join("rpc.cookie")).map_err(|e| e.to_string())?;
    parse_rpc_cookie(&bytes)
}

fn parse_rpc_cookie(bytes: &[u8]) -> Result<String, String> {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let text = std::str::from_utf8(bytes).map_err(|_| "rpc.cookie is not text".to_string())?;
    let line = text
        .trim_start_matches('\u{feff}')
        .lines()
        .next()
        .unwrap_or("")
        .trim();
    let Some(secret) = line.strip_prefix("__cookie__:") else {
        return Err("rpc.cookie is not in the expected form".into());
    };
    let secret = secret.trim();
    if secret.is_empty() {
        return Err("rpc.cookie has no password".into());
    }
    Ok(secret.to_string())
}

/// JSON-RPC against a local node. `cookie` is the secret, not the file line.
pub fn rpc_call(
    addr: SocketAddr,
    cookie: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    rpc::request(addr, "__cookie__", cookie, method, params)
}

/// JSON-RPC with an explicit user and password.
pub fn rpc_call_as(
    addr: SocketAddr,
    user: &str,
    password: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    rpc::request(addr, user, password, method, params)
}

/// Lines from a seed file. Blank lines and `#` comments are skipped.
/// A `dns:` prefix is removed; the name then uses the network p2p port.
pub fn read_seed_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.strip_prefix("dns:").unwrap_or(line).to_string())
        .collect()
}

/// Seeds in `path`. A missing file is an empty list.
pub fn read_seed_file(path: &Path) -> Result<Vec<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(read_seed_lines(&text)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(err.to_string()),
    }
}

/// Drop remembered addresses that other nodes cannot dial.
pub fn scrub_peer_file(path: &Path) -> Result<(), String> {
    merge_peer_file(path, &[])
}

/// Remember addresses that were actually reachable. Private and carrier-grade
/// addresses are left out, and so are the wallet and explorer ports.
pub fn merge_peer_file(path: &Path, addrs: &[String]) -> Result<(), String> {
    let original = read_seed_file(path).unwrap_or_default();
    let mut known = Vec::new();
    for addr in original {
        if let Some(addr) = canary_p2p::shareable_peer(&addr) {
            if !known.contains(&addr) {
                known.push(addr);
            }
        }
    }
    let mut changed = known.len() != read_seed_file(path).unwrap_or_default().len();
    for addr in addrs {
        let Some(addr) = canary_p2p::shareable_peer(addr) else {
            continue;
        };
        if known.iter().any(|have| have == &addr) {
            continue;
        }
        known.push(addr);
        changed = true;
    }
    if !changed {
        return Ok(());
    }
    if known.len() > 64 {
        let drop_n = known.len() - 64;
        known.drain(0..drop_n);
    }
    let mut body = String::from("# Peers learned from the network. One multiaddr per line.\n");
    for addr in &known {
        body.push_str(addr);
        body.push('\n');
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(path, body).map_err(|e| e.to_string())?;
    Ok(())
}

/// Append `seed` to `path` when that peer is not already listed. Returns
/// whether a new line was written.
pub fn append_seed_line(path: &Path, seed: &str) -> Result<bool, String> {
    let seed = seed.trim();
    if seed.is_empty() || seed.starts_with('#') {
        return Err("empty seed".into());
    }
    if seed.contains('\n') || seed.contains('\r') {
        return Err("seed must be one line".into());
    }
    let key = seed.strip_prefix("dns:").unwrap_or(seed);
    if read_seed_file(path)?.iter().any(|line| line == key) {
        return Ok(false);
    }
    let mut body = if path.exists() {
        std::fs::read_to_string(path).map_err(|e| e.to_string())?
    } else {
        "# One peer per line: host:port or a multiaddr.\n# A Railway TCP proxy uses its public port, not 18620.\n"
            .to_string()
    };
    if !body.is_empty() && !body.ends_with('\n') {
        body.push('\n');
    }
    body.push_str(seed);
    body.push('\n');
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(path, body).map_err(|e| e.to_string())?;
    Ok(true)
}

/// The first public seed written into a desktop install. The hostname is kept
/// so a change of the proxy address does not leave a stale IP behind.
pub const PUBLIC_SEED: &str = "iriguchi.proxy.rlwy.net:29867";

/// Second live Railway seed.
pub const PUBLIC_SEED_B: &str = "reseau.proxy.rlwy.net:32116";

/// Default mainnet seeds. Both hostnames stay names so a proxy IP change
/// does not strand a compiled-in address.
pub const PUBLIC_SEEDS: &[&str] = &[PUBLIC_SEED, PUBLIC_SEED_B];

/// Make sure `path` contains both public seeds. A missing file is created.
/// An existing file keeps every line and gains any missing seed.
pub fn ensure_public_seed(path: &Path) -> Result<bool, String> {
    if !path.exists() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut body = String::from(
            "# One peer per line: host:port or a multiaddr.\n\
             # The public seeds use their proxy ports, not 18620.\n",
        );
        for seed in PUBLIC_SEEDS {
            body.push_str(seed);
            body.push('\n');
        }
        std::fs::write(path, body).map_err(|e| e.to_string())?;
        return Ok(true);
    }
    let mut changed = false;
    for seed in PUBLIC_SEEDS {
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        if text_has_seed(&text, seed) {
            continue;
        }
        append_seed_line(path, seed)?;
        changed = true;
    }
    Ok(changed)
}

fn text_has_seed(text: &str, seed: &str) -> bool {
    read_seed_lines(text)
        .iter()
        .any(|line| line_is_seed(line, seed))
}

fn line_is_seed(line: &str, seed: &str) -> bool {
    let line = line.trim();
    if line.eq_ignore_ascii_case(seed) {
        return true;
    }
    let Some((host, port)) = seed.rsplit_once(':') else {
        return false;
    };
    let lower = line.to_ascii_lowercase();
    let needle = format!("{host}/tcp/{port}");
    lower
        .strip_prefix("/dns4/")
        .or_else(|| lower.strip_prefix("/dns6/"))
        .or_else(|| lower.strip_prefix("/dns/"))
        .is_some_and(|rest| rest.starts_with(&needle))
}

/// True when hashing should wait because mining is on, pause-without-peers is
/// set, and no peer is connected.
pub fn mining_paused_without_peers(mining: bool, pause: bool, peers: usize) -> bool {
    mining && pause && peers == 0
}

/// `seed` is a multiaddr, `host:port`, or a DNS name. A hostname stays a
/// hostname. An IP is written as a numeric multiaddr. DNS uses the network
/// p2p port when the line has no port.
pub fn resolve_seed(seed: &str, default_port: u16) -> Option<String> {
    let seed = seed.trim();
    if seed.is_empty() || seed.starts_with('#') {
        return None;
    }
    if seed.starts_with('/') {
        return Some(seed.to_string());
    }
    let (host, port) = match seed.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && !host.contains(':') => {
            (host, port.parse().unwrap_or(default_port))
        }
        _ => (seed, default_port),
    };
    let host = host.trim_matches(['[', ']']);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(ip) => Some(format!("/ip4/{ip}/tcp/{port}")),
            IpAddr::V6(ip) => Some(format!("/ip6/{ip}/tcp/{port}")),
        };
    }
    if canary_p2p::acceptable_dns_name(host) {
        Some(format!("/dns4/{host}/tcp/{port}"))
    } else {
        None
    }
}

/// Wall-clock networks reject a timestamp more than two hours ahead. Devnet
/// stamps blocks from the parent, so the check uses the later of the wall and
/// the block time and a synthetic chain still connects.
pub fn validation_now(wall_clock: bool, wall_ms: u64, block_time: u64) -> u64 {
    if wall_clock {
        wall_ms
    } else {
        wall_ms.max(block_time)
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Three local nodes peer, mine, and confirm a Falcon-512 payment.
pub fn run_devnet() -> Result<String, String> {
    let root = std::env::temp_dir().join(format!("canary-devnet-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let mk = |name: &str| NodeConfig {
        datadir: root.join(name),
        rpc_port: 0,
        params: NetworkParams::devnet(),
        fast_kdf: true,
        rpc_password: None,
        seeds: Vec::new(),
        listen_public: false,
        threads: 0,
        eco: false,
        public_addr: None,
        max_peers: 0,
        max_peers_per_ip: 0,
    };
    let a = Node::start(mk("a"))?;
    let b = Node::start(mk("b"))?;
    let c = Node::start(mk("c"))?;
    b.dial(a.listen());
    c.dial(a.listen());
    wait_until("peers", || {
        b.peer_count() >= 1 && c.peer_count() >= 1 && a.peer_count() >= 1
    })?;
    let phrase = a.create_wallet("devnet-password")?;
    assert_eq!(phrase.split_whitespace().count(), 24);
    b.create_wallet("devnet-password")?;
    let bob = b.new_address()?;
    a.set_mining(true)?;
    wait_until("a has matured coinbase", || a.height() >= 2)?;
    a.set_mining(false)?;
    let target = a.height();
    wait_until("peers catch the miner", || {
        b.height() >= target && c.height() >= target
    })?;
    let before = a.balance()?;
    if before == 0 {
        return Err("miner balance is still zero after two blocks".into());
    }
    let txid = a.send(&bob, "1")?;
    let mined_at = a.height();
    a.set_mining(true)?;
    wait_until("tx leaves mempool", || {
        a.shared.mempool.lock().unwrap().is_empty() && a.height() > mined_at
    })?;
    a.set_mining(false)?;
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(30) {
        if c.balance_of(&bob).ok() == Some(100_000_000) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if c.balance_of(&bob).ok() != Some(100_000_000) {
        return Err(format!(
            "payment timed out tx {txid} heights {}/{}/{} peers {}/{}/{} mempool {} note {}",
            a.height(),
            b.height(),
            c.height(),
            a.peer_count(),
            b.peer_count(),
            c.peer_count(),
            a.shared.mempool.lock().unwrap().len(),
            a.shared.note.lock().unwrap()
        ));
    }
    let info = a.rpc("getblockchaininfo", serde_json::json!([]))?;
    if info["result"]["network"] != "devnet" {
        return Err(format!("rpc network mismatch: {info}"));
    }
    let height = c.height();
    drop(c);
    let c2 = Node::start(mk("c"))?;
    if c2.height() < height {
        return Err(format!(
            "reload height {} lost blocks below {height}",
            c2.height()
        ));
    }
    if c2.balance_of(&bob)? != 100_000_000 {
        return Err(format!(
            "reloaded node lost the payment at height {}",
            c2.height()
        ));
    }
    let report = format!(
        "devnet ok: height {height}, paid 1 CANARY to {bob}, miner had {}, rpc {}",
        canary_primitives::format_canary(before),
        a.rpc_addr()
    );
    drop(a);
    drop(b);
    drop(c2);
    let _ = std::fs::remove_dir_all(&root);
    Ok(report)
}

/// Two testnet nodes mine with the default thread count. Reports the wall-clock
/// mark of each of the first twenty blocks. The lottery is set for one machine.
pub fn run_testnet_sample() -> Result<String, String> {
    let root = std::env::temp_dir().join(format!("canary-testnet-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let mut params = NetworkParams::testnet();
    params.genesis_time = now_ms().saturating_sub(1_000);
    let mk = |name: &str| NodeConfig {
        datadir: root.join(name),
        rpc_port: 0,
        params: params.clone(),
        fast_kdf: true,
        rpc_password: None,
        seeds: Vec::new(),
        listen_public: false,
        threads: 0,
        eco: false,
        public_addr: None,
        max_peers: 0,
        max_peers_per_ip: 0,
    };
    let a = Node::start(mk("a"))?;
    let b = Node::start(mk("b"))?;
    b.dial(a.listen());
    wait_until("testnet peers", || {
        a.peer_count() >= 1 && b.peer_count() >= 1
    })?;
    a.create_wallet("testnet-password")?;
    b.create_wallet("testnet-password")?;
    let started = Instant::now();
    a.set_mining(true)?;
    b.set_mining(true)?;
    let mut marks = Vec::new();
    let mut seen = 0u64;
    while started.elapsed() < Duration::from_secs(80 * 60) && marks.len() < 20 {
        let height = a.height();
        if height > seen {
            marks.push(started.elapsed().as_millis() as u64);
            seen = height;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    a.set_mining(false)?;
    b.set_mining(false)?;
    let target = a.height().max(b.height());
    let _ = wait_until("testnet peer height", || {
        a.height() >= target && b.height() >= target
    });
    let stats_a = a.shared.miner_stats.lock().unwrap();
    let stats_b = b.shared.miner_stats.lock().unwrap();
    let wall = stats_a.mining_ms.max(stats_b.mining_ms);
    let tickets = stats_a.tickets.saturating_add(stats_b.tickets);
    let per = if wall == 0 {
        0.0
    } else {
        tickets as f64 / (wall as f64 / 1000.0)
    };
    let report = format!(
        "testnet sample: height {} peer {} gaps_ms {:?} attempts {} tickets {} mining_ms {} tickets_per_s {:.2} blocks_found {} threads {} dimension {} odds {}",
        a.height(),
        b.height(),
        marks,
        stats_a.attempts.saturating_add(stats_b.attempts),
        tickets,
        wall,
        per,
        stats_a.blocks.saturating_add(stats_b.blocks),
        a.shared.threads.load(Ordering::Relaxed),
        params.initial_dimension,
        canary_consensus::LAUNCH_LOTTERY_ODDS
    );
    drop(stats_a);
    drop(stats_b);
    drop(a);
    drop(b);
    let _ = std::fs::remove_dir_all(&root);
    if marks.len() < 20 {
        return Err(report);
    }
    Ok(report)
}

fn wait_until(label: &str, mut pred: impl FnMut() -> bool) -> Result<(), String> {
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(90) {
        if pred() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(format!("{label} timed out"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use canary_p2p::HeaderPlan;
    use serde_json::json;

    #[test]
    fn future_blocks_use_the_wall_clock_only_on_wall_clock_networks() {
        let wall = 1_000_000u64;
        let ahead = wall + 3 * 60 * 60 * 1000;
        assert_eq!(validation_now(true, wall, ahead), wall);
        assert!(ahead > validation_now(true, wall, ahead) + 2 * 60 * 60 * 1000);
        assert_eq!(validation_now(false, wall, ahead), ahead);
        assert_eq!(validation_now(false, ahead, wall), ahead);
    }

    #[test]
    fn three_node_devnet_confirms_a_payment() {
        let report = run_devnet().unwrap();
        assert!(report.contains("devnet ok"), "{report}");
    }

    /// Local upgraded nodes accept the same blocks across the real 09:00 UTC
    /// activation. A node without the upgrade follows the prefix, then rejects
    /// the first block whose work only the new rule allows. Devnet proofs keep
    /// the run short; timestamps are the real activation window.
    #[test]
    fn upgraded_nodes_cross_the_0900_utc_activation_together() {
        use canary_consensus::{
            median_time_past, required_work, DifficultyUpgrade, DIFFICULTY_UPGRADE_MTP_MS,
        };

        let root = std::env::temp_dir().join(format!(
            "canary-fork-0900-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mut params = NetworkParams::devnet();
        params.target_spacing_ms = canary_consensus::ASERT_HALF_LIFE_MS;
        params.initial_target = canary_consensus::target_one_in(2);
        params.target_min = canary_consensus::target_one_in(8);
        params.difficulty_upgrade = Some(DifficultyUpgrade {
            activation_mtp_ms: DIFFICULTY_UPGRADE_MTP_MS,
            target_min: canary_consensus::target_one_in(1 << 40),
        });
        let mut old_params = params.clone();
        old_params.difficulty_upgrade = None;

        let mk = |name: &str, params: NetworkParams| NodeConfig {
            datadir: root.join(name),
            rpc_port: 0,
            params,
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        };
        let a = Node::start(mk("a", params.clone())).unwrap();
        let b = Node::start(mk("b", params.clone())).unwrap();
        let old = Node::start(mk("old", old_params.clone())).unwrap();
        b.dial(a.listen());
        old.dial(a.listen());
        wait_until("fork peers", || {
            a.peer_count() >= 1 && b.peer_count() >= 1 && old.peer_count() >= 1
        })
        .unwrap();

        let payout = Script::PayToKey {
            scheme: canary_primitives::SchemeId::Falcon512,
            pk_hash: canary_primitives::Hash::zero(),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let mut local = Chain::open(params.clone());
        let mut old_local = Chain::open(old_params.clone());
        let activation = DIFFICULTY_UPGRADE_MTP_MS;
        let mut time = activation - 30_000;
        let submit = |node: &Node, block: &Block| {
            node.rpc(
                "submitblock",
                serde_json::json!([hex::encode(block.encode())]),
            )
            .unwrap()
        };
        let accept_all = |block: &Block| {
            for node in [&a, &b, &old] {
                let accepted = submit(node, block);
                let status = accepted["result"]["result"].as_str().unwrap_or("");
                assert!(status == "extended" || status == "duplicate", "{accepted}");
            }
        };

        // Prefix: while both rules still agree, every node accepts the block.
        loop {
            let new_work = required_work(&params, &ancestors_for_tip(&local)).unwrap();
            let old_work = required_work(&old_params, &ancestors_for_tip(&old_local)).unwrap();
            if new_work != old_work {
                break;
            }
            let height = local.height() + 1;
            assert!(height < 80, "the two rules never diverged");
            let block = local
                .mine(payout.clone(), height, time, vec![], 1 << 20)
                .unwrap();
            local.consider(block.clone(), time).unwrap();
            old_local.consider(block.clone(), time).unwrap();
            accept_all(&block);
            time += 1_000;
        }
        assert!(median_time_past(&ancestors_for_tip(&local)) >= activation);
        assert_eq!(a.height(), b.height());
        assert_eq!(a.height(), old.height());

        let info_a = a.rpc("getblockchaininfo", serde_json::json!([])).unwrap();
        let info_b = b.rpc("getblockchaininfo", serde_json::json!([])).unwrap();
        assert_eq!(
            info_a["result"]["difficulty_upgrade"]["activation_mtp_ms"],
            DIFFICULTY_UPGRADE_MTP_MS
        );
        assert_eq!(
            info_b["result"]["difficulty_upgrade"]["activation_mtp_ms"],
            DIFFICULTY_UPGRADE_MTP_MS
        );

        // First block the rules disagree on: upgraded nodes take it, the old
        // node rejects it.
        let height = local.height() + 1;
        let new_block = local
            .mine(payout.clone(), height, time, vec![], 1 << 20)
            .unwrap();
        local.consider(new_block.clone(), time).unwrap();
        for node in [&a, &b] {
            let accepted = submit(node, &new_block);
            let status = accepted["result"]["result"].as_str().unwrap_or("");
            assert!(status == "extended" || status == "duplicate", "{accepted}");
        }
        let rejected = submit(&old, &new_block);
        assert!(
            rejected["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("unexpected work parameters"),
            "{rejected}"
        );
        time += 1_000;

        // A few faster blocks push difficulty past the old cap. Both upgraded
        // nodes stay on that tip.
        let old_cap = canary_consensus::target_one_in(8);
        for _ in 0..8 {
            let height = local.height() + 1;
            let block = local
                .mine(payout.clone(), height, time, vec![], 1 << 20)
                .unwrap();
            local.consider(block.clone(), time).unwrap();
            for node in [&a, &b] {
                let accepted = submit(node, &block);
                let status = accepted["result"]["result"].as_str().unwrap_or("");
                assert!(status == "extended" || status == "duplicate", "{accepted}");
            }
            time += 1_000;
        }
        let after = required_work(&params, &ancestors_for_tip(&local)).unwrap();
        assert!(hash_harder_than(&after.lottery_target, &old_cap));
        assert_eq!(a.height(), b.height());
        assert_eq!(
            a.rpc("getbestblockhash", serde_json::json!([])).unwrap()["result"],
            b.rpc("getbestblockhash", serde_json::json!([])).unwrap()["result"]
        );
        assert_eq!(
            a.rpc("getblockchaininfo", serde_json::json!([])).unwrap()["result"]
                ["difficulty_upgrade"]["active"],
            true
        );
        assert!(old.height() < a.height());
        let old_info = old.rpc("getblockchaininfo", serde_json::json!([])).unwrap();
        assert!(old_info["result"]["difficulty_upgrade"].is_null());

        drop(a);
        drop(b);
        drop(old);
        let _ = std::fs::remove_dir_all(&root);
    }

    fn ancestors_for_tip(chain: &Chain) -> Vec<canary_consensus::Header> {
        let mut out = Vec::new();
        let mut hash = chain.tip();
        loop {
            let header = chain.block(&hash).unwrap().header.clone();
            let prev = header.prev;
            out.push(header);
            if prev.is_zero() {
                break;
            }
            hash = prev;
        }
        out.reverse();
        out
    }

    fn hash_harder_than(left: &canary_primitives::Hash, right: &canary_primitives::Hash) -> bool {
        left.0 < right.0
    }

    #[test]
    fn testnet_two_blocks_report_wall_time() {
        if cfg!(debug_assertions) {
            // Dimension-16 tickets take about a tenth of a second in release
            // and much longer unoptimized. The launch lottery was measured
            // on a release build.
            eprintln!("testnet sample skipped in debug; run this test in release");
            return;
        }
        let report = run_testnet_sample().unwrap();
        assert!(report.contains("testnet sample"), "{report}");
        eprintln!("{report}");
    }

    #[test]
    fn peer_id_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("canary-peerid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = || NodeConfig {
            datadir: dir.clone(),
            rpc_port: 0,
            params: NetworkParams::devnet(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        };
        let first = Node::start(config()).unwrap();
        let first_id = peer_of(first.listen());
        drop(first);
        let second = Node::start(config()).unwrap();
        let second_id = peer_of(second.listen());
        assert_eq!(first_id, second_id);
        assert!(dir.join("p2p.key").is_file());
        drop(second);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn autolock_never_undoes_a_fresh_unlock() {
        let dir = std::env::temp_dir().join(format!("canary-autolock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let node = Node::start(NodeConfig {
            datadir: dir.clone(),
            rpc_port: 0,
            params: NetworkParams::devnet(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        })
        .expect("devnet starts");
        node.create_wallet("pw").unwrap();
        node.rpc("lock", serde_json::json!([])).unwrap();
        let limit = Duration::from_secs(2);
        std::thread::sleep(limit + Duration::from_millis(200));
        assert!(!node.shared.lock_if_idle(limit), "already locked");

        // The wallet has been idle past the limit. An unlock now must not be
        // undone by the next autolock pass.
        node.rpc("unlock", serde_json::json!(["pw"])).unwrap();
        assert!(!node.shared.lock_if_idle(limit));
        assert!(node.shared.wallet_status().1, "still unlocked");

        // Idle again: the autolock still works.
        std::thread::sleep(limit + Duration::from_millis(200));
        assert!(node.shared.lock_if_idle(limit));
        assert!(!node.shared.wallet_status().1, "locked after idling");
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mining_pauses_only_when_asked_and_no_peer_is_connected() {
        assert!(super::mining_paused_without_peers(true, true, 0));
        assert!(!super::mining_paused_without_peers(true, true, 1));
        assert!(!super::mining_paused_without_peers(true, false, 0));
        assert!(!super::mining_paused_without_peers(false, true, 0));
    }

    #[test]
    fn a_send_keeps_the_receive_and_payout_addresses() {
        let dir = std::env::temp_dir().join(format!("canary-payout-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let node = Node::start(NodeConfig {
            datadir: dir.clone(),
            rpc_port: 0,
            params: NetworkParams::devnet(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        })
        .expect("devnet starts");
        node.create_wallet("pw").unwrap();
        let receive = node
            .rpc("getreceivingaddress", serde_json::json!([]))
            .unwrap()["result"]
            .as_str()
            .unwrap()
            .to_string();
        node.rpc("setminingpayout", serde_json::json!([receive.clone()]))
            .unwrap();
        node.set_mining(true).unwrap();
        wait_until("mature coinbase", || node.height() >= 2).unwrap();
        node.set_mining(false).unwrap();
        let bob = {
            let other =
                std::env::temp_dir().join(format!("canary-payout-bob-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&other);
            let peer = Node::start(NodeConfig {
                datadir: other.clone(),
                rpc_port: 0,
                params: NetworkParams::devnet(),
                fast_kdf: true,
                rpc_password: None,
                seeds: Vec::new(),
                listen_public: false,
                threads: 1,
                eco: false,
                public_addr: None,
                max_peers: 0,
                max_peers_per_ip: 0,
            })
            .unwrap();
            peer.create_wallet("pw").unwrap();
            let addr = peer.new_address().unwrap();
            drop(peer);
            let _ = std::fs::remove_dir_all(&other);
            addr
        };
        node.send(&bob, "1").unwrap();
        let again = node
            .rpc("getreceivingaddress", serde_json::json!([]))
            .unwrap();
        assert_eq!(again["result"], receive);
        let payout = node.rpc("getminingpayout", serde_json::json!([])).unwrap();
        assert_eq!(payout["result"], receive);
        let listed = node.rpc("listaddresses", serde_json::json!([])).unwrap();
        let rows = listed["result"].as_array().unwrap();
        assert!(rows.iter().any(|row| row["kind"] == "Receive"));
        assert!(rows.iter().any(|row| row["kind"] == "Change"));
        node.rpc("setpausewithoutpeers", serde_json::json!([true]))
            .unwrap();
        node.set_mining(true).unwrap();
        let info = node.rpc("getmininginfo", serde_json::json!([])).unwrap();
        assert_eq!(info["result"]["mining"], true);
        assert_eq!(info["result"]["pause_without_peers"], true);
        assert_eq!(info["result"]["peers"], 0);
        assert_eq!(info["result"]["paused"], true);
        assert!(info["result"]["warning"]
            .as_str()
            .unwrap_or("")
            .contains("isolated fork"));
        node.set_mining(false).unwrap();
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn peer_of(listen: &str) -> String {
        listen
            .rsplit("/p2p/")
            .next()
            .filter(|id| !id.is_empty())
            .unwrap_or_else(|| panic!("listen address has no peer id: {listen}"))
            .to_string()
    }

    #[test]
    fn explorer_http_is_read_only_mainnet_data() {
        let dir = std::env::temp_dir().join(format!("canary-explorer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let node = Node::start(NodeConfig {
            datadir: dir.clone(),
            rpc_port: 0,
            params: NetworkParams::mainnet_draft(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 0,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        })
        .expect("mainnet starts");
        let bound = node
            .serve_explorer("127.0.0.1:0".parse().unwrap())
            .expect("explorer");
        let body = http_get(&bound, "GET", "/api/explorer");
        assert!(body.contains("\"network\":\"mainnet\""), "{body}");
        assert!(body.contains("2e3eda3849a528b9496cb3d9c258523dade38bbb1ee1a3e741e959c85d3bb1db"));
        assert!(body.contains("\"status\":\"green\""));
        assert!(body.contains("\"one_in\":\"2791\""));
        assert!(body.contains("\"display\":\"—\""), "{body}");
        assert!(body.contains("Not enough blocks yet"), "{body}");
        assert!(!body.to_lowercase().contains("cookie"));
        assert!(!body.contains("wallet"));
        let overview = http_json(&bound, "/api/explorer");
        assert_eq!(overview["tokens_active"], false);
        assert_eq!(overview["contracts_active"], false);
        assert_eq!(
            NetworkParams::mainnet_draft().tokens_activation_mtp_ms,
            Some(canary_consensus::TOKEN_CONTRACT_ACTIVATION_MTP_MS)
        );
        assert_eq!(
            NetworkParams::mainnet_draft().contracts_activation_mtp_ms,
            Some(canary_consensus::TOKEN_CONTRACT_ACTIVATION_MTP_MS)
        );
        assert_eq!(
            NetworkParams::testnet().tokens_activation_mtp_ms,
            Some(canary_consensus::TOKEN_CONTRACT_ACTIVATION_MTP_MS)
        );
        assert_eq!(
            NetworkParams::testnet().contracts_activation_mtp_ms,
            Some(canary_consensus::TOKEN_CONTRACT_ACTIVATION_MTP_MS)
        );
        assert!(NetworkParams::devnet().tokens_activation_mtp_ms.is_none());
        assert!(NetworkParams::devnet()
            .contracts_activation_mtp_ms
            .is_none());
        let denied = http_get(&bound, "POST", "/api/explorer");
        assert!(denied.contains("read requests"), "{denied}");
        let pool = http_get(&bound, "GET", "/api/mempool");
        assert!(pool.contains("\"count\":0"), "{pool}");
        assert!(pool.contains("\"txs\":[]"), "{pool}");
        assert!(pool.contains("\"limit\":20"), "{pool}");
        assert!(pool.contains("\"offset\":0"), "{pool}");
        assert!(pool.contains("\"has_more\":false"), "{pool}");
        let far = http_get(&bound, "GET", "/api/mempool?offset=401");
        assert!(far.contains("\"txs\":[]"), "{far}");
        assert!(far.contains("\"has_more\":false"), "{far}");
        assert!(!pool.to_lowercase().contains("cookie"));
        let denied_pool = http_get(&bound, "POST", "/api/mempool");
        assert!(denied_pool.contains("read requests"), "{denied_pool}");
        let missing = http_get(&bound, "GET", "/api/sendtoaddress");
        assert!(missing.contains("Not found"), "{missing}");
        let missing_tx = http_get(&bound, "GET", "/api/tx");
        assert!(missing_tx.contains("400"), "{missing_tx}");
        assert!(
            missing_tx.contains("Missing transaction id"),
            "{missing_tx}"
        );
        let bad_tx = http_get(&bound, "GET", "/api/tx?q=not-a-txid");
        assert!(bad_tx.contains("400"), "{bad_tx}");
        assert!(bad_tx.contains("not a transaction id"), "{bad_tx}");
        let unknown = http_get(
            &bound,
            "GET",
            "/api/tx?q=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        );
        assert!(unknown.contains("404"), "{unknown}");
        assert!(unknown.contains("not found"), "{unknown}");
        let denied_tx = http_get(&bound, "POST", "/api/tx");
        assert!(denied_tx.contains("read requests"), "{denied_tx}");
        let genesis = http_json(&bound, "/api/block?q=0");
        assert_eq!(genesis["height"], 0);
        assert_eq!(
            genesis["hash"],
            "2e3eda3849a528b9496cb3d9c258523dade38bbb1ee1a3e741e959c85d3bb1db"
        );
        let genesis_txid = genesis["txs"][0]
            .as_str()
            .expect("genesis txid")
            .to_string();
        let confirmed = http_json(&bound, &format!("/api/tx?q={genesis_txid}"));
        assert_eq!(confirmed["txid"], genesis_txid);
        assert_eq!(confirmed["status"], "confirmed");
        assert_eq!(confirmed["pending"], false);
        assert_eq!(confirmed["coinbase"], true);
        assert_eq!(confirmed["height"], 0);
        assert_eq!(confirmed["block_hash"], genesis["hash"]);
        assert!(confirmed["size"].as_u64().unwrap() > 0);
        assert!(confirmed["outputs"].as_array().unwrap().len() >= 1);
        assert_eq!(confirmed["outputs"][0]["kind"], "null");
        assert_eq!(confirmed["version"], 1);
        assert_eq!(confirmed["token_op"]["kind"], "transfer");
        assert!(confirmed["outputs"][0]["token"].is_null());
        let tokens = http_json(&bound, "/api/tokens");
        assert_eq!(tokens["tokens_active"], false);
        assert_eq!(tokens["tokens"].as_array().unwrap().len(), 0);
        let contracts = http_json(&bound, "/api/contracts");
        assert_eq!(contracts["contracts_active"], false);
        assert_eq!(contracts["contracts"].as_array().unwrap().len(), 0);
        let by_hash = http_json(
            &bound,
            "/api/block?q=2e3eda3849a528b9496cb3d9c258523dade38bbb1ee1a3e741e959c85d3bb1db",
        );
        assert_eq!(by_hash["height"], 0);
        let missing_block = http_get(&bound, "GET", "/api/block?q=99");
        assert!(missing_block.contains("404"), "{missing_block}");
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn explorer_http_finds_mempool_and_confirmed_transactions() {
        let dir = std::env::temp_dir().join(format!(
            "canary-explorer-tx-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let node = Node::start(NodeConfig {
            datadir: dir.clone(),
            rpc_port: 0,
            params: NetworkParams::devnet(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        })
        .expect("devnet starts");
        let bound = node
            .serve_explorer("127.0.0.1:0".parse().unwrap())
            .expect("explorer");
        node.create_wallet("pw").unwrap();
        let receive = node
            .rpc("getreceivingaddress", serde_json::json!([]))
            .unwrap()["result"]
            .as_str()
            .unwrap()
            .to_string();
        node.rpc("setminingpayout", serde_json::json!([receive.clone()]))
            .unwrap();
        node.set_mining(true).unwrap();
        wait_until("mature coinbase", || node.height() >= 2).unwrap();
        node.set_mining(false).unwrap();
        let bob_dir = dir.join("bob");
        let bob_node = Node::start(NodeConfig {
            datadir: bob_dir,
            rpc_port: 0,
            params: NetworkParams::devnet(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        })
        .expect("bob starts");
        bob_node.create_wallet("pw").unwrap();
        let bob = bob_node.new_address().unwrap();
        drop(bob_node);
        let txid = node.send(&bob, "1").unwrap();
        let pool = http_json(&bound, "/api/mempool");
        assert!(
            pool["txs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|tx| tx["txid"] == txid),
            "{pool}"
        );
        let pending = http_json(&bound, &format!("/api/tx?q={txid}"));
        assert_eq!(pending["txid"], txid);
        assert_eq!(pending["status"], "mempool");
        assert_eq!(pending["pending"], true);
        assert_eq!(pending["coinbase"], false);
        assert!(pending["height"].is_null());
        assert!(pending["block_hash"].is_null());
        assert!(pending["size"].as_u64().unwrap() > 0);
        assert!(pending["fee_feathers"].as_u64().unwrap() > 0);
        assert!(pending["fee_rate_feathers"].as_u64().is_some());
        let inputs = pending["inputs"].as_array().unwrap();
        assert!(!inputs.is_empty());
        assert!(inputs[0]["txid"].as_str().unwrap().len() == 64);
        assert!(inputs[0]["amount"].as_str().is_some());
        let outputs = pending["outputs"].as_array().unwrap();
        assert!(outputs.iter().any(|output| output["address"] == bob));
        let mined_at = node.height();
        node.set_mining(true).unwrap();
        wait_until("tx leaves mempool", || {
            node.shared.mempool.lock().unwrap().is_empty() && node.height() > mined_at
        })
        .unwrap();
        node.set_mining(false).unwrap();
        let confirmed = http_json(&bound, &format!("/api/tx?q={txid}"));
        assert_eq!(confirmed["status"], "confirmed");
        assert_eq!(confirmed["pending"], false);
        assert!(confirmed["height"].as_u64().unwrap() > 0);
        assert_eq!(confirmed["block_hash"].as_str().unwrap().len(), 64);
        assert!(confirmed["confirmations"].as_u64().unwrap() >= 1);
        let height = confirmed["height"].as_u64().unwrap();
        let block = http_json(&bound, &format!("/api/block?q={height}"));
        assert_eq!(block["hash"], confirmed["block_hash"]);
        assert!(block["txs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id == &txid));
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn explorer_http_shows_tokens_contracts_and_signed_payments() {
        let dir = std::env::temp_dir().join(format!(
            "canary-explorer-assets-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut params = NetworkParams::devnet();
        params.tokens_activation_mtp_ms = Some(0);
        params.contracts_activation_mtp_ms = Some(0);
        let node = Node::start(NodeConfig {
            datadir: dir.clone(),
            rpc_port: 0,
            params,
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        })
        .expect("devnet starts");
        let bound = node
            .serve_explorer("127.0.0.1:0".parse().unwrap())
            .expect("explorer");
        node.create_wallet("pw").unwrap();
        let receive = node
            .rpc("getreceivingaddress", serde_json::json!([]))
            .unwrap()["result"]
            .as_str()
            .unwrap()
            .to_string();
        let other = node.new_address().unwrap();
        let arbiter = node.new_address().unwrap();
        node.rpc("setminingpayout", serde_json::json!([receive.clone()]))
            .unwrap();
        node.set_mining(true).unwrap();
        wait_until("mature coinbase", || node.height() >= 3).unwrap();
        node.set_mining(false).unwrap();

        let issue = node
            .rpc(
                "issuetoken",
                serde_json::json!(["Canary Bird", "BIRD", 100]),
            )
            .unwrap()["result"]
            .as_str()
            .unwrap()
            .to_string();
        node.set_mining(true).unwrap();
        wait_until("issue confirms", || {
            node.shared.mempool.lock().unwrap().is_empty()
        })
        .unwrap();
        node.set_mining(false).unwrap();
        let tokens = http_json(&bound, "/api/tokens");
        assert_eq!(tokens["tokens_active"], true);
        let token_id = tokens["tokens"][0]["id"].as_str().unwrap().to_string();
        let token = http_json(&bound, &format!("/api/token?id={token_id}"));
        assert_eq!(token["ticker"], "BIRD");
        assert_eq!(token["supply"], 100);
        assert_eq!(token["issue_txid"], issue);
        assert_eq!(token["events"][0]["kind"], "issue");
        let issued = http_json(&bound, &format!("/api/tx?q={issue}"));
        assert_eq!(issued["token_op"]["kind"], "issue");
        assert_eq!(issued["signed_with"][0], "falcon-512");
        assert!(issued["signature_note"]
            .as_str()
            .unwrap()
            .contains("does not record whether the signature was made"));
        assert!(!issued.to_string().to_lowercase().contains("hardware"));

        let transfer = node
            .rpc(
                "sendtoken",
                serde_json::json!([token_id.clone(), other.clone(), 10]),
            )
            .unwrap()["result"]
            .as_str()
            .unwrap()
            .to_string();
        node.set_mining(true).unwrap();
        wait_until("token transfer confirms", || {
            node.shared.mempool.lock().unwrap().is_empty()
        })
        .unwrap();
        node.set_mining(false).unwrap();
        let burn = node
            .rpc("burntoken", serde_json::json!([token_id.clone(), 5]))
            .unwrap_or_else(|err| panic!("burntoken: {err}"))["result"]
            .as_str()
            .unwrap_or_else(|| panic!("burntoken returned no txid"))
            .to_string();
        node.set_mining(true).unwrap();
        wait_until("token burn confirms", || {
            node.shared.mempool.lock().unwrap().is_empty()
        })
        .unwrap();
        node.set_mining(false).unwrap();
        let moved = http_json(&bound, &format!("/api/tx?q={transfer}"));
        assert!(moved["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|output| output["token"] == token_id && output["token_amount"] == 10));
        let burned = http_json(&bound, &format!("/api/tx?q={burn}"));
        assert_eq!(burned["token_op"]["kind"], "burn");
        assert_eq!(burned["token_op"]["amount"], 5);
        let token = http_json(&bound, &format!("/api/token?id={token_id}"));
        assert_eq!(token["burned"], 5);
        assert_eq!(token["circulating"], 95);
        let kinds: Vec<_> = token["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["kind"].as_str().unwrap().to_string())
            .collect();
        assert!(kinds.iter().any(|kind| kind == "issue"), "{kinds:?}");
        assert!(kinds.iter().any(|kind| kind == "transfer"), "{kinds:?}");
        assert!(kinds.iter().any(|kind| kind == "burn"), "{kinds:?}");
        let holder = http_json(&bound, &format!("/api/address?q={other}"));
        assert_eq!(holder["tokens"][0]["id"], token_id);
        assert_eq!(holder["tokens"][0]["amount"], 10);

        let escrow_reply = node
            .rpc(
                "createescrow",
                serde_json::json!([
                    receive.clone(),
                    other.clone(),
                    arbiter.clone(),
                    50_000,
                    4,
                    8
                ]),
            )
            .unwrap_or_else(|err| panic!("createescrow: {err}"));
        let escrow = escrow_reply["result"]
            .as_str()
            .unwrap_or_else(|| panic!("createescrow: {escrow_reply}"))
            .to_string();
        let multi_reply = node
            .rpc(
                "createmulti",
                serde_json::json!([2, [receive.clone(), other.clone()], 40_000]),
            )
            .unwrap_or_else(|err| panic!("createmulti: {err}"));
        let multi = multi_reply["result"]
            .as_str()
            .unwrap_or_else(|| panic!("createmulti: {multi_reply}"))
            .to_string();
        let swap_reply = node
            .rpc(
                "createswap",
                serde_json::json!(["CANARY", 20_000, token_id.clone(), 1, 12]),
            )
            .unwrap_or_else(|err| panic!("createswap: {err}"));
        let swap = swap_reply["result"]
            .as_str()
            .unwrap_or_else(|| panic!("createswap: {swap_reply}"))
            .to_string();
        node.set_mining(true).unwrap();
        wait_until("contracts confirm", || {
            node.shared.mempool.lock().unwrap().is_empty()
        })
        .unwrap();
        node.set_mining(false).unwrap();

        let open = http_json(&bound, "/api/contracts");
        assert_eq!(open["contracts_active"], true);
        let kinds: Vec<_> = open["contracts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["kind"].as_str().unwrap().to_string())
            .collect();
        assert!(kinds.iter().any(|kind| kind == "escrow"), "{kinds:?}");
        assert!(kinds.iter().any(|kind| kind == "multisig"), "{kinds:?}");
        assert!(kinds.iter().any(|kind| kind == "swap"), "{kinds:?}");

        let escrow_tx = http_json(&bound, &format!("/api/tx?q={escrow}"));
        let escrow_out = escrow_tx["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|output| output["kind"] == "escrow")
            .expect("escrow output");
        let escrow_vout = escrow_out["vout"].as_u64().unwrap();
        assert_eq!(escrow_out["buyer"], receive);
        let open_escrow = http_json(
            &bound,
            &format!("/api/contract?txid={escrow}&vout={escrow_vout}"),
        );
        assert_eq!(open_escrow["status"], "open");
        assert_eq!(open_escrow["seller"], other);
        let party = http_json(&bound, &format!("/api/address?q={other}"));
        assert!(party["contracts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["txid"] == escrow));

        let multi_tx = http_json(&bound, &format!("/api/tx?q={multi}"));
        assert!(multi_tx["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|output| output["kind"] == "multisig" && output["threshold"] == 2));
        let swap_tx = http_json(&bound, &format!("/api/tx?q={swap}"));
        assert!(swap_tx["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|output| output["kind"] == "swap" && output["want_id"] == token_id));

        let settled_reply = node
            .rpc(
                "spendescrow",
                serde_json::json!([escrow.clone(), escrow_vout, "release"]),
            )
            .unwrap_or_else(|err| panic!("spendescrow: {err}"));
        let settled = settled_reply["result"]
            .as_str()
            .unwrap_or_else(|| panic!("spendescrow: {settled_reply}"))
            .to_string();
        node.set_mining(true).unwrap();
        wait_until("escrow settles", || {
            node.shared.mempool.lock().unwrap().is_empty()
        })
        .unwrap();
        node.set_mining(false).unwrap();
        let closed = http_json(
            &bound,
            &format!("/api/contract?txid={escrow}&vout={escrow_vout}"),
        );
        assert_eq!(closed["status"], "settled");
        assert_eq!(closed["settlement"]["txid"], settled);
        assert_eq!(closed["settlement"]["witness"]["action"], "release");
        let spend = http_json(&bound, &format!("/api/tx?q={settled}"));
        assert_eq!(spend["inputs"][0]["kind"], "escrow");
        assert_eq!(spend["inputs"][0]["action"], "release");
        let recent = http_json(&bound, "/api/contracts");
        assert!(recent["settled"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["txid"] == escrow && row["status"] == "settled"));

        let denied = http_get(&bound, "POST", "/api/contract?txid=00&vout=0");
        assert!(denied.contains("read requests"), "{denied}");
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Posts `body` to the RPC port as is and returns the parsed reply.
    fn raw_rpc(node: &Node, body: &str) -> serde_json::Value {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(node.rpc_addr()).expect("connect");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .ok();
        let auth = {
            let text = format!("__cookie__:{}", node.shared.rpc_cookie);
            let engine = |bytes: &[u8]| {
                const T: &[u8] =
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                let mut out = String::new();
                for chunk in bytes.chunks(3) {
                    let n = (chunk[0] as u32) << 16
                        | (*chunk.get(1).unwrap_or(&0) as u32) << 8
                        | *chunk.get(2).unwrap_or(&0) as u32;
                    for i in 0..4 {
                        if i <= chunk.len() {
                            out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
                        } else {
                            out.push('=');
                        }
                    }
                }
                out
            };
            engine(text.as_bytes())
        };
        let req = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).unwrap();
        let json_at = buf.find("\r\n\r\n").map(|at| at + 4).unwrap_or(0);
        serde_json::from_str(&buf[json_at..]).unwrap_or_else(|err| panic!("{err}: {buf}"))
    }

    #[test]
    fn bitcoin_style_rpc_methods() {
        use serde_json::json;
        let dir = std::env::temp_dir().join(format!(
            "canary-btcrpc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let config = |datadir: std::path::PathBuf| NodeConfig {
            datadir,
            rpc_port: 0,
            params: NetworkParams::devnet(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        };
        let node = Node::start(config(dir.clone())).expect("devnet starts");
        let result = |method: &str, params: serde_json::Value| {
            let reply = node.rpc(method, params).unwrap();
            assert!(reply["error"].is_null(), "{method}: {reply}");
            reply["result"].clone()
        };
        let error = |method: &str, params: serde_json::Value| {
            let reply = node.rpc(method, params).unwrap();
            assert!(reply.get("result").is_none(), "{method}: {reply}");
            reply["error"].clone()
        };

        // Request formats and error codes.
        let v2 = raw_rpc(
            &node,
            r#"{"jsonrpc":"2.0","id":7,"method":"getblockcount","params":[]}"#,
        );
        assert_eq!(v2["jsonrpc"], "2.0");
        assert_eq!(v2["id"], 7);
        assert!(v2.get("error").is_none(), "{v2}");
        let legacy = raw_rpc(&node, r#"{"id":"a","method":"getblockcount"}"#);
        assert_eq!(legacy["id"], "a");
        assert!(
            legacy["error"].is_null() && legacy.get("error").is_some(),
            "{legacy}"
        );
        assert!(legacy.get("jsonrpc").is_none(), "{legacy}");
        let legacy_err = raw_rpc(&node, r#"{"jsonrpc":"1.0","id":2,"method":"nosuchmethod"}"#);
        assert!(legacy_err["result"].is_null() && legacy_err.get("result").is_some());
        assert_eq!(legacy_err["error"]["code"], -32601);
        let batch = raw_rpc(
            &node,
            r#"[{"jsonrpc":"2.0","id":1,"method":"getblockcount"},{"jsonrpc":"2.0","id":2,"method":"nosuchmethod"},{"jsonrpc":"2.0","id":3,"method":"uptime"}]"#,
        );
        let batch = batch.as_array().expect("batch reply is an array");
        assert_eq!(batch.len(), 3);
        assert_eq!(batch[0]["id"], 1);
        assert_eq!(batch[0]["result"], 0);
        assert_eq!(batch[1]["error"]["code"], -32601);
        assert!(batch[2]["result"].as_u64().is_some());
        let empty_batch = raw_rpc(&node, "[]");
        assert_eq!(empty_batch["error"]["code"], -32600);
        let bad_method = raw_rpc(&node, r#"{"jsonrpc":"2.0","id":4,"method":5}"#);
        assert_eq!(bad_method["error"]["code"], -32600);
        assert_eq!(error("getblockhash", json!([999]))["code"], -8);
        assert_eq!(
            error("getblockhash", json!([999]))["message"],
            "Block height out of range"
        );
        assert_eq!(
            error("getblockheader", json!(["00".repeat(32)]))["code"],
            -5
        );
        assert_eq!(
            error("getrawtransaction", json!(["00".repeat(32)]))["code"],
            -5
        );
        assert_eq!(error("getbalance", json!([]))["code"], -18);
        assert_eq!(error("decoderawtransaction", json!(["zz"]))["code"], -22);
        assert_eq!(error("sendrawtransaction", json!(["00"]))["code"], -22);
        assert_eq!(
            error("getmempoolentry", json!(["00".repeat(32)]))["code"],
            -5
        );
        assert!(result("ping", json!([])).is_null());
        assert!(result("help", json!([]))
            .as_str()
            .unwrap()
            .contains("getblockstats"));
        assert!(result("help", json!(["getchaintips"]))
            .as_str()
            .unwrap()
            .starts_with("getchaintips"));
        assert_eq!(result("getconnectioncount", json!([])), 0);

        let help = result("help", json!([]));
        for line in help.as_str().unwrap().lines() {
            let name = line.split_whitespace().next().unwrap_or("");
            if name.is_empty() || name.starts_with("==") {
                continue;
            }
            let reply = node.rpc(name, json!([])).unwrap();
            assert_ne!(reply["error"]["code"], -32601, "help lists {name}: {reply}");
            assert!(
                result("help", json!([name]))
                    .as_str()
                    .unwrap()
                    .starts_with(name),
                "help {name}"
            );
        }
        result("canceldraft", json!([]));
        result("setminerconfig", json!([1, false]));

        // Mine a few blocks, then send one transaction.
        node.create_wallet("pw").unwrap();
        let receive = result("getreceivingaddress", json!([]))
            .as_str()
            .unwrap()
            .to_string();
        result("setminingpayout", json!([receive.clone()]));
        node.set_mining(true).unwrap();
        wait_until("mature coinbase", || node.height() >= 3).unwrap();
        node.set_mining(false).unwrap();
        let bob_node = Node::start(config(dir.join("bob"))).expect("bob starts");
        bob_node.create_wallet("pw").unwrap();
        let bob = bob_node.new_address().unwrap();
        drop(bob_node);
        let txid = node.send(&bob, "1").unwrap();

        // Chain and blocks.
        let tip = node.height();
        let info = result("getblockchaininfo", json!([]));
        assert_eq!(info["chain"], "devnet");
        assert_eq!(info["blocks"], tip);
        assert!(info["difficulty"].as_f64().unwrap() > 0.0);
        assert!(info["mediantime"].as_u64().unwrap() > 0);
        assert_eq!(info["verificationprogress"], 1.0);
        assert_eq!(info["initialblockdownload"], false);
        assert!(!info["chainwork"].as_str().unwrap().is_empty());
        assert!(info["asert_retune"].is_object() || info["asert_retune"].is_null());
        assert_eq!(result("getdifficulty", json!([])), info["difficulty"]);
        let hash1 = result("getblockhash", json!([1]))
            .as_str()
            .unwrap()
            .to_string();
        let header = result("getblockheader", json!([hash1]));
        assert_eq!(header["height"], 1);
        assert_eq!(header["confirmations"], tip);
        assert_eq!(header["nTx"], 1);
        assert_eq!(
            header["previousblockhash"],
            result("getblockhash", json!([0]))
        );
        assert_eq!(header["nextblockhash"], result("getblockhash", json!([2])));
        assert_eq!(header["bits"].as_str().unwrap().len(), 8);
        assert_eq!(header["target"].as_str().unwrap().len(), 64);
        assert!(
            header["time"].as_u64().unwrap() > 1_000_000_000_000,
            "times stay in ms"
        );
        let block = result("getblock", json!([hash1, 2]));
        assert!(block["size"].as_u64().unwrap() > 0);
        assert_eq!(
            block["tx"][0]["vin"][0]["coinbase"].as_str().unwrap().len(),
            16
        );
        assert_eq!(
            block["tx"][0]["vout"][0]["scriptPubKey"]["address"],
            receive
        );
        let plain = result("getblock", json!([hash1]));
        assert_eq!(plain["tx"][0], block["tx"][0]["txid"]);
        let tip_hash = result("getbestblockhash", json!([]));
        let tip_header = result("getblockheader", json!([tip_hash]));
        assert_eq!(tip_header["mediantime"], info["mediantime"]);
        assert_eq!(tip_header["confirmations"], 1);
        assert!(tip_header.get("nextblockhash").is_none());
        let tips = result("getchaintips", json!([]));
        assert_eq!(tips[0]["status"], "active");
        assert_eq!(tips[0]["height"], tip);
        let stats = result("getblockstats", json!([1]));
        assert_eq!(stats["height"], 1);
        assert_eq!(stats["txs"], 1);
        assert_eq!(stats["totalfee"], 0);
        let picked = result("getblockstats", json!([hash1, ["txs", "height"]]));
        assert_eq!(picked, json!({"txs": 1, "height": 1}));
        assert_eq!(error("getblockstats", json!([1, ["nope"]]))["code"], -8);
        assert!(result("getchaintxstats", json!([0]))
            .get("window_tx_count")
            .is_none());
        assert_eq!(error("getchaintxstats", json!([tip]))["code"], -8);
        let txstats = result("getchaintxstats", json!([]));
        assert_eq!(txstats["txcount"], tip + 1);
        assert_eq!(txstats["window_final_block_height"], tip);
        assert!(result("getnetworkhashps", json!([])).as_f64().unwrap() >= 0.0);
        let utxos = result("gettxoutsetinfo", json!([]));
        assert_eq!(utxos["height"], tip);
        assert!(utxos["txouts"].as_u64().unwrap() > 0);

        // Mempool and transactions.
        let pool_info = result("getmempoolinfo", json!([]));
        assert_eq!(pool_info["size"], 1);
        assert!(pool_info["bytes"].as_u64().unwrap() > 0);
        assert!(pool_info["total_fee_feathers"].as_u64().unwrap() > 0);
        let entry = result("getmempoolentry", json!([txid]));
        assert!(entry["vsize"].as_u64().unwrap() > 0);
        assert_eq!(entry["fee_feathers"], pool_info["total_fee_feathers"]);
        let verbose_pool = result("getrawmempool", json!([true]));
        assert_eq!(verbose_pool[&txid], entry);
        assert_eq!(result("getrawmempool", json!([])), json!([txid.clone()]));
        let original = result("getrawtransaction", json!([txid]));
        assert_eq!(original["mempool"], true);
        let hex_only = result("getrawtransaction", json!([txid, false]));
        assert_eq!(hex_only, original["hex"]);
        let decoded = result("getrawtransaction", json!([txid, true]));
        assert_eq!(decoded["txid"], txid);
        assert_eq!(decoded["hex"], original["hex"]);
        assert!(decoded["fee_feathers"].as_u64().unwrap() > 0);
        assert!(decoded["vout"]
            .as_array()
            .unwrap()
            .iter()
            .any(|out| out["scriptPubKey"]["address"] == bob && out["value"] == 1.0));
        assert_eq!(decoded["vin"][0]["witness_type"], "standard");
        assert!(
            decoded["vin"][0]["prevout"]["value_feathers"]
                .as_u64()
                .unwrap()
                > 0
        );
        let raw_hex = original["hex"].as_str().unwrap().to_string();
        let by_decode = result("decoderawtransaction", json!([raw_hex]));
        assert_eq!(by_decode["txid"], txid);
        assert_eq!(by_decode["vout"], decoded["vout"]);
        let already = result("testmempoolaccept", json!([[raw_hex]]));
        assert_eq!(already[0]["allowed"], false);
        assert_eq!(already[0]["reject-reason"], "txn-already-in-mempool");
        let tx = node
            .shared
            .mempool
            .lock()
            .unwrap()
            .get(&parse_test_hash(&txid))
            .cloned()
            .unwrap();
        node.shared
            .mempool
            .lock()
            .unwrap()
            .remove_conflicts_and_included(&[tx]);
        let fresh = result("testmempoolaccept", json!([[raw_hex]]));
        assert_eq!(fresh[0]["allowed"], true, "{fresh}");
        assert!(fresh[0]["vsize"].as_u64().unwrap() > 0);
        assert!(
            node.shared.mempool.lock().unwrap().is_empty(),
            "nothing kept"
        );
        let fee = result("estimatesmartfee", json!([6]));
        assert_eq!(fee["blocks"], 6);
        assert!(fee["feerate"].as_f64().unwrap() > 0.0);

        // Mined: the block's stats count the fee, and the tx shows its block.
        let fee_paid = entry["fee_feathers"].as_u64().unwrap();
        assert!(node.shared.accept_tx(tx_back(&raw_hex), false).is_ok());
        let before = node.height();
        node.set_mining(true).unwrap();
        wait_until("send mined", || {
            node.shared.mempool.lock().unwrap().is_empty() && node.height() > before
        })
        .unwrap();
        node.set_mining(false).unwrap();
        let mined = result("getrawtransaction", json!([txid, 1]));
        assert!(mined["confirmations"].as_u64().unwrap() >= 1);
        assert_eq!(mined["fee_feathers"], fee_paid, "{mined}");
        assert_eq!(
            result("decoderawtransaction", json!([raw_hex]))["fee_feathers"],
            fee_paid
        );
        let mined_hash = mined["blockhash"].clone();
        let mined_stats = result("getblockstats", json!([mined_hash]));
        assert_eq!(mined_stats["totalfee"], fee_paid);
        assert_eq!(mined_stats["txs"], 2);
        let mined_block = result("getblock", json!([mined_hash, 2]));
        assert_eq!(mined_block["tx"][1]["fee_feathers"], fee_paid);
        assert_eq!(mined_block["tx"][1]["txid"], txid);

        // Existing calls keep their Canary fields.
        let mining = result("getmininginfo", json!([]));
        assert_eq!(mining["blocks"], node.height());
        assert!(mining.get("tickets_per_second").is_some());
        let net = result("getnetworkinfo", json!([]));
        assert_eq!(net["connections"], 0);
        assert_eq!(net["peers"], 0);
        assert!(net["subversion"].as_str().unwrap().starts_with("/Canary:"));
        let valid = result("validateaddress", json!([bob]));
        assert_eq!(valid["isvalid"], true);
        assert!(!valid["scriptPubKey"].as_str().unwrap().is_empty());
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bitcoin_style_wallet_rpc() {
        use serde_json::json;
        let dir = std::env::temp_dir().join(format!(
            "canary-btcwallet-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let config = |datadir: std::path::PathBuf| NodeConfig {
            datadir,
            rpc_port: 0,
            params: NetworkParams::devnet(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        };
        let node = Node::start(config(dir.clone())).expect("devnet starts");
        let result = |method: &str, params: serde_json::Value| {
            let reply = node.rpc(method, params).unwrap();
            assert!(reply["error"].is_null(), "{method}: {reply}");
            reply["result"].clone()
        };
        let error = |method: &str, params: serde_json::Value| {
            let reply = node.rpc(method, params).unwrap();
            assert!(reply.get("result").is_none(), "{method}: {reply}");
            reply["error"].clone()
        };

        // No wallet yet.
        assert_eq!(result("listwallets", json!([])), json!([]));
        assert_eq!(error("getwalletinfo", json!([]))["code"], -18);
        assert_eq!(error("walletlock", json!([]))["code"], -18);
        assert_eq!(error("listunspent", json!([]))["code"], -18);

        node.create_wallet("pw").unwrap();
        assert_eq!(result("listwallets", json!([])), json!(["wallet"]));
        let receive = result("getreceivingaddress", json!([]))
            .as_str()
            .unwrap()
            .to_string();
        result("setminingpayout", json!([receive.clone()]));
        node.set_mining(true).unwrap();
        wait_until("mature coinbase", || node.height() >= 4).unwrap();
        node.set_mining(false).unwrap();
        let bob_node = Node::start(config(dir.join("bob"))).expect("bob starts");
        bob_node.create_wallet("pw").unwrap();
        let bob = bob_node.new_address().unwrap();
        drop(bob_node);

        // Balances add up to the existing getbalance.
        let info = result("getwalletinfo", json!([]));
        assert_eq!(info["walletname"], "wallet");
        assert_eq!(info["unlocked"], true);
        assert!(info["unlocked_until"].as_u64().unwrap() > 1_000_000_000);
        let confirmed = info["balance_feathers"].as_u64().unwrap();
        assert!(confirmed > 0, "{info}");
        let total = result("getbalance", json!([]))["feathers"]
            .as_u64()
            .unwrap();
        assert_eq!(
            confirmed
                + info["immature_balance_feathers"].as_u64().unwrap()
                + info["unconfirmed_balance_feathers"].as_u64().unwrap(),
            total
        );

        // Addresses and labels.
        result("setaddresslabel", json!([receive.clone(), "mine"]));
        let mine = result("getaddressinfo", json!([receive.clone()]));
        assert_eq!(mine["ismine"], true);
        assert_eq!(mine["solvable"], true);
        assert_eq!(mine["ischange"], false);
        assert_eq!(mine["label"], "mine");
        assert_eq!(mine["labels"], json!(["mine"]));
        assert_eq!(mine["kind"], "receive");
        assert_eq!(mine["scheme"], "falcon-512");
        assert_eq!(
            mine["scriptPubKey"],
            result("validateaddress", json!([receive.clone()]))["scriptPubKey"]
        );
        let theirs = result("getaddressinfo", json!([bob.clone()]));
        assert_eq!(theirs["ismine"], false);
        assert_eq!(theirs["labels"], json!([]));
        assert_eq!(error("getaddressinfo", json!(["nope"]))["code"], -5);
        assert!(result("listlabels", json!([]))
            .as_array()
            .unwrap()
            .contains(&json!("mine")));

        // Unspent outputs match the confirmed balance.
        let unspent = result("listunspent", json!([]));
        let rows = unspent.as_array().unwrap();
        assert!(!rows.is_empty());
        let sum: u64 = rows
            .iter()
            .map(|row| row["amount_feathers"].as_u64().unwrap())
            .sum();
        assert_eq!(sum, confirmed);
        assert!(rows.iter().all(|row| row["address"] == receive
            && row["confirmations"].as_u64().unwrap() >= 1
            && row["label"] == "mine"));
        assert_eq!(
            result("listunspent", json!([1, 9_999_999, [receive.clone()]]))
                .as_array()
                .unwrap()
                .len(),
            rows.len()
        );
        assert_eq!(
            result("listunspent", json!([1, 9_999_999, [bob.clone()]])),
            json!([])
        );
        assert_eq!(result("listunspent", json!([5, 4])), json!([]));
        assert_eq!(
            error(
                "listunspent",
                json!([1, 9, [receive.clone(), receive.clone()]])
            )["code"],
            -8
        );
        assert_eq!(error("listunspent", json!([1, 9, ["nope"]]))["code"], -5);

        // Coinbase transactions.
        let first = result("listunspent", json!([]))[0]["txid"]
            .as_str()
            .unwrap()
            .to_string();
        let coinbase = result("gettransaction", json!([first]));
        assert_eq!(coinbase["generated"], true);
        assert_eq!(coinbase["details"][0]["category"], "generate");
        assert_eq!(coinbase["details"][0]["address"], receive);
        assert!(coinbase["fee"].is_null());
        assert!(coinbase["blockhash"].as_str().unwrap().len() == 64);
        assert_eq!(
            error("gettransaction", json!(["00".repeat(32)]))["code"],
            -5
        );
        assert!(
            result("getreceivedbyaddress", json!([receive.clone()]))
                .as_f64()
                .unwrap()
                > 0.0
        );
        assert_eq!(
            error("getreceivedbyaddress", json!([bob.clone()]))["code"],
            -4
        );
        assert_eq!(
            error("getreceivedbyaddress", json!([receive.clone(), "1"]))["code"],
            -3
        );

        // Messages.
        let signature = result("signmessage", json!([receive.clone(), "hello canary"]));
        let signature = signature.as_str().unwrap().to_string();
        assert_eq!(
            result(
                "verifymessage",
                json!([receive.clone(), signature.clone(), "hello canary"])
            ),
            true
        );
        assert_eq!(
            result(
                "verifymessage",
                json!([receive.clone(), signature.clone(), "hello"])
            ),
            false
        );
        assert_eq!(
            result(
                "verifymessage",
                json!([bob.clone(), signature.clone(), "hello canary"])
            ),
            false
        );
        assert_eq!(
            result(
                "verifymessage",
                json!([receive.clone(), "AAAA", "hello canary"])
            ),
            false
        );
        assert_eq!(
            error(
                "verifymessage",
                json!([receive.clone(), "not base64!", "x"])
            )["code"],
            -3
        );
        assert_eq!(error("signmessage", json!([bob.clone(), "x"]))["code"], -4);

        // Locking, and walletpassphrase with a timeout.
        assert!(result("walletlock", json!([])).is_null());
        assert_eq!(result("getwalletinfo", json!([]))["unlocked_until"], 0);
        assert_eq!(
            error("signmessage", json!([receive.clone(), "x"]))["code"],
            -13
        );
        assert_eq!(
            error("sendtoaddress", json!([bob.clone(), "1"]))["code"],
            -13
        );
        assert_eq!(error("walletpassphrase", json!(["wrong", 60]))["code"], -14);
        assert_eq!(error("walletpassphrase", json!(["pw", 0]))["code"], -8);
        assert_eq!(error("walletpassphrase", json!(["pw"]))["code"], -3);
        assert!(result("walletpassphrase", json!(["pw", 2])).is_null());
        assert_eq!(result("walletstatus", json!([]))["unlocked"], true);
        let until = result("getwalletinfo", json!([]))["unlocked_until"]
            .as_u64()
            .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            until <= now + 3,
            "deadline, not the idle timer: {until} {now}"
        );
        // Locked on the first call after the deadline, not at the next
        // auto-lock tick (every 5 s).
        std::thread::sleep(std::time::Duration::from_millis(2_300));
        assert_eq!(
            error("signmessage", json!([receive.clone(), "late"]))["code"],
            -13
        );
        assert_eq!(result("walletstatus", json!([]))["unlocked"], false);
        // A plain unlock drops the deadline again.
        assert!(result("walletpassphrase", json!(["pw", 1])).is_null());
        result("unlock", json!(["pw"]));
        std::thread::sleep(std::time::Duration::from_secs(7));
        assert_eq!(result("walletstatus", json!([]))["unlocked"], true);

        // A send, before and after it is mined.
        let txid = node.send(&bob, "1").unwrap();
        let pending = result("gettransaction", json!([txid.clone()]));
        assert_eq!(pending["confirmations"], 0);
        assert_eq!(pending["trusted"], true);
        assert_eq!(pending["amount"], json!(-1.0));
        let fee = -pending["fee_feathers"].as_i64().unwrap();
        assert!(fee > 0, "{pending}");
        assert_eq!(
            pending["details"].as_array().unwrap().len(),
            1,
            "change is hidden"
        );
        assert_eq!(pending["details"][0]["category"], "send");
        assert_eq!(pending["details"][0]["address"], bob);
        assert_eq!(pending["details"][0]["amount"], json!(-1.0));
        let with_pending = result("listunspent", json!([0]));
        let change: Vec<_> = with_pending
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["confirmations"] == 0)
            .collect();
        assert_eq!(change.len(), 1, "{with_pending}");
        assert_eq!(change[0]["safe"], false);
        assert_eq!(change[0]["change"], true);
        let pending_info = result("getwalletinfo", json!([]));
        assert_eq!(
            pending_info["unconfirmed_balance_feathers"],
            change[0]["amount_feathers"]
        );
        assert!(result("listunspent", json!([]))
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["txid"] != change[0]["txid"]));
        let before = node.height();
        node.set_mining(true).unwrap();
        wait_until("send mined", || {
            node.shared.mempool.lock().unwrap().is_empty() && node.height() > before
        })
        .unwrap();
        node.set_mining(false).unwrap();
        let mined = result("gettransaction", json!([txid.clone()]));
        assert!(mined["confirmations"].as_u64().unwrap() >= 1);
        assert_eq!(mined["fee_feathers"], json!(-fee));
        assert!(mined["blockheight"].as_u64().unwrap() > before);
        assert!(mined.get("trusted").is_none());

        // Paying the wallet's own new address: amount 0, a send and a receive.
        let own = result("getnewaddress", json!([]))
            .as_str()
            .unwrap()
            .to_string();
        let self_txid = node.send(&own, "2").unwrap();
        let to_self = result("gettransaction", json!([self_txid]));
        assert_eq!(to_self["amount"], json!(0.0), "{to_self}");
        assert!(to_self["fee_feathers"].as_i64().unwrap() < 0);
        let details = to_self["details"].as_array().unwrap();
        assert_eq!(details.len(), 2, "{to_self}");
        assert_eq!(details[0]["category"], "send");
        assert_eq!(details[0]["amount"], json!(-2.0));
        assert_eq!(details[1]["category"], "receive");
        assert_eq!(details[1]["amount"], json!(2.0));
        assert!(details.iter().all(|row| row["address"] == own));
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `dumpprivkey` on one node, `importprivkey` on another: the second
    /// node's wallet then holds, spends and (after a restart) still exports
    /// that address.
    #[test]
    fn private_keys_move_between_wallets() {
        use serde_json::json;
        let root = std::env::temp_dir().join(format!(
            "canary-keys-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mk = |name: &str| NodeConfig {
            datadir: root.join(name),
            rpc_port: 0,
            params: NetworkParams::devnet(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        };
        let a = Node::start(mk("a")).unwrap();
        assert_eq!(err_rpc(&a, "dumpprivkey", json!(["x"]))["code"], -5);
        a.create_wallet("pw").unwrap();
        mine_blocks(&a, 3);
        let alice = ok_rpc(&a, "getreceivingaddress", json!([]))
            .as_str()
            .unwrap()
            .to_string();
        let key = ok_rpc(&a, "dumpprivkey", json!([alice.clone()]))
            .as_str()
            .unwrap()
            .to_string();
        assert!(key.starts_with("dcanary-key-01"), "{key}");
        assert_eq!(key.len(), "dcanary-key-".len() + 140);
        let outsider = {
            let mut other =
                canary_wallet::Wallet::create("pw", canary_crypto::KdfParams::fast_for_tests())
                    .unwrap()
                    .0;
            other.set_hrp("dcanary");
            other
                .new_address(canary_primitives::SchemeId::Falcon512)
                .unwrap()
        };
        assert_eq!(err_rpc(&a, "dumpprivkey", json!([outsider]))["code"], -4);
        assert_eq!(err_rpc(&a, "dumpprivkey", json!(["nope"]))["code"], -5);
        ok_rpc(&a, "walletlock", json!([]));
        assert_eq!(
            err_rpc(&a, "dumpprivkey", json!([alice.clone()]))["code"],
            -13
        );
        ok_rpc(&a, "unlock", json!(["pw"]));

        let b = Node::start(mk("b")).unwrap();
        assert_eq!(
            err_rpc(&b, "importprivkey", json!([key.clone()]))["code"],
            -18
        );
        b.create_wallet("pw-b").unwrap();
        let bob = b.new_address().unwrap();
        b.dial(a.listen());
        let target = a.height();
        wait_until("b syncs", || b.height() >= target && b.peer_count() >= 1).unwrap();
        let before = ok_rpc(&b, "getbalance", json!([]))["feathers"]
            .as_u64()
            .unwrap();
        assert_eq!(before, 0);

        // Refused: a typo, an address, wrong types, a locked wallet.
        let mut typo = key.clone();
        let last = typo.pop().unwrap();
        typo.push(if last == '0' { '1' } else { '0' });
        let refused = err_rpc(&b, "importprivkey", json!([typo]));
        assert_eq!(refused["code"], -5);
        assert!(refused["message"].as_str().unwrap().contains("checksum"));
        assert_eq!(
            err_rpc(&b, "importprivkey", json!([alice.clone()]))["code"],
            -5
        );
        assert_eq!(
            err_rpc(&b, "importprivkey", json!([key.clone(), 7]))["code"],
            -3
        );
        assert_eq!(
            err_rpc(&b, "importprivkey", json!([key.clone(), "", "yes"]))["code"],
            -3
        );
        ok_rpc(&b, "walletlock", json!([]));
        assert_eq!(
            err_rpc(&b, "importprivkey", json!([key.clone()]))["code"],
            -13
        );
        ok_rpc(&b, "unlock", json!(["pw-b"]));

        assert!(ok_rpc(&b, "importprivkey", json!([key.clone(), "alice", false])).is_null());
        let info = ok_rpc(&b, "getaddressinfo", json!([alice.clone()]));
        assert_eq!(info["ismine"], true);
        assert_eq!(info["kind"], "imported");
        assert_eq!(info["label"], "alice");
        let held = ok_rpc(&b, "getbalance", json!([]))["feathers"]
            .as_u64()
            .unwrap();
        assert!(held > 0, "the imported address's coins count at once");
        assert!(
            ok_rpc(&b, "listunspent", json!([1, 9_999_999, [alice.clone()]]))
                .as_array()
                .is_some_and(|rows| !rows.is_empty())
        );
        // Importing it again is accepted and changes nothing.
        assert!(ok_rpc(&b, "importprivkey", json!([key.clone()])).is_null());
        assert_eq!(
            ok_rpc(&b, "getaddressinfo", json!([alice.clone()]))["label"],
            "alice"
        );

        // b pays from the imported address; the chain accepts it.
        let txid = ok_rpc(&b, "sendtoaddress", json!([bob.clone(), "1"]));
        let txid = txid
            .as_str()
            .or_else(|| txid["txid"].as_str())
            .unwrap()
            .to_string();
        mine_blocks(&b, 1);
        let paid = ok_rpc(&b, "gettransaction", json!([txid]));
        assert!(paid["confirmations"].as_u64().unwrap() >= 1, "{paid}");

        // After a restart the key is still there, and still exports the same.
        drop(b);
        let b = restart(|| mk("b"));
        assert_eq!(
            err_rpc(&b, "dumpprivkey", json!([alice.clone()]))["code"],
            -13
        );
        ok_rpc(&b, "unlock", json!(["pw-b"]));
        assert_eq!(
            ok_rpc(&b, "dumpprivkey", json!([alice.clone()])).as_str(),
            Some(key.as_str())
        );
        let text = std::fs::read_to_string(root.join("b").join("wallet.json")).unwrap();
        assert!(
            !text.contains(&key["dcanary-key-".len()..]),
            "stored encrypted"
        );
        drop(a);
        drop(b);
        let _ = std::fs::remove_dir_all(&root);
    }

    fn ok_rpc(node: &Node, method: &str, params: serde_json::Value) -> serde_json::Value {
        let reply = node.rpc(method, params).unwrap();
        assert!(reply["error"].is_null(), "{method}: {reply}");
        reply["result"].clone()
    }

    fn err_rpc(node: &Node, method: &str, params: serde_json::Value) -> serde_json::Value {
        let reply = node.rpc(method, params).unwrap();
        assert!(reply.get("result").is_none(), "{method}: {reply}");
        reply["error"].clone()
    }

    #[test]
    fn mine_blocks_stops_at_the_requested_height() {
        let dir = std::env::temp_dir().join(format!(
            "canary-mine-exact-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let node = Node::start(NodeConfig {
            datadir: dir.clone(),
            rpc_port: 0,
            params: NetworkParams::devnet(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        })
        .unwrap();
        node.create_wallet("pw").unwrap();
        let start = node.height();
        mine_blocks(&node, 3);
        assert_eq!(node.height(), start + 3);
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_sync_burst_keeps_the_peer_connected() {
        let root = std::env::temp_dir().join(format!(
            "canary-sync-burst-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mk = |name: &str| NodeConfig {
            datadir: root.join(name),
            rpc_port: 0,
            params: NetworkParams::devnet(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        };
        let a = Node::start(mk("a")).unwrap();
        a.create_wallet("pw").unwrap();
        // More blocks than the per-second peer message budget, so catch-up
        // is a burst rather than a short handshake.
        mine_blocks(&a, 24);
        let b = Node::start(mk("b")).unwrap();
        b.dial(a.listen());
        let target = a.height();
        wait_until("b syncs the burst", || {
            b.height() >= target && b.peer_count() >= 1 && a.peer_count() >= 1
        })
        .unwrap();
        mine_blocks(&a, 8);
        let next = a.height();
        wait_until("b follows the next burst", || {
            b.height() >= next && b.peer_count() >= 1 && a.peer_count() >= 1
        })
        .unwrap();
        drop(a);
        drop(b);
        let _ = std::fs::remove_dir_all(&root);
    }

    fn mine_blocks(node: &Node, count: u64) {
        let start = node.height();
        let target = start + count;
        node.limit_mining_to(target);
        node.set_mining(true).unwrap();
        wait_until("blocks mined", || {
            node.height() >= target && node.shared.mempool.lock().unwrap().is_empty()
        })
        .unwrap();
        node.set_mining(false).unwrap();
        assert_eq!(
            node.height(),
            target,
            "mined {} blocks, expected {count}",
            node.height().saturating_sub(start)
        );
    }

    /// Starts a node on a datadir a dropped node may still be letting go of.
    fn restart(config: impl Fn() -> NodeConfig) -> Node {
        let start = std::time::Instant::now();
        loop {
            match Node::start(config()) {
                Ok(node) => return node,
                Err(err) if start.elapsed() < Duration::from_secs(60) => {
                    assert!(err.contains("already open"), "{err}");
                    std::thread::sleep(Duration::from_millis(250));
                }
                Err(err) => panic!("restart: {err}"),
            }
        }
    }

    /// A peer that missed a payment (it was not connected, or it restarted
    /// and lost its mempool) gets it when the wallet resends.
    #[test]
    fn a_resend_reaches_a_peer_that_missed_the_payment() {
        let root = std::env::temp_dir().join(format!(
            "canary-resend-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mk = |name: &str| NodeConfig {
            datadir: root.join(name),
            rpc_port: 0,
            params: NetworkParams::devnet(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        };
        let a = Node::start(mk("a")).unwrap();
        a.create_wallet("pw").unwrap();
        mine_blocks(&a, 3);
        let b = Node::start(mk("b")).unwrap();
        b.create_wallet("pw").unwrap();
        let bob = b.new_address().unwrap();
        b.dial(a.listen());
        let target = a.height();
        wait_until("b syncs", || b.height() >= target && b.peer_count() >= 1).unwrap();
        // Paid while b is connected: b sees it, then forgets it.
        let txid = a.send(&bob, "1").unwrap();
        let id = parse_test_hash(&txid);
        wait_until("b hears the payment", || {
            b.shared.mempool.lock().unwrap().get(&id).is_some()
        })
        .unwrap();
        *b.shared.mempool.lock().unwrap() = Mempool::new();
        assert_eq!(
            ok_rpc(&a, "resendwallettransactions", serde_json::json!([])),
            serde_json::json!([txid])
        );
        wait_until("b hears the payment again", || {
            b.shared.mempool.lock().unwrap().get(&id).is_some()
        })
        .unwrap();
        // b's own wallet has nothing waiting, so it resends nothing.
        assert_eq!(
            ok_rpc(&b, "resendwallettransactions", serde_json::json!([])),
            serde_json::json!([])
        );
        drop(b);
        drop(a);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bitcoin_style_spend_rpc() {
        use serde_json::json;
        let dir = std::env::temp_dir().join(format!(
            "canary-btcspend-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let config = |datadir: std::path::PathBuf| NodeConfig {
            datadir,
            rpc_port: 0,
            params: NetworkParams::devnet(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        };
        let node = Node::start(config(dir.clone())).expect("devnet starts");
        node.create_wallet("pw").unwrap();
        let receive = ok_rpc(&node, "getreceivingaddress", json!([]))
            .as_str()
            .unwrap()
            .to_string();
        ok_rpc(&node, "setminingpayout", json!([receive.clone()]));
        mine_blocks(&node, 8);
        let bob_node = Node::start(config(dir.join("bob"))).expect("bob starts");
        bob_node.create_wallet("pw").unwrap();
        let bob1 = bob_node.new_address().unwrap();
        let bob2 = bob_node.new_address().unwrap();
        let bob3 = bob_node.new_address().unwrap();
        drop(bob_node);
        let paid_to = |tx: &canary_consensus::Tx, address: &str| -> u64 {
            let script = canary_wallet::script_from_address(address).unwrap();
            tx.outputs
                .iter()
                .filter(|o| o.script == script)
                .map(|o| o.value)
                .sum()
        };
        let pool_tx = |txid: &str| -> canary_consensus::Tx {
            let id = parse_test_hash(txid);
            node.shared
                .mempool
                .lock()
                .unwrap()
                .get(&id)
                .cloned()
                .expect("in mempool")
        };

        // getbalances agrees with getwalletinfo.
        let balances = ok_rpc(&node, "getbalances", json!([]));
        let info = ok_rpc(&node, "getwalletinfo", json!([]));
        assert_eq!(
            balances["mine"]["trusted_feathers"],
            info["balance_feathers"]
        );
        assert_eq!(balances["mine"]["untrusted_pending_feathers"], 0);
        assert_eq!(balances["lastprocessedblock"]["height"], node.height());

        // sendmany pays every address exactly, in one transaction.
        let txid = ok_rpc(
            &node,
            "sendmany",
            json!(["", {bob1.clone(): 1, bob2.clone(): "2.5"}]),
        )
        .as_str()
        .unwrap()
        .to_string();
        let tx = pool_tx(&txid);
        assert_eq!(paid_to(&tx, &bob1), 100_000_000);
        assert_eq!(paid_to(&tx, &bob2), 250_000_000);
        assert_eq!(tx.outputs.len(), 3, "two payments and change");
        let view = ok_rpc(&node, "gettransaction", json!([txid.clone()]));
        let fee = -view["fee_feathers"].as_i64().unwrap() as u64;
        let relay = node.shared.params.relay_fee_feathers_per_byte;
        assert!(fee >= tx.encode().len() as u64 * relay, "{view}");
        // The change is the wallet's own, so it counts as trusted at once.
        let after = ok_rpc(&node, "getbalances", json!([]));
        assert_eq!(
            after["mine"]["trusted_feathers"].as_u64().unwrap(),
            balances["mine"]["trusted_feathers"].as_u64().unwrap() - 350_000_000 - fee
        );

        // subtractfeefrom: bob1 pays the fee, the wallet sends exactly 3.
        let verbose = ok_rpc(
            &node,
            "sendmany",
            json!(["", {bob1.clone(): 2, bob3.clone(): 1}, 1, "", [bob1.clone()], null, null, null, null, true]),
        );
        let fee2 = verbose["fee_feathers"].as_u64().unwrap();
        let tx2 = pool_tx(verbose["txid"].as_str().unwrap());
        assert_eq!(paid_to(&tx2, &bob1), 200_000_000 - fee2);
        assert_eq!(paid_to(&tx2, &bob3), 100_000_000);

        // A higher fee_rate pays more per byte.
        let rich = ok_rpc(
            &node,
            "sendmany",
            json!(["", {bob3.clone(): "0.5"}, 1, "", [], null, null, null, 50, true]),
        );
        let tx3 = pool_tx(rich["txid"].as_str().unwrap());
        assert!(rich["fee_feathers"].as_u64().unwrap() >= tx3.encode().len() as u64 * 50);

        // Refusals.
        assert_eq!(
            err_rpc(&node, "sendmany", json!(["x", {bob1.clone(): 1}]))["code"],
            -8
        );
        assert_eq!(err_rpc(&node, "sendmany", json!(["", {}]))["code"], -8);
        assert_eq!(
            err_rpc(&node, "sendmany", json!(["", {bob1.clone(): -1}]))["code"],
            -3
        );
        assert_eq!(
            err_rpc(
                &node,
                "sendmany",
                json!(["", {bob1.clone(): "1.123456789"}])
            )["code"],
            -3
        );
        assert_eq!(
            err_rpc(&node, "sendmany", json!(["", {"data": "00"}]))["code"],
            -8
        );
        assert_eq!(
            err_rpc(&node, "sendmany", json!(["", {"nope": 1}]))["code"],
            -5
        );
        assert_eq!(
            err_rpc(&node, "sendmany", json!(["", {bob1.clone(): 90_000_000}]))["code"],
            -6
        );
        assert_eq!(
            err_rpc(
                &node,
                "sendmany",
                json!(["", {bob1.clone(): 1}, 1, "", [bob2.clone()]])
            )["code"],
            -8
        );

        // createrawtransaction -> fundrawtransaction -> sign -> send.
        let raw = ok_rpc(
            &node,
            "createrawtransaction",
            json!([[], {bob2.clone(): 3}]),
        );
        let decoded = ok_rpc(&node, "decoderawtransaction", json!([raw.clone()]));
        assert_eq!(decoded["vin"].as_array().unwrap().len(), 0);
        assert_eq!(
            err_rpc(
                &node,
                "fundrawtransaction",
                json!([raw.clone(), {"add_inputs": false}])
            )["code"],
            -6
        );
        assert_eq!(
            err_rpc(
                &node,
                "fundrawtransaction",
                json!([raw.clone(), {"bogus": 1}])
            )["code"],
            -8
        );
        let funded = ok_rpc(
            &node,
            "fundrawtransaction",
            json!([raw.clone(), {"changePosition": 0, "lockUnspents": true}]),
        );
        assert_eq!(funded["changepos"], 0, "{funded}");
        let unsigned = tx_back(funded["hex"].as_str().unwrap());
        assert!(!unsigned.inputs.is_empty());
        assert!(unsigned
            .inputs
            .iter()
            .all(|i| matches!(i.witness, canary_consensus::Witness::Empty)));
        assert_eq!(paid_to(&unsigned, &bob2), 300_000_000);
        // lockUnspents locked the inputs it picked.
        let locked = ok_rpc(&node, "listlockunspent", json!([]));
        assert_eq!(locked.as_array().unwrap().len(), unsigned.inputs.len());
        // Signing needs the wallet unlocked.
        ok_rpc(&node, "walletlock", json!([]));
        assert_eq!(
            err_rpc(
                &node,
                "signrawtransactionwithwallet",
                json!([funded["hex"]])
            )["code"],
            -13
        );
        ok_rpc(&node, "walletpassphrase", json!(["pw", 600]));
        assert_eq!(
            err_rpc(
                &node,
                "signrawtransactionwithwallet",
                json!([funded["hex"], [], "NONE"])
            )["code"],
            -8
        );
        let signed = ok_rpc(
            &node,
            "signrawtransactionwithwallet",
            json!([funded["hex"]]),
        );
        assert_eq!(signed["complete"], true, "{signed}");
        let accepted = ok_rpc(&node, "testmempoolaccept", json!([[signed["hex"]]]));
        assert_eq!(accepted[0]["allowed"], true, "{accepted}");
        let sent = ok_rpc(&node, "sendrawtransaction", json!([signed["hex"]]));
        let funded_tx = pool_tx(sent.as_str().unwrap());
        assert_eq!(
            funded["fee_feathers"].as_u64().unwrap(),
            node.shared
                .mempool
                .lock()
                .unwrap()
                .fee(&node.shared.chain.lock().unwrap(), &funded_tx)
                .unwrap()
        );
        ok_rpc(&node, "lockunspent", json!([true]));
        assert_eq!(ok_rpc(&node, "listlockunspent", json!([])), json!([]));

        // An input that is not the wallet's is reported, not signed.
        let foreign = ok_rpc(
            &node,
            "createrawtransaction",
            json!([[{"txid": "11".repeat(32), "vout": 0}], {bob1.clone(): 1}]),
        );
        let partial = ok_rpc(&node, "signrawtransactionwithwallet", json!([foreign]));
        assert_eq!(partial["complete"], false);
        assert_eq!(partial["errors"].as_array().unwrap().len(), 1, "{partial}");

        // Mine everything so far, then spend one chosen coin only.
        mine_blocks(&node, 1);
        let coins = ok_rpc(&node, "listunspent", json!([]));
        let coin = coins
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["amount_feathers"].as_u64().unwrap() > 400_000_000)
            .expect("a coin over 4")
            .clone();
        let raw = ok_rpc(
            &node,
            "createrawtransaction",
            json!([[{"txid": coin["txid"], "vout": coin["vout"]}], {bob3.clone(): 4}]),
        );
        let funded = ok_rpc(
            &node,
            "fundrawtransaction",
            json!([raw, {"add_inputs": false, "subtractFeeFromOutputs": [0], "changeAddress": receive.clone()}]),
        );
        let chosen = tx_back(funded["hex"].as_str().unwrap());
        assert_eq!(chosen.inputs.len(), 1);
        assert_eq!(
            hex::encode(chosen.inputs[0].prev.txid.0),
            coin["txid"].as_str().unwrap()
        );
        assert_eq!(
            paid_to(&chosen, &bob3),
            400_000_000 - funded["fee_feathers"].as_u64().unwrap()
        );
        assert_eq!(
            paid_to(&chosen, &receive),
            coin["amount_feathers"].as_u64().unwrap() - 400_000_000
        );

        // lockunspent keeps coins out of every send and out of listunspent.
        let mut all = Vec::new();
        for c in coins.as_array().unwrap() {
            all.push(json!({"txid": c["txid"], "vout": c["vout"]}));
        }
        let first = vec![all[0].clone()];
        ok_rpc(&node, "lockunspent", json!([false, first.clone(), true]));
        assert_eq!(
            err_rpc(&node, "lockunspent", json!([false, first.clone()]))["code"],
            -8
        );
        assert_eq!(
            ok_rpc(&node, "listunspent", json!([]))
                .as_array()
                .unwrap()
                .len(),
            all.len() - 1
        );
        ok_rpc(&node, "lockunspent", json!([false, all[1..].to_vec()]));
        assert_eq!(ok_rpc(&node, "listunspent", json!([])), json!([]));
        assert_eq!(
            err_rpc(&node, "sendmany", json!(["", {bob1.clone(): 1}]))["code"],
            -6
        );
        assert!(node.send(&bob1, "1").is_err());
        assert_eq!(
            err_rpc(
                &node,
                "lockunspent",
                json!([false, [{"txid": "22".repeat(32), "vout": 0}]])
            )["code"],
            -8
        );
        let unknown = json!([{"txid": "22".repeat(32), "vout": 0}]);
        assert_eq!(
            err_rpc(&node, "lockunspent", json!([true, unknown]))["code"],
            -8
        );
        ok_rpc(&node, "lockunspent", json!([true, all[1..].to_vec()]));
        assert_eq!(
            ok_rpc(&node, "listlockunspent", json!([]))
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // History.
        let start_hash = node.shared.chain.lock().unwrap().canon_hashes()[3];
        let since = ok_rpc(&node, "listsinceblock", json!([hex::encode(start_hash.0)]));
        let rows = since["transactions"].as_array().unwrap();
        assert!(rows.iter().any(|r| r["txid"] == json!(txid)
            && r["category"] == "send"
            && r["address"] == json!(bob1)));
        assert!(rows.iter().any(|r| r["category"] == "generate"));
        assert_eq!(
            since["lastblock"],
            json!(hex::encode(node.shared.chain.lock().unwrap().tip().0))
        );
        assert_eq!(since["removed"], json!([]));
        let deep = ok_rpc(&node, "listsinceblock", json!([null, 3]));
        let tip = node.height();
        assert_eq!(
            deep["lastblock"],
            json!(hex::encode(
                node.shared.chain.lock().unwrap().canon_hashes()[(tip - 2) as usize].0
            ))
        );
        assert_eq!(
            err_rpc(&node, "listsinceblock", json!(["33".repeat(32)]))["code"],
            -5
        );
        let received = ok_rpc(&node, "listreceivedbyaddress", json!([1, false]));
        let row = received
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["address"] == json!(receive))
            .expect("mining address listed")
            .clone();
        assert_eq!(
            row["amount_feathers"],
            ok_rpc(&node, "getreceivedbyaddress", json!([receive.clone()]))
                .as_f64()
                .map(|v| (v * 1e8).round() as u64)
                .unwrap()
        );
        assert!(!row["txids"].as_array().unwrap().is_empty());
        let with_empty = ok_rpc(&node, "listreceivedbyaddress", json!([1, true]));
        assert!(with_empty.as_array().unwrap().len() >= received.as_array().unwrap().len());
        let one = ok_rpc(
            &node,
            "listreceivedbyaddress",
            json!([1, true, null, receive.clone()]),
        );
        assert_eq!(one.as_array().unwrap().len(), 1);

        // Waiting payments survive a restart, and are announced again.
        let waiting = node.send(&bob2, "1").unwrap();
        let saved = ok_rpc(&node, "savemempool", json!([]));
        assert!(saved["filename"].as_str().unwrap().ends_with("mempool.dat"));
        assert_eq!(
            ok_rpc(&node, "resendwallettransactions", json!([])),
            json!([waiting.clone()])
        );
        drop(node);
        let node = restart(|| config(dir.clone()));
        assert_eq!(
            ok_rpc(&node, "getrawmempool", json!([])),
            json!([waiting.clone()])
        );
        assert_eq!(
            ok_rpc(&node, "resendwallettransactions", json!([])),
            json!([waiting.clone()])
        );
        // The persistent lock survived; the other locks did not exist anymore.
        assert_eq!(ok_rpc(&node, "listlockunspent", json!([])), json!(first));
        // Once mined, the saved copy is dropped on the next start.
        ok_rpc(&node, "walletpassphrase", json!(["pw", 600]));
        mine_blocks(&node, 1);
        drop(node);
        let node = restart(|| config(dir.clone()));
        assert_eq!(ok_rpc(&node, "getrawmempool", json!([])), json!([]));
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn tx_back(hex_text: &str) -> canary_consensus::Tx {
        canary_consensus::Tx::decode(&hex::decode(hex_text).unwrap()).unwrap()
    }

    fn parse_test_hash(text: &str) -> canary_primitives::Hash {
        let bytes: [u8; 32] = hex::decode(text).unwrap().try_into().unwrap();
        canary_primitives::Hash(bytes)
    }

    fn http_get(addr: &std::net::SocketAddr, method: &str, path: &str) -> String {
        use std::io::{Read, Write};
        use std::net::TcpStream;
        let mut stream = TcpStream::connect(addr).expect("connect");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .ok();
        let req =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).unwrap();
        buf
    }

    fn http_json(addr: &std::net::SocketAddr, path: &str) -> serde_json::Value {
        let raw = http_get(addr, "GET", path);
        let body = raw.split("\r\n\r\n").nth(1).unwrap_or("");
        serde_json::from_str(body).unwrap_or_else(|err| panic!("{path}: {err}: {raw}"))
    }

    #[test]
    fn mainnet_draft_starts() {
        let dir = std::env::temp_dir().join(format!("canary-mainnet-{}", std::process::id()));
        let started = Node::start(NodeConfig {
            datadir: dir.clone(),
            rpc_port: 0,
            params: NetworkParams::mainnet_draft(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 0,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        });
        let node = started.expect("pinned mainnet starts");
        assert!(!node
            .shared
            .mining
            .load(std::sync::atomic::Ordering::Relaxed));
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mainnet_refuses_a_launchable_flag_when_honeypot_keys_are_missing() {
        let dir = std::env::temp_dir().join(format!("canary-mainnet-keys-{}", std::process::id()));
        let mut params = NetworkParams::mainnet_draft();
        params.headline = "Canary launch headline".into();
        params.honeypot_public = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
        params.launchable = true;
        assert!(!params.honeypot_keys_configured());
        let started = Node::start(NodeConfig {
            datadir: dir,
            rpc_port: 0,
            params,
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 0,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        });
        match started {
            Err(err) => assert!(err.contains("missing honeypot"), "{err}"),
            Ok(_) => panic!("mainnet started without honeypot keys"),
        }
    }

    #[test]
    fn a_stale_header_batch_is_kept_and_a_rival_branch_is_not_banned() {
        let params = NetworkParams::devnet();
        let payout = Script::PayToKey {
            scheme: canary_primitives::SchemeId::Falcon512,
            pk_hash: canary_primitives::Hash::zero(),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let mut chain = Chain::open(params.clone());
        for extra in 1..4 {
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain.mine(payout.clone(), extra, time, vec![], 48).unwrap();
            let now = block.header.time;
            chain.consider(block, now).unwrap();
        }
        assert_eq!(chain.height(), 3);
        let headers: Vec<Vec<u8>> = (1..=3)
            .map(|height| {
                chain
                    .block(&chain.canon_hashes()[height])
                    .unwrap()
                    .encode_header()
            })
            .collect();
        assert_eq!(
            super::plan_header_chain(&chain, &headers),
            HeaderPlan::Fetch(4)
        );
        assert_eq!(
            super::plan_header_chain(&chain, &headers[..1]),
            HeaderPlan::Fetch(4)
        );
        let parent = chain.canon_hashes()[1];
        let time = chain.tip_time() + params.target_spacing_ms;
        let rival = chain
            .mine_on(&parent, payout.clone(), 90, time, vec![], 64)
            .unwrap();
        assert_eq!(
            super::plan_header_chain(&chain, &[rival.encode_header()]),
            HeaderPlan::Fetch(2)
        );
        let mut broken = rival.encode_header();
        broken.extend_from_slice(&headers[2]);
        assert_eq!(
            super::plan_header_chain(&chain, &[broken]),
            HeaderPlan::Reject
        );
        let mut bad_pow = rival.clone();
        if let Some(first) = bad_pow.header.vector.first_mut() {
            *first = first.saturating_add(1);
        }
        assert_eq!(
            super::plan_header_chain(&chain, &[bad_pow.encode_header()]),
            HeaderPlan::Reject
        );
        let mut other = Chain::open(params.clone());
        let foreign = other
            .mine(
                payout.clone(),
                7,
                other.tip_time() + params.target_spacing_ms,
                vec![],
                48,
            )
            .unwrap();
        other
            .consider(foreign.clone(), foreign.header.time)
            .unwrap();
        let child = other
            .mine(
                payout,
                8,
                other.tip_time() + params.target_spacing_ms,
                vec![],
                48,
            )
            .unwrap();
        assert_eq!(
            super::plan_header_chain(&chain, &[child.encode_header()]),
            HeaderPlan::Earlier
        );
    }

    #[test]
    fn an_existing_seed_file_gains_the_public_seed() {
        let path =
            std::env::temp_dir().join(format!("canary-seeds-existing-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, "# mine\nexample.com:18620\n").unwrap();
        assert!(super::ensure_public_seed(&path).unwrap());
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("# mine"));
        assert!(text.contains("example.com:18620"));
        assert!(text.contains(super::PUBLIC_SEED));
        assert!(text.contains(super::PUBLIC_SEED_B));
        assert!(!super::ensure_public_seed(&path).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);

        let multi =
            std::env::temp_dir().join(format!("canary-seeds-multi-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&multi);
        std::fs::write(
            &multi,
            "/dns4/iriguchi.proxy.rlwy.net/tcp/29867/p2p/12D3KooW\nfriend.example:9\n",
        )
        .unwrap();
        assert!(super::ensure_public_seed(&multi).unwrap());
        let kept = std::fs::read_to_string(&multi).unwrap();
        assert!(kept.contains("friend.example:9"));
        assert!(!kept.lines().any(|line| line == super::PUBLIC_SEED));
        assert!(kept.contains(super::PUBLIC_SEED_B));
        assert!(!super::ensure_public_seed(&multi).unwrap());

        let fresh = std::env::temp_dir().join(format!(
            "canary-seeds-fresh-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&fresh);
        assert!(super::ensure_public_seed(&fresh).unwrap());
        let fresh_text = std::fs::read_to_string(&fresh).unwrap();
        assert!(fresh_text.contains(super::PUBLIC_SEED));
        assert!(fresh_text.contains(super::PUBLIC_SEED_B));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&multi);
        let _ = std::fs::remove_file(&fresh);
    }

    #[test]
    fn a_hostname_seed_keeps_its_name() {
        let dial = super::resolve_seed(super::PUBLIC_SEED, 18620).unwrap();
        assert_eq!(dial, "/dns4/iriguchi.proxy.rlwy.net/tcp/29867");
        let dial_b = super::resolve_seed(super::PUBLIC_SEED_B, 18620).unwrap();
        assert_eq!(dial_b, "/dns4/reseau.proxy.rlwy.net/tcp/32116");
        assert_eq!(super::PUBLIC_SEEDS.len(), 2);
        assert!(super::resolve_seed("localhost:18620", 18620).is_none());
        assert_eq!(
            super::resolve_seed("1.1.1.1:18620", 9).as_deref(),
            Some("/ip4/1.1.1.1/tcp/18620")
        );
    }

    #[test]
    fn seed_lines_skip_comments_and_the_dns_prefix() {
        let lines = super::read_seed_lines("# note\n\ndns:seed.example\n host:9 \n");
        assert_eq!(
            lines,
            vec!["seed.example".to_string(), "host:9".to_string()]
        );
        let missing = std::env::temp_dir().join(format!("canary-no-seeds-{}", std::process::id()));
        let _ = std::fs::remove_file(&missing);
        assert!(super::read_seed_file(&missing).unwrap().is_empty());
    }

    #[test]
    fn remembered_peers_keep_a_public_address_and_drop_a_private_one() {
        let path = std::env::temp_dir().join(format!("canary-peers-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let dir = std::env::temp_dir().join(format!("canary-peers-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let id = canary_p2p::load_or_create_keypair(&dir.join("p2p.key"))
            .unwrap()
            .public()
            .to_peer_id();
        let public = format!("/ip4/1.1.1.1/tcp/18620/p2p/{id}");
        std::fs::write(
            &path,
            format!(
                "# old\n/ip4/10.0.0.8/tcp/18620/p2p/{id}\n/ip4/192.168.0.4/tcp/18620/p2p/{id}\n"
            ),
        )
        .unwrap();
        super::merge_peer_file(
            &path,
            &[
                format!("/ip4/10.0.0.8/tcp/18620/p2p/{id}"),
                format!("/ip4/1.1.1.1/tcp/18621/p2p/{id}"),
                format!("/ip4/1.1.1.1/tcp/18622/p2p/{id}"),
                public.clone(),
                public.clone(),
            ],
        )
        .unwrap();
        let lines = super::read_seed_file(&path).unwrap();
        assert_eq!(lines, vec![public]);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn addnode_dials_and_saves_the_seed() {
        let dir = std::env::temp_dir().join(format!("canary-addnode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let node = Node::start(NodeConfig {
            datadir: dir.clone(),
            rpc_port: 0,
            params: NetworkParams::devnet(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 0,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        })
        .expect("devnet starts");
        let first = node
            .rpc("addnode", serde_json::json!(["/ip4/127.0.0.1/tcp/9"]))
            .expect("rpc");
        assert_eq!(first["result"]["dial"], "/ip4/127.0.0.1/tcp/9");
        assert_eq!(first["result"]["saved"], true);
        let again = node
            .rpc("addnode", serde_json::json!(["/ip4/127.0.0.1/tcp/9"]))
            .expect("rpc");
        assert_eq!(again["result"]["saved"], false);
        let skipped = node
            .rpc("addnode", serde_json::json!(["# skip"]))
            .expect("rpc");
        assert!(skipped.get("error").is_some(), "{skipped}");
        let saved = std::fs::read_to_string(dir.join("seeds.txt")).unwrap();
        assert_eq!(
            super::read_seed_lines(&saved),
            vec!["/ip4/127.0.0.1/tcp/9".to_string()]
        );
        let info = node.rpc("getnetworkinfo", serde_json::json!([])).unwrap();
        assert_eq!(info["result"]["seeds"][0], "/ip4/127.0.0.1/tcp/9");
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn start_reports_real_chain_load_progress() {
        let dir =
            std::env::temp_dir().join(format!("canary-start-progress-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let events = std::sync::Mutex::new(Vec::new());
        let node = Node::start_with_progress(
            NodeConfig {
                datadir: dir.clone(),
                rpc_port: 0,
                params: NetworkParams::devnet(),
                fast_kdf: true,
                rpc_password: None,
                seeds: Vec::new(),
                listen_public: false,
                threads: 1,
                eco: false,
                public_addr: None,
                max_peers: 0,
                max_peers_per_ip: 0,
            },
            |event| events.lock().unwrap().push(event),
        )
        .expect("devnet starts");
        let seen = events.lock().unwrap().clone();
        assert!(
            seen.iter()
                .any(|event| matches!(event, super::NodeStartEvent::LoadingChain { .. })),
            "{seen:?}"
        );
        assert!(
            seen.iter()
                .any(|event| matches!(event, super::NodeStartEvent::StartingNetwork)),
            "{seen:?}"
        );
        let info = node.rpc("getnetworkinfo", serde_json::json!([])).unwrap();
        assert_eq!(info["result"]["height"], 0);
        assert_eq!(info["result"]["peer_height"], 0);
        assert!(info["result"]["sync"]
            .as_str()
            .unwrap_or("")
            .contains("connecting"));
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn getblock_gives_raw_bytes_for_an_indexer() {
        use serde_json::json;
        let root = std::env::temp_dir().join(format!("canary-rawblock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let node = Node::start(NodeConfig {
            datadir: root.clone(),
            rpc_port: 0,
            params: NetworkParams::devnet(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        })
        .unwrap();
        let reply = node.rpc("getblockhash", json!([0])).unwrap();
        let hash = reply["result"].as_str().unwrap().to_string();

        for verbosity in [json!(0), json!(false)] {
            let raw = node.rpc("getblock", json!([hash, verbosity])).unwrap();
            let bytes = hex::decode(raw["result"].as_str().unwrap()).unwrap();
            let block = Block::decode(&bytes).unwrap();
            assert_eq!(hex::encode(block.hash().0), hash);

            let raw = node
                .rpc("getblockheader", json!([hash, verbosity]))
                .unwrap();
            let bytes = hex::decode(raw["result"].as_str().unwrap()).unwrap();
            let header = Block::decode_header(&bytes).unwrap();
            assert_eq!(hex::encode(header.hash().0), hash);
        }

        // The JSON forms are unchanged.
        let json_block = node.rpc("getblock", json!([hash])).unwrap();
        assert_eq!(json_block["result"]["hash"], hash.as_str());
        assert!(json_block["result"]["tx"].is_array(), "{json_block}");
        let verbose = node.rpc("getblock", json!([hash, 1])).unwrap();
        assert_eq!(verbose["result"]["hash"], hash.as_str());

        drop(node);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_pool_template_sealed_outside_the_node_extends_the_chain() {
        use serde_json::json;
        let root = std::env::temp_dir().join(format!("canary-pool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let mk = |name: &str| NodeConfig {
            datadir: root.join(name),
            rpc_port: 0,
            params: NetworkParams::devnet(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        };
        let a = Node::start(mk("a")).unwrap();
        a.create_wallet("pool-password").unwrap();
        let payout = a.new_address().unwrap();

        let valid = a.rpc("validateaddress", json!([payout])).unwrap();
        assert_eq!(valid["result"]["isvalid"], true, "{valid}");
        let foreign = a
            .rpc(
                "validateaddress",
                json!([payout.replacen("dcanary1", "canary1", 1)]),
            )
            .unwrap();
        assert_eq!(foreign["result"]["isvalid"], false, "{foreign}");
        let junk = a.rpc("validateaddress", json!(["not-an-address"])).unwrap();
        assert_eq!(junk["result"]["isvalid"], false, "{junk}");

        let lonely = a.rpc("getblocktemplate", json!([payout])).unwrap();
        assert!(
            lonely["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("no peers"),
            "{lonely}"
        );

        let b = Node::start(mk("b")).unwrap();
        b.dial(a.listen());
        wait_until("peers", || a.peer_count() >= 1 && b.peer_count() >= 1).unwrap();

        let no_payout = a.rpc("getblocktemplate", json!([])).unwrap();
        assert!(
            no_payout["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("no payout address"),
            "{no_payout}"
        );
        let other_net = payout.replacen("dcanary1", "canary1", 1);
        let refused = a.rpc("getblocktemplate", json!([other_net])).unwrap();
        assert!(refused["error"].is_object(), "{refused}");

        let reply = a.rpc("getblocktemplate", json!([payout])).unwrap();
        let template = &reply["result"];
        assert_eq!(template["height"], 1, "{reply}");
        assert!(template["coinbase_value"].as_u64().unwrap() > 0);
        let raw = hex::decode(template["block"].as_str().unwrap()).unwrap();
        let mut block = Block::decode(&raw).unwrap();
        assert!(block.header.vector.is_empty());
        let again = a.rpc("getblocktemplate", json!([payout])).unwrap();
        assert_ne!(
            again["result"]["block"], template["block"],
            "each template takes a fresh coinbase extra"
        );

        let unsealed = a
            .rpc("submitblock", json!([hex::encode(block.encode())]))
            .unwrap();
        assert!(
            unsealed["error"]["message"]
                .as_str()
                .unwrap_or("")
                .starts_with("rejected"),
            "{unsealed}"
        );
        assert_eq!(a.height(), 0);

        // The pool's side: search nonces on the template, outside the node.
        loop {
            let start = block.header.nonce;
            if block.header.try_seal(1_000) {
                break;
            }
            block.header.nonce = start + 1_000;
        }
        let sealed = hex::encode(block.encode());
        let accepted = a.rpc("submitblock", json!([sealed])).unwrap();
        assert_eq!(accepted["result"]["result"], "extended", "{accepted}");
        assert_eq!(accepted["result"]["height"], 1);
        assert_eq!(a.height(), 1);
        wait_until("peer receives the pool block", || b.height() >= 1).unwrap();

        let duplicate = a.rpc("submitblock", json!([sealed])).unwrap();
        assert_eq!(duplicate["result"]["result"], "duplicate", "{duplicate}");
        let garbage = a.rpc("submitblock", json!(["00ff"])).unwrap();
        assert!(garbage["error"].is_object(), "{garbage}");
        // A body far past one 64 KB read still arrives whole.
        let big = a
            .rpc("submitblock", json!(["00".repeat(1_000_000)]))
            .unwrap();
        assert!(
            big["error"]["message"]
                .as_str()
                .unwrap_or("")
                .starts_with("block decode"),
            "{big}"
        );

        drop(a);
        drop(b);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn seed_lines_reject_embedded_newlines() {
        let dir = std::env::temp_dir().join(format!("canary-seed-nl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("seeds.txt");
        let err = append_seed_line(&path, "127.0.0.1:1\n8.8.8.8:1").unwrap_err();
        assert!(err.contains("one line"), "{err}");
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn payout_address_must_match_the_network() {
        let dir = std::env::temp_dir().join(format!("canary-payout-hrp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let node = Node::start(NodeConfig {
            datadir: dir.clone(),
            rpc_port: 0,
            params: NetworkParams::devnet(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        })
        .unwrap();
        node.create_wallet("pw").unwrap();
        let receive = node.new_address().unwrap();
        node.set_payout_address(&receive).unwrap();
        let other = receive.replacen("dcanary", "tcanary", 1);
        let err = node.set_payout_address(&other).unwrap_err();
        assert!(
            err.contains("different Canary network") || err.contains("address"),
            "{err}"
        );
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn trip_scheme_rpc(node: &Node, scheme: canary_primitives::SchemeId, payout: &str) {
        use canary_consensus::{sighash, Script, Tx, TxIn, TxOut, Witness};
        let pot = Script::Honeypot { scheme };
        let (prev, entry) = {
            let chain = node.shared.chain.lock().unwrap();
            let coins = chain.unspent(&pot);
            coins.into_iter().next().expect("honeypot output")
        };
        if entry.value == 0 {
            panic!("empty honeypot");
        }
        let honeypot =
            canary_crypto::honeypot_test_keypair(node.shared.params.network_id, scheme).unwrap();
        let dest = canary_wallet::script_from_address(payout).unwrap();
        let mut trip = Tx {
            version: 1,
            inputs: vec![TxIn {
                prev,
                sequence: 0,
                witness: Witness::Empty,
            }],
            outputs: vec![TxOut {
                value: entry.value.saturating_sub(8_000).max(1),
                script: dest,
            }],
            lock_time: 0,
            extra: 0,
            output_tokens: Vec::new(),
            token_op: canary_consensus::TokenOp::Transfer,
        };
        let genesis = node.shared.chain.lock().unwrap().genesis();
        let msg = sighash(&genesis, &trip, 0, entry.value, &entry.script);
        trip.inputs[0].witness = Witness::Standard {
            scheme: honeypot.scheme,
            public: honeypot.public.clone(),
            signature: canary_crypto::sign(honeypot.scheme, &honeypot.secret, &msg.0).unwrap(),
        };
        ok_rpc(
            node,
            "sendrawtransaction",
            json!([hex::encode(trip.encode())]),
        );
        mine_blocks(node, 1);
    }

    fn fund_later_honeypot(node: &Node, scheme: canary_primitives::SchemeId) {
        use canary_consensus::{OutPoint, Script, Tx, TxIn, TxOut, Witness};
        let pot = Script::Honeypot { scheme };
        let funded = {
            let chain = node.shared.chain.lock().unwrap();
            chain.unspent(&pot).iter().any(|(_, entry)| entry.value > 0)
        };
        if funded {
            return;
        }
        let coins = ok_rpc(node, "listunspent", json!([]));
        let pay = 100_000_000u64;
        let fee = 20_000u64;
        let coin = coins
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["spendable"].as_bool() != Some(false))
            .max_by_key(|row| {
                row["amount_feathers"]
                    .as_u64()
                    .or_else(|| row["feathers"].as_u64())
                    .unwrap_or(0)
            })
            .expect("spendable coin");
        let txid = coin["txid"].as_str().unwrap();
        let vout = coin["vout"].as_u64().unwrap() as u32;
        let value = coin["amount_feathers"]
            .as_u64()
            .or_else(|| coin["feathers"].as_u64())
            .expect("coin value");
        assert!(
            value > pay + fee,
            "need a coin large enough to fund the honeypot"
        );
        let change_addr = ok_rpc(node, "getreceivingaddress", json!([]))
            .as_str()
            .unwrap()
            .to_string();
        let change_script = canary_wallet::script_from_address(&change_addr).unwrap();
        let tx = Tx {
            version: 1,
            inputs: vec![TxIn {
                prev: OutPoint {
                    txid: canary_primitives::Hash(hex::decode(txid).unwrap().try_into().unwrap()),
                    vout,
                },
                sequence: 0,
                witness: Witness::Empty,
            }],
            outputs: vec![
                TxOut {
                    value: pay,
                    script: pot,
                },
                TxOut {
                    value: value - pay - fee,
                    script: change_script,
                },
            ],
            lock_time: 0,
            extra: 0,
            output_tokens: Vec::new(),
            token_op: canary_consensus::TokenOp::Transfer,
        };
        let signed = ok_rpc(
            node,
            "signrawtransactionwithwallet",
            json!([hex::encode(tx.encode())]),
        );
        assert_eq!(signed["complete"], true, "{signed}");
        ok_rpc(
            node,
            "sendrawtransaction",
            json!([signed["hex"].as_str().unwrap()]),
        );
        mine_blocks(node, 1);
    }

    #[test]
    fn getbalance_skips_mempool_outputs_already_spent_by_another_pool_tx() {
        let dir = std::env::temp_dir().join(format!(
            "canary-pool-balance-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let node = Node::start(NodeConfig {
            datadir: dir.clone(),
            rpc_port: 0,
            params: NetworkParams::devnet(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        })
        .expect("devnet starts");
        node.create_wallet("pw").unwrap();
        mine_blocks(&node, 3);
        let dest = node.new_address().unwrap();
        let before = ok_rpc(&node, "getbalance", json!([]))["feathers"]
            .as_u64()
            .unwrap();
        ok_rpc(&node, "sendtoaddress", json!([dest, "1"]));
        let mid = ok_rpc(&node, "getbalance", json!([]))["feathers"]
            .as_u64()
            .unwrap();
        assert!(mid < before, "first payment must leave the confirmed set");
        let dest2 = node.new_address().unwrap();
        ok_rpc(&node, "sendtoaddress", json!([dest2, "0.5"]));
        let after = ok_rpc(&node, "getbalance", json!([]))["feathers"]
            .as_u64()
            .unwrap();
        assert!(
            after <= mid,
            "a second mempool spend must not count the first change twice: before {before} mid {mid} after {after}"
        );
        let listed = ok_rpc(&node, "listtransactions", json!([]));
        let again = ok_rpc(&node, "listtransactions", json!([]));
        assert_eq!(listed, again, "mempool rows must be deterministic");
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrate_rpc_sweeps_across_a_test_ladder_activation() {
        let dir = std::env::temp_dir().join(format!(
            "canary-migrate-rpc-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut params = NetworkParams::devnet();
        // Setup mining can add several blocks per call. Keep activation far
        // enough out that the pre-activation spend check still runs first.
        params.ladder_activation_mtp_ms = Some(params.genesis_time + params.target_spacing_ms * 80);
        let node = Node::start(NodeConfig {
            datadir: dir.clone(),
            rpc_port: 0,
            params: params.clone(),
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        })
        .expect("devnet starts");
        node.create_wallet("pw").unwrap();
        mine_blocks(&node, 4);
        let mldsa = ok_rpc(&node, "getnewaddress", json!(["ml-dsa-65"]))
            .as_str()
            .unwrap()
            .to_string();
        ok_rpc(&node, "sendtoaddress", json!([mldsa, "1"]));
        mine_blocks(&node, 1);
        fund_later_honeypot(&node, canary_primitives::SchemeId::MlDsa65);
        let payout = ok_rpc(&node, "getreceivingaddress", json!([]))
            .as_str()
            .unwrap()
            .to_string();
        trip_scheme_rpc(&node, canary_primitives::SchemeId::MlDsa65, &payout);
        assert!(
            node.shared.chain.lock().unwrap().canary().tripped
                [canary_primitives::SchemeId::MlDsa65 as u8 as usize],
            "ML-DSA honeypot spend must trip the scheme"
        );
        assert!(
            !ok_rpc(&node, "getblockchaininfo", json!([]))["ladder_active"]
                .as_bool()
                .unwrap()
        );
        let refused = node
            .rpc("sendtoaddress", json!([payout, "0.1", "ml-dsa-65"]))
            .unwrap();
        assert!(
            refused.get("result").is_none(),
            "backup spend of a tripped non-active scheme stays out before activation: {refused}"
        );
        while !node.shared.chain.lock().unwrap().ladder_active() {
            mine_blocks(&node, 1);
        }
        let falcon_before = ok_rpc(&node, "getbalance", json!([]))["schemes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["scheme"] == "falcon-512")
            .and_then(|row| row["feathers"].as_u64())
            .unwrap_or(0);
        let early_too_soon = node.rpc("migrate", json!([true])).unwrap();
        assert!(
            early_too_soon["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("sweep coins on a tripped or disabled scheme first"),
            "early migrate must not hop Falcon while ML-DSA coins remain: {early_too_soon}"
        );
        let after = ok_rpc(&node, "migrate", json!([]));
        assert!(after["txids"].as_array().unwrap().len() >= 1, "{after}");
        assert!(after["moved_feathers"].as_u64().unwrap_or(0) > 0, "{after}");
        let dest = after["address"].as_str().unwrap().to_string();
        let listed = ok_rpc(&node, "listaddresses", json!([]));
        assert!(
            listed
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["address"] == dest),
            "migrate destination must be saved: {after} {listed}"
        );
        mine_blocks(&node, 1);
        let schemes = ok_rpc(&node, "getbalance", json!([]));
        let mldsa_left = schemes["schemes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["scheme"] == "ml-dsa-65")
            .and_then(|row| row["feathers"].as_u64())
            .unwrap_or(0);
        let falcon_after = schemes["schemes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["scheme"] == "falcon-512")
            .and_then(|row| row["feathers"].as_u64())
            .unwrap_or(0);
        assert_eq!(mldsa_left, 0, "{schemes}");
        assert!(
            falcon_after > 0 && falcon_before > 0,
            "healthy Falcon coins stay on the active scheme: before {falcon_before} after {schemes}"
        );
        let again = node.rpc("migrate", json!([])).unwrap();
        assert!(
            again.get("result").is_none(),
            "a second migrate must not move healthy Falcon coins: {again}"
        );
        assert!(
            again["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("nothing to migrate"),
            "{again}"
        );
        let early = ok_rpc(&node, "migrate", json!([true]));
        assert!(early["moved_feathers"].as_u64().unwrap_or(0) > 0, "{early}");
        let early_dest = early["address"].as_str().unwrap();
        let early_script = canary_wallet::script_from_address(early_dest).unwrap();
        assert!(
            matches!(
                early_script,
                canary_consensus::Script::PayToKey {
                    scheme: canary_primitives::SchemeId::Falcon1024,
                    ..
                }
            ),
            "early migrate skips tripped ML-DSA: {early}"
        );
        mine_blocks(&node, 1);
        let schemes = ok_rpc(&node, "getbalance", json!([]));
        let falcon_1024 = schemes["schemes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["scheme"] == "falcon-1024")
            .and_then(|row| row["feathers"].as_u64())
            .unwrap_or(0);
        assert!(falcon_1024 > 0, "{schemes}");
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn migrate_rpc_early_moves_falcon_before_activation() {
        let dir = std::env::temp_dir().join(format!(
            "canary-migrate-early-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut params = NetworkParams::devnet();
        params.ladder_activation_mtp_ms = Some(params.genesis_time + params.target_spacing_ms * 80);
        let node = Node::start(NodeConfig {
            datadir: dir.clone(),
            rpc_port: 0,
            params,
            fast_kdf: true,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 1,
            eco: false,
            public_addr: None,
            max_peers: 0,
            max_peers_per_ip: 0,
        })
        .expect("devnet starts");
        node.create_wallet("pw").unwrap();
        let empty = node.rpc("migrate", json!([true])).unwrap();
        assert!(
            empty["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("no coins on the active scheme to move"),
            "{empty}"
        );
        mine_blocks(&node, 3);
        assert!(
            !ok_rpc(&node, "getblockchaininfo", json!([]))["ladder_active"]
                .as_bool()
                .unwrap()
        );
        let refused = node.rpc("migrate", json!([])).unwrap();
        assert!(
            refused["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("nothing to migrate"),
            "{refused}"
        );
        let moved = ok_rpc(&node, "migrate", json!([true]));
        assert!(moved["moved_feathers"].as_u64().unwrap_or(0) > 0, "{moved}");
        let dest = moved["address"].as_str().unwrap();
        let dest_script = canary_wallet::script_from_address(dest).unwrap();
        assert!(matches!(
            dest_script,
            canary_consensus::Script::PayToKey {
                scheme: canary_primitives::SchemeId::MlDsa65,
                ..
            }
        ));
        mine_blocks(&node, 1);
        let schemes = ok_rpc(&node, "getbalance", json!([]));
        let mldsa = schemes["schemes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["scheme"] == "ml-dsa-65")
            .and_then(|row| row["feathers"].as_u64())
            .unwrap_or(0);
        assert!(mldsa > 0, "{schemes}");
        drop(node);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

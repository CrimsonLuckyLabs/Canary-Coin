//! Local Canary node.
//!
//! JSON-RPC listens on 127.0.0.1 only and has no authentication. Do not expose
//! it. Mainnet parameters exist so the wire format is stable, and the node
//! refuses to start them: they are unaudited and the miner is not calibrated
//! past dimension 8.

mod rpc;

use canary_consensus::{ApplyResult, Block, Chain, NetworkParams, Script, Tx};
use canary_crypto::KdfParams;
use canary_mempool::Mempool;
use canary_p2p::{spawn, Cmd, Hooks, Net, Tip};
use canary_primitives::Hash;
use canary_storage::Store;
use canary_wallet::{script_from_address, Wallet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Wallet secrets are dropped after this much time with no wallet RPC.
pub const AUTOLOCK: Duration = Duration::from_secs(10 * 60);

pub struct NodeConfig {
    pub datadir: PathBuf,
    /// Bind port. Zero picks a free port.
    pub rpc_port: u16,
    pub params: NetworkParams,
    /// Test KDF. The CLI uses the recommended Argon2id parameters.
    pub fast_kdf: bool,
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
}

pub struct Node {
    shared: Arc<Shared>,
    net: Net,
    rpc: SocketAddr,
}

impl Node {
    pub fn start(config: NodeConfig) -> Result<Self, String> {
        if !config.params.launchable {
            return Err(format!(
                "{} is not launchable. Parameters are unaudited and uncalibrated.",
                config.params.name
            ));
        }
        std::fs::create_dir_all(&config.datadir).map_err(|e| e.to_string())?;
        let store = Store::open(&config.datadir.join("chain.redb")).map_err(|e| e.to_string())?;
        let chain = store
            .load(config.params.clone())
            .map_err(|e| e.to_string())?;
        let wallet_path = config.datadir.join("wallet.json");
        let wallet = if wallet_path.exists() {
            Some(Wallet::load(&wallet_path).map_err(|e| e.to_string())?)
        } else {
            None
        };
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
        });
        let hooks = hooks(shared.clone());
        let net = spawn(hooks, shared.peers.clone())?;
        *shared.cmd.lock().unwrap() = Some(net.cmd.clone());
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

    pub fn rpc(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        rpc::request(self.rpc, method, params)
    }

    pub fn dial(&self, addr: &str) {
        let _ = self.net.cmd.send(Cmd::Dial(addr.to_string()));
    }

    pub fn peer_count(&self) -> usize {
        self.net.peers.lock().unwrap().len()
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
}

impl Drop for Node {
    fn drop(&mut self) {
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
    Hooks {
        on_block: Arc::new(move |body| {
            if let Ok(block) = Block::decode(&body) {
                let _ = blocks.accept_block(block);
            }
        }),
        on_tx: Arc::new(move |body| {
            if let Ok(tx) = Tx::decode(&body) {
                let _ = txs.accept_tx(tx, false);
            }
        }),
        tip: Arc::new(move || {
            let chain = tip.chain.lock().unwrap();
            Tip {
                network: chain.params().network_id,
                genesis: chain.genesis().0,
                hash: chain.tip().0,
                height: chain.height(),
            }
        }),
        block_at: Arc::new(move |height| {
            let chain = at.chain.lock().unwrap();
            let hash = chain.canon_hashes().get(height as usize).copied()?;
            chain.block(&hash).map(Block::encode)
        }),
        stop: shared.stop.clone(),
    }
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
        let idle = shared.last_activity.lock().unwrap().elapsed();
        if idle >= AUTOLOCK {
            shared.lock_wallet();
        }
    }
}

fn miner_loop(shared: Arc<Shared>) {
    while !shared.stop.load(Ordering::Relaxed) {
        if !shared.mining.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        }
        let payout = shared.payout.lock().unwrap().clone();
        let Some(payout) = payout else {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        let sealed = {
            let chain = shared.chain.lock().unwrap();
            let txs = shared.mempool.lock().unwrap().candidates(&chain);
            let extra = shared.extra.fetch_add(1, Ordering::Relaxed);
            canary_miner::seal(&chain, payout, txs, extra)
        };
        match sealed {
            Ok(block) => {
                if let Err(err) = shared.accept_block(block) {
                    *shared.note.lock().unwrap() = format!("accept {err}");
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(err) => {
                *shared.note.lock().unwrap() = format!("seal {err}");
                std::thread::sleep(Duration::from_millis(20));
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
        let now = now_ms().max(block.header.time);
        let hash = block.hash();
        let raw = block.encode();
        let mut chain = self.chain.lock().unwrap();
        let apply = chain.consider(block, now).map_err(|e| e.to_string())?;
        if matches!(apply.result, ApplyResult::Extended | ApplyResult::Reorg) {
            let _ = self.store.write_canon(&chain);
            let _ = self
                .store
                .prune_witnesses(&chain, chain.params().prune_witness_depth);
            let included = chain
                .block(&hash)
                .map(|b| b.txs.clone())
                .unwrap_or_default();
            let mut mem = self.mempool.lock().unwrap();
            mem.remove_conflicts_and_included(&included);
            for tx in apply.disconnected {
                let _ = mem.insert(&chain, tx);
            }
            drop(mem);
            drop(chain);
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
        if announce {
            self.announce(Cmd::AnnounceTx(raw));
        }
        Ok(id)
    }

    fn touch(&self) {
        *self.last_activity.lock().unwrap() = Instant::now();
    }

    fn lock_wallet(&self) {
        if let Some(wallet) = self.wallet.lock().unwrap().as_mut() {
            wallet.lock();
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
                Ok(wallet) => wallet,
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
        let mut slot = self.wallet.lock().unwrap();
        let wallet = slot.as_mut().ok_or("no wallet")?;
        wallet
            .unlock_with_passphrase(password, passphrase)
            .map_err(|e| e.to_string())?;
        drop(slot);
        self.touch();
        Ok(())
    }

    fn migrate(&self) -> Result<(String, String), String> {
        self.touch();
        let tx = {
            let mut slot = self.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("no wallet")?;
            let chain = self.chain.lock().unwrap();
            let tx = wallet.migrate(&chain, false).map_err(|e| e.to_string())?;
            drop(chain);
            Self::save_wallet(wallet, &self.wallet_path)?;
            tx
        };
        let id = self.accept_tx(tx, true)?;
        let address = self
            .wallet
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|wallet| wallet.last_address())
            .unwrap_or_default();
        Ok((hex::encode(id.0), address))
    }

    fn kdf(&self) -> KdfParams {
        if self.fast_kdf {
            KdfParams::fast_for_tests()
        } else {
            KdfParams::recommended()
        }
    }

    fn save_wallet(wallet: &Wallet, path: &Path) -> Result<(), String> {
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
        wallet
            .new_address(canary_primitives::SchemeId::Falcon512)
            .map_err(|e| e.to_string())?;
        Self::save_wallet(&wallet, &self.wallet_path)?;
        *self.wallet.lock().unwrap() = Some(wallet);
        self.touch();
        Ok(phrase)
    }

    fn new_address(&self) -> Result<String, String> {
        let mut slot = self.wallet.lock().unwrap();
        let wallet = slot.as_mut().ok_or("no wallet")?;
        let address = wallet
            .new_address(canary_primitives::SchemeId::Falcon512)
            .map_err(|e| e.to_string())?;
        Self::save_wallet(wallet, &self.wallet_path)?;
        drop(slot);
        self.touch();
        Ok(address)
    }

    fn send(&self, to: &str, amount: &str) -> Result<String, String> {
        let tx = {
            let mut slot = self.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("no wallet")?;
            let chain = self.chain.lock().unwrap();
            let tx = wallet
                .send_canary(&chain, to, amount)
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
            let mut slot = self.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("create a wallet before mining")?;
            let script = wallet.receive_script().map_err(|e| e.to_string())?;
            Self::save_wallet(wallet, &self.wallet_path)?;
            *self.payout.lock().unwrap() = Some(script);
        }
        self.mining.store(on, Ordering::Relaxed);
        self.touch();
        Ok(())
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
    let info = rpc::request(a.rpc_addr(), "getblockchaininfo", serde_json::json!([]))?;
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

    #[test]
    fn three_node_devnet_confirms_a_payment() {
        let report = run_devnet().unwrap();
        assert!(report.contains("devnet ok"), "{report}");
    }

    #[test]
    fn mainnet_refuses_to_start() {
        let dir = std::env::temp_dir().join(format!("canary-mainnet-{}", std::process::id()));
        let started = Node::start(NodeConfig {
            datadir: dir,
            rpc_port: 0,
            params: NetworkParams::mainnet_draft(),
            fast_kdf: true,
        });
        match started {
            Err(err) => assert!(err.contains("not launchable"), "{err}"),
            Ok(_) => panic!("mainnet started"),
        }
    }
}

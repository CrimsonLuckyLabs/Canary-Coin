//! `canary node` runs a node. `canary mine` is the same process with mining on.
//! `canary wallet` manages the local wallet. `canary status`, `peers`,
//! `mine-start`, `mine-stop`, and `rpc` talk to a running node and read
//! `datadir/rpc.cookie` by default.
//! `canary genesis` prints a genesis hash and does not start a network.
//! `canary honeypot keygen` writes an encrypted secret file and prints public keys.
//! `canary pool-mine` mines for a pool over Canary stratum. It needs no node.

use canary_consensus::NetworkParams;
use canary_crypto::{seal_honeypot_keys, KdfParams};
use canary_node::{read_rpc_cookie, resolve_seed, rpc_call, Node, NodeConfig, PUBLIC_SEEDS};
use canary_wallet::Wallet;
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use zeroize::Zeroizing;

mod pool;

#[derive(Parser)]
#[command(name = "canary", about = "Canary node, wallet, and miner")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Peer three devnet nodes, mine, and confirm a 1 CANARY payment.
    Devnet,
    /// Print the genesis hash for a network. Does not listen or mine.
    Genesis {
        /// devnet, testnet, or mainnet
        #[arg(long, default_value = "mainnet")]
        network: String,
        /// Preview a headline. The hash uses this text and the keys in the binary.
        #[arg(long)]
        headline: Option<String>,
    },
    /// Run one node. RPC stays on 127.0.0.1. Use --listen-public for a seed.
    Node {
        /// devnet, testnet, or mainnet. Mainnet uses the pinned headline and keys.
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        /// Overrides the network's default RPC port. Always bound to 127.0.0.1.
        #[arg(long)]
        rpc_port: Option<u16>,
        /// Optional RPC password for user `canary`. A cookie is always written.
        /// Prefer `--rpc-password-file` or `CANARY_RPC_PASSWORD`.
        #[arg(long)]
        rpc_password: Option<String>,
        /// File containing the RPC password for user `canary`.
        #[arg(long)]
        rpc_password_file: Option<PathBuf>,
        /// Multiaddr, host:port, or DNS name. Repeat for several seeds.
        #[arg(long = "seed")]
        seeds: Vec<String>,
        /// Also read seeds from this file. Blank lines and `#` comments are skipped.
        /// A line `dns:host` is a DNS name using the network p2p port.
        #[arg(long)]
        seed_file: Option<PathBuf>,
        /// Bind p2p on 0.0.0.0 and the network's port. RPC stays on localhost.
        #[arg(long)]
        listen_public: bool,
        /// Miner threads. Zero uses physical cores minus one.
        #[arg(long, default_value_t = 0)]
        threads: usize,
        /// Cap the miner at about a quarter of one core.
        #[arg(long)]
        eco: bool,
        /// Start mining after the node is up.
        #[arg(long)]
        mine: bool,
        /// Coinbase payout address. Defaults to the wallet mining payout.
        #[arg(long)]
        payout: Option<String>,
        /// Pause hashing while no peer is connected, and resume when one is.
        #[arg(long)]
        pause_without_peers: bool,
        /// Address other nodes can dial. A Railway seed uses the public proxy
        /// host and port, for example iriguchi.proxy.rlwy.net:29867. The
        /// container port is not that port. Unset, a node advertises itself
        /// only when its own interface address is public.
        #[arg(long)]
        public_addr: Option<String>,
        /// Read-only explorer, for example 127.0.0.1:18622. Not the wallet RPC.
        #[arg(long)]
        explorer: Option<String>,
        /// Connected peer cap. Desktop and home nodes default to 16.
        /// A public seed can raise this, for example `--max-peers 256`.
        #[arg(long, default_value_t = 16)]
        max_peers: usize,
        /// Inbound connections allowed from one remote IP. Defaults to 8.
        /// A seed behind a TCP proxy that hides client IPs can raise this
        /// to `--max-peers`.
        #[arg(long, default_value_t = 8)]
        max_peers_per_ip: usize,
    },
    /// Start a node and mine. Same flags as `canary node --mine`.
    Mine {
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long)]
        rpc_port: Option<u16>,
        #[arg(long)]
        rpc_password: Option<String>,
        #[arg(long)]
        rpc_password_file: Option<PathBuf>,
        #[arg(long = "seed")]
        seeds: Vec<String>,
        #[arg(long)]
        seed_file: Option<PathBuf>,
        #[arg(long)]
        listen_public: bool,
        #[arg(long, default_value_t = 0)]
        threads: usize,
        #[arg(long)]
        eco: bool,
        #[arg(long)]
        payout: Option<String>,
        #[arg(long)]
        pause_without_peers: bool,
        #[arg(long)]
        public_addr: Option<String>,
        #[arg(long)]
        explorer: Option<String>,
        #[arg(long, default_value_t = 16)]
        max_peers: usize,
        /// Inbound connections allowed from one remote IP. Defaults to 8.
        #[arg(long, default_value_t = 8)]
        max_peers_per_ip: usize,
    },
    /// Mine for a pool. Needs no local node: the pool sends the work.
    PoolMine {
        /// Pool stratum address, host:port.
        #[arg(long)]
        pool: String,
        /// Your payout address, optionally followed by .worker
        #[arg(long)]
        user: String,
        /// Sent with the login. Most pools ignore it.
        #[arg(long, default_value = "x")]
        password: String,
        /// Miner threads. Zero uses physical cores minus one.
        #[arg(long, default_value_t = 0)]
        threads: usize,
        /// Cap each thread at about a quarter of a core.
        #[arg(long)]
        eco: bool,
    },
    /// Wallet commands. Talk to a running node when one is up.
    Wallet {
        #[command(subcommand)]
        command: WalletCommand,
    },
    /// Review or sign an offline request. The seed stays in this wallet.
    Offline {
        #[command(subcommand)]
        command: OfflineCommand,
    },
    /// Chain and miner status from the local node.
    Status {
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Connected peers.
    Peers {
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Ask a running node to start mining.
    MineStart {
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
        #[arg(long)]
        payout: Option<String>,
    },
    /// Ask a running node to stop mining.
    MineStop {
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Raw JSON-RPC. Reads `datadir/rpc.cookie` unless `--rpc-password` is set.
    Rpc {
        method: String,
        /// JSON values or bare strings, in order.
        params: Vec<String>,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
        #[arg(long)]
        rpc_password: Option<String>,
        #[arg(long)]
        rpc_password_file: Option<PathBuf>,
    },
    /// Generate honeypot keypairs. Prints public keys. Writes secrets only to an encrypted file.
    Honeypot {
        #[command(subcommand)]
        command: HoneypotCommand,
    },
}

#[derive(Subcommand)]
enum WalletCommand {
    /// Create `datadir/wallet.json` and print the 24 words once.
    Create {
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        password_file: Option<PathBuf>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Restore from 24 words.
    Restore {
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        phrase: Option<String>,
        #[arg(long)]
        phrase_file: Option<PathBuf>,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        password_file: Option<PathBuf>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Unlock the wallet on a running node.
    Unlock {
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        password_file: Option<PathBuf>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Print the current receive address.
    Address {
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Derive the next receive address.
    NewAddress {
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
        #[arg(long, default_value = "")]
        scheme: String,
    },
    /// List receive, change, and legacy addresses.
    Addresses {
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
        /// Pin this address as the mining payout.
        #[arg(long)]
        payout: Option<String>,
    },
    /// Spendable balance, with a per-scheme breakdown when more than one scheme holds coins.
    Balance {
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Send CANARY. `--scheme` is required when more than one scheme has a balance.
    Send {
        to: String,
        amount: String,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
        #[arg(long)]
        scheme: Option<String>,
    },
    /// List CHIRPS20 tokens held by this wallet.
    Tokens {
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Create a fixed-supply CHIRPS20 token. The whole supply goes to this wallet.
    IssueToken {
        name: String,
        ticker: String,
        supply: u64,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Send CHIRPS20 token units. The fee is paid in CANARY.
    SendToken {
        id: String,
        to: String,
        amount: u64,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Burn CHIRPS20 token units.
    BurnToken {
        id: String,
        amount: u64,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// List open contracts this wallet can see.
    Contracts {
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Lock CANARY in escrow for a buyer, seller, and arbiter.
    CreateEscrow {
        buyer: String,
        seller: String,
        arbiter: String,
        amount: u64,
        timeout_blocks: u32,
        claim_blocks: u32,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Lock CANARY in an M-of-N output.
    CreateMulti {
        threshold: u8,
        amount: u64,
        signers: Vec<String>,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Offer CANARY or a token for the other asset.
    CreateSwap {
        offer_id: String,
        offer_amount: u64,
        want_id: String,
        want_amount: u64,
        expiry_blocks: u32,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Release, refund, or claim an escrow.
    SpendEscrow {
        txid: String,
        vout: u32,
        action: String,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Spend a multisig output to an address.
    SpendMulti {
        txid: String,
        vout: u32,
        to: String,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Fill an open swap.
    FillSwap {
        txid: String,
        vout: u32,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Cancel a swap and recover the offer.
    CancelSwap {
        txid: String,
        vout: u32,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Add this wallet's signatures to a contract transaction.
    SignContract {
        hex: String,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Write a watch file with public scripts and spare change addresses. No seed.
    ExportWatch {
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        password_file: Option<PathBuf>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Load a watch file into a datadir that has no seed wallet.
    LoadWatch {
        file: PathBuf,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Build an unsigned request on the online node. Does not sign.
    Prepare {
        kind: String,
        args: Vec<String>,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a signed response and broadcast it only if every signature checks out.
    SubmitSigned {
        request: PathBuf,
        signed: PathBuf,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
    },
    /// Move coins off a tripped scheme, or, with `--early`, move the active scheme on purpose.
    Migrate {
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        rpc_port: Option<u16>,
        /// Move the active scheme's coins to the next healthy scheme, even when nothing is tripped.
        #[arg(long)]
        early: bool,
    },
}

#[derive(Subcommand)]
enum OfflineCommand {
    /// Print the review computed from the request bytes.
    Review { request: PathBuf },
    /// Sign after `--confirm` matches the fingerprint printed by review.
    Sign {
        request: PathBuf,
        #[arg(long)]
        confirm: String,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value = "mainnet")]
        network: String,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        password_file: Option<PathBuf>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum HoneypotCommand {
    /// OS-random Falcon-512, ML-DSA-65, Falcon-1024, and SLH-DSA keypairs.
    Keygen {
        /// devnet, testnet, or mainnet. The name is stored in the file. It does not select the binary's keys.
        #[arg(long)]
        network: String,
        /// Password file. One line. It is not stored in the key file and it is not printed.
        #[arg(long)]
        password_file: PathBuf,
        /// Encrypted secret file. Created with mode 0600. Refuses to overwrite.
        #[arg(long)]
        out: PathBuf,
    },
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Devnet => {
            println!("{}", canary_node::run_devnet()?);
            Ok(())
        }
        Command::Genesis { network, headline } => {
            let mut params = params_for(&network)?;
            if let Some(text) = headline {
                if text.len() > 80 {
                    return Err("headline must be at most 80 bytes".into());
                }
                params.headline = text;
                params.launchable = !params.headline.contains("PLACEHOLDER");
            }
            let genesis = params.genesis_block();
            println!("network: {}", params.name);
            println!("headline: {}", params.headline);
            println!("genesis: {}", genesis.hash());
            println!("launchable: {}", params.launchable);
            Ok(())
        }
        Command::PoolMine {
            pool,
            user,
            password,
            threads,
            eco,
        } => {
            let stop = Arc::new(AtomicBool::new(false));
            let flag = stop.clone();
            ctrlc::set_handler(move || flag.store(true, Ordering::Relaxed))
                .map_err(|e| e.to_string())?;
            pool::run(
                pool::PoolMineArgs {
                    pool,
                    user,
                    password,
                    threads,
                    eco,
                },
                stop,
            )
        }
        Command::Honeypot { command } => match command {
            HoneypotCommand::Keygen {
                network,
                password_file,
                out,
            } => honeypot_keygen(&network, &password_file, &out),
        },
        Command::Node {
            network,
            datadir,
            rpc_port,
            rpc_password,
            rpc_password_file,
            seeds,
            seed_file,
            listen_public,
            threads,
            eco,
            mine,
            payout,
            pause_without_peers,
            public_addr,
            explorer,
            max_peers,
            max_peers_per_ip,
        } => run_node(
            &network,
            datadir,
            rpc_port,
            resolve_rpc_password(rpc_password, rpc_password_file)?,
            seeds,
            seed_file,
            listen_public,
            threads,
            eco,
            mine,
            payout,
            pause_without_peers,
            public_addr,
            explorer,
            max_peers,
            max_peers_per_ip,
        ),
        Command::Mine {
            network,
            datadir,
            rpc_port,
            rpc_password,
            rpc_password_file,
            seeds,
            seed_file,
            listen_public,
            threads,
            eco,
            payout,
            pause_without_peers,
            public_addr,
            explorer,
            max_peers,
            max_peers_per_ip,
        } => run_node(
            &network,
            datadir,
            rpc_port,
            resolve_rpc_password(rpc_password, rpc_password_file)?,
            seeds,
            seed_file,
            listen_public,
            threads,
            eco,
            true,
            payout,
            pause_without_peers,
            public_addr,
            explorer,
            max_peers,
            max_peers_per_ip,
        ),
        Command::Wallet { command } => run_wallet(command),
        Command::Offline { command } => run_offline(command),
        Command::Status {
            datadir,
            network,
            rpc_port,
        } => {
            let info = rpc_wallet(&datadir, &network, rpc_port, "getblockchaininfo", json!([]))?;
            let net = rpc_wallet(&datadir, &network, rpc_port, "getnetworkinfo", json!([]))?;
            let mine = rpc_wallet(&datadir, &network, rpc_port, "getmininginfo", json!([]))?;
            print_status(&info, &net, &mine);
            Ok(())
        }
        Command::Peers {
            datadir,
            network,
            rpc_port,
        } => {
            let peers = rpc_wallet(&datadir, &network, rpc_port, "getpeerinfo", json!([]))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&peers).unwrap_or_default()
            );
            Ok(())
        }
        Command::MineStart {
            datadir,
            network,
            rpc_port,
            payout,
        } => {
            if let Some(address) = payout {
                rpc_wallet(
                    &datadir,
                    &network,
                    rpc_port,
                    "setminingpayout",
                    json!([address]),
                )?;
            }
            rpc_wallet(&datadir, &network, rpc_port, "setmining", json!([true]))?;
            println!("mining");
            Ok(())
        }
        Command::MineStop {
            datadir,
            network,
            rpc_port,
        } => {
            rpc_wallet(&datadir, &network, rpc_port, "setmining", json!([false]))?;
            println!("stopped");
            Ok(())
        }
        Command::Rpc {
            method,
            params,
            datadir,
            network,
            rpc_port,
            rpc_password,
            rpc_password_file,
        } => {
            let parsed: Vec<Value> = params.iter().map(|item| parse_rpc_param(item)).collect();
            let password = resolve_rpc_password(rpc_password, rpc_password_file)?;
            let result = if let Some(password) = password {
                let params = params_for(&network)?;
                let port = rpc_port.unwrap_or(params.rpc_port);
                let addr = SocketAddr::from(([127, 0, 0, 1], port));
                let reply = canary_node_rpc_password(addr, &password, &method, json!(parsed))?;
                rpc_result(reply)?
            } else {
                rpc_wallet(&datadir, &network, rpc_port, &method, json!(parsed))?
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&result).unwrap_or_default()
            );
            Ok(())
        }
    }
}

fn run_node(
    network: &str,
    datadir: PathBuf,
    rpc_port: Option<u16>,
    rpc_password: Option<String>,
    mut seeds: Vec<String>,
    seed_file: Option<PathBuf>,
    listen_public: bool,
    threads: usize,
    eco: bool,
    mine: bool,
    payout: Option<String>,
    pause_without_peers: bool,
    public_addr: Option<String>,
    explorer: Option<String>,
    max_peers: usize,
    max_peers_per_ip: usize,
) -> Result<(), String> {
    let params = params_for(network)?;
    if let Some(path) = seed_file {
        let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
        seeds.extend(canary_node::read_seed_lines(&text));
    }
    if seeds.is_empty() {
        let stored = datadir.join("seeds.txt");
        if stored.exists() {
            seeds.extend(canary_node::read_seed_file(&stored)?);
        }
    }
    if seeds.is_empty() && params.name == "mainnet" {
        seeds.extend(PUBLIC_SEEDS.iter().map(|seed| seed.to_string()));
    }
    let rpc_port = rpc_port.unwrap_or(params.rpc_port);
    let node = Node::start(NodeConfig {
        datadir: datadir.clone(),
        rpc_port,
        params: params.clone(),
        fast_kdf: false,
        rpc_password,
        seeds: seeds.clone(),
        listen_public,
        threads,
        eco,
        public_addr: public_addr
            .or_else(|| std::env::var("CANARY_PUBLIC_ADDR").ok())
            .filter(|value| !value.trim().is_empty()),
        max_peers,
        max_peers_per_ip,
    })?;
    if pause_without_peers {
        node.set_pause_without_peers(true);
    }
    if let Some(address) = payout.as_deref() {
        node.set_payout_address(address)?;
    }
    println!("{} node", params.name);
    println!("p2p  {}", node.listen());
    println!("rpc  http://{}/", node.rpc_addr());
    println!("cookie {}", node_cookie_hint());
    if let Some(explorer) = explorer {
        let addr: std::net::SocketAddr = explorer
            .parse()
            .map_err(|_| format!("explorer address must be host:port, not {explorer}"))?;
        let bound = node.serve_explorer(addr)?;
        println!("explorer http://{bound}/api/explorer");
    }
    if !params.launchable {
        println!("this network refused to start");
    }
    for seed in &seeds {
        if resolve_seed(seed, params.p2p_port).is_none() {
            println!("seed not resolved: {seed}");
        }
    }
    if mine {
        node.set_mining(true)?;
        println!("mining");
    }
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    ctrlc::set_handler(move || {
        flag.store(true, Ordering::Relaxed);
    })
    .map_err(|e| e.to_string())?;
    while !stop.load(Ordering::Relaxed) {
        print_live(&node);
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    let _ = node.set_mining(false);
    println!("\nshutting down");
    drop(node);
    Ok(())
}

fn print_live(node: &Node) {
    let mine = node
        .rpc("getmininginfo", json!([]))
        .ok()
        .and_then(|value| value.get("result").cloned())
        .unwrap_or(json!({}));
    let hashing = mine["hashing"].as_bool().unwrap_or(false);
    let paused = mine["paused"].as_bool().unwrap_or(false);
    let state = if paused {
        "paused"
    } else if hashing || mine["mining"].as_bool().unwrap_or(false) {
        "mining"
    } else {
        "idle"
    };
    let rate = mine["tickets_per_second"].as_f64().unwrap_or(0.0);
    let found = mine["blocks_found"].as_u64().unwrap_or(0);
    print!(
        "\rheight {}  peers {}  {}  {:.2} t/s  found {}   ",
        node.height(),
        node.peer_count(),
        state,
        rate,
        found
    );
    let _ = io::stdout().flush();
    if node.peer_count() == 0 && mine["mining"].as_bool().unwrap_or(false) {
        print!("\nwarning: mining with 0 connected peers. Blocks found while disconnected may end up on an isolated fork.\n");
        if paused {
            print!("mining paused until a peer reconnects.\n");
        }
    }
}

fn print_status(info: &Value, net: &Value, mine: &Value) {
    println!("network {}", info["network"].as_str().unwrap_or(""));
    println!("height  {}", info["blocks"]);
    println!("peers   {}", net["peers"]);
    println!("sync    {}", net["sync"].as_str().unwrap_or(""));
    let mining = mine["mining"].as_bool().unwrap_or(false);
    let paused = mine["paused"].as_bool().unwrap_or(false);
    println!(
        "mining  {}",
        if paused {
            "paused (0 peers)"
        } else if mining {
            "on"
        } else {
            "off"
        }
    );
    println!(
        "rate    {:.2} tickets/s",
        mine["tickets_per_second"].as_f64().unwrap_or(0.0)
    );
    if let Some(warning) = mine["warning"].as_str() {
        println!("warning: {warning}");
    }
}

fn run_wallet(command: WalletCommand) -> Result<(), String> {
    match command {
        WalletCommand::Create {
            datadir,
            network,
            password,
            password_file,
            passphrase,
            passphrase_file,
        } => {
            let password = wallet_password(password, password_file)?;
            let passphrase = wallet_passphrase(passphrase, passphrase_file)?;
            if node_up(&datadir, &network, None) {
                let result = rpc_wallet(
                    &datadir,
                    &network,
                    None,
                    "createwallet",
                    json!([password, passphrase]),
                )?;
                println!("{}", result["mnemonic"].as_str().unwrap_or(""));
                println!("shown once; write these 24 words down");
                return Ok(());
            }
            create_wallet_file(&datadir, &network, &password, &passphrase)
        }
        WalletCommand::Restore {
            datadir,
            network,
            phrase,
            phrase_file,
            password,
            password_file,
            passphrase,
            passphrase_file,
        } => {
            let password = wallet_password(password, password_file)?;
            let phrase = wallet_phrase(phrase, phrase_file)?;
            let passphrase = wallet_passphrase(passphrase, passphrase_file)?;
            if node_up(&datadir, &network, None) {
                rpc_wallet(
                    &datadir,
                    &network,
                    None,
                    "restore",
                    json!([phrase, password, passphrase]),
                )?;
                println!("restored");
                return Ok(());
            }
            restore_wallet_file(&datadir, &network, &phrase, &password, &passphrase)
        }
        WalletCommand::Unlock {
            datadir,
            network,
            rpc_port,
            password,
            password_file,
            passphrase,
            passphrase_file,
        } => {
            let password = wallet_password(password, password_file)?;
            let passphrase = wallet_passphrase(passphrase, passphrase_file)?;
            rpc_wallet(
                &datadir,
                &network,
                rpc_port,
                "unlock",
                json!([password, passphrase]),
            )?;
            println!("unlocked");
            Ok(())
        }
        WalletCommand::Address {
            datadir,
            network,
            rpc_port,
        } => {
            let address = rpc_wallet(
                &datadir,
                &network,
                rpc_port,
                "getreceivingaddress",
                json!([]),
            )?;
            println!("{}", address.as_str().unwrap_or(""));
            Ok(())
        }
        WalletCommand::NewAddress {
            datadir,
            network,
            rpc_port,
            scheme,
        } => {
            let address = rpc_wallet(
                &datadir,
                &network,
                rpc_port,
                "getnewaddress",
                if scheme.is_empty() {
                    json!([])
                } else {
                    json!([scheme])
                },
            )?;
            println!("{}", address.as_str().unwrap_or(""));
            Ok(())
        }
        WalletCommand::Addresses {
            datadir,
            network,
            rpc_port,
            payout,
        } => {
            if let Some(address) = payout {
                rpc_wallet(
                    &datadir,
                    &network,
                    rpc_port,
                    "setminingpayout",
                    json!([address]),
                )?;
            }
            let rows = rpc_wallet(&datadir, &network, rpc_port, "listaddresses", json!([]))?;
            if let Some(list) = rows.as_array() {
                for row in list {
                    println!(
                        "{}  {}  {}  utxos {}  {}{}",
                        row["kind"].as_str().unwrap_or(""),
                        row["scheme"].as_str().unwrap_or(""),
                        row["address"].as_str().unwrap_or(""),
                        row["utxos"],
                        row["amount"].as_str().unwrap_or(""),
                        if row["payout"].as_bool().unwrap_or(false) {
                            "  payout"
                        } else {
                            ""
                        }
                    );
                    if let Some(label) = row["label"].as_str() {
                        if !label.is_empty() {
                            println!("  label {label}");
                        }
                    }
                }
            }
            Ok(())
        }
        WalletCommand::Balance {
            datadir,
            network,
            rpc_port,
        } => {
            let balance = rpc_wallet(&datadir, &network, rpc_port, "getbalance", json!([]))?;
            println!("{}", balance["amount"].as_str().unwrap_or("0"));
            if let Some(schemes) = balance["schemes"].as_array() {
                if schemes.len() > 1 {
                    for row in schemes {
                        println!(
                            "  {}  {}",
                            row["scheme"].as_str().unwrap_or(""),
                            row["amount"].as_str().unwrap_or("")
                        );
                    }
                }
            }
            Ok(())
        }
        WalletCommand::Send {
            to,
            amount,
            datadir,
            network,
            rpc_port,
            scheme,
        } => {
            let mut params = vec![json!(to), json!(amount)];
            if let Some(scheme) = scheme {
                params.push(json!(scheme));
            }
            let txid = rpc_wallet(&datadir, &network, rpc_port, "sendtoaddress", json!(params))?;
            println!("{}", txid.as_str().unwrap_or(""));
            Ok(())
        }
        WalletCommand::Tokens {
            datadir,
            network,
            rpc_port,
        } => {
            let balance = rpc_wallet(&datadir, &network, rpc_port, "getbalance", json!([]))?;
            if balance["tokens_active"] != true {
                if balance["tokens_activation_mtp_ms"].as_u64() == Some(1_799_928_000_000) {
                    println!("CHIRPS20 activates when median time past reaches 12:00 UTC on 14 January 2027");
                } else {
                    println!("CHIRPS20 is not active on this network");
                }
            }
            if let Some(tokens) = balance["tokens"].as_array() {
                if tokens.is_empty() {
                    println!("no CHIRPS20 tokens");
                }
                for row in tokens {
                    println!(
                        "{}  {}  {}  id {}",
                        row["ticker"].as_str().unwrap_or(""),
                        row["name"].as_str().unwrap_or(""),
                        row["amount"],
                        row["id"].as_str().unwrap_or("")
                    );
                }
            }
            Ok(())
        }
        WalletCommand::IssueToken {
            name,
            ticker,
            supply,
            datadir,
            network,
            rpc_port,
        } => {
            let txid = rpc_wallet(
                &datadir,
                &network,
                rpc_port,
                "issuetoken",
                json!([name, ticker, supply]),
            )?;
            println!("{}", txid.as_str().unwrap_or(""));
            Ok(())
        }
        WalletCommand::SendToken {
            id,
            to,
            amount,
            datadir,
            network,
            rpc_port,
        } => {
            let txid = rpc_wallet(
                &datadir,
                &network,
                rpc_port,
                "sendtoken",
                json!([id, to, amount]),
            )?;
            println!("{}", txid.as_str().unwrap_or(""));
            Ok(())
        }
        WalletCommand::BurnToken {
            id,
            amount,
            datadir,
            network,
            rpc_port,
        } => {
            let txid = rpc_wallet(
                &datadir,
                &network,
                rpc_port,
                "burntoken",
                json!([id, amount]),
            )?;
            println!("{}", txid.as_str().unwrap_or(""));
            Ok(())
        }
        WalletCommand::Contracts {
            datadir,
            network,
            rpc_port,
        } => {
            let listed = rpc_wallet(&datadir, &network, rpc_port, "listcontracts", json!([]))?;
            if listed["contracts_active"] != true {
                if listed["contracts_activation_mtp_ms"].as_u64() == Some(1_799_928_000_000) {
                    println!("built-in contracts activate when median time past reaches 12:00 UTC on 14 January 2027");
                } else {
                    println!("built-in contracts are not active on this network");
                }
            }
            if let Some(rows) = listed["contracts"].as_array() {
                if rows.is_empty() {
                    println!("no contracts");
                }
                for row in rows {
                    println!(
                        "{}  {}:{}  {} feathers  {}  {}",
                        row["kind"].as_str().unwrap_or(""),
                        row["txid"].as_str().unwrap_or(""),
                        row["vout"],
                        row["feathers"],
                        row["role"].as_str().unwrap_or(""),
                        row["detail"].as_str().unwrap_or("")
                    );
                }
            }
            Ok(())
        }
        WalletCommand::CreateEscrow {
            buyer,
            seller,
            arbiter,
            amount,
            timeout_blocks,
            claim_blocks,
            datadir,
            network,
            rpc_port,
        } => {
            let txid = rpc_wallet(
                &datadir,
                &network,
                rpc_port,
                "createescrow",
                json!([buyer, seller, arbiter, amount, timeout_blocks, claim_blocks]),
            )?;
            println!("{}", txid.as_str().unwrap_or(""));
            Ok(())
        }
        WalletCommand::CreateMulti {
            threshold,
            amount,
            signers,
            datadir,
            network,
            rpc_port,
        } => {
            let txid = rpc_wallet(
                &datadir,
                &network,
                rpc_port,
                "createmulti",
                json!([threshold, signers, amount]),
            )?;
            println!("{}", txid.as_str().unwrap_or(""));
            Ok(())
        }
        WalletCommand::CreateSwap {
            offer_id,
            offer_amount,
            want_id,
            want_amount,
            expiry_blocks,
            datadir,
            network,
            rpc_port,
        } => {
            let txid = rpc_wallet(
                &datadir,
                &network,
                rpc_port,
                "createswap",
                json!([offer_id, offer_amount, want_id, want_amount, expiry_blocks]),
            )?;
            println!("{}", txid.as_str().unwrap_or(""));
            Ok(())
        }
        WalletCommand::SpendEscrow {
            txid,
            vout,
            action,
            datadir,
            network,
            rpc_port,
        } => {
            let sent = rpc_wallet(
                &datadir,
                &network,
                rpc_port,
                "spendescrow",
                json!([txid, vout, action]),
            )?;
            println!("{}", sent.as_str().unwrap_or(""));
            Ok(())
        }
        WalletCommand::SpendMulti {
            txid,
            vout,
            to,
            datadir,
            network,
            rpc_port,
        } => {
            let sent = rpc_wallet(
                &datadir,
                &network,
                rpc_port,
                "spendmulti",
                json!([txid, vout, to]),
            )?;
            println!("{}", sent.as_str().unwrap_or(""));
            Ok(())
        }
        WalletCommand::FillSwap {
            txid,
            vout,
            datadir,
            network,
            rpc_port,
        } => {
            let sent = rpc_wallet(
                &datadir,
                &network,
                rpc_port,
                "fillswap",
                json!([txid, vout]),
            )?;
            println!("{}", sent.as_str().unwrap_or(""));
            Ok(())
        }
        WalletCommand::CancelSwap {
            txid,
            vout,
            datadir,
            network,
            rpc_port,
        } => {
            let sent = rpc_wallet(
                &datadir,
                &network,
                rpc_port,
                "cancelswap",
                json!([txid, vout]),
            )?;
            println!("{}", sent.as_str().unwrap_or(""));
            Ok(())
        }
        WalletCommand::SignContract {
            hex,
            datadir,
            network,
            rpc_port,
        } => {
            let signed = rpc_wallet(&datadir, &network, rpc_port, "signcontract", json!([hex]))?;
            println!("{}", signed.as_str().unwrap_or(""));
            Ok(())
        }
        WalletCommand::ExportWatch {
            datadir,
            network,
            password,
            password_file,
            passphrase,
            passphrase_file,
            out,
        } => {
            let password = wallet_password(password, password_file)?;
            let passphrase = wallet_passphrase(passphrase, passphrase_file)?;
            let params = params_for(&network)?;
            let path = datadir.join("wallet.json");
            let mut wallet = Wallet::load(&path).map_err(|e| e.to_string())?;
            wallet.set_hrp(&params.hrp);
            wallet
                .unlock_with_passphrase(&password, &passphrase)
                .map_err(|e| e.to_string())?;
            let text = wallet.export_watch().map_err(|e| e.to_string())?;
            wallet.save(&path).map_err(|e| e.to_string())?;
            std::fs::write(&out, text).map_err(|e| e.to_string())?;
            println!("wrote {}", out.display());
            Ok(())
        }
        WalletCommand::LoadWatch {
            file,
            datadir,
            network,
            rpc_port,
        } => {
            let text = std::fs::read_to_string(&file).map_err(|e| e.to_string())?;
            if node_up(&datadir, &network, rpc_port) {
                rpc_wallet(&datadir, &network, rpc_port, "loadwatch", json!([text]))?;
            } else {
                if datadir.join("wallet.json").exists() {
                    return Err("this datadir has a seed wallet".into());
                }
                std::fs::create_dir_all(&datadir).map_err(|e| e.to_string())?;
                let wallet = Wallet::from_watch(&text).map_err(|e| e.to_string())?;
                wallet
                    .save_watch(&datadir.join("watch.json"))
                    .map_err(|e| e.to_string())?;
            }
            println!("watch-only wallet loaded");
            Ok(())
        }
        WalletCommand::Prepare {
            kind,
            args,
            datadir,
            network,
            rpc_port,
            out,
        } => {
            let values: Vec<serde_json::Value> =
                args.into_iter().map(serde_json::Value::String).collect();
            let request = rpc_wallet(
                &datadir,
                &network,
                rpc_port,
                "preparerequest",
                json!([kind, values]),
            )?;
            let text = serde_json::to_string_pretty(&request).map_err(|e| e.to_string())?;
            std::fs::write(&out, &text).map_err(|e| e.to_string())?;
            if let Some(lines) = request["review"].as_array() {
                for line in lines {
                    println!("{}", line.as_str().unwrap_or(""));
                }
            }
            println!("wrote {}", out.display());
            Ok(())
        }
        WalletCommand::SubmitSigned {
            request,
            signed,
            datadir,
            network,
            rpc_port,
        } => {
            let raw = std::fs::read_to_string(&request).map_err(|e| e.to_string())?;
            let signed_text = std::fs::read_to_string(&signed).map_err(|e| e.to_string())?;
            let signed_hex = serde_json::from_str::<serde_json::Value>(&signed_text)
                .ok()
                .and_then(|value| value["signed_tx"].as_str().map(str::to_string))
                .unwrap_or(signed_text);
            let result = rpc_wallet(
                &datadir,
                &network,
                rpc_port,
                "submitsigned",
                json!([raw, signed_hex.trim()]),
            )?;
            println!("{}", result.as_str().unwrap_or(""));
            Ok(())
        }
        WalletCommand::Migrate {
            datadir,
            network,
            rpc_port,
            early,
        } => {
            let mut address = String::new();
            let mut moved_any = false;
            let mut note = String::new();
            // A node that still returns one batch per call needs another
            // request until the wallet has nothing left to sweep. A node that
            // already sweeps every batch reports `complete`.
            for _ in 0..256 {
                match rpc_wallet(
                    &datadir,
                    &network,
                    rpc_port,
                    "migrate",
                    if early { json!([true]) } else { json!([]) },
                ) {
                    Ok(moved) => {
                        moved_any = true;
                        if let Some(txids) = moved["txids"].as_array() {
                            for txid in txids {
                                println!("{}", txid.as_str().unwrap_or(""));
                            }
                        } else {
                            println!("{}", moved["txid"].as_str().unwrap_or(""));
                        }
                        address = moved["address"].as_str().unwrap_or("").to_string();
                        if let Some(text) = moved["note"].as_str() {
                            note = text.to_string();
                        }
                        if moved.get("complete").is_some() {
                            break;
                        }
                    }
                    Err(err)
                        if moved_any
                            && (err.contains("nothing to migrate")
                                || err.contains("no coins on the active scheme")
                                || err.contains("cannot pay the migration fee")
                                || err.contains("not enough feathers")) =>
                    {
                        break
                    }
                    Err(err) => return Err(err),
                }
            }
            if !address.is_empty() {
                println!("{address}");
            }
            if !note.is_empty() {
                println!("{note}");
            }
            Ok(())
        }
    }
}

fn run_offline(command: OfflineCommand) -> Result<(), String> {
    match command {
        OfflineCommand::Review { request } => {
            let text = std::fs::read_to_string(&request).map_err(|e| e.to_string())?;
            let parsed = canary_wallet::request_from_json(&text).map_err(|e| e.to_string())?;
            let review = canary_wallet::review_request(&parsed).map_err(|e| e.to_string())?;
            for line in review.lines {
                println!("{line}");
            }
            Ok(())
        }
        OfflineCommand::Sign {
            request,
            confirm,
            datadir,
            network,
            password,
            password_file,
            passphrase,
            passphrase_file,
            out,
        } => {
            let password = wallet_password(password, password_file)?;
            let passphrase = wallet_passphrase(passphrase, passphrase_file)?;
            let params = params_for(&network)?;
            let genesis = canary_consensus::Chain::open(params.clone()).genesis();
            let path = datadir.join("wallet.json");
            let mut wallet = Wallet::load(&path).map_err(|e| e.to_string())?;
            wallet.set_hrp(&params.hrp);
            wallet
                .unlock_with_passphrase(&password, &passphrase)
                .map_err(|e| e.to_string())?;
            let text = std::fs::read_to_string(&request).map_err(|e| e.to_string())?;
            let parsed = canary_wallet::request_from_json(&text).map_err(|e| e.to_string())?;
            let review = canary_wallet::review_request(&parsed).map_err(|e| e.to_string())?;
            for line in &review.lines {
                println!("{line}");
            }
            let signed = wallet
                .sign_offline(&parsed, &genesis, &confirm)
                .map_err(|e| e.to_string())?;
            let body = serde_json::to_string_pretty(&signed).map_err(|e| e.to_string())?;
            std::fs::write(&out, body).map_err(|e| e.to_string())?;
            wallet.lock();
            println!("wrote {}", out.display());
            Ok(())
        }
    }
}

fn healthy_scheme_in(datadir: &Path, params: &NetworkParams) -> canary_primitives::SchemeId {
    let path = datadir.join("chain.redb");
    if !path.exists() {
        return canary_primitives::SchemeId::Falcon512;
    }
    canary_storage::Store::open(&path)
        .and_then(|store| store.load(params.clone()))
        .map(|loaded| loaded.chain.healthy_scheme())
        .unwrap_or(canary_primitives::SchemeId::Falcon512)
}

fn create_wallet_file(
    datadir: &Path,
    network: &str,
    password: &str,
    passphrase: &str,
) -> Result<(), String> {
    std::fs::create_dir_all(datadir).map_err(|e| e.to_string())?;
    let path = datadir.join("wallet.json");
    if path.exists() {
        return Err("a wallet already exists in this datadir".into());
    }
    let params = params_for(network)?;
    let (mut wallet, phrase) =
        Wallet::create_with_passphrase(password, KdfParams::recommended(), passphrase)
            .map_err(|e| e.to_string())?;
    wallet.set_hrp(&params.hrp);
    let scheme = healthy_scheme_in(datadir, &params);
    wallet.new_address(scheme).map_err(|e| e.to_string())?;
    wallet.save(&path).map_err(|e| e.to_string())?;
    println!("{phrase}");
    println!("shown once; write these 24 words down");
    Ok(())
}

fn restore_wallet_file(
    datadir: &Path,
    network: &str,
    phrase: &str,
    password: &str,
    passphrase: &str,
) -> Result<(), String> {
    std::fs::create_dir_all(datadir).map_err(|e| e.to_string())?;
    let path = datadir.join("wallet.json");
    if path.exists() {
        return Err("a wallet already exists in this datadir".into());
    }
    let params = params_for(network)?;
    let mut wallet =
        Wallet::restore_with_passphrase(phrase, password, KdfParams::recommended(), passphrase)
            .map_err(|e| e.to_string())?;
    wallet.set_hrp(&params.hrp);
    wallet.save(&path).map_err(|e| e.to_string())?;
    println!("restored");
    Ok(())
}

fn env_secret(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn read_hidden(prompt: &str) -> Result<String, String> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    #[cfg(unix)]
    {
        let fd = libc::STDIN_FILENO;
        let mut term = std::mem::MaybeUninit::<libc::termios>::uninit();
        let is_tty = unsafe { libc::isatty(fd) } == 1;
        let mut original = None;
        if is_tty {
            if unsafe { libc::tcgetattr(fd, term.as_mut_ptr()) } != 0 {
                return Err("could not read terminal settings".into());
            }
            let original_term = unsafe { term.assume_init() };
            let mut hidden = original_term;
            hidden.c_lflag &= !libc::ECHO;
            if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &hidden) } != 0 {
                return Err("could not hide terminal input".into());
            }
            original = Some(original_term);
        }
        let mut line = String::new();
        let read = io::stdin().read_line(&mut line);
        if let Some(original_term) = original {
            unsafe {
                libc::tcsetattr(fd, libc::TCSAFLUSH, &original_term);
            }
            eprintln!();
        }
        read.map_err(|e| e.to_string())?;
        return Ok(line.trim_end_matches(['\n', '\r']).to_string());
    }
    #[cfg(not(unix))]
    {
        let mut line = String::new();
        io::stdin()
            .read_line(&mut line)
            .map_err(|e| e.to_string())?;
        Ok(line.trim_end_matches(['\n', '\r']).to_string())
    }
}

fn wallet_password(
    password: Option<String>,
    password_file: Option<PathBuf>,
) -> Result<String, String> {
    if let Some(path) = password_file {
        let bytes = read_password(&path)?;
        return String::from_utf8(bytes.to_vec()).map_err(|e| e.to_string());
    }
    if let Some(password) = env_secret("CANARY_WALLET_PASSWORD") {
        return Ok(password);
    }
    if password.is_some() {
        return Err(
            "--password is visible in the process list; use --password-file, CANARY_WALLET_PASSWORD, or the hidden prompt"
                .into(),
        );
    }
    read_hidden("Wallet password: ")
}

fn wallet_phrase(phrase: Option<String>, phrase_file: Option<PathBuf>) -> Result<String, String> {
    if let Some(path) = phrase_file {
        return std::fs::read_to_string(path)
            .map(|text| text.trim().to_string())
            .map_err(|e| e.to_string());
    }
    if let Some(phrase) = env_secret("CANARY_WALLET_PHRASE") {
        return Ok(phrase);
    }
    if phrase.is_some() {
        return Err(
            "--phrase is visible in the process list; use --phrase-file, CANARY_WALLET_PHRASE, or the hidden prompt"
                .into(),
        );
    }
    let typed = read_hidden("Recovery phrase: ")?;
    if typed.is_empty() {
        return Err("pass --phrase-file, CANARY_WALLET_PHRASE, or type the phrase".into());
    }
    Ok(typed)
}

fn wallet_passphrase(
    passphrase: Option<String>,
    passphrase_file: Option<PathBuf>,
) -> Result<String, String> {
    if let Some(path) = passphrase_file {
        return std::fs::read_to_string(path)
            .map(|text| text.trim_end_matches(['\n', '\r']).to_string())
            .map_err(|e| e.to_string());
    }
    if let Some(passphrase) = env_secret("CANARY_WALLET_PASSPHRASE") {
        return Ok(passphrase);
    }
    if passphrase.is_some() {
        return Err(
            "--passphrase is visible in the process list; use --passphrase-file, CANARY_WALLET_PASSPHRASE, or the hidden prompt"
                .into(),
        );
    }
    Ok(String::new())
}

fn resolve_rpc_password(
    password: Option<String>,
    password_file: Option<PathBuf>,
) -> Result<Option<String>, String> {
    if let Some(path) = password_file {
        let bytes = read_password(&path)?;
        return String::from_utf8(bytes.to_vec())
            .map(Some)
            .map_err(|e| e.to_string());
    }
    if let Some(password) = env_secret("CANARY_RPC_PASSWORD") {
        return Ok(Some(password));
    }
    if password.is_some() {
        return Err(
            "--rpc-password is visible in the process list; use --rpc-password-file or CANARY_RPC_PASSWORD"
                .into(),
        );
    }
    Ok(None)
}

fn node_up(datadir: &Path, network: &str, rpc_port: Option<u16>) -> bool {
    rpc_wallet(datadir, network, rpc_port, "getblockcount", json!([])).is_ok()
}

fn rpc_wallet(
    datadir: &Path,
    network: &str,
    rpc_port: Option<u16>,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let params_net = params_for(network)?;
    let port = rpc_port.unwrap_or(params_net.rpc_port);
    let cookie = read_rpc_cookie(datadir)?;
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let reply = rpc_call(addr, &cookie, method, params)?;
    rpc_result(reply)
}

fn rpc_result(reply: Value) -> Result<Value, String> {
    if let Some(err) = reply.get("error") {
        return Err(err["message"].as_str().unwrap_or("rpc error").to_string());
    }
    Ok(reply.get("result").cloned().unwrap_or(Value::Null))
}

fn canary_node_rpc_password(
    addr: SocketAddr,
    password: &str,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    // Password auth uses user `canary`. Cookie auth is the default path.
    canary_node::rpc_call_as(addr, "canary", password, method, params)
}

fn parse_rpc_param(item: &str) -> Value {
    serde_json::from_str(item).unwrap_or_else(|_| json!(item))
}

fn honeypot_keygen(network: &str, password_file: &PathBuf, out: &PathBuf) -> Result<(), String> {
    match network {
        "devnet" | "testnet" | "mainnet" => {}
        other => return Err(format!("unknown network {other}")),
    }
    let password = read_password(password_file)?;
    let (public, file) = seal_honeypot_keys(network, password.as_ref(), KdfParams::recommended())
        .map_err(|e| e.to_string())?;
    write_secret_file(out, &file)?;
    println!("OFFLINE BACKUP WARNING");
    println!("The file {} holds the honeypot secret keys.", out.display());
    println!(
        "Whoever has this file and its password can spend the bounty and turn that scheme red."
    );
    println!("A stolen key lets an attacker do the same. Keep the file offline. This command does not print or log the secrets.");
    if network != "mainnet" {
        println!("Devnet and testnet in this binary already use published TEST-ONLY keys.");
        println!(
            "These new keys are not the consensus keys unless you pin the public keys and rebuild."
        );
    } else {
        println!("Pin these public keys in MAINNET_HONEYPOT_PUBLIC and rebuild. Empty keys are not accepted.");
    }
    println!("network: {network}");
    for (scheme, key) in public {
        println!("{scheme}: {}", hex_encode(&key));
    }
    println!("file: {}", out.display());
    Ok(())
}

fn read_password(path: &PathBuf) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut bytes = std::fs::read(path).map_err(|e| format!("password file: {e}"))?;
    while bytes.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        bytes.pop();
    }
    if bytes.is_empty() {
        return Err("password file is empty".into());
    }
    Ok(Zeroizing::new(bytes))
}

fn write_secret_file(path: &PathBuf, bytes: &[u8]) -> Result<(), String> {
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
        .map_err(|e| format!("refusing to write {}: {e}", path.display()))?;
    file.write_all(bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn params_for(network: &str) -> Result<NetworkParams, String> {
    match network {
        "devnet" => Ok(NetworkParams::devnet()),
        "testnet" => Ok(NetworkParams::testnet()),
        "mainnet" => Ok(NetworkParams::mainnet_draft()),
        other => Err(format!("unknown network {other}")),
    }
}

fn node_cookie_hint() -> &'static str {
    "user __cookie__ reads datadir/rpc.cookie; user canary uses --rpc-password"
}

/// Parse helpers used by tests.
pub fn parse_cli_for_tests(args: &[&str]) -> Result<String, String> {
    let cli = Cli::try_parse_from(args).map_err(|e| e.to_string())?;
    Ok(match cli.command {
        Command::Node {
            mine,
            pause_without_peers,
            payout,
            threads,
            eco,
            max_peers,
            max_peers_per_ip,
            ..
        } => {
            format!("node mine={mine} pause={pause_without_peers} payout={payout:?} threads={threads} eco={eco} max_peers={max_peers} max_peers_per_ip={max_peers_per_ip}")
        }
        Command::Mine {
            payout,
            threads,
            eco,
            pause_without_peers,
            max_peers,
            max_peers_per_ip,
            ..
        } => {
            format!("mine payout={payout:?} threads={threads} eco={eco} pause={pause_without_peers} max_peers={max_peers} max_peers_per_ip={max_peers_per_ip}")
        }
        Command::Wallet { command } => match command {
            WalletCommand::Create { .. } => "wallet create".into(),
            WalletCommand::Restore { .. } => "wallet restore".into(),
            WalletCommand::Unlock { .. } => "wallet unlock".into(),
            WalletCommand::Address { .. } => "wallet address".into(),
            WalletCommand::NewAddress { .. } => "wallet new-address".into(),
            WalletCommand::Addresses { .. } => "wallet addresses".into(),
            WalletCommand::Balance { .. } => "wallet balance".into(),
            WalletCommand::Send { scheme, .. } => format!("wallet send scheme={scheme:?}"),
            WalletCommand::Migrate { early, .. } => format!("wallet migrate early={early}"),
            WalletCommand::Tokens { .. } => "wallet tokens".into(),
            WalletCommand::IssueToken { .. } => "wallet issue-token".into(),
            WalletCommand::SendToken { .. } => "wallet send-token".into(),
            WalletCommand::BurnToken { .. } => "wallet burn-token".into(),
            WalletCommand::Contracts { .. } => "wallet contracts".into(),
            WalletCommand::CreateEscrow { .. } => "wallet create-escrow".into(),
            WalletCommand::CreateMulti { .. } => "wallet create-multi".into(),
            WalletCommand::CreateSwap { .. } => "wallet create-swap".into(),
            WalletCommand::SpendEscrow { .. } => "wallet spend-escrow".into(),
            WalletCommand::SpendMulti { .. } => "wallet spend-multi".into(),
            WalletCommand::FillSwap { .. } => "wallet fill-swap".into(),
            WalletCommand::CancelSwap { .. } => "wallet cancel-swap".into(),
            WalletCommand::SignContract { .. } => "wallet sign-contract".into(),
            WalletCommand::ExportWatch { .. } => "wallet export-watch".into(),
            WalletCommand::LoadWatch { .. } => "wallet load-watch".into(),
            WalletCommand::Prepare { .. } => "wallet prepare".into(),
            WalletCommand::SubmitSigned { .. } => "wallet submit-signed".into(),
        },
        Command::Offline { .. } => "offline".into(),
        Command::Status { .. } => "status".into(),
        Command::Peers { .. } => "peers".into(),
        Command::MineStart { .. } => "mine-start".into(),
        Command::MineStop { .. } => "mine-stop".into(),
        Command::Rpc { method, .. } => format!("rpc {method}"),
        Command::Devnet => "devnet".into(),
        Command::Genesis { .. } => "genesis".into(),
        Command::Honeypot { .. } => "honeypot".into(),
        Command::PoolMine {
            pool,
            user,
            threads,
            eco,
            ..
        } => format!("pool-mine pool={pool} user={user} threads={threads} eco={eco}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_flags_are_refused() {
        let err = wallet_password(Some("secret".into()), None).unwrap_err();
        assert!(err.contains("--password-file"), "{err}");
        let err = wallet_phrase(Some("abandon".into()), None).unwrap_err();
        assert!(err.contains("--phrase-file"), "{err}");
        let err = wallet_passphrase(Some("pepper".into()), None).unwrap_err();
        assert!(err.contains("--passphrase-file"), "{err}");
        let err = resolve_rpc_password(Some("rpc".into()), None).unwrap_err();
        assert!(err.contains("--rpc-password-file"), "{err}");
    }

    #[test]
    fn cli_parses_node_mine_wallet_and_rpc_commands() {
        assert!(parse_cli_for_tests(&[
            "canary",
            "node",
            "--mine",
            "--payout",
            "canary1qq",
            "--threads",
            "2",
            "--eco",
            "--pause-without-peers"
        ])
        .unwrap()
        .contains("mine=true"));
        assert_eq!(
            parse_cli_for_tests(&["canary", "mine", "--threads", "3"]).unwrap(),
            "mine payout=None threads=3 eco=false pause=false max_peers=16 max_peers_per_ip=8"
        );
        assert_eq!(
            parse_cli_for_tests(&[
                "canary",
                "node",
                "--max-peers",
                "128",
                "--max-peers-per-ip",
                "4"
            ])
            .unwrap(),
            "node mine=false pause=false payout=None threads=0 eco=false max_peers=128 max_peers_per_ip=4"
        );
        assert_eq!(
            parse_cli_for_tests(&["canary", "wallet", "create"]).unwrap(),
            "wallet create"
        );
        assert_eq!(
            parse_cli_for_tests(&["canary", "wallet", "restore"]).unwrap(),
            "wallet restore"
        );
        assert_eq!(
            parse_cli_for_tests(&["canary", "wallet", "unlock"]).unwrap(),
            "wallet unlock"
        );
        assert_eq!(
            parse_cli_for_tests(&["canary", "wallet", "address"]).unwrap(),
            "wallet address"
        );
        assert_eq!(
            parse_cli_for_tests(&["canary", "wallet", "new-address"]).unwrap(),
            "wallet new-address"
        );
        assert_eq!(
            parse_cli_for_tests(&["canary", "wallet", "addresses"]).unwrap(),
            "wallet addresses"
        );
        assert_eq!(
            parse_cli_for_tests(&["canary", "wallet", "balance"]).unwrap(),
            "wallet balance"
        );
        assert_eq!(
            parse_cli_for_tests(&[
                "canary",
                "wallet",
                "send",
                "canary1qq",
                "1",
                "--scheme",
                "falcon-512"
            ])
            .unwrap(),
            "wallet send scheme=Some(\"falcon-512\")"
        );
        assert_eq!(
            parse_cli_for_tests(&["canary", "wallet", "migrate"]).unwrap(),
            "wallet migrate early=false"
        );
        assert_eq!(
            parse_cli_for_tests(&["canary", "wallet", "migrate", "--early"]).unwrap(),
            "wallet migrate early=true"
        );
        assert_eq!(
            parse_cli_for_tests(&["canary", "status"]).unwrap(),
            "status"
        );
        assert_eq!(parse_cli_for_tests(&["canary", "peers"]).unwrap(), "peers");
        assert_eq!(
            parse_cli_for_tests(&["canary", "mine-start"]).unwrap(),
            "mine-start"
        );
        assert_eq!(
            parse_cli_for_tests(&["canary", "mine-stop"]).unwrap(),
            "mine-stop"
        );
        assert_eq!(
            parse_cli_for_tests(&["canary", "rpc", "getblockcount"]).unwrap(),
            "rpc getblockcount"
        );
    }

    #[test]
    fn cookie_parser_strips_the_prefix() {
        let dir = std::env::temp_dir().join(format!("canary-cli-cookie-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join("rpc.cookie"), "__cookie__:abcd\n").unwrap();
        assert_eq!(read_rpc_cookie(&dir).unwrap(), "abcd");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

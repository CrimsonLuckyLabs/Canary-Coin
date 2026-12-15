//! `canary node` runs a node. `canary devnet` runs the three-node payment and exits.
//! `canary genesis` prints a genesis hash and does not start a network.
//! Mainnet refuses to start while the headline still contains PLACEHOLDER.

use canary_consensus::NetworkParams;
use canary_node::{resolve_seed, Node, NodeConfig};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "canary", about = "Canary node")]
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
        /// Preview a headline without changing the binary. Mainnet's committed
        /// string is still the placeholder until you edit MAINNET_HEADLINE and rebuild.
        #[arg(long)]
        headline: Option<String>,
    },
    /// Run one node. RPC stays on 127.0.0.1. Use --listen-public for a seed.
    Node {
        /// devnet, testnet, or mainnet
        #[arg(long, default_value = "devnet")]
        network: String,
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        /// Overrides the network's default RPC port. Always bound to 127.0.0.1.
        #[arg(long)]
        rpc_port: Option<u16>,
        /// Optional RPC password for user `canary`. A cookie is always written.
        #[arg(long)]
        rpc_password: Option<String>,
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
            println!(
                "Finalise by setting MAINNET_HEADLINE in crates/canary-consensus/src/rules.rs"
            );
            println!("to this headline, pinning this genesis hash in the consensus test, and rebuilding.");
            println!("Until that constant drops the word PLACEHOLDER, `canary node --network mainnet` refuses to start.");
            Ok(())
        }
        Command::Node {
            network,
            datadir,
            rpc_port,
            rpc_password,
            mut seeds,
            seed_file,
            listen_public,
            threads,
            eco,
        } => {
            let params = params_for(&network)?;
            if let Some(path) = seed_file {
                let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
                for line in text.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        continue;
                    }
                    let line = line.strip_prefix("dns:").unwrap_or(line);
                    seeds.push(line.to_string());
                }
            }
            let rpc_port = rpc_port.unwrap_or(params.rpc_port);
            let node = Node::start(NodeConfig {
                datadir,
                rpc_port,
                params: params.clone(),
                fast_kdf: false,
                rpc_password,
                seeds: seeds.clone(),
                listen_public,
                threads,
                eco,
            })?;
            println!("{} node", params.name);
            println!("p2p  {}", node.listen());
            println!("rpc  http://{}/", node.rpc_addr());
            println!("cookie {}", node_cookie_hint());
            if !params.launchable {
                println!("this network refused to start");
            }
            for seed in &seeds {
                if resolve_seed(seed, params.p2p_port).is_none() {
                    println!("seed not resolved: {seed}");
                }
            }
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
    }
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

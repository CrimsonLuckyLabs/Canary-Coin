//! `canary node` runs a node. `canary devnet` runs the three-node payment and exits.
//! `canary genesis` prints a genesis hash and does not start a network.
//! `canary honeypot keygen` writes an encrypted secret file and prints public keys.
//! Mainnet uses the pinned headline and honeypot public keys. A start with
//! those keys missing is still refused.

use canary_consensus::NetworkParams;
use canary_crypto::{seal_honeypot_keys, KdfParams};
use canary_node::{resolve_seed, Node, NodeConfig};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use zeroize::Zeroizing;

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
        /// Address other nodes can dial. A Railway seed uses the public proxy
        /// host and port, for example iriguchi.proxy.rlwy.net:29867. The
        /// container port is not that port. Unset, a node advertises itself
        /// only when its own interface address is public.
        #[arg(long)]
        public_addr: Option<String>,
        /// Read-only explorer, for example 127.0.0.1:18622. Not the wallet RPC.
        #[arg(long)]
        explorer: Option<String>,
    },
    /// Generate honeypot keypairs. Prints public keys. Writes secrets only to an encrypted file.
    Honeypot {
        #[command(subcommand)]
        command: HoneypotCommand,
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
            let committed = NetworkParams::mainnet_draft();
            if params.name == "mainnet" && !committed.launchable {
                println!(
                    "Finalise by setting MAINNET_HEADLINE in crates/canary-consensus/src/rules.rs"
                );
                println!("to this headline, pinning this genesis hash in the consensus test, and rebuilding.");
                println!("Until that constant drops the word PLACEHOLDER, `canary node --network mainnet` refuses to start.");
                println!(
                    "Mainnet also refuses to start until MAINNET_HONEYPOT_PUBLIC holds the four public keys"
                );
                println!("from `canary honeypot keygen --network mainnet --password-file <path> --out <path>`.");
            }
            Ok(())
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
            mut seeds,
            seed_file,
            listen_public,
            threads,
            eco,
            public_addr,
            explorer,
        } => {
            let params = params_for(&network)?;
            if let Some(path) = seed_file {
                let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
                seeds.extend(canary_node::read_seed_lines(&text));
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
                public_addr: public_addr
                    .or_else(|| std::env::var("CANARY_PUBLIC_ADDR").ok())
                    .filter(|value| !value.trim().is_empty()),
            })?;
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
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
    }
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

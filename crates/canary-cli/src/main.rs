//! `canary node` runs a devnet full node on 127.0.0.1.
//! `canary devnet` runs the three-node payment scenario and exits.
//! Mainnet is refused. Nothing here publishes a chain.

use canary_consensus::NetworkParams;
use canary_node::{Node, NodeConfig};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "canary", about = "Canary devnet node")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Peer three nodes, mine, and confirm a 1 CANARY payment.
    Devnet,
    /// Run one devnet node. RPC is 127.0.0.1 and has no authentication.
    Node {
        #[arg(long, default_value = ".canary")]
        datadir: PathBuf,
        #[arg(long, default_value_t = 18421)]
        rpc_port: u16,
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
        Command::Node { datadir, rpc_port } => {
            let node = Node::start(NodeConfig {
                datadir,
                rpc_port,
                params: NetworkParams::devnet(),
                fast_kdf: false,
            })?;
            println!("devnet node");
            println!("p2p  {}", node.listen());
            println!("rpc  http://{}/", node.rpc_addr());
            println!("mainnet start is refused by the node");
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
    }
}

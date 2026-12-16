//! Desktop shell. Starts a mainnet node on 127.0.0.1:18621 and leaves it running.
//! Mainnet refuses to start while MAINNET_HEADLINE contains PLACEHOLDER or
//! MAINNET_HONEYPOT_PUBLIC is empty. Devnet and testnet stay on the CLI.

use canary_consensus::NetworkParams;
use canary_node::{Node, NodeConfig};
use std::sync::Mutex;
use tauri::{Manager, State};

struct AppNode(Mutex<Option<Node>>);

fn start_mainnet(app: &tauri::AppHandle) -> Result<Node, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    Node::start(NodeConfig {
        datadir: dir,
        rpc_port: 18_621,
        params: NetworkParams::mainnet_draft(),
        fast_kdf: false,
        rpc_password: None,
        seeds: Vec::new(),
        listen_public: false,
        threads: 0,
        eco: false,
    })
}

#[tauri::command]
fn ensure_node(state: State<AppNode>, app: tauri::AppHandle) -> Result<String, String> {
    let mut slot = state.0.lock().map_err(|e| e.to_string())?;
    if slot.is_none() {
        *slot = Some(start_mainnet(&app)?);
    }
    let node = slot.as_ref().unwrap();
    Ok(format!("http://{}", node.rpc_addr()))
}

fn main() {
    tauri::Builder::default()
        .manage(AppNode(Mutex::new(None)))
        .setup(|app| {
            match start_mainnet(app.handle()) {
                Ok(node) => {
                    *app.state::<AppNode>().0.lock().expect("node slot") = Some(node);
                }
                Err(err) => {
                    eprintln!("mainnet node did not start: {err}");
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![ensure_node])
        .run(tauri::generate_context!())
        .expect("canary desktop");
}

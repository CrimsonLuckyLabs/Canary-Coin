//! Desktop shell. Starts a devnet node on 127.0.0.1 and leaves it running.
//! Mainnet is refused by the node. This binary is excluded from Ubuntu CI
//! tests because the webview libraries are not part of the Rust test job.

use canary_consensus::NetworkParams;
use canary_node::{Node, NodeConfig};
use std::sync::Mutex;
use tauri::{Manager, State};

struct AppNode(Mutex<Option<Node>>);

#[tauri::command]
fn ensure_node(state: State<AppNode>, app: tauri::AppHandle) -> Result<String, String> {
    let mut slot = state.0.lock().map_err(|e| e.to_string())?;
    if slot.is_none() {
        let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
        let node = Node::start(NodeConfig {
            datadir: dir,
            rpc_port: 18421,
            params: NetworkParams::devnet(),
            fast_kdf: false,
            rpc_password: None,
            seeds: Vec::new(),
            listen_public: false,
            threads: 0,
            eco: false,
        })?;
        *slot = Some(node);
    }
    let node = slot.as_ref().unwrap();
    Ok(format!("http://{}", node.rpc_addr()))
}

fn main() {
    tauri::Builder::default()
        .manage(AppNode(Mutex::new(None)))
        .invoke_handler(tauri::generate_handler![ensure_node])
        .run(tauri::generate_context!())
        .expect("canary desktop");
}

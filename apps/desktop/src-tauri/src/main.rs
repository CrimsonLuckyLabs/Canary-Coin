//! Desktop shell. Starts a mainnet node on 127.0.0.1:18621 and leaves it running.
//! The wallet listens for peers and remembers public addresses that worked.
//! It does not publish a private network address. `seeds.txt` includes the
//! public seed hostname. An existing file keeps its other lines and gains
//! that seed when it is missing. Devnet and testnet stay on the CLI.
//! Wallet RPC stays on this computer.

// A release Windows binary is a GUI program, so Explorer does not open a
// console. Debug builds stay console apps, which is the usual Tauri setup.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod status;

use canary_consensus::NetworkParams;
use canary_node::{ensure_public_seed, read_seed_file, Node, NodeConfig, NodeStartEvent};
use status::NodeStatus;
use std::sync::Mutex;
use tauri::{Manager, State};

struct AppNode {
    node: Mutex<Option<Node>>,
    status: Mutex<NodeStatus>,
}

fn set_status(app: &tauri::AppHandle, next: NodeStatus) {
    if let Ok(mut slot) = app.state::<AppNode>().status.lock() {
        *slot = next;
    }
}

fn start_mainnet(app: &tauri::AppHandle) -> Result<Node, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let seed_path = dir.join("seeds.txt");
    ensure_public_seed(&seed_path)?;
    let seeds = read_seed_file(&seed_path)?;
    let handle = app.clone();
    Node::start_with_progress(
        NodeConfig {
            datadir: dir,
            rpc_port: 18_621,
            params: NetworkParams::mainnet_draft(),
            fast_kdf: false,
            rpc_password: None,
            seeds,
            listen_public: true,
            threads: 0,
            eco: false,
            public_addr: std::env::var("CANARY_PUBLIC_ADDR")
                .ok()
                .filter(|value| !value.trim().is_empty()),
        },
        move |event| match event {
            NodeStartEvent::LoadingChain { done, total } => {
                set_status(&handle, NodeStatus::loading(done, total));
            }
            NodeStartEvent::StartingNetwork => {
                let height = handle
                    .state::<AppNode>()
                    .status
                    .lock()
                    .map(|status| status.height)
                    .unwrap_or(0);
                set_status(&handle, NodeStatus::starting_network(height));
            }
        },
    )
}

fn boot_node(app: tauri::AppHandle) {
    std::thread::spawn(move || {
        set_status(&app, NodeStatus::loading(0, 0));
        match start_mainnet(&app) {
            Ok(node) => {
                let live = NodeStatus::live(
                    node.height(),
                    node.peer_count() as u64,
                    node.best_peer_height(),
                );
                *app.state::<AppNode>().node.lock().expect("node slot") = Some(node);
                set_status(&app, live);
            }
            Err(err) => {
                set_status(&app, NodeStatus::error(err));
            }
        }
    });
}

fn live_status(state: &AppNode) -> NodeStatus {
    let stored = state
        .status
        .lock()
        .map(|status| status.clone())
        .unwrap_or_else(|_| NodeStatus::error("The node status lock failed."));
    if stored.phase == "error" || !stored.ready {
        return stored;
    }
    let Ok(slot) = state.node.lock() else {
        return NodeStatus::error("The node lock failed.");
    };
    let Some(node) = slot.as_ref() else {
        return stored;
    };
    NodeStatus::live(
        node.height(),
        node.peer_count() as u64,
        node.best_peer_height(),
    )
}

#[tauri::command]
fn node_status(state: State<AppNode>) -> NodeStatus {
    live_status(&state)
}

#[tauri::command]
fn ensure_node(state: State<AppNode>) -> Result<String, String> {
    let status = live_status(&state);
    if let Some(err) = status.error {
        return Err(err);
    }
    if !status.ready {
        return Err(status.message);
    }
    let slot = state.node.lock().map_err(|e| e.to_string())?;
    let node = slot
        .as_ref()
        .ok_or_else(|| "The local node is still starting.".to_string())?;
    Ok(format!("http://{}", node.rpc_addr()))
}

/// Password from `rpc.cookie`. The file is one line, `__cookie__:<hex>`,
/// usually with a trailing newline. A leading UTF-8 BOM is ignored, so it
/// never becomes part of the password.
fn parse_rpc_cookie(bytes: &[u8]) -> Result<String, String> {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let text = std::str::from_utf8(bytes).map_err(|_| "The node cookie file is not text.".to_string())?;
    let line = text
        .trim_start_matches('\u{feff}')
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .trim_start_matches('\u{feff}');
    let Some(secret) = line.strip_prefix("__cookie__:") else {
        return Err("The node cookie file is not in the expected form.".into());
    };
    let secret = secret.trim().trim_start_matches('\u{feff}').trim();
    if secret.is_empty() {
        return Err("The node cookie file has no password.".into());
    }
    Ok(secret.to_string())
}

/// Read the cookie from the same app data directory the desktop node uses.
/// macOS: ~/Library/Application Support/dev.canary.wallet/rpc.cookie
/// Windows: %APPDATA%\dev.canary.wallet\rpc.cookie
/// The path comes from the bundle identifier, not a hard-coded drive.
#[tauri::command]
fn read_rpc_cookie(state: State<AppNode>, app: tauri::AppHandle) -> Result<String, String> {
    let status = live_status(&state);
    if let Some(err) = status.error {
        return Err(err);
    }
    if !status.ready {
        return Err("The local node cookie is not ready. It is written when the node starts.".into());
    }
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|_| "The app data directory is not available.".to_string())?;
    let bytes = std::fs::read(dir.join("rpc.cookie")).map_err(|_| {
        "The local node cookie is not ready. It is written when the node starts.".to_string()
    })?;
    parse_rpc_cookie(&bytes)
}

fn focus_main(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            focus_main(app);
        }))
        .manage(AppNode {
            node: Mutex::new(None),
            status: Mutex::new(NodeStatus::loading(0, 0)),
        })
        .setup(|app| {
            boot_node(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![ensure_node, read_rpc_cookie, node_status])
        .run(tauri::generate_context!())
        .expect("canary desktop");
}

#[cfg(test)]
mod tests {
    use super::parse_rpc_cookie;

    #[test]
    fn bom_is_not_part_of_the_password() {
        let secret = parse_rpc_cookie(b"\xEF\xBB\xBF__cookie__:abc123\r\n").unwrap();
        assert_eq!(secret, "abc123");
        assert!(!secret.chars().any(|ch| ch == '\u{feff}'));
    }

    #[test]
    fn trailing_newlines_are_not_part_of_the_password() {
        assert_eq!(parse_rpc_cookie(b"__cookie__:deadbeef\n\n").unwrap(), "deadbeef");
    }

    #[test]
    fn a_bom_after_the_colon_is_not_part_of_the_password() {
        let raw = "__cookie__:\u{feff}ffee\n".as_bytes();
        assert_eq!(parse_rpc_cookie(raw).unwrap(), "ffee");
    }

    #[test]
    fn other_lines_are_refused() {
        assert!(parse_rpc_cookie(b"canary:secret\n").is_err());
        assert!(parse_rpc_cookie(b"\n").is_err());
    }
}

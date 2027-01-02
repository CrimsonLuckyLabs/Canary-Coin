//! Desktop shell. Starts a mainnet node on 127.0.0.1:18621 and leaves it running.
//! The wallet listens for peers and remembers public addresses that worked.
//! It does not publish a private network address. `seeds.txt` includes the
//! public seed hostnames. An existing file keeps its other lines and gains
//! those seeds when they are missing. Devnet and testnet stay on the CLI.
//! Wallet RPC stays on this computer.

// A release Windows binary is a GUI program, so Explorer does not open a
// console. Debug builds stay console apps, which is the usual Tauri setup.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod log;
mod status;

use canary_consensus::NetworkParams;
use canary_node::{ensure_public_seed, read_seed_file, Node, NodeConfig, NodeStartEvent};
use status::NodeStatus;
use std::sync::Mutex;
use tauri::{Manager, State};

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_UPDATE_URL: &str = "https://canary.network/version.json";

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
    log::init(&dir);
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
            max_peers: 0,
            max_peers_per_ip: 0,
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
                log::info(&format!(
                    "node ready height {} peers {}",
                    node.height(),
                    node.peer_count()
                ));
                if node.peer_count() == 0 {
                    log::warn("node started with 0 connected peers");
                }
                let live = NodeStatus::live(
                    node.height(),
                    node.peer_count() as u64,
                    node.best_peer_height(),
                );
                *app.state::<AppNode>().node.lock().expect("node slot") = Some(node);
                set_status(&app, live);
            }
            Err(err) => {
                log::error(&err);
                set_status(&app, NodeStatus::error(err));
            }
        }
    });
}

fn cached_status(state: &AppNode) -> NodeStatus {
    state
        .status
        .lock()
        .map(|status| status.clone())
        .unwrap_or_else(|_| NodeStatus::error("The node status lock failed."))
}

/// Refresh the cached window status off the UI thread. `node.height()` takes
/// the chain lock, and a sync Tauri command would otherwise stall the macOS
/// webview whenever mining or a wallet poll already holds that lock.
fn spawn_status_pump(app: tauri::AppHandle) {
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_millis(500));
        let live = {
            let state = app.state::<AppNode>();
            let Ok(slot) = state.node.lock() else {
                continue;
            };
            let Some(node) = slot.as_ref() else {
                continue;
            };
            NodeStatus::live(
                node.height(),
                node.peer_count() as u64,
                node.best_peer_height(),
            )
        };
        set_status(&app, live);
    });
}

#[tauri::command(async)]
fn node_status(state: State<AppNode>) -> NodeStatus {
    cached_status(&state)
}

#[tauri::command(async)]
fn ensure_node(state: State<AppNode>) -> Result<String, String> {
    let status = cached_status(&state);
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
    let text =
        std::str::from_utf8(bytes).map_err(|_| "The node cookie file is not text.".to_string())?;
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
#[tauri::command(async)]
fn read_rpc_cookie(state: State<AppNode>, app: tauri::AppHandle) -> Result<String, String> {
    let status = cached_status(&state);
    if let Some(err) = status.error {
        return Err(err);
    }
    if !status.ready {
        return Err(
            "The local node cookie is not ready. It is written when the node starts.".into(),
        );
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

#[tauri::command(async)]
fn copy_diagnostics(state: State<AppNode>, app: tauri::AppHandle) -> Result<String, String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|_| "The app data directory is not available.".to_string())?;
    let status = cached_status(&state);
    let body = format!(
        "Canary {APP_VERSION}\nphase {}\nheight {}\npeers {}\nmessage {}\n\n{}",
        status.phase,
        status.height,
        status.peers,
        log::redact(&status.message),
        log::tail(&dir, 80)
    );
    Ok(body)
}

#[tauri::command]
fn open_log_folder(app: tauri::AppHandle) -> Result<String, String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|_| "The app data directory is not available.".to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    open_folder(&dir)?;
    Ok(dir.display().to_string())
}

fn open_folder(dir: &std::path::Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(dir)
            .spawn()
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("explorer")
            .arg(dir)
            .spawn()
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        std::process::Command::new("xdg-open")
            .arg(dir)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

#[derive(serde::Serialize)]
struct UpdateInfo {
    available: bool,
    version: String,
    summary: String,
    download_url: String,
}

#[tauri::command(async)]
fn check_update() -> UpdateInfo {
    let url = std::env::var("CANARY_UPDATE_URL").unwrap_or_else(|_| DEFAULT_UPDATE_URL.to_string());
    match fetch_version(&url) {
        Ok(info) if version_newer(&info.version, APP_VERSION) => info,
        _ => UpdateInfo {
            available: false,
            version: APP_VERSION.into(),
            summary: String::new(),
            download_url: String::new(),
        },
    }
}

fn fetch_version(url: &str) -> Result<UpdateInfo, String> {
    let response = ureq::get(url)
        .timeout(std::time::Duration::from_secs(4))
        .call()
        .map_err(|e| e.to_string())?;
    let value: serde_json::Value = response.into_json().map_err(|e| e.to_string())?;
    Ok(UpdateInfo {
        available: true,
        version: value["version"].as_str().unwrap_or("").to_string(),
        summary: value["summary"].as_str().unwrap_or("").to_string(),
        download_url: value["download_url"]
            .as_str()
            .or_else(|| value["downloadUrl"].as_str())
            .unwrap_or("")
            .to_string(),
    })
}

fn version_newer(latest: &str, current: &str) -> bool {
    parse_version(latest) > parse_version(current)
}

fn parse_version(text: &str) -> (u64, u64, u64) {
    let mut parts = text.trim().trim_start_matches('v').split('.');
    let major = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let patch = parts
        .next()
        .and_then(|p| p.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|p| p.parse().ok())
        .unwrap_or(0);
    (major, minor, patch)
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
            if let Ok(dir) = app.path().app_data_dir() {
                log::init(&dir);
            }
            boot_node(app.handle().clone());
            spawn_status_pump(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            ensure_node,
            read_rpc_cookie,
            node_status,
            copy_diagnostics,
            open_log_folder,
            check_update
        ])
        .run(tauri::generate_context!())
        .expect("canary desktop");
}

#[cfg(test)]
mod tests {
    use super::{parse_rpc_cookie, parse_version, version_newer};

    #[test]
    fn bom_is_not_part_of_the_password() {
        let secret = parse_rpc_cookie(b"\xEF\xBB\xBF__cookie__:abc123\r\n").unwrap();
        assert_eq!(secret, "abc123");
        assert!(!secret.chars().any(|ch| ch == '\u{feff}'));
    }

    #[test]
    fn trailing_newlines_are_not_part_of_the_password() {
        assert_eq!(
            parse_rpc_cookie(b"__cookie__:deadbeef\n\n").unwrap(),
            "deadbeef"
        );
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

    #[test]
    fn newer_versions_compare_by_number() {
        assert!(version_newer("0.2.1", "0.2.0"));
        assert!(version_newer("0.2.2", "0.2.1"));
        assert!(version_newer("0.2.3", "0.2.2"));
        assert!(version_newer("0.2.4", "0.2.3"));
        assert!(version_newer("0.2.5", "0.2.4"));
        assert!(!version_newer("0.2.0", "0.2.0"));
        assert!(!version_newer("0.1.9", "0.2.0"));
        assert_eq!(parse_version("v1.2.3"), (1, 2, 3));
    }

    #[test]
    fn cached_status_returns_the_last_snapshot() {
        let state = super::AppNode {
            node: std::sync::Mutex::new(None),
            status: std::sync::Mutex::new(crate::status::NodeStatus::live(12, 2, 12)),
        };
        let status = super::cached_status(&state);
        assert_eq!(status.phase, "ready");
        assert_eq!(status.height, 12);
        assert!(status.ready);
    }
}

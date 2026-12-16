//! Desktop shell. Starts a mainnet node on 127.0.0.1:18621 and leaves it running.
//! The wallet listens for peers and remembers public addresses that worked.
//! It does not publish a private network address. A new install's `seeds.txt`
//! includes the public seed hostname. Devnet and testnet stay on the CLI.
//! Wallet RPC stays on this computer.

// A release Windows binary is a GUI program, so Explorer does not open a
// console. Debug builds stay console apps, which is the usual Tauri setup.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use canary_consensus::NetworkParams;
use canary_node::{read_seed_file, Node, NodeConfig, PUBLIC_SEED};
use std::sync::Mutex;
use tauri::{Manager, State};

fn seed_template() -> String {
    format!(
        "# One peer per line: host:port or a multiaddr.\n\
         # The public seed uses its proxy port, not 18620.\n\
         {PUBLIC_SEED}\n"
    )
}

struct AppNode(Mutex<Option<Node>>);

fn start_mainnet(app: &tauri::AppHandle) -> Result<Node, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let seed_path = dir.join("seeds.txt");
    if !seed_path.exists() {
        std::fs::write(&seed_path, seed_template()).map_err(|e| e.to_string())?;
    }
    let seeds = read_seed_file(&seed_path)?;
    Node::start(NodeConfig {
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
fn read_rpc_cookie(app: tauri::AppHandle) -> Result<String, String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|_| "The app data directory is not available.".to_string())?;
    let bytes = std::fs::read(dir.join("rpc.cookie")).map_err(|_| {
        "The local node cookie is not ready. It is written when the node starts.".to_string()
    })?;
    parse_rpc_cookie(&bytes)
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
        .invoke_handler(tauri::generate_handler![ensure_node, read_rpc_cookie])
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

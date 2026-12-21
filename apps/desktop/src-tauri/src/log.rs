//! Size-rotated desktop logs. Secrets never belong in these lines.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_BYTES: u64 = 5 * 1024 * 1024;
const BACKUPS: usize = 4;

static LOG_DIR: Mutex<Option<PathBuf>> = Mutex::new(None);

pub fn init(dir: &Path) {
    let _ = fs::create_dir_all(dir);
    if let Ok(mut slot) = LOG_DIR.lock() {
        *slot = Some(dir.to_path_buf());
    }
    info("desktop log started");
}

pub fn log_path(dir: &Path) -> PathBuf {
    dir.join("canary.log")
}

pub fn info(message: &str) {
    write_line("info", message);
}

pub fn warn(message: &str) {
    write_line("warn", message);
}

pub fn error(message: &str) {
    write_line("error", message);
}

fn write_line(level: &str, message: &str) {
    let Some(dir) = LOG_DIR.lock().ok().and_then(|slot| slot.clone()) else {
        return;
    };
    let path = log_path(&dir);
    rotate_if_needed(&path);
    let line = format!(
        "{{\"ts\":{},\"level\":\"{}\",\"msg\":\"{}\"}}\n",
        now_ms(),
        level,
        escape(&redact(message))
    );
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = file.write_all(line.as_bytes());
    }
}

fn rotate_if_needed(path: &Path) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if meta.len() < MAX_BYTES {
        return;
    }
    let _ = fs::remove_file(backup_path(path, BACKUPS));
    for index in (1..BACKUPS).rev() {
        let from = backup_path(path, index);
        if from.exists() {
            let _ = fs::rename(&from, backup_path(path, index + 1));
        }
    }
    let _ = fs::rename(path, backup_path(path, 1));
}

fn backup_path(path: &Path, index: usize) -> PathBuf {
    PathBuf::from(format!("{}.{}", path.display(), index))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn escape(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', " ")
}

/// Drop anything that looks like a seed, password, private key, or cookie.
pub fn redact(message: &str) -> String {
    let lower = message.to_ascii_lowercase();
    if lower.contains("cookie")
        || lower.contains("password")
        || lower.contains("passphrase")
        || lower.contains("mnemonic")
        || lower.contains("seed phrase")
        || lower.contains("private key")
        || lower.contains("__cookie__")
    {
        return "[redacted]".into();
    }
    message.to_string()
}

pub fn tail(dir: &Path, max_lines: usize) -> String {
    let path = log_path(dir);
    let Ok(text) = fs::read_to_string(path) else {
        return String::new();
    };
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..]
        .iter()
        .map(|line| redact(line))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_not_written() {
        assert_eq!(redact("rpc.cookie loaded"), "[redacted]");
        assert_eq!(redact("wallet password rejected"), "[redacted]");
        assert_eq!(redact("loaded chain height 12"), "loaded chain height 12");
    }

    #[test]
    fn rotation_keeps_a_bounded_set_of_backups() {
        let dir = std::env::temp_dir().join(format!("canary-log-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = log_path(&dir);
        fs::write(&path, vec![b'x'; (MAX_BYTES as usize) + 8]).unwrap();
        rotate_if_needed(&path);
        assert!(backup_path(&path, 1).exists());
        assert!(!path.exists() || fs::metadata(&path).unwrap().len() < MAX_BYTES);
        let _ = fs::remove_dir_all(&dir);
    }
}

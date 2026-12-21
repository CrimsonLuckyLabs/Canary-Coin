//! Startup and sync status for the desktop window.
//!
//! Numbers here are real: stored heights from disk, local chain height, peer
//! count, and the highest height a peer has reported. No percent is invented.

use serde::Serialize;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NodeStatus {
    pub phase: String,
    pub message: String,
    pub height: u64,
    pub stored: Option<u64>,
    pub peers: u64,
    pub peer_height: Option<u64>,
    pub error: Option<String>,
    pub ready: bool,
}

impl NodeStatus {
    pub fn loading(done: u64, total: u64) -> Self {
        let stored = if total > 0 { Some(total) } else { None };
        let message = if total > 0 {
            format!("Loading local chain, block {done} of {total}.")
        } else {
            "Loading local chain.".to_string()
        };
        Self {
            phase: "loading_chain".into(),
            message,
            height: done,
            stored,
            peers: 0,
            peer_height: None,
            error: None,
            ready: false,
        }
    }

    pub fn starting_network(height: u64) -> Self {
        Self {
            phase: "starting_network".into(),
            message: "Starting peer connections and the local wallet service.".into(),
            height,
            stored: None,
            peers: 0,
            peer_height: None,
            error: None,
            ready: false,
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        let message = message.into();
        Self {
            phase: "error".into(),
            message: message.clone(),
            height: 0,
            stored: None,
            peers: 0,
            peer_height: None,
            error: Some(message),
            ready: false,
        }
    }

    pub fn live(height: u64, peers: u64, peer_height: u64) -> Self {
        if peers == 0 {
            return Self {
                phase: "connecting".into(),
                message: format!("Connecting to seeds and peers. Local height {height}."),
                height,
                stored: None,
                peers,
                peer_height: None,
                error: None,
                ready: true,
            };
        }
        if peer_height == 0 {
            return Self {
                phase: "connecting".into(),
                message: format!(
                    "Connected to {peers} peer{}. Waiting for a reported height. Local height {height}.",
                    if peers == 1 { "" } else { "s" }
                ),
                height,
                stored: None,
                peers,
                peer_height: None,
                error: None,
                ready: true,
            };
        }
        if peer_height > height {
            return Self {
                phase: "syncing".into(),
                message: format!(
                    "Syncing blocks. Local height {height}, peer height {peer_height}, {peers} peer{}.",
                    if peers == 1 { "" } else { "s" }
                ),
                height,
                stored: None,
                peers,
                peer_height: Some(peer_height),
                error: None,
                ready: true,
            };
        }
        Self {
            phase: "ready".into(),
            message: format!(
                "Synced at height {height}. {peers} peer{}.",
                if peers == 1 { "" } else { "s" }
            ),
            height,
            stored: None,
            peers,
            peer_height: Some(peer_height),
            error: None,
            ready: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::NodeStatus;

    #[test]
    fn loading_uses_real_block_counts() {
        let empty = NodeStatus::loading(0, 0);
        assert_eq!(empty.phase, "loading_chain");
        assert!(!empty.ready);
        assert_eq!(empty.stored, None);
        assert_eq!(empty.message, "Loading local chain.");

        let mid = NodeStatus::loading(12, 40);
        assert_eq!(mid.stored, Some(40));
        assert_eq!(mid.height, 12);
        assert!(mid.message.contains("12 of 40"));
        assert!(!mid.message.contains('%'));
    }

    #[test]
    fn live_status_covers_connecting_syncing_and_ready() {
        let connecting = NodeStatus::live(8, 0, 0);
        assert_eq!(connecting.phase, "connecting");
        assert!(connecting.ready);
        assert!(connecting.message.contains("Connecting"));

        let waiting = NodeStatus::live(8, 2, 0);
        assert_eq!(waiting.phase, "connecting");
        assert!(waiting.peer_height.is_none());

        let syncing = NodeStatus::live(8, 3, 20);
        assert_eq!(syncing.phase, "syncing");
        assert_eq!(syncing.peer_height, Some(20));
        assert!(syncing.message.contains("Local height 8"));
        assert!(syncing.message.contains("peer height 20"));
        assert!(!syncing.message.contains('%'));

        let ready = NodeStatus::live(20, 3, 20);
        assert_eq!(ready.phase, "ready");
        assert!(ready.message.contains("Synced at height 20"));
    }

    #[test]
    fn error_keeps_the_real_message() {
        let status = NodeStatus::error("chain.redb is locked by another process");
        assert_eq!(status.phase, "error");
        assert!(!status.ready);
        assert_eq!(
            status.error.as_deref(),
            Some("chain.redb is locked by another process")
        );
        assert_eq!(status.message, "chain.redb is locked by another process");
    }

    #[test]
    fn starting_network_is_not_ready() {
        let status = NodeStatus::starting_network(4);
        assert_eq!(status.phase, "starting_network");
        assert!(!status.ready);
        assert_eq!(status.height, 4);
    }
}

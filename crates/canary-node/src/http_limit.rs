//! Bound concurrent HTTP connections on the RPC and explorer listeners.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Most connections one listener handles at once. Extra accepts are closed.
pub const MAX_HTTP_CONNECTIONS: usize = 32;

pub struct ConnGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Take a slot when one is free. `None` means the caller should close `stream`.
pub fn try_acquire(active: &Arc<AtomicUsize>) -> Option<ConnGuard> {
    loop {
        let current = active.load(Ordering::Relaxed);
        if current >= MAX_HTTP_CONNECTIONS {
            return None;
        }
        if active
            .compare_exchange(current, current + 1, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return Some(ConnGuard {
                active: active.clone(),
            });
        }
    }
}

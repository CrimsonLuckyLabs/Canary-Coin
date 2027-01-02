//! Assembles a block template and searches it on several threads.
//!
//! Each nonce is issued once, from a shared counter. A thread lowers its own
//! priority and checks the stop flag between tickets. Eco mode sleeps three
//! times as long as the ticket took, so the duty cycle is about a quarter.

use canary_consensus::{Block, Chain, Error, Script, SealAttempt, Tx};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

pub fn seal(chain: &Chain, payout: Script, txs: Vec<Tx>, extra: u64) -> Result<Block, Error> {
    let time = stamp(chain);
    chain.mine(payout, extra, time, txs, 64)
}

pub fn stamp(chain: &Chain) -> u64 {
    if chain.params().wall_clock {
        wall_ms().max(chain.tip_time().saturating_add(1))
    } else {
        chain
            .tip_time()
            .saturating_add(chain.params().target_spacing_ms)
    }
}

/// Search `block` from `start_nonce` for at most `max_nonces` nonces.
/// Returns the sealed block when the lottery hits, plus attempts and tickets.
pub fn search(
    block: &Block,
    threads: usize,
    eco: bool,
    start_nonce: u64,
    max_nonces: u64,
    stop: &AtomicBool,
    mining: &AtomicBool,
) -> Search {
    search_for(block, threads, eco, start_nonce, max_nonces, stop, mining, false)
}

/// Same search as [`search`]. `bind_reduction` selects the lattice seed and
/// writes the reduction commitment into the header.
pub fn search_for(
    block: &Block,
    threads: usize,
    eco: bool,
    start_nonce: u64,
    max_nonces: u64,
    stop: &AtomicBool,
    mining: &AtomicBool,
    bind_reduction: bool,
) -> Search {
    let threads = threads.max(1);
    let next = AtomicU64::new(start_nonce);
    let end = start_nonce.saturating_add(max_nonces);
    let attempts = AtomicU64::new(0);
    let tickets = AtomicU64::new(0);
    let solved: Mutex<Option<Block>> = Mutex::new(None);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                lower_priority();
                loop {
                    if stop.load(Ordering::Relaxed) || !mining.load(Ordering::Relaxed) {
                        break;
                    }
                    if solved.lock().unwrap().is_some() {
                        break;
                    }
                    let nonce = next.fetch_add(1, Ordering::Relaxed);
                    if nonce >= end {
                        break;
                    }
                    let mut header = block.header.clone();
                    let began = std::time::Instant::now();
                    let attempt = header.attempt_for(nonce, bind_reduction);
                    attempts.fetch_add(1, Ordering::Relaxed);
                    if attempt != SealAttempt::Miss {
                        tickets.fetch_add(1, Ordering::Relaxed);
                    }
                    if attempt == SealAttempt::Solved {
                        let mut found = block.clone();
                        found.header = header;
                        *solved.lock().unwrap() = Some(found);
                        break;
                    }
                    if eco {
                        std::thread::sleep(began.elapsed().saturating_mul(3));
                    }
                }
            });
        }
    });
    let used = next.load(Ordering::Relaxed).saturating_sub(start_nonce);
    Search {
        block: solved.into_inner().unwrap(),
        attempts: attempts.load(Ordering::Relaxed),
        tickets: tickets.load(Ordering::Relaxed),
        nonces: used.min(max_nonces),
    }
}

pub struct Search {
    pub block: Option<Block>,
    pub attempts: u64,
    pub tickets: u64,
    pub nonces: u64,
}

fn wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Lowers the calling thread's scheduling priority. Used by every miner thread.
pub fn lower_priority() {
    #[cfg(target_os = "linux")]
    unsafe {
        let tid = libc::syscall(libc::SYS_gettid);
        libc::setpriority(libc::PRIO_PROCESS, tid as libc::id_t, 10);
    }
    #[cfg(windows)]
    unsafe {
        extern "system" {
            fn GetCurrentThread() -> *mut core::ffi::c_void;
            fn SetThreadPriority(thread: *mut core::ffi::c_void, priority: i32) -> i32;
        }
        SetThreadPriority(GetCurrentThread(), -1);
    }
}

/// Physical cores when Linux sysfs lists them, otherwise the process parallelism.
/// The miner default is this count minus one, and at least one.
pub fn default_threads() -> usize {
    physical_cores().saturating_sub(1).max(1)
}

fn physical_cores() -> usize {
    #[cfg(target_os = "linux")]
    {
        let mut ids = std::collections::HashSet::new();
        if let Ok(entries) = std::fs::read_dir("/sys/devices/system/cpu") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if !(name.starts_with("cpu") && name[3..].chars().all(|c| c.is_ascii_digit())) {
                    continue;
                }
                let pkg = std::fs::read_to_string(entry.path().join("topology/physical_package_id"));
                let core = std::fs::read_to_string(entry.path().join("topology/core_id"));
                if let (Ok(pkg), Ok(core)) = (pkg, core) {
                    ids.insert((pkg.trim().to_string(), core.trim().to_string()));
                }
            }
        }
        if !ids.is_empty() {
            return ids.len();
        }
    }
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

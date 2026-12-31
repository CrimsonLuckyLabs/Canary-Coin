//! Time the current integer search. Verification uses the same search.
//! The previous search is compared in the crate tests.
//!
//! ```text
//! cargo run --release -p canary-pow --example bench_pow -- 16 24
//! ```

use canary_pow::{find_vector, find_vector_mine};
use std::env;
use std::time::Instant;

fn main() {
    let mut args = env::args().skip(1);
    let dim: u16 = args.next().and_then(|s| s.parse().ok()).unwrap_or(16);
    let count: u32 = args.next().and_then(|s| s.parse().ok()).unwrap_or(16);
    let f_millis = 1_600u32;

    let mut seeds = Vec::new();
    for i in 0..count {
        let mut seed = [0u8; 32];
        seed[0] = (i & 0xff) as u8;
        seed[1] = ((i >> 8) & 0xff) as u8;
        seed[4] = 0xca;
        seed[5] = 0x4a;
        seeds.push(seed);
    }

    let started = Instant::now();
    let mut original_hits = 0u32;
    for seed in &seeds {
        if find_vector(seed, dim, f_millis).is_some() {
            original_hits += 1;
        }
    }
    let original = started.elapsed();

    let started = Instant::now();
    let mut mine_hits = 0u32;
    for seed in &seeds {
        if find_vector_mine(seed, dim, f_millis).is_some() {
            mine_hits += 1;
        }
    }
    let mine = started.elapsed();

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let started = Instant::now();
    let mine_hits_mt = std::thread::scope(|scope| {
        let chunk = (count as usize).div_ceil(threads);
        let mut joins = Vec::new();
        for t in 0..threads {
            let seeds = &seeds;
            joins.push(scope.spawn(move || {
                let start = t * chunk;
                let end = (start + chunk).min(seeds.len());
                let mut hits = 0u32;
                for seed in &seeds[start..end] {
                    if find_vector_mine(seed, dim, f_millis).is_some() {
                        hits += 1;
                    }
                }
                hits
            }));
        }
        joins.into_iter().map(|j| j.join().unwrap()).sum::<u32>()
    });
    let mine_mt = started.elapsed();

    let original_s = original.as_secs_f64().max(1e-9);
    let mine_s = mine.as_secs_f64().max(1e-9);
    let mine_mt_s = mine_mt.as_secs_f64().max(1e-9);
    println!(
        "dim {dim} f {f_millis} nonces {count}\n  find_vector 1 thread: {original_hits} tickets in {original_s:.3}s ({:.2} tickets/s)\n  miner 1 thread:       {mine_hits} tickets in {mine_s:.3}s ({:.2} tickets/s)\n  miner {threads} threads: {mine_hits_mt} tickets in {mine_mt_s:.3}s ({:.2} tickets/s)\n  ratio 1 thread:       {:.2}x",
        original_hits as f64 / original_s,
        mine_hits as f64 / mine_s,
        mine_hits_mt as f64 / mine_mt_s,
        original_s / mine_s
    );
}

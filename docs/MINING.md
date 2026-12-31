# Mining

Canary miners search one lattice per nonce. A ticket is the single short vector that the integer search returns. Nodes that accept an untrusted block re-run the original search in `canary_pow::find_vector` and accept that vector only.

The desktop app, `canary node --mine`, `canary mine`, `canary pool-mine`, and the pool helper `canary_ticket` use `canary_pow::find_vector_mine`. That miner search returns the same vector as `find_vector` for every seed, every even dimension from 8 to 128, and every `f_millis`. The two searches use the same integer rules: fixed-point Gram–Schmidt with scale `1 << 20`, nearest-integer division with ties away from zero, Lovász parameter `δ = 99/100`, and BKZ-2 coefficients in `-4..=4`. Overflow still skips the nonce. The miner search does less repeated work: it recomputes Gram–Schmidt only for basis rows that changed, uses a 64-bit membership check when every coordinate is small enough for that product to be exact, and treats `v` and `-v` as one BKZ-2 candidate because sign normalisation already equates them.

This is a mining-speed change. It does not change the proof, the lottery, or the accepted vector, and it does not need a hard fork. Eco mode, thread counts, stop and pause behaviour, and payout selection are unchanged.

CPU mining is the supported path on Windows, macOS (Intel and Apple silicon), and Linux.

## Measurement

On one Linux x86_64 machine with 4 logical CPUs, a release build dated 2026-12-28, dimension 16, `f_millis = 1_600`:

| Search | Threads | Tickets/s |
| --- | --- | --- |
| Original `find_vector` | 1 | 6.80 |
| Miner `find_vector_mine` | 1 | 293 |
| Miner `find_vector_mine` | 4 | 525 |

A different CPU will not match these numbers. Repeat the comparison with:

```bash
cargo run --release -p canary-pow --example bench_pow -- 16 24
```

The launch lottery odds stay at the values already pinned in the whitepaper. A faster miner finds tickets sooner on that machine; the network retarget still aims at the existing block spacing.

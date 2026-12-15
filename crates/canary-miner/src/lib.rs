//! Assembles and seals one block.
//!
//! On devnet the timestamp is `parent + target_spacing`, not the wall clock.
//! The genesis time is in the past, so every devnet block stays on that grid
//! and the 4× retarget clamp does not run away from the toy lottery. Mainnet
//! is not launchable; a future miner must use the wall clock. See
//! docs/SECURITY.md.

use canary_consensus::{Block, Chain, Error, Script, Tx};

pub fn seal(chain: &Chain, payout: Script, txs: Vec<Tx>, extra: u64) -> Result<Block, Error> {
    let time = chain
        .tip_time()
        .saturating_add(chain.params().target_spacing_ms);
    chain.mine(payout, extra, time, txs, 64)
}

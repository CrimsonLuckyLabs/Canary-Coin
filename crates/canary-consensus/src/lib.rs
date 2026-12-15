//! Consensus rules for Canary.
//!
//! The chain is a UTXO ledger with cumulative proof-of-work as the fork
//! choice. Block bodies commit to a Merkle root of witness-free txids, so a
//! later witness prune does not change transaction identity. Signature checks
//! happen while the witness is still present.

mod chain;
mod error;
mod rules;
mod types;

pub use chain::{Apply, ApplyResult, Chain, UtxoEntry};
pub use error::Error;
pub use rules::{
    block_work, canary_status, main_subsidy, required_work, split_subsidy, subsidy, CanaryState,
    CanaryStatus, NetworkParams, WorkParams, HALVING_INTERVAL, INITIAL_SUBSIDY,
    MAIN_SUPPLY_FEATHERS, TAIL_SUBSIDY,
};
#[cfg(test)]
mod tests;

pub use types::{
    is_coinbase, merkle_root, sighash, Block, Header, OutPoint, Script, TreasuryKind, Tx, TxIn,
    TxOut, Witness,
};

//! Consensus rules for Canary.
//!
//! The chain is a UTXO ledger with cumulative proof-of-work as the fork
//! choice. Block bodies commit to a Merkle root of witness-free txids, so a
//! later witness prune does not change transaction identity. Signature checks
//! happen while the witness is still present.

mod chain;
mod contracts;
mod error;
mod explorer;
mod rules;
mod tokens;
mod types;

pub use chain::{Apply, ApplyResult, Chain, UtxoEntry, MAX_REORG_DEPTH};
pub use error::Error;
pub use explorer::{
    activity_of, coinbase_is_mature, estimate_hashrate, expected_hashes, lottery_odds,
    script_address, take_page, ActivityScan, AddressBalance, AddressFollow, AddressMove,
    AddressPage, AddressView, BlockRow, DifficultyPoint, ExplorerView, HashrateEstimate,
    HashrateSample, HoneypotRow, RankedAddress, Supply, ACTIVITY_PAGE, ACTIVITY_PAGE_MAX_OFFSET,
    ACTIVITY_SCAN_BUDGET, HASHRATE_WINDOW_BLOCKS,
};
pub use rules::{
    asert_target, block_work, bounty_script, canary_status, coinbase_extra_ok,
    deterministic_interval_ms, emergency_spend_allowed, healthy_scheme, main_subsidy,
    median_time_past, required_work, split_subsidy, subsidy, tag_coinbase_extra,
    target_one_in, AsertRetune, CanaryState, CanaryStatus, DifficultyUpgrade, NetworkParams,
    WorkParams, ASERT_HALF_LIFE_MS, ASERT_RETUNE_HALF_LIFE_MS, ASERT_RETUNE_MTP_MS,
    COINBASE_UNIQUE_FROM, DEVNET_HEADLINE, DEVNET_HRP, DEVNET_ID, DIFFICULTY_UPGRADE_MTP_MS,
    HALVING_INTERVAL, INITIAL_SUBSIDY, LAUNCH_LOTTERY_ODDS, MAINNET_HEADLINE,
    MAINNET_HONEYPOT_PUBLIC, MAINNET_HRP, MAINNET_ID, MAIN_SUPPLY_FEATHERS, SVP_AMBER_DEN,
    SVP_AMBER_NUM, SVP_RED_DEN, SVP_RED_NUM, TAIL_SUBSIDY, TESTNET_HEADLINE, TESTNET_HRP,
    TESTNET_ID, TOKEN_CONTRACT_ACTIVATION_MTP_MS,
};
#[cfg(test)]
mod tests;
#[cfg(test)]
mod token_flow;
#[cfg(test)]
mod contract_flow;

pub use contracts::{
    contract_create_ok, contract_script_ok, party_auth_ok, Party, PartyAuth, ESCROW_CLAIM,
    ESCROW_REFUND, ESCROW_RELEASE, MAX_CONTRACT_LIFE, MAX_MULTI_SIGNERS, MULTI_SPEND, SWAP_CANCEL,
    SWAP_FILL,
};
pub use tokens::{
    token_id, token_name_ok, token_script_ok, token_shape_ok, token_supply_ok, token_ticker_ok,
    TokenHold, TokenOp, TokenRecord, MAX_TOKEN_IDS_PER_TX, MAX_TOKEN_NAME, MAX_TOKEN_OUTPUTS,
    MAX_TOKEN_SUPPLY, MAX_TOKEN_TICKER, MIN_TOKEN_TICKER, TOKEN_CARRIER_FEATHERS,
};
pub use types::{
    is_coinbase, merkle_root, sighash, sigop_count, utxo_commitment, utxo_commitment_v2,
    witness_commitment, Block, Header, OutPoint, Script, SealAttempt, TreasuryKind, Tx, TxIn,
    TxOut, Witness, MAX_SIGOPS, MAX_TX_BYTES,
};

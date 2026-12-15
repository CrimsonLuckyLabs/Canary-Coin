use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("truncated or non-canonical encoding")]
    Codec,
    #[error("block exceeds the size limit")]
    Size,
    #[error("proof of work rejected")]
    Pow,
    #[error("unknown or mismatched parent")]
    BadParent,
    #[error("timestamp out of order or too far ahead")]
    Time,
    #[error("transaction rejected")]
    Tx,
    #[error("coinbase rejected")]
    Coinbase,
    #[error("merkle root mismatch")]
    Merkle,
    #[error("witness rejected")]
    Witness,
    #[error("coinbase output is immature")]
    Immature,
    #[error("block already known")]
    Duplicate,
    #[error("miner found no proof in the nonce budget")]
    NoProof,
    #[error("reorg depth exceeded")]
    Depth,
    #[error("{0}")]
    Message(&'static str),
}

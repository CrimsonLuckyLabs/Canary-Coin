//! Native tokens.
//!
//! Tokens are ledger objects, like CANARY, not contracts. A version 2
//! transaction can issue one token, move tokens, or burn them. Fees stay in
//! CANARY. After issue the supply is fixed: there is no reissue, freeze, or
//! creator privilege.
//!
//! Design notes taken from existing systems, without adding their code:
//!
//! - Cardano native assets: tokens sit in the same UTXO set as the base
//!   currency; identity is a hash, not a ticker; a token output must carry a
//!   minimum of the base currency; quantities are conserved; fees are paid in
//!   the base currency.
//! - Ravencoin assets: issue, transfer, and burn are ordinary transactions;
//!   a burn is explicit. Unique user-chosen names, reissuance, ownership
//!   tokens, and a required name-reservation burn are not used. A copied
//!   ticker cannot impersonate another token because wallets key balances by
//!   the token id.

use crate::error::Error;
use crate::types::{Script, Tx};
use canary_primitives::{
    put_bytes, put_hash, put_u32, put_u64, put_u8, take_hash, take_u64, take_u8, Hash,
};

/// CANARY, in feathers, that every token output must carry. The holder can
/// still spend that CANARY, but only by moving or burning the tokens with it.
/// This is the Cardano min-ADA idea, sized so a token output is not dust.
pub const TOKEN_CARRIER_FEATHERS: u64 = 10_000;

/// Longest token name, in bytes.
pub const MAX_TOKEN_NAME: usize = 32;
/// Shortest ticker.
pub const MIN_TOKEN_TICKER: usize = 2;
/// Longest ticker.
pub const MAX_TOKEN_TICKER: usize = 8;
/// Largest fixed supply. Well below `u64::MAX`, so a sum of supplies cannot
/// wrap the checked arithmetic used at validation.
pub const MAX_TOKEN_SUPPLY: u64 = 1_000_000_000_000_000;
/// Token-bearing outputs in one transaction.
pub const MAX_TOKEN_OUTPUTS: usize = 16;
/// Distinct token ids touched by one transaction, including a burn.
pub const MAX_TOKEN_IDS_PER_TX: usize = 8;

/// Tokens locked on one output. `amount` is in whole token units.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TokenHold {
    pub id: Hash,
    pub amount: u64,
}

/// What a version 2 transaction does with tokens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenOp {
    /// Move existing tokens. Also the op stored on every version 1 transaction.
    Transfer,
    /// Create one token. The whole supply is paid to the creator.
    Issue {
        name: String,
        ticker: String,
        supply: u64,
    },
    /// Destroy `amount` units of `id`. The amount must leave the inputs and
    /// not appear in the outputs.
    Burn { id: Hash, amount: u64 },
}

/// One issued token, as tracked by the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenRecord {
    pub id: Hash,
    pub name: String,
    pub ticker: String,
    pub supply: u64,
    pub burned: u64,
    pub creator: Script,
    pub issue_txid: Hash,
    pub issue_height: u64,
}

impl TokenRecord {
    pub fn circulating(&self) -> u64 {
        self.supply.saturating_sub(self.burned)
    }
}

/// Token id. Bound to the network genesis, the first input, the name, the
/// ticker, the supply, and the creator script, so two issues cannot share an
/// id and a ticker is not the identity.
pub fn token_id(
    genesis: &Hash,
    first_prev_txid: &Hash,
    first_prev_vout: u32,
    name: &str,
    ticker: &str,
    supply: u64,
    creator: &Script,
) -> Hash {
    let mut buf = Vec::new();
    put_hash(&mut buf, genesis);
    put_hash(&mut buf, first_prev_txid);
    put_u32(&mut buf, first_prev_vout);
    put_bytes(&mut buf, name.as_bytes());
    put_bytes(&mut buf, ticker.as_bytes());
    put_u64(&mut buf, supply);
    buf.extend_from_slice(&creator.encode());
    Hash::sha3(b"canary-token-id-v1", &[&buf])
}

/// Names are a restricted ASCII set. Control bytes, bidi marks, and markup
/// never enter the chain, so a wallet can show the name as plain text.
pub fn token_name_ok(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_TOKEN_NAME {
        return false;
    }
    if bytes[0] == b' ' || bytes[bytes.len() - 1] == b' ' {
        return false;
    }
    let mut prev_space = false;
    for &b in bytes {
        let ok = b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'-' | b'_');
        if !ok {
            return false;
        }
        if b == b' ' {
            if prev_space {
                return false;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
    }
    true
}

/// Tickers are uppercase ASCII letters and digits. `CANARY` is reserved.
pub fn token_ticker_ok(ticker: &str) -> bool {
    let bytes = ticker.as_bytes();
    if bytes.len() < MIN_TOKEN_TICKER || bytes.len() > MAX_TOKEN_TICKER {
        return false;
    }
    if ticker == "CANARY" {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

pub fn token_supply_ok(supply: u64) -> bool {
    supply > 0 && supply <= MAX_TOKEN_SUPPLY
}

/// A script that can receive tokens. Unspendable scripts are refused so a
/// transfer cannot lock tokens where nobody can move them, except by the
/// explicit burn.
pub fn token_script_ok(script: &Script) -> bool {
    matches!(script, Script::PayToKey { .. } | Script::Vault { .. })
}

pub fn encode_token_trailer(tx: &Tx, out: &mut Vec<u8>) {
    for hold in &tx.output_tokens {
        match hold {
            None => put_u8(out, 0),
            Some(hold) => {
                put_u8(out, 1);
                put_hash(out, &hold.id);
                put_u64(out, hold.amount);
            }
        }
    }
    match &tx.token_op {
        TokenOp::Transfer => put_u8(out, 0),
        TokenOp::Issue {
            name,
            ticker,
            supply,
        } => {
            put_u8(out, 1);
            put_u8(out, name.len() as u8);
            out.extend_from_slice(name.as_bytes());
            put_u8(out, ticker.len() as u8);
            out.extend_from_slice(ticker.as_bytes());
            put_u64(out, *supply);
        }
        TokenOp::Burn { id, amount } => {
            put_u8(out, 2);
            put_hash(out, id);
            put_u64(out, *amount);
        }
    }
}

pub fn decode_token_trailer(input: &mut &[u8], outputs: usize) -> Result<(Vec<Option<TokenHold>>, TokenOp), Error> {
    let mut holds = Vec::with_capacity(outputs);
    let mut token_outputs = 0usize;
    for _ in 0..outputs {
        match take_u8(input).map_err(|_| Error::Codec)? {
            0 => holds.push(None),
            1 => {
                let id = take_hash(input).map_err(|_| Error::Codec)?;
                let amount = take_u64(input).map_err(|_| Error::Codec)?;
                if id.is_zero() || amount == 0 {
                    return Err(Error::Codec);
                }
                token_outputs += 1;
                if token_outputs > MAX_TOKEN_OUTPUTS {
                    return Err(Error::Codec);
                }
                holds.push(Some(TokenHold { id, amount }));
            }
            _ => return Err(Error::Codec),
        }
    }
    let op = match take_u8(input).map_err(|_| Error::Codec)? {
        0 => TokenOp::Transfer,
        1 => {
            let name = take_short_ascii(input, MAX_TOKEN_NAME)?;
            let ticker = take_short_ascii(input, MAX_TOKEN_TICKER)?;
            let supply = take_u64(input).map_err(|_| Error::Codec)?;
            if !token_name_ok(&name) || !token_ticker_ok(&ticker) || !token_supply_ok(supply) {
                return Err(Error::Codec);
            }
            TokenOp::Issue {
                name,
                ticker,
                supply,
            }
        }
        2 => {
            let id = take_hash(input).map_err(|_| Error::Codec)?;
            let amount = take_u64(input).map_err(|_| Error::Codec)?;
            if id.is_zero() || amount == 0 || amount > MAX_TOKEN_SUPPLY {
                return Err(Error::Codec);
            }
            TokenOp::Burn { id, amount }
        }
        _ => return Err(Error::Codec),
    };
    Ok((holds, op))
}

fn take_short_ascii(input: &mut &[u8], max: usize) -> Result<String, Error> {
    let n = take_u8(input).map_err(|_| Error::Codec)? as usize;
    if n == 0 || n > max {
        return Err(Error::Codec);
    }
    if input.len() < n {
        return Err(Error::Codec);
    }
    let bytes = input[..n].to_vec();
    *input = &input[n..];
    if !bytes.iter().all(|b| b.is_ascii()) {
        return Err(Error::Codec);
    }
    String::from_utf8(bytes).map_err(|_| Error::Codec)
}

/// Structural checks that do not need the UTXO set. Consensus and the codec
/// both rely on these, so a decoded transaction is already canonical.
pub fn token_shape_ok(tx: &Tx) -> bool {
    if tx.version == 1 {
        return tx.output_tokens.is_empty() && matches!(tx.token_op, TokenOp::Transfer);
    }
    if tx.version != 2 || tx.output_tokens.len() != tx.outputs.len() {
        return false;
    }
    let mut token_outputs = 0usize;
    for (out, hold) in tx.outputs.iter().zip(tx.output_tokens.iter()) {
        if let Some(hold) = hold {
            if hold.id.is_zero() || hold.amount == 0 || hold.amount > MAX_TOKEN_SUPPLY {
                return false;
            }
            if out.value < TOKEN_CARRIER_FEATHERS || !token_script_ok(&out.script) {
                return false;
            }
            token_outputs += 1;
        }
    }
    if token_outputs > MAX_TOKEN_OUTPUTS {
        return false;
    }
    match &tx.token_op {
        TokenOp::Transfer => true,
        TokenOp::Issue {
            name,
            ticker,
            supply,
        } => token_name_ok(name) && token_ticker_ok(ticker) && token_supply_ok(*supply),
        TokenOp::Burn { id, amount } => !id.is_zero() && *amount > 0 && *amount <= MAX_TOKEN_SUPPLY,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{TxIn, TxOut, Witness};
    use canary_primitives::SchemeId;

    fn creator() -> Script {
        Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: Hash([1; 32]),
            backup_hash: Hash([2; 32]),
        }
    }

    #[test]
    fn names_reject_markup_bidi_and_padding() {
        assert!(token_name_ok("Blue Jay"));
        assert!(token_name_ok("nest_1"));
        assert!(!token_name_ok(""));
        assert!(!token_name_ok(" Blue"));
        assert!(!token_name_ok("Blue "));
        assert!(!token_name_ok("Blue  Jay"));
        assert!(!token_name_ok("<script>"));
        assert!(!token_name_ok("Blue\u{202e}Jay"));
        assert!(!token_name_ok("CANARY\n"));
        assert!(!token_ticker_ok("CANARY"));
        assert!(!token_ticker_ok("bj"));
        assert!(token_ticker_ok("BJ"));
        assert!(token_ticker_ok("B2"));
    }

    #[test]
    fn token_id_changes_with_the_first_input() {
        let script = creator();
        let a = token_id(&Hash([9; 32]), &Hash([1; 32]), 0, "Jay", "JAY", 10, &script);
        let b = token_id(&Hash([9; 32]), &Hash([1; 32]), 1, "Jay", "JAY", 10, &script);
        let c = token_id(&Hash([8; 32]), &Hash([1; 32]), 0, "Jay", "JAY", 10, &script);
        assert_ne!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn version_two_roundtrip_and_rejects_zero_amount() {
        let id = Hash([3; 32]);
        let tx = Tx {
            version: 2,
            inputs: vec![TxIn {
                prev: crate::types::OutPoint {
                    txid: Hash([4; 32]),
                    vout: 0,
                },
                sequence: 0,
                witness: Witness::Empty,
            }],
            outputs: vec![TxOut {
                value: TOKEN_CARRIER_FEATHERS,
                script: creator(),
            }],
            lock_time: 0,
            extra: 0,
            output_tokens: vec![Some(TokenHold { id, amount: 5 })],
            token_op: TokenOp::Transfer,
        };
        let raw = tx.encode();
        let back = Tx::decode(&raw).unwrap();
        assert_eq!(back, tx);
        let mut bad = raw.clone();
        // amount sits at the end of the hold: flag, 32-byte id, then amount.
        let amount_at = bad.len() - 1 - 8;
        bad[amount_at..amount_at + 8].copy_from_slice(&0u64.to_le_bytes());
        assert!(Tx::decode(&bad).is_err());
    }
}

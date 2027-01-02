//! Built-in contracts: escrow, M-of-N, and atomic swap.
//!
//! These are fixed output scripts, not a virtual machine. Terms live in the
//! output, so the txid and the signature hash cover them. There is no admin
//! key. A party is the same identity as a wallet address, including the
//! SLH-DSA backup, so a scheme migration does not freeze the funds.

use crate::error::Error;
use crate::rules::{CanaryState, CanaryStatus, NetworkParams};
use crate::tokens::{TokenHold, TokenOp};
use crate::types::{Script, Tx, Witness, MAX_WITNESS};
use canary_primitives::{
    put_hash, put_u32, put_u64, put_u8, take_hash, take_u32, take_u64, take_u8, Hash, SchemeId,
};

/// Most parties on one multisig output.
pub const MAX_MULTI_SIGNERS: usize = 5;
/// Furthest timeout or expiry, in blocks past the creating height.
pub const MAX_CONTRACT_LIFE: u32 = 50_000;

pub const ESCROW_RELEASE: u8 = 1;
pub const ESCROW_REFUND: u8 = 2;
pub const ESCROW_CLAIM: u8 = 3;
pub const MULTI_SPEND: u8 = 1;
pub const SWAP_FILL: u8 = 1;
pub const SWAP_CANCEL: u8 = 2;

/// One contract participant. Same spend paths as the matching wallet script.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Party {
    PayToKey {
        scheme: SchemeId,
        pk_hash: Hash,
        backup_hash: Hash,
    },
    Vault {
        pk_hash: Hash,
    },
}

impl Party {
    pub fn from_script(script: &Script) -> Option<Self> {
        match script {
            Script::PayToKey {
                scheme,
                pk_hash,
                backup_hash,
            } => Some(Self::PayToKey {
                scheme: *scheme,
                pk_hash: *pk_hash,
                backup_hash: *backup_hash,
            }),
            Script::Vault { pk_hash } => Some(Self::Vault { pk_hash: *pk_hash }),
            _ => None,
        }
    }

    pub fn payout_script(&self) -> Script {
        match self {
            Self::PayToKey {
                scheme,
                pk_hash,
                backup_hash,
            } => Script::PayToKey {
                scheme: *scheme,
                pk_hash: *pk_hash,
                backup_hash: *backup_hash,
            },
            Self::Vault { pk_hash } => Script::Vault { pk_hash: *pk_hash },
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::PayToKey {
                scheme,
                pk_hash,
                backup_hash,
            } => {
                put_u8(out, 0);
                put_u8(out, *scheme as u8);
                put_hash(out, pk_hash);
                put_hash(out, backup_hash);
            }
            Self::Vault { pk_hash } => {
                put_u8(out, 1);
                put_hash(out, pk_hash);
            }
        }
    }

    pub fn decode(input: &mut &[u8]) -> Result<Self, Error> {
        match take_u8(input).map_err(|_| Error::Codec)? {
            0 => {
                let scheme =
                    SchemeId::from_u8(take_u8(input).map_err(|_| Error::Codec)?).ok_or(Error::Codec)?;
                Ok(Self::PayToKey {
                    scheme,
                    pk_hash: take_hash(input).map_err(|_| Error::Codec)?,
                    backup_hash: take_hash(input).map_err(|_| Error::Codec)?,
                })
            }
            1 => Ok(Self::Vault {
                pk_hash: take_hash(input).map_err(|_| Error::Codec)?,
            }),
            _ => Err(Error::Codec),
        }
    }

    fn key(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
}

/// One signature inside a contract witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartyAuth {
    /// Escrow role (1 buyer, 2 seller, 3 arbiter), multisig index, or 1 for the swap maker.
    pub role: u8,
    pub emergency: bool,
    pub scheme: SchemeId,
    pub public: Vec<u8>,
    pub signature: Vec<u8>,
}

pub fn contract_script_ok(script: &Script) -> bool {
    matches!(
        script,
        Script::Escrow { .. } | Script::Multi { .. } | Script::Swap { .. }
    )
}

pub fn spendable_script_ok(script: &Script) -> bool {
    matches!(
        script,
        Script::PayToKey { .. }
            | Script::Vault { .. }
            | Script::Escrow { .. }
            | Script::Multi { .. }
            | Script::Swap { .. }
    )
}

pub fn encode_contract_tail(script: &Script, out: &mut Vec<u8>) -> bool {
    match script {
        Script::Escrow {
            buyer,
            seller,
            arbiter,
            timeout_height,
            claim_height,
        } => {
            put_u8(out, 6);
            buyer.encode(out);
            seller.encode(out);
            arbiter.encode(out);
            put_u32(out, *timeout_height);
            put_u32(out, *claim_height);
            true
        }
        Script::Multi { threshold, signers } => {
            put_u8(out, 7);
            put_u8(out, *threshold);
            put_u8(out, signers.len() as u8);
            for signer in signers {
                signer.encode(out);
            }
            true
        }
        Script::Swap {
            maker,
            offer_id,
            offer_amount,
            want_id,
            want_amount,
            expiry_height,
        } => {
            put_u8(out, 8);
            maker.encode(out);
            put_hash(out, offer_id);
            put_u64(out, *offer_amount);
            put_hash(out, want_id);
            put_u64(out, *want_amount);
            put_u32(out, *expiry_height);
            true
        }
        _ => false,
    }
}

pub fn decode_contract(tag: u8, input: &mut &[u8]) -> Result<Script, Error> {
    match tag {
        6 => {
            let buyer = Party::decode(input)?;
            let seller = Party::decode(input)?;
            let arbiter = Party::decode(input)?;
            let timeout_height = take_u32(input).map_err(|_| Error::Codec)?;
            let claim_height = take_u32(input).map_err(|_| Error::Codec)?;
            let script = Script::Escrow {
                buyer,
                seller,
                arbiter,
                timeout_height,
                claim_height,
            };
            if !escrow_shape_ok(&script) {
                return Err(Error::Codec);
            }
            Ok(script)
        }
        7 => {
            let threshold = take_u8(input).map_err(|_| Error::Codec)?;
            let n = take_u8(input).map_err(|_| Error::Codec)? as usize;
            if n < 2 || n > MAX_MULTI_SIGNERS {
                return Err(Error::Codec);
            }
            let mut signers = Vec::with_capacity(n);
            for _ in 0..n {
                signers.push(Party::decode(input)?);
            }
            let script = Script::Multi { threshold, signers };
            if !multi_shape_ok(&script) {
                return Err(Error::Codec);
            }
            Ok(script)
        }
        8 => {
            let maker = Party::decode(input)?;
            let offer_id = take_hash(input).map_err(|_| Error::Codec)?;
            let offer_amount = take_u64(input).map_err(|_| Error::Codec)?;
            let want_id = take_hash(input).map_err(|_| Error::Codec)?;
            let want_amount = take_u64(input).map_err(|_| Error::Codec)?;
            let expiry_height = take_u32(input).map_err(|_| Error::Codec)?;
            let script = Script::Swap {
                maker,
                offer_id,
                offer_amount,
                want_id,
                want_amount,
                expiry_height,
            };
            if !swap_shape_ok(&script) {
                return Err(Error::Codec);
            }
            Ok(script)
        }
        _ => Err(Error::Codec),
    }
}

fn escrow_shape_ok(script: &Script) -> bool {
    let Script::Escrow {
        buyer,
        seller,
        arbiter,
        timeout_height,
        claim_height,
    } = script
    else {
        return false;
    };
    buyer != seller
        && buyer != arbiter
        && seller != arbiter
        && *timeout_height > 0
        && *claim_height > *timeout_height
}

fn multi_shape_ok(script: &Script) -> bool {
    let Script::Multi { threshold, signers } = script else {
        return false;
    };
    let n = signers.len();
    if n < 2 || n > MAX_MULTI_SIGNERS || *threshold == 0 || (*threshold as usize) > n {
        return false;
    }
    signers.windows(2).all(|pair| pair[0].key() < pair[1].key())
}

fn swap_shape_ok(script: &Script) -> bool {
    let Script::Swap {
        offer_id,
        offer_amount,
        want_id,
        want_amount,
        expiry_height,
        ..
    } = script
    else {
        return false;
    };
    // A zero id means CANARY. A token offer or payment names a non-zero id and amount.
    let offer_ok = if offer_id.is_zero() {
        *offer_amount > 0
    } else {
        *offer_amount > 0 && *offer_amount <= crate::tokens::MAX_TOKEN_SUPPLY
    };
    let want_ok = if want_id.is_zero() {
        *want_amount > 0
    } else {
        *want_amount > 0 && *want_amount <= crate::tokens::MAX_TOKEN_SUPPLY
    };
    offer_ok && want_ok && *expiry_height > 0 && offer_id != want_id
}

/// Creation-time bounds. Decode only checks shape, because the creating height
/// is not in the bytes.
pub fn contract_create_ok(script: &Script, height: u64) -> bool {
    let height = height.min(u32::MAX as u64) as u32;
    let latest = height.saturating_add(MAX_CONTRACT_LIFE);
    match script {
        Script::Escrow {
            timeout_height,
            claim_height,
            ..
        } => {
            escrow_shape_ok(script)
                && *timeout_height > height
                && *claim_height <= latest
        }
        Script::Multi { .. } => multi_shape_ok(script),
        Script::Swap { expiry_height, .. } => {
            swap_shape_ok(script) && *expiry_height > height && *expiry_height <= latest
        }
        _ => true,
    }
}

pub fn encode_contract_witness(action: u8, auths: &[PartyAuth], out: &mut Vec<u8>) {
    put_u8(out, 3);
    put_u8(out, action);
    put_u8(out, auths.len() as u8);
    for auth in auths {
        put_u8(out, auth.role);
        put_u8(out, u8::from(auth.emergency));
        put_u8(out, auth.scheme as u8);
        canary_primitives::put_bytes(out, &auth.public);
        canary_primitives::put_bytes(out, &auth.signature);
    }
}

pub fn decode_contract_witness(input: &mut &[u8]) -> Result<Witness, Error> {
    let action = take_u8(input).map_err(|_| Error::Codec)?;
    let n = take_u8(input).map_err(|_| Error::Codec)? as usize;
    if n > MAX_MULTI_SIGNERS {
        return Err(Error::Codec);
    }
    let mut auths = Vec::with_capacity(n);
    let mut prev = None;
    for _ in 0..n {
        let role = take_u8(input).map_err(|_| Error::Codec)?;
        if prev.is_some_and(|seen| role <= seen) {
            return Err(Error::Codec);
        }
        prev = Some(role);
        let flag = take_u8(input).map_err(|_| Error::Codec)?;
        if flag > 1 {
            return Err(Error::Codec);
        }
        let scheme =
            SchemeId::from_u8(take_u8(input).map_err(|_| Error::Codec)?).ok_or(Error::Codec)?;
        let public = canary_primitives::take_bytes(input, MAX_WITNESS).map_err(|_| Error::Codec)?;
        let signature =
            canary_primitives::take_bytes(input, MAX_WITNESS).map_err(|_| Error::Codec)?;
        if public.is_empty() || signature.is_empty() {
            return Err(Error::Codec);
        }
        auths.push(PartyAuth {
            role,
            emergency: flag == 1,
            scheme,
            public,
            signature,
        });
    }
    Ok(Witness::Contract { action, auths })
}

pub fn contract_sigops(witness: &Witness) -> usize {
    match witness {
        Witness::Empty => 0,
        Witness::Contract { auths, .. } => auths.len(),
        _ => 1,
    }
}

pub fn party_auth_ok(
    party: &Party,
    auth: &PartyAuth,
    sighash: &Hash,
    canary: &CanaryState,
    params: &NetworkParams,
    ladder_on: bool,
    strict_sigs: bool,
) -> bool {
    let status = canary.status(params);
    match party {
        Party::PayToKey {
            scheme,
            pk_hash,
            backup_hash,
        } => {
            if auth.emergency {
                let allowed = status == CanaryStatus::Red
                    || canary.disabled[*scheme as u8 as usize]
                    || (ladder_on && canary.tripped[*scheme as u8 as usize]);
                allowed
                    && auth.scheme == SchemeId::SlhDsaShake128s
                    && !canary.tripped[SchemeId::SlhDsaShake128s as u8 as usize]
                    && canary_crypto::backup_hash(&auth.public) == *backup_hash
                    && sig_ok(
                        SchemeId::SlhDsaShake128s,
                        &auth.public,
                        &sighash.0,
                        &auth.signature,
                        strict_sigs,
                    )
            } else {
                auth.scheme == *scheme
                    && !canary.disabled[*scheme as u8 as usize]
                    && !canary.tripped[*scheme as u8 as usize]
                    && canary_crypto::pk_hash(*scheme, &auth.public) == *pk_hash
                    && sig_ok(
                        *scheme,
                        &auth.public,
                        &sighash.0,
                        &auth.signature,
                        strict_sigs,
                    )
            }
        }
        Party::Vault { pk_hash } => {
            !auth.emergency
                && auth.scheme == SchemeId::SlhDsaShake128s
                && !canary.tripped[SchemeId::SlhDsaShake128s as u8 as usize]
                && canary_crypto::pk_hash(SchemeId::SlhDsaShake128s, &auth.public) == *pk_hash
                && sig_ok(
                    SchemeId::SlhDsaShake128s,
                    &auth.public,
                    &sighash.0,
                    &auth.signature,
                    strict_sigs,
                )
        }
    }
}

/// Output `index` must pay `party`. Escrow and swap input `index` is settled
/// only by that output, so one payment cannot satisfy two contract inputs.
fn paid_at<'a>(
    tx: &'a Tx,
    index: usize,
    party: &Party,
) -> Result<(u64, Option<&'a TokenHold>), Error> {
    let out = tx.outputs.get(index).ok_or(Error::Tx)?;
    if out.script != party.payout_script() {
        return Err(Error::Tx);
    }
    Ok((out.value, tx.output_token(index)))
}

fn token_paid(hold: Option<&TokenHold>, id: Hash, amount: u64) -> bool {
    hold.is_some_and(|got| got.id == id && got.amount >= amount)
}

fn holds_match(entry_token: &Option<TokenHold>, offer_id: &Hash, offer_amount: u64, value: u64) -> bool {
    if offer_id.is_zero() {
        entry_token.is_none() && value == offer_amount
    } else {
        entry_token
            .as_ref()
            .is_some_and(|hold| hold.id == *offer_id && hold.amount == offer_amount)
    }
}

fn sig_ok(
    scheme: SchemeId,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
    strict: bool,
) -> bool {
    if strict {
        canary_crypto::verify_canonical(scheme, public, message, signature).is_ok()
    } else {
        canary_crypto::verify(scheme, public, message, signature).is_ok()
    }
}

/// Check one contract input. `index` is that input's position in `tx`.
/// `height` is the block that would include `tx`.
pub fn check_contract_input(
    tx: &Tx,
    index: usize,
    script: &Script,
    value: u64,
    token: &Option<TokenHold>,
    witness: &Witness,
    sighash: &Hash,
    height: u64,
    canary: &CanaryState,
    params: &NetworkParams,
    ladder_on: bool,
    strict_sigs: bool,
) -> Result<(), Error> {
    let Witness::Contract { action, auths } = witness else {
        return Err(Error::Witness);
    };
    let height32 = height.min(u32::MAX as u64) as u32;
    match script {
        Script::Escrow {
            buyer,
            seller,
            arbiter,
            timeout_height,
            claim_height,
        } => {
            let dest = match *action {
                ESCROW_RELEASE => seller,
                ESCROW_REFUND => buyer,
                ESCROW_CLAIM => seller,
                _ => return Err(Error::Witness),
            };
            if auths.iter().any(|auth| auth.role == 0 || auth.role > 3) {
                return Err(Error::Witness);
            }
            for auth in auths {
                let party = match auth.role {
                    1 => buyer,
                    2 => seller,
                    3 => arbiter,
                    _ => return Err(Error::Witness),
                };
                if !party_auth_ok(party, auth, sighash, canary, params, ladder_on, strict_sigs) {
                    return Err(Error::Witness);
                }
            }
            let buyer_ok = auths.iter().any(|auth| auth.role == 1);
            let seller_ok = auths.iter().any(|auth| auth.role == 2);
            let arbiter_ok = auths.iter().any(|auth| auth.role == 3);
            let allowed = match *action {
                ESCROW_RELEASE => (buyer_ok && seller_ok) || arbiter_ok,
                ESCROW_REFUND => {
                    (buyer_ok && seller_ok) || arbiter_ok || (buyer_ok && height32 >= *timeout_height)
                }
                ESCROW_CLAIM => seller_ok && height32 >= *claim_height,
                _ => false,
            };
            if !allowed {
                return Err(Error::Witness);
            }
            let (feathers, got) = paid_at(tx, index, dest)?;
            if feathers < value {
                return Err(Error::Tx);
            }
            if let Some(hold) = token {
                if !token_paid(got, hold.id, hold.amount) {
                    return Err(Error::Tx);
                }
            }
            Ok(())
        }
        Script::Multi { threshold, signers } => {
            if *action != MULTI_SPEND || auths.len() < *threshold as usize {
                return Err(Error::Witness);
            }
            for auth in auths {
                let Some(party) = signers.get(auth.role as usize) else {
                    return Err(Error::Witness);
                };
                if !party_auth_ok(party, auth, sighash, canary, params, ladder_on, strict_sigs) {
                    return Err(Error::Witness);
                }
            }
            Ok(())
        }
        Script::Swap {
            maker,
            offer_id,
            offer_amount,
            want_id,
            want_amount,
            expiry_height,
        } => {
            if !holds_match(token, offer_id, *offer_amount, value) {
                return Err(Error::Tx);
            }
            match *action {
                SWAP_FILL => {
                    if height32 >= *expiry_height || !auths.is_empty() {
                        return Err(Error::Witness);
                    }
                    if !matches!(tx.token_op, TokenOp::Transfer) {
                        return Err(Error::Tx);
                    }
                    let (feathers, got) = paid_at(tx, index, maker)?;
                    if want_id.is_zero() {
                        if feathers < *want_amount {
                            return Err(Error::Tx);
                        }
                    } else if !token_paid(got, *want_id, *want_amount) {
                        return Err(Error::Tx);
                    }
                    Ok(())
                }
                SWAP_CANCEL => {
                    if auths.len() != 1 || auths[0].role != 1 {
                        return Err(Error::Witness);
                    }
                    if !party_auth_ok(maker, &auths[0], sighash, canary, params, ladder_on, strict_sigs) {
                        return Err(Error::Witness);
                    }
                    let (feathers, got) = paid_at(tx, index, maker)?;
                    if feathers < value {
                        return Err(Error::Tx);
                    }
                    if !offer_id.is_zero() && !token_paid(got, *offer_id, *offer_amount) {
                        return Err(Error::Tx);
                    }
                    Ok(())
                }
                _ => Err(Error::Witness),
            }
        }
        _ => Err(Error::Witness),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn party(byte: u8) -> Party {
        Party::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: Hash([byte; 32]),
            backup_hash: Hash([byte.wrapping_add(1); 32]),
        }
    }

    #[test]
    fn duplicate_multisig_parties_are_rejected() {
        let script = Script::Multi {
            threshold: 2,
            signers: vec![party(1), party(1)],
        };
        let mut raw = Vec::new();
        assert!(encode_contract_tail(&script, &mut raw));
        let mut input = raw.as_slice();
        let tag = take_u8(&mut input).unwrap();
        assert!(decode_contract(tag, &mut input).is_err());
    }

    #[test]
    fn unsorted_multisig_parties_are_rejected() {
        let mut signers = vec![party(2), party(1)];
        signers.sort_by_key(|party| party.key());
        signers.reverse();
        let script = Script::Multi {
            threshold: 1,
            signers,
        };
        let mut raw = Vec::new();
        encode_contract_tail(&script, &mut raw);
        let mut input = raw.as_slice();
        let tag = take_u8(&mut input).unwrap();
        assert!(decode_contract(tag, &mut input).is_err());
    }
}

//! Air-gapped signing. No commercial hardware wallet signs Canary
//! transactions. This module keeps the seed on an offline signer: the online
//! side builds a request from decoded bytes, the signer reviews those bytes,
//! and the online side verifies the returned signatures before broadcast.
//!
//! Private keys never enter the request or the signed response.

use crate::{
    default_action, roles_for, Known, Wallet, WalletError, HD_CHANGE,
};
use canary_consensus::{
    contract_script_ok, party_auth_ok, script_address, sighash, Chain, Script, TokenHold, TokenOp,
    Tx, UtxoEntry, Witness, ESCROW_CLAIM, ESCROW_REFUND, ESCROW_RELEASE, MULTI_SPEND, SWAP_CANCEL,
    SWAP_FILL,
};
use canary_crypto::{backup_hash, pk_hash, sign};
use canary_primitives::SchemeId;
use canary_primitives::{put_u32, put_u64, put_u8, Hash};
use serde::{Deserialize, Serialize};

/// Spare change scripts written into a watch file. The online wallet cannot
/// derive new addresses, because Canary derivation needs the seed.
pub const SPARE_CHANGE: u32 = 4;

const MAGIC: &[u8] = b"canary-offline-v1";

/// One prevout the signature hash commits to.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Prevout {
    pub txid: String,
    pub vout: u32,
    pub value: u64,
    pub script: String,
    #[serde(default)]
    pub token_id: Option<String>,
    #[serde(default)]
    pub token_amount: Option<u64>,
}

/// Unsigned transaction plus the prevouts needed to review and sign it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SigningRequest {
    pub version: u32,
    pub genesis: String,
    pub hrp: String,
    pub height: u64,
    pub unsigned_tx: String,
    pub prevouts: Vec<Prevout>,
    pub disabled: [bool; 4],
    pub tripped: [bool; 4],
    pub canary: String,
    pub fingerprint: String,
    /// Review text computed from the bytes. The signer recomputes it and
    /// refuses the request if this copy disagrees.
    pub review: Vec<String>,
}

/// What the user is being asked to authorize, derived only from the request bytes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Review {
    pub fingerprint: String,
    pub lines: Vec<String>,
    pub fee_feathers: u64,
}

#[derive(Serialize, Deserialize)]
struct WatchFile {
    version: u32,
    hrp: String,
    seed_tag: String,
    next_receive: u32,
    next_change: u32,
    known: Vec<Known>,
}

#[derive(Serialize, Deserialize)]
pub struct SignedResponse {
    pub fingerprint: String,
    pub signed_tx: String,
}

impl Wallet {
    /// Public scripts and spare change addresses. The file contains no seed,
    /// phrase, or private key.
    pub fn export_watch(&mut self) -> Result<String, WalletError> {
        if self.watch_only {
            return Err(WalletError::Message(
                "export the watch file from the offline wallet that holds the seed".into(),
            ));
        }
        if !self.is_unlocked() {
            return Err(WalletError::Locked);
        }
        let schemes = self.watch_schemes();
        for scheme in schemes {
            let start = self.meta.next_change;
            for offset in 0..SPARE_CHANGE {
                let index = start.saturating_add(offset);
                if self.meta.known.iter().any(|known| {
                    known.kind == "change" && known.index == index && known.scheme == scheme as u8
                }) {
                    continue;
                }
                let known = self.known_hd(scheme, HD_CHANGE, index, "change")?;
                self.meta.known.push(known);
            }
        }
        let file = WatchFile {
            version: 1,
            hrp: self.meta.hrp.clone(),
            seed_tag: self.meta.seed_tag.clone(),
            next_receive: self.meta.next_receive,
            next_change: self.meta.next_change,
            known: self.meta.known.clone(),
        };
        serde_json::to_string_pretty(&file).map_err(|e| WalletError::Message(e.to_string()))
    }

    /// Load a watch file. The result cannot unlock or sign.
    pub fn from_watch(text: &str) -> Result<Self, WalletError> {
        let file: WatchFile =
            serde_json::from_str(text).map_err(|e| WalletError::Message(e.to_string()))?;
        if file.version != 1 {
            return Err(WalletError::Message("unsupported watch file".into()));
        }
        if file.known.is_empty() {
            return Err(WalletError::Message("watch file has no addresses".into()));
        }
        let mut meta = crate::Meta::default();
        meta.hrp = file.hrp;
        meta.seed_tag = file.seed_tag;
        meta.next_receive = file.next_receive;
        meta.next_change = file.next_change;
        meta.known = file.known;
        meta.scanned = true;
        Ok(Self {
            meta,
            opened: None,
            blob: canary_crypto::EncryptedBlob {
                kdf: canary_crypto::KdfParams::fast_for_tests(),
                salt: [0u8; 16],
                nonce: [0u8; 24],
                ciphertext: Vec::new(),
            },
            watch_only: true,
            defer_sign: false,
        })
    }

    pub fn save_watch(&self, path: &std::path::Path) -> Result<(), WalletError> {
        if !self.watch_only {
            return Err(WalletError::Message("not a watch-only wallet".into()));
        }
        let file = WatchFile {
            version: 1,
            hrp: self.meta.hrp.clone(),
            seed_tag: self.meta.seed_tag.clone(),
            next_receive: self.meta.next_receive,
            next_change: self.meta.next_change,
            known: self.meta.known.clone(),
        };
        let text =
            serde_json::to_string_pretty(&file).map_err(|e| WalletError::Message(e.to_string()))?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| WalletError::Message(e.to_string()))?;
            }
        }
        std::fs::write(path, text).map_err(|e| WalletError::Message(e.to_string()))
    }

    fn watch_schemes(&self) -> Vec<SchemeId> {
        let mut schemes = Vec::new();
        for known in &self.meta.known {
            if let Some(scheme) = SchemeId::from_u8(known.scheme) {
                if !schemes.contains(&scheme) {
                    schemes.push(scheme);
                }
            }
        }
        if schemes.is_empty() {
            schemes.push(SchemeId::Falcon512);
        }
        schemes
    }

    /// Build an unsigned transaction and the request an offline signer reviews.
    pub fn prepare<F>(&mut self, chain: &Chain, build: F) -> Result<SigningRequest, WalletError>
    where
        F: FnOnce(&mut Self) -> Result<Tx, WalletError>,
    {
        self.defer_sign = true;
        let built = build(self);
        self.defer_sign = false;
        let tx = built?;
        request_from_tx(chain, &self.meta.hrp, &tx)
    }

    /// Sign a request after the caller confirms the recomputed fingerprint.
    /// The returned transaction contains signatures only. Keys stay in this wallet.
    pub fn sign_offline(
        &mut self,
        request: &SigningRequest,
        expected_genesis: &Hash,
        confirm: &str,
    ) -> Result<SignedResponse, WalletError> {
        if self.watch_only || !self.is_unlocked() {
            return Err(if self.watch_only {
                WalletError::Message("a watch-only wallet cannot sign".into())
            } else {
                WalletError::Locked
            });
        }
        let review = review_request(request)?;
        if confirm.trim() != review.fingerprint {
            return Err(WalletError::Message(
                "confirmation does not match the request fingerprint".into(),
            ));
        }
        let genesis = parse_hash(&request.genesis)?;
        if genesis != *expected_genesis {
            return Err(WalletError::Message(
                "this request is for a different network".into(),
            ));
        }
        let mut tx = decode_unsigned(&request.unsigned_tx)?;
        let prevouts = decode_prevouts(request, &tx)?;
        for (index, entry) in prevouts.iter().enumerate() {
            let msg = sighash(&genesis, &tx, index, entry.value, &entry.script);
            if contract_script_ok(&entry.script) {
                let action = match &tx.inputs[index].witness {
                    Witness::Contract { action, .. } => *action,
                    Witness::Empty => default_action(&entry.script),
                    _ => {
                        return Err(WalletError::Message(
                            "contract input already carries a non-contract witness".into(),
                        ))
                    }
                };
                if matches!(entry.script, Script::Swap { .. }) && action == SWAP_FILL {
                    tx.inputs[index].witness = Witness::Contract {
                        action,
                        auths: Vec::new(),
                    };
                    continue;
                }
                let mut auths = Vec::new();
                for (role, party) in roles_for(&entry.script, action) {
                    let Some(known) = self.known_for_party(&party) else {
                        continue;
                    };
                    auths.push(self.sign_party_offline(request, &known, &party, role, &msg)?);
                }
                auths.sort_by_key(|auth| auth.role);
                tx.inputs[index].witness = Witness::Contract { action, auths };
                continue;
            }
            let known = self.known_for_script(&entry.script).ok_or_else(|| {
                WalletError::Message("this request spends an input this wallet does not own".into())
            })?;
            tx.inputs[index].witness = self.sign_plain_offline(request, &known, &msg)?;
        }
        // Refuse to return a signature the local verifier would reject.
        verify_returned_signatures(request, &tx, None)?;
        Ok(SignedResponse {
            fingerprint: review.fingerprint,
            signed_tx: hex::encode(tx.encode()),
        })
    }
}

/// Parse a request and reject a fingerprint or review that does not match the bytes.
pub fn request_from_json(text: &str) -> Result<SigningRequest, WalletError> {
    let request: SigningRequest =
        serde_json::from_str(text).map_err(|e| WalletError::Message(e.to_string()))?;
    let review = review_request(&request)?;
    if request.fingerprint != review.fingerprint || request.review != review.lines {
        return Err(WalletError::Message(
            "request review does not match the transaction bytes".into(),
        ));
    }
    Ok(request)
}

pub fn review_request(request: &SigningRequest) -> Result<Review, WalletError> {
    if request.version != 1 {
        return Err(WalletError::Message("unsupported signing request".into()));
    }
    let genesis = parse_hash(&request.genesis)?;
    let tx = decode_unsigned_or_contract(&request.unsigned_tx)?;
    let prevouts = decode_prevouts(request, &tx)?;
    let fingerprint = fingerprint(request, &tx, &prevouts)?;
    let mut lines = Vec::new();
    lines.push(format!("fingerprint {fingerprint}"));
    lines.push(format!("genesis {}", request.genesis));
    lines.push(format!("height {}", request.height));
    lines.push(format!("canary {}", request.canary));
    match &tx.token_op {
        TokenOp::Transfer => {}
        TokenOp::Issue {
            name,
            ticker,
            supply,
        } => lines.push(format!("issue token {ticker} {name} supply {supply}")),
        TokenOp::Burn { id, amount } => {
            lines.push(format!("burn {amount} of token {}", hex::encode(id.0)))
        }
    }
    let mut input_sum = 0u64;
    for (index, entry) in prevouts.iter().enumerate() {
        input_sum = input_sum
            .checked_add(entry.value)
            .ok_or_else(|| WalletError::Message("input sum overflow".into()))?;
        lines.push(format!(
            "input {index}: {} feathers from {}",
            entry.value,
            describe_script(&request.hrp, &entry.script)
        ));
        if let Some(hold) = &entry.token {
            lines.push(format!(
                "input {index} token {} amount {}",
                hex::encode(hold.id.0),
                hold.amount
            ));
        }
        if contract_script_ok(&entry.script) {
            let action = match &tx.inputs[index].witness {
                Witness::Contract { action, .. } => *action,
                _ => default_action(&entry.script),
            };
            lines.push(format!(
                "input {index} contract action {}",
                action_name(&entry.script, action)
            ));
        }
        let _ = sighash(&genesis, &witness_free(&tx), index, entry.value, &entry.script);
    }
    let mut output_sum = 0u64;
    for (index, output) in tx.outputs.iter().enumerate() {
        output_sum = output_sum
            .checked_add(output.value)
            .ok_or_else(|| WalletError::Message("output sum overflow".into()))?;
        lines.push(format!(
            "output {index}: {} feathers to {}",
            output.value,
            describe_script(&request.hrp, &output.script)
        ));
        if let Some(hold) = tx.output_token(index) {
            lines.push(format!(
                "output {index} token {} amount {}",
                hex::encode(hold.id.0),
                hold.amount
            ));
        }
    }
    let fee = input_sum
        .checked_sub(output_sum)
        .ok_or_else(|| WalletError::Message("outputs exceed inputs".into()))?;
    lines.push(format!("fee {fee} feathers"));
    Ok(Review {
        fingerprint,
        lines,
        fee_feathers: fee,
    })
}

/// Check the signed transaction against the request and the current chain.
/// `Ok(true)` means every input verifies and the transaction may be broadcast.
/// `Ok(false)` means the signatures that are present are valid, but a contract
/// still needs another signer. A tampered body, a spent input, a wrong network,
/// or a bad signature is an error.
pub fn verify_signed(
    chain: &Chain,
    request: &SigningRequest,
    signed_hex: &str,
) -> Result<(Tx, bool), WalletError> {
    let review = review_request(request)?;
    if request.fingerprint != review.fingerprint {
        return Err(WalletError::Message("fingerprint mismatch".into()));
    }
    if parse_hash(&request.genesis)? != chain.genesis() {
        return Err(WalletError::Message(
            "signed request is for a different network".into(),
        ));
    }
    let bytes = hex::decode(signed_hex.trim()).map_err(|e| WalletError::Message(e.to_string()))?;
    let tx = Tx::decode(&bytes).map_err(|_| WalletError::Message("bad signed transaction".into()))?;
    let unsigned = decode_unsigned_or_contract(&request.unsigned_tx)?;
    if body_bytes(&tx) != body_bytes(&unsigned) {
        return Err(WalletError::Message(
            "signed transaction body does not match the request".into(),
        ));
    }
    let prevouts = decode_prevouts(request, &unsigned)?;
    for (input, prev) in tx.inputs.iter().zip(prevouts.iter()) {
        let live = chain.utxo(&input.prev).ok_or_else(|| {
            WalletError::Message("an input is no longer unspent; the request cannot be replayed".into())
        })?;
        if live.value != prev.value || live.script != prev.script || live.token != prev.token {
            return Err(WalletError::Message(
                "chain prevout does not match the request".into(),
            ));
        }
    }
    let complete = verify_returned_signatures(request, &tx, Some(chain))?;
    Ok((tx, complete))
}

fn verify_returned_signatures(
    request: &SigningRequest,
    tx: &Tx,
    chain: Option<&Chain>,
) -> Result<bool, WalletError> {
    let genesis = parse_hash(&request.genesis)?;
    let prevouts = decode_prevouts(request, tx)?;
    let mut complete = true;
    for (index, entry) in prevouts.iter().enumerate() {
        let msg = sighash(&genesis, tx, index, entry.value, &entry.script);
        let witness = &tx.inputs[index].witness;
        if contract_script_ok(&entry.script) {
            let Witness::Contract { auths, .. } = witness else {
                return Err(WalletError::Message("contract input is unsigned".into()));
            };
            if auths.is_empty() && !matches!(entry.script, Script::Swap { .. }) {
                complete = false;
            }
            let canary = chain.map(|chain| chain.canary().clone());
            let params = chain.map(|chain| chain.params().clone());
            for auth in auths {
                let party = party_for_role(&entry.script, auth.role).ok_or_else(|| {
                    WalletError::Message("contract signature names an unknown role".into())
                })?;
                let ok = match (&canary, &params) {
                    (Some(canary), Some(params)) => {
                        party_auth_ok(
                            &party,
                            auth,
                            &msg,
                            canary,
                            params,
                            chain.map(|chain| chain.ladder_active()).unwrap_or(false),
                            chain
                                .map(|chain| chain.upgrade_rules_active())
                                .unwrap_or(false),
                        )
                    }
                    _ => party_sig_matches(
                        &party,
                        auth,
                        &msg,
                        chain
                            .map(|chain| chain.upgrade_rules_active())
                            .unwrap_or(false),
                    ),
                };
                if !ok {
                    return Err(WalletError::Message(
                        "contract signature failed verification".into(),
                    ));
                }
            }
            if let Some(chain) = chain {
                let height = chain.height().saturating_add(1);
                if chain
                    .check_input(tx, entry, witness, &msg, height, index)
                    .is_err()
                {
                    complete = false;
                }
            }
            continue;
        }
        if matches!(witness, Witness::Empty) {
            return Err(WalletError::Message("input is unsigned".into()));
        }
        let strict = chain
            .map(|chain| chain.upgrade_rules_active())
            .unwrap_or(false);
        if !plain_sig_ok(&entry.script, witness, &msg, strict) {
            return Err(WalletError::Message("signature failed verification".into()));
        }
        if let Some(chain) = chain {
            let height = chain.height().saturating_add(1);
            chain
                .check_input(tx, entry, witness, &msg, height, index)
                .map_err(|_| WalletError::Message("signature failed verification".into()))?;
        }
    }
    Ok(complete)
}

fn request_from_tx(chain: &Chain, hrp: &str, tx: &Tx) -> Result<SigningRequest, WalletError> {
    let mut prevouts = Vec::new();
    for input in &tx.inputs {
        let entry = chain.utxo(&input.prev).ok_or_else(|| {
            WalletError::Message("input is not unspent".into())
        })?;
        prevouts.push(Prevout {
            txid: hex::encode(input.prev.txid.0),
            vout: input.prev.vout,
            value: entry.value,
            script: hex::encode(entry.script.encode()),
            token_id: entry.token.as_ref().map(|hold| hex::encode(hold.id.0)),
            token_amount: entry.token.as_ref().map(|hold| hold.amount),
        });
    }
    let canary = chain.canary();
    let mut request = SigningRequest {
        version: 1,
        genesis: hex::encode(chain.genesis().0),
        hrp: hrp.to_string(),
        height: chain.height(),
        unsigned_tx: hex::encode(tx.encode()),
        prevouts,
        disabled: canary.disabled,
        tripped: canary.tripped,
        canary: format!("{:?}", canary.status(chain.params())).to_lowercase(),
        fingerprint: String::new(),
        review: Vec::new(),
    };
    let review = review_request(&request)?;
    request.fingerprint = review.fingerprint;
    request.review = review.lines;
    Ok(request)
}

fn fingerprint(request: &SigningRequest, tx: &Tx, prevouts: &[UtxoEntry]) -> Result<String, WalletError> {
    let mut raw = Vec::new();
    raw.extend_from_slice(MAGIC);
    raw.extend_from_slice(&parse_hash(&request.genesis)?.0);
    raw.extend_from_slice(request.hrp.as_bytes());
    put_u64(&mut raw, request.height);
    for flag in request.disabled {
        put_u8(&mut raw, u8::from(flag));
    }
    for flag in request.tripped {
        put_u8(&mut raw, u8::from(flag));
    }
    raw.extend_from_slice(request.canary.as_bytes());
    let body = body_bytes(tx);
    put_u32(&mut raw, body.len() as u32);
    raw.extend_from_slice(&body);
    put_u32(&mut raw, prevouts.len() as u32);
    for (input, entry) in tx.inputs.iter().zip(prevouts.iter()) {
        raw.extend_from_slice(&input.prev.txid.0);
        put_u32(&mut raw, input.prev.vout);
        put_u64(&mut raw, entry.value);
        raw.extend_from_slice(&entry.script.encode());
        match &entry.token {
            Some(hold) => {
                put_u8(&mut raw, 1);
                raw.extend_from_slice(&hold.id.0);
                put_u64(&mut raw, hold.amount);
            }
            None => put_u8(&mut raw, 0),
        }
    }
    Ok(hex::encode(Hash::sha3(b"canary-offline-fp-v1", &[&raw]).0))
}

fn decode_unsigned(hex_tx: &str) -> Result<Tx, WalletError> {
    let tx = decode_unsigned_or_contract(hex_tx)?;
    for input in &tx.inputs {
        match &input.witness {
            Witness::Empty => {}
            Witness::Contract { auths, .. } if auths.is_empty() => {}
            _ => {
                return Err(WalletError::Message(
                    "signing request must not already contain signatures".into(),
                ))
            }
        }
    }
    Ok(tx)
}

fn decode_unsigned_or_contract(hex_tx: &str) -> Result<Tx, WalletError> {
    let bytes = hex::decode(hex_tx.trim()).map_err(|e| WalletError::Message(e.to_string()))?;
    Tx::decode(&bytes).map_err(|_| WalletError::Message("bad unsigned transaction".into()))
}

fn decode_prevouts(request: &SigningRequest, tx: &Tx) -> Result<Vec<UtxoEntry>, WalletError> {
    if request.prevouts.len() != tx.inputs.len() {
        return Err(WalletError::Message(
            "prevout count does not match the transaction".into(),
        ));
    }
    let mut out = Vec::new();
    for (input, prev) in tx.inputs.iter().zip(request.prevouts.iter()) {
        if prev.txid != hex::encode(input.prev.txid.0) || prev.vout != input.prev.vout {
            return Err(WalletError::Message(
                "prevout does not match the input being signed".into(),
            ));
        }
        let script = Script::decode(&hex::decode(&prev.script).map_err(|e| WalletError::Message(e.to_string()))?)
            .map_err(|_| WalletError::Message("bad prevout script".into()))?;
        let token = match (&prev.token_id, prev.token_amount) {
            (Some(id), Some(amount)) => Some(TokenHold {
                id: parse_hash(id)?,
                amount,
            }),
            (None, None) => None,
            _ => {
                return Err(WalletError::Message(
                    "token prevout is missing its id or amount".into(),
                ))
            }
        };
        out.push(UtxoEntry {
            value: prev.value,
            script,
            height: 0,
            coinbase: false,
            token,
        });
    }
    Ok(out)
}

fn body_bytes(tx: &Tx) -> Vec<u8> {
    witness_free(tx).encode()
}

fn witness_free(tx: &Tx) -> Tx {
    let mut bare = tx.clone();
    for input in &mut bare.inputs {
        if let Witness::Contract { action, .. } = input.witness {
            input.witness = Witness::Contract {
                action,
                auths: Vec::new(),
            };
        } else {
            input.witness = Witness::Empty;
        }
    }
    bare
}

fn describe_script(hrp: &str, script: &Script) -> String {
    if let Some(address) = script_address(hrp, script) {
        return address;
    }
    match script {
        Script::Escrow {
            buyer,
            seller,
            arbiter,
            timeout_height,
            claim_height,
        } => format!(
            "escrow buyer {} seller {} arbiter {} timeout {timeout_height} claim {claim_height}",
            describe_script(hrp, &buyer.payout_script()),
            describe_script(hrp, &seller.payout_script()),
            describe_script(hrp, &arbiter.payout_script())
        ),
        Script::Multi { threshold, signers } => {
            let list = signers
                .iter()
                .map(|party| describe_script(hrp, &party.payout_script()))
                .collect::<Vec<_>>()
                .join(", ");
            format!("multisig {threshold} of {} [{list}]", signers.len())
        }
        Script::Swap {
            maker,
            offer_id,
            offer_amount,
            want_id,
            want_amount,
            expiry_height,
        } => format!(
            "swap maker {} offer {} {} for {} {} expiry {expiry_height}",
            describe_script(hrp, &maker.payout_script()),
            offer_amount,
            asset_name(offer_id),
            want_amount,
            asset_name(want_id)
        ),
        other => format!("script {}", hex::encode(other.encode())),
    }
}

fn asset_name(id: &Hash) -> String {
    if id.is_zero() {
        "CANARY".into()
    } else {
        format!("token {}", hex::encode(id.0))
    }
}

fn action_name(script: &Script, action: u8) -> &'static str {
    match (script, action) {
        (Script::Escrow { .. }, ESCROW_RELEASE) => "release",
        (Script::Escrow { .. }, ESCROW_REFUND) => "refund",
        (Script::Escrow { .. }, ESCROW_CLAIM) => "claim",
        (Script::Multi { .. }, MULTI_SPEND) => "spend",
        (Script::Swap { .. }, SWAP_FILL) => "fill",
        (Script::Swap { .. }, SWAP_CANCEL) => "cancel",
        _ => "unknown",
    }
}

fn party_for_role(script: &Script, role: u8) -> Option<canary_consensus::Party> {
    match script {
        Script::Escrow {
            buyer,
            seller,
            arbiter,
            ..
        } => match role {
            1 => Some(buyer.clone()),
            2 => Some(seller.clone()),
            3 => Some(arbiter.clone()),
            _ => None,
        },
        Script::Multi { signers, .. } => signers.get(role as usize).cloned(),
        Script::Swap { maker, .. } if role == 1 => Some(maker.clone()),
        _ => None,
    }
}

fn plain_sig_ok(script: &Script, witness: &Witness, msg: &Hash, strict: bool) -> bool {
    match (script, witness) {
        (
            Script::PayToKey {
                scheme,
                pk_hash: expect,
                ..
            },
            Witness::Standard {
                scheme: got,
                public,
                signature,
            },
        ) => {
            got == scheme
                && pk_hash(*scheme, public) == *expect
                && sig_bytes_ok(*scheme, public, &msg.0, signature, strict)
        }
        (
            Script::PayToKey { backup_hash: expect, .. },
            Witness::Emergency { public, signature },
        ) => {
            backup_hash(public) == *expect
                && sig_bytes_ok(
                    SchemeId::SlhDsaShake128s,
                    public,
                    &msg.0,
                    signature,
                    strict,
                )
        }
        (
            Script::Vault { pk_hash: expect },
            Witness::Standard {
                scheme,
                public,
                signature,
            },
        ) => {
            *scheme == SchemeId::SlhDsaShake128s
                && pk_hash(SchemeId::SlhDsaShake128s, public) == *expect
                && sig_bytes_ok(*scheme, public, &msg.0, signature, strict)
        }
        _ => false,
    }
}

fn sig_bytes_ok(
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

fn party_sig_matches(
    party: &canary_consensus::Party,
    auth: &canary_consensus::PartyAuth,
    msg: &Hash,
    strict: bool,
) -> bool {
    match party {
        canary_consensus::Party::PayToKey {
            scheme,
            pk_hash: expect,
            backup_hash: backup,
        } => {
            if auth.emergency {
                auth.scheme == SchemeId::SlhDsaShake128s
                    && backup_hash(&auth.public) == *backup
                    && sig_bytes_ok(
                        SchemeId::SlhDsaShake128s,
                        &auth.public,
                        &msg.0,
                        &auth.signature,
                        strict,
                    )
            } else {
                auth.scheme == *scheme
                    && pk_hash(*scheme, &auth.public) == *expect
                    && sig_bytes_ok(*scheme, &auth.public, &msg.0, &auth.signature, strict)
            }
        }
        canary_consensus::Party::Vault { pk_hash: expect } => {
            !auth.emergency
                && auth.scheme == SchemeId::SlhDsaShake128s
                && pk_hash(SchemeId::SlhDsaShake128s, &auth.public) == *expect
                && sig_bytes_ok(
                    SchemeId::SlhDsaShake128s,
                    &auth.public,
                    &msg.0,
                    &auth.signature,
                    strict,
                )
        }
    }
}

fn parse_hash(text: &str) -> Result<Hash, WalletError> {
    let bytes = hex::decode(text.trim()).map_err(|e| WalletError::Message(e.to_string()))?;
    let raw: [u8; 32] = bytes
        .try_into()
        .map_err(|_| WalletError::Message("bad hash".into()))?;
    Ok(Hash(raw))
}

impl Wallet {
    fn sign_plain_offline(
        &mut self,
        request: &SigningRequest,
        known: &Known,
        msg: &Hash,
    ) -> Result<Witness, WalletError> {
        let scheme =
            SchemeId::from_u8(known.scheme).ok_or_else(|| WalletError::Message("scheme".into()))?;
        let emergency = request.disabled[scheme as usize] || request.tripped[scheme as usize];
        if emergency {
            let backup = self.keypair(SchemeId::SlhDsaShake128s, known.index, known.hd_chain)?;
            let sig = sign(SchemeId::SlhDsaShake128s, &backup.secret, &msg.0)
                .map_err(|e| WalletError::Message(e.to_string()))?;
            Ok(Witness::Emergency {
                public: backup.public.clone(),
                signature: sig,
            })
        } else {
            let key = self.keypair(scheme, known.index, known.hd_chain)?;
            let sig = sign(scheme, &key.secret, &msg.0)
                .map_err(|e| WalletError::Message(e.to_string()))?;
            Ok(Witness::Standard {
                scheme,
                public: key.public.clone(),
                signature: sig,
            })
        }
    }

    fn sign_party_offline(
        &mut self,
        request: &SigningRequest,
        known: &Known,
        party: &canary_consensus::Party,
        role: u8,
        msg: &Hash,
    ) -> Result<canary_consensus::PartyAuth, WalletError> {
        let witness = match party {
            canary_consensus::Party::Vault { .. } => {
                let key = self.keypair(SchemeId::SlhDsaShake128s, known.index, known.hd_chain)?;
                let sig = sign(SchemeId::SlhDsaShake128s, &key.secret, &msg.0)
                    .map_err(|e| WalletError::Message(e.to_string()))?;
                Witness::Standard {
                    scheme: SchemeId::SlhDsaShake128s,
                    public: key.public.clone(),
                    signature: sig,
                }
            }
            canary_consensus::Party::PayToKey { scheme, .. } => {
                let mut fake = request.clone();
                // Reuse the plain path, then copy the signature into the contract auth.
                let _ = &mut fake;
                self.sign_plain_offline(
                    request,
                    &Known {
                        scheme: *scheme as u8,
                        ..known.clone()
                    },
                    msg,
                )?
            }
        };
        match witness {
            Witness::Standard {
                scheme,
                public,
                signature,
            } => Ok(canary_consensus::PartyAuth {
                role,
                emergency: false,
                scheme,
                public,
                signature,
            }),
            Witness::Emergency { public, signature } => Ok(canary_consensus::PartyAuth {
                role,
                emergency: true,
                scheme: SchemeId::SlhDsaShake128s,
                public,
                signature,
            }),
            _ => Err(WalletError::Message("contract signature".into())),
        }
    }
}

//! First-seen mempool.
//!
//! A transaction is relayed when its fee, in feathers, is at least
//! `relay_fee_feathers_per_byte` times the canonical encoding length.
//! Consensus itself has no minimum fee. Two transactions that spend the same
//! output cannot both sit in the pool: the first one stays.
//!
//! A transaction may spend an output created by another mempool transaction.
//! That parent must already be in the pool. Ancestor chains are capped at
//! 25 transactions. The pool itself stops at 4,096 transactions or 8 MB.

use canary_consensus::{
    is_coinbase, sighash, Chain, OutPoint, Script, Tx, UtxoEntry, Witness, MAX_TX_BYTES,
};
use canary_primitives::{fee_feathers, Hash};
use std::collections::{HashMap, HashSet};

const MAX_TXS: usize = 4_096;
const MAX_BYTES: usize = 8_000_000;
const MAX_ANCESTORS: usize = 25;

#[derive(Debug, PartialEq, Eq)]
pub enum MempoolError {
    Coinbase,
    Fee,
    Conflict,
    MissingInput,
    Consensus,
    Full,
    Ancestors,
    /// Encoded size over `MAX_TX_BYTES`. Peers cannot decode it, so it can
    /// neither relay nor go into a block.
    TooLarge,
}

#[derive(Clone)]
pub struct Mempool {
    txs: HashMap<Hash, Tx>,
    spent: HashMap<OutPoint, Hash>,
    bytes: usize,
}

impl Mempool {
    pub fn new() -> Self {
        Self {
            txs: HashMap::new(),
            spent: HashMap::new(),
            bytes: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.txs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }

    pub fn get(&self, txid: &Hash) -> Option<&Tx> {
        self.txs.get(txid)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Tx> {
        self.txs.values()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Fee of `tx` in feathers. Inputs may come from the chain or this pool.
    pub fn fee(&self, chain: &Chain, tx: &Tx) -> Result<u64, MempoolError> {
        let mut input_sum = 0u64;
        let mut output_sum = 0u64;
        for input in &tx.inputs {
            let entry = self.output(chain, &input.prev)?;
            input_sum = input_sum
                .checked_add(entry.value)
                .ok_or(MempoolError::Consensus)?;
        }
        for output in &tx.outputs {
            output_sum = output_sum
                .checked_add(output.value)
                .ok_or(MempoolError::Consensus)?;
        }
        input_sum
            .checked_sub(output_sum)
            .ok_or(MempoolError::Consensus)
    }

    pub fn insert(&mut self, chain: &Chain, tx: Tx) -> Result<Hash, MempoolError> {
        if is_coinbase(&tx) || tx.extra != 0 || (tx.version != 1 && tx.version != 2) {
            return Err(MempoolError::Coinbase);
        }
        if tx.version == 2 && !chain.tokens_active() {
            return Err(MempoolError::Consensus);
        }
        if !chain.contracts_active()
            && tx.outputs.iter().any(|out| canary_consensus::contract_script_ok(&out.script))
        {
            return Err(MempoolError::Consensus);
        }
        let txid = tx.txid();
        if self.txs.contains_key(&txid) {
            return Ok(txid);
        }
        let size = tx.encode().len();
        if size > MAX_TX_BYTES {
            return Err(MempoolError::TooLarge);
        }
        if self.txs.len() >= MAX_TXS || self.bytes.saturating_add(size) > MAX_BYTES {
            return Err(MempoolError::Full);
        }
        for input in &tx.inputs {
            if self.spent.contains_key(&input.prev) {
                return Err(MempoolError::Conflict);
            }
            if self.output(chain, &input.prev).is_err() {
                return Err(MempoolError::MissingInput);
            }
        }
        if self.ancestor_count(&tx) > MAX_ANCESTORS {
            return Err(MempoolError::Ancestors);
        }
        let size = size as u64;
        let rate = chain.params().relay_fee_feathers_per_byte;
        let need = fee_feathers(size, rate).ok_or(MempoolError::Fee)?;
        let fee = self.fee(chain, &tx)?;
        if fee < need {
            return Err(MempoolError::Fee);
        }
        // Signature and locktime checks go through the same rules as a block
        // by asking the chain to simulate via a throwaway mine only when the
        // caller submits through the node. Here we re-check the witness
        // against the current UTXO so a bad signature never enters the pool.
        if !witnesses_ok(self, chain, &tx) {
            return Err(MempoolError::Consensus);
        }
        let mut resolved = Vec::with_capacity(tx.inputs.len());
        for input in &tx.inputs {
            resolved.push(self.output(chain, &input.prev)?);
        }
        if chain.check_tx_tokens(&tx, &resolved).is_err() {
            return Err(MempoolError::Consensus);
        }
        if chain
            .check_tx_contracts(&tx, chain.height().saturating_add(1))
            .is_err()
        {
            return Err(MempoolError::Consensus);
        }
        if let canary_consensus::TokenOp::Burn { id, amount } = tx.token_op {
            let pending = self.pending_burn(&id).ok_or(MempoolError::Consensus)?;
            let burned = chain.token(&id).map(|record| record.burned).unwrap_or(0);
            let supply = chain.token(&id).map(|record| record.supply).unwrap_or(0);
            let total = burned
                .checked_add(pending)
                .and_then(|v| v.checked_add(amount))
                .ok_or(MempoolError::Consensus)?;
            if supply == 0 || total > supply {
                return Err(MempoolError::Consensus);
            }
        }
        if let canary_consensus::TokenOp::Issue { .. } = &tx.token_op {
            if self.issues_conflict(chain, &tx) {
                return Err(MempoolError::Consensus);
            }
        }
        for scheme in trips_of(self, chain, &tx) {
            self.evict_primary(chain, scheme);
        }
        for input in &tx.inputs {
            self.spent.insert(input.prev.clone(), txid);
        }
        self.bytes = self.bytes.saturating_add(tx.encode().len());
        self.txs.insert(txid, tx);
        Ok(txid)
    }

    pub fn remove_conflicts_and_included(&mut self, included: &[Tx]) {
        let mut drop_ids = HashSet::new();
        for tx in included {
            drop_ids.insert(tx.txid());
            for input in &tx.inputs {
                if let Some(id) = self.spent.get(&input.prev) {
                    drop_ids.insert(*id);
                }
            }
        }
        for id in &drop_ids {
            if let Some(tx) = self.txs.remove(id) {
                self.bytes = self.bytes.saturating_sub(tx.encode().len());
                for input in &tx.inputs {
                    if self.spent.get(&input.prev) == Some(id) {
                        self.spent.remove(&input.prev);
                    }
                }
            }
        }
    }

    /// Drop transactions the current tip cannot include. A reorg can move
    /// median time past back below the token or contract activation time.
    /// Those transactions must leave the pool, or the next template fails
    /// as a whole and mining stops.
    pub fn drop_inactive(&mut self, chain: &Chain) {
        loop {
            let drop_ids: Vec<Hash> = self
                .txs
                .iter()
                .filter(|(_, tx)| !self.allowed_now(chain, tx))
                .map(|(id, _)| *id)
                .collect();
            if drop_ids.is_empty() {
                break;
            }
            for id in drop_ids {
                self.remove_one(&id);
            }
        }
    }

    /// Transactions in an order a block can apply: a mempool parent comes first.
    /// Transactions the current tip cannot include are left out, so one stale
    /// version 2 or contract transaction cannot make the whole template fail.
    pub fn candidates(&self, chain: &Chain) -> Vec<Tx> {
        let mut left: Vec<Tx> = self
            .txs
            .values()
            .filter(|tx| self.allowed_now(chain, tx))
            .cloned()
            .collect();
        left.sort_by(|a, b| a.txid().cmp(&b.txid()));
        let mut out = Vec::new();
        let mut ready: HashSet<Hash> = HashSet::new();
        while !left.is_empty() {
            let mut progress = false;
            let mut still = Vec::new();
            for tx in left {
                let ok = tx.inputs.iter().all(|input| {
                    chain.utxo(&input.prev).is_some() || ready.contains(&input.prev.txid)
                });
                if ok {
                    ready.insert(tx.txid());
                    out.push(tx);
                    progress = true;
                } else {
                    still.push(tx);
                }
            }
            if !progress {
                break;
            }
            left = still;
        }
        out
    }

    /// Newest-first references for the explorer. This does not clone witnesses.
    /// Topological order is reversed so a child appears before its mempool parent,
    /// then any transaction that cannot be ordered.
    pub fn explorer_refs<'a>(&'a self, chain: &Chain) -> Vec<&'a Tx> {
        let mut left: Vec<&Tx> = self.txs.values().collect();
        left.sort_by(|a, b| a.txid().cmp(&b.txid()));
        let mut ordered = Vec::with_capacity(left.len());
        let mut ready = HashSet::new();
        while !left.is_empty() {
            let mut progress = false;
            let mut still = Vec::new();
            for tx in left {
                let ok = tx.inputs.iter().all(|input| {
                    chain.utxo(&input.prev).is_some() || ready.contains(&input.prev.txid)
                });
                if ok {
                    ready.insert(tx.txid());
                    ordered.push(tx);
                    progress = true;
                } else {
                    still.push(tx);
                }
            }
            if !progress {
                still.sort_by(|a, b| a.txid().cmp(&b.txid()));
                ordered.extend(still);
                break;
            }
            left = still;
        }
        ordered.reverse();
        ordered
    }

    fn allowed_now(&self, chain: &Chain, tx: &Tx) -> bool {
        if tx.version == 2 && !chain.tokens_active() {
            return false;
        }
        if chain.contracts_active() {
            return true;
        }
        if tx
            .outputs
            .iter()
            .any(|out| canary_consensus::contract_script_ok(&out.script))
        {
            return false;
        }
        tx.inputs.iter().all(|input| {
            self.output(chain, &input.prev)
                .map(|entry| !canary_consensus::contract_script_ok(&entry.script))
                .unwrap_or(true)
        })
    }

    fn remove_one(&mut self, id: &Hash) {
        if let Some(tx) = self.txs.remove(id) {
            self.bytes = self.bytes.saturating_sub(tx.encode().len());
            for input in &tx.inputs {
                if self.spent.get(&input.prev) == Some(id) {
                    self.spent.remove(&input.prev);
                }
            }
        }
    }

    fn output(&self, chain: &Chain, op: &OutPoint) -> Result<UtxoEntry, MempoolError> {
        if let Some(entry) = chain.utxo(op) {
            return Ok(entry.clone());
        }
        let Some(parent) = self.txs.get(&op.txid) else {
            return Err(MempoolError::MissingInput);
        };
        let Some(output) = parent.outputs.get(op.vout as usize) else {
            return Err(MempoolError::MissingInput);
        };
        Ok(UtxoEntry {
            value: output.value,
            script: output.script.clone(),
            height: u64::MAX,
            coinbase: false,
            token: parent.output_token(op.vout as usize).cloned(),
        })
    }

    fn ancestor_count(&self, tx: &Tx) -> usize {
        let mut seen = HashSet::new();
        let mut stack: Vec<Hash> = tx.inputs.iter().map(|input| input.prev.txid).collect();
        while let Some(id) = stack.pop() {
            if !self.txs.contains_key(&id) || !seen.insert(id) {
                continue;
            }
            if seen.len() > MAX_ANCESTORS {
                return seen.len();
            }
            if let Some(parent) = self.txs.get(&id) {
                for input in &parent.inputs {
                    stack.push(input.prev.txid);
                }
            }
        }
        seen.len()
    }

    fn pending_burn(&self, id: &canary_primitives::Hash) -> Option<u64> {
        self.txs.values().try_fold(0u64, |acc, tx| match tx.token_op {
            canary_consensus::TokenOp::Burn { id: got, amount } if got == *id => {
                acc.checked_add(amount)
            }
            _ => Some(acc),
        })
    }

    fn issues_conflict(&self, chain: &Chain, tx: &Tx) -> bool {
        let Some(id) = issue_id(chain, tx) else {
            return true;
        };
        if chain.token(&id).is_some() {
            return true;
        }
        self.txs.values().any(|other| issue_id(chain, other) == Some(id))
    }

    /// Drop primary spends of `scheme` so a revealed key cannot be spent from
    /// the pool ahead of the honeypot block.
    fn evict_primary(&mut self, chain: &Chain, scheme: canary_primitives::SchemeId) {
        let drop_ids: Vec<Hash> = self
            .txs
            .values()
            .filter(|tx| is_primary_spend(self, chain, tx, scheme))
            .map(|tx| tx.txid())
            .collect();
        for id in drop_ids {
            if let Some(tx) = self.txs.remove(&id) {
                self.bytes = self.bytes.saturating_sub(tx.encode().len());
                for input in &tx.inputs {
                    if self.spent.get(&input.prev) == Some(&id) {
                        self.spent.remove(&input.prev);
                    }
                }
            }
        }
    }
}

impl Default for Mempool {
    fn default() -> Self {
        Self::new()
    }
}

fn issue_id(chain: &Chain, tx: &Tx) -> Option<canary_primitives::Hash> {
    let canary_consensus::TokenOp::Issue {
        name,
        ticker,
        supply,
    } = &tx.token_op
    else {
        return None;
    };
    let first = tx.inputs.first()?;
    let entry = chain.utxo(&first.prev)?;
    Some(canary_consensus::token_id(
        &chain.genesis(),
        &first.prev.txid,
        first.prev.vout,
        name,
        ticker,
        *supply,
        &entry.script,
    ))
}

fn witnesses_ok(pool: &Mempool, chain: &Chain, tx: &Tx) -> bool {
    for (index, input) in tx.inputs.iter().enumerate() {
        let Ok(entry) = pool.output(chain, &input.prev) else {
            return false;
        };
        let msg = sighash(&chain.genesis(), tx, index, entry.value, &entry.script);
        if canary_consensus::contract_script_ok(&entry.script) {
            if chain
                .check_input(
                    tx,
                    &entry,
                    &input.witness,
                    &msg,
                    chain.height().saturating_add(1),
                    index,
                )
                .is_err()
            {
                return false;
            }
            continue;
        }
        if !verify_entry(pool, &entry, &input.witness, &msg, chain) {
            return false;
        }
    }
    true
}

fn verify_entry(
    pool: &Mempool,
    entry: &UtxoEntry,
    witness: &canary_consensus::Witness,
    msg: &Hash,
    chain: &Chain,
) -> bool {
    use canary_consensus::{CanaryStatus, Script, Witness};
    use canary_crypto::{backup_hash, pk_hash, verify};
    use canary_primitives::SchemeId;
    let canary = chain.canary();
    let status = canary.status(chain.params());
    match (&entry.script, witness) {
        (
            Script::PayToKey {
                scheme,
                pk_hash: want,
                ..
            },
            Witness::Standard {
                scheme: got,
                public,
                signature,
            },
        ) => {
            got == scheme
                && !canary.disabled[*scheme as u8 as usize]
                && !canary.tripped[*scheme as u8 as usize]
                && !pool_has_honeypot(pool, chain, *scheme)
                && pk_hash(*scheme, public) == *want
                && verify(*scheme, public, &msg.0, signature).is_ok()
        }
        (
            Script::PayToKey {
                scheme,
                backup_hash: want,
                ..
            },
            Witness::Emergency { public, signature },
        ) => {
            let allowed = status == CanaryStatus::Red || canary.disabled[*scheme as u8 as usize];
            allowed
                && !canary.tripped[SchemeId::SlhDsaShake128s as u8 as usize]
                && backup_hash(public) == *want
                && verify(SchemeId::SlhDsaShake128s, public, &msg.0, signature).is_ok()
        }
        (
            Script::Vault { pk_hash: want },
            Witness::Standard {
                scheme,
                public,
                signature,
            },
        ) => {
            *scheme == SchemeId::SlhDsaShake128s
                && !canary.tripped[SchemeId::SlhDsaShake128s as u8 as usize]
                && pk_hash(*scheme, public) == *want
                && verify(*scheme, public, &msg.0, signature).is_ok()
        }
        (
            Script::Honeypot { scheme },
            Witness::Standard {
                scheme: got,
                public,
                signature,
            },
        ) => {
            got == scheme
                && public.as_slice() == chain.params().honeypot_key(*scheme)
                && verify(*scheme, public, &msg.0, signature).is_ok()
        }
        _ => false,
    }
}

fn trips_of(pool: &Mempool, chain: &Chain, tx: &Tx) -> Vec<canary_primitives::SchemeId> {
    let mut out = Vec::new();
    for input in &tx.inputs {
        let Ok(entry) = pool.output(chain, &input.prev) else {
            continue;
        };
        if let Script::Honeypot { scheme } = entry.script {
            if !out.contains(&scheme) {
                out.push(scheme);
            }
        }
    }
    out
}

fn pool_has_honeypot(pool: &Mempool, chain: &Chain, scheme: canary_primitives::SchemeId) -> bool {
    pool.txs.values().any(|tx| {
        tx.inputs.iter().any(|input| {
            matches!(
                pool.output(chain, &input.prev).ok().as_ref().map(|e| &e.script),
                Some(Script::Honeypot { scheme: got }) if *got == scheme
            )
        })
    })
}

fn is_primary_spend(
    pool: &Mempool,
    chain: &Chain,
    tx: &Tx,
    scheme: canary_primitives::SchemeId,
) -> bool {
    tx.inputs.iter().any(|input| {
        let Ok(entry) = pool.output(chain, &input.prev) else {
            return false;
        };
        matches!(
            (&entry.script, &input.witness),
            (
                Script::PayToKey { scheme: got, .. },
                Witness::Standard { .. }
            ) if *got == scheme
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use canary_consensus::{
        sighash, Chain, NetworkParams, Script, Tx, TxIn, TxOut, Witness,
    };
    use canary_crypto::{keygen, sign};
    use canary_primitives::{fee_feathers, SchemeId};

    #[test]
    fn one_feather_per_byte_scales() {
        assert_eq!(fee_feathers(897 + 752, 1), Some(897 + 752));
        assert_eq!(
            canary_consensus::NetworkParams::devnet().relay_fee_feathers_per_byte,
            1
        );
    }

    #[test]
    fn a_transaction_no_peer_can_decode_is_refused() {
        let chain = Chain::open(NetworkParams::devnet());
        let input = |n: u8| TxIn {
            prev: OutPoint {
                txid: canary_primitives::Hash([n; 32]),
                vout: 0,
            },
            sequence: 0,
            witness: Witness::Standard {
                scheme: SchemeId::MlDsa65,
                public: vec![1; 2_000],
                signature: vec![2; 14_000],
            },
        };
        let tx = Tx {
            version: 1,
            inputs: (1..=7).map(input).collect(),
            outputs: vec![],
            lock_time: 0,
            extra: 0,
            output_tokens: Vec::new(),
            token_op: canary_consensus::TokenOp::Transfer,
        };
        let raw = tx.encode();
        assert!(raw.len() > MAX_TX_BYTES);
        assert!(
            Tx::decode(&raw).is_err(),
            "peers could not decode it either"
        );
        let mut pool = Mempool::new();
        assert_eq!(pool.insert(&chain, tx), Err(MempoolError::TooLarge));
        assert_eq!(pool.len(), 0);
    }

    #[test]
    fn a_pooled_honeypot_spend_evicts_primary_spends() {
        let params = NetworkParams::devnet();
        let pot = canary_crypto::honeypot_test_keypair(params.network_id, SchemeId::Falcon512)
            .unwrap();
        let user = keygen(SchemeId::Falcon512, &[8u8; 32]).unwrap();
        let mut chain = Chain::open(params);
        let script = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_crypto::pk_hash(SchemeId::Falcon512, &user.public),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain.mine(script.clone(), 1, time, vec![], 48).unwrap();
        chain.consider(block, time).unwrap();
        let (user_prev, user_entry) = chain.unspent(&script)[0].clone();
        let pot_script = Script::Honeypot {
            scheme: SchemeId::Falcon512,
        };
        let (pot_prev, pot_entry) = chain.unspent(&pot_script)[0].clone();
        let primary = signed(&chain, &user, user_prev, &user_entry, user_entry.value - 8_000, script.clone());
        let reveal = signed(&chain, &pot, pot_prev, &pot_entry, pot_entry.value - 8_000, script);
        let mut pool = Mempool::new();
        let primary_id = pool.insert(&chain, primary).unwrap();
        assert!(pool.get(&primary_id).is_some());
        pool.insert(&chain, reveal).unwrap();
        assert!(pool.get(&primary_id).is_none(), "primary spend must leave the pool");
        let fresh = {
            let (prev, entry) = chain
                .unspent(&Script::PayToKey {
                    scheme: SchemeId::Falcon512,
                    pk_hash: canary_crypto::pk_hash(SchemeId::Falcon512, &user.public),
                    backup_hash: canary_primitives::Hash::zero(),
                })
                .into_iter()
                .next()
                .unwrap();
            signed(&chain, &user, prev, &entry, entry.value - 8_000, Script::Null)
        };
        assert_eq!(pool.insert(&chain, fresh), Err(MempoolError::Consensus));
    }

    fn signed(
        chain: &Chain,
        key: &canary_crypto::Keypair,
        prev: OutPoint,
        entry: &UtxoEntry,
        value: u64,
        script: Script,
    ) -> Tx {
        let mut tx = Tx {
            version: 1,
            inputs: vec![TxIn {
                prev,
                sequence: 0,
                witness: Witness::Empty,
            }],
            outputs: vec![TxOut { value, script }],
            lock_time: 0,
            extra: 0,
            output_tokens: Vec::new(),
            token_op: canary_consensus::TokenOp::Transfer,
        };
        let msg = sighash(&chain.genesis(), &tx, 0, entry.value, &entry.script);
        let signature = sign(key.scheme, &key.secret, &msg.0).unwrap();
        tx.inputs[0].witness = Witness::Standard {
            scheme: key.scheme,
            public: key.public.clone(),
            signature,
        };
        tx
    }

    #[test]
    fn the_pool_rejects_token_inflation_and_plain_spends_of_token_outputs() {
        use canary_consensus::{token_id, TokenHold, TokenOp, TOKEN_CARRIER_FEATHERS};

        let mut params = NetworkParams::devnet();
        params.tokens_activation_mtp_ms = Some(0);
        let user = keygen(SchemeId::Falcon512, &[3u8; 32]).unwrap();
        let script = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_crypto::pk_hash(SchemeId::Falcon512, &user.public),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let mut chain = Chain::open(params);
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain.mine(script.clone(), 1, time, vec![], 48).unwrap();
        chain.consider(block, time).unwrap();
        let (prev, entry) = chain.unspent(&script)[0].clone();
        let id = token_id(
            &chain.genesis(),
            &prev.txid,
            prev.vout,
            "Pool",
            "POOL",
            6,
            &script,
        );
        let mut issue = Tx {
            version: 2,
            inputs: vec![TxIn {
                prev: prev.clone(),
                sequence: 0,
                witness: Witness::Empty,
            }],
            outputs: vec![
                TxOut {
                    value: TOKEN_CARRIER_FEATHERS,
                    script: script.clone(),
                },
                TxOut {
                    value: entry.value - TOKEN_CARRIER_FEATHERS - 20_000,
                    script: script.clone(),
                },
            ],
            lock_time: 0,
            extra: 0,
            output_tokens: vec![Some(TokenHold { id, amount: 6 }), None],
            token_op: TokenOp::Issue {
                name: "Pool".into(),
                ticker: "POOL".into(),
                supply: 6,
            },
        };
        let msg = sighash(&chain.genesis(), &issue, 0, entry.value, &entry.script);
        issue.inputs[0].witness = Witness::Standard {
            scheme: user.scheme,
            public: user.public.clone(),
            signature: sign(user.scheme, &user.secret, &msg.0).unwrap(),
        };
        let mut pool = Mempool::new();
        pool.insert(&chain, issue.clone()).unwrap();
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain.mine(script.clone(), 2, time, vec![issue], 48).unwrap();
        chain.consider(block.clone(), time).unwrap();
        pool.remove_conflicts_and_included(&block.txs);

        let held = chain
            .unspent(&script)
            .into_iter()
            .find(|(_, item)| item.token.is_some())
            .unwrap();
        let mut inflated = Tx {
            version: 2,
            inputs: vec![TxIn {
                prev: held.0.clone(),
                sequence: 0,
                witness: Witness::Empty,
            }],
            outputs: vec![TxOut {
                value: held.1.value - 5_000,
                script: script.clone(),
            }],
            lock_time: 0,
            extra: 0,
            output_tokens: vec![Some(TokenHold { id, amount: 7 })],
            token_op: TokenOp::Transfer,
        };
        let msg = sighash(&chain.genesis(), &inflated, 0, held.1.value, &held.1.script);
        inflated.inputs[0].witness = Witness::Standard {
            scheme: user.scheme,
            public: user.public.clone(),
            signature: sign(user.scheme, &user.secret, &msg.0).unwrap(),
        };
        assert_eq!(pool.insert(&chain, inflated), Err(MempoolError::Consensus));

        let plain = signed(
            &chain,
            &user,
            held.0,
            &held.1,
            held.1.value - 5_000,
            script,
        );
        assert_eq!(pool.insert(&chain, plain), Err(MempoolError::Consensus));
    }

    #[test]
    fn version_two_stays_out_of_the_pool_before_activation() {
        let user = keygen(SchemeId::Falcon512, &[5u8; 32]).unwrap();
        let script = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_crypto::pk_hash(SchemeId::Falcon512, &user.public),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let mut chain = Chain::open(NetworkParams::devnet());
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain.mine(script.clone(), 1, time, vec![], 48).unwrap();
        chain.consider(block, time).unwrap();
        let (prev, entry) = chain.unspent(&script)[0].clone();
        let mut tx = signed(&chain, &user, prev, &entry, entry.value - 5_000, script);
        tx.version = 2;
        tx.output_tokens = vec![None];
        let mut pool = Mempool::new();
        assert_eq!(pool.insert(&chain, tx), Err(MempoolError::Consensus));
    }

    #[test]
    fn a_reorg_below_activation_drops_version_two_and_keeps_templates_working() {
        use canary_consensus::{token_id, ApplyResult, TokenHold, TokenOp, TOKEN_CARRIER_FEATHERS};

        let user = keygen(SchemeId::Falcon512, &[6u8; 32]).unwrap();
        let script = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_crypto::pk_hash(SchemeId::Falcon512, &user.public),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let mut params = NetworkParams::devnet();
        let activation = params.genesis_time + params.target_spacing_ms * 6;
        params.tokens_activation_mtp_ms = Some(activation);
        let mut chain = Chain::open(params.clone());
        let first_time = chain.tip_time() + params.target_spacing_ms;
        let first = chain
            .mine(script.clone(), 1, first_time, vec![], 48)
            .unwrap();
        chain.consider(first, first_time).unwrap();
        let second_time = chain.tip_time() + params.target_spacing_ms;
        let second = chain
            .mine(script.clone(), 2, second_time, vec![], 48)
            .unwrap();
        chain.consider(second, second_time).unwrap();
        let anchor = chain.tip();
        let funded = chain
            .unspent(&script)
            .into_iter()
            .find(|(_, item)| item.height == 1)
            .unwrap();
        let mut extra = 3u64;
        while chain.tip_median_time_past() < activation {
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain
                .mine(script.clone(), extra, time, vec![], 48)
                .unwrap();
            extra += 1;
            chain.consider(block, time).unwrap();
        }
        assert!(chain.tokens_active());
        let id = token_id(
            &chain.genesis(),
            &funded.0.txid,
            funded.0.vout,
            "Pool",
            "POOL",
            4,
            &script,
        );
        let mut issue = Tx {
            version: 2,
            inputs: vec![TxIn {
                prev: funded.0.clone(),
                sequence: 0,
                witness: Witness::Empty,
            }],
            outputs: vec![
                TxOut {
                    value: TOKEN_CARRIER_FEATHERS,
                    script: script.clone(),
                },
                TxOut {
                    value: funded.1.value - TOKEN_CARRIER_FEATHERS - 20_000,
                    script: script.clone(),
                },
            ],
            lock_time: 0,
            extra: 0,
            output_tokens: vec![Some(TokenHold { id, amount: 4 }), None],
            token_op: TokenOp::Issue {
                name: "Pool".into(),
                ticker: "POOL".into(),
                supply: 4,
            },
        };
        let msg = sighash(&chain.genesis(), &issue, 0, funded.1.value, &funded.1.script);
        issue.inputs[0].witness = Witness::Standard {
            scheme: user.scheme,
            public: user.public.clone(),
            signature: sign(user.scheme, &user.secret, &msg.0).unwrap(),
        };
        let mut pool = Mempool::new();
        pool.insert(&chain, issue.clone()).unwrap();
        let main_height = chain.height();

        let mut alt = Chain::open(params);
        for hash in chain.canon_hashes() {
            if *hash == chain.genesis() {
                continue;
            }
            let block = chain.block(hash).unwrap().clone();
            let now = block.header.time;
            alt.consider_stored(block, now).unwrap();
            if alt.tip() == anchor {
                break;
            }
        }
        let mut side_extra = 40u64;
        let mut saw_reorg = false;
        while alt.height() <= main_height {
            let time = alt.tip_time() + 1;
            let block = alt
                .mine(script.clone(), side_extra, time, vec![], 48)
                .unwrap();
            side_extra += 1;
            alt.consider(block.clone(), time).unwrap();
            assert!(alt.tip_median_time_past() < activation);
            let applied = chain.consider(block, time).unwrap();
            if applied.result == ApplyResult::Reorg {
                saw_reorg = true;
            }
        }
        assert!(saw_reorg);
        assert!(!chain.tokens_active());
        assert_eq!(pool.len(), 1);
        assert!(pool.candidates(&chain).is_empty());
        let time = chain.tip_time() + 1;
        chain
            .template(script.clone(), side_extra, time, pool.candidates(&chain))
            .expect("template skips the inactive token transaction");
        pool.drop_inactive(&chain);
        assert!(pool.is_empty());
    }
}

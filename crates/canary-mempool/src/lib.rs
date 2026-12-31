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
    is_coinbase, sighash, sigop_count, Chain, OutPoint, Script, Tx, UtxoEntry, Witness, MAX_SIGOPS,
    MAX_TX_BYTES,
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
    /// `lock_time` is above the next block height, so the transaction is not final.
    LockTime,
    /// A coinbase input is younger than this network's maturity.
    Immature,
    /// The same outpoint appears twice in one transaction.
    Duplicate,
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
        if is_coinbase(&tx) || tx.extra != 0 || tx.version != 1 {
            return Err(MempoolError::Coinbase);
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
        self.consensus_shape(chain, &tx)?;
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

    /// Drop one transaction and free the inputs it reserved.
    pub fn evict(&mut self, txid: &Hash) {
        if let Some(tx) = self.txs.remove(txid) {
            self.bytes = self.bytes.saturating_sub(tx.encode().len());
            for input in &tx.inputs {
                if self.spent.get(&input.prev) == Some(txid) {
                    self.spent.remove(&input.prev);
                }
            }
        }
    }

    /// Transactions in an order a block can apply: a mempool parent comes first.
    /// Entries the next block cannot include are left out. The set also stays
    /// inside the block byte cap, after room for the header and coinbase, and
    /// inside [`MAX_SIGOPS`].
    pub fn candidates(&self, chain: &Chain) -> Vec<Tx> {
        let mut left: Vec<Tx> = self
            .txs
            .values()
            .filter(|tx| self.still_valid(chain, tx))
            .cloned()
            .collect();
        left.sort_by(|a, b| a.txid().cmp(&b.txid()));
        let mut ordered = Vec::new();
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
                    ordered.push(tx);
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
        select_for_block(chain, ordered)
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
        })
    }

    /// Reject a transaction the next block cannot include. These are the same
    /// limits consensus applies to a non-coinbase transaction.
    fn consensus_shape(&self, chain: &Chain, tx: &Tx) -> Result<(), MempoolError> {
        if tx.inputs.is_empty() || tx.outputs.is_empty() || tx.inputs.len() > 4_096 {
            return Err(MempoolError::Consensus);
        }
        let next = chain.height().saturating_add(1);
        if tx.lock_time != 0 && u64::from(tx.lock_time) > next {
            return Err(MempoolError::LockTime);
        }
        let mut seen = HashSet::new();
        for input in &tx.inputs {
            if !seen.insert(input.prev.clone()) {
                return Err(MempoolError::Duplicate);
            }
            let entry = self.output(chain, &input.prev)?;
            if entry.height > next {
                return Err(MempoolError::Consensus);
            }
            if entry.coinbase
                && next.saturating_sub(entry.height) < chain.params().coinbase_maturity
            {
                return Err(MempoolError::Immature);
            }
        }
        let mut output_sum = 0u64;
        for output in &tx.outputs {
            if output.value == 0 || matches!(output.script, Script::Note(_)) {
                return Err(MempoolError::Consensus);
            }
            output_sum = output_sum
                .checked_add(output.value)
                .ok_or(MempoolError::Consensus)?;
        }
        let _ = output_sum;
        if sigop_count(std::slice::from_ref(tx)) > MAX_SIGOPS {
            return Err(MempoolError::Consensus);
        }
        Ok(())
    }

    fn still_valid(&self, chain: &Chain, tx: &Tx) -> bool {
        self.consensus_shape(chain, tx).is_ok() && witnesses_ok(self, chain, tx)
    }

    #[cfg(test)]
    pub fn insert_unchecked(&mut self, tx: Tx) {
        let txid = tx.txid();
        for input in &tx.inputs {
            self.spent.insert(input.prev.clone(), txid);
        }
        self.bytes = self.bytes.saturating_add(tx.encode().len());
        self.txs.insert(txid, tx);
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

/// Keep a prefix of `ordered` that fits in the next block. A transaction that
/// does not fit is skipped so a later, smaller one can still enter.
fn select_for_block(chain: &Chain, ordered: Vec<Tx>) -> Vec<Tx> {
    let budget = chain.params().max_block_bytes as usize;
    // Header plus a three-output coinbase. 4,096 bytes is well above the
    // encoded size of either, and leaves the rest of the block for payments.
    let reserved = 4_096usize;
    let mut bytes = reserved;
    let mut sigops = 0usize;
    let mut out = Vec::new();
    let mut included = HashSet::new();
    for tx in ordered {
        let parent_missing = tx
            .inputs
            .iter()
            .any(|input| chain.utxo(&input.prev).is_none() && !included.contains(&input.prev.txid));
        if parent_missing {
            continue;
        }
        let size = tx.encode().len();
        let add_sigops = sigop_count(std::slice::from_ref(&tx));
        if bytes.saturating_add(size) > budget || sigops.saturating_add(add_sigops) > MAX_SIGOPS {
            continue;
        }
        bytes = bytes.saturating_add(size);
        sigops = sigops.saturating_add(add_sigops);
        included.insert(tx.txid());
        out.push(tx);
    }
    out
}

fn witnesses_ok(pool: &Mempool, chain: &Chain, tx: &Tx) -> bool {
    for (index, input) in tx.inputs.iter().enumerate() {
        let Ok(entry) = pool.output(chain, &input.prev) else {
            return false;
        };
        let msg = sighash(&chain.genesis(), tx, index, entry.value, &entry.script);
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

    fn funded(maturity: u64) -> (Chain, canary_crypto::Keypair, Script) {
        let user = keygen(SchemeId::Falcon512, &[21u8; 32]).unwrap();
        let script = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_crypto::pk_hash(SchemeId::Falcon512, &user.public),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let mut params = NetworkParams::devnet();
        params.coinbase_maturity = maturity;
        let mut chain = Chain::open(params);
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain.mine(script.clone(), 1, time, vec![], 48).unwrap();
        chain.consider(block, time).unwrap();
        (chain, user, script)
    }

    fn next_time(chain: &Chain) -> u64 {
        chain.tip_time() + chain.params().target_spacing_ms
    }

    #[test]
    fn consensus_rejects_stay_out_of_the_pool() {
        let (chain, user, script) = funded(1);
        let (prev, entry) = chain.unspent(&script)[0].clone();
        let mut pool = Mempool::new();

        let mut empty_out = signed(
            &chain,
            &user,
            prev.clone(),
            &entry,
            entry.value - 5_000,
            script.clone(),
        );
        empty_out.outputs.clear();
        empty_out.inputs[0].witness = Witness::Empty;
        let msg = sighash(&chain.genesis(), &empty_out, 0, entry.value, &entry.script);
        empty_out.inputs[0].witness = Witness::Standard {
            scheme: user.scheme,
            public: user.public.clone(),
            signature: sign(user.scheme, &user.secret, &msg.0).unwrap(),
        };
        assert_eq!(pool.insert(&chain, empty_out), Err(MempoolError::Consensus));

        let zero = signed(&chain, &user, prev.clone(), &entry, 0, script.clone());
        assert_eq!(pool.insert(&chain, zero), Err(MempoolError::Consensus));

        let note = signed(
            &chain,
            &user,
            prev.clone(),
            &entry,
            entry.value - 5_000,
            Script::Note(b"no".to_vec()),
        );
        assert_eq!(pool.insert(&chain, note), Err(MempoolError::Consensus));

        let mut empty_in = signed(
            &chain,
            &user,
            prev.clone(),
            &entry,
            entry.value - 5_000,
            script.clone(),
        );
        empty_in.inputs.clear();
        assert_eq!(pool.insert(&chain, empty_in), Err(MempoolError::Consensus));

        let mut dup = Tx {
            version: 1,
            inputs: vec![
                TxIn {
                    prev: prev.clone(),
                    sequence: 0,
                    witness: Witness::Empty,
                },
                TxIn {
                    prev: prev.clone(),
                    sequence: 0,
                    witness: Witness::Empty,
                },
            ],
            outputs: vec![TxOut {
                value: entry.value - 5_000,
                script: script.clone(),
            }],
            lock_time: 0,
            extra: 0,
        };
        for index in 0..2 {
            let msg = sighash(&chain.genesis(), &dup, index, entry.value, &entry.script);
            dup.inputs[index].witness = Witness::Standard {
                scheme: user.scheme,
                public: user.public.clone(),
                signature: sign(user.scheme, &user.secret, &msg.0).unwrap(),
            };
        }
        assert_eq!(pool.insert(&chain, dup), Err(MempoolError::Duplicate));

        let mut future = signed(
            &chain,
            &user,
            prev.clone(),
            &entry,
            entry.value - 5_000,
            script.clone(),
        );
        future.lock_time = (chain.height() as u32) + 2;
        future.inputs[0].witness = Witness::Empty;
        let msg = sighash(&chain.genesis(), &future, 0, entry.value, &entry.script);
        future.inputs[0].witness = Witness::Standard {
            scheme: user.scheme,
            public: user.public.clone(),
            signature: sign(user.scheme, &user.secret, &msg.0).unwrap(),
        };
        assert_eq!(pool.insert(&chain, future), Err(MempoolError::LockTime));
        assert!(pool.is_empty());
        chain
            .template(script, 2, next_time(&chain), pool.candidates(&chain))
            .expect("rejected payments must not fail the template");
    }

    #[test]
    fn an_immature_coinbase_stays_out_of_the_pool() {
        assert_eq!(NetworkParams::mainnet_draft().coinbase_maturity, 100);
        let (chain, user, script) = funded(100);
        let (prev, entry) = chain
            .unspent(&script)
            .into_iter()
            .find(|(_, item)| item.coinbase)
            .unwrap();
        let young = signed(
            &chain,
            &user,
            prev,
            &entry,
            entry.value - 5_000,
            script.clone(),
        );
        let mut pool = Mempool::new();
        assert_eq!(pool.insert(&chain, young), Err(MempoolError::Immature));
        chain
            .template(script, 2, next_time(&chain), pool.candidates(&chain))
            .expect("an immature spend must not fail the template");
    }

    #[test]
    fn a_bad_pool_entry_is_left_out_of_the_template() {
        let (chain, user, script) = funded(1);
        let (prev, entry) = chain.unspent(&script)[0].clone();
        let good = signed(
            &chain,
            &user,
            prev.clone(),
            &entry,
            entry.value - 5_000,
            script.clone(),
        );
        let mut bad = good.clone();
        bad.outputs[0].value = 0;
        let mut pool = Mempool::new();
        pool.insert(&chain, good).unwrap();
        pool.insert_unchecked(bad);
        let chosen = pool.candidates(&chain);
        assert_eq!(chosen.len(), 1);
        chain
            .template(script, 2, next_time(&chain), chosen)
            .expect("a bad pool entry must not fail the template");
    }

    #[test]
    fn an_oversized_pool_still_builds_a_template() {
        let user = keygen(SchemeId::Falcon512, &[21u8; 32]).unwrap();
        let script = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_crypto::pk_hash(SchemeId::Falcon512, &user.public),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let mut params = NetworkParams::devnet();
        params.coinbase_maturity = 1;
        params.max_block_bytes = 6_000;
        let mut chain = Chain::open(params);
        for extra in 1..=6 {
            let time = next_time(&chain);
            let block = chain.mine(script.clone(), extra, time, vec![], 48).unwrap();
            chain.consider(block, time).unwrap();
        }
        let mut pool = Mempool::new();
        let mut prevs = chain.unspent(&script);
        prevs.truncate(6);
        for (prev, entry) in prevs {
            let tx = signed(
                &chain,
                &user,
                prev,
                &entry,
                entry.value.saturating_sub(5_000).max(1),
                script.clone(),
            );
            pool.insert(&chain, tx).unwrap();
        }
        assert!(pool.len() >= 2);
        let chosen = pool.candidates(&chain);
        assert!(chosen.len() < pool.len());
        let block = chain
            .template(script, 2, next_time(&chain), chosen)
            .expect("an oversized pool must still yield a template");
        assert!(block.encode().len() <= 6_000);
    }

    #[test]
    fn candidate_selection_stops_at_the_sigop_cap() {
        let (chain, user, script) = funded(1);
        let (prev, entry) = chain.unspent(&script)[0].clone();
        let mut pool = Mempool::new();
        let tx = signed(
            &chain,
            &user,
            prev,
            &entry,
            entry.value - 5_000,
            script.clone(),
        );
        pool.insert(&chain, tx).unwrap();
        let chosen = pool.candidates(&chain);
        assert!(sigop_count(&chosen) <= MAX_SIGOPS);
        chain
            .template(script, 2, next_time(&chain), chosen)
            .unwrap();
    }

    #[test]
    fn selection_leaves_out_transactions_past_the_sigop_cap() {
        let (mut chain, user, script) = funded(1);
        let (prev, entry) = chain.unspent(&script)[0].clone();
        let fan_count = 4_096u32;
        let each = 20_000u64;
        let mut fan = Tx {
            version: 1,
            inputs: vec![TxIn {
                prev: prev.clone(),
                sequence: 0,
                witness: Witness::Empty,
            }],
            outputs: (0..fan_count)
                .map(|_| TxOut {
                    value: each,
                    script: script.clone(),
                })
                .collect(),
            lock_time: 0,
            extra: 0,
        };
        let msg = sighash(&chain.genesis(), &fan, 0, entry.value, &entry.script);
        fan.inputs[0].witness = Witness::Standard {
            scheme: user.scheme,
            public: user.public.clone(),
            signature: sign(user.scheme, &user.secret, &msg.0).unwrap(),
        };
        let time = next_time(&chain);
        let block = chain
            .mine(script.clone(), 2, time, vec![fan.clone()], 48)
            .unwrap();
        chain.consider(block, time).unwrap();

        let mut pool = Mempool::new();
        let spends = chain.unspent(&script);
        let mut made = 0usize;
        for chunk in spends.chunks(40) {
            let input_sum: u64 = chunk.iter().map(|(_, item)| item.value).sum();
            let mut tx = Tx {
                version: 1,
                inputs: chunk
                    .iter()
                    .map(|(out, _)| TxIn {
                        prev: out.clone(),
                        sequence: 0,
                        witness: Witness::Empty,
                    })
                    .collect(),
                outputs: vec![TxOut {
                    value: input_sum.saturating_sub(200_000).max(1),
                    script: script.clone(),
                }],
                lock_time: 0,
                extra: 0,
            };
            for (index, (_, item)) in chunk.iter().enumerate() {
                let msg = sighash(&chain.genesis(), &tx, index, item.value, &item.script);
                tx.inputs[index].witness = Witness::Standard {
                    scheme: user.scheme,
                    public: user.public.clone(),
                    signature: sign(user.scheme, &user.secret, &msg.0).unwrap(),
                };
            }
            pool.insert(&chain, tx).unwrap();
            made += 1;
        }
        assert!(made >= 3);
        assert!(sigop_count(&pool.candidates(&chain)) <= MAX_SIGOPS);
        let all: usize = pool
            .iter()
            .map(|tx| sigop_count(std::slice::from_ref(tx)))
            .sum();
        assert!(all > MAX_SIGOPS);
        let chosen = pool.candidates(&chain);
        assert!(chosen.len() < pool.len());
        chain
            .template(script, 3, next_time(&chain), chosen)
            .expect("a pool past the sigop cap must still yield a template");
    }
}

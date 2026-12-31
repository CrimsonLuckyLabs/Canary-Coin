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
/// Header, proof vector, and coinbase reserved inside `max_block_bytes`.
const TEMPLATE_OVERHEAD: usize = 16_384;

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
        self.consensus_ready(chain, &tx)?;
        for input in &tx.inputs {
            if self.spent.contains_key(&input.prev) {
                return Err(MempoolError::Conflict);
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
        // Re-check the witness against the current UTXO so a bad signature
        // never enters the pool. Shape, lock time, duplicate inputs, output
        // scripts, and coinbase maturity were checked above.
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

    /// Transactions in an order a block can apply: a mempool parent comes first.
    /// Entries the next block cannot include are left out. The packed set stays
    /// inside the block byte limit, after room for the header and coinbase, and
    /// inside `MAX_SIGOPS`.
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
        pack_for_block(chain, ordered)
    }

    /// Drop pool entries the next block cannot include, including children of
    /// a dropped parent. Returns how many transactions left the pool.
    pub fn drop_unusable(&mut self, chain: &Chain) -> usize {
        let mut removed = 0usize;
        loop {
            let drop_ids: Vec<Hash> = self
                .txs
                .values()
                .filter(|tx| !self.still_valid(chain, tx))
                .map(Tx::txid)
                .collect();
            if drop_ids.is_empty() {
                break;
            }
            for id in drop_ids {
                if self.forget(&id) {
                    removed += 1;
                }
            }
        }
        removed
    }

    /// Remove one transaction and any pool child that spent it.
    pub fn remove_txid(&mut self, txid: &Hash) -> bool {
        if !self.forget(txid) {
            return false;
        }
        loop {
            let children: Vec<Hash> = self
                .txs
                .values()
                .filter(|tx| tx.inputs.iter().any(|input| input.prev.txid == *txid))
                .map(Tx::txid)
                .collect();
            if children.is_empty() {
                break;
            }
            for id in children {
                self.forget(&id);
            }
        }
        true
    }

    /// Insert without policy checks. Tests use this to place a stale entry
    /// that `insert` would now refuse, then confirm a template still builds.
    #[doc(hidden)]
    pub fn insert_unchecked(&mut self, tx: Tx) {
        let txid = tx.txid();
        if self.txs.contains_key(&txid) {
            return;
        }
        for input in &tx.inputs {
            self.spent.insert(input.prev.clone(), txid);
        }
        self.bytes = self.bytes.saturating_add(tx.encode().len());
        self.txs.insert(txid, tx);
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

    /// Reject a transaction the next block cannot include. These are the same
    /// limits consensus applies to a non-coinbase transaction.
    fn consensus_ready(&self, chain: &Chain, tx: &Tx) -> Result<(), MempoolError> {
        if tx.inputs.is_empty() || tx.outputs.is_empty() || tx.inputs.len() > 4_096 {
            return Err(MempoolError::Consensus);
        }
        if sigop_count(std::slice::from_ref(tx)) > MAX_SIGOPS {
            return Err(MempoolError::Consensus);
        }
        let next = chain.height().saturating_add(1);
        if tx.lock_time != 0 && u64::from(tx.lock_time) > next {
            return Err(MempoolError::LockTime);
        }
        for output in &tx.outputs {
            if output.value == 0 || matches!(output.script, Script::Note(_)) {
                return Err(MempoolError::Consensus);
            }
        }
        let mut seen = HashSet::new();
        for input in &tx.inputs {
            if !seen.insert(input.prev.clone()) {
                return Err(MempoolError::Duplicate);
            }
            let entry = self.output(chain, &input.prev)?;
            if entry.coinbase
                && next.saturating_sub(entry.height) < chain.params().coinbase_maturity
            {
                return Err(MempoolError::Immature);
            }
        }
        Ok(())
    }

    fn still_valid(&self, chain: &Chain, tx: &Tx) -> bool {
        self.consensus_ready(chain, tx).is_ok() && witnesses_ok(self, chain, tx)
    }

    fn forget(&mut self, id: &Hash) -> bool {
        let Some(tx) = self.txs.remove(id) else {
            return false;
        };
        self.bytes = self.bytes.saturating_sub(tx.encode().len());
        for input in &tx.inputs {
            if self.spent.get(&input.prev) == Some(id) {
                self.spent.remove(&input.prev);
            }
        }
        true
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

fn pack_for_block(chain: &Chain, ordered: Vec<Tx>) -> Vec<Tx> {
    let budget = (chain.params().max_block_bytes as usize).saturating_sub(TEMPLATE_OVERHEAD);
    let mut bytes = 0usize;
    let mut sigops = 0usize;
    let mut out = Vec::new();
    let mut kept: HashSet<Hash> = HashSet::new();
    for tx in ordered {
        if tx
            .inputs
            .iter()
            .any(|input| chain.utxo(&input.prev).is_none() && !kept.contains(&input.prev.txid))
        {
            continue;
        }
        let size = tx.encode().len();
        let ops = sigop_count(std::slice::from_ref(&tx));
        if bytes.saturating_add(size) > budget || sigops.saturating_add(ops) > MAX_SIGOPS {
            continue;
        }
        bytes += size;
        sigops += ops;
        kept.insert(tx.txid());
        out.push(tx);
    }
    out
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
    use canary_consensus::{sighash, Chain, NetworkParams, Script, Tx, TxIn, TxOut, Witness};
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
        let pot =
            canary_crypto::honeypot_test_keypair(params.network_id, SchemeId::Falcon512).unwrap();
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
        let primary = signed(
            &chain,
            &user,
            user_prev,
            &user_entry,
            user_entry.value - 8_000,
            script.clone(),
        );
        let reveal = signed(
            &chain,
            &pot,
            pot_prev,
            &pot_entry,
            pot_entry.value - 8_000,
            script,
        );
        let mut pool = Mempool::new();
        let primary_id = pool.insert(&chain, primary).unwrap();
        assert!(pool.get(&primary_id).is_some());
        pool.insert(&chain, reveal).unwrap();
        assert!(
            pool.get(&primary_id).is_none(),
            "primary spend must leave the pool"
        );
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
            signed(
                &chain,
                &user,
                prev,
                &entry,
                entry.value - 8_000,
                Script::Null,
            )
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

    fn funded_chain(maturity: u64) -> (Chain, canary_crypto::Keypair, Script) {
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

    fn mine_one(chain: &mut Chain, script: Script, extra: u64) {
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain.mine(script, extra, time, vec![], 48).unwrap();
        chain.consider(block, time).unwrap();
    }

    fn signed_lock(
        chain: &Chain,
        key: &canary_crypto::Keypair,
        prev: OutPoint,
        entry: &UtxoEntry,
        value: u64,
        script: Script,
        lock_time: u32,
    ) -> Tx {
        let mut tx = signed(chain, key, prev, entry, value, script);
        tx.lock_time = lock_time;
        tx.inputs[0].witness = Witness::Empty;
        let msg = sighash(&chain.genesis(), &tx, 0, entry.value, &entry.script);
        tx.inputs[0].witness = Witness::Standard {
            scheme: key.scheme,
            public: key.public.clone(),
            signature: sign(key.scheme, &key.secret, &msg.0).unwrap(),
        };
        tx
    }

    fn resign(chain: &Chain, key: &canary_crypto::Keypair, tx: &mut Tx, entry: &UtxoEntry) {
        for index in 0..tx.inputs.len() {
            tx.inputs[index].witness = Witness::Empty;
        }
        for index in 0..tx.inputs.len() {
            let msg = sighash(&chain.genesis(), tx, index, entry.value, &entry.script);
            tx.inputs[index].witness = Witness::Standard {
                scheme: key.scheme,
                public: key.public.clone(),
                signature: sign(key.scheme, &key.secret, &msg.0).unwrap(),
            };
        }
    }

    #[test]
    fn a_future_lock_time_stays_out_of_the_pool() {
        let (chain, user, script) = funded_chain(1);
        let (prev, entry) = chain.unspent(&script)[0].clone();
        let next = (chain.height() + 1) as u32;
        let future = signed_lock(
            &chain,
            &user,
            prev.clone(),
            &entry,
            entry.value - 5_000,
            script.clone(),
            next + 1,
        );
        let mut pool = Mempool::new();
        assert_eq!(pool.insert(&chain, future), Err(MempoolError::LockTime));
        assert!(pool.is_empty());
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        chain
            .template(script.clone(), 2, time, pool.candidates(&chain))
            .expect("a rejected future lock time must not fail the template");

        let ready = signed_lock(
            &chain,
            &user,
            prev,
            &entry,
            entry.value - 5_000,
            script.clone(),
            next,
        );
        pool.insert(&chain, ready)
            .expect("lock time equal to the next block is final");
        chain
            .template(script, 3, time, pool.candidates(&chain))
            .expect("a final lock time can enter the template");
    }

    #[test]
    fn duplicate_inputs_stay_out_of_the_pool() {
        let (chain, user, script) = funded_chain(1);
        let (prev, entry) = chain.unspent(&script)[0].clone();
        let mut tx = Tx {
            version: 1,
            inputs: vec![
                TxIn {
                    prev: prev.clone(),
                    sequence: 0,
                    witness: Witness::Empty,
                },
                TxIn {
                    prev,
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
        resign(&chain, &user, &mut tx, &entry);
        let mut pool = Mempool::new();
        assert_eq!(pool.insert(&chain, tx), Err(MempoolError::Duplicate));
        assert!(pool.is_empty());
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        chain
            .template(script, 2, time, pool.candidates(&chain))
            .expect("a rejected duplicate input must not fail the template");
    }

    #[test]
    fn an_immature_coinbase_stays_out_of_the_pool() {
        assert_eq!(NetworkParams::testnet().coinbase_maturity, 100);
        assert_eq!(NetworkParams::mainnet_draft().coinbase_maturity, 100);
        let (chain, user, script) = funded_chain(200);
        let (prev, entry) = chain
            .unspent(&script)
            .into_iter()
            .find(|(_, item)| item.coinbase)
            .unwrap();
        let young = signed(
            &chain,
            &user,
            prev.clone(),
            &entry,
            entry.value - 5_000,
            script.clone(),
        );
        let mut pool = Mempool::new();
        assert_eq!(pool.insert(&chain, young), Err(MempoolError::Immature));
        assert!(pool.is_empty());
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        chain
            .template(script.clone(), 2, time, pool.candidates(&chain))
            .expect("a rejected immature coinbase must not fail the template");

        let (mut chain, user, script) = funded_chain(2);
        let (prev, entry) = chain
            .unspent(&script)
            .into_iter()
            .find(|(_, item)| item.height == 1)
            .unwrap();
        let young = signed(
            &chain,
            &user,
            prev.clone(),
            &entry,
            entry.value - 5_000,
            script.clone(),
        );
        assert_eq!(pool.insert(&chain, young), Err(MempoolError::Immature));
        mine_one(&mut chain, script.clone(), 3);
        let mature = signed(
            &chain,
            &user,
            prev,
            &entry,
            entry.value - 5_000,
            script.clone(),
        );
        pool.insert(&chain, mature)
            .expect("a coinbase is spendable once the next block reaches maturity");
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        chain
            .template(script, 4, time, pool.candidates(&chain))
            .expect("a mature coinbase spend can enter the template");
    }

    #[test]
    fn empty_zero_and_note_outputs_stay_out_of_the_pool() {
        let (chain, user, script) = funded_chain(1);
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
        resign(&chain, &user, &mut empty_out, &entry);
        assert_eq!(pool.insert(&chain, empty_out), Err(MempoolError::Consensus));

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

        let mut zero = signed(
            &chain,
            &user,
            prev.clone(),
            &entry,
            entry.value - 5_000,
            script.clone(),
        );
        zero.outputs[0].value = 0;
        resign(&chain, &user, &mut zero, &entry);
        assert_eq!(pool.insert(&chain, zero), Err(MempoolError::Consensus));

        let mut note = signed(
            &chain,
            &user,
            prev,
            &entry,
            entry.value - 5_000,
            Script::Note(b"memo".to_vec()),
        );
        resign(&chain, &user, &mut note, &entry);
        assert_eq!(pool.insert(&chain, note), Err(MempoolError::Consensus));
        assert!(pool.is_empty());
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        chain
            .template(script, 2, time, pool.candidates(&chain))
            .expect("rejected output shapes must not fail the template");
    }

    #[test]
    fn an_injected_unusable_entry_is_left_out_of_the_template() {
        let (chain, user, script) = funded_chain(1);
        let (prev, entry) = chain.unspent(&script)[0].clone();
        let mut bad = signed(
            &chain,
            &user,
            prev,
            &entry,
            entry.value - 5_000,
            script.clone(),
        );
        bad.outputs[0].value = 0;
        resign(&chain, &user, &mut bad, &entry);
        let mut pool = Mempool::new();
        pool.insert_unchecked(bad);
        assert_eq!(pool.len(), 1);
        assert!(pool.candidates(&chain).is_empty());
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        chain
            .template(script, 2, time, pool.candidates(&chain))
            .expect("an injected unusable entry must not fail the template");
        assert_eq!(pool.drop_unusable(&chain), 1);
        assert!(pool.is_empty());
    }

    #[test]
    fn an_oversize_pool_still_yields_a_template() {
        let user = keygen(SchemeId::Falcon512, &[21u8; 32]).unwrap();
        let script = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_crypto::pk_hash(SchemeId::Falcon512, &user.public),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let mut params = NetworkParams::devnet();
        params.coinbase_maturity = 1;
        params.max_block_bytes = 20_000;
        let mut chain = Chain::open(params);
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain.mine(script.clone(), 1, time, vec![], 48).unwrap();
        chain.consider(block, time).unwrap();
        mine_one(&mut chain, script.clone(), 2);
        let mut pool = Mempool::new();
        let mut funded = 0usize;
        for (prev, entry) in chain.unspent(&script) {
            if !entry.coinbase {
                continue;
            }
            let mut tx = signed(
                &chain,
                &user,
                prev,
                &entry,
                entry.value.saturating_sub(8_000),
                script.clone(),
            );
            tx.outputs[0].script = Script::PayToKey {
                scheme: SchemeId::Falcon512,
                pk_hash: canary_crypto::pk_hash(SchemeId::Falcon512, &user.public),
                backup_hash: canary_primitives::Hash::zero(),
            };
            resign(&chain, &user, &mut tx, &entry);
            if pool.insert(&chain, tx).is_ok() {
                funded += 1;
            }
        }
        assert!(funded >= 1, "need at least one pooled spend");
        let picked = pool.candidates(&chain);
        let packed: usize = picked.iter().map(|tx| tx.encode().len()).sum();
        assert!(packed + TEMPLATE_OVERHEAD <= chain.params().max_block_bytes as usize);
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        chain
            .template(script, 3, time, picked)
            .expect("an oversized pool must still produce a template");
    }

    #[test]
    fn packing_leaves_out_transactions_past_the_sigop_limit() {
        let (chain, _user, script) = funded_chain(1);
        let heavy = Tx {
            version: 1,
            inputs: (0..(MAX_SIGOPS + 1))
                .map(|n| TxIn {
                    prev: OutPoint {
                        txid: canary_primitives::Hash([(n % 251) as u8; 32]),
                        vout: n as u32,
                    },
                    sequence: 0,
                    witness: Witness::Standard {
                        scheme: SchemeId::Falcon512,
                        public: vec![1; 8],
                        signature: vec![2; 8],
                    },
                })
                .collect(),
            outputs: vec![TxOut {
                value: 1,
                script: script.clone(),
            }],
            lock_time: 0,
            extra: 0,
        };
        assert!(sigop_count(std::slice::from_ref(&heavy)) > MAX_SIGOPS);
        let packed = pack_for_block(&chain, vec![heavy]);
        assert!(packed.is_empty());
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        chain
            .template(script, 2, time, packed)
            .expect("a pool past the sigop limit must still produce a template");
    }
}

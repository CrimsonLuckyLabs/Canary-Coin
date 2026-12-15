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

use canary_consensus::{is_coinbase, sighash, Chain, OutPoint, Tx, UtxoEntry};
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
}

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
    pub fn candidates(&self, chain: &Chain) -> Vec<Tx> {
        let mut left: Vec<Tx> = self.txs.values().cloned().collect();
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
        if !verify_entry(&entry, &input.witness, &msg, chain) {
            return false;
        }
    }
    true
}

fn verify_entry(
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
                && pk_hash(*scheme, public) == *want
                && verify(*scheme, public, &msg.0, signature).is_ok()
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use canary_primitives::fee_feathers;

    #[test]
    fn one_feather_per_byte_scales() {
        assert_eq!(fee_feathers(897 + 752, 1), Some(897 + 752));
        assert_eq!(
            canary_consensus::NetworkParams::devnet().relay_fee_feathers_per_byte,
            1
        );
    }
}

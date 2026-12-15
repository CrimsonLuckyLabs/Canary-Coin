//! First-seen mempool.
//!
//! A transaction is relayed when its fee, in feathers, is at least
//! `relay_fee_feathers_per_byte` times the canonical encoding length.
//! Consensus itself has no minimum fee. Two transactions that spend the same
//! output cannot both sit in the pool: the first one stays.
//!
//! v0.1 does not accept a transaction whose inputs are only created by
//! another mempool transaction. The parent must already be in a block.

use canary_consensus::{is_coinbase, sighash, Chain, OutPoint, Tx, UtxoEntry};
use canary_primitives::{fee_feathers, Hash};
use std::collections::{HashMap, HashSet};

#[derive(Debug, PartialEq, Eq)]
pub enum MempoolError {
    Coinbase,
    Fee,
    Conflict,
    MissingInput,
    Consensus,
}

pub struct Mempool {
    txs: HashMap<Hash, Tx>,
    spent: HashMap<OutPoint, Hash>,
}

impl Mempool {
    pub fn new() -> Self {
        Self {
            txs: HashMap::new(),
            spent: HashMap::new(),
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

    /// Fee of `tx` in feathers, if every input is in the chain UTXO set.
    pub fn fee(&self, chain: &Chain, tx: &Tx) -> Result<u64, MempoolError> {
        let mut input_sum = 0u64;
        let mut output_sum = 0u64;
        for input in &tx.inputs {
            let entry = chain.utxo(&input.prev).ok_or(MempoolError::MissingInput)?;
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
        for input in &tx.inputs {
            if self.spent.contains_key(&input.prev) || chain.utxo(&input.prev).is_none() {
                return Err(if chain.utxo(&input.prev).is_none() {
                    MempoolError::MissingInput
                } else {
                    MempoolError::Conflict
                });
            }
        }
        let size = tx.encode().len() as u64;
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
        if !witnesses_ok(chain, &tx) {
            return Err(MempoolError::Consensus);
        }
        for input in &tx.inputs {
            self.spent.insert(input.prev.clone(), txid);
        }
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
                for input in &tx.inputs {
                    if self.spent.get(&input.prev) == Some(id) {
                        self.spent.remove(&input.prev);
                    }
                }
            }
        }
    }

    /// Transactions whose inputs are still unspent, in insertion order.
    pub fn candidates(&self, chain: &Chain) -> Vec<Tx> {
        let mut out: Vec<Tx> = self
            .txs
            .values()
            .filter(|tx| {
                tx.inputs
                    .iter()
                    .all(|input| chain.utxo(&input.prev).is_some())
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| a.txid().cmp(&b.txid()));
        out
    }
}

impl Default for Mempool {
    fn default() -> Self {
        Self::new()
    }
}

fn witnesses_ok(chain: &Chain, tx: &Tx) -> bool {
    for (index, input) in tx.inputs.iter().enumerate() {
        let Some(entry) = chain.utxo(&input.prev) else {
            return false;
        };
        let msg = sighash(&chain.genesis(), tx, index, entry.value, &entry.script);
        if !verify_entry(entry, &input.witness, &msg, chain) {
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

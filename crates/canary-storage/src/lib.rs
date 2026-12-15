//! Block storage. On startup the node replays the canonical chain.
//!
//! Witnesses are kept. Deleting them would make the witness commitment fail
//! on the next load, so the node would refuse its own history. A rewritten
//! block still has to pass that commitment, the UTXO commitment, and the
//! proof of work. Rewriting the whole chain with fresh proof of work is
//! still possible for whoever can write this file.

use canary_consensus::{Block, Chain, Error as ConsError, NetworkParams};
use redb::{Database, ReadableTable, TableDefinition};
use std::path::Path;
use thiserror::Error;

const BLOCKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blocks");
const HEIGHTS: TableDefinition<u64, &[u8]> = TableDefinition::new("heights");

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("{0}")]
    Message(String),
    #[error(transparent)]
    Consensus(#[from] ConsError),
}

impl From<redb::DatabaseError> for StoreError {
    fn from(value: redb::DatabaseError) -> Self {
        Self::Message(value.to_string())
    }
}
impl From<redb::TransactionError> for StoreError {
    fn from(value: redb::TransactionError) -> Self {
        Self::Message(value.to_string())
    }
}
impl From<redb::TableError> for StoreError {
    fn from(value: redb::TableError) -> Self {
        Self::Message(value.to_string())
    }
}
impl From<redb::StorageError> for StoreError {
    fn from(value: redb::StorageError) -> Self {
        Self::Message(value.to_string())
    }
}
impl From<redb::CommitError> for StoreError {
    fn from(value: redb::CommitError) -> Self {
        Self::Message(value.to_string())
    }
}

pub struct Store {
    db: Database,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| StoreError::Message(e.to_string()))?;
            }
        }
        let db = Database::create(path)?;
        let write = db.begin_write()?;
        {
            let _ = write.open_table(BLOCKS)?;
            let _ = write.open_table(HEIGHTS)?;
        }
        write.commit()?;
        Ok(Self { db })
    }

    pub fn load(&self, params: NetworkParams) -> Result<Chain, StoreError> {
        let mut chain = Chain::open(params);
        let read = self.db.begin_read()?;
        let heights = read.open_table(HEIGHTS)?;
        let blocks = read.open_table(BLOCKS)?;
        let mut height = 1u64;
        loop {
            let Some(hash_guard) = heights.get(height)? else {
                break;
            };
            let hash = hash_guard.value().to_vec();
            drop(hash_guard);
            let Some(raw_guard) = blocks.get(hash.as_slice())? else {
                break;
            };
            let raw = raw_guard.value().to_vec();
            drop(raw_guard);
            let block = Block::decode(&raw).map_err(|_| StoreError::Message("bad block".into()))?;
            let now = block.header.time;
            chain.consider_stored(block, now)?;
            height += 1;
        }
        Ok(chain)
    }

    pub fn write_canon(&self, chain: &Chain) -> Result<(), StoreError> {
        let write = self.db.begin_write()?;
        {
            let mut blocks = write.open_table(BLOCKS)?;
            let mut heights = write.open_table(HEIGHTS)?;
            for (height, hash) in chain.canon_hashes().iter().enumerate().skip(1) {
                let Some(block) = chain.block(hash) else {
                    continue;
                };
                let raw = block.encode();
                blocks.insert(hash.0.as_slice(), raw.as_slice())?;
                heights.insert(height as u64, hash.0.as_slice())?;
            }
            let tip = chain.height();
            let stale: Vec<u64> = heights
                .range((tip + 1)..)?
                .filter_map(|item| item.ok().map(|(k, _)| k.value()))
                .collect();
            for height in stale {
                heights.remove(height)?;
            }
        }
        write.commit()?;
        Ok(())
    }

    /// Witness deletion is disabled. Stripping a body would fail the witness
    /// commitment when the chain is loaded, so this returns without writing.
    pub fn prune_witnesses(&self, _chain: &Chain, _depth: u64) -> Result<(), StoreError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use canary_consensus::{split_subsidy, subsidy, Script};

    #[test]
    fn a_rewritten_output_is_refused_on_load() {
        let dir = std::env::temp_dir().join(format!("canary-tamper-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.redb");
        let params = NetworkParams::devnet();
        let chain = Chain::open(params.clone());
        let script = Script::PayToKey {
            scheme: canary_primitives::SchemeId::Falcon512,
            pk_hash: canary_primitives::Hash::zero(),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain.mine(script, 1, time, vec![], 48).unwrap();
        let mut live = Chain::open(params.clone());
        live.consider(block, time).unwrap();
        let store = Store::open(&path).unwrap();
        store.write_canon(&live).unwrap();
        drop(store);

        let db = Database::create(&path).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut blocks = write.open_table(BLOCKS).unwrap();
            let hash = live.canon_hashes()[1];
            let raw = blocks.get(hash.0.as_slice()).unwrap().unwrap().value().to_vec();
            let mut decoded = Block::decode(&raw).unwrap();
            let (winner, _, _) = split_subsidy(subsidy(1));
            assert_eq!(decoded.txs[0].outputs[0].value, winner);
            decoded.txs[0].outputs[0].value = winner.saturating_add(1);
            let encoded = decoded.encode();
            drop(blocks.get(hash.0.as_slice()).unwrap());
            blocks.insert(hash.0.as_slice(), encoded.as_slice()).unwrap();
        }
        write.commit().unwrap();
        drop(db);

        let store = Store::open(&path).unwrap();
        let loaded = store.load(params);
        assert!(loaded.is_err(), "edited output must not load");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

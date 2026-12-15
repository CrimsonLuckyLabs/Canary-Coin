//! Block storage. On startup the node replays the canonical chain.
//!
//! After a block is deeper than `prune_witness_depth`, witnesses are deleted.
//! Replay of those blocks uses [`Chain::consider_stored`], which does not
//! check signatures. This database is not authenticated. Anyone who can write
//! it can change history. That limitation is stated in docs/SECURITY.md.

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

    /// Strip witnesses on blocks at least `depth` confirmations behind the tip.
    pub fn prune_witnesses(&self, chain: &Chain, depth: u64) -> Result<(), StoreError> {
        if chain.height() <= depth {
            return Ok(());
        }
        let last = chain.height() - depth;
        let write = self.db.begin_write()?;
        {
            let mut blocks = write.open_table(BLOCKS)?;
            for height in 1..last {
                let Some(hash) = chain.canon_hashes().get(height as usize).copied() else {
                    continue;
                };
                let Some(guard) = blocks.get(hash.0.as_slice())? else {
                    continue;
                };
                let raw = guard.value().to_vec();
                drop(guard);
                let mut block =
                    Block::decode(&raw).map_err(|_| StoreError::Message("bad block".into()))?;
                block.strip_witnesses();
                let encoded = block.encode();
                blocks.insert(hash.0.as_slice(), encoded.as_slice())?;
            }
        }
        write.commit()?;
        Ok(())
    }
}

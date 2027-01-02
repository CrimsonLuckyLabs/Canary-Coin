//! Block storage. On startup the node replays the canonical chain, then any
//! valid block that was not on that chain. Those side blocks stay on disk, so
//! a restart can still switch to them without asking another node.
//!
//! Witnesses are kept. Deleting them would make the witness commitment fail
//! on the next load, so the node would refuse its own history. A rewritten
//! block still has to pass that commitment, the UTXO commitment, parent
//! linkage, and the cheap proof checks. The integer lattice search is not
//! re-run for blocks already on disk. Untrusted blocks still get the full
//! search. Rewriting the whole chain is still possible for whoever can
//! write this file.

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

/// Chain restored from disk. `stopped` is set when a later block was left
/// unapplied. The bytes stay in the database.
pub struct LoadedChain {
    pub chain: Chain,
    pub stopped: Option<String>,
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

    pub fn load(&self, params: NetworkParams) -> Result<LoadedChain, StoreError> {
        self.load_with_progress(params, |_, _| {})
    }

    /// Replay stored blocks. `progress(done, total)` is called with real
    /// heights from this database. `total` is 0 when nothing is stored yet.
    pub fn load_with_progress(
        &self,
        params: NetworkParams,
        mut progress: impl FnMut(u64, u64),
    ) -> Result<LoadedChain, StoreError> {
        let mut chain = Chain::open(params);
        let read = self.db.begin_read()?;
        let heights = read.open_table(HEIGHTS)?;
        let blocks = read.open_table(BLOCKS)?;
        let mut total = 0u64;
        for item in heights.iter()? {
            let (height, _) = item?;
            total = total.max(height.value());
        }
        progress(0, total);
        let mut height = 1u64;
        let mut stopped = None;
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
            let block = match Block::decode(&raw) {
                Ok(block) => block,
                Err(_) => {
                    stopped = Some(format!("height {height}: bad block"));
                    break;
                }
            };
            let now = block.header.time;
            if let Err(err) = chain.consider_stored(block, now) {
                stopped = Some(format!("height {height}: {err}"));
                break;
            }
            progress(height, total);
            height += 1;
        }
        let extra = {
            let mut pending = Vec::new();
            for item in blocks.iter()? {
                let (_hash, raw) = item?;
                pending.push(raw.value().to_vec());
            }
            pending
        };
        drop(heights);
        drop(blocks);
        drop(read);
        restore_resting(&mut chain, extra);
        Ok(LoadedChain { chain, stopped })
    }

    pub fn write_canon(&self, chain: &Chain) -> Result<(), StoreError> {
        let write = self.db.begin_write()?;
        {
            let mut blocks = write.open_table(BLOCKS)?;
            let mut heights = write.open_table(HEIGHTS)?;
            let tip = chain.height();
            let mut rewrite_from = 1u64;
            if tip >= 1 {
                for height in (1..=tip).rev() {
                    let Some(hash) = chain.canon_hashes().get(height as usize) else {
                        break;
                    };
                    let stored = heights.get(height)?;
                    let same = stored
                        .as_ref()
                        .map(|row| row.value() == hash.0.as_slice())
                        .unwrap_or(false);
                    drop(stored);
                    if same {
                        rewrite_from = height + 1;
                        break;
                    }
                }
            }
            for height in rewrite_from..=tip {
                let Some(hash) = chain.canon_hashes().get(height as usize) else {
                    continue;
                };
                let have = blocks.get(hash.0.as_slice())?;
                let missing = have.is_none();
                drop(have);
                if missing {
                    let Some(block) = chain.block(hash) else {
                        continue;
                    };
                    let raw = block.encode();
                    blocks.insert(hash.0.as_slice(), raw.as_slice())?;
                }
                heights.insert(height, hash.0.as_slice())?;
            }
            for block in chain.resting_blocks() {
                let hash = block.hash();
                let have = blocks.get(hash.0.as_slice())?;
                let missing = have.is_none();
                drop(have);
                if missing {
                    let raw = block.encode();
                    blocks.insert(hash.0.as_slice(), raw.as_slice())?;
                }
            }
            let stale: Vec<u64> = heights
                .range((tip + 1)..)?
                .filter_map(|item| item.ok().map(|(k, _)| k.value()))
                .collect();
            for height in stale {
                heights.remove(height)?;
            }
            let mut keep = std::collections::HashSet::new();
            for hash in chain.canon_hashes() {
                keep.insert(hash.0);
            }
            for block in chain.resting_blocks() {
                keep.insert(block.hash().0);
            }
            let drop: Vec<Vec<u8>> = blocks
                .iter()?
                .filter_map(|item| item.ok())
                .map(|(hash, _)| hash.value().to_vec())
                .filter(|hash| hash.len() != 32 || !keep.contains(hash.as_slice()))
                .collect();
            for hash in drop {
                blocks.remove(hash.as_slice())?;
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

/// Put valid off-chain blocks back. A block whose parent is missing waits
/// until that parent has been restored. A block that fails validation is
/// left out of the active set; its bytes stay in the database.
fn restore_resting(chain: &mut Chain, bodies: Vec<Vec<u8>>) {
    let mut pending = Vec::new();
    for raw in bodies {
        let Ok(block) = Block::decode(&raw) else {
            continue;
        };
        if chain.block(&block.hash()).is_some() {
            continue;
        }
        pending.push(block);
    }
    for _ in 0..=pending.len() {
        if pending.is_empty() {
            break;
        }
        let mut later = Vec::new();
        let mut moved = false;
        for block in pending {
            if chain.block(&block.header.prev).is_none() {
                later.push(block);
                continue;
            }
            // Use a clock at least as late as the current tip. A side block
            // stamped earlier than the tip must not make a later rollback
            // treat those tip blocks as too far in the future.
            let now = block.header.time.max(chain.tip_time());
            if chain.consider_stored(block, now).is_ok() {
                moved = true;
            }
        }
        pending = later;
        if !moved {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use canary_consensus::{
        sighash, split_subsidy, subsidy, Block, OutPoint, Script, Tx, TxIn, TxOut, UtxoEntry,
        Witness,
    };
    use canary_crypto::{keygen, mnemonic_from_phrase, sign, subseed};
    use canary_primitives::SchemeId;

    const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

    fn reload(params: &NetworkParams, live: &Chain, label: &str) -> Chain {
        let dir = std::env::temp_dir().join(format!(
            "canary-reload-{}-{}-{}",
            label,
            std::process::id(),
            live.height()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.redb");
        let store = Store::open(&path).unwrap();
        store.write_canon(live).unwrap();
        drop(store);
        let store = Store::open(&path).unwrap();
        let loaded = store.load(params.clone()).unwrap_or_else(|err| {
            panic!("{label} reload failed at height {}: {err}", live.height())
        });
        assert!(
            loaded.stopped.is_none(),
            "{label} stopped early: {}",
            loaded.stopped.unwrap_or_default()
        );
        let loaded = loaded.chain;
        assert_eq!(loaded.height(), live.height(), "{label} height");
        assert_eq!(loaded.tip(), live.tip(), "{label} tip");
        drop(store);
        let store = Store::open(&path).unwrap();
        let again = store.load(params.clone()).unwrap();
        assert!(again.stopped.is_none(), "{label} second restart");
        assert_eq!(again.chain.tip(), live.tip(), "{label} second restart");
        let _ = std::fs::remove_dir_all(&dir);
        loaded
    }

    fn key_at(index: u32) -> canary_crypto::Keypair {
        let parsed = mnemonic_from_phrase(PHRASE).unwrap();
        let master = parsed.to_seed("");
        let seed = subseed(&master, SchemeId::Falcon512, index);
        keygen(SchemeId::Falcon512, &seed).unwrap()
    }

    fn script_of(key: &canary_crypto::Keypair, backup: &canary_crypto::Keypair) -> Script {
        Script::PayToKey {
            scheme: key.scheme,
            pk_hash: canary_crypto::pk_hash(key.scheme, &key.public),
            backup_hash: canary_crypto::backup_hash(&backup.public),
        }
    }

    fn connect(chain: &mut Chain, block: Block) {
        let now = block.header.time;
        chain
            .consider(block, now)
            .unwrap_or_else(|err| panic!("connect at {}: {err}", chain.height()));
    }

    fn pay(
        chain: &Chain,
        from: &canary_crypto::Keypair,
        prev: OutPoint,
        entry: &UtxoEntry,
        outputs: Vec<TxOut>,
    ) -> Tx {
        let mut tx = Tx {
            version: 1,
            inputs: vec![TxIn {
                prev,
                sequence: 0,
                witness: Witness::Empty,
            }],
            outputs,
            lock_time: 0,
            extra: 0,
            output_tokens: Vec::new(),
            token_op: canary_consensus::TokenOp::Transfer,
        };
        let msg = sighash(&chain.genesis(), &tx, 0, entry.value, &entry.script);
        let sig = sign(from.scheme, &from.secret, &msg.0).unwrap();
        tx.inputs[0].witness = Witness::Standard {
            scheme: from.scheme,
            public: from.public.clone(),
            signature: sig,
        };
        tx
    }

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
            let raw = blocks
                .get(hash.0.as_slice())
                .unwrap()
                .unwrap()
                .value()
                .to_vec();
            let mut decoded = Block::decode(&raw).unwrap();
            let (winner, _, _) = split_subsidy(subsidy(1));
            assert_eq!(decoded.txs[0].outputs[0].value, winner);
            decoded.txs[0].outputs[0].value = winner.saturating_add(1);
            let encoded = decoded.encode();
            drop(blocks.get(hash.0.as_slice()).unwrap());
            blocks
                .insert(hash.0.as_slice(), encoded.as_slice())
                .unwrap();
        }
        write.commit().unwrap();
        drop(db);

        let store = Store::open(&path).unwrap();
        let loaded = store.load(params).unwrap();
        assert!(
            loaded.stopped.is_some(),
            "edited output must not be applied"
        );
        assert_eq!(loaded.chain.height(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_rejected_later_block_keeps_the_prefix() {
        let params = NetworkParams::devnet();
        let payout = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_primitives::Hash::zero(),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let mut chain = Chain::open(params.clone());
        for extra in 1..3 {
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain.mine(payout.clone(), extra, time, vec![], 48).unwrap();
            let now = block.header.time;
            chain.consider(block, now).unwrap();
        }
        assert_eq!(chain.height(), 2);
        let dir = std::env::temp_dir().join(format!("canary-prefix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.redb");
        let store = Store::open(&path).unwrap();
        store.write_canon(&chain).unwrap();
        drop(store);
        let db = Database::create(&path).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut blocks = write.open_table(BLOCKS).unwrap();
            let hash = chain.canon_hashes()[2];
            let raw = blocks
                .get(hash.0.as_slice())
                .unwrap()
                .unwrap()
                .value()
                .to_vec();
            let mut decoded = Block::decode(&raw).unwrap();
            decoded.txs[0].outputs[0].value = decoded.txs[0].outputs[0].value.saturating_add(1);
            let encoded = decoded.encode();
            drop(blocks.get(hash.0.as_slice()).unwrap());
            blocks
                .insert(hash.0.as_slice(), encoded.as_slice())
                .unwrap();
        }
        write.commit().unwrap();
        drop(db);
        let store = Store::open(&path).unwrap();
        let loaded = store.load(params).unwrap();
        assert_eq!(loaded.chain.height(), 1);
        assert!(loaded.chain.block(&chain.canon_hashes()[1]).is_some());
        let stopped = loaded.stopped.expect("second block rejected");
        assert!(stopped.contains("height 2"), "{stopped}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_fresh_datadir_loads_and_keeps_reward_ids_unique() {
        let params = NetworkParams::devnet();
        assert_eq!(params.coinbase_unique_from, 1);
        let dir = std::env::temp_dir().join(format!("canary-fresh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.redb");
        let store = Store::open(&path).unwrap();
        let loaded = store.load(params.clone()).unwrap();
        assert!(loaded.stopped.is_none());
        assert_eq!(loaded.chain.height(), 0);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);

        let payout = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_primitives::Hash::zero(),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let mut chain = Chain::open(params.clone());
        let mut ids = Vec::new();
        for _ in 0..2 {
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain.mine(payout.clone(), 1, time, vec![], 48).unwrap();
            ids.push(block.txs[0].txid());
            connect(&mut chain, block);
        }
        assert_ne!(ids[0], ids[1]);
        assert_eq!(
            chain.block(&chain.canon_hashes()[1]).unwrap().txs[0].extra >> 32,
            1
        );
        assert_eq!(
            chain.block(&chain.canon_hashes()[2]).unwrap().txs[0].extra >> 32,
            2
        );
        let loaded = reload(&params, &chain, "fresh");
        assert_eq!(loaded.height(), 2);
        assert_ne!(
            loaded.block(&loaded.canon_hashes()[1]).unwrap().txs[0].txid(),
            loaded.block(&loaded.canon_hashes()[2]).unwrap().txs[0].txid()
        );
    }

    #[test]
    fn a_chain_with_a_spend_and_later_blocks_reloads() {
        let alice_key = key_at(1);
        let alice_backup = key_at(2);
        let bob_key = key_at(3);
        let bob_backup = key_at(4);
        let alice = script_of(&alice_key, &alice_backup);
        let bob = script_of(&bob_key, &bob_backup);
        let params = NetworkParams::devnet();
        let mut chain = Chain::open(params.clone());
        let mined = {
            let time = chain.tip_time() + params.target_spacing_ms;
            chain.mine(alice.clone(), 1, time, vec![], 48).unwrap()
        };
        connect(&mut chain, mined);
        let notes = chain.unspent(&alice);
        let (prev, entry) = notes[0].clone();
        let sent = entry.value / 2;
        let tx = pay(
            &chain,
            &alice_key,
            prev,
            &entry,
            vec![
                TxOut {
                    value: sent,
                    script: bob.clone(),
                },
                TxOut {
                    value: entry.value - sent - 10_000,
                    script: alice.clone(),
                },
            ],
        );
        let spending = {
            let time = chain.tip_time() + params.target_spacing_ms;
            chain.mine(bob.clone(), 2, time, vec![tx], 48).unwrap()
        };
        connect(&mut chain, spending);
        for extra in 3..25 {
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain.mine(alice.clone(), extra, time, vec![], 48).unwrap();
            connect(&mut chain, block);
        }
        let loaded = reload(&params, &chain, "spend");
        assert_eq!(loaded.balance(&bob), chain.balance(&bob));
        assert_eq!(loaded.balance(&alice), chain.balance(&alice));
        assert_eq!(loaded.tip_work(), chain.tip_work());
        assert!(loaded.balance(&bob) > 0);

        let change = loaded.unspent(&alice);
        let (prev, entry) = change
            .iter()
            .find(|(_, e)| !e.coinbase)
            .expect("change")
            .clone();
        let again = entry.value / 2;
        let second = pay(
            &loaded,
            &alice_key,
            prev,
            &entry,
            vec![
                TxOut {
                    value: again,
                    script: bob.clone(),
                },
                TxOut {
                    value: entry.value - again - 10_000,
                    script: alice.clone(),
                },
            ],
        );
        let mut chain = loaded;
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain
            .mine(alice.clone(), 40, time, vec![second], 48)
            .unwrap();
        connect(&mut chain, block);
        let loaded = reload(&params, &chain, "change-spent");
        assert_eq!(loaded.balance(&bob), chain.balance(&bob));
    }

    #[test]
    fn a_reorg_after_repeated_coinbase_txids_reloads() {
        let mut params = NetworkParams::devnet();
        // A genesis restart tags every height, so new blocks do not repeat a
        // reward id. This chain is the old counter, and disconnect still has
        // to restore the output that a repeated id overwrote.
        params.coinbase_unique_from = 10_000;
        let payout = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_primitives::Hash::zero(),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let mut chain = Chain::open(params.clone());
        for _ in 0..4 {
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain.mine(payout.clone(), 0, time, vec![], 48).unwrap();
            connect(&mut chain, block);
        }
        let parent = chain.canon_hashes()[chain.height() as usize - 1];
        let old_tip = chain.tip();
        let mut switched = false;
        for extra in 7..80 {
            let time = chain.tip_time() + params.target_spacing_ms;
            let rival = chain
                .mine_on(&parent, payout.clone(), extra, time, vec![], 64)
                .unwrap();
            let now = rival.header.time;
            let apply = chain.consider(rival, now).unwrap();
            if apply.result == canary_consensus::ApplyResult::Reorg {
                switched = true;
                break;
            }
        }
        assert!(switched, "rival never beat {old_tip}");
        assert_ne!(chain.tip(), old_tip);
        assert_eq!(chain.height(), 4);
        let loaded = reload(&params, &chain, "reorg");
        assert!(
            loaded.block(&old_tip).is_some(),
            "the replaced tip was not stored"
        );
    }

    #[test]
    fn a_side_branch_is_still_there_after_restart() {
        let params = NetworkParams::devnet();
        let payout = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_primitives::Hash::zero(),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let mut main = Chain::open(params.clone());
        for extra in 1..3 {
            let time = main.tip_time() + params.target_spacing_ms;
            let block = main.mine(payout.clone(), extra, time, vec![], 64).unwrap();
            connect(&mut main, block);
        }
        let mut other = Chain::open(params.clone());
        let mut rival = Vec::new();
        for extra in 4..7 {
            let time = other.tip_time() + params.target_spacing_ms;
            let block = other.mine(payout.clone(), extra, time, vec![], 64).unwrap();
            connect(&mut other, block.clone());
            rival.push(block);
        }
        let first = rival[0].clone();
        let side = first.hash();
        let apply = main.consider(first.clone(), first.header.time).unwrap();
        assert_eq!(apply.result, canary_consensus::ApplyResult::Side);
        let loaded = reload(&params, &main, "side");
        assert!(
            loaded.block(&side).is_some(),
            "side block missing after restart"
        );
        assert_eq!(loaded.tip(), main.tip());
        let mut chain = loaded;
        let mut won = false;
        for block in rival.into_iter().skip(1) {
            let now = block.header.time;
            let apply = chain.consider(block, now).unwrap();
            if apply.result == canary_consensus::ApplyResult::Reorg {
                won = true;
            }
        }
        assert!(won, "stored side branch never became the tip");
        assert_eq!(chain.tip(), other.tip());
        assert_eq!(chain.height(), 3);
    }

    #[test]
    fn stored_reload_matches_live_chain_and_reports_real_progress() {
        let params = NetworkParams::devnet();
        let payout = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_primitives::Hash::zero(),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let mut live = Chain::open(params.clone());
        for extra in 1..9 {
            let time = live.tip_time() + params.target_spacing_ms;
            let block = live.mine(payout.clone(), extra, time, vec![], 48).unwrap();
            connect(&mut live, block);
        }
        let dir = std::env::temp_dir().join(format!("canary-fast-reload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.redb");
        let store = Store::open(&path).unwrap();
        store.write_canon(&live).unwrap();
        drop(store);

        let store = Store::open(&path).unwrap();
        let mut seen = Vec::new();
        let started = std::time::Instant::now();
        let loaded = store
            .load_with_progress(params.clone(), |done, total| seen.push((done, total)))
            .unwrap();
        let elapsed = started.elapsed();
        assert!(loaded.stopped.is_none());
        assert_eq!(loaded.chain.tip(), live.tip());
        assert_eq!(loaded.chain.height(), live.height());
        assert_eq!(loaded.chain.tip_work(), live.tip_work());
        let mut live_utxo: Vec<_> = live
            .utxos()
            .map(|(op, entry)| (op.clone(), entry.clone()))
            .collect();
        let mut loaded_utxo: Vec<_> = loaded
            .chain
            .utxos()
            .map(|(op, entry)| (op.clone(), entry.clone()))
            .collect();
        live_utxo.sort_by(|a, b| a.0.txid.cmp(&b.0.txid).then(a.0.vout.cmp(&b.0.vout)));
        loaded_utxo.sort_by(|a, b| a.0.txid.cmp(&b.0.txid).then(a.0.vout.cmp(&b.0.vout)));
        assert_eq!(loaded_utxo, live_utxo);
        assert_eq!(seen.first().copied(), Some((0, 8)));
        assert_eq!(seen.last().copied(), Some((8, 8)));
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "stored reload took {elapsed:?}"
        );

        let mut full = Chain::open(params);
        for height in 1..=live.height() {
            let hash = live.canon_hashes()[height as usize];
            let block = live.block(&hash).unwrap().clone();
            full.consider(block.clone(), block.header.time).unwrap();
        }
        assert_eq!(full.tip(), loaded.chain.tip());
        assert_eq!(full.tip_work(), loaded.chain.tip_work());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_save_drops_block_rows_the_chain_no_longer_keeps() {
        let dir = std::env::temp_dir().join(format!("canary-drop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.redb");
        let params = NetworkParams::devnet();
        let payout = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_primitives::Hash::zero(),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let mut chain = Chain::open(params);
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain.mine(payout, 1, time, vec![], 48).unwrap();
        connect(&mut chain, block);
        let store = Store::open(&path).unwrap();
        store.write_canon(&chain).unwrap();
        drop(store);

        let junk = [0x11u8; 32];
        let db = Database::create(&path).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut blocks = write.open_table(BLOCKS).unwrap();
            blocks.insert(junk.as_slice(), b"old".as_slice()).unwrap();
        }
        write.commit().unwrap();
        drop(db);

        let store = Store::open(&path).unwrap();
        store.write_canon(&chain).unwrap();
        drop(store);
        let db = Database::create(&path).unwrap();
        let read = db.begin_read().unwrap();
        let blocks = read.open_table(BLOCKS).unwrap();
        assert!(blocks.get(junk.as_slice()).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_restart_rebuilds_token_balances() {
        use canary_consensus::{token_id, TokenHold, TokenOp, TOKEN_CARRIER_FEATHERS};

        let mut params = NetworkParams::devnet();
        params.tokens_activation_mtp_ms = Some(0);
        let alice = key_at(1);
        let backup = key_at(101);
        let script = script_of(&alice, &backup);
        let mut live = Chain::open(params.clone());
        let time = live.tip_time() + params.target_spacing_ms;
        let first = live.mine(script.clone(), 1, time, vec![], 48).unwrap();
        connect(&mut live, first);
        let (prev, entry) = live.unspent(&script)[0].clone();
        let id = token_id(
            &live.genesis(),
            &prev.txid,
            prev.vout,
            "Disk",
            "DISK",
            8,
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
            output_tokens: vec![Some(TokenHold { id, amount: 8 }), None],
            token_op: TokenOp::Issue {
                name: "Disk".into(),
                ticker: "DISK".into(),
                supply: 8,
            },
        };
        let msg = sighash(&live.genesis(), &issue, 0, entry.value, &entry.script);
        let signature = sign(alice.scheme, &alice.secret, &msg.0).unwrap();
        issue.inputs[0].witness = Witness::Standard {
            scheme: alice.scheme,
            public: alice.public.clone(),
            signature,
        };
        let time = live.tip_time() + params.target_spacing_ms;
        let block = live.mine(script.clone(), 2, time, vec![issue], 48).unwrap();
        connect(&mut live, block);
        assert_eq!(live.token_balance(&script, &id), 8);
        let loaded = reload(&params, &live, "tokens");
        assert_eq!(loaded.token_balance(&script, &id), 8);
        assert_eq!(loaded.token(&id).unwrap().supply, 8);
        assert_eq!(loaded.token(&id).unwrap().creator, script);
    }
}

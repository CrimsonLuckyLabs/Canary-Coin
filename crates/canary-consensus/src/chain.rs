//! In-memory chain. Storage replays blocks through [`Chain::consider`].
//!
//! Fork choice is cumulative work, with the lower header hash as the tie
//! break. A failed reorg rolls back to the ancestor and reconnects the
//! previous canonical blocks.

use crate::error::Error;
use crate::rules::{
    advance_canary, block_work, bounty_script, coinbase_extra_ok, emergency_spend_allowed,
    median_time_past, required_work_for, split_subsidy, tag_coinbase_extra, CanaryState,
    CanaryStatus, NetworkParams,
};
use crate::tokens::{
    token_id, token_script_ok, token_shape_ok, TokenHold, TokenOp, TokenRecord,
    MAX_TOKEN_IDS_PER_TX, TOKEN_CARRIER_FEATHERS,
};
use crate::types::{
    is_coinbase, merkle_root, sighash, sigop_count, utxo_commitment, utxo_commitment_v2,
    witness_commitment, Block, Header, OutPoint, Script, TreasuryKind, Tx, TxIn, TxOut, Witness,
    MAX_SIGOPS,
};
use canary_pow::{verify, verify_stored};
use canary_primitives::{Hash, SchemeId};
use num_bigint::BigUint;
use std::collections::{HashMap, HashSet, VecDeque};

/// Deepest reorg a node will apply. Checked before any tip is disconnected.
pub const MAX_REORG_DEPTH: usize = 10_000;
const MAX_ORPHANS: usize = 32;
/// Side blocks kept in memory and written beside the canonical chain.
const MAX_RESTING: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtxoEntry {
    pub value: u64,
    pub script: Script,
    pub height: u64,
    pub coinbase: bool,
    /// Tokens locked on this output. `None` for every output created before
    /// the token upgrade, and for plain CANARY outputs after it.
    pub token: Option<TokenHold>,
}

#[derive(Clone)]
struct Undo {
    spent: Vec<(OutPoint, UtxoEntry)>,
    inserted: Vec<OutPoint>,
    /// Entries overwritten by `inserted`. A coinbase can repeat a txid, and the
    /// map keeps only the new entry. Disconnect has to put the previous one back,
    /// or a reorg seals a root that replay will reject.
    replaced: Vec<(OutPoint, UtxoEntry)>,
    canary_before: CanaryState,
    /// Token records this block changed, with the value from before the block.
    /// `None` means the block created the record.
    tokens_touched: Vec<(Hash, Option<TokenRecord>)>,
}

struct Delta {
    fee: u64,
    spent: Vec<(OutPoint, UtxoEntry)>,
    inserted: Vec<(OutPoint, UtxoEntry)>,
    tripped: [bool; 4],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyResult {
    Extended,
    Reorg,
    Side,
    Duplicate,
    Orphan,
}

#[derive(Debug)]
pub struct Apply {
    pub result: ApplyResult,
    /// Non-coinbase transactions removed from the canonical chain by a reorg.
    pub disconnected: Vec<Tx>,
}

struct ParentView {
    recent: Vec<Header>,
    parent_height: u64,
    anchor: Option<Header>,
    /// Height and header of the difficulty upgrade anchor on the parent's
    /// chain, when the upgrade applies to the parent's child.
    upgrade_anchor: Option<(u64, Header)>,
    /// The same for the ASERT retune.
    retune_anchor: Option<(u64, Header)>,
}

#[derive(Clone)]
pub struct Chain {
    params: NetworkParams,
    genesis: Hash,
    blocks: HashMap<Hash, Block>,
    work: HashMap<Hash, BigUint>,
    height_of: HashMap<Hash, u64>,
    canon: Vec<Hash>,
    tip: Hash,
    height: u64,
    utxo: HashMap<OutPoint, UtxoEntry>,
    by_script: HashMap<Script, HashSet<OutPoint>>,
    undo: HashMap<Hash, Undo>,
    tx_loc: HashMap<Hash, Hash>,
    canary: CanaryState,
    tokens: HashMap<Hash, TokenRecord>,
    orphans: HashMap<Hash, Block>,
    /// Insertion order for [`Self::orphans`]. Oldest hashes sit at the front.
    orphan_order: VecDeque<Hash>,
    #[cfg(test)]
    reorg_limit: usize,
    #[cfg(test)]
    resting_cap: usize,
}

impl Chain {
    pub fn open(params: NetworkParams) -> Self {
        let block = params.genesis_block();
        let hash = block.hash();
        let tx = block.txs[0].clone();
        let mut chain = Self {
            params,
            genesis: hash,
            blocks: HashMap::new(),
            work: HashMap::new(),
            height_of: HashMap::new(),
            canon: Vec::new(),
            tip: hash,
            height: 0,
            utxo: HashMap::new(),
            by_script: HashMap::new(),
            undo: HashMap::new(),
            tx_loc: HashMap::new(),
            canary: CanaryState::launch(),
            tokens: HashMap::new(),
            orphans: HashMap::new(),
            orphan_order: VecDeque::new(),
            #[cfg(test)]
            reorg_limit: MAX_REORG_DEPTH,
            #[cfg(test)]
            resting_cap: MAX_RESTING,
        };
        chain.blocks.insert(hash, block);
        chain.work.insert(hash, BigUint::from(0u32));
        chain.height_of.insert(hash, 0);
        chain.canon.push(hash);
        chain.tx_loc.insert(tx.txid(), hash);
        chain.insert_utxo(
            OutPoint {
                txid: tx.txid(),
                vout: 0,
            },
            UtxoEntry {
                value: tx.outputs[0].value,
                script: Script::Null,
                height: 0,
                coinbase: true,
                token: None,
            },
        );
        chain
    }

    /// Issued tokens on the active chain.
    pub fn tokens(&self) -> &HashMap<Hash, TokenRecord> {
        &self.tokens
    }

    pub fn token(&self, id: &Hash) -> Option<&TokenRecord> {
        self.tokens.get(id)
    }

    /// True when the next block on the tip may carry token transactions.
    pub fn tokens_active(&self) -> bool {
        self.params
            .tokens_active_after_mtp(self.tip_median_time_past())
    }

    /// True when the next block on the tip may carry contract outputs.
    pub fn contracts_active(&self) -> bool {
        self.params
            .contracts_active_after_mtp(self.tip_median_time_past())
    }

    /// True when the next block on the tip uses the ladder spend and bounty rules.
    pub fn ladder_active(&self) -> bool {
        self.params
            .ladder_active_after_mtp(self.tip_median_time_past())
    }

    /// True when the next block on the tip must carry the reduction commitment
    /// and canonical Falcon signatures. Same median-time switch as the ladder.
    pub fn upgrade_rules_active(&self) -> bool {
        self.params
            .upgrade_rules_after_mtp(self.tip_median_time_past())
    }

    /// True when a child of the current tip must bind the lattice reduction.
    pub fn reduction_bound(&self) -> bool {
        self.upgrade_rules_active()
    }

    fn reduction_bound_on(&self, parent: &Hash) -> Result<bool, Error> {
        let view = self.parent_view(parent)?;
        Ok(self
            .params
            .upgrade_rules_after_mtp(median_time_past(&view.recent)))
    }

    /// Active scheme that is not tripped or disabled, or the last scheme.
    pub fn healthy_scheme(&self) -> canary_primitives::SchemeId {
        crate::rules::healthy_scheme(&self.canary)
    }

    /// Check one input's witness, including contract covenants.
    pub fn check_input(
        &self,
        tx: &Tx,
        entry: &UtxoEntry,
        witness: &Witness,
        sighash: &Hash,
        height: u64,
        index: usize,
    ) -> Result<(), Error> {
        if crate::contracts::contract_script_ok(&entry.script) {
            if !self.contracts_active() {
                return Err(Error::Tx);
            }
            return crate::contracts::check_contract_input(
                tx,
                index,
                &entry.script,
                entry.value,
                &entry.token,
                witness,
                sighash,
                height,
                &self.canary,
                &self.params,
                self.ladder_active(),
                self.upgrade_rules_active(),
            );
        }
        check_witness(
            &entry.script,
            witness,
            sighash,
            &self.canary,
            &self.params,
            self.ladder_active(),
            self.upgrade_rules_active(),
        )
    }

    /// Token rules for one transaction whose inputs are already resolved.
    /// The mempool uses this with chain outputs and earlier mempool outputs.
    /// `issued_here` holds tokens issued by those earlier mempool transactions.
    pub fn check_tx_tokens(
        &self,
        tx: &Tx,
        inputs: &[UtxoEntry],
        issued_here: &HashMap<Hash, TokenRecord>,
    ) -> Result<(), Error> {
        if tx.version == 2 && !self.tokens_active() {
            return Err(Error::Tx);
        }
        if !token_shape_ok(tx) {
            return Err(Error::Tx);
        }
        let resolved: Vec<(OutPoint, UtxoEntry)> = tx
            .inputs
            .iter()
            .zip(inputs.iter())
            .map(|(input, entry)| (input.prev.clone(), entry.clone()))
            .collect();
        if resolved.len() != tx.inputs.len() {
            return Err(Error::Tx);
        }
        self.check_tokens(tx, &resolved, issued_here, self.height().saturating_add(1))
    }

    /// Creation checks for contract outputs. Spends are checked with [`Self::check_input`].
    pub fn check_tx_contracts(&self, tx: &Tx, height: u64) -> Result<(), Error> {
        let contracts_on = self.contracts_active();
        for (vout, out) in tx.outputs.iter().enumerate() {
            if !crate::contracts::contract_script_ok(&out.script) {
                continue;
            }
            if !contracts_on || !crate::contracts::contract_create_ok(&out.script, height) {
                return Err(Error::Tx);
            }
            if let Script::Swap {
                offer_id,
                offer_amount,
                ..
            } = &out.script
            {
                let hold = tx.output_token(vout);
                let offered = if offer_id.is_zero() {
                    hold.is_none() && out.value == *offer_amount
                } else {
                    hold.is_some_and(|hold| hold.id == *offer_id && hold.amount == *offer_amount)
                };
                if !offered {
                    return Err(Error::Tx);
                }
            }
        }
        if !contracts_on
            && tx.inputs.iter().any(|input| {
                self.utxo
                    .get(&input.prev)
                    .is_some_and(|entry| crate::contracts::contract_script_ok(&entry.script))
            })
        {
            return Err(Error::Tx);
        }
        Ok(())
    }

    /// Sum of `id` held by `script` in the confirmed UTXO set.
    pub fn token_balance(&self, script: &Script, id: &Hash) -> u64 {
        self.unspent(script)
            .into_iter()
            .filter_map(|(_, entry)| entry.token)
            .filter(|hold| hold.id == *id)
            .try_fold(0u64, |acc, hold| acc.checked_add(hold.amount))
            .unwrap_or(u64::MAX)
    }

    pub fn params(&self) -> &NetworkParams {
        &self.params
    }

    pub fn genesis(&self) -> Hash {
        self.genesis
    }

    pub fn tip(&self) -> Hash {
        self.tip
    }

    /// Cumulative work of the active tip. Replay tests compare this with a
    /// full verification of the same blocks.
    pub fn tip_work(&self) -> BigUint {
        self.work
            .get(&self.tip)
            .cloned()
            .unwrap_or_else(|| BigUint::from(0u32))
    }

    /// Cumulative work as lowercase hex, for the peer status exchange.
    pub fn tip_work_hex(&self) -> String {
        self.tip_work().to_str_radix(16)
    }

    fn reorg_limit(&self) -> usize {
        #[cfg(test)]
        {
            self.reorg_limit
        }
        #[cfg(not(test))]
        {
            MAX_REORG_DEPTH
        }
    }

    fn resting_cap(&self) -> usize {
        #[cfg(test)]
        {
            self.resting_cap
        }
        #[cfg(not(test))]
        {
            MAX_RESTING
        }
    }

    /// Cheap header checks that do not re-run the lattice search.
    /// Shape, norm bound, and lottery still run. Used when a peer sends
    /// headers ahead of the bodies.
    pub fn header_cheap_ok(&self, header: &Header) -> bool {
        if header.version != 1 || header.network_id != self.params.network_id {
            return false;
        }
        let bound = match self.parent_view(&header.prev) {
            Ok(view) => self
                .params
                .upgrade_rules_after_mtp(median_time_past(&view.recent)),
            // The parent is not stored yet. Accept either aux rule; the full
            // check runs once the parent is known.
            Err(_) => !header.aux.is_zero(),
        };
        if bound {
            if header.aux.is_zero() {
                return false;
            }
        } else if !header.aux.is_zero() {
            return false;
        }
        let seed = header.lattice_seed_for(bound);
        verify_stored(
            &seed.0,
            header.dimension,
            header.f_millis,
            &header.vector,
            &header.hash(),
            &header.lottery_target,
        )
        .is_ok()
    }

    pub fn canon_hashes(&self) -> &[Hash] {
        &self.canon
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    /// Median time past of the tip: the median timestamp of the tip and up
    /// to ten ancestors. The next block must be later than this.
    pub fn tip_median_time_past(&self) -> u64 {
        self.parent_view(&self.tip)
            .map(|view| median_time_past(&view.recent))
            .unwrap_or(0)
    }

    /// Height of the difficulty upgrade anchor on the canonical chain, when
    /// the upgrade applies to the next block.
    pub fn difficulty_upgrade_anchor(&self) -> Option<u64> {
        self.parent_view(&self.tip)
            .ok()
            .and_then(|view| view.upgrade_anchor.map(|(height, _)| height))
    }

    /// Height of the ASERT retune anchor on the canonical chain, when the
    /// retune applies to the next block.
    pub fn asert_retune_anchor(&self) -> Option<u64> {
        self.parent_view(&self.tip)
            .ok()
            .and_then(|view| view.retune_anchor.map(|(height, _)| height))
    }

    pub fn tip_time(&self) -> u64 {
        self.blocks
            .get(&self.tip)
            .map(|b| b.header.time)
            .unwrap_or(0)
    }

    pub fn canary(&self) -> &CanaryState {
        &self.canary
    }

    /// Test-only: disable a primary scheme so backup spends can be checked
    /// without mining a honeypot trip.
    #[cfg(test)]
    pub fn disable_scheme_for_tests(&mut self, scheme: SchemeId) {
        self.canary.disabled[scheme as u8 as usize] = true;
    }

    /// Undo the tip when its bytes never reached disk, and drop that block
    /// from the index so memory matches the file.
    pub fn drop_unsaved_tip(&mut self, hash: Hash) -> Result<(), Error> {
        if self.tip != hash || self.height == 0 {
            return Err(Error::BadParent);
        }
        self.disconnect_tip()?;
        self.forget_side(&hash);
        Ok(())
    }

    /// Move the tip back to a block that is still in the index. Used when a
    /// reorg reached memory and the following save did not.
    pub fn restore_saved_tip(&mut self, tip: Hash, now: u64) -> Result<(), Error> {
        if self.tip == tip {
            return Ok(());
        }
        if !self.blocks.contains_key(&tip) {
            return Err(Error::BadParent);
        }
        self.reorg_to(tip, now, true, false, false)?;
        Ok(())
    }

    /// Forget a side block that was never written.
    pub fn forget_side(&mut self, hash: &Hash) {
        if self.height_of.contains_key(hash) {
            return;
        }
        self.blocks.remove(hash);
        self.work.remove(hash);
    }

    pub fn block(&self, hash: &Hash) -> Option<&Block> {
        self.blocks.get(hash)
    }

    /// Valid blocks that are not on the active chain. They stay available for
    /// a later reorg and for serving to peers after a restart.
    pub fn resting_blocks(&self) -> Vec<Block> {
        self.blocks
            .iter()
            .filter(|(hash, _)| !self.height_of.contains_key(*hash))
            .map(|(_, block)| block.clone())
            .collect()
    }

    pub fn height_of_hash(&self, hash: &Hash) -> Option<u64> {
        self.height_of.get(hash).copied()
    }

    pub fn header_at(&self, height: u64) -> Option<&Header> {
        self.canon
            .get(height as usize)
            .and_then(|h| self.blocks.get(h))
            .map(|b| &b.header)
    }

    pub fn tx_block(&self, txid: &Hash) -> Option<Hash> {
        self.tx_loc.get(txid).copied()
    }

    pub fn utxo(&self, op: &OutPoint) -> Option<&UtxoEntry> {
        self.utxo.get(op)
    }

    pub fn utxos(&self) -> impl Iterator<Item = (&OutPoint, &UtxoEntry)> {
        self.utxo.iter()
    }

    pub fn balance(&self, script: &Script) -> u64 {
        self.unspent(script)
            .into_iter()
            .fold(0u64, |acc, (_, e)| acc.saturating_add(e.value))
    }

    pub fn unspent(&self, script: &Script) -> Vec<(OutPoint, UtxoEntry)> {
        let Some(set) = self.by_script.get(script) else {
            return Vec::new();
        };
        let mut out: Vec<_> = set
            .iter()
            .filter_map(|op| self.utxo.get(op).map(|e| (op.clone(), e.clone())))
            .collect();
        out.sort_by(|a, b| a.0.txid.cmp(&b.0.txid).then(a.0.vout.cmp(&b.0.vout)));
        out
    }

    pub fn mine(
        &self,
        payout: Script,
        extra: u64,
        time: u64,
        txs: Vec<Tx>,
        max_nonces: u64,
    ) -> Result<Block, Error> {
        self.mine_on(&self.tip, payout, extra, time, txs, max_nonces)
    }

    pub fn mine_on(
        &self,
        parent: &Hash,
        payout: Script,
        extra: u64,
        time: u64,
        txs: Vec<Tx>,
        max_nonces: u64,
    ) -> Result<Block, Error> {
        let mut block = self.assemble(parent, payout, extra, time, txs)?;
        let bind = self.reduction_bound_on(&block.header.prev)?;
        if !block.header.try_seal_for(max_nonces, bind) {
            return Err(Error::NoProof);
        }
        Ok(block)
    }

    /// Header and body for the next block, with the UTXO commitment set and
    /// the proof left empty. Workers search nonces on copies of the header.
    pub fn template(
        &self,
        payout: Script,
        extra: u64,
        time: u64,
        txs: Vec<Tx>,
    ) -> Result<Block, Error> {
        self.assemble(&self.tip, payout, extra, time, txs)
    }

    fn assemble(
        &self,
        parent: &Hash,
        payout: Script,
        extra: u64,
        time: u64,
        txs: Vec<Tx>,
    ) -> Result<Block, Error> {
        if !matches!(payout, Script::PayToKey { .. } | Script::Vault { .. }) {
            return Err(Error::Coinbase);
        }
        let view = self.parent_view(parent)?;
        let work = required_work_for(
            &self.params,
            view.parent_height,
            view.anchor.as_ref(),
            view.upgrade_anchor
                .as_ref()
                .map(|(height, header)| (*height, header)),
            view.retune_anchor
                .as_ref()
                .map(|(height, header)| (*height, header)),
            &view.recent[view.recent.len() - 1],
            median_time_past(&view.recent),
        )?;
        let height = view.parent_height + 1;
        if sigop_count(&txs) > MAX_SIGOPS {
            return Err(Error::Size);
        }
        let mut delta = if txs.is_empty() {
            Delta {
                fee: 0,
                spent: Vec::new(),
                inserted: Vec::new(),
                tripped: [false; 4],
            }
        } else if *parent != self.tip {
            return Err(Error::Message(
                "fork templates that include transactions are not built yet",
            ));
        } else {
            self.simulate(
                &txs,
                height,
                true,
                self.params
                    .tokens_active_after_mtp(median_time_past(&view.recent)),
                self.params
                    .contracts_active_after_mtp(median_time_past(&view.recent)),
            )?
        };
        let fee = delta.fee;
        let (winner, bounty, ladder) = split_subsidy(self.params.subsidy(height));
        let extra = tag_coinbase_extra(self.params.coinbase_unique_from, height, extra);
        let coinbase = Tx {
            version: 1,
            inputs: vec![TxIn::coinbase()],
            outputs: vec![
                TxOut {
                    value: winner.checked_add(fee).ok_or(Error::Coinbase)?,
                    script: payout,
                },
                TxOut {
                    value: bounty,
                    script: bounty_script(&self.canary, self.ladder_active()),
                },
                TxOut {
                    value: ladder,
                    script: Script::Treasury {
                        kind: TreasuryKind::Ladder,
                    },
                },
            ],
            lock_time: 0,
            extra,
            output_tokens: Vec::new(),
            token_op: TokenOp::Transfer,
        };
        let txid = coinbase.txid();
        let mut all = Vec::with_capacity(1 + txs.len());
        all.push(coinbase);
        all.extend(txs);
        for (vout, out) in all[0].outputs.iter().enumerate() {
            delta.inserted.push((
                OutPoint {
                    txid,
                    vout: vout as u32,
                },
                UtxoEntry {
                    value: out.value,
                    script: out.script.clone(),
                    height,
                    coinbase: true,
                    token: None,
                },
            ));
        }
        let base = self.utxo_at(parent)?;
        let tokens_on = self
            .params
            .tokens_active_after_mtp(median_time_past(&view.recent));
        let root = Self::commitment_of(&base, &delta, tokens_on);
        let txids: Vec<Hash> = all.iter().map(Tx::txid).collect();
        let header = Header {
            version: 1,
            network_id: self.params.network_id,
            prev: *parent,
            merkle: merkle_root(&txids),
            tx_count: all.len() as u32,
            time,
            dimension: work.dimension,
            f_millis: work.f_millis,
            lottery_target: work.lottery_target,
            nonce: 0,
            aux: Hash::zero(),
            witness_root: witness_commitment(&all),
            utxo_root: root,
            vector: Vec::new(),
        };
        let block = Block { header, txs: all };
        if block.encode().len() > self.params.max_block_bytes as usize {
            return Err(Error::Size);
        }
        Ok(block)
    }

    pub fn consider(&mut self, block: Block, now: u64) -> Result<Apply, Error> {
        self.consider_inner(block, now, true, true)
    }

    /// Replay a stored block. Witnesses stay in the body, and the witness
    /// commitment, parent linkage, height, UTXO set, and cheap proof checks
    /// still run. The integer LLL search is skipped: the block was already
    /// accepted under full verification when it was first stored. Untrusted
    /// blocks from peers, RPC, mining, or import still use [`Self::consider`].
    pub fn consider_stored(&mut self, block: Block, now: u64) -> Result<Apply, Error> {
        self.consider_inner(block, now, true, false)
    }

    fn consider_inner(
        &mut self,
        block: Block,
        now: u64,
        check_sigs: bool,
        search_pow: bool,
    ) -> Result<Apply, Error> {
        let hash = block.hash();
        if self.blocks.contains_key(&hash) {
            return Ok(Apply {
                result: ApplyResult::Duplicate,
                disconnected: Vec::new(),
            });
        }
        if block.header.prev.is_zero() || !self.blocks.contains_key(&block.header.prev) {
            if block.header.prev.is_zero() {
                return Err(Error::BadParent);
            }
            self.remember_orphan(hash, block);
            return Ok(Apply {
                result: ApplyResult::Orphan,
                disconnected: Vec::new(),
            });
        }
        self.precheck(&block, now, check_sigs, search_pow)?;
        if block.header.prev == self.tip {
            self.connect_on_tip_checked(block, now, check_sigs)?;
            let disconnected = self.drain_orphans(now, check_sigs, search_pow);
            return Ok(Apply {
                result: ApplyResult::Extended,
                disconnected,
            });
        }
        let parent_work = self
            .work
            .get(&block.header.prev)
            .cloned()
            .ok_or(Error::BadParent)?;
        let new_work = parent_work + block_work(&block.header);
        let tip_work = self
            .work
            .get(&self.tip)
            .cloned()
            .unwrap_or(BigUint::from(0u32));
        let better = new_work > tip_work || (new_work == tip_work && hash < self.tip);
        self.blocks.insert(hash, block);
        self.work.insert(hash, new_work);
        if !better {
            self.trim_resting();
            return Ok(Apply {
                result: ApplyResult::Side,
                disconnected: Vec::new(),
            });
        }
        match self.reorg_to(hash, now, check_sigs, search_pow, true) {
            Ok(disconnected) => {
                self.trim_resting();
                Ok(Apply {
                    result: ApplyResult::Reorg,
                    disconnected,
                })
            }
            Err(err) => {
                // The candidate was stored so the fork walk could see it.
                // A failed walk must not leave that block in the index.
                if !self.height_of.contains_key(&hash) {
                    self.blocks.remove(&hash);
                    self.work.remove(&hash);
                }
                Err(err)
            }
        }
    }

    fn drain_orphans(&mut self, now: u64, check_sigs: bool, search_pow: bool) -> Vec<Tx> {
        let mut out = Vec::new();
        for _ in 0..32 {
            let ready: Vec<Block> = self
                .orphans
                .values()
                .filter(|b| self.blocks.contains_key(&b.header.prev))
                .cloned()
                .collect();
            if ready.is_empty() {
                break;
            }
            for block in ready {
                self.forget_orphan(&block.hash());
                if let Ok(apply) = self.consider_inner(block, now, check_sigs, search_pow) {
                    out.extend(apply.disconnected);
                }
            }
        }
        out
    }

    fn reorg_to(
        &mut self,
        new_tip: Hash,
        now: u64,
        check_sigs: bool,
        search_pow: bool,
        already_checked: bool,
    ) -> Result<Vec<Tx>, Error> {
        let fork = self.collect_fork(new_tip)?;
        let ancestor = fork[0].header.prev;
        if !self.height_of.contains_key(&ancestor) {
            return Err(Error::BadParent);
        }
        let disconnect = self.canonical_depth_to(&ancestor)?;
        if disconnect > self.reorg_limit() || fork.len() > self.reorg_limit() {
            return Err(Error::Depth);
        }
        let mut old = Vec::new();
        while self.tip != ancestor {
            old.push(self.disconnect_tip()?);
        }
        let mut disconnected = Vec::new();
        for block in &old {
            for tx in block.txs.iter().skip(1) {
                disconnected.push(tx.clone());
            }
        }
        for block in &fork {
            let connected = if already_checked {
                self.connect_on_tip_checked(block.clone(), now, check_sigs)
            } else {
                self.connect_on_tip(block.clone(), now, check_sigs, search_pow)
            };
            if let Err(e) = connected {
                let failed = block.hash();
                while self.tip != ancestor {
                    let _ = self.disconnect_tip();
                }
                for block in old.iter().rev() {
                    // These blocks were already accepted. Replay the cheap
                    // proof and a clock that cannot make a stored timestamp
                    // look too far ahead of `now`.
                    let replay_now = now.max(block.header.time);
                    self.connect_on_tip(block.clone(), replay_now, true, false)
                        .map_err(|_| Error::Message("reorg rollback failed"))?;
                }
                self.discard_branch(failed);
                return Err(e);
            }
        }
        Ok(disconnected)
    }

    fn canonical_depth_to(&self, ancestor: &Hash) -> Result<usize, Error> {
        let mut depth = 0usize;
        let mut hash = self.tip;
        while hash != *ancestor {
            depth = depth.saturating_add(1);
            if depth > self.reorg_limit() {
                return Err(Error::Depth);
            }
            let block = self.blocks.get(&hash).ok_or(Error::BadParent)?;
            hash = block.header.prev;
        }
        Ok(depth)
    }

    fn remember_orphan(&mut self, hash: Hash, block: Block) {
        if self.orphans.contains_key(&hash) {
            return;
        }
        while self.orphans.len() >= MAX_ORPHANS {
            let Some(oldest) = self.orphan_order.pop_front() else {
                break;
            };
            self.orphans.remove(&oldest);
        }
        self.orphan_order.push_back(hash);
        self.orphans.insert(hash, block);
    }

    fn forget_orphan(&mut self, hash: &Hash) {
        self.orphans.remove(hash);
        self.orphan_order.retain(|have| have != hash);
    }

    fn collect_fork(&self, tip: Hash) -> Result<Vec<Block>, Error> {
        let mut seq = Vec::new();
        let mut hash = tip;
        loop {
            if self.height_of.contains_key(&hash) {
                break;
            }
            let block = self.blocks.get(&hash).cloned().ok_or(Error::BadParent)?;
            let prev = block.header.prev;
            seq.push(block);
            hash = prev;
            if seq.len() > self.reorg_limit() {
                return Err(Error::Depth);
            }
        }
        if seq.is_empty() {
            return Err(Error::BadParent);
        }
        seq.reverse();
        Ok(seq)
    }

    fn connect_on_tip(
        &mut self,
        block: Block,
        now: u64,
        check_sigs: bool,
        search_pow: bool,
    ) -> Result<(), Error> {
        if block.header.prev != self.tip {
            return Err(Error::BadParent);
        }
        self.precheck(&block, now, check_sigs, search_pow)?;
        self.connect_on_tip_checked(block, now, check_sigs)
    }

    /// Connect a tip block whose [`Self::precheck`] already succeeded.
    fn connect_on_tip_checked(
        &mut self,
        block: Block,
        _now: u64,
        check_sigs: bool,
    ) -> Result<(), Error> {
        if block.header.prev != self.tip {
            return Err(Error::BadParent);
        }
        let height = self.height + 1;
        let delta = self.assess(&block, height, check_sigs)?;
        let tokens_on = self.tokens_active();
        if block.header.utxo_root != Self::commitment_of(&self.utxo, &delta, tokens_on) {
            return Err(Error::Message("utxo commitment"));
        }
        self.commit(block, height, delta);
        Ok(())
    }

    fn disconnect_tip(&mut self) -> Result<Block, Error> {
        if self.height == 0 {
            return Err(Error::BadParent);
        }
        let hash = self.tip;
        let undo = self.undo.remove(&hash).ok_or(Error::BadParent)?;
        let block = self.blocks.get(&hash).cloned().ok_or(Error::BadParent)?;
        for op in &undo.inserted {
            self.remove_utxo(op);
        }
        for (op, entry) in undo.replaced {
            self.insert_utxo(op, entry);
        }
        for (op, entry) in undo.spent {
            self.insert_utxo(op, entry);
        }
        for tx in &block.txs {
            self.tx_loc.remove(&tx.txid());
        }
        self.canary = undo.canary_before;
        for (id, before) in undo.tokens_touched.into_iter().rev() {
            match before {
                Some(record) => {
                    self.tokens.insert(id, record);
                }
                None => {
                    self.tokens.remove(&id);
                }
            }
        }
        self.canon.pop();
        self.height_of.remove(&hash);
        self.height -= 1;
        self.tip = *self.canon.last().ok_or(Error::BadParent)?;
        Ok(block)
    }

    fn commit(&mut self, block: Block, height: u64, delta: Delta) {
        let hash = block.hash();
        let parent_work = self
            .work
            .get(&block.header.prev)
            .cloned()
            .unwrap_or(BigUint::from(0u32));
        let canary_before = self.canary.clone();
        let tokens_touched = self.apply_token_records(&block, height);
        let ladder_on = self.ladder_active();
        self.canary = advance_canary(
            &canary_before,
            height,
            block.header.dimension,
            &self.params,
            delta.tripped,
            ladder_on,
        );
        let spent_set: HashSet<OutPoint> = delta.spent.iter().map(|(op, _)| op.clone()).collect();
        let mut replaced = Vec::new();
        for (op, _) in &delta.inserted {
            if spent_set.contains(op) {
                continue;
            }
            if let Some(prev) = self.utxo.get(op).cloned() {
                replaced.push((op.clone(), prev));
            }
        }
        for (op, _) in &delta.spent {
            self.remove_utxo(op);
        }
        for (op, entry) in &delta.inserted {
            self.insert_utxo(op.clone(), entry.clone());
        }
        for tx in &block.txs {
            self.tx_loc.insert(tx.txid(), hash);
        }
        self.undo.insert(
            hash,
            Undo {
                spent: delta.spent,
                inserted: delta.inserted.into_iter().map(|(op, _)| op).collect(),
                replaced,
                canary_before,
                tokens_touched,
            },
        );
        self.work
            .insert(hash, parent_work + block_work(&block.header));
        self.height_of.insert(hash, height);
        self.canon.push(hash);
        self.tip = hash;
        self.height = height;
        self.blocks.insert(hash, block);
    }

    fn precheck(
        &self,
        block: &Block,
        now: u64,
        _check_sigs: bool,
        search_pow: bool,
    ) -> Result<(), Error> {
        let header = &block.header;
        if header.version != 1 || header.network_id != self.params.network_id {
            return Err(Error::Message("version or network"));
        }
        if block.encode().len() > self.params.max_block_bytes as usize {
            return Err(Error::Size);
        }
        if block.txs.is_empty()
            || block.txs.len() > 50_000
            || header.tx_count as usize != block.txs.len()
        {
            return Err(Error::Tx);
        }
        if !is_coinbase(&block.txs[0]) || block.txs.iter().skip(1).any(is_coinbase) {
            return Err(Error::Coinbase);
        }
        let txids: Vec<Hash> = block.txs.iter().map(Tx::txid).collect();
        if header.merkle != merkle_root(&txids) {
            return Err(Error::Merkle);
        }
        if sigop_count(&block.txs) > MAX_SIGOPS {
            return Err(Error::Size);
        }
        for tx in &block.txs {
            for output in &tx.outputs {
                if matches!(output.script, Script::Note(_)) {
                    return Err(Error::Tx);
                }
            }
        }
        if header.witness_root != witness_commitment(&block.txs) {
            return Err(Error::Message("witness commitment"));
        }
        let view = self.parent_view(&header.prev)?;
        let bound = self
            .params
            .upgrade_rules_after_mtp(median_time_past(&view.recent));
        if bound {
            if header.aux.is_zero() {
                return Err(Error::Message("reduction commitment"));
            }
        } else if !header.aux.is_zero() {
            return Err(Error::Message("aux is reserved and must be zero"));
        }
        let height = view.parent_height + 1;
        if !coinbase_extra_ok(self.params.coinbase_unique_from, height, block.txs[0].extra) {
            return Err(Error::Coinbase);
        }
        if let Some((_, expect)) = self.params.checkpoints.iter().find(|(at, _)| *at == height) {
            if &block.hash() != expect {
                return Err(Error::Message("checkpoint"));
            }
        }
        let parent = view.recent.last().ok_or(Error::BadParent)?;
        if header.time <= parent.time || header.time <= median_time_past(&view.recent) {
            return Err(Error::Time);
        }
        if header.time > now.saturating_add(self.params.max_future_ms) {
            return Err(Error::Time);
        }
        let expect = required_work_for(
            &self.params,
            view.parent_height,
            view.anchor.as_ref(),
            view.upgrade_anchor
                .as_ref()
                .map(|(height, header)| (*height, header)),
            view.retune_anchor
                .as_ref()
                .map(|(height, header)| (*height, header)),
            parent,
            median_time_past(&view.recent),
        )?;
        if header.dimension != expect.dimension
            || header.f_millis != expect.f_millis
            || header.lottery_target != expect.lottery_target
        {
            return Err(Error::Message("unexpected work parameters"));
        }
        let seed = header.lattice_seed_for(bound);
        if search_pow && bound {
            match canary_pow::find_vector_commitment(&seed.0, header.dimension, header.f_millis) {
                Some((canonical, commitment))
                    if canonical == header.vector && commitment == header.aux => {}
                _ => return Err(Error::Pow),
            }
            if !header.hash().below_target(&header.lottery_target) {
                return Err(Error::Pow);
            }
            // Membership, norm, and sign are still required. The search above
            // already fixed the vector, so the stored checks are enough here.
            verify_stored(
                &seed.0,
                header.dimension,
                header.f_millis,
                &header.vector,
                &header.hash(),
                &header.lottery_target,
            )
            .map_err(|_| Error::Pow)?;
        } else {
            let checked = if search_pow {
                verify(
                    &seed.0,
                    header.dimension,
                    header.f_millis,
                    &header.vector,
                    &header.hash(),
                    &header.lottery_target,
                )
            } else {
                verify_stored(
                    &seed.0,
                    header.dimension,
                    header.f_millis,
                    &header.vector,
                    &header.hash(),
                    &header.lottery_target,
                )
            };
            checked.map_err(|_| Error::Pow)?;
        }
        Ok(())
    }

    fn assess(&self, block: &Block, height: u64, check_sigs: bool) -> Result<Delta, Error> {
        let mut seen = HashSet::new();
        for tx in &block.txs {
            if !seen.insert(tx.txid()) {
                return Err(Error::Tx);
            }
        }
        let mut delta = self.simulate(
            &block.txs[1..],
            height,
            check_sigs,
            self.tokens_active(),
            self.contracts_active(),
        )?;
        let (winner, bounty, ladder) = split_subsidy(self.params.subsidy(height));
        let paid = winner.checked_add(delta.fee).ok_or(Error::Coinbase)?;
        let cb = &block.txs[0];
        if cb.version != 1 || cb.outputs.len() != 3 {
            return Err(Error::Coinbase);
        }
        if !coinbase_extra_ok(self.params.coinbase_unique_from, height, cb.extra) {
            return Err(Error::Coinbase);
        }
        if cb.outputs[0].value != paid
            || cb.outputs[1].value != bounty
            || cb.outputs[2].value != ladder
        {
            return Err(Error::Coinbase);
        }
        if !matches!(
            cb.outputs[0].script,
            Script::PayToKey { .. } | Script::Vault { .. }
        ) {
            return Err(Error::Coinbase);
        }
        if cb.outputs[1].script != bounty_script(&self.canary, self.ladder_active())
            || cb.outputs[2].script
                != (Script::Treasury {
                    kind: TreasuryKind::Ladder,
                })
        {
            return Err(Error::Coinbase);
        }
        let txid = cb.txid();
        for (vout, out) in cb.outputs.iter().enumerate() {
            delta.inserted.push((
                OutPoint {
                    txid,
                    vout: vout as u32,
                },
                UtxoEntry {
                    value: out.value,
                    script: out.script.clone(),
                    height,
                    coinbase: true,
                    token: None,
                },
            ));
        }
        Ok(delta)
    }

    fn simulate(
        &self,
        txs: &[Tx],
        height: u64,
        check_sigs: bool,
        tokens_on: bool,
        contracts_on: bool,
    ) -> Result<Delta, Error> {
        let mut spent_mark = HashSet::new();
        let mut created: HashMap<OutPoint, UtxoEntry> = HashMap::new();
        let mut spent = Vec::new();
        let mut fee: u64 = 0;
        let mut tripped = [false; 4];
        let mut issued_here: HashMap<Hash, TokenRecord> = HashMap::new();
        for tx in txs {
            if (tx.version != 1 && tx.version != 2) || is_coinbase(tx) || tx.extra != 0 {
                return Err(Error::Tx);
            }
            if tx.version == 2 && !tokens_on {
                return Err(Error::Tx);
            }
            if !token_shape_ok(tx) {
                return Err(Error::Tx);
            }
            if tx.inputs.is_empty() || tx.outputs.is_empty() || tx.inputs.len() > 4_096 {
                return Err(Error::Tx);
            }
            if tx.lock_time != 0 && u64::from(tx.lock_time) > height {
                return Err(Error::Tx);
            }
            let mut input_sum: u64 = 0;
            let mut resolved = Vec::new();
            for (index, input) in tx.inputs.iter().enumerate() {
                if !spent_mark.insert(input.prev.clone()) {
                    return Err(Error::Tx);
                }
                let entry = if let Some(entry) = created.get(&input.prev) {
                    entry.clone()
                } else if let Some(entry) = self.utxo.get(&input.prev) {
                    entry.clone()
                } else {
                    return Err(Error::Tx);
                };
                if entry.height > height {
                    return Err(Error::Tx);
                }
                if entry.coinbase && height - entry.height < self.params.coinbase_maturity {
                    return Err(Error::Immature);
                }
                let msg = sighash(&self.genesis, tx, index, entry.value, &entry.script);
                if crate::contracts::contract_script_ok(&entry.script) && !contracts_on {
                    return Err(Error::Tx);
                }
                if check_sigs {
                    if crate::contracts::contract_script_ok(&entry.script) {
                        crate::contracts::check_contract_input(
                            tx,
                            index,
                            &entry.script,
                            entry.value,
                            &entry.token,
                            &input.witness,
                            &msg,
                            height,
                            &self.canary,
                            &self.params,
                            self.ladder_active(),
                            self.upgrade_rules_active(),
                        )?;
                    } else {
                        check_witness(
                            &entry.script,
                            &input.witness,
                            &msg,
                            &self.canary,
                            &self.params,
                            self.ladder_active(),
                            self.upgrade_rules_active(),
                        )?;
                    }
                    if let Script::Honeypot { scheme } = entry.script {
                        tripped[scheme as u8 as usize] = true;
                    }
                }
                input_sum = input_sum.checked_add(entry.value).ok_or(Error::Tx)?;
                resolved.push((input.prev.clone(), entry));
            }
            self.check_tokens(tx, &resolved, &issued_here, height)?;
            if let TokenOp::Issue {
                name,
                ticker,
                supply,
            } = &tx.token_op
            {
                let creator = resolved[0].1.script.clone();
                let id = token_id(
                    &self.genesis,
                    &tx.inputs[0].prev.txid,
                    tx.inputs[0].prev.vout,
                    name,
                    ticker,
                    *supply,
                    &creator,
                );
                if self.tokens.contains_key(&id) || issued_here.contains_key(&id) {
                    return Err(Error::Tx);
                }
                issued_here.insert(
                    id,
                    TokenRecord {
                        id,
                        name: name.clone(),
                        ticker: ticker.clone(),
                        supply: *supply,
                        burned: 0,
                        creator,
                        issue_txid: tx.txid(),
                        issue_height: height,
                    },
                );
            }
            let mut output_sum: u64 = 0;
            for out in &tx.outputs {
                if out.value == 0 {
                    return Err(Error::Tx);
                }
                output_sum = output_sum.checked_add(out.value).ok_or(Error::Tx)?;
            }
            if input_sum < output_sum {
                return Err(Error::Tx);
            }
            // Fee is feathers destroyed by this transaction (inputs minus
            // outputs). Relay policy prices it per byte; consensus only
            // requires that the transaction does not create feathers.
            fee = fee.checked_add(input_sum - output_sum).ok_or(Error::Tx)?;
            let txid = tx.txid();
            for (op, entry) in resolved {
                if created.remove(&op).is_none() {
                    spent.push((op.clone(), entry));
                }
                let _ = op;
            }
            for (vout, out) in tx.outputs.iter().enumerate() {
                if crate::contracts::contract_script_ok(&out.script) {
                    if !contracts_on || !crate::contracts::contract_create_ok(&out.script, height) {
                        return Err(Error::Tx);
                    }
                    if let Script::Swap {
                        offer_id,
                        offer_amount,
                        ..
                    } = &out.script
                    {
                        let hold = tx.output_token(vout);
                        let offered = if offer_id.is_zero() {
                            hold.is_none() && out.value == *offer_amount
                        } else {
                            hold.is_some_and(|hold| {
                                hold.id == *offer_id && hold.amount == *offer_amount
                            })
                        };
                        if !offered {
                            return Err(Error::Tx);
                        }
                    }
                }
                let op = OutPoint {
                    txid,
                    vout: vout as u32,
                };
                if self.utxo.contains_key(&op) || created.contains_key(&op) {
                    return Err(Error::Tx);
                }
                created.insert(
                    op,
                    UtxoEntry {
                        value: out.value,
                        script: out.script.clone(),
                        height,
                        coinbase: false,
                        token: tx.output_token(vout).cloned(),
                    },
                );
            }
        }
        Ok(Delta {
            fee,
            spent,
            inserted: created.into_iter().collect(),
            tripped,
        })
    }

    /// UTXO set after `parent`, by undoing canonical blocks back from the tip.
    fn utxo_at(&self, parent: &Hash) -> Result<HashMap<OutPoint, UtxoEntry>, Error> {
        if *parent == self.tip {
            return Ok(self.utxo.clone());
        }
        let mut utxo = self.utxo.clone();
        let mut hash = self.tip;
        for _ in 0..10_000 {
            if hash == *parent {
                return Ok(utxo);
            }
            let Some(undo) = self.undo.get(&hash) else {
                return Err(Error::BadParent);
            };
            for op in &undo.inserted {
                utxo.remove(op);
            }
            for (op, entry) in &undo.replaced {
                utxo.insert(op.clone(), entry.clone());
            }
            for (op, entry) in &undo.spent {
                utxo.insert(op.clone(), entry.clone());
            }
            hash = self.blocks.get(&hash).ok_or(Error::BadParent)?.header.prev;
        }
        Err(Error::Depth)
    }

    fn commitment_of(base: &HashMap<OutPoint, UtxoEntry>, delta: &Delta, tokens_on: bool) -> Hash {
        let spent: HashSet<&OutPoint> = delta.spent.iter().map(|(op, _)| op).collect();
        if !tokens_on {
            let mut entries = Vec::new();
            for (op, entry) in base {
                if spent.contains(op) {
                    continue;
                }
                entries.push((
                    op.txid,
                    op.vout,
                    entry.value,
                    &entry.script,
                    entry.height,
                    entry.coinbase,
                ));
            }
            for (op, entry) in &delta.inserted {
                entries.push((
                    op.txid,
                    op.vout,
                    entry.value,
                    &entry.script,
                    entry.height,
                    entry.coinbase,
                ));
            }
            return utxo_commitment(&entries);
        }
        let mut entries = Vec::new();
        for (op, entry) in base {
            if spent.contains(op) {
                continue;
            }
            entries.push((
                op.txid,
                op.vout,
                entry.value,
                &entry.script,
                entry.height,
                entry.coinbase,
                entry.token.as_ref(),
            ));
        }
        for (op, entry) in &delta.inserted {
            entries.push((
                op.txid,
                op.vout,
                entry.value,
                &entry.script,
                entry.height,
                entry.coinbase,
                entry.token.as_ref(),
            ));
        }
        utxo_commitment_v2(&entries)
    }

    fn apply_token_records(
        &mut self,
        block: &Block,
        height: u64,
    ) -> Vec<(Hash, Option<TokenRecord>)> {
        // Spent outputs are still in the UTXO set here. An input created
        // earlier in this same block is read from that earlier transaction.
        let mut created: HashMap<OutPoint, Script> = HashMap::new();
        let mut touched = Vec::new();
        let mut seen = HashSet::new();
        for tx in block.txs.iter().skip(1) {
            if let TokenOp::Issue {
                name,
                ticker,
                supply,
            } = &tx.token_op
            {
                if let Some(first) = tx.inputs.first() {
                    let creator = self
                        .utxo
                        .get(&first.prev)
                        .map(|entry| entry.script.clone())
                        .or_else(|| created.get(&first.prev).cloned());
                    if let Some(creator) = creator {
                        let id = token_id(
                            &self.genesis,
                            &first.prev.txid,
                            first.prev.vout,
                            name,
                            ticker,
                            *supply,
                            &creator,
                        );
                        if seen.insert(id) {
                            touched.push((id, self.tokens.get(&id).cloned()));
                        }
                        self.tokens.insert(
                            id,
                            TokenRecord {
                                id,
                                name: name.clone(),
                                ticker: ticker.clone(),
                                supply: *supply,
                                burned: 0,
                                creator,
                                issue_txid: tx.txid(),
                                issue_height: height,
                            },
                        );
                    }
                }
            }
            if let TokenOp::Burn { id, amount } = &tx.token_op {
                if self.tokens.contains_key(id) {
                    if seen.insert(*id) {
                        touched.push((*id, self.tokens.get(id).cloned()));
                    }
                    if let Some(record) = self.tokens.get_mut(id) {
                        // Simulate already rejected a burn past the fixed supply.
                        // Checked add keeps a bug from wrapping the burned count.
                        record.burned = record.burned.checked_add(*amount).unwrap_or(record.supply);
                    }
                }
            }
            let txid = tx.txid();
            for (vout, out) in tx.outputs.iter().enumerate() {
                created.insert(
                    OutPoint {
                        txid,
                        vout: vout as u32,
                    },
                    out.script.clone(),
                );
            }
        }
        touched
    }

    /// Token conservation. Version 1 may not spend a token output: that is
    /// what stops an ordinary CANARY payment from dropping tokens.
    fn check_tokens(
        &self,
        tx: &Tx,
        resolved: &[(OutPoint, UtxoEntry)],
        issued_here: &HashMap<Hash, TokenRecord>,
        height: u64,
    ) -> Result<(), Error> {
        let _ = height;
        if tx.version == 1 {
            if resolved.iter().any(|(_, entry)| entry.token.is_some()) {
                return Err(Error::Tx);
            }
            return Ok(());
        }
        if resolved.is_empty() || !token_script_ok(&resolved[0].1.script) {
            return Err(Error::Tx);
        }
        let mut incoming: HashMap<Hash, u64> = HashMap::new();
        for (_, entry) in resolved {
            if let Some(hold) = &entry.token {
                let slot = incoming.entry(hold.id).or_insert(0);
                *slot = slot.checked_add(hold.amount).ok_or(Error::Tx)?;
            }
        }
        let mut outgoing: HashMap<Hash, u64> = HashMap::new();
        for hold in tx.output_tokens.iter().flatten() {
            let slot = outgoing.entry(hold.id).or_insert(0);
            *slot = slot.checked_add(hold.amount).ok_or(Error::Tx)?;
        }
        let known = |id: &Hash| self.tokens.contains_key(id) || issued_here.contains_key(id);
        match &tx.token_op {
            TokenOp::Issue {
                name,
                ticker,
                supply,
            } => {
                if resolved.iter().any(|(_, entry)| entry.token.is_some()) {
                    return Err(Error::Tx);
                }
                let creator = &resolved[0].1.script;
                if !matches!(creator, Script::PayToKey { .. } | Script::Vault { .. }) {
                    return Err(Error::Tx);
                }
                let id = token_id(
                    &self.genesis,
                    &tx.inputs[0].prev.txid,
                    tx.inputs[0].prev.vout,
                    name,
                    ticker,
                    *supply,
                    creator,
                );
                if known(&id) {
                    return Err(Error::Tx);
                }
                let mut paid = 0u64;
                for (vout, hold) in tx.output_tokens.iter().enumerate() {
                    let Some(hold) = hold else {
                        continue;
                    };
                    if hold.id != id || tx.outputs[vout].script != *creator {
                        return Err(Error::Tx);
                    }
                    paid = paid.checked_add(hold.amount).ok_or(Error::Tx)?;
                }
                if paid != *supply {
                    return Err(Error::Tx);
                }
            }
            TokenOp::Transfer => {
                if outgoing.keys().any(|id| !known(id)) {
                    return Err(Error::Tx);
                }
                if incoming != outgoing {
                    return Err(Error::Tx);
                }
            }
            TokenOp::Burn { id, amount } => {
                if !known(id) {
                    return Err(Error::Tx);
                }
                let record = self
                    .tokens
                    .get(id)
                    .or_else(|| issued_here.get(id))
                    .ok_or(Error::Tx)?;
                let burned = record.burned.checked_add(*amount).ok_or(Error::Tx)?;
                if burned > record.supply {
                    return Err(Error::Tx);
                }
                let inn = incoming.get(id).copied().unwrap_or(0);
                let out = outgoing.get(id).copied().unwrap_or(0);
                let expect = out.checked_add(*amount).ok_or(Error::Tx)?;
                if inn != expect {
                    return Err(Error::Tx);
                }
                for (other, qty) in &incoming {
                    if other != id && outgoing.get(other).copied().unwrap_or(0) != *qty {
                        return Err(Error::Tx);
                    }
                }
                for other in outgoing.keys() {
                    if other != id && !incoming.contains_key(other) {
                        return Err(Error::Tx);
                    }
                }
            }
        }
        let mut ids: HashSet<Hash> = incoming.keys().copied().collect();
        ids.extend(outgoing.keys().copied());
        if let TokenOp::Burn { id, .. } = tx.token_op {
            ids.insert(id);
        }
        if ids.len() > MAX_TOKEN_IDS_PER_TX {
            return Err(Error::Tx);
        }
        let _ = TOKEN_CARRIER_FEATHERS;
        Ok(())
    }

    /// Keep at most [`MAX_RESTING`] blocks that are not on the active chain.
    /// Leaves with the least cumulative work go first, so a longer side branch
    /// stays available for a later reorg.
    fn trim_resting(&mut self) {
        loop {
            let resting: Vec<Hash> = self
                .blocks
                .keys()
                .copied()
                .filter(|hash| !self.height_of.contains_key(hash))
                .collect();
            if resting.len() <= self.resting_cap() {
                return;
            }
            let parents: HashSet<Hash> = resting
                .iter()
                .filter_map(|hash| self.blocks.get(hash).map(|block| block.header.prev))
                .collect();
            let victim = resting
                .iter()
                .filter(|hash| !parents.contains(*hash))
                .min_by_key(|hash| self.work.get(*hash).cloned().unwrap_or_default())
                .copied();
            let Some(victim) = victim else {
                return;
            };
            self.blocks.remove(&victim);
            self.work.remove(&victim);
        }
    }

    /// Drop `root` and every block that hangs off it. Used when a reorg fails
    /// so a rejected branch is not saved or relayed later.
    fn discard_branch(&mut self, root: Hash) {
        let mut stack = vec![root];
        while let Some(hash) = stack.pop() {
            self.blocks.remove(&hash);
            self.work.remove(&hash);
            let children: Vec<Hash> = self
                .blocks
                .iter()
                .filter(|(_, block)| block.header.prev == hash)
                .map(|(hash, _)| *hash)
                .collect();
            stack.extend(children);
        }
    }

    /// Parent height, the height-1 header on that chain, and the last 11
    /// headers. Median time and ASERT need those, not a copy of every ancestor.
    fn parent_view(&self, parent: &Hash) -> Result<ParentView, Error> {
        let mut recent_rev = Vec::new();
        let mut hash = *parent;
        let mut steps = 0u64;
        let mut parent_height = None;
        let mut anchor = None;
        // Hashes from the parent back to the first block on the canonical
        // chain, at least. Older blocks on this chain are canonical.
        let mut walked = Vec::new();
        loop {
            walked.push(hash);
            let header = self
                .blocks
                .get(&hash)
                .ok_or(Error::BadParent)?
                .header
                .clone();
            if recent_rev.len() < 11 {
                recent_rev.push(header.clone());
            }
            if header.prev.is_zero() {
                parent_height = Some(steps);
                break;
            }
            let prev_is_genesis = self
                .blocks
                .get(&header.prev)
                .map(|prev| prev.header.prev.is_zero())
                .unwrap_or(false);
            if prev_is_genesis {
                anchor = Some(header.clone());
            }
            if parent_height.is_none() {
                if let Some(height) = self.height_of.get(&hash) {
                    parent_height = Some(*height + steps);
                    if *height >= 1 && anchor.is_none() {
                        if let Some(anchor_hash) = self.canon.get(1) {
                            if let Some(found) = self.blocks.get(anchor_hash) {
                                anchor = Some(found.header.clone());
                            }
                        }
                    }
                }
            }
            if parent_height.is_some() && recent_rev.len() >= 11 {
                break;
            }
            hash = header.prev;
            steps += 1;
            if steps > 1_000_000 {
                return Err(Error::Depth);
            }
        }
        recent_rev.reverse();
        if recent_rev.is_empty() {
            return Err(Error::BadParent);
        }
        let parent_height = parent_height.ok_or(Error::BadParent)?;
        let upgrade_anchor = match self.params.difficulty_upgrade {
            Some(upgrade) => self.mtp_anchor(
                parent_height,
                &recent_rev,
                &walked,
                upgrade.activation_mtp_ms,
            )?,
            None => None,
        };
        let retune_anchor = match self.params.asert_retune {
            Some(retune) => self.mtp_anchor(
                parent_height,
                &recent_rev,
                &walked,
                retune.activation_mtp_ms,
            )?,
            None => None,
        };
        Ok(ParentView {
            recent: recent_rev,
            parent_height,
            anchor,
            upgrade_anchor,
            retune_anchor,
        })
    }

    /// The anchor of a median-time switch (the difficulty upgrade or the
    /// ASERT retune) on a chain whose tip is `parent`, when the switch applies
    /// to `parent`'s child. `recent` ends at the parent and `walked` lists
    /// hashes from the parent back to a canonical block.
    ///
    /// Median time past never decreases along a chain of valid blocks, so the
    /// anchor (the lowest height at or above 1 whose median time past reaches
    /// `activation_mtp_ms`) is found by binary search over heights.
    fn mtp_anchor(
        &self,
        parent_height: u64,
        recent: &[Header],
        walked: &[Hash],
        activation_mtp_ms: u64,
    ) -> Result<Option<(u64, Header)>, Error> {
        if parent_height == 0 || median_time_past(recent) < activation_mtp_ms {
            return Ok(None);
        }
        let header_at = |height: u64| -> Result<&Header, Error> {
            let back = parent_height.checked_sub(height).ok_or(Error::BadParent)?;
            let hash = match walked.get(back as usize) {
                Some(hash) => hash,
                None => self.canon.get(height as usize).ok_or(Error::BadParent)?,
            };
            Ok(&self.blocks.get(hash).ok_or(Error::BadParent)?.header)
        };
        let mtp_at = |height: u64| -> Result<u64, Error> {
            let first = height.saturating_sub(10);
            let mut window = Vec::with_capacity((height - first + 1) as usize);
            for at in first..=height {
                window.push(header_at(at)?.clone());
            }
            Ok(median_time_past(&window))
        };
        let (mut low, mut high) = (1u64, parent_height);
        while low < high {
            let mid = low + (high - low) / 2;
            if mtp_at(mid)? >= activation_mtp_ms {
                high = mid;
            } else {
                low = mid + 1;
            }
        }
        Ok(Some((low, header_at(low)?.clone())))
    }

    fn insert_utxo(&mut self, op: OutPoint, entry: UtxoEntry) {
        self.by_script
            .entry(entry.script.clone())
            .or_default()
            .insert(op.clone());
        self.utxo.insert(op, entry);
    }

    fn remove_utxo(&mut self, op: &OutPoint) {
        if let Some(entry) = self.utxo.remove(op) {
            if let Some(set) = self.by_script.get_mut(&entry.script) {
                set.remove(op);
                if set.is_empty() {
                    self.by_script.remove(&entry.script);
                }
            }
        }
    }
}

fn signature_ok(
    scheme: SchemeId,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
    strict: bool,
) -> Result<(), Error> {
    let checked = if strict {
        canary_crypto::verify_canonical(scheme, public, message, signature)
    } else {
        canary_crypto::verify(scheme, public, message, signature)
    };
    checked.map_err(|_| Error::Witness)
}

fn check_witness(
    script: &Script,
    witness: &Witness,
    sighash: &Hash,
    canary: &CanaryState,
    params: &NetworkParams,
    ladder_on: bool,
    strict_sigs: bool,
) -> Result<(), Error> {
    let status = canary.status(params);
    match (script, witness) {
        (
            Script::PayToKey {
                scheme,
                pk_hash,
                backup_hash: _,
            },
            Witness::Standard {
                scheme: got,
                public,
                signature,
            },
        ) => {
            if got != scheme
                || canary.disabled[*scheme as u8 as usize]
                || canary.tripped[*scheme as u8 as usize]
            {
                return Err(Error::Witness);
            }
            if canary_crypto::pk_hash(*scheme, public) != *pk_hash {
                return Err(Error::Witness);
            }
            signature_ok(*scheme, public, &sighash.0, signature, strict_sigs)
        }
        (
            Script::PayToKey {
                scheme,
                pk_hash: _,
                backup_hash,
            },
            Witness::Emergency { public, signature },
        ) => {
            let allowed = if ladder_on {
                emergency_spend_allowed(canary, params, *scheme, true)
            } else {
                status == CanaryStatus::Red || canary.disabled[*scheme as u8 as usize]
            };
            if !allowed
                || canary.tripped[SchemeId::SlhDsaShake128s as u8 as usize]
                || canary_crypto::backup_hash(public) != *backup_hash
            {
                return Err(Error::Witness);
            }
            signature_ok(
                SchemeId::SlhDsaShake128s,
                public,
                &sighash.0,
                signature,
                strict_sigs,
            )
        }
        (
            Script::Vault { pk_hash },
            Witness::Standard {
                scheme,
                public,
                signature,
            },
        ) => {
            if *scheme != SchemeId::SlhDsaShake128s
                || canary.tripped[SchemeId::SlhDsaShake128s as u8 as usize]
            {
                return Err(Error::Witness);
            }
            if canary_crypto::pk_hash(SchemeId::SlhDsaShake128s, public) != *pk_hash {
                return Err(Error::Witness);
            }
            signature_ok(*scheme, public, &sighash.0, signature, strict_sigs)
        }
        (
            Script::Honeypot { scheme },
            Witness::Standard {
                scheme: got,
                public,
                signature,
            },
        ) => {
            if got != scheme || public.as_slice() != params.honeypot_key(*scheme) {
                return Err(Error::Witness);
            }
            signature_ok(*scheme, public, &sighash.0, signature, strict_sigs)
        }
        _ => Err(Error::Witness),
    }
}

#[cfg(test)]
impl Chain {
    pub fn set_reorg_limit(&mut self, limit: usize) {
        self.reorg_limit = limit.max(1);
    }

    pub fn orphan_len(&self) -> usize {
        self.orphans.len()
    }

    pub fn has_orphan(&self, hash: &Hash) -> bool {
        self.orphans.contains_key(hash)
    }

    /// Store a block that already passed header checks, without connecting it.
    pub fn remember_side_for_test(&mut self, block: Block) {
        let hash = block.hash();
        let parent_work = self
            .work
            .get(&block.header.prev)
            .cloned()
            .unwrap_or_else(|| BigUint::from(0u32));
        self.work
            .insert(hash, parent_work + block_work(&block.header));
        self.blocks.insert(hash, block);
    }

    pub fn reorg_to_for_test(&mut self, new_tip: Hash, now: u64) -> Result<Vec<Tx>, Error> {
        self.reorg_to(new_tip, now, true, true, false)
    }

    #[cfg(test)]
    pub fn set_resting_cap_for_test(&mut self, cap: usize) {
        self.resting_cap = cap;
    }

    #[cfg(test)]
    pub fn resting_len(&self) -> usize {
        self.blocks
            .keys()
            .filter(|hash| !self.height_of.contains_key(*hash))
            .count()
    }
}

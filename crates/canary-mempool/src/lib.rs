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
        if is_coinbase(&tx) || tx.extra != 0 || (tx.version != 1 && tx.version != 2) {
            return Err(MempoolError::Coinbase);
        }
        if tx.version == 2 && !chain.tokens_active() {
            return Err(MempoolError::Consensus);
        }
        if !chain.contracts_active()
            && tx
                .outputs
                .iter()
                .any(|out| canary_consensus::contract_script_ok(&out.script))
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
        self.consensus_shape(chain, &tx)?;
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
        // never enters the pool. Lock time, duplicate inputs, and coinbase
        // maturity were checked above against the next block height.
        if !witnesses_ok(self, chain, &tx) {
            return Err(MempoolError::Consensus);
        }
        let mut resolved = Vec::with_capacity(tx.inputs.len());
        for input in &tx.inputs {
            resolved.push(self.output(chain, &input.prev)?);
        }
        let issued = self.issued_in_pool(chain, None);
        if chain.check_tx_tokens(&tx, &resolved, &issued).is_err() {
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
            let record = chain
                .token(&id)
                .cloned()
                .or_else(|| issued.get(&id).cloned());
            let Some(record) = record else {
                return Err(MempoolError::Consensus);
            };
            let total = record
                .burned
                .checked_add(pending)
                .and_then(|v| v.checked_add(amount))
                .ok_or(MempoolError::Consensus)?;
            if total > record.supply {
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
        let mut confirmed = HashSet::new();
        let mut conflicts = HashSet::new();
        for tx in included {
            let id = tx.txid();
            confirmed.insert(id);
            for input in &tx.inputs {
                if let Some(spender) = self.spent.get(&input.prev) {
                    // A confirmed transaction leaves the pool on its own. A
                    // different pool transaction that spent the same input is
                    // a conflict, and its descendants cannot confirm.
                    if *spender != id {
                        conflicts.insert(*spender);
                    }
                }
            }
        }
        for id in confirmed {
            self.remove_one(&id);
        }
        if !conflicts.is_empty() {
            self.drop_with_descendants(conflicts);
        }
    }

    /// Drop one transaction, its descendants, and free the inputs they reserved.
    pub fn evict(&mut self, txid: &Hash) {
        let mut drop_ids = HashSet::new();
        drop_ids.insert(*txid);
        self.drop_with_descendants(drop_ids);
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
                .filter(|(_, tx)| !self.still_valid(chain, tx))
                .map(|(id, _)| *id)
                .collect();
            if drop_ids.is_empty() {
                break;
            }
            self.drop_with_descendants(drop_ids.into_iter().collect());
        }
    }

    /// Transactions in an order a block can apply: a mempool parent comes first.
    /// Transactions the current tip cannot include are left out, so one stale
    /// version 2 or contract transaction cannot make the whole template fail.
    /// The set also stays inside the block byte cap, after room for the header
    /// and coinbase, and inside [`MAX_SIGOPS`].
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

    /// A pooled transaction can stay only while the next block could include it.
    /// Contract creates and swap fills expire by height. Leaving one in the
    /// template makes the whole template fail and stops mining.
    fn still_valid(&self, chain: &Chain, tx: &Tx) -> bool {
        if !self.allowed_now(chain, tx) {
            return false;
        }
        if self.consensus_shape(chain, tx).is_err() {
            return false;
        }
        let height = chain.height().saturating_add(1);
        if chain.check_tx_contracts(tx, height).is_err() {
            return false;
        }
        for (index, input) in tx.inputs.iter().enumerate() {
            let Ok(entry) = self.output(chain, &input.prev) else {
                return false;
            };
            if !canary_consensus::contract_script_ok(&entry.script) {
                continue;
            }
            let msg = sighash(&chain.genesis(), tx, index, entry.value, &entry.script);
            if chain
                .check_input(tx, &entry, &input.witness, &msg, height, index)
                .is_err()
            {
                return false;
            }
        }
        if tx.version == 2 {
            let mut resolved = Vec::with_capacity(tx.inputs.len());
            for input in &tx.inputs {
                let Ok(entry) = self.output(chain, &input.prev) else {
                    return false;
                };
                resolved.push(entry);
            }
            let issued = self.issued_in_pool(chain, Some(tx.txid()));
            if chain.check_tx_tokens(tx, &resolved, &issued).is_err() {
                return false;
            }
        }
        true
    }

    /// Tokens issued by pooled transactions. `skip` leaves out the transaction
    /// being checked, so an issue is not treated as already known.
    fn issued_in_pool(
        &self,
        chain: &Chain,
        skip: Option<Hash>,
    ) -> HashMap<canary_primitives::Hash, canary_consensus::TokenRecord> {
        let mut issued = HashMap::new();
        for tx in self.txs.values() {
            if skip == Some(tx.txid()) {
                continue;
            }
            let canary_consensus::TokenOp::Issue {
                name,
                ticker,
                supply,
            } = &tx.token_op
            else {
                continue;
            };
            let Some(first) = tx.inputs.first() else {
                continue;
            };
            let Ok(entry) = self.output(chain, &first.prev) else {
                continue;
            };
            let id = canary_consensus::token_id(
                &chain.genesis(),
                &first.prev.txid,
                first.prev.vout,
                name,
                ticker,
                *supply,
                &entry.script,
            );
            issued.insert(
                id,
                canary_consensus::TokenRecord {
                    id,
                    name: name.clone(),
                    ticker: ticker.clone(),
                    supply: *supply,
                    burned: 0,
                    creator: entry.script,
                    issue_txid: tx.txid(),
                    issue_height: chain.height().saturating_add(1),
                },
            );
        }
        issued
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

    /// Drop `roots` and every pooled transaction that spends one of their outputs.
    fn drop_with_descendants(&mut self, mut drop_ids: HashSet<Hash>) {
        loop {
            let mut added = false;
            for (id, tx) in &self.txs {
                if drop_ids.contains(id) {
                    continue;
                }
                if tx
                    .inputs
                    .iter()
                    .any(|input| drop_ids.contains(&input.prev.txid))
                {
                    drop_ids.insert(*id);
                    added = true;
                }
            }
            if !added {
                break;
            }
        }
        for id in drop_ids {
            self.remove_one(&id);
        }
    }

    /// Reject a transaction the next block cannot include. These are the same
    /// limits consensus applies: empty inputs or outputs, a future lock time,
    /// a duplicate input, a missing input, a coinbase younger than maturity,
    /// a zero-value output, a `Script::Note` output, and a sigop count above
    /// [`MAX_SIGOPS`]. Leaving such a transaction in the pool makes the whole
    /// mining template fail.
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
            // Unconfirmed parents use height `u64::MAX` until the next block.
            if entry.height != u64::MAX && entry.height > next {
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

    fn pending_burn(&self, id: &canary_primitives::Hash) -> Option<u64> {
        self.txs
            .values()
            .try_fold(0u64, |acc, tx| match tx.token_op {
                canary_consensus::TokenOp::Burn { id: got, amount } if got == *id => {
                    acc.checked_add(amount)
                }
                _ => Some(acc),
            })
    }

    fn issues_conflict(&self, chain: &Chain, tx: &Tx) -> bool {
        let Some(id) = issue_id(self, chain, tx) else {
            return true;
        };
        if chain.token(&id).is_some() {
            return true;
        }
        self.txs
            .values()
            .any(|other| issue_id(self, chain, other) == Some(id))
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
        self.drop_with_descendants(drop_ids.into_iter().collect());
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

fn issue_id(pool: &Mempool, chain: &Chain, tx: &Tx) -> Option<canary_primitives::Hash> {
    let canary_consensus::TokenOp::Issue {
        name,
        ticker,
        supply,
    } = &tx.token_op
    else {
        return None;
    };
    let first = tx.inputs.first()?;
    let entry = pool.output(chain, &first.prev).ok()?;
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
    use canary_crypto::{backup_hash, pk_hash};
    use canary_primitives::SchemeId;
    let canary = chain.canary();
    let status = canary.status(chain.params());
    let strict = chain.upgrade_rules_active();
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
                && sig_ok(*scheme, public, &msg.0, signature, strict)
        }
        (
            Script::PayToKey {
                scheme,
                backup_hash: want,
                ..
            },
            Witness::Emergency { public, signature },
        ) => {
            // Match consensus: before the ladder rules, a backup spend needs a
            // red canary or a disabled scheme. After those rules, a tripped
            // scheme may also spend with the backup key, including a scheme
            // that is not the active one.
            let allowed = if chain.ladder_active() {
                canary_consensus::emergency_spend_allowed(canary, chain.params(), *scheme, true)
            } else {
                (status == CanaryStatus::Red || canary.disabled[*scheme as u8 as usize])
                    && !canary.tripped[SchemeId::SlhDsaShake128s as u8 as usize]
            };
            allowed
                && backup_hash(public) == *want
                && sig_ok(
                    SchemeId::SlhDsaShake128s,
                    public,
                    &msg.0,
                    signature,
                    strict,
                )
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
                && sig_ok(*scheme, public, &msg.0, signature, strict)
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
                && sig_ok(*scheme, public, &msg.0, signature, strict)
        }
        _ => false,
    }
}

fn sig_ok(
    scheme: canary_primitives::SchemeId,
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
    fn a_padded_falcon_signature_stays_out_after_the_upgrade() {
        let user = keygen(SchemeId::Falcon512, &[5u8; 32]).unwrap();
        let script = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_crypto::pk_hash(SchemeId::Falcon512, &user.public),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let mut params = NetworkParams::devnet();
        params.ladder_activation_mtp_ms = Some(0);
        let mut chain = Chain::open(params);
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain.mine(script.clone(), 1, time, vec![], 48).unwrap();
        chain.consider(block, time).unwrap();
        let (prev, entry) = chain.unspent(&script)[0].clone();
        let mut tx = signed(
            &chain,
            &user,
            prev,
            &entry,
            entry.value - 8_000,
            script.clone(),
        );
        let Witness::Standard { signature, .. } = &mut tx.inputs[0].witness else {
            panic!("standard witness");
        };
        signature.resize(666, 0);
        let mut pool = Mempool::new();
        assert_eq!(pool.insert(&chain, tx.clone()), Err(MempoolError::Consensus));

        let mut legacy = Chain::open(NetworkParams::devnet());
        let time = legacy.tip_time() + legacy.params().target_spacing_ms;
        let block = legacy.mine(script.clone(), 1, time, vec![], 48).unwrap();
        legacy.consider(block, time).unwrap();
        let (prev, entry) = legacy.unspent(&script)[0].clone();
        let mut tx = signed(
            &legacy,
            &user,
            prev,
            &entry,
            entry.value - 8_000,
            script,
        );
        let Witness::Standard { signature, .. } = &mut tx.inputs[0].witness else {
            panic!("standard witness");
        };
        signature.resize(666, 0);
        let mut pool = Mempool::new();
        pool.insert(&legacy, tx).unwrap();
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
        let block = chain
            .mine(script.clone(), 2, time, vec![issue], 48)
            .unwrap();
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

        let plain = signed(&chain, &user, held.0, &held.1, held.1.value - 5_000, script);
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
            let block = chain.mine(script.clone(), extra, time, vec![], 48).unwrap();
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
        let msg = sighash(
            &chain.genesis(),
            &issue,
            0,
            funded.1.value,
            &funded.1.script,
        );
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

    #[test]
    fn the_pool_accepts_a_transfer_of_an_unconfirmed_issue() {
        use canary_consensus::{token_id, TokenHold, TokenOp, TOKEN_CARRIER_FEATHERS};

        let mut params = NetworkParams::devnet();
        params.tokens_activation_mtp_ms = Some(0);
        let user = keygen(SchemeId::Falcon512, &[11u8; 32]).unwrap();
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
        let issue_id = issue.txid();
        let mut send = Tx {
            version: 2,
            inputs: vec![
                TxIn {
                    prev: OutPoint {
                        txid: issue_id,
                        vout: 0,
                    },
                    sequence: 0,
                    witness: Witness::Empty,
                },
                TxIn {
                    prev: OutPoint {
                        txid: issue_id,
                        vout: 1,
                    },
                    sequence: 0,
                    witness: Witness::Empty,
                },
            ],
            outputs: vec![TxOut {
                value: TOKEN_CARRIER_FEATHERS,
                script: script.clone(),
            }],
            lock_time: 0,
            extra: 0,
            output_tokens: vec![Some(TokenHold { id, amount: 6 })],
            token_op: TokenOp::Transfer,
        };
        let held = UtxoEntry {
            value: TOKEN_CARRIER_FEATHERS,
            script: script.clone(),
            height: u64::MAX,
            coinbase: false,
            token: Some(TokenHold { id, amount: 6 }),
        };
        let change = UtxoEntry {
            value: entry.value - TOKEN_CARRIER_FEATHERS - 20_000,
            script: script.clone(),
            height: u64::MAX,
            coinbase: false,
            token: None,
        };
        for (index, spent) in [(0usize, &held), (1, &change)] {
            let msg = sighash(&chain.genesis(), &send, index, spent.value, &spent.script);
            send.inputs[index].witness = Witness::Standard {
                scheme: user.scheme,
                public: user.public.clone(),
                signature: sign(user.scheme, &user.secret, &msg.0).unwrap(),
            };
        }
        let mut pool = Mempool::new();
        pool.insert(&chain, issue).unwrap();
        pool.insert(&chain, send.clone())
            .expect("a transfer of an unconfirmed issue must relay");
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        chain
            .template(script.clone(), 2, time, pool.candidates(&chain))
            .expect("issue and transfer fit in one block");

        let mut burn_pool = Mempool::new();
        burn_pool
            .insert(&chain, {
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
                issue
            })
            .unwrap();
        let issue_txid = burn_pool.iter().next().unwrap().txid();
        let change_value = entry.value - TOKEN_CARRIER_FEATHERS - 20_000;
        let mut burn = Tx {
            version: 2,
            inputs: vec![
                TxIn {
                    prev: OutPoint {
                        txid: issue_txid,
                        vout: 0,
                    },
                    sequence: 0,
                    witness: Witness::Empty,
                },
                TxIn {
                    prev: OutPoint {
                        txid: issue_txid,
                        vout: 1,
                    },
                    sequence: 0,
                    witness: Witness::Empty,
                },
            ],
            outputs: vec![
                TxOut {
                    value: TOKEN_CARRIER_FEATHERS,
                    script: script.clone(),
                },
                TxOut {
                    value: change_value - 20_000,
                    script: script.clone(),
                },
            ],
            lock_time: 0,
            extra: 0,
            output_tokens: vec![Some(TokenHold { id, amount: 4 }), None],
            token_op: TokenOp::Burn { id, amount: 2 },
        };
        for (index, value) in [(0usize, TOKEN_CARRIER_FEATHERS), (1, change_value)] {
            let msg = sighash(&chain.genesis(), &burn, index, value, &script);
            burn.inputs[index].witness = Witness::Standard {
                scheme: user.scheme,
                public: user.public.clone(),
                signature: sign(user.scheme, &user.secret, &msg.0).unwrap(),
            };
        }
        burn_pool
            .insert(&chain, burn)
            .expect("a burn of an unconfirmed issue must relay");
    }

    #[test]
    fn an_expired_swap_create_does_not_stop_the_template() {
        use canary_consensus::Party;

        let mut params = NetworkParams::devnet();
        params.contracts_activation_mtp_ms = Some(0);
        let user = keygen(SchemeId::Falcon512, &[12u8; 32]).unwrap();
        let script = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_crypto::pk_hash(SchemeId::Falcon512, &user.public),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let maker = Party::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_crypto::pk_hash(SchemeId::Falcon512, &user.public),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let mut chain = Chain::open(params);
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain.mine(script.clone(), 1, time, vec![], 48).unwrap();
        chain.consider(block, time).unwrap();
        let (prev, entry) = chain.unspent(&script)[0].clone();
        let expiry = (chain.height() + 2) as u32;
        let mut open = Tx {
            version: 1,
            inputs: vec![TxIn {
                prev,
                sequence: 0,
                witness: Witness::Empty,
            }],
            outputs: vec![
                TxOut {
                    value: 25_000,
                    script: Script::Swap {
                        maker,
                        offer_id: canary_primitives::Hash::zero(),
                        offer_amount: 25_000,
                        want_id: canary_primitives::Hash([9; 32]),
                        want_amount: 10_000,
                        expiry_height: expiry,
                    },
                },
                TxOut {
                    value: entry.value - 25_000 - 20_000,
                    script: script.clone(),
                },
            ],
            lock_time: 0,
            extra: 0,
            output_tokens: Vec::new(),
            token_op: canary_consensus::TokenOp::Transfer,
        };
        let msg = sighash(&chain.genesis(), &open, 0, entry.value, &entry.script);
        open.inputs[0].witness = Witness::Standard {
            scheme: user.scheme,
            public: user.public.clone(),
            signature: sign(user.scheme, &user.secret, &msg.0).unwrap(),
        };
        let mut pool = Mempool::new();
        pool.insert(&chain, open).expect("swap create is valid now");
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain.mine(script.clone(), 2, time, vec![], 48).unwrap();
        chain.consider(block, time).unwrap();
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        chain
            .template(script, 3, time, pool.candidates(&chain))
            .expect("an expired swap create must not fail the template");
        pool.drop_inactive(&chain);
        assert!(pool.is_empty());
    }

    #[test]
    fn an_expired_swap_fill_does_not_stop_the_template() {
        use canary_consensus::{token_id, Party, TokenHold, TokenOp, TOKEN_CARRIER_FEATHERS};

        let mut params = NetworkParams::devnet();
        params.tokens_activation_mtp_ms = Some(0);
        params.contracts_activation_mtp_ms = Some(0);
        let maker_key = keygen(SchemeId::Falcon512, &[13u8; 32]).unwrap();
        let taker_key = keygen(SchemeId::Falcon512, &[14u8; 32]).unwrap();
        let maker_script = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_crypto::pk_hash(SchemeId::Falcon512, &maker_key.public),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let taker_script = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_crypto::pk_hash(SchemeId::Falcon512, &taker_key.public),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let maker = Party::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_crypto::pk_hash(SchemeId::Falcon512, &maker_key.public),
            backup_hash: canary_primitives::Hash::zero(),
        };
        let mut chain = Chain::open(params);
        for extra in 1..3 {
            let time = chain.tip_time() + chain.params().target_spacing_ms;
            let block = chain
                .mine(maker_script.clone(), extra, time, vec![], 48)
                .unwrap();
            chain.consider(block, time).unwrap();
        }
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain
            .mine(taker_script.clone(), 3, time, vec![], 48)
            .unwrap();
        chain.consider(block, time).unwrap();
        let (prev, entry) = chain
            .unspent(&maker_script)
            .into_iter()
            .find(|(_, item)| item.token.is_none() && chain.height() - item.height >= 1)
            .unwrap();
        let id = token_id(
            &chain.genesis(),
            &prev.txid,
            prev.vout,
            "Fill",
            "FILL",
            4,
            &maker_script,
        );
        let mut issue = Tx {
            version: 2,
            inputs: vec![TxIn {
                prev,
                sequence: 0,
                witness: Witness::Empty,
            }],
            outputs: vec![
                TxOut {
                    value: TOKEN_CARRIER_FEATHERS,
                    script: maker_script.clone(),
                },
                TxOut {
                    value: entry.value - TOKEN_CARRIER_FEATHERS - 20_000,
                    script: maker_script.clone(),
                },
            ],
            lock_time: 0,
            extra: 0,
            output_tokens: vec![Some(TokenHold { id, amount: 4 }), None],
            token_op: TokenOp::Issue {
                name: "Fill".into(),
                ticker: "FILL".into(),
                supply: 4,
            },
        };
        let msg = sighash(&chain.genesis(), &issue, 0, entry.value, &entry.script);
        issue.inputs[0].witness = Witness::Standard {
            scheme: maker_key.scheme,
            public: maker_key.public.clone(),
            signature: sign(maker_key.scheme, &maker_key.secret, &msg.0).unwrap(),
        };
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain
            .mine(maker_script.clone(), 4, time, vec![issue.clone()], 48)
            .unwrap();
        chain.consider(block, time).unwrap();
        let held = OutPoint {
            txid: issue.txid(),
            vout: 0,
        };
        let expiry = (chain.height() + 3) as u32;
        let swap = Script::Swap {
            maker,
            offer_id: id,
            offer_amount: 4,
            want_id: canary_primitives::Hash::zero(),
            want_amount: 25_000,
            expiry_height: expiry,
        };
        let mut open = Tx {
            version: 2,
            inputs: vec![TxIn {
                prev: held,
                sequence: 0,
                witness: Witness::Empty,
            }],
            outputs: vec![TxOut {
                value: TOKEN_CARRIER_FEATHERS,
                script: swap.clone(),
            }],
            lock_time: 0,
            extra: 0,
            output_tokens: vec![Some(TokenHold { id, amount: 4 })],
            token_op: TokenOp::Transfer,
        };
        let msg = sighash(
            &chain.genesis(),
            &open,
            0,
            TOKEN_CARRIER_FEATHERS,
            &maker_script,
        );
        open.inputs[0].witness = Witness::Standard {
            scheme: maker_key.scheme,
            public: maker_key.public.clone(),
            signature: sign(maker_key.scheme, &maker_key.secret, &msg.0).unwrap(),
        };
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain
            .mine(maker_script.clone(), 5, time, vec![open.clone()], 48)
            .unwrap();
        chain.consider(block, time).unwrap();
        let swap_op = OutPoint {
            txid: open.txid(),
            vout: 0,
        };
        let (coin_op, coin) = chain
            .unspent(&taker_script)
            .into_iter()
            .find(|(_, item)| chain.height() - item.height >= 1)
            .unwrap();
        let mut fill = Tx {
            version: 2,
            inputs: vec![
                TxIn {
                    prev: swap_op,
                    sequence: 0,
                    witness: Witness::Contract {
                        action: canary_consensus::SWAP_FILL,
                        auths: vec![],
                    },
                },
                TxIn {
                    prev: coin_op,
                    sequence: 0,
                    witness: Witness::Empty,
                },
            ],
            outputs: vec![
                TxOut {
                    value: 25_000,
                    script: maker_script.clone(),
                },
                TxOut {
                    value: TOKEN_CARRIER_FEATHERS,
                    script: taker_script.clone(),
                },
                TxOut {
                    value: coin.value - 25_000 - TOKEN_CARRIER_FEATHERS - 20_000,
                    script: taker_script.clone(),
                },
            ],
            lock_time: 0,
            extra: 0,
            output_tokens: vec![None, Some(TokenHold { id, amount: 4 }), None],
            token_op: TokenOp::Transfer,
        };
        let msg = sighash(&chain.genesis(), &fill, 1, coin.value, &coin.script);
        fill.inputs[1].witness = Witness::Standard {
            scheme: taker_key.scheme,
            public: taker_key.public.clone(),
            signature: sign(taker_key.scheme, &taker_key.secret, &msg.0).unwrap(),
        };
        let mut pool = Mempool::new();
        pool.insert(&chain, fill)
            .expect("fill is valid before expiry");
        while chain.height() + 1 < u64::from(expiry) {
            let time = chain.tip_time() + chain.params().target_spacing_ms;
            let block = chain
                .mine(maker_script.clone(), 10 + chain.height(), time, vec![], 48)
                .unwrap();
            chain.consider(block, time).unwrap();
        }
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        chain
            .template(maker_script, 30, time, pool.candidates(&chain))
            .expect("an expired swap fill must not fail the template");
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
            output_tokens: Vec::new(),
            token_op: canary_consensus::TokenOp::Transfer,
        };
        for index in 0..2 {
            let msg = sighash(&chain.genesis(), &tx, index, entry.value, &entry.script);
            tx.inputs[index].witness = Witness::Standard {
                scheme: user.scheme,
                public: user.public.clone(),
                signature: sign(user.scheme, &user.secret, &msg.0).unwrap(),
            };
        }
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
        // The request named a 200-block maturity. Consensus uses the network
        // parameter, which is 100 on testnet and mainnet and 1 on devnet.
        // This chain uses 200 so the rejection follows that parameter.
        let (chain, user, script) = funded_chain(200);
        let (prev, entry) = chain
            .unspent(&script)
            .into_iter()
            .find(|(_, item)| item.coinbase)
            .unwrap();
        assert!(entry.coinbase);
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

        // Maturity 2 is enough to show a spend is accepted once the next block
        // is old enough, without mining a full mainnet maturity window.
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

    fn next_time(chain: &Chain) -> u64 {
        chain.tip_time() + chain.params().target_spacing_ms
    }

    #[test]
    fn consensus_rejects_stay_out_of_the_pool() {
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
            prev,
            &entry,
            entry.value - 5_000,
            script.clone(),
        );
        empty_in.inputs.clear();
        assert_eq!(pool.insert(&chain, empty_in), Err(MempoolError::Consensus));
        assert!(pool.is_empty());
        chain
            .template(script, 2, next_time(&chain), pool.candidates(&chain))
            .expect("rejected payments must not fail the template");
    }

    #[test]
    fn a_bad_pool_entry_is_left_out_of_the_template() {
        let (chain, user, script) = funded_chain(1);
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
        let (chain, user, script) = funded_chain(1);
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
        let (mut chain, user, script) = funded_chain(1);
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
            output_tokens: Vec::new(),
            token_op: canary_consensus::TokenOp::Transfer,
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
                output_tokens: Vec::new(),
                token_op: canary_consensus::TokenOp::Transfer,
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

    fn emergency_spend(
        chain: &Chain,
        backup: &canary_crypto::Keypair,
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
        tx.inputs[0].witness = Witness::Emergency {
            public: backup.public.clone(),
            signature: sign(backup.scheme, &backup.secret, &msg.0).unwrap(),
        };
        tx
    }

    fn trip_mldsa(chain: &mut Chain, payout: Script, extra: u64) {
        let honeypot =
            canary_crypto::honeypot_test_keypair(chain.params().network_id, SchemeId::MlDsa65)
                .unwrap();
        let pot = Script::Honeypot {
            scheme: SchemeId::MlDsa65,
        };
        let (prev, entry) = chain.unspent(&pot)[0].clone();
        let mut trip = Tx {
            version: 1,
            inputs: vec![TxIn {
                prev,
                sequence: 0,
                witness: Witness::Empty,
            }],
            outputs: vec![TxOut {
                value: entry.value,
                script: payout.clone(),
            }],
            lock_time: 0,
            extra: 0,
            output_tokens: Vec::new(),
            token_op: canary_consensus::TokenOp::Transfer,
        };
        let msg = sighash(&chain.genesis(), &trip, 0, entry.value, &entry.script);
        trip.inputs[0].witness = Witness::Standard {
            scheme: honeypot.scheme,
            public: honeypot.public.clone(),
            signature: sign(honeypot.scheme, &honeypot.secret, &msg.0).unwrap(),
        };
        let time = next_time(chain);
        let block = chain.mine(payout, extra, time, vec![trip], 48).unwrap();
        chain.consider(block, time).unwrap();
    }

    fn fund_mldsa_and_trip(
        activation: Option<u64>,
    ) -> (
        Chain,
        canary_crypto::Keypair,
        canary_crypto::Keypair,
        Script,
        Script,
    ) {
        let falcon = keygen(SchemeId::Falcon512, &[31u8; 32]).unwrap();
        let mldsa = keygen(SchemeId::MlDsa65, &[32u8; 32]).unwrap();
        let backup = keygen(SchemeId::SlhDsaShake128s, &[33u8; 32]).unwrap();
        let falcon_script = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: canary_crypto::pk_hash(SchemeId::Falcon512, &falcon.public),
            backup_hash: canary_crypto::backup_hash(&backup.public),
        };
        let mldsa_script = Script::PayToKey {
            scheme: SchemeId::MlDsa65,
            pk_hash: canary_crypto::pk_hash(SchemeId::MlDsa65, &mldsa.public),
            backup_hash: canary_crypto::backup_hash(&backup.public),
        };
        let mut params = NetworkParams::devnet();
        params.ladder_activation_mtp_ms = activation;
        let mut chain = Chain::open(params);
        let time = next_time(&chain);
        let block = chain
            .mine(falcon_script.clone(), 1, time, vec![], 48)
            .unwrap();
        chain.consider(block, time).unwrap();
        let time = next_time(&chain);
        let block = chain
            .mine(mldsa_script.clone(), 2, time, vec![], 48)
            .unwrap();
        chain.consider(block, time).unwrap();
        let (prev, entry) = chain
            .unspent(&falcon_script)
            .into_iter()
            .find(|(_, item)| item.height == 1)
            .unwrap();
        let fund = signed(
            &chain,
            &falcon,
            prev,
            &entry,
            entry.value,
            Script::Honeypot {
                scheme: SchemeId::MlDsa65,
            },
        );
        let time = next_time(&chain);
        let block = chain
            .mine(falcon_script.clone(), 3, time, vec![fund], 48)
            .unwrap();
        chain.consider(block, time).unwrap();
        trip_mldsa(&mut chain, falcon_script.clone(), 4);
        assert!(chain.canary().tripped[SchemeId::MlDsa65 as u8 as usize]);
        assert_eq!(chain.canary().active, SchemeId::Falcon512);
        (chain, falcon, backup, falcon_script, mldsa_script)
    }

    #[test]
    fn backup_spend_of_a_tripped_scheme_matches_consensus_before_activation() {
        let (chain, _falcon, backup, falcon_script, mldsa_script) =
            fund_mldsa_and_trip(Some(u64::MAX));
        assert!(!chain.ladder_active());
        let (prev, entry) = chain
            .unspent(&mldsa_script)
            .into_iter()
            .find(|(_, item)| item.height == 2)
            .unwrap();
        let emergency = emergency_spend(
            &chain,
            &backup,
            prev,
            &entry,
            entry.value - 100_000,
            falcon_script.clone(),
        );
        assert!(
            chain
                .mine(
                    falcon_script,
                    5,
                    next_time(&chain),
                    vec![emergency.clone()],
                    48
                )
                .is_err(),
            "consensus refuses the backup spend before the ladder rules"
        );
        let mut pool = Mempool::new();
        assert_eq!(
            pool.insert(&chain, emergency),
            Err(MempoolError::Consensus),
            "the pool refuses the same spend before the ladder rules"
        );
    }

    #[test]
    fn backup_spend_of_a_tripped_scheme_matches_consensus_after_activation() {
        let (chain, _falcon, backup, falcon_script, mldsa_script) = fund_mldsa_and_trip(Some(0));
        assert!(chain.ladder_active());
        let (prev, entry) = chain
            .unspent(&mldsa_script)
            .into_iter()
            .find(|(_, item)| item.height == 2)
            .unwrap();
        let emergency = emergency_spend(
            &chain,
            &backup,
            prev,
            &entry,
            entry.value - 100_000,
            falcon_script.clone(),
        );
        chain
            .mine(
                falcon_script.clone(),
                5,
                next_time(&chain),
                vec![emergency.clone()],
                48,
            )
            .expect("consensus accepts the backup spend after the ladder rules");
        let mut pool = Mempool::new();
        pool.insert(&chain, emergency)
            .expect("the pool accepts the same spend after the ladder rules");
        chain
            .template(falcon_script, 6, next_time(&chain), pool.candidates(&chain))
            .expect("the accepted backup spend can enter a template");
    }

    #[test]
    fn including_a_parent_drops_its_mempool_children() {
        let (mut chain, user, script) = funded_chain(1);
        mine_one(&mut chain, script.clone(), 2);
        let mut coins = chain.unspent(&script);
        coins.sort_by_key(|(_, item)| item.height);
        let (prev_a, entry_a) = coins[0].clone();
        let parent = signed(
            &chain,
            &user,
            prev_a,
            &entry_a,
            entry_a.value - 5_000,
            script.clone(),
        );
        let parent_id = parent.txid();
        let child_entry = UtxoEntry {
            value: parent.outputs[0].value,
            script: script.clone(),
            height: u64::MAX,
            coinbase: false,
            token: None,
        };
        let child = signed(
            &chain,
            &user,
            OutPoint {
                txid: parent_id,
                vout: 0,
            },
            &child_entry,
            child_entry.value - 5_000,
            script.clone(),
        );
        let child_id = child.txid();
        let mut pool = Mempool::new();
        pool.insert(&chain, parent.clone()).unwrap();
        pool.insert(&chain, child).unwrap();
        assert_eq!(pool.len(), 2);
        pool.remove_conflicts_and_included(&[parent]);
        assert!(pool.get(&parent_id).is_none());
        assert!(
            pool.get(&child_id).is_some(),
            "a child stays when its parent confirms and the child does not"
        );
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn a_confirmed_conflict_drops_the_pool_spend_and_its_children() {
        let (mut chain, user, script) = funded_chain(1);
        mine_one(&mut chain, script.clone(), 2);
        let mut coins = chain.unspent(&script);
        coins.sort_by_key(|(_, item)| item.height);
        let (prev_a, entry_a) = coins[0].clone();
        let parent = signed(
            &chain,
            &user,
            prev_a.clone(),
            &entry_a,
            entry_a.value - 5_000,
            script.clone(),
        );
        let parent_id = parent.txid();
        let child_entry = UtxoEntry {
            value: parent.outputs[0].value,
            script: script.clone(),
            height: u64::MAX,
            coinbase: false,
            token: None,
        };
        let child = signed(
            &chain,
            &user,
            OutPoint {
                txid: parent_id,
                vout: 0,
            },
            &child_entry,
            child_entry.value - 5_000,
            script.clone(),
        );
        let child_id = child.txid();
        let rival = signed(
            &chain,
            &user,
            prev_a,
            &entry_a,
            entry_a.value - 6_000,
            script,
        );
        let mut pool = Mempool::new();
        pool.insert(&chain, parent).unwrap();
        pool.insert(&chain, child).unwrap();
        pool.remove_conflicts_and_included(&[rival]);
        assert!(pool.get(&parent_id).is_none());
        assert!(
            pool.get(&child_id).is_none(),
            "a child of a conflicted spend must leave the pool"
        );
        assert!(pool.is_empty());
    }

    #[test]
    fn evicting_a_parent_drops_its_mempool_children() {
        let (mut chain, user, script) = funded_chain(1);
        mine_one(&mut chain, script.clone(), 2);
        let mut coins = chain.unspent(&script);
        coins.sort_by_key(|(_, item)| item.height);
        let (prev_a, entry_a) = coins[0].clone();
        let parent = signed(
            &chain,
            &user,
            prev_a,
            &entry_a,
            entry_a.value - 5_000,
            script.clone(),
        );
        let parent_id = parent.txid();
        let child_entry = UtxoEntry {
            value: parent.outputs[0].value,
            script: script.clone(),
            height: u64::MAX,
            coinbase: false,
            token: None,
        };
        let child = signed(
            &chain,
            &user,
            OutPoint {
                txid: parent_id,
                vout: 0,
            },
            &child_entry,
            child_entry.value - 5_000,
            script,
        );
        let child_id = child.txid();
        let mut pool = Mempool::new();
        pool.insert(&chain, parent).unwrap();
        pool.insert(&chain, child).unwrap();
        pool.evict(&parent_id);
        assert!(pool.get(&parent_id).is_none());
        assert!(pool.get(&child_id).is_none());
        assert!(pool.is_empty());
    }
}

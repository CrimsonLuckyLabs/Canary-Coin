//! Read-only chain facts for the website explorer.
//!
//! Circulating feathers are outputs consensus will accept as inputs in the
//! next block: pay-to-key, vault, and honeypot outputs that have passed
//! coinbase maturity. The ladder treasury and the genesis null output have
//! no spend path, so they are not circulating. There is no separate ladder
//! score: the status is the existing green / amber / red state.

use crate::rules::CanaryStatus;
use crate::types::{is_coinbase, OutPoint, Script, TreasuryKind, Tx};
use crate::Chain;
use crate::UtxoEntry;
use canary_crypto::{address_for, address_hrp, decode_address, pk_hash, AddressKind};
use canary_primitives::{Hash, SchemeId};
use num_bigint::BigUint;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// Mined blocks in the hashrate window. The parent of the oldest is the
/// timestamp anchor and is not counted as work.
pub const HASHRATE_WINDOW_BLOCKS: u64 = 20;

/// A tip older than this many target spacings is idle. The estimate still
/// includes that gap, so the displayed rate falls instead of holding the
/// last burst.
const STALE_SPACINGS: u64 = 6;

/// Spans shorter than this are not a rate. A 1 ms glitch must not become EH/s.
const MIN_SPAN_MS: u64 = 1_000;

/// Confirmed movements kept by [`AddressFollow::newest`]. The website does not
/// use this scan; it pages through [`Chain::open_activity`].
const ACTIVITY_LIMIT: usize = 40;

/// Movements one explorer request will return. The next page is another request.
pub const ACTIVITY_PAGE: usize = 20;

/// Highest `offset` the explorer will walk. A larger offset returns an empty
/// page without scanning the chain.
pub const ACTIVITY_PAGE_MAX_OFFSET: usize = 400;

/// Transactions one activity scan will visit. An unused address stops here
/// instead of walking the chain back to genesis.
pub const ACTIVITY_SCAN_BUDGET: usize = 20_000;

/// A coinbase output can be spent in a block at `next_height` once this many
/// blocks have been built on top of it. `next_height` is the height of the
/// block that would include the spend.
pub fn coinbase_is_mature(entry_height: u64, next_height: u64, maturity: u64) -> bool {
    next_height.saturating_sub(entry_height) >= maturity
}

/// Expected lottery tickets to find a block at `target`. This is the inverse
/// of `target_one_in`: `2^256 / target`. A zero target is not a usable figure.
pub fn expected_hashes(target: &Hash) -> BigUint {
    let denom = BigUint::from_bytes_be(&target.0);
    if denom == BigUint::from(0u32) {
        return BigUint::from(0u32);
    }
    let numer = BigUint::from(1u8) << 256;
    numer / denom
}

/// Tickets per block implied by a lottery target. Decimal form of
/// [`expected_hashes`].
pub fn lottery_odds(target: &Hash) -> String {
    expected_hashes(target).to_str_radix(10)
}

/// One header in height order. The first sample is the anchor: its timestamp
/// starts the window and its expected work is ignored. Later samples are
/// mined blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashrateSample {
    pub height: u64,
    pub time_ms: u64,
    pub expected_hashes: BigUint,
}

/// Network ticket rate estimated from recent proof-of-work.
///
/// `hashes_per_second` is an integer decimal string. `display` is that rate
/// in H/s, kH/s, MH/s, and so on, or an em dash when the chain cannot support
/// an estimate. The unit is a lottery ticket: one short lattice vector tried
/// against the block-hash target. That is the figure `one_in` counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashrateEstimate {
    pub hashes_per_second: Option<String>,
    pub display: String,
    pub window_blocks: u32,
    pub window_ms: u64,
    pub idle_ms: u64,
    pub stale: bool,
    pub basis: String,
}

impl HashrateEstimate {
    fn unknown() -> Self {
        Self {
            hashes_per_second: None,
            display: "—".to_string(),
            window_blocks: 0,
            window_ms: 0,
            idle_ms: 0,
            stale: false,
            basis: "Not enough blocks yet".to_string(),
        }
    }
}

/// Estimated network hashrate.
///
/// `samples` is in any order; it is sorted by height. The oldest sample is
/// only a timestamp anchor (genesis, when that is all that precedes the
/// window). Each later block contributes its expected tickets, `2^256 /
/// lottery_target`, when its timestamp is strictly later than the previous
/// block that was kept. A zero or negative delta is skipped, so it is never
/// used as a divisor.
///
/// ```text
/// hashes_per_second = sum(expected tickets) * 1000 / span_ms
/// span_ms           = max(now_ms, last counted block time) - anchor time
/// ```
///
/// Extending the span through `now_ms` counts a gap after the tip. A chain
/// that has stopped mining therefore shows a lower rate, and `stale` is set
/// once that gap exceeds six target spacings. Height 0 (anchor only) and a
/// span under one second return no estimate.
pub fn estimate_hashrate(
    samples: &[HashrateSample],
    now_ms: u64,
    spacing_ms: u64,
) -> HashrateEstimate {
    let mut samples = samples.to_vec();
    samples.sort_by_key(|sample| sample.height);
    if samples.len() < 2 {
        return HashrateEstimate::unknown();
    }
    let mut cursor = 0usize;
    let mut work = BigUint::from(0u32);
    let mut counted = 0u32;
    let mut start: Option<u64> = None;
    let mut last_good: Option<u64> = None;
    for i in 1..samples.len() {
        let dt = samples[i].time_ms as i128 - samples[cursor].time_ms as i128;
        if dt <= 0 {
            continue;
        }
        if samples[i].expected_hashes == BigUint::from(0u32) {
            cursor = i;
            continue;
        }
        if start.is_none() {
            start = Some(samples[cursor].time_ms);
        }
        work += &samples[i].expected_hashes;
        counted = counted.saturating_add(1);
        last_good = Some(samples[i].time_ms);
        cursor = i;
    }
    let (Some(anchor), Some(last_block)) = (start, last_good) else {
        return HashrateEstimate::unknown();
    };
    let tip_time = samples
        .last()
        .map(|sample| sample.time_ms)
        .unwrap_or(last_block);
    let idle_ms = now_ms.saturating_sub(tip_time);
    let end = now_ms.max(last_block);
    let span = end.saturating_sub(anchor);
    if span < MIN_SPAN_MS || work == BigUint::from(0u32) {
        return HashrateEstimate::unknown();
    }
    let hps = work * BigUint::from(1000u64) / BigUint::from(span);
    let stale = spacing_ms > 0 && idle_ms > spacing_ms.saturating_mul(STALE_SPACINGS);
    HashrateEstimate {
        display: format_hashrate(&hps),
        hashes_per_second: Some(hps.to_str_radix(10)),
        window_blocks: counted,
        window_ms: span,
        idle_ms,
        stale,
        basis: basis_line(counted, stale, idle_ms),
    }
}

fn basis_line(blocks: u32, stale: bool, idle_ms: u64) -> String {
    let phrase = if blocks == 1 {
        "1 block".to_string()
    } else {
        format!("{blocks} blocks")
    };
    if stale {
        format!("Idle {} · est. from {phrase}", format_duration(idle_ms))
    } else {
        format!("Est. from {phrase}")
    }
}

fn format_duration(ms: u64) -> String {
    let secs = ms / 1000;
    if secs < 60 {
        return format!("{secs}s");
    }
    let mins = secs / 60;
    if mins < 60 {
        return format!("{mins}m");
    }
    let hours = mins / 60;
    if hours < 48 {
        return format!("{hours}h");
    }
    format!("{}d", hours / 24)
}

fn format_hashrate(hps: &BigUint) -> String {
    const UNITS: [&str; 7] = ["H/s", "kH/s", "MH/s", "GH/s", "TH/s", "PH/s", "EH/s"];
    if hps == &BigUint::from(0u32) {
        return "0 H/s".to_string();
    }
    let thousand = BigUint::from(1000u32);
    let mut unit = 0usize;
    let mut whole = hps.clone();
    let mut frac = BigUint::from(0u32);
    while &whole >= &thousand && unit + 1 < UNITS.len() {
        frac = &whole % &thousand;
        whole /= &thousand;
        unit += 1;
    }
    if unit == 0 || &whole >= &thousand {
        return format!("{whole} {}", UNITS[unit]);
    }
    let whole_n = big_u32(&whole);
    let frac_n = big_u32(&frac);
    if whole_n >= 100 {
        format!("{whole_n} {}", UNITS[unit])
    } else if whole_n >= 10 {
        let tenth = frac_n / 100;
        if tenth == 0 {
            format!("{whole_n} {}", UNITS[unit])
        } else {
            format!("{whole_n}.{tenth} {}", UNITS[unit])
        }
    } else {
        let hundredths = frac_n / 10;
        if hundredths == 0 {
            format!("{whole_n} {}", UNITS[unit])
        } else if hundredths % 10 == 0 {
            format!("{whole_n}.{} {}", hundredths / 10, UNITS[unit])
        } else {
            format!("{whole_n}.{hundredths:02} {}", UNITS[unit])
        }
    }
}

fn big_u32(n: &BigUint) -> u32 {
    match n.to_u32_digits().as_slice() {
        [] => 0,
        [one] => *one,
        _ => u32::MAX,
    }
}

fn wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Supply {
    pub circulating: u64,
    pub immature: u64,
    pub ladder: u64,
    pub burned: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RankedAddress {
    pub address: String,
    pub feathers: u64,
    pub spendable: u64,
    pub outputs: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoneypotRow {
    pub scheme: String,
    /// SHA3-256 fingerprint of the pinned public key. Not an address.
    pub fingerprint: String,
    pub feathers: u64,
    pub spendable: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockRow {
    pub height: u64,
    pub hash: String,
    pub time_ms: u64,
    pub tx_count: u32,
    pub one_in: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DifficultyPoint {
    pub height: u64,
    pub one_in: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplorerView {
    pub network: String,
    pub genesis: String,
    pub height: u64,
    pub tip: String,
    pub maturity: u64,
    pub supply: Supply,
    pub ladder_status: String,
    pub ladder_active: String,
    pub ladder_max_solved: u16,
    pub ladder_tripped: bool,
    pub migration_deadline: Option<u64>,
    pub honeypots: Vec<HoneypotRow>,
    pub richest: Vec<RankedAddress>,
    pub recent: Vec<BlockRow>,
    pub difficulty: Vec<DifficultyPoint>,
    pub hashrate: HashrateEstimate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressBalance {
    pub address: String,
    pub feathers: u64,
    pub spendable: u64,
    pub outputs: u32,
}

/// One confirmed or pending movement for an address.
///
/// `mined` is a coinbase payout. `received` is an output from someone else.
/// `sent` is value that left the address, not counting change that came back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressMove {
    pub kind: String,
    pub pending: bool,
    pub height: Option<u64>,
    pub time_ms: u64,
    pub txid: String,
    pub feathers: u64,
    pub fee: Option<u64>,
    pub counterparty: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressView {
    pub balance: AddressBalance,
    pub moves: Vec<AddressMove>,
    pub truncated: bool,
}

/// One explorer page of address activity. `moves` is newest first and holds
/// at most [`ACTIVITY_PAGE`] rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressPage {
    pub balance: AddressBalance,
    pub moves: Vec<AddressMove>,
    pub has_more: bool,
}

/// In-progress scan. The node appends mempool transactions before [`newest`](Self::newest).
pub struct AddressFollow {
    pub balance: AddressBalance,
    script: Script,
    hrp: String,
    owned: HashMap<(Hash, u32), u64>,
    moves: Vec<AddressMove>,
}

impl Chain {
    pub fn explorer(&self) -> ExplorerView {
        let next = self.height().saturating_add(1);
        let maturity = self.params().coinbase_maturity;
        let mut supply = Supply {
            circulating: 0,
            immature: 0,
            ladder: 0,
            burned: 0,
        };
        let mut by_address: Vec<(String, u64, u64, u32)> = Vec::new();
        let mut grouped: HashMap<String, (u64, u64, u32)> = HashMap::new();
        for (_, entry) in self.utxos() {
            classify(self, entry, next, maturity, &mut supply, &mut grouped);
        }
        for (address, (feathers, spendable, outputs)) in grouped {
            by_address.push((address, feathers, spendable, outputs));
        }
        by_address.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        by_address.truncate(8);
        let state = self.canary();
        let status = state.status(self.params());
        let active = state.active;
        ExplorerView {
            network: self.params().name.to_string(),
            genesis: hex_hash(&self.genesis()),
            height: self.height(),
            tip: hex_hash(&self.tip()),
            maturity,
            supply,
            ladder_status: status_name(status).to_string(),
            ladder_active: active.to_string(),
            ladder_max_solved: state.max_solved,
            ladder_tripped: state.tripped[active as u8 as usize],
            migration_deadline: state.migration_deadline,
            honeypots: SchemeId::all()
                .into_iter()
                .map(|scheme| honeypot_row(self, scheme, next, maturity))
                .collect(),
            richest: by_address
                .into_iter()
                .map(|(address, feathers, spendable, outputs)| RankedAddress {
                    address,
                    feathers,
                    spendable,
                    outputs,
                })
                .collect(),
            recent: recent_blocks(self),
            difficulty: difficulty_points(self),
            hashrate: estimate_hashrate(
                &hashrate_samples(self),
                wall_ms(),
                self.params().target_spacing_ms,
            ),
        }
    }

    pub fn lookup_address(&self, raw: &str) -> Result<AddressBalance, String> {
        let raw = raw.trim();
        if raw.is_empty() || raw.len() > 120 {
            return Err("That is not an address.".into());
        }
        let hrp = address_hrp(raw).map_err(|_| "That is not an address.".to_string())?;
        if hrp != self.params().hrp {
            return Err(format!(
                "This explorer is {}. That address is for another network.",
                self.params().name
            ));
        }
        let decoded = decode_address(raw).map_err(|_| "That is not an address.".to_string())?;
        let script = match decoded.kind {
            AddressKind::Standard => Script::PayToKey {
                scheme: decoded.scheme,
                pk_hash: decoded.pk_hash,
                backup_hash: decoded.backup_hash,
            },
            AddressKind::Vault => Script::Vault {
                pk_hash: decoded.pk_hash,
            },
        };
        let next = self.height().saturating_add(1);
        let maturity = self.params().coinbase_maturity;
        let mut feathers = 0u64;
        let mut spendable = 0u64;
        let mut outputs = 0u32;
        for (_, entry) in self.unspent(&script) {
            feathers = feathers.saturating_add(entry.value);
            outputs = outputs.saturating_add(1);
            // Carrier CANARY on a token output can move only with those tokens.
            if output_spendable(&entry, next, maturity) && entry.token.is_none() {
                spendable = spendable.saturating_add(entry.value);
            }
        }
        Ok(AddressBalance {
            address: raw.to_string(),
            feathers,
            spendable,
            outputs,
        })
    }

    /// Token balances for one address script. Capped so a lookup stays bounded.
    pub fn address_tokens(&self, script: &Script) -> Vec<(crate::tokens::TokenRecord, u64)> {
        let mut totals: HashMap<Hash, u64> = HashMap::new();
        for (_, entry) in self.unspent(script) {
            if let Some(hold) = entry.token {
                let slot = totals.entry(hold.id).or_insert(0);
                *slot = slot.checked_add(hold.amount).unwrap_or(u64::MAX);
            }
        }
        let mut out = Vec::new();
        for (id, amount) in totals {
            if let Some(record) = self.token(&id) {
                out.push((record.clone(), amount));
            }
        }
        out.sort_by(|a, b| a.0.ticker.cmp(&b.0.ticker).then(a.0.id.cmp(&b.0.id)));
        out.truncate(64);
        out
    }

    /// Confirmed sends, receives, and coinbase payouts for `raw`.
    ///
    /// The scan walks the canonical chain in memory. It does not build an index.
    /// [`AddressFollow::newest`] keeps the latest [`ACTIVITY_LIMIT`] rows.
    pub fn follow_address(&self, raw: &str) -> Result<AddressFollow, String> {
        let balance = self.lookup_address(raw)?;
        let decoded =
            decode_address(&balance.address).map_err(|_| "That is not an address.".to_string())?;
        let script = match decoded.kind {
            AddressKind::Standard => Script::PayToKey {
                scheme: decoded.scheme,
                pk_hash: decoded.pk_hash,
                backup_hash: decoded.backup_hash,
            },
            AddressKind::Vault => Script::Vault {
                pk_hash: decoded.pk_hash,
            },
        };
        let mut follow = AddressFollow {
            balance,
            script,
            hrp: self.params().hrp.to_string(),
            owned: HashMap::new(),
            moves: Vec::new(),
        };
        for hash in self.canon_hashes() {
            let Some(block) = self.block(hash) else {
                continue;
            };
            let height = self.height_of_hash(hash).unwrap_or(0);
            for tx in &block.txs {
                follow.observe(
                    tx,
                    &|txid, vout| self.script_of(txid, vout),
                    Some(height),
                    block.header.time,
                    false,
                );
            }
        }
        Ok(follow)
    }

    /// Script of a confirmed output, spent or not.
    pub fn script_of(&self, txid: &Hash, vout: u32) -> Option<Script> {
        let op = OutPoint { txid: *txid, vout };
        if let Some(entry) = self.utxo(&op) {
            return Some(entry.script.clone());
        }
        let hash = self.tx_block(txid)?;
        let block = self.block(&hash)?;
        block
            .txs
            .iter()
            .find(|tx| tx.txid() == *txid)
            .and_then(|tx| tx.outputs.get(vout as usize))
            .map(|output| output.script.clone())
    }

    /// Script and value of a confirmed output, spent or not.
    pub fn output_parts(&self, txid: &Hash, vout: u32) -> Option<(Script, u64)> {
        let op = OutPoint { txid: *txid, vout };
        if let Some(entry) = self.utxo(&op) {
            return Some((entry.script.clone(), entry.value));
        }
        let hash = self.tx_block(txid)?;
        let block = self.block(&hash)?;
        let output = block
            .txs
            .iter()
            .find(|tx| tx.txid() == *txid)?
            .outputs
            .get(vout as usize)?;
        Some((output.script.clone(), output.value))
    }

    /// Lazy newest-first activity for `raw`. Pulling the iterator stops as
    /// soon as the caller stops, so a 20-row page does not walk the rest of
    /// the chain or retain the rows it skipped.
    pub fn open_activity(&self, raw: &str) -> Result<ActivityScan<'_>, String> {
        let balance = self.lookup_address(raw)?;
        let decoded =
            decode_address(&balance.address).map_err(|_| "That is not an address.".to_string())?;
        let script = match decoded.kind {
            AddressKind::Standard => Script::PayToKey {
                scheme: decoded.scheme,
                pk_hash: decoded.pk_hash,
                backup_hash: decoded.backup_hash,
            },
            AddressKind::Vault => Script::Vault {
                pk_hash: decoded.pk_hash,
            },
        };
        Ok(ActivityScan {
            chain: self,
            balance,
            script,
            hrp: self.params().hrp.to_string(),
            height: self.height(),
            remaining: None,
            done: false,
            visited: 0,
            budget: ACTIVITY_SCAN_BUDGET,
            budget_hit: false,
        })
    }

    /// One page of confirmed activity, newest first.
    pub fn address_history(
        &self,
        raw: &str,
        offset: usize,
        limit: usize,
    ) -> Result<AddressPage, String> {
        if offset > ACTIVITY_PAGE_MAX_OFFSET {
            let balance = self.lookup_address(raw)?;
            return Ok(AddressPage {
                balance,
                moves: Vec::new(),
                has_more: false,
            });
        }
        let scan = self.open_activity(raw)?;
        let balance = scan.balance.clone();
        let limit = limit.min(ACTIVITY_PAGE);
        let mut scan = scan;
        let (moves, has_more) = take_page(&mut scan, offset, limit);
        Ok(AddressPage {
            balance,
            moves,
            has_more: (has_more || scan.budget_hit()) && offset < ACTIVITY_PAGE_MAX_OFFSET,
        })
    }
}

impl AddressFollow {
    pub fn observe(
        &mut self,
        tx: &Tx,
        resolve: &dyn Fn(&Hash, u32) -> Option<Script>,
        height: Option<u64>,
        time_ms: u64,
        pending: bool,
    ) {
        if let Some(row) = classify_move(
            &self.hrp,
            &self.script,
            tx,
            resolve,
            &mut self.owned,
            height,
            time_ms,
            pending,
        ) {
            self.moves.push(row);
        }
    }

    pub fn newest(self) -> AddressView {
        let truncated = self.moves.len() > ACTIVITY_LIMIT;
        let mut moves = self.moves;
        if truncated {
            moves = moves.split_off(moves.len() - ACTIVITY_LIMIT);
        }
        moves.reverse();
        AddressView {
            balance: self.balance,
            moves,
            truncated,
        }
    }
}

/// Newest-first confirmed activity. Each `next` visits one older transaction
/// and returns only when that transaction touches the address.
pub struct ActivityScan<'a> {
    chain: &'a Chain,
    pub balance: AddressBalance,
    script: Script,
    hrp: String,
    height: u64,
    /// Transactions not yet visited in the current block, counting from the end.
    remaining: Option<usize>,
    done: bool,
    visited: usize,
    budget: usize,
    budget_hit: bool,
}

impl<'a> ActivityScan<'a> {
    pub fn script(&self) -> &Script {
        &self.script
    }

    pub fn hrp(&self) -> &str {
        &self.hrp
    }

    /// True when the scan stopped at [`ACTIVITY_SCAN_BUDGET`] before genesis.
    pub fn budget_hit(&self) -> bool {
        self.budget_hit
    }

    fn pull_face(&mut self) -> Option<(TxFace, u64, u64)> {
        while !self.done {
            let height = self.height;
            let hash = match self.chain.canon_hashes().get(height as usize).copied() {
                Some(hash) => hash,
                None => {
                    self.done = true;
                    return None;
                }
            };
            enum Step {
                Down,
                Row(TxFace, u64, usize),
            }
            let step = match self.chain.block(&hash) {
                None => Step::Down,
                Some(block) => {
                    let left = self.remaining.unwrap_or(block.txs.len());
                    if left == 0 {
                        Step::Down
                    } else {
                        let index = left - 1;
                        Step::Row(TxFace::from_tx(&block.txs[index]), block.header.time, index)
                    }
                }
            };
            match step {
                Step::Down => {
                    self.remaining = None;
                    if self.height == 0 {
                        self.done = true;
                        return None;
                    }
                    self.height -= 1;
                }
                Step::Row(face, time, index) => {
                    if self.visited >= self.budget {
                        self.done = true;
                        self.budget_hit = true;
                        return None;
                    }
                    self.visited += 1;
                    self.remaining = Some(index);
                    return Some((face, time, height));
                }
            }
        }
        None
    }
}

impl Iterator for ActivityScan<'_> {
    type Item = AddressMove;

    fn next(&mut self) -> Option<AddressMove> {
        while let Some((face, time, height)) = self.pull_face() {
            if let Some(row) = classify_face(
                &self.hrp,
                &self.script,
                &face,
                &|txid, vout| self.chain.output_parts(txid, vout),
                Some(height),
                time,
                false,
            ) {
                return Some(row);
            }
        }
        None
    }
}

struct TxFace {
    txid: Hash,
    coinbase: bool,
    inputs: Vec<OutPoint>,
    outputs: Vec<(Script, u64)>,
}

impl TxFace {
    fn from_tx(tx: &Tx) -> Self {
        Self {
            txid: tx.txid(),
            coinbase: is_coinbase(tx),
            inputs: tx.inputs.iter().map(|input| input.prev.clone()).collect(),
            outputs: tx
                .outputs
                .iter()
                .map(|output| (output.script.clone(), output.value))
                .collect(),
        }
    }
}

/// Classify one transaction using resolved previous outputs.
///
/// Pending inputs that are not on the chain are the caller's to resolve.
/// A zero output to this address and a foreign input ends the lookup early,
/// so unrelated transactions cost one prevout read.
pub fn activity_of(
    hrp: &str,
    ours: &Script,
    tx: &Tx,
    resolve: &dyn Fn(&Hash, u32) -> Option<(Script, u64)>,
    height: Option<u64>,
    time_ms: u64,
    pending: bool,
) -> Option<AddressMove> {
    classify_face(
        hrp,
        ours,
        &TxFace::from_tx(tx),
        resolve,
        height,
        time_ms,
        pending,
    )
}

fn classify_face(
    hrp: &str,
    ours: &Script,
    face: &TxFace,
    resolve: &dyn Fn(&Hash, u32) -> Option<(Script, u64)>,
    height: Option<u64>,
    time_ms: u64,
    pending: bool,
) -> Option<AddressMove> {
    let our_address = script_address(hrp, ours);
    let mut got = 0u64;
    let mut paid_out = 0u64;
    let mut output_sum = 0u64;
    for (script, value) in &face.outputs {
        output_sum = output_sum.saturating_add(*value);
        if script == ours {
            got = got.saturating_add(*value);
        } else {
            paid_out = paid_out.saturating_add(*value);
        }
    }
    if face.coinbase {
        if got == 0 {
            return None;
        }
        return Some(move_row(
            "mined", pending, height, time_ms, &face.txid, got, None, None,
        ));
    }
    if got == 0 {
        let mut spent = 0u64;
        if face.inputs.is_empty() {
            return None;
        }
        for input in &face.inputs {
            match resolve(&input.txid, input.vout) {
                Some((script, value)) if &script == ours => {
                    spent = spent.saturating_add(value);
                }
                _ => return None,
            }
        }
        if spent == 0 {
            return None;
        }
        let feathers = if paid_out > 0 {
            paid_out
        } else {
            spent.saturating_sub(got)
        };
        if feathers == 0 {
            return None;
        }
        let fee = spent.saturating_sub(output_sum);
        return Some(move_row(
            "sent",
            pending,
            height,
            time_ms,
            &face.txid,
            feathers,
            (fee > 0).then_some(fee),
            counterparty_output(hrp, ours, face, &our_address),
        ));
    }
    let mut spent = 0u64;
    let mut our_inputs = true;
    let mut any_input = false;
    let mut foreign: Option<Script> = None;
    for input in &face.inputs {
        any_input = true;
        match resolve(&input.txid, input.vout) {
            Some((script, value)) if &script == ours => {
                spent = spent.saturating_add(value);
            }
            other => {
                our_inputs = false;
                if foreign.is_none() {
                    foreign = other.map(|(script, _)| script);
                }
            }
        }
    }
    if any_input && our_inputs && spent > 0 {
        let feathers = if paid_out > 0 {
            paid_out
        } else {
            spent.saturating_sub(got)
        };
        if feathers == 0 {
            return None;
        }
        let fee = spent.saturating_sub(output_sum);
        return Some(move_row(
            "sent",
            pending,
            height,
            time_ms,
            &face.txid,
            feathers,
            (fee > 0).then_some(fee),
            counterparty_output(hrp, ours, face, &our_address),
        ));
    }
    Some(move_row(
        "received",
        pending,
        height,
        time_ms,
        &face.txid,
        got,
        None,
        foreign.and_then(|script| {
            script_address(hrp, &script).filter(|address| Some(address) != our_address.as_ref())
        }),
    ))
}

fn counterparty_output(
    hrp: &str,
    ours: &Script,
    face: &TxFace,
    our_address: &Option<String>,
) -> Option<String> {
    face.outputs.iter().find_map(|(script, _)| {
        if script == ours {
            return None;
        }
        script_address(hrp, script).filter(|address| Some(address) != our_address.as_ref())
    })
}

fn move_row(
    kind: &str,
    pending: bool,
    height: Option<u64>,
    time_ms: u64,
    txid: &Hash,
    feathers: u64,
    fee: Option<u64>,
    counterparty: Option<String>,
) -> AddressMove {
    AddressMove {
        kind: kind.to_string(),
        pending,
        height,
        time_ms,
        txid: hex_hash(txid),
        feathers,
        fee,
        counterparty,
    }
}

/// Keep `limit` items after skipping `offset`. Pulls one extra item so
/// `has_more` does not require the rest of the iterator.
pub fn take_page<I, T>(iter: I, offset: usize, limit: usize) -> (Vec<T>, bool)
where
    I: IntoIterator<Item = T>,
{
    let mut iter = iter.into_iter();
    for _ in 0..offset {
        if iter.next().is_none() {
            return (Vec::new(), false);
        }
    }
    if limit == 0 {
        return (Vec::new(), iter.next().is_some());
    }
    let mut page = Vec::with_capacity(limit);
    for _ in 0..limit {
        match iter.next() {
            Some(item) => page.push(item),
            None => return (page, false),
        }
    }
    (page, iter.next().is_some())
}

fn classify(
    chain: &Chain,
    entry: &UtxoEntry,
    next: u64,
    maturity: u64,
    supply: &mut Supply,
    grouped: &mut HashMap<String, (u64, u64, u32)>,
) {
    match &entry.script {
        Script::Null | Script::Note(_) => {
            supply.burned = supply.burned.saturating_add(entry.value);
        }
        Script::Treasury {
            kind: TreasuryKind::Ladder,
        } => {
            supply.ladder = supply.ladder.saturating_add(entry.value);
        }
        Script::Treasury {
            kind: TreasuryKind::Bounty,
        } => {
            supply.burned = supply.burned.saturating_add(entry.value);
        }
        Script::Honeypot { .. } => add_spendable(supply, entry, next, maturity),
        Script::Escrow { .. } | Script::Multi { .. } | Script::Swap { .. } => {
            add_spendable(supply, entry, next, maturity);
        }
        Script::PayToKey { .. } | Script::Vault { .. } => {
            add_spendable(supply, entry, next, maturity);
            if let Some(address) = script_address(chain.params().hrp, &entry.script) {
                let row = grouped.entry(address).or_insert((0, 0, 0));
                row.0 = row.0.saturating_add(entry.value);
                row.2 = row.2.saturating_add(1);
                if output_spendable(entry, next, maturity) {
                    row.1 = row.1.saturating_add(entry.value);
                }
            }
        }
    }
}

fn add_spendable(supply: &mut Supply, entry: &UtxoEntry, next: u64, maturity: u64) {
    if output_spendable(entry, next, maturity) {
        supply.circulating = supply.circulating.saturating_add(entry.value);
    } else {
        supply.immature = supply.immature.saturating_add(entry.value);
    }
}

fn output_spendable(entry: &UtxoEntry, next: u64, maturity: u64) -> bool {
    !entry.coinbase || coinbase_is_mature(entry.height, next, maturity)
}

fn honeypot_row(chain: &Chain, scheme: SchemeId, next: u64, maturity: u64) -> HoneypotRow {
    let script = Script::Honeypot { scheme };
    let mut feathers = 0u64;
    let mut spendable = 0u64;
    for (_, entry) in chain.unspent(&script) {
        feathers = feathers.saturating_add(entry.value);
        if output_spendable(&entry, next, maturity) {
            spendable = spendable.saturating_add(entry.value);
        }
    }
    let public = chain.params().honeypot_key(scheme);
    let fingerprint = if public.is_empty() {
        String::new()
    } else {
        hex_hash(&pk_hash(scheme, &public))
    };
    HoneypotRow {
        scheme: scheme.to_string(),
        fingerprint,
        feathers,
        spendable,
    }
}

fn classify_move(
    hrp: &str,
    ours: &Script,
    tx: &Tx,
    resolve: &dyn Fn(&Hash, u32) -> Option<Script>,
    owned: &mut HashMap<(Hash, u32), u64>,
    height: Option<u64>,
    time_ms: u64,
    pending: bool,
) -> Option<AddressMove> {
    let our_address = script_address(hrp, ours);
    let coinbase = is_coinbase(tx);
    let mut spent = 0u64;
    let mut our_inputs = !coinbase;
    let mut any_input = false;
    if !coinbase {
        for input in &tx.inputs {
            any_input = true;
            if let Some(value) = owned.remove(&(input.prev.txid, input.prev.vout)) {
                spent = spent.saturating_add(value);
            } else {
                our_inputs = false;
            }
        }
    }
    let mut output_sum = 0u64;
    let mut got = 0u64;
    let mut paid_out = 0u64;
    for (vout, output) in tx.outputs.iter().enumerate() {
        output_sum = output_sum.saturating_add(output.value);
        if &output.script == ours {
            got = got.saturating_add(output.value);
            owned.insert((tx.txid(), vout as u32), output.value);
        } else {
            paid_out = paid_out.saturating_add(output.value);
        }
    }
    let kind = if coinbase {
        if got == 0 {
            return None;
        }
        "mined"
    } else if any_input && our_inputs && spent > 0 {
        "sent"
    } else if got > 0 {
        "received"
    } else {
        return None;
    };
    let feathers = match kind {
        "sent" if paid_out > 0 => paid_out,
        "sent" => spent.saturating_sub(got),
        _ => got,
    };
    if feathers == 0 {
        return None;
    }
    let fee = if kind == "sent" && our_inputs {
        let fee = spent.saturating_sub(output_sum);
        if fee > 0 {
            Some(fee)
        } else {
            None
        }
    } else {
        None
    };
    let counterparty = if kind == "sent" {
        tx.outputs.iter().find_map(|output| {
            script_address(hrp, &output.script)
                .filter(|address| Some(address) != our_address.as_ref())
        })
    } else if kind == "received" {
        tx.inputs.iter().find_map(|input| {
            let script = resolve(&input.prev.txid, input.prev.vout)?;
            script_address(hrp, &script).filter(|address| Some(address) != our_address.as_ref())
        })
    } else {
        None
    };
    Some(AddressMove {
        kind: kind.to_string(),
        pending,
        height,
        time_ms,
        txid: hex_hash(&tx.txid()),
        feathers,
        fee,
        counterparty,
    })
}

pub fn script_address(hrp: &str, script: &Script) -> Option<String> {
    match script {
        Script::PayToKey {
            scheme,
            pk_hash,
            backup_hash,
        } => address_for(hrp, AddressKind::Standard, *scheme, *pk_hash, *backup_hash).ok(),
        Script::Vault { pk_hash } => address_for(
            hrp,
            AddressKind::Vault,
            SchemeId::SlhDsaShake128s,
            *pk_hash,
            Hash::zero(),
        )
        .ok(),
        _ => None,
    }
}

fn recent_blocks(chain: &Chain) -> Vec<BlockRow> {
    let tip = chain.height();
    let start = tip.saturating_sub(5);
    let mut rows = Vec::new();
    for height in (start..=tip).rev() {
        let Some(hash) = chain.canon_hashes().get(height as usize).copied() else {
            continue;
        };
        let Some(block) = chain.block(&hash) else {
            continue;
        };
        rows.push(BlockRow {
            height,
            hash: hex_hash(&hash),
            time_ms: block.header.time,
            tx_count: block.header.tx_count,
            one_in: lottery_odds(&block.header.lottery_target),
        });
    }
    rows
}

fn hashrate_samples(chain: &Chain) -> Vec<HashrateSample> {
    let tip = chain.height();
    let start = tip.saturating_sub(HASHRATE_WINDOW_BLOCKS);
    let mut samples = Vec::new();
    for height in start..=tip {
        let Some(hash) = chain.canon_hashes().get(height as usize).copied() else {
            continue;
        };
        let Some(block) = chain.block(&hash) else {
            continue;
        };
        samples.push(HashrateSample {
            height,
            time_ms: block.header.time,
            expected_hashes: expected_hashes(&block.header.lottery_target),
        });
    }
    samples
}

fn difficulty_points(chain: &Chain) -> Vec<DifficultyPoint> {
    let mut points = Vec::new();
    for height in sample_heights(chain.height()) {
        let Some(hash) = chain.canon_hashes().get(height as usize).copied() else {
            continue;
        };
        let Some(block) = chain.block(&hash) else {
            continue;
        };
        points.push(DifficultyPoint {
            height,
            one_in: lottery_odds(&block.header.lottery_target),
        });
    }
    points
}

fn sample_heights(tip: u64) -> Vec<u64> {
    let count = tip.saturating_add(1);
    if count <= 16 {
        return (0..count).collect();
    }
    let mut out = Vec::new();
    for i in 0..16 {
        let height = tip * i / 15;
        if out.last().copied() != Some(height) {
            out.push(height);
        }
    }
    if out.last().copied() != Some(tip) {
        out.push(tip);
    }
    out
}

fn status_name(status: CanaryStatus) -> &'static str {
    match status {
        CanaryStatus::Green => "green",
        CanaryStatus::Amber => "amber",
        CanaryStatus::Red => "red",
    }
}

fn hex_hash(hash: &Hash) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in hash.0 {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{split_subsidy, subsidy, LAUNCH_LOTTERY_ODDS};
    use crate::NetworkParams;
    use canary_primitives::SchemeId;

    #[test]
    fn mainnet_genesis_explorer_uses_chain_rules() {
        let params = NetworkParams::mainnet_draft();
        let chain = Chain::open(params);
        let view = chain.explorer();
        assert_eq!(view.network, "mainnet");
        assert_eq!(
            view.genesis,
            "2e3eda3849a528b9496cb3d9c258523dade38bbb1ee1a3e741e959c85d3bb1db"
        );
        assert_eq!(view.height, 0);
        assert_eq!(view.maturity, 100);
        assert_eq!(view.supply.circulating, 0);
        assert_eq!(view.supply.immature, 0);
        assert_eq!(view.supply.ladder, 0);
        assert_eq!(view.supply.burned, subsidy(0));
        assert_eq!(view.ladder_status, "green");
        assert_eq!(view.ladder_active, "falcon-512");
        assert_eq!(view.ladder_max_solved, 0);
        assert!(view.honeypots.iter().all(|row| row.feathers == 0));
        assert!(view.honeypots.iter().all(|row| row.fingerprint.len() == 64));
        assert_eq!(view.richest.len(), 0);
        assert_eq!(view.difficulty.len(), 1);
        assert_eq!(view.difficulty[0].one_in, LAUNCH_LOTTERY_ODDS.to_string());
        assert_eq!(view.hashrate.display, "—");
        assert!(view.hashrate.hashes_per_second.is_none());
        assert_eq!(view.hashrate.window_blocks, 0);
        assert_eq!(view.hashrate.basis, "Not enough blocks yet");
        assert!(!view.hashrate.stale);
        assert!(!coinbase_is_mature(1, 2, 100));
        assert!(coinbase_is_mature(1, 101, 100));
    }

    #[test]
    fn devnet_block_splits_circulating_honeypot_and_ladder() {
        let mut chain = Chain::open(NetworkParams::devnet());
        let payout = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: Hash([9; 32]),
            backup_hash: Hash([8; 32]),
        };
        let address = script_address(chain.params().hrp, &payout).unwrap();
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain.mine(payout, 1, time, vec![], 48).unwrap();
        chain.consider(block, time).unwrap();
        let (winner, bounty, ladder) = split_subsidy(subsidy(1));
        let view = chain.explorer();
        assert_eq!(view.height, 1);
        assert_eq!(view.supply.circulating, winner + bounty);
        assert_eq!(view.supply.immature, 0);
        assert_eq!(view.supply.ladder, ladder);
        assert_eq!(view.supply.burned, subsidy(0));
        assert_eq!(view.honeypots[0].scheme, "falcon-512");
        assert_eq!(view.honeypots[0].feathers, bounty);
        assert_eq!(view.honeypots[0].spendable, bounty);
        assert!(view.honeypots[1..].iter().all(|row| row.feathers == 0));
        assert_eq!(view.richest[0].address, address);
        assert_eq!(view.richest[0].feathers, winner);
        assert_eq!(view.richest[0].spendable, winner);
        // Devnet's launch target accepts about one ticket per block, and the
        // only interval is 8 seconds, so the integer rate is zero either way.
        assert_eq!(view.hashrate.window_blocks, 1);
        assert_eq!(view.hashrate.display, "0 H/s");
        assert_eq!(view.hashrate.hashes_per_second.as_deref(), Some("0"));
        let page = chain.address_history(&address, 0, 20).unwrap();
        let full = chain.follow_address(&address).unwrap().newest();
        assert_eq!(page.moves, full.moves);
        assert_eq!(page.moves.len(), 1);
        assert_eq!(page.moves[0].kind, "mined");
        assert!(!page.has_more);
        let older = chain.address_history(&address, 20, 20).unwrap();
        assert!(older.moves.is_empty());
        assert!(!older.has_more);
        let too_far = chain
            .address_history(&address, ACTIVITY_PAGE_MAX_OFFSET + 1, 20)
            .unwrap();
        assert!(too_far.moves.is_empty());
        assert_eq!(too_far.balance.feathers, page.balance.feathers);
        let found = chain.lookup_address(&address).unwrap();
        assert_eq!(found.feathers, winner);
        assert_eq!(found.outputs, 1);
        let wrong = chain.lookup_address("canary1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq8k6j6s");
        assert!(wrong.is_err());
    }

    fn sample(height: u64, time_ms: u64, work: u64) -> HashrateSample {
        HashrateSample {
            height,
            time_ms,
            expected_hashes: BigUint::from(work),
        }
    }

    #[test]
    fn hashrate_height_zero_has_no_estimate() {
        let spacing = 120_000;
        let only_genesis = estimate_hashrate(
            &[sample(0, 1_735_689_600_000, 2_791)],
            1_735_689_600_000,
            spacing,
        );
        assert_eq!(only_genesis.display, "—");
        assert!(only_genesis.hashes_per_second.is_none());
        assert_eq!(only_genesis.window_blocks, 0);
        assert_eq!(only_genesis.window_ms, 0);
        assert!(!only_genesis.stale);
        assert_eq!(only_genesis.basis, "Not enough blocks yet");

        let empty = estimate_hashrate(&[], 1_735_689_600_000, spacing);
        assert_eq!(empty, only_genesis);
    }

    #[test]
    fn hashrate_height_one_uses_the_single_interval() {
        // Anchor work is absurd on purpose: genesis was not mined, so it must
        // not move the rate. 2,791 tickets in 120s is 23 H/s.
        let est = estimate_hashrate(
            &[sample(0, 1_000_000, u64::MAX), sample(1, 1_120_000, 2_791)],
            1_120_000,
            120_000,
        );
        assert_eq!(est.hashes_per_second.as_deref(), Some("23"));
        assert_eq!(est.display, "23 H/s");
        assert_eq!(est.window_blocks, 1);
        assert_eq!(est.window_ms, 120_000);
        assert_eq!(est.idle_ms, 0);
        assert!(!est.stale);
        assert_eq!(est.basis, "Est. from 1 block");
    }

    #[test]
    fn hashrate_normal_window_is_work_over_span() {
        // Three blocks, 12,000 tickets each, exactly on a 120s grid.
        // 36,000 tickets / 360s = 100 H/s.
        let est = estimate_hashrate(
            &[
                sample(0, 0, 0),
                sample(1, 120_000, 12_000),
                sample(2, 240_000, 12_000),
                sample(3, 360_000, 12_000),
            ],
            360_000,
            120_000,
        );
        assert_eq!(est.hashes_per_second.as_deref(), Some("100"));
        assert_eq!(est.display, "100 H/s");
        assert_eq!(est.window_blocks, 3);
        assert_eq!(est.window_ms, 360_000);
        assert_eq!(est.idle_ms, 0);
        assert!(!est.stale);
        assert_eq!(est.basis, "Est. from 3 blocks");
    }

    #[test]
    fn hashrate_zero_timestamp_delta_is_not_divided() {
        let stuck = estimate_hashrate(
            &[sample(0, 5_000, 0), sample(1, 5_000, 2_791)],
            5_000,
            120_000,
        );
        assert_eq!(stuck.display, "—");
        assert!(stuck.hashes_per_second.is_none());
        assert_eq!(stuck.window_blocks, 0);
        assert_eq!(stuck.basis, "Not enough blocks yet");

        // A repeated timestamp in the middle is dropped. The blocks on either
        // side still form one honest interval: 24,000 tickets / 240s = 100 H/s.
        let skipped = estimate_hashrate(
            &[
                sample(0, 0, 0),
                sample(1, 120_000, 12_000),
                sample(2, 120_000, 9_999_999),
                sample(3, 240_000, 12_000),
            ],
            240_000,
            120_000,
        );
        assert_eq!(skipped.hashes_per_second.as_deref(), Some("100"));
        assert_eq!(skipped.window_blocks, 2);
        assert_eq!(skipped.display, "100 H/s");
    }

    #[test]
    fn hashrate_negative_timestamp_delta_is_not_divided() {
        let backwards = estimate_hashrate(
            &[sample(0, 5_000, 0), sample(1, 4_000, 2_791)],
            5_000,
            120_000,
        );
        assert_eq!(backwards.display, "—");
        assert!(backwards.hashes_per_second.is_none());
        assert_eq!(backwards.window_ms, 0);

        // The clock steps backward once, then a real 120s interval lands.
        // Only that interval's 12,000 tickets count.
        let recovered = estimate_hashrate(
            &[
                sample(0, 10_000, 0),
                sample(1, 9_000, 50_000),
                sample(2, 130_000, 12_000),
            ],
            130_000,
            120_000,
        );
        assert_eq!(recovered.hashes_per_second.as_deref(), Some("100"));
        assert_eq!(recovered.display, "100 H/s");
        assert_eq!(recovered.window_blocks, 1);
        assert_eq!(recovered.window_ms, 120_000);
        assert!(!recovered.stale);
    }

    #[test]
    fn hashrate_long_idle_gap_lowers_the_rate_and_marks_stale() {
        // One block at 10,000 H/s, then 14 minutes with nothing new.
        // The open gap is part of the span, so the rate falls to 1,250 H/s
        // instead of staying at the 10 kH/s the block itself would imply.
        let spacing = 120_000;
        let tip = 1_120_000u64;
        let now = tip + spacing * 7;
        let est = estimate_hashrate(
            &[sample(0, 1_000_000, 0), sample(1, tip, 1_200_000)],
            now,
            spacing,
        );
        assert_eq!(est.hashes_per_second.as_deref(), Some("1250"));
        assert_eq!(est.display, "1.25 kH/s");
        assert_ne!(est.display, "10 kH/s");
        assert_eq!(est.window_blocks, 1);
        assert_eq!(est.window_ms, 960_000);
        assert_eq!(est.idle_ms, 840_000);
        assert!(est.stale);
        assert_eq!(est.basis, "Idle 14m · est. from 1 block");
    }

    #[test]
    fn hashrate_very_short_span_is_not_an_estimate() {
        let est = estimate_hashrate(
            &[sample(0, 1_000, 0), sample(1, 1_001, 50_000_000_000)],
            1_001,
            120_000,
        );
        assert_eq!(est.display, "—");
        assert!(est.hashes_per_second.is_none());
        assert_eq!(est.basis, "Not enough blocks yet");
    }

    #[test]
    fn hashrate_formats_si_units() {
        assert_eq!(format_hashrate(&BigUint::from(0u32)), "0 H/s");
        assert_eq!(format_hashrate(&BigUint::from(999u32)), "999 H/s");
        assert_eq!(format_hashrate(&BigUint::from(1_000u32)), "1 kH/s");
        assert_eq!(format_hashrate(&BigUint::from(1_500u32)), "1.5 kH/s");
        assert_eq!(format_hashrate(&BigUint::from(1_234u32)), "1.23 kH/s");
        assert_eq!(format_hashrate(&BigUint::from(12_340u32)), "12.3 kH/s");
        assert_eq!(format_hashrate(&BigUint::from(123_900u32)), "123 kH/s");
        assert_eq!(format_hashrate(&BigUint::from(2_500_000u32)), "2.5 MH/s");
        assert_eq!(
            format_hashrate(&BigUint::from(1_230_000_000u64)),
            "1.23 GH/s"
        );
    }

    #[test]
    fn an_activity_scan_stops_at_its_budget() {
        let payout = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: Hash([3; 32]),
            backup_hash: Hash([4; 32]),
        };
        let mut chain = Chain::open(NetworkParams::devnet());
        for extra in 1..=3 {
            let time = chain.tip_time() + chain.params().target_spacing_ms;
            let block = chain.mine(payout.clone(), extra, time, vec![], 48).unwrap();
            chain.consider(block, time).unwrap();
        }
        let address = script_address(chain.params().hrp, &payout).unwrap();
        let mut scan = chain.open_activity(&address).unwrap();
        scan.budget = 1;
        let mut seen = 0usize;
        while scan.next().is_some() {
            seen += 1;
        }
        assert_eq!(seen, 1);
        assert!(scan.budget_hit());
    }

    #[test]
    fn activity_page_stops_after_one_extra_row() {
        use std::cell::Cell;
        use std::rc::Rc;
        let pulled = Rc::new(Cell::new(0usize));
        let counter = pulled.clone();
        let iter = std::iter::from_fn(move || {
            let n = counter.get();
            counter.set(n + 1);
            Some(n)
        });
        let (page, has_more) = take_page(iter, 0, 20);
        assert_eq!(page.len(), 20);
        assert!(has_more);
        assert_eq!(pulled.get(), 21);

        let pulled = Rc::new(Cell::new(0usize));
        let counter = pulled.clone();
        let iter = std::iter::from_fn(move || {
            let n = counter.get();
            if n >= 45 {
                return None;
            }
            counter.set(n + 1);
            Some(n)
        });
        let (page, has_more) = take_page(iter, 20, 20);
        assert_eq!(page, (20..40).collect::<Vec<_>>());
        assert!(has_more);
        assert_eq!(pulled.get(), 41);

        let (tail, more) = take_page(40..45, 0, 20);
        assert_eq!(tail, vec![40, 41, 42, 43, 44]);
        assert!(!more);
        let (none, more) = take_page(0..20, 20, 20);
        assert!(none.is_empty());
        assert!(!more);
        let (empty, more) = take_page(std::iter::empty::<u8>(), 0, 20);
        assert!(empty.is_empty());
        assert!(!more);
    }
}

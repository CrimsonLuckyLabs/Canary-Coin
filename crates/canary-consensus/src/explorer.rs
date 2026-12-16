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

/// Confirmed movements returned for one address. Older rows are dropped.
const ACTIVITY_LIMIT: usize = 40;

/// A coinbase output can be spent in a block at `next_height` once this many
/// blocks have been built on top of it. `next_height` is the height of the
/// block that would include the spend.
pub fn coinbase_is_mature(entry_height: u64, next_height: u64, maturity: u64) -> bool {
    next_height.saturating_sub(entry_height) >= maturity
}

/// Tickets per block implied by a lottery target. This is the inverse of
/// `target_one_in`: `2^256 / target`.
pub fn lottery_odds(target: &Hash) -> String {
    let denom = BigUint::from_bytes_be(&target.0);
    if denom == BigUint::from(0u32) {
        return "0".into();
    }
    let numer = BigUint::from(1u8) << 256;
    let odds: BigUint = numer / denom;
    odds.to_str_radix(10)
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
        let mut grouped: Vec<(String, u64, u64, u32)> = Vec::new();
        for (_, entry) in self.utxos() {
            classify(self, entry, next, maturity, &mut supply, &mut grouped);
        }
        grouped.sort_by(|a, b| a.0.cmp(&b.0));
        for row in grouped {
            by_address.push(row);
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
            if output_spendable(&entry, next, maturity) {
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

fn classify(
    chain: &Chain,
    entry: &UtxoEntry,
    next: u64,
    maturity: u64,
    supply: &mut Supply,
    grouped: &mut Vec<(String, u64, u64, u32)>,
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
        Script::PayToKey { .. } | Script::Vault { .. } => {
            add_spendable(supply, entry, next, maturity);
            if let Some(address) = script_address(chain.params().hrp, &entry.script) {
                if let Some(row) = grouped.iter_mut().find(|row| row.0 == address) {
                    row.1 = row.1.saturating_add(entry.value);
                    row.3 = row.3.saturating_add(1);
                    if output_spendable(entry, next, maturity) {
                        row.2 = row.2.saturating_add(entry.value);
                    }
                } else {
                    let spendable = if output_spendable(entry, next, maturity) {
                        entry.value
                    } else {
                        0
                    };
                    grouped.push((address, entry.value, spendable, 1));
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
        let found = chain.lookup_address(&address).unwrap();
        assert_eq!(found.feathers, winner);
        assert_eq!(found.outputs, 1);
        let wrong = chain.lookup_address("canary1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq8k6j6s");
        assert!(wrong.is_err());
    }
}

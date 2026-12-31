//! Bitcoin Core style RPC methods and the JSON helpers they share.
//!
//! Names, parameters and reply fields follow Bitcoin Core where Canary has
//! the same concept. Canary units stay as they are everywhere else in this
//! RPC: block and median times are Unix milliseconds, amounts are given as a
//! CANARY number next to an exact `*_feathers` integer, and difficulty is the
//! expected number of lottery tickets per block (`2^256 / lottery_target`),
//! the figure the explorer shows as "one in". Lock order is chain, then
//! mempool, as in the rest of the node.

use crate::explorer_http::{output_json, resolve_prevout, tx_fee};
use crate::rpc::RpcError;
use crate::Shared;
use canary_consensus::{is_coinbase, Block, Chain, Header, Script, Tx, Witness};
use canary_mempool::Mempool;
use canary_primitives::{Hash, FEATHERS_PER_CANARY};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;

/// Bitcoin Core error codes used by these methods.
pub(crate) const RPC_MISC_ERROR: i64 = -1;
pub(crate) const RPC_TYPE_ERROR: i64 = -3;
pub(crate) const RPC_INVALID_ADDRESS_OR_KEY: i64 = -5;
pub(crate) const RPC_INVALID_PARAMETER: i64 = -8;
pub(crate) const RPC_DESERIALIZATION_ERROR: i64 = -22;
pub(crate) const RPC_VERIFY_REJECTED: i64 = -26;
pub(crate) const RPC_WALLET_NOT_FOUND: i64 = -18;
pub(crate) const RPC_METHOD_NOT_FOUND: i64 = -32601;
pub(crate) const RPC_INVALID_REQUEST: i64 = -32600;
pub(crate) const RPC_PARSE_ERROR: i64 = -32700;

/// Default window for `getnetworkhashps`, as in Bitcoin Core.
const HASHPS_DEFAULT_BLOCKS: i64 = 120;
/// Default window for `getchaintxstats`: about a month of two-minute blocks.
const CHAINTX_DEFAULT_BLOCKS: u64 = 30 * 24 * 30;

/// Answers the Bitcoin-style methods this module adds. `None` means the
/// method is not one of them.
pub(crate) fn call(
    shared: &Shared,
    method: &str,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    let p = |i: usize| params.get(i).cloned().unwrap_or(Value::Null);
    Some(match method {
        "getdifficulty" => {
            let chain = shared.chain.lock().unwrap();
            Ok(json!(tip_difficulty(&chain)))
        }
        "getnetworkhashps" => network_hashps(shared, &p(0), &p(1)),
        "getchaintips" => Ok(chain_tips(&shared.chain.lock().unwrap())),
        "getchaintxstats" => chain_tx_stats(shared, &p(0), &p(1)),
        "getblockstats" => block_stats(shared, &p(0), &p(1)),
        "gettxoutsetinfo" => Ok(txout_set_info(&shared.chain.lock().unwrap())),
        "getmempoolentry" => {
            let txid = match parse_txid(&p(0)) {
                Ok(txid) => txid,
                Err(err) => return Some(Err(err)),
            };
            let chain = shared.chain.lock().unwrap();
            let pool = shared.mempool.lock().unwrap();
            if pool.get(&txid).is_none() {
                return Some(Err(RpcError::new(
                    RPC_INVALID_ADDRESS_OR_KEY,
                    "Transaction not in mempool",
                )));
            }
            Ok(mempool_entry(&chain, &pool, &txid))
        }
        "testmempoolaccept" => test_mempool_accept(shared, &p(0)),
        "decoderawtransaction" => {
            let hex_text = p(0).as_str().unwrap_or("").trim().to_string();
            match decode_tx_hex(&hex_text) {
                Ok(tx) => {
                    let chain = shared.chain.lock().unwrap();
                    let pool = shared.mempool.lock().unwrap();
                    Ok(tx_json(&chain, Some(&pool), shared.params.hrp, &tx))
                }
                Err(err) => Err(err),
            }
        }
        "estimatesmartfee" => {
            let target = p(0).as_u64().filter(|n| *n >= 1).unwrap_or(1).min(1008);
            let rate = shared.params.relay_fee_feathers_per_byte;
            Ok(json!({
                "feerate": per_kb(rate),
                "feerate_feathers_per_byte": rate,
                "blocks": target,
                "basis": "minimum relay fee rate; Canary blocks are not full, so it confirms in the next block",
            }))
        }
        "getconnectioncount" => Ok(json!(shared.peers.lock().unwrap().len())),
        "uptime" => Ok(json!(shared.started.elapsed().as_secs())),
        "ping" => Ok(Value::Null),
        "help" => help(&p(0)),
        _ => return None,
    })
}

// ---------- shared helpers used by rpc.rs too ----------

/// A CANARY amount as a JSON number with eight decimals, like Bitcoin Core's
/// BTC amounts. The exact value is always given next to it in feathers.
pub(crate) fn coins(feathers: u64) -> Value {
    let whole = feathers / FEATHERS_PER_CANARY;
    let frac = feathers % FEATHERS_PER_CANARY;
    let text = format!("{whole}.{frac:08}");
    serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!(feathers as f64 / 1e8))
}

/// A feathers-per-byte rate as CANARY per 1000 bytes, Bitcoin's fee unit.
pub(crate) fn per_kb(feathers_per_byte: u64) -> Value {
    coins(feathers_per_byte.saturating_mul(1000))
}

/// Expected tickets per block at `target`, as a float.
pub(crate) fn difficulty_of(target: &Hash) -> f64 {
    let mut value = 0f64;
    for byte in target.0 {
        value = value * 256.0 + byte as f64;
    }
    if value == 0.0 {
        return 0.0;
    }
    2f64.powi(256) / value
}

pub(crate) fn tip_difficulty(chain: &Chain) -> f64 {
    chain
        .header_at(chain.height())
        .map(|header| difficulty_of(&header.lottery_target))
        .unwrap_or(0.0)
}

/// Bitcoin's compact "bits" form of a 256-bit big-endian target, as hex.
pub(crate) fn compact_bits(target: &Hash) -> String {
    let bytes = target.0;
    let first = bytes.iter().position(|b| *b != 0);
    let Some(first) = first else {
        return "00000000".into();
    };
    let mut size = (32 - first) as u32;
    let mut mantissa: u32 = 0;
    for i in 0..3 {
        mantissa <<= 8;
        if let Some(byte) = bytes.get(first + i) {
            mantissa |= *byte as u32;
        }
    }
    if mantissa & 0x0080_0000 != 0 {
        mantissa >>= 8;
        size += 1;
    }
    format!("{:08x}", (size << 24) | mantissa)
}

/// Median time past at `height`: the median of that block and up to ten
/// ancestors, in milliseconds.
pub(crate) fn median_time_at(chain: &Chain, height: u64) -> Option<u64> {
    let start = height.saturating_sub(10);
    let headers: Vec<Header> = (start..=height)
        .filter_map(|h| chain.header_at(h).cloned())
        .collect();
    if headers.is_empty() {
        return None;
    }
    Some(canary_consensus::median_time_past(&headers))
}

/// Bitcoin Core's block header fields, added next to the existing Canary
/// ones by `getblockheader` and `getblock`.
pub(crate) fn add_bitcoin_header_fields(value: &mut Value, chain: &Chain, block: &Block) {
    let hash = block.hash();
    let height = chain.height_of_hash(&hash);
    let h = &block.header;
    value["confirmations"] = json!(match height {
        Some(height) => chain.height().saturating_sub(height) as i64 + 1,
        None => -1,
    });
    value["version"] = json!(h.version);
    value["versionHex"] = json!(format!("{:08x}", h.version));
    value["merkleroot"] = json!(hex::encode(h.merkle.0));
    value["mediantime"] = json!(height.and_then(|height| median_time_at(chain, height)));
    value["bits"] = json!(compact_bits(&h.lottery_target));
    value["target"] = json!(hex::encode(h.lottery_target.0));
    value["difficulty"] = json!(difficulty_of(&h.lottery_target));
    value["nTx"] = json!(block.txs.len());
    if h.prev != Hash::zero() {
        value["previousblockhash"] = json!(hex::encode(h.prev.0));
    }
    if let Some(next) = height.and_then(|height| chain.canon_hashes().get(height as usize + 1)) {
        value["nextblockhash"] = json!(hex::encode(next.0));
    }
}

/// `scriptPubKey` object for an output script.
pub(crate) fn script_pubkey_json(hrp: &str, script: &Script) -> Value {
    let summary = output_json(hrp, script, 0);
    let kind = match script {
        Script::PayToKey { .. } => "pay_to_key",
        Script::Vault { .. } => "vault",
        Script::Treasury { .. } => "treasury",
        Script::Null => "null",
        Script::Note(_) => "note",
        Script::Honeypot { .. } => "honeypot",
        Script::Escrow { .. } => "escrow",
        Script::Multi { .. } => "multisig",
        Script::Swap { .. } => "swap",
    };
    let mut value = json!({
        "hex": hex::encode(script.encode()),
        "type": kind,
    });
    if let Some(address) = summary.get("address").filter(|a| !a.is_null()) {
        value["address"] = address.clone();
    }
    if let Script::PayToKey { scheme, .. } = script {
        value["scheme"] = json!(scheme.to_string());
    }
    for key in ["scheme", "treasury", "note", "note_hex"] {
        if let Some(extra) = summary.get(key) {
            value[key] = extra.clone();
        }
    }
    value
}

/// Decoded transaction in Bitcoin Core's shape (`decoderawtransaction`,
/// verbose `getrawtransaction`, `getblock` verbosity 2). Input amounts and
/// the fee are added when the spent outputs are known.
pub(crate) fn tx_json(chain: &Chain, pool: Option<&Mempool>, hrp: &str, tx: &Tx) -> Value {
    let raw = tx.encode();
    let coinbase = is_coinbase(tx);
    let vin: Vec<Value> = tx
        .inputs
        .iter()
        .map(|input| {
            if coinbase {
                return json!({
                    "coinbase": hex::encode(tx.extra.to_le_bytes()),
                    "sequence": input.sequence,
                });
            }
            let mut row = json!({
                "txid": hex::encode(input.prev.txid.0),
                "vout": input.prev.vout,
                "sequence": input.sequence,
            });
            match &input.witness {
                Witness::Empty => {
                    row["witness_type"] = json!("pruned");
                }
                Witness::Standard {
                    scheme,
                    public,
                    signature,
                } => {
                    row["witness_type"] = json!("standard");
                    row["scheme"] = json!(scheme.to_string());
                    row["txinwitness"] = json!([hex::encode(signature), hex::encode(public)]);
                }
                Witness::Emergency { public, signature } => {
                    row["witness_type"] = json!("emergency");
                    row["txinwitness"] = json!([hex::encode(signature), hex::encode(public)]);
                }
                Witness::Contract { action, auths } => {
                    row["witness_type"] = json!("contract");
                    row["action"] = json!(action);
                    row["txinwitness"] = json!(auths
                        .iter()
                        .map(|auth| json!({
                            "role": auth.role,
                            "emergency": auth.emergency,
                            "scheme": auth.scheme.to_string(),
                        }))
                        .collect::<Vec<_>>());
                }
            }
            if let Some((script, value)) =
                resolve_prevout(chain, pool, &input.prev.txid, input.prev.vout)
            {
                row["prevout"] = json!({
                    "value": coins(value),
                    "value_feathers": value,
                    "scriptPubKey": script_pubkey_json(hrp, &script),
                });
            }
            row
        })
        .collect();
    let vout: Vec<Value> = tx
        .outputs
        .iter()
        .enumerate()
        .map(|(n, output)| {
            json!({
                "value": coins(output.value),
                "value_feathers": output.value,
                "n": n,
                "scriptPubKey": script_pubkey_json(hrp, &output.script),
                "token": tx.output_token(n).map(|hold| json!({
                    "id": hex::encode(hold.id.0),
                    "amount": hold.amount,
                })),
            })
        })
        .collect();
    let mut value = json!({
        "txid": hex::encode(tx.txid().0),
        "hash": hex::encode(tx.txid().0),
        "version": tx.version,
        "size": raw.len(),
        "vsize": raw.len(),
        "locktime": tx.lock_time,
        "vin": vin,
        "vout": vout,
    });
    // The mempool path only sees unspent outputs, so a confirmed
    // transaction (inputs already spent) falls back to the chain's records.
    let fee = tx_fee(chain, pool, tx).or_else(|| tx_fee(chain, None, tx));
    if let Some(fee) = fee {
        value["fee"] = coins(fee);
        value["fee_feathers"] = json!(fee);
    }
    value
}

pub(crate) fn decode_tx_hex(text: &str) -> Result<Tx, RpcError> {
    let bytes = hex::decode(text.trim())
        .map_err(|e| RpcError::new(RPC_DESERIALIZATION_ERROR, format!("TX decode failed: {e}")))?;
    Tx::decode(&bytes)
        .map_err(|e| RpcError::new(RPC_DESERIALIZATION_ERROR, format!("TX decode failed: {e}")))
}

/// Mempool entry in Bitcoin Core's shape. The pool does not record arrival
/// times, so `time` and `height` are not given.
pub(crate) fn mempool_entry(chain: &Chain, pool: &Mempool, txid: &Hash) -> Value {
    let Some(tx) = pool.get(txid) else {
        return Value::Null;
    };
    let size = tx.encode().len();
    let fee = pool.fee(chain, tx).unwrap_or(0);
    let depends: Vec<String> = tx
        .inputs
        .iter()
        .filter(|input| pool.get(&input.prev.txid).is_some())
        .map(|input| hex::encode(input.prev.txid.0))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let spentby: Vec<String> = pool
        .iter()
        .filter(|other| other.inputs.iter().any(|input| input.prev.txid == *txid))
        .map(|other| hex::encode(other.txid().0))
        .collect();
    json!({
        "vsize": size,
        "size": size,
        "weight": size * 4,
        "fee": coins(fee),
        "fees": {"base": coins(fee), "modified": coins(fee)},
        "fee_feathers": fee,
        "depends": depends,
        "spentby": spentby,
        "bip125-replaceable": false,
    })
}

fn parse_txid(value: &Value) -> Result<Hash, RpcError> {
    let text = value
        .as_str()
        .ok_or_else(|| RpcError::new(RPC_TYPE_ERROR, "txid must be a hex string"))?;
    let bytes = hex::decode(text.trim())
        .map_err(|_| RpcError::new(RPC_INVALID_PARAMETER, "txid must be hexadecimal"))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| RpcError::new(RPC_INVALID_PARAMETER, "txid must be 32 bytes"))?;
    Ok(Hash(bytes))
}

/// Canonical height for a height number or a block hash.
fn block_height_param(chain: &Chain, value: &Value) -> Result<u64, RpcError> {
    if let Some(height) = value.as_u64() {
        if height > chain.height() {
            return Err(RpcError::new(
                RPC_INVALID_PARAMETER,
                "Target block height after current tip",
            ));
        }
        return Ok(height);
    }
    if let Some(text) = value.as_str() {
        let hash = parse_txid(&json!(text)).map_err(|_| {
            RpcError::new(
                RPC_INVALID_PARAMETER,
                "hash_or_height must be a height or a block hash",
            )
        })?;
        return chain.height_of_hash(&hash).ok_or_else(|| {
            if chain.block(&hash).is_some() {
                RpcError::new(RPC_MISC_ERROR, "Block is not in main chain")
            } else {
                RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Block not found")
            }
        });
    }
    Err(RpcError::new(
        RPC_INVALID_PARAMETER,
        "hash_or_height must be a height or a block hash",
    ))
}

// ---------- methods ----------

/// Network rate over the default window, for `getmininginfo`.
pub(crate) fn default_hashps(shared: &Shared) -> f64 {
    network_hashps(shared, &Value::Null, &Value::Null)
        .ok()
        .and_then(|value| value.as_f64())
        .unwrap_or(0.0)
}

/// `getnetworkhashps (nblocks) (height)`: expected tickets in the window
/// divided by the time it took. `nblocks` -1 or 0 counts back to the last
/// difficulty change in Bitcoin; Canary retargets every block, so it uses
/// the default window instead.
fn network_hashps(shared: &Shared, nblocks: &Value, height: &Value) -> Result<Value, RpcError> {
    let chain = shared.chain.lock().unwrap();
    let tip = chain.height();
    let end = match height.as_i64() {
        None | Some(-1) => tip,
        Some(h) if h >= 0 => (h as u64).min(tip),
        Some(_) => {
            return Err(RpcError::new(
                RPC_INVALID_PARAMETER,
                "height must be -1 or a block height",
            ))
        }
    };
    let blocks = match nblocks.as_i64() {
        None => HASHPS_DEFAULT_BLOCKS,
        Some(n) if n <= 0 => HASHPS_DEFAULT_BLOCKS,
        Some(n) => n,
    } as u64;
    let start = end.saturating_sub(blocks);
    if end == start {
        return Ok(json!(0));
    }
    let (Some(first), Some(last)) = (chain.header_at(start), chain.header_at(end)) else {
        return Ok(json!(0));
    };
    let span_ms = last.time.saturating_sub(first.time);
    if span_ms == 0 {
        return Ok(json!(0));
    }
    let work: f64 = (start + 1..=end)
        .filter_map(|h| chain.header_at(h))
        .map(|header| difficulty_of(&header.lottery_target))
        .sum();
    Ok(json!(work * 1000.0 / span_ms as f64))
}

/// `getchaintips`: the active tip and the tip of every stored side branch.
fn chain_tips(chain: &Chain) -> Value {
    let mut tips = vec![json!({
        "height": chain.height(),
        "hash": hex::encode(chain.tip().0),
        "branchlen": 0,
        "status": "active",
    })];
    let resting = chain.resting_blocks();
    let by_hash: HashMap<Hash, &Block> = resting.iter().map(|b| (b.hash(), b)).collect();
    let parents: HashSet<Hash> = resting.iter().map(|b| b.header.prev).collect();
    let mut side: Vec<Value> = Vec::new();
    for block in &resting {
        let hash = block.hash();
        if parents.contains(&hash) {
            continue;
        }
        let mut branchlen = 1u64;
        let mut cursor = block.header.prev;
        let mut fork_height = None;
        let mut steps = 0;
        while steps < 10_000 {
            if let Some(height) = chain.height_of_hash(&cursor) {
                fork_height = Some(height);
                break;
            }
            match by_hash.get(&cursor) {
                Some(parent) => {
                    branchlen += 1;
                    cursor = parent.header.prev;
                }
                None => break,
            }
            steps += 1;
        }
        let (height, status) = match fork_height {
            Some(fork) => (Some(fork + branchlen), "valid-fork"),
            None => (None, "headers-only"),
        };
        side.push(json!({
            "height": height,
            "hash": hex::encode(hash.0),
            "branchlen": branchlen,
            "status": status,
        }));
    }
    side.sort_by(|a, b| b["height"].as_u64().cmp(&a["height"].as_u64()));
    tips.extend(side);
    json!(tips)
}

/// `getchaintxstats (nblocks) (blockhash)`.
fn chain_tx_stats(shared: &Shared, nblocks: &Value, blockhash: &Value) -> Result<Value, RpcError> {
    let chain = shared.chain.lock().unwrap();
    let end = if blockhash.is_null() {
        chain.height()
    } else {
        block_height_param(&chain, blockhash)?
    };
    // As in Bitcoin Core: 0 gives no window, otherwise below the height.
    let window = match nblocks {
        Value::Null => CHAINTX_DEFAULT_BLOCKS.min(end.saturating_sub(1)),
        value => match value.as_u64() {
            Some(n) if n == 0 || n < end => n,
            _ => {
                return Err(RpcError::new(
                    RPC_INVALID_PARAMETER,
                    "Invalid block count: should be between 0 and the block's height - 1",
                ))
            }
        },
    };
    let mut txcount = 0u64;
    let mut window_txs = 0u64;
    for height in 0..=end {
        let count = chain
            .header_at(height)
            .map(|h| h.tx_count as u64)
            .unwrap_or(0);
        txcount += count;
        if height > end - window {
            window_txs += count;
        }
    }
    let last = chain.header_at(end).ok_or("block")?;
    let mut value = json!({
        "time": last.time,
        "txcount": txcount,
        "window_final_block_hash": hex::encode(chain.canon_hashes()[end as usize].0),
        "window_final_block_height": end,
        "window_block_count": window,
    });
    if window > 0 {
        let first = chain.header_at(end - window).ok_or("block")?;
        let interval = last.time.saturating_sub(first.time);
        value["window_tx_count"] = json!(window_txs);
        value["window_interval"] = json!(interval);
        if interval > 0 {
            value["txrate"] = json!(window_txs as f64 * 1000.0 / interval as f64);
        }
    }
    Ok(value)
}

/// `getblockstats hash_or_height (stats)`.
fn block_stats(shared: &Shared, which: &Value, stats: &Value) -> Result<Value, RpcError> {
    let chain = shared.chain.lock().unwrap();
    let height = block_height_param(&chain, which)?;
    let hash = chain.canon_hashes()[height as usize];
    let block = chain.block(&hash).ok_or("block")?;
    let mut fees: Vec<u64> = Vec::new();
    let mut rates: Vec<f64> = Vec::new();
    let mut sizes: Vec<u64> = Vec::new();
    let (mut ins, mut outs, mut total_out, mut total_size) = (0u64, 0u64, 0u64, 0u64);
    let mut fees_known = true;
    for (i, tx) in block.txs.iter().enumerate() {
        let size = tx.encode().len() as u64;
        total_size += size;
        outs += tx.outputs.len() as u64;
        if i == 0 {
            continue;
        }
        sizes.push(size);
        ins += tx.inputs.len() as u64;
        total_out += tx.outputs.iter().map(|o| o.value).sum::<u64>();
        match tx_fee(&chain, None, tx) {
            Some(fee) => {
                fees.push(fee);
                rates.push(fee as f64 / size.max(1) as f64);
            }
            None => fees_known = false,
        }
    }
    let txs = block.txs.len() as u64;
    let totalfee: u64 = fees.iter().sum();
    let coinbase_out: u64 = block.txs[0].outputs.iter().map(|o| o.value).sum();
    let median = |values: &mut Vec<u64>| -> u64 {
        if values.is_empty() {
            return 0;
        }
        values.sort_unstable();
        values[values.len() / 2]
    };
    let mut all = Map::new();
    all.insert("blockhash".into(), json!(hex::encode(hash.0)));
    all.insert("height".into(), json!(height));
    all.insert("time".into(), json!(block.header.time));
    all.insert("mediantime".into(), json!(median_time_at(&chain, height)));
    all.insert("txs".into(), json!(txs));
    all.insert("ins".into(), json!(ins));
    all.insert("outs".into(), json!(outs));
    all.insert("total_size".into(), json!(total_size));
    all.insert("total_out".into(), json!(total_out));
    all.insert("subsidy".into(), json!(canary_consensus::subsidy(height)));
    all.insert("coinbase_out".into(), json!(coinbase_out));
    all.insert("utxo_increase".into(), json!(outs as i64 - ins as i64));
    all.insert(
        "avgtxsize".into(),
        json!(if sizes.is_empty() {
            0
        } else {
            sizes.iter().sum::<u64>() / sizes.len() as u64
        }),
    );
    all.insert(
        "mintxsize".into(),
        json!(sizes.iter().min().copied().unwrap_or(0)),
    );
    all.insert(
        "maxtxsize".into(),
        json!(sizes.iter().max().copied().unwrap_or(0)),
    );
    all.insert("mediantxsize".into(), json!(median(&mut sizes.clone())));
    if fees_known {
        all.insert("totalfee".into(), json!(totalfee));
        all.insert(
            "avgfee".into(),
            json!(if fees.is_empty() {
                0
            } else {
                totalfee / fees.len() as u64
            }),
        );
        all.insert(
            "minfee".into(),
            json!(fees.iter().min().copied().unwrap_or(0)),
        );
        all.insert(
            "maxfee".into(),
            json!(fees.iter().max().copied().unwrap_or(0)),
        );
        all.insert("medianfee".into(), json!(median(&mut fees.clone())));
        let sum_size: u64 = sizes.iter().sum();
        all.insert(
            "avgfeerate".into(),
            json!(totalfee.checked_div(sum_size).unwrap_or(0)),
        );
        all.insert(
            "minfeerate".into(),
            json!(rates
                .iter()
                .cloned()
                .fold(None, |m: Option<f64>, r| Some(m.map_or(r, |m| m.min(r))))
                .unwrap_or(0.0)
                .floor() as u64),
        );
        all.insert(
            "maxfeerate".into(),
            json!(rates.iter().cloned().fold(0.0f64, f64::max).floor() as u64),
        );
    }
    all.insert("unit".into(), json!("amounts in feathers, sizes in bytes, fee rates in feathers per byte, times in milliseconds"));
    match stats.as_array() {
        Some(wanted) => {
            let mut picked = Map::new();
            for key in wanted {
                let key = key.as_str().unwrap_or("");
                let value = all.get(key).cloned().ok_or_else(|| {
                    RpcError::new(
                        RPC_INVALID_PARAMETER,
                        format!("Invalid selected statistic '{key}'"),
                    )
                })?;
                picked.insert(key.to_string(), value);
            }
            Ok(Value::Object(picked))
        }
        None => Ok(Value::Object(all)),
    }
}

/// `gettxoutsetinfo`: counts and totals over the unspent outputs.
fn txout_set_info(chain: &Chain) -> Value {
    let mut txids = HashSet::new();
    let mut txouts = 0u64;
    let mut total = 0u64;
    for (op, entry) in chain.utxos() {
        txids.insert(op.txid);
        txouts += 1;
        total = total.saturating_add(entry.value);
    }
    json!({
        "height": chain.height(),
        "bestblock": hex::encode(chain.tip().0),
        "transactions": txids.len(),
        "txouts": txouts,
        "total_amount": coins(total),
        "total_feathers": total,
    })
}

/// `testmempoolaccept ["rawtx",...]`: runs each transaction through the
/// same checks as `sendrawtransaction` against a copy of the mempool, so
/// nothing is relayed or kept. Later transactions may spend earlier ones.
fn test_mempool_accept(shared: &Shared, rawtxs: &Value) -> Result<Value, RpcError> {
    let list = rawtxs
        .as_array()
        .ok_or_else(|| RpcError::new(RPC_TYPE_ERROR, "rawtxs must be an array of hex strings"))?;
    if list.is_empty() || list.len() > 25 {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            "Array must contain between 1 and 25 transactions.",
        ));
    }
    let chain = shared.chain.lock().unwrap();
    let mut pool = shared.mempool.lock().unwrap().clone();
    let mut rows = Vec::new();
    for raw in list {
        let tx = decode_tx_hex(raw.as_str().unwrap_or(""))?;
        let txid = tx.txid();
        let size = tx.encode().len();
        let mut row = json!({"txid": hex::encode(txid.0), "wtxid": hex::encode(txid.0)});
        let reject = if chain.tx_block(&txid).is_some() {
            Some("txn-already-known".to_string())
        } else if pool.get(&txid).is_some() {
            Some("txn-already-in-mempool".to_string())
        } else {
            match pool.insert(&chain, tx.clone()) {
                Ok(_) => None,
                Err(err) => Some(format!("{err:?}").to_lowercase()),
            }
        };
        match reject {
            None => {
                let fee = pool.fee(&chain, &tx).unwrap_or(0);
                row["allowed"] = json!(true);
                row["vsize"] = json!(size);
                row["fees"] = json!({"base": coins(fee)});
                row["fee_feathers"] = json!(fee);
            }
            Some(reason) => {
                row["allowed"] = json!(false);
                row["reject-reason"] = json!(reason);
            }
        }
        rows.push(row);
    }
    Ok(json!(rows))
}

/// Every method with its parameters, for `help`.
const HELP: &[(&str, &str, &str)] = &[
    ("== Blockchain ==", "", ""),
    ("getbestblockhash", "", "Hash of the active tip."),
    (
        "getblock",
        "\"blockhash\" ( verbosity )",
        "Block: 0 = hex, 1 = JSON with txids (default), 2 = JSON with decoded transactions.",
    ),
    (
        "getblockchaininfo",
        "",
        "Chain state: height, tip, difficulty, median time, sync progress, upgrades.",
    ),
    ("getblockcount", "", "Height of the active tip."),
    (
        "getblockhash",
        "height",
        "Hash of the active-chain block at a height.",
    ),
    (
        "getblockheader",
        "\"blockhash\" ( verbose )",
        "Header: true = JSON (default), false = hex.",
    ),
    (
        "getblockstats",
        "hash_or_height ( stats )",
        "Per-block statistics. Amounts in feathers.",
    ),
    ("getchaintips", "", "Active tip and stored side branches."),
    (
        "getchaintxstats",
        "( nblocks \"blockhash\" )",
        "Transaction counts and rate over a window.",
    ),
    (
        "getdifficulty",
        "",
        "Expected lottery tickets per block at the tip.",
    ),
    (
        "getmempoolentry",
        "\"txid\"",
        "One mempool transaction: size, fee, parents and children in the pool.",
    ),
    ("getmempoolinfo", "", "Mempool size, bytes and fee rates."),
    (
        "savemempool",
        "",
        "Write the mempool to mempool.dat now (it is also saved on its own).",
    ),
    (
        "getrawmempool",
        "( verbose )",
        "Mempool txids, or entries keyed by txid when verbose.",
    ),
    ("gettxout", "\"txid\" n", "An unspent output, or null."),
    ("gettxoutsetinfo", "", "Unspent output count and total."),
    ("== Mining ==", "", ""),
    (
        "getblocktemplate",
        "( \"payout_address\" )",
        "Next block for an outside miner or pool.",
    ),
    ("getmininginfo", "", "Network and local miner state."),
    (
        "getnetworkhashps",
        "( nblocks height )",
        "Network tickets per second over a window (default 120 blocks).",
    ),
    ("submitblock", "\"hexdata\"", "Submit a solved block."),
    ("== Network ==", "", ""),
    ("addnode", "\"node\"", "Dial a peer and remember it."),
    ("getconnectioncount", "", "Connected peers."),
    (
        "getnetworkinfo",
        "",
        "Version, peers, listen address, relay fee.",
    ),
    ("getpeerinfo", "", "Connected peers."),
    ("ping", "", "Liveness check; returns null."),
    ("== Raw transactions ==", "", ""),
    (
        "createrawtransaction",
        "[{\"txid\":\"hex\",\"vout\":n},...] {\"address\":amount,...} ( locktime )",
        "Build an unsigned transaction.",
    ),
    (
        "decoderawtransaction",
        "\"hexstring\"",
        "Decode a transaction without sending it.",
    ),
    (
        "getrawtransaction",
        "\"txid\" ( verbose )",
        "No flag: {hex, blockhash}. false: hex. true: decoded JSON.",
    ),
    (
        "fundrawtransaction",
        "\"hexstring\" ( options )",
        "Add wallet coins, change and the fee to a transaction.",
    ),
    (
        "sendrawtransaction",
        "\"hexstring\"",
        "Validate, add to the mempool and relay.",
    ),
    (
        "signrawtransactionwithwallet",
        "\"hexstring\" ( [{\"txid\",\"vout\",\"scriptPubKey\",\"amount\"},...] )",
        "Sign the inputs that spend this wallet's coins.",
    ),
    (
        "testmempoolaccept",
        "[\"rawtx\",...]",
        "Would sendrawtransaction accept these? Nothing is sent.",
    ),
    ("== Util ==", "", ""),
    (
        "estimatesmartfee",
        "conf_target",
        "Fee rate in CANARY per 1000 bytes.",
    ),
    (
        "validateaddress",
        "\"address\"",
        "Check an address for this network.",
    ),
    ("== Control ==", "", ""),
    ("help", "( \"command\" )", "This list, or one command."),
    ("uptime", "", "Seconds since the node started."),
    ("== Canary ==", "", ""),
    (
        "getcanarystatus",
        "",
        "Quantum alarm state and signature ladder.",
    ),
    ("== Mining (built-in miner) ==", "", ""),
    ("getminingpayout", "", "Address the built-in miner pays to."),
    (
        "setminerconfig",
        "( threads eco )",
        "Miner threads, and eco mode.",
    ),
    ("setmining", "on", "Turn the built-in miner on or off."),
    (
        "setminingpayout",
        "\"address\"",
        "Address the built-in miner pays to.",
    ),
    (
        "setpausewithoutpeers",
        "on",
        "Pause the miner while no peer is connected.",
    ),
    ("== Wallet ==", "", ""),
    (
        "canceldraft",
        "",
        "Forget a draft wallet that was not sealed.",
    ),
    (
        "createwallet",
        "\"password\" ( \"passphrase\" )",
        "New wallet; returns the recovery words once.",
    ),
    (
        "draftwallet",
        "",
        "Recovery words for a new wallet, saved only by sealwallet.",
    ),
    (
        "getaddressinfo",
        "\"address\"",
        "Whether an address is this wallet's, with its label and kind.",
    ),
    (
        "dumpprivkey",
        "\"address\"",
        "Private key of a wallet address (web wallet format). Needs the wallet unlocked.",
    ),
    ("getbalance", "", "Wallet balance, including CHIRPS20 tokens."),
    (
        "getbalances",
        "",
        "Trusted, pending and immature balance.",
    ),
    ("listtokens", "", "Issued CHIRPS20 tokens, newest first, at most 100."),
    ("gettoken", "\"id\"", "One CHIRPS20 token: creator, supply, and how much the creator still holds."),
    (
        "issuetoken",
        "\"name\" \"ticker\" supply",
        "Create a fixed-supply CHIRPS20 token. The whole supply goes to this wallet. Fees are CANARY.",
    ),
    (
        "sendtoken",
        "\"id\" \"address\" amount",
        "Send CHIRPS20 token units. The fee is paid in CANARY.",
    ),
    ("burntoken", "\"id\" amount", "Burn CHIRPS20 token units. The burn is explicit."),
    ("listcontracts", "", "Open escrow, multisig, and swap outputs this wallet can see."),
    (
        "createescrow",
        "\"buyer\" \"seller\" \"arbiter\" amount timeout_blocks claim_blocks",
        "Lock CANARY in escrow. Fees are paid in CANARY.",
    ),
    (
        "createmulti",
        "threshold [\"address\", ...] amount",
        "Lock CANARY in an M-of-N output.",
    ),
    (
        "createswap",
        "\"offer_id\" offer_amount \"want_id\" want_amount expiry_blocks",
        "Offer CANARY or a token for the other asset. Use CANARY as the id for feathers.",
    ),
    ("spendescrow", "\"txid\" vout \"release|refund|claim\"", "Spend an escrow this wallet can authorize."),
    ("spendmulti", "\"txid\" vout \"address\"", "Spend a multisig output this wallet can authorize."),
    ("fillswap", "\"txid\" vout", "Fill an open swap."),
    ("cancelswap", "\"txid\" vout", "Cancel a swap and return the offer to the maker."),
    ("signcontract", "\"hex\"", "Add this wallet's contract signatures to a transaction."),
    ("getnewaddress", "( \"scheme\" )", "New receive address."),
    (
        "getreceivedbyaddress",
        "\"address\" ( minconf include_immature_coinbase )",
        "Total ever paid to one of this wallet's addresses.",
    ),
    ("getreceivingaddress", "", "Current receive address."),
    (
        "gettransaction",
        "\"txid\"",
        "A transaction from this wallet's point of view: amount, fee, details.",
    ),
    (
        "getwalletinfo",
        "",
        "Balances, lock state and auto-lock time.",
    ),
    (
        "importprivkey",
        "\"privkey\" ( \"label\" rescan )",
        "Add a key from dumpprivkey or the web wallet. The recovery words do not back it up.",
    ),
    ("listaddresses", "", "Wallet addresses with balances."),
    ("listlabels", "", "Labels of this wallet's addresses."),
    ("listtransactions", "", "Wallet history."),
    (
        "listlockunspent",
        "",
        "Coins locked with lockunspent.",
    ),
    (
        "listreceivedbyaddress",
        "( minconf include_empty include_watchonly \"address_filter\" )",
        "What each wallet address was paid.",
    ),
    (
        "listsinceblock",
        "( \"blockhash\" target_confirmations )",
        "Wallet transactions since a block.",
    ),
    (
        "listunspent",
        "( minconf maxconf [\"address\",...] )",
        "Spendable outputs of this wallet.",
    ),
    (
        "listwallets",
        "",
        "[\"wallet\"] when this node has a wallet.",
    ),
    (
        "lockunspent",
        "unlock ( [{\"txid\":\"hex\",\"vout\":n},...] persistent )",
        "Keep coins out of sends, or release them.",
    ),
    ("lock", "", "Lock the wallet."),
    (
        "migrate",
        "",
        "Move all coins to a fresh address of the strongest scheme.",
    ),
    (
        "previewsend",
        "\"amount\" ( \"scheme\" )",
        "Fee and change of a send, without sending.",
    ),
    (
        "rescan",
        "",
        "Find the wallet's outputs in the chain again.",
    ),
    (
        "resendwallettransactions",
        "",
        "Announce the wallet's unconfirmed payments again.",
    ),
    (
        "restorewallet",
        "\"words\" \"password\" ( \"passphrase\" )",
        "Wallet from recovery words (alias: restore).",
    ),
    (
        "sealwallet",
        "\"password\" ( \"passphrase\" )",
        "Save the draft wallet.",
    ),
    (
        "sendmany",
        "\"\" {\"address\":amount,...} ( minconf \"comment\" [\"address\",...] replaceable conf_target \"estimate_mode\" fee_rate verbose \"scheme\" )",
        "Pay several addresses in one transaction.",
    ),
    (
        "sendtoaddress",
        "\"address\" \"amount\" ( \"scheme\" )",
        "Send CANARY.",
    ),
    (
        "setaddresslabel",
        "\"address\" ( \"label\" )",
        "Name a wallet address.",
    ),
    (
        "setautolock",
        "seconds",
        "Lock the wallet after this long idle (60 to 86400).",
    ),
    (
        "signmessage",
        "\"address\" \"message\"",
        "Sign a message with an address's key (base64).",
    ),
    (
        "unlock",
        "\"password\" ( \"passphrase\" )",
        "Unlock the wallet.",
    ),
    (
        "verifymessage",
        "\"address\" \"signature\" \"message\"",
        "Check a signmessage signature.",
    ),
    (
        "verifyphrase",
        "\"words\" ( \"passphrase\" )",
        "Check recovery words against the wallet.",
    ),
    ("walletactivity", "", "Reset the auto-lock timer."),
    ("walletlock", "", "Lock the wallet."),
    (
        "walletpassphrase",
        "\"password\" timeout",
        "Unlock for timeout seconds.",
    ),
    (
        "walletstatus",
        "",
        "Whether a wallet exists and is unlocked.",
    ),
];

fn help(command: &Value) -> Result<Value, RpcError> {
    if let Some(name) = command.as_str().filter(|n| !n.is_empty()) {
        return HELP
            .iter()
            .find(|(method, _, _)| *method == name)
            .map(|(method, args, about)| {
                json!(format!("{method} {args}\n\n{about}").trim().to_string())
            })
            .ok_or_else(|| {
                RpcError::new(RPC_MISC_ERROR, format!("help: unknown command: {name}"))
            });
    }
    let mut text = String::new();
    for (method, args, _) in HELP {
        if method.starts_with("==") {
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(method);
            text.push('\n');
        } else {
            text.push_str(format!("{method} {args}").trim());
            text.push('\n');
        }
    }
    Ok(json!(text.trim_end()))
}

/// Mempool entries keyed by txid, for verbose `getrawmempool`.
pub(crate) fn mempool_verbose(chain: &Chain, pool: &Mempool) -> Value {
    let mut map = Map::new();
    for tx in pool.iter() {
        let txid = tx.txid();
        map.insert(hex::encode(txid.0), mempool_entry(chain, pool, &txid));
    }
    Value::Object(map)
}

/// Fraction of the best known height that this node has, for
/// `verificationprogress`.
pub(crate) fn sync_progress(shared: &Shared, height: u64) -> (f64, bool) {
    let peer = shared.best_peer_height.load(Ordering::Relaxed);
    if peer <= height {
        return (1.0, false);
    }
    (height as f64 / peer as f64, peer > height + 6)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(hex_text: &str) -> Hash {
        let mut bytes = [0u8; 32];
        let raw = hex::decode(hex_text).unwrap();
        bytes[32 - raw.len()..].copy_from_slice(&raw);
        Hash(bytes)
    }

    #[test]
    fn compact_bits_match_bitcoin() {
        // Bitcoin's genesis target is 0x1d00ffff.
        let genesis = target(&format!("ffff{}", "00".repeat(26)));
        assert_eq!(compact_bits(&genesis), "1d00ffff");
        assert_eq!(compact_bits(&target("12")), "01120000");
        assert_eq!(compact_bits(&target("80")), "02008000");
        assert_eq!(compact_bits(&target("1234")), "02123400");
        assert_eq!(compact_bits(&target("123456")), "03123456");
        assert_eq!(compact_bits(&target("12345678")), "04123456");
        assert_eq!(compact_bits(&Hash([0; 32])), "00000000");
    }

    #[test]
    fn coins_and_difficulty() {
        assert_eq!(coins(0).to_string(), "0.0");
        assert_eq!(coins(150_000_000), json!(1.5));
        assert_eq!(coins(1), json!(0.00000001));
        assert_eq!(per_kb(1), json!(0.00001));
        assert!((difficulty_of(&Hash([0xff; 32])) - 1.0).abs() < 1e-9);
        let half = target(&format!("80{}", "00".repeat(31)));
        assert_eq!(difficulty_of(&half), 2.0);
        assert_eq!(difficulty_of(&Hash([0; 32])), 0.0);
    }
}

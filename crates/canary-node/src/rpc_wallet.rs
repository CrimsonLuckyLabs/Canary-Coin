//! Bitcoin Core style wallet RPC methods.
//!
//! Names, parameters and reply fields follow Bitcoin Core where Canary has
//! the same concept, next to the Canary wallet commands that already exist
//! (`unlock`, `getbalance`, `listaddresses`, ...). Units are as in
//! `rpc_btc`: amounts are a CANARY number next to an exact `*_feathers`
//! integer, block times are Unix milliseconds. Lock order is wallet, chain,
//! mempool, as in the rest of the node; most methods copy what they need
//! from the wallet and release it first.

use crate::rpc::{base64_encode, RpcError};
use crate::rpc_btc::{
    coins, script_pubkey_json, RPC_INVALID_ADDRESS_OR_KEY, RPC_INVALID_PARAMETER, RPC_TYPE_ERROR,
    RPC_WALLET_NOT_FOUND,
};
use crate::Shared;
use canary_consensus::{is_coinbase, Chain, OutPoint, Script, Tx};
use canary_primitives::Hash;
use canary_wallet::AddressRecord;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// General wallet error, as in Bitcoin Core.
pub(crate) const RPC_WALLET_ERROR: i64 = -4;
/// The wallet must be unlocked first.
pub(crate) const RPC_WALLET_UNLOCK_NEEDED: i64 = -13;
/// Wrong wallet password.
pub(crate) const RPC_WALLET_PASSPHRASE_INCORRECT: i64 = -14;

/// Longest `walletpassphrase` timeout, as in Bitcoin Core (about 3 years).
const MAX_UNLOCK_SECONDS: u64 = 100_000_000;

/// Answers the Bitcoin-style wallet methods. `None` means the method is not
/// one of them.
pub(crate) fn call(
    shared: &Shared,
    method: &str,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    let p = |i: usize| params.get(i).cloned().unwrap_or(Value::Null);
    Some(match method {
        "listwallets" => Ok(if shared.wallet.lock().unwrap().is_some() {
            json!(["wallet"])
        } else {
            json!([])
        }),
        "getwalletinfo" => wallet_info(shared),
        "listunspent" => list_unspent(shared, &p(0), &p(1), &p(2)),
        "getaddressinfo" => address_info(shared, &p(0)),
        "listlabels" => records(shared).map(|records| {
            let mut labels: Vec<String> = records.into_iter().map(|r| r.label).collect();
            labels.sort();
            labels.dedup();
            json!(labels)
        }),
        "getreceivedbyaddress" => received_by_address(shared, &p(0), &p(1), &p(2)),
        "gettransaction" => wallet_transaction(shared, &p(0)),
        "signmessage" => sign_message(shared, &p(0), &p(1)),
        "dumpprivkey" => dump_priv_key(shared, &p(0)),
        "importprivkey" => import_priv_key(shared, &p(0), &p(1), &p(2)),
        "verifymessage" => verify_message(shared, &p(0), &p(1), &p(2)),
        "walletpassphrase" => wallet_passphrase(shared, &p(0), &p(1)),
        "walletlock" => {
            if shared.wallet.lock().unwrap().is_none() {
                return Some(Err(no_wallet()));
            }
            shared.lock_wallet();
            Ok(Value::Null)
        }
        _ => return None,
    })
}

pub(crate) fn no_wallet() -> RpcError {
    RpcError::new(RPC_WALLET_NOT_FOUND, "no wallet")
}

pub(crate) fn text_param(value: &Value, name: &str) -> Result<String, RpcError> {
    value
        .as_str()
        .map(|text| text.to_string())
        .ok_or_else(|| RpcError::new(RPC_TYPE_ERROR, format!("{name} must be a string")))
}

/// The wallet's addresses, copied so the wallet lock is released.
pub(crate) fn records(shared: &Shared) -> Result<Vec<AddressRecord>, RpcError> {
    let slot = shared.wallet.lock().unwrap();
    let wallet = slot.as_ref().ok_or_else(no_wallet)?;
    Ok(wallet.address_records())
}

/// Script of each wallet address, with its record.
pub(crate) fn owned_scripts(records: &[AddressRecord]) -> HashMap<Script, AddressRecord> {
    records
        .iter()
        .filter_map(|record| {
            canary_wallet::script_from_address(&record.address)
                .ok()
                .map(|script| (script, record.clone()))
        })
        .collect()
}

/// A Canary address for this network, as its script.
pub(crate) fn network_script(
    shared: &Shared,
    address: &Value,
) -> Result<(String, Script), RpcError> {
    let text = text_param(address, "address")?;
    let text = text.trim().to_string();
    let invalid = || RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Canary address");
    match canary_crypto::address_hrp(&text) {
        Ok(hrp) if hrp == shared.params.hrp => {}
        _ => return Err(invalid()),
    }
    let script = canary_wallet::script_from_address(&text).map_err(|_| invalid())?;
    Ok((text, script))
}

/// Unconfirmed outputs (mempool) can be spent once the next block is mined;
/// a coinbase output only once it is `coinbase_maturity` blocks deep.
pub(crate) fn mature(chain: &Chain, height: u64, coinbase: bool) -> bool {
    !coinbase || (chain.height() + 1).saturating_sub(height) >= chain.params().coinbase_maturity
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Signed amount in CANARY, for `gettransaction` (sends are negative).
pub(crate) fn signed_coins(feathers: i128) -> Value {
    let magnitude = coins(feathers.unsigned_abs().min(u64::MAX as u128) as u64);
    if feathers >= 0 {
        return magnitude;
    }
    let text = format!("-{magnitude}");
    serde_json::from_str::<Value>(&text).unwrap_or(magnitude)
}

/// `getwalletinfo`.
fn wallet_info(shared: &Shared) -> Result<Value, RpcError> {
    let skip = shared.reserved();
    let (records, unlocked, scanned_height, payout) = {
        let slot = shared.wallet.lock().unwrap();
        let wallet = slot.as_ref().ok_or_else(no_wallet)?;
        (
            wallet.address_records(),
            wallet.is_unlocked(),
            wallet.scanned_height(),
            wallet.mining_payout(),
        )
    };
    let owned = owned_scripts(&records);
    let chain = shared.chain.lock().unwrap();
    let (mut confirmed, mut immature) = (0u64, 0u64);
    for script in owned.keys() {
        for (op, entry) in chain.unspent(script) {
            if skip.contains(&op) {
                continue;
            }
            if mature(&chain, entry.height, entry.coinbase) {
                confirmed = confirmed.saturating_add(entry.value);
            } else {
                immature = immature.saturating_add(entry.value);
            }
        }
    }
    let pool = shared.mempool.lock().unwrap();
    let mut pending = 0u64;
    for tx in pool.iter() {
        let txid = tx.txid();
        for (vout, output) in tx.outputs.iter().enumerate() {
            let op = OutPoint {
                txid,
                vout: vout as u32,
            };
            if owned.contains_key(&output.script) && !skip.contains(&op) {
                pending = pending.saturating_add(output.value);
            }
        }
    }
    drop(pool);
    drop(chain);
    let autolock = shared.autolock_secs.load(Ordering::Relaxed);
    // Bitcoin's `unlocked_until`: when the wallet locks, in Unix seconds, or
    // 0 while locked. The idle timer counts from the last wallet activity.
    let unlocked_until = if unlocked {
        let idle = shared.last_activity.lock().unwrap().elapsed();
        let mut left = Duration::from_secs(autolock.max(1)).saturating_sub(idle);
        if let Some(deadline) = *shared.unlock_deadline.lock().unwrap() {
            left = left.min(deadline.saturating_duration_since(Instant::now()));
        }
        unix_now() + left.as_secs()
    } else {
        0
    };
    let scanning = if shared.scan_running.load(Ordering::Relaxed) {
        json!({"duration": 0, "progress": 0})
    } else {
        json!(false)
    };
    Ok(json!({
        "walletname": "wallet",
        "walletversion": 1,
        "format": "canary",
        "balance": coins(confirmed),
        "balance_feathers": confirmed,
        "unconfirmed_balance": coins(pending),
        "unconfirmed_balance_feathers": pending,
        "immature_balance": coins(immature),
        "immature_balance_feathers": immature,
        "unlocked_until": unlocked_until,
        "private_keys_enabled": true,
        "avoid_reuse": false,
        "descriptors": false,
        "scanning": scanning,
        "unlocked": unlocked,
        "autolock_seconds": autolock,
        "addresses": records.len(),
        "scanned_height": scanned_height,
        "mining_payout": payout,
    }))
}

/// `listunspent ( minconf maxconf ["address",...] )`. Outputs already spent
/// by a mempool transaction and coinbase outputs that are not yet mature are
/// left out, as in Bitcoin Core.
fn list_unspent(
    shared: &Shared,
    minconf: &Value,
    maxconf: &Value,
    addresses: &Value,
) -> Result<Value, RpcError> {
    let minconf = match minconf {
        Value::Null => 1,
        value => value
            .as_u64()
            .ok_or_else(|| RpcError::new(RPC_TYPE_ERROR, "minconf must be a number"))?,
    };
    let maxconf = match maxconf {
        Value::Null => 9_999_999,
        value => value
            .as_u64()
            .ok_or_else(|| RpcError::new(RPC_TYPE_ERROR, "maxconf must be a number"))?,
    };
    let mut only: Option<HashSet<Script>> = None;
    if let Some(list) = addresses.as_array() {
        let mut set = HashSet::new();
        for address in list {
            let (text, script) = network_script(shared, address)?;
            if !set.insert(script) {
                return Err(RpcError::new(
                    RPC_INVALID_PARAMETER,
                    format!("Invalid parameter, duplicated address: {text}"),
                ));
            }
        }
        only = Some(set);
    } else if !addresses.is_null() {
        return Err(RpcError::new(RPC_TYPE_ERROR, "addresses must be an array"));
    }
    let skip = shared.spend_skip();
    let records = records(shared)?;
    let owned = owned_scripts(&records);
    let wanted = |script: &Script| only.as_ref().is_none_or(|set| set.contains(script));
    let chain = shared.chain.lock().unwrap();
    let tip = chain.height();
    let row = |op: &OutPoint, script: &Script, value: u64, confirmations: u64| {
        let record = &owned[script];
        let mut row = json!({
            "txid": hex::encode(op.txid.0),
            "vout": op.vout,
            "address": record.address,
            "label": record.label,
            "scriptPubKey": script_pubkey_json(shared.params.hrp, script)["hex"],
            "amount": coins(value),
            "amount_feathers": value,
            "confirmations": confirmations,
            "spendable": true,
            "solvable": true,
            "safe": confirmations > 0,
            "scheme": record.scheme,
        });
        if record.kind == "Change" {
            row["change"] = json!(true);
        }
        row
    };
    let mut rows = Vec::new();
    for script in owned.keys().filter(|script| wanted(script)) {
        for (op, entry) in chain.unspent(script) {
            let confirmations = tip.saturating_sub(entry.height) + 1;
            if skip.contains(&op)
                || !mature(&chain, entry.height, entry.coinbase)
                || confirmations < minconf
                || confirmations > maxconf
            {
                continue;
            }
            rows.push((confirmations, row(&op, script, entry.value, confirmations)));
        }
    }
    if minconf == 0 {
        let pool = shared.mempool.lock().unwrap();
        for tx in pool.iter() {
            let txid = tx.txid();
            for (vout, output) in tx.outputs.iter().enumerate() {
                let op = OutPoint {
                    txid,
                    vout: vout as u32,
                };
                if owned.contains_key(&output.script)
                    && wanted(&output.script)
                    && !skip.contains(&op)
                {
                    rows.push((0, row(&op, &output.script, output.value, 0)));
                }
            }
        }
    }
    rows.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1["txid"].as_str().cmp(&b.1["txid"].as_str()))
            .then_with(|| a.1["vout"].as_u64().cmp(&b.1["vout"].as_u64()))
    });
    Ok(json!(rows
        .into_iter()
        .map(|(_, row)| row)
        .collect::<Vec<_>>()))
}

/// `getaddressinfo "address"`.
fn address_info(shared: &Shared, address: &Value) -> Result<Value, RpcError> {
    let (text, script) = network_script(shared, address)?;
    let records = records(shared)?;
    let record = records.iter().find(|record| record.address == text);
    let pubkey = script_pubkey_json(shared.params.hrp, &script);
    let mut value = json!({
        "address": text,
        "scriptPubKey": pubkey["hex"],
        "type": pubkey["type"],
        "ismine": record.is_some(),
        "iswatchonly": false,
        "solvable": record.is_some(),
        "isscript": false,
        "iswitness": false,
        "ischange": record.is_some_and(|record| record.kind == "Change"),
        "labels": record.map(|record| vec![record.label.clone()]).unwrap_or_default(),
    });
    if let Script::PayToKey { scheme, .. } = &script {
        value["scheme"] = json!(scheme.to_string());
    }
    if let Some(record) = record {
        value["label"] = json!(record.label);
        value["kind"] = json!(record.kind.to_lowercase());
        value["index"] = json!(record.index);
    }
    Ok(value)
}

/// `getreceivedbyaddress "address" ( minconf include_immature_coinbase )`:
/// every output ever paid to one of this wallet's addresses, spent or not.
fn received_by_address(
    shared: &Shared,
    address: &Value,
    minconf: &Value,
    immature: &Value,
) -> Result<Value, RpcError> {
    let (text, script) = network_script(shared, address)?;
    if !records(shared)?.iter().any(|record| record.address == text) {
        return Err(RpcError::new(
            RPC_WALLET_ERROR,
            "Address not found in wallet",
        ));
    }
    let minconf = match minconf {
        Value::Null => 1,
        value => value
            .as_u64()
            .ok_or_else(|| RpcError::new(RPC_TYPE_ERROR, "minconf must be a number"))?,
    };
    let include_immature = match immature {
        Value::Null => false,
        value => value.as_bool().ok_or_else(|| {
            RpcError::new(
                RPC_TYPE_ERROR,
                "include_immature_coinbase must be true or false",
            )
        })?,
    };
    let chain = shared.chain.lock().unwrap();
    let tip = chain.height();
    let mut total = 0u64;
    for (height, hash) in chain.canon_hashes().iter().enumerate().skip(1) {
        let height = height as u64;
        let confirmations = tip.saturating_sub(height) + 1;
        if confirmations < minconf {
            break;
        }
        let Some(block) = chain.block(hash) else {
            continue;
        };
        for tx in &block.txs {
            if is_coinbase(tx) && !include_immature && !mature(&chain, height, true) {
                continue;
            }
            for output in tx.outputs.iter().filter(|output| output.script == script) {
                total = total.saturating_add(output.value);
            }
        }
    }
    if minconf == 0 {
        for tx in shared.mempool.lock().unwrap().iter() {
            for output in tx.outputs.iter().filter(|output| output.script == script) {
                total = total.saturating_add(output.value);
            }
        }
    }
    Ok(coins(total))
}

/// `gettransaction "txid"`: a transaction from this wallet's point of view.
/// `amount` is what the wallet gained (negative for a send, fee left out),
/// `fee` is negative and only given when the wallet paid it.
fn wallet_transaction(shared: &Shared, txid: &Value) -> Result<Value, RpcError> {
    let text = text_param(txid, "txid")?;
    let id = parse_hash(&text)?;
    let records = records(shared)?;
    let owned = owned_scripts(&records);
    let chain = shared.chain.lock().unwrap();
    let pool = shared.mempool.lock().unwrap();
    let not_ours = || {
        RpcError::new(
            RPC_INVALID_ADDRESS_OR_KEY,
            "Invalid or non-wallet transaction id",
        )
    };
    let (tx, place): (Tx, Option<(Hash, u64, u64, usize)>) = match chain.tx_block(&id) {
        Some(block_hash) => {
            let block = chain.block(&block_hash).ok_or_else(not_ours)?;
            let index = block
                .txs
                .iter()
                .position(|tx| tx.txid() == id)
                .ok_or_else(not_ours)?;
            let height = chain.height_of_hash(&block_hash).ok_or_else(not_ours)?;
            (
                block.txs[index].clone(),
                Some((block_hash, height, block.header.time, index)),
            )
        }
        None => (pool.get(&id).cloned().ok_or_else(not_ours)?, None),
    };
    let mut value = wallet_tx_view(shared.params.hrp, &chain, &pool, &owned, &tx, place)
        .ok_or_else(not_ours)?;
    value["txid"] = json!(text.trim().to_lowercase());
    Ok(value)
}

/// Where a confirmed transaction sits: block hash, height, block time and
/// its index in the block.
pub(crate) type TxPlace = (Hash, u64, u64, usize);

/// A transaction from the wallet's point of view, in `gettransaction`'s
/// shape. `None` when it neither pays nor spends a wallet address.
pub(crate) fn wallet_tx_view(
    hrp: &str,
    chain: &Chain,
    pool: &canary_mempool::Mempool,
    owned: &HashMap<Script, AddressRecord>,
    tx: &Tx,
    place: Option<TxPlace>,
) -> Option<Value> {
    let coinbase = is_coinbase(tx);
    let (mut debit, mut all_inputs_ours) = (0u64, !coinbase);
    if !coinbase {
        for input in &tx.inputs {
            match crate::explorer_http::resolve_prevout(
                chain,
                Some(pool),
                &input.prev.txid,
                input.prev.vout,
            ) {
                Some((script, value)) if owned.contains_key(&script) => {
                    debit = debit.saturating_add(value);
                }
                _ => all_inputs_ours = false,
            }
        }
    }
    let credit: u64 = tx
        .outputs
        .iter()
        .filter(|output| owned.contains_key(&output.script))
        .map(|output| output.value)
        .sum();
    if debit == 0 && credit == 0 {
        return None;
    }
    let output_total: u64 = tx.outputs.iter().map(|output| output.value).sum();
    let fee = (all_inputs_ours && debit > 0).then(|| debit.saturating_sub(output_total));
    let confirmations = place.map_or(0, |(_, height, _, _)| {
        chain.height().saturating_sub(height) + 1
    });
    let is_mature = place.is_some_and(|(_, height, _, _)| mature(chain, height, true));
    let mut details = Vec::new();
    for (vout, output) in tx.outputs.iter().enumerate() {
        let address = script_pubkey_json(hrp, &output.script)["address"].clone();
        match owned.get(&output.script) {
            // Change back to this wallet is not shown, as in Bitcoin Core.
            Some(record) if debit > 0 && record.kind == "Change" => {}
            Some(record) => {
                // A payment to one of the wallet's own receive addresses is
                // both a send and a receive, as in Bitcoin Core.
                if debit > 0 {
                    let mut row = json!({
                        "address": record.address,
                        "category": "send",
                        "amount": signed_coins(-(output.value as i128)),
                        "amount_feathers": -(output.value as i128),
                        "label": record.label,
                        "vout": vout,
                    });
                    if let Some(fee) = fee {
                        row["fee"] = signed_coins(-(fee as i128));
                    }
                    details.push(row);
                }
                let category = match (coinbase, is_mature) {
                    (false, _) => "receive",
                    (true, true) => "generate",
                    (true, false) => {
                        if confirmations > 0 {
                            "immature"
                        } else {
                            "orphan"
                        }
                    }
                };
                details.push(json!({
                    "address": record.address,
                    "category": category,
                    "amount": coins(output.value),
                    "amount_feathers": output.value,
                    "label": record.label,
                    "vout": vout,
                }));
            }
            None if debit > 0 => {
                let mut row = json!({
                    "address": address,
                    "category": "send",
                    "amount": signed_coins(-(output.value as i128)),
                    "amount_feathers": -(output.value as i128),
                    "vout": vout,
                });
                if let Some(fee) = fee {
                    row["fee"] = signed_coins(-(fee as i128));
                }
                details.push(row);
            }
            None => {}
        }
    }
    let net = credit as i128 - debit as i128 + fee.unwrap_or(0) as i128;
    let mut value = json!({
        "amount": signed_coins(net),
        "amount_feathers": net,
        "confirmations": confirmations,
        "txid": hex::encode(tx.txid().0),
        "details": details,
        "hex": hex::encode(tx.encode()),
    });
    if let Some(fee) = fee {
        value["fee"] = signed_coins(-(fee as i128));
        value["fee_feathers"] = json!(-(fee as i128));
    }
    if coinbase {
        value["generated"] = json!(true);
    }
    match place {
        Some((hash, height, time, index)) => {
            value["blockhash"] = json!(hex::encode(hash.0));
            value["blockheight"] = json!(height);
            value["blockindex"] = json!(index);
            value["blocktime"] = json!(time);
            value["time"] = json!(time);
        }
        None => {
            value["trusted"] = json!(all_inputs_ours && debit > 0);
        }
    }
    Some(value)
}

pub(crate) fn parse_hash(text: &str) -> Result<Hash, RpcError> {
    let bytes = hex::decode(text.trim())
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| RpcError::new(RPC_INVALID_PARAMETER, "txid must be 64 hex digits"))?;
    Ok(Hash(bytes))
}

/// `signmessage "address" "message"`: base64, as in Bitcoin Core. Canary
/// signatures carry the public key, so they are much longer than Bitcoin's.
fn sign_message(shared: &Shared, address: &Value, message: &Value) -> Result<Value, RpcError> {
    let (text, _) = network_script(shared, address)?;
    let message = text_param(message, "message")?;
    let mut slot = shared.wallet.lock().unwrap();
    let wallet = slot.as_mut().ok_or_else(no_wallet)?;
    if !wallet.is_unlocked() {
        return Err(RpcError::new(
            RPC_WALLET_UNLOCK_NEEDED,
            "Please enter the wallet passphrase with walletpassphrase first.",
        ));
    }
    let signature = wallet
        .sign_message(&text, message.as_bytes())
        .map_err(|err| RpcError::new(RPC_WALLET_ERROR, err.to_string()))?;
    drop(slot);
    shared.touch();
    Ok(json!(base64_encode(&signature)))
}

fn unlock_needed() -> RpcError {
    RpcError::new(
        RPC_WALLET_UNLOCK_NEEDED,
        "Please enter the wallet passphrase with walletpassphrase first.",
    )
}

/// `dumpprivkey "address"`: the private key of one of this wallet's
/// addresses, as `<hrp>-key-<hex>` (the web wallet's key format). It holds
/// the address's signing key seed and its SLH-DSA backup key seed.
fn dump_priv_key(shared: &Shared, address: &Value) -> Result<Value, RpcError> {
    let (text, _) = network_script(shared, address)?;
    let mut slot = shared.wallet.lock().unwrap();
    let wallet = slot.as_mut().ok_or_else(no_wallet)?;
    if !wallet.is_unlocked() {
        return Err(unlock_needed());
    }
    if !wallet
        .address_records()
        .iter()
        .any(|record| record.address == text)
    {
        return Err(RpcError::new(
            RPC_WALLET_ERROR,
            format!("Private key for address {text} is not known"),
        ));
    }
    let key = wallet
        .export_key(&text)
        .map_err(|err| RpcError::new(RPC_WALLET_ERROR, err.to_string()))?;
    drop(slot);
    shared.touch();
    Ok(json!(key.as_str()))
}

/// `importprivkey "privkey" ( "label" rescan )`: add a key from
/// `dumpprivkey` or the web wallet. Returns null, as in Bitcoin Core.
///
/// `rescan` is accepted for compatibility. Nothing needs it: balances,
/// unspent outputs and history are read from the chain for every wallet
/// address each time. The recovery words do not back up imported keys.
fn import_priv_key(
    shared: &Shared,
    key: &Value,
    label: &Value,
    rescan: &Value,
) -> Result<Value, RpcError> {
    let key = zeroize::Zeroizing::new(text_param(key, "privkey")?);
    let label = match label {
        Value::Null => String::new(),
        Value::String(label) => label.clone(),
        _ => return Err(RpcError::new(RPC_TYPE_ERROR, "label must be a string")),
    };
    if !matches!(rescan, Value::Null | Value::Bool(_)) {
        return Err(RpcError::new(
            RPC_TYPE_ERROR,
            "rescan must be true or false",
        ));
    }
    // Check the text before touching the wallet, so a typo is reported as a
    // bad key and not as a wallet failure.
    canary_wallet::parse_key(shared.params.hrp, &key).map_err(|err| {
        RpcError::new(
            RPC_INVALID_ADDRESS_OR_KEY,
            format!("Invalid private key encoding: {err}"),
        )
    })?;
    let mut slot = shared.wallet.lock().unwrap();
    let wallet = slot.as_mut().ok_or_else(no_wallet)?;
    if !wallet.is_unlocked() {
        return Err(unlock_needed());
    }
    wallet
        .import_key(&key, &label)
        .map_err(|err| RpcError::new(RPC_WALLET_ERROR, err.to_string()))?;
    wallet
        .save(&shared.wallet_path)
        .map_err(|err| RpcError::new(RPC_WALLET_ERROR, err.to_string()))?;
    drop(slot);
    shared.touch();
    Ok(Value::Null)
}

/// `verifymessage "address" "signature" "message"`.
fn verify_message(
    shared: &Shared,
    address: &Value,
    signature: &Value,
    message: &Value,
) -> Result<Value, RpcError> {
    let (text, script) = network_script(shared, address)?;
    if !matches!(script, Script::PayToKey { .. }) {
        return Err(RpcError::new(
            RPC_TYPE_ERROR,
            "Address does not refer to key",
        ));
    }
    let signature = text_param(signature, "signature")?;
    let message = text_param(message, "message")?;
    let bytes = base64_decode(signature.trim())
        .ok_or_else(|| RpcError::new(RPC_TYPE_ERROR, "Malformed base64 encoding"))?;
    // A signature that cannot be read is simply not valid, as in Bitcoin Core.
    Ok(json!(canary_wallet::verify_message(
        &text,
        &bytes,
        message.as_bytes()
    )
    .unwrap_or(false)))
}

/// `walletpassphrase "password" timeout`: unlock, then lock again after
/// `timeout` seconds even if the wallet is in use. The node's idle auto-lock
/// still applies too. A wallet made with a BIP39 passphrase unlocks with
/// `unlock`, which takes both.
fn wallet_passphrase(
    shared: &Shared,
    password: &Value,
    timeout: &Value,
) -> Result<Value, RpcError> {
    let password = text_param(password, "passphrase")?;
    let seconds = timeout
        .as_i64()
        .ok_or_else(|| RpcError::new(RPC_TYPE_ERROR, "timeout must be a number of seconds"))?;
    if seconds <= 0 {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            "Timeout must be at least 1 second.",
        ));
    }
    let seconds = (seconds as u64).min(MAX_UNLOCK_SECONDS);
    shared.unlock_wallet(&password, "").map_err(|err| {
        if err == "no wallet" {
            no_wallet()
        } else if err.contains("passphrase does not match") {
            RpcError::new(
                RPC_WALLET_PASSPHRASE_INCORRECT,
                "This wallet also has a BIP39 passphrase; unlock it with unlock \"password\" \"passphrase\".",
            )
        } else if err.starts_with("wrong password") || err.contains("passphrase") {
            RpcError::new(
                RPC_WALLET_PASSPHRASE_INCORRECT,
                format!("The wallet passphrase entered was incorrect. ({err})"),
            )
        } else {
            RpcError::new(RPC_WALLET_ERROR, err)
        }
    })?;
    *shared.unlock_deadline.lock().unwrap() = Some(Instant::now() + Duration::from_secs(seconds));
    Ok(Value::Null)
}

/// Standard base64 with padding, for `verifymessage`. `None` on anything
/// else, whitespace included.
pub(crate) fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn value(c: u8) -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    }
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let chunks = bytes.len() / 4;
    for (i, chunk) in bytes.chunks(4).enumerate() {
        let pad = chunk.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 || (pad > 0 && i + 1 != chunks) {
            return None;
        }
        let mut n = 0u32;
        for (j, c) in chunk.iter().enumerate() {
            let v = if j >= 4 - pad { 0 } else { value(*c)? };
            n = (n << 6) | v;
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips() {
        for len in 0..40usize {
            let bytes: Vec<u8> = (0..len as u8).map(|b| b.wrapping_mul(37)).collect();
            let text = base64_encode(&bytes);
            if len == 0 {
                assert_eq!(base64_decode(&text), None, "empty is not a signature");
            } else {
                assert_eq!(base64_decode(&text), Some(bytes), "{text}");
            }
        }
        assert_eq!(base64_decode("aGVsbG8="), Some(b"hello".to_vec()));
        assert_eq!(base64_decode("aGVsbG8"), None);
        assert_eq!(base64_decode("aGV=bG8="), None);
        assert_eq!(base64_decode("a===").as_deref(), None);
        assert_eq!(base64_decode("aGVs bG8="), None);
    }

    #[test]
    fn signed_amounts() {
        assert_eq!(signed_coins(-150_000_000), json!(-1.5));
        assert_eq!(signed_coins(150_000_000), json!(1.5));
        assert_eq!(signed_coins(0), json!(0.0));
        assert_eq!(signed_coins(-1), json!(-0.00000001));
    }
}

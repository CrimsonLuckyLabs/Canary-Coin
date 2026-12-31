//! Bitcoin Core style spending, raw transaction and history methods:
//! `sendmany`, `createrawtransaction`, `fundrawtransaction`,
//! `signrawtransactionwithwallet`, `lockunspent`, `listlockunspent`,
//! `getbalances`, `listsinceblock`, `listreceivedbyaddress`,
//! `resendwallettransactions` and `savemempool`.
//!
//! Units follow `rpc_btc`: amounts are CANARY numbers (or strings) with an
//! exact `*_feathers` integer next to them in replies, and `fee_rate` is
//! feathers per byte, Canary's equivalent of Bitcoin's sat/vB. Lock order is
//! wallet, chain, mempool, as in the rest of the node.

use crate::rpc::RpcError;
use crate::rpc_btc::{
    coins, decode_tx_hex, RPC_DESERIALIZATION_ERROR, RPC_INVALID_ADDRESS_OR_KEY,
    RPC_INVALID_PARAMETER, RPC_MISC_ERROR, RPC_TYPE_ERROR,
};
use crate::rpc_wallet::{
    mature, network_script, no_wallet, owned_scripts, parse_hash, records, text_param,
    wallet_tx_view, TxPlace, RPC_WALLET_ERROR, RPC_WALLET_UNLOCK_NEEDED,
};
use crate::Shared;
use canary_consensus::{is_coinbase, Chain, OutPoint, Script, Tx, TxIn, TxOut, Witness};
use canary_mempool::Mempool;
use canary_primitives::{parse_coin, Hash, SchemeId, FEATHERS_PER_CANARY};
use canary_wallet::{BuildOptions, ChosenInput, PayTo, WalletError};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Not enough coins, as in Bitcoin Core.
const RPC_WALLET_INSUFFICIENT_FUNDS: i64 = -6;
/// Most outputs one `sendmany` or `createrawtransaction` may pay.
const MAX_OUTPUTS: usize = 500;

/// Answers the methods of this module. `None` means the method is not one.
pub(crate) fn call(
    shared: &Shared,
    method: &str,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    let p = |i: usize| params.get(i).cloned().unwrap_or(Value::Null);
    Some(match method {
        "sendmany" => send_many(shared, params),
        "createrawtransaction" => create_raw(shared, &p(0), &p(1), &p(2)),
        "fundrawtransaction" => fund_raw(shared, &p(0), &p(1)),
        "signrawtransactionwithwallet" => sign_raw(shared, &p(0), &p(1), &p(2)),
        "lockunspent" => lock_unspent(shared, &p(0), &p(1), &p(2)),
        "listlockunspent" => Ok(list_locked(shared)),
        "getbalances" => balances(shared),
        "listsinceblock" => list_since_block(shared, &p(0), &p(1), &p(3)),
        "listreceivedbyaddress" => list_received(shared, &p(0), &p(1), &p(3), &p(4)),
        "resendwallettransactions" => {
            if shared.wallet.lock().unwrap().is_none() {
                return Some(Err(no_wallet()));
            }
            Ok(json!(shared
                .resend_wallet_txs()
                .into_iter()
                .map(|id| hex::encode(id.0))
                .collect::<Vec<_>>()))
        }
        "savemempool" => shared
            .save_mempool()
            .map(|path| json!({ "filename": path.display().to_string() }))
            .map_err(|err| {
                RpcError::new(
                    RPC_MISC_ERROR,
                    format!("Unable to dump mempool to disk: {err}"),
                )
            }),
        _ => return None,
    })
}

// ---------- parameters ----------

/// A CANARY amount: a JSON number or a string, at most 8 decimals, above 0.
fn amount_param(value: &Value) -> Result<u64, RpcError> {
    let bad = || RpcError::new(RPC_TYPE_ERROR, "Invalid amount");
    let text = match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => {
            if let Some(whole) = number.as_u64() {
                return whole
                    .checked_mul(FEATHERS_PER_CANARY)
                    .filter(|v| *v > 0)
                    .ok_or_else(|| RpcError::new(RPC_TYPE_ERROR, "Amount out of range"));
            }
            let float = number.as_f64().ok_or_else(bad)?;
            if !float.is_finite() || float <= 0.0 {
                return Err(RpcError::new(RPC_TYPE_ERROR, "Amount out of range"));
            }
            // A JSON number may print as 1e-8; the decimal form is exact to
            // 8 places for any amount that fits in feathers.
            let shown = number.to_string();
            if shown.contains(['e', 'E']) {
                format!("{float:.8}")
            } else {
                shown
            }
        }
        _ => return Err(bad()),
    };
    match parse_coin(&text) {
        Ok(0) => Err(RpcError::new(RPC_TYPE_ERROR, "Amount out of range")),
        Ok(feathers) => Ok(feathers),
        Err(()) => Err(bad()),
    }
}

fn bool_param(value: &Value, name: &str, default: bool) -> Result<bool, RpcError> {
    match value {
        Value::Null => Ok(default),
        Value::Bool(on) => Ok(*on),
        _ => Err(RpcError::new(
            RPC_TYPE_ERROR,
            format!("{name} must be true or false"),
        )),
    }
}

fn u64_param(value: &Value, name: &str, default: u64) -> Result<u64, RpcError> {
    match value {
        Value::Null => Ok(default),
        value => value
            .as_u64()
            .ok_or_else(|| RpcError::new(RPC_TYPE_ERROR, format!("{name} must be a number"))),
    }
}

fn scheme_param(value: &Value) -> Result<Option<SchemeId>, RpcError> {
    match value {
        Value::Null => Ok(None),
        Value::String(name) if name.trim().is_empty() => Ok(None),
        Value::String(name) => crate::parse_scheme_id(name.trim()).map(Some).map_err(|_| {
            RpcError::new(
                RPC_INVALID_PARAMETER,
                "unknown scheme (falcon-512, ml-dsa-65, falcon-1024, slh-dsa-shake-128s)",
            )
        }),
        _ => Err(RpcError::new(RPC_TYPE_ERROR, "scheme must be a string")),
    }
}

/// `fee_rate` in feathers per byte; `None` uses the relay rate.
fn fee_rate_param(value: &Value) -> Result<Option<u64>, RpcError> {
    match value {
        Value::Null => Ok(None),
        value => value.as_u64().map(Some).ok_or_else(|| {
            RpcError::new(
                RPC_TYPE_ERROR,
                "fee_rate must be a whole number of feathers per byte",
            )
        }),
    }
}

fn outpoint_param(value: &Value) -> Result<OutPoint, RpcError> {
    let txid = value.get("txid").and_then(Value::as_str).ok_or_else(|| {
        RpcError::new(RPC_INVALID_PARAMETER, "Invalid parameter, missing txid key")
    })?;
    let vout = value
        .get("vout")
        .ok_or_else(|| RpcError::new(RPC_INVALID_PARAMETER, "Invalid parameter, missing vout key"))?
        .as_u64()
        .filter(|v| *v <= u32::MAX as u64)
        .ok_or_else(|| {
            RpcError::new(
                RPC_INVALID_PARAMETER,
                "Invalid parameter, vout cannot be negative",
            )
        })?;
    Ok(OutPoint {
        txid: parse_hash(txid)?,
        vout: vout as u32,
    })
}

fn wallet_error(err: WalletError) -> RpcError {
    match err {
        WalletError::Locked => RpcError::new(
            RPC_WALLET_UNLOCK_NEEDED,
            "Error: Please enter the wallet passphrase with walletpassphrase first.",
        ),
        WalletError::Funds => RpcError::new(RPC_WALLET_INSUFFICIENT_FUNDS, "Insufficient funds"),
        other => RpcError::new(RPC_WALLET_ERROR, other.to_string()),
    }
}

/// The output `op` points at, if nothing has spent it yet: a confirmed coin,
/// or an output of a mempool transaction that no other mempool transaction
/// spends.
fn unspent_output(chain: &Chain, pool: &Mempool, op: &OutPoint) -> Option<(Script, u64)> {
    let spent = pool
        .iter()
        .any(|tx| tx.inputs.iter().any(|input| &input.prev == op));
    if spent {
        return None;
    }
    if let Some(entry) = chain.utxo(op) {
        return Some((entry.script.clone(), entry.value));
    }
    let parent = pool.get(&op.txid)?;
    let output = parent.outputs.get(op.vout as usize)?;
    Some((output.script.clone(), output.value))
}

/// `{"address": amount, ...}` (or a list of one-pair objects) as outputs.
fn outputs_param(shared: &Shared, value: &Value) -> Result<Vec<(String, Script, u64)>, RpcError> {
    let mut pairs: Vec<(String, Value)> = Vec::new();
    match value {
        Value::Object(map) => pairs.extend(map.iter().map(|(k, v)| (k.clone(), v.clone()))),
        Value::Array(list) => {
            for item in list {
                let map = item.as_object().ok_or_else(|| {
                    RpcError::new(
                        RPC_INVALID_PARAMETER,
                        "Invalid parameter, key-value pair must contain exactly one key",
                    )
                })?;
                if map.len() != 1 {
                    return Err(RpcError::new(
                        RPC_INVALID_PARAMETER,
                        "Invalid parameter, key-value pair must contain exactly one key",
                    ));
                }
                pairs.extend(map.iter().map(|(k, v)| (k.clone(), v.clone())));
            }
        }
        _ => {
            return Err(RpcError::new(
                RPC_TYPE_ERROR,
                "outputs must be an object of address: amount",
            ))
        }
    }
    if pairs.is_empty() {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            "Invalid parameter, outputs are empty",
        ));
    }
    if pairs.len() > MAX_OUTPUTS {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            format!("at most {MAX_OUTPUTS} outputs"),
        ));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (address, amount) in pairs {
        if address == "data" {
            return Err(RpcError::new(
                RPC_INVALID_PARAMETER,
                "data outputs are not allowed on Canary",
            ));
        }
        let (text, script) = network_script(shared, &json!(address))?;
        if !seen.insert(script.clone()) {
            return Err(RpcError::new(
                RPC_INVALID_PARAMETER,
                format!("Invalid parameter, duplicated address: {text}"),
            ));
        }
        out.push((text, script, amount_param(&amount)?));
    }
    Ok(out)
}

// ---------- sending ----------

/// `sendmany "" {"address":amount,...} ( minconf "comment" ["address",...]
/// replaceable conf_target "estimate_mode" fee_rate verbose "scheme" )`.
/// `replaceable`, `conf_target` and `estimate_mode` are accepted and ignored
/// (Canary has no fee bumping or fee estimation targets). `scheme` is a
/// Canary addition: which key scheme pays, as in `sendtoaddress`.
fn send_many(shared: &Shared, params: &Value) -> Result<Value, RpcError> {
    let p = |i: usize| params.get(i).cloned().unwrap_or(Value::Null);
    match p(0) {
        Value::Null => {}
        Value::String(dummy) if dummy.is_empty() => {}
        _ => {
            return Err(RpcError::new(
                RPC_INVALID_PARAMETER,
                "Dummy value must be set to \"\"",
            ))
        }
    }
    let targets = outputs_param(shared, &p(1))?;
    let min_conf = u64_param(&p(2), "minconf", 1)?;
    let mut subtract = HashSet::new();
    match p(4) {
        Value::Null => {}
        Value::Array(list) => {
            for item in list {
                let (text, _) = network_script(shared, &item)?;
                if !targets.iter().any(|(address, _, _)| *address == text) {
                    return Err(RpcError::new(
                        RPC_INVALID_PARAMETER,
                        format!("Invalid parameter, subtractfeefrom address not among the outputs: {text}"),
                    ));
                }
                subtract.insert(text);
            }
        }
        _ => {
            return Err(RpcError::new(
                RPC_TYPE_ERROR,
                "subtractfeefrom must be an array of addresses",
            ))
        }
    }
    let fee_rate = fee_rate_param(&p(8))?;
    let verbose = bool_param(&p(9), "verbose", false)?;
    let scheme = scheme_param(&p(10))?;
    let outputs: Vec<PayTo> = targets
        .iter()
        .map(|(address, script, value)| PayTo {
            script: script.clone(),
            value: *value,
            subtract_fee: subtract.contains(address),
        })
        .collect();
    let opts = BuildOptions {
        skip: shared.spend_skip(),
        scheme,
        min_conf,
        add_inputs: true,
        fee_rate,
        ..BuildOptions::default()
    };
    let built = {
        let mut slot = shared.wallet.lock().unwrap();
        let wallet = slot.as_mut().ok_or_else(no_wallet)?;
        let chain = shared.chain.lock().unwrap();
        let built = wallet
            .build_payment(&chain, &outputs, &opts, true)
            .map_err(wallet_error)?;
        drop(chain);
        crate::Shared::save_wallet(wallet, &shared.wallet_path)
            .map_err(|err| RpcError::new(RPC_WALLET_ERROR, err))?;
        built
    };
    let fee = built.fee;
    let id = shared.accept_tx(built.tx, true).map_err(|err| {
        RpcError::new(
            RPC_WALLET_ERROR,
            format!("the node refused the payment: {err}"),
        )
    })?;
    shared.touch();
    let txid = hex::encode(id.0);
    if verbose {
        return Ok(json!({
            "txid": txid,
            "fee": coins(fee),
            "fee_feathers": fee,
            "fee_reason": "Fallback fee",
        }));
    }
    Ok(json!(txid))
}

/// `createrawtransaction [{"txid":"hex","vout":n,"sequence":n},...]
/// {"address":amount,...} ( locktime replaceable )`: an unsigned
/// transaction, hex encoded. Nothing is checked against the chain.
fn create_raw(
    shared: &Shared,
    inputs: &Value,
    outputs: &Value,
    locktime: &Value,
) -> Result<Value, RpcError> {
    let list = inputs
        .as_array()
        .ok_or_else(|| RpcError::new(RPC_TYPE_ERROR, "inputs must be an array"))?;
    let mut tx_inputs = Vec::new();
    let mut seen = HashSet::new();
    for item in list {
        let prev = outpoint_param(item)?;
        if !seen.insert(prev.clone()) {
            return Err(RpcError::new(
                RPC_INVALID_PARAMETER,
                "Invalid parameter, an input is listed twice",
            ));
        }
        let sequence = match item.get("sequence") {
            None | Some(Value::Null) => 0,
            Some(value) => value
                .as_u64()
                .filter(|v| *v <= u32::MAX as u64)
                .ok_or_else(|| {
                    RpcError::new(
                        RPC_INVALID_PARAMETER,
                        "Invalid parameter, sequence number is out of range",
                    )
                })? as u32,
        };
        tx_inputs.push(TxIn {
            prev,
            sequence,
            witness: Witness::Empty,
        });
    }
    let lock_time = u64_param(locktime, "locktime", 0)?;
    if lock_time > u32::MAX as u64 {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            "Invalid parameter, locktime out of range",
        ));
    }
    let tx = Tx {
        version: 1,
        inputs: tx_inputs,
        outputs: outputs_param(shared, outputs)?
            .into_iter()
            .map(|(_, script, value)| TxOut { value, script })
            .collect(),
        lock_time: lock_time as u32,
        extra: 0,
        output_tokens: Vec::new(),
        token_op: canary_consensus::TokenOp::Transfer,
    };
    Ok(json!(hex::encode(tx.encode())))
}

/// `fundrawtransaction "hex" ( options )`: adds wallet coins and change to
/// a transaction so it pays its outputs and the fee. Options, as in Bitcoin
/// Core: `add_inputs` (default true), `changeAddress`, `changePosition`,
/// `lockUnspents`, `fee_rate` (feathers per byte), `feeRate` (CANARY per
/// 1000 bytes), `subtractFeeFromOutputs`, `minconf`, plus Canary's
/// `scheme`. Existing inputs keep their sequence; their witnesses are
/// cleared, since any change to the transaction voids them. A fresh change
/// address needs the wallet unlocked.
fn fund_raw(shared: &Shared, hex_tx: &Value, options: &Value) -> Result<Value, RpcError> {
    let tx = decode_tx_hex(&text_param(hex_tx, "hexstring")?)?;
    let empty = Map::new();
    let options = match options {
        Value::Null | Value::Bool(_) => &empty,
        Value::Object(map) => map,
        _ => return Err(RpcError::new(RPC_TYPE_ERROR, "options must be an object")),
    };
    let known = [
        "add_inputs",
        "changeAddress",
        "changePosition",
        "lockUnspents",
        "fee_rate",
        "feeRate",
        "subtractFeeFromOutputs",
        "minconf",
        "scheme",
        "includeWatching",
        "include_unsafe",
        "replaceable",
        "conf_target",
        "estimate_mode",
    ];
    if let Some(name) = options.keys().find(|name| !known.contains(&name.as_str())) {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            format!("Invalid parameter, unknown option: {name}"),
        ));
    }
    let opt = |name: &str| options.get(name).cloned().unwrap_or(Value::Null);
    if tx.outputs.is_empty() {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            "TX must have at least one output",
        ));
    }
    let add_inputs = bool_param(&opt("add_inputs"), "add_inputs", true)?;
    let lock = bool_param(&opt("lockUnspents"), "lockUnspents", false)?;
    let change = match opt("changeAddress") {
        Value::Null => None,
        value => Some(network_script(shared, &value)?.1),
    };
    let change_position = match opt("changePosition") {
        Value::Null => None,
        value => {
            let at = value
                .as_i64()
                .ok_or_else(|| RpcError::new(RPC_TYPE_ERROR, "changePosition must be a number"))?;
            if at < 0 {
                None
            } else if at as usize > tx.outputs.len() {
                return Err(RpcError::new(
                    RPC_INVALID_PARAMETER,
                    "changePosition out of bounds",
                ));
            } else {
                Some(at as usize)
            }
        }
    };
    let fee_rate = match (opt("fee_rate"), opt("feeRate")) {
        (Value::Null, Value::Null) => None,
        (rate, Value::Null) => fee_rate_param(&rate)?,
        (Value::Null, per_kb) => Some(amount_param(&per_kb)?.div_ceil(1000)),
        _ => {
            return Err(RpcError::new(
                RPC_INVALID_PARAMETER,
                "Cannot specify both fee_rate and feeRate",
            ))
        }
    };
    let mut subtract = HashSet::new();
    match opt("subtractFeeFromOutputs") {
        Value::Null => {}
        Value::Array(list) => {
            for item in list {
                let index = item.as_u64().ok_or_else(|| {
                    RpcError::new(
                        RPC_INVALID_PARAMETER,
                        "Invalid parameter, subtractFeeFromOutputs must hold output indexes",
                    )
                })? as usize;
                if index >= tx.outputs.len() {
                    return Err(RpcError::new(
                        RPC_INVALID_PARAMETER,
                        format!("Invalid parameter, value {index} out of bounds"),
                    ));
                }
                if !subtract.insert(index) {
                    return Err(RpcError::new(
                        RPC_INVALID_PARAMETER,
                        format!("Invalid parameter, duplicated position: {index}"),
                    ));
                }
            }
        }
        _ => {
            return Err(RpcError::new(
                RPC_TYPE_ERROR,
                "subtractFeeFromOutputs must be an array",
            ))
        }
    }
    let min_conf = u64_param(&opt("minconf"), "minconf", 1)?;
    let scheme = scheme_param(&opt("scheme"))?;
    let outputs: Vec<PayTo> = tx
        .outputs
        .iter()
        .enumerate()
        .map(|(i, output)| PayTo {
            script: output.script.clone(),
            value: output.value,
            subtract_fee: subtract.contains(&i),
        })
        .collect();
    let skip = shared.spend_skip();
    let built = {
        let mut slot = shared.wallet.lock().unwrap();
        let wallet = slot.as_mut().ok_or_else(no_wallet)?;
        let chain = shared.chain.lock().unwrap();
        let pool = shared.mempool.lock().unwrap();
        let mut inputs = Vec::new();
        for input in &tx.inputs {
            let (script, value) = unspent_output(&chain, &pool, &input.prev).ok_or_else(|| {
                RpcError::new(
                    RPC_INVALID_ADDRESS_OR_KEY,
                    format!(
                        "Input not found or already spent: {}:{}",
                        hex::encode(input.prev.txid.0),
                        input.prev.vout
                    ),
                )
            })?;
            inputs.push(ChosenInput {
                prev: input.prev.clone(),
                script,
                value,
                sequence: input.sequence,
            });
        }
        drop(pool);
        let opts = BuildOptions {
            skip,
            scheme,
            min_conf,
            inputs,
            add_inputs,
            change,
            change_position,
            fee_rate,
            lock_time: tx.lock_time,
        };
        let mut built = wallet
            .build_payment(&chain, &outputs, &opts, false)
            .map_err(wallet_error)?;
        drop(chain);
        built.tx.version = tx.version;
        crate::Shared::save_wallet(wallet, &shared.wallet_path)
            .map_err(|err| RpcError::new(RPC_WALLET_ERROR, err))?;
        built
    };
    if lock {
        let mut locked = shared.locked.lock().unwrap();
        for input in &built.tx.inputs {
            locked.entry(input.prev.clone()).or_insert(false);
        }
    }
    shared.touch();
    Ok(json!({
        "hex": hex::encode(built.tx.encode()),
        "fee": coins(built.fee),
        "fee_feathers": built.fee,
        "changepos": built.change_position.map_or(-1, |at| at as i64),
    }))
}

/// `signrawtransactionwithwallet "hex" ( [{"txid","vout","scriptPubKey","amount"},...] "sighashtype" )`.
/// Signs every input that spends one of this wallet's addresses. Canary has
/// one signature hash, which covers the whole transaction (Bitcoin's ALL).
fn sign_raw(
    shared: &Shared,
    hex_tx: &Value,
    prevtxs: &Value,
    sighash: &Value,
) -> Result<Value, RpcError> {
    let mut tx = decode_tx_hex(&text_param(hex_tx, "hexstring")?)?;
    match sighash {
        Value::Null => {}
        Value::String(kind) if kind == "ALL" || kind == "DEFAULT" => {}
        Value::String(_) => {
            return Err(RpcError::new(
                RPC_INVALID_PARAMETER,
                "Canary signs the whole transaction; only sighashtype ALL is supported",
            ))
        }
        _ => {
            return Err(RpcError::new(
                RPC_TYPE_ERROR,
                "sighashtype must be a string",
            ))
        }
    }
    let mut given: HashMap<OutPoint, (Script, u64)> = HashMap::new();
    match prevtxs {
        Value::Null => {}
        Value::Array(list) => {
            for item in list {
                let op = outpoint_param(item)?;
                let script_hex = item
                    .get("scriptPubKey")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        RpcError::new(
                            RPC_INVALID_PARAMETER,
                            "Invalid parameter, missing scriptPubKey key",
                        )
                    })?;
                let script = hex::decode(script_hex.trim())
                    .ok()
                    .and_then(|bytes| Script::decode(&bytes).ok())
                    .ok_or_else(|| {
                        RpcError::new(
                            RPC_DESERIALIZATION_ERROR,
                            "scriptPubKey is not a Canary script",
                        )
                    })?;
                let amount = item
                    .get("amount")
                    .ok_or_else(|| RpcError::new(RPC_INVALID_PARAMETER, "Missing amount"))?;
                given.insert(op, (script, amount_param(amount)?));
            }
        }
        _ => return Err(RpcError::new(RPC_TYPE_ERROR, "prevtxs must be an array")),
    }
    let errors = {
        let mut slot = shared.wallet.lock().unwrap();
        let wallet = slot.as_mut().ok_or_else(no_wallet)?;
        let chain = shared.chain.lock().unwrap();
        let pool = shared.mempool.lock().unwrap();
        let prevouts: Vec<Option<(Script, u64)>> = tx
            .inputs
            .iter()
            .map(|input| {
                chain
                    .utxo(&input.prev)
                    .map(|entry| (entry.script.clone(), entry.value))
                    .or_else(|| {
                        let parent = pool.get(&input.prev.txid)?;
                        let output = parent.outputs.get(input.prev.vout as usize)?;
                        Some((output.script.clone(), output.value))
                    })
                    .or_else(|| given.get(&input.prev).cloned())
            })
            .collect();
        drop(pool);
        wallet
            .sign_inputs(&chain, &mut tx, &prevouts)
            .map_err(wallet_error)?
    };
    shared.touch();
    let errors: Vec<Value> = errors
        .into_iter()
        .map(|(index, error)| {
            let input = &tx.inputs[index];
            json!({
                "txid": hex::encode(input.prev.txid.0),
                "vout": input.prev.vout,
                "sequence": input.sequence,
                "error": error,
            })
        })
        .collect();
    let complete = errors.is_empty()
        && tx
            .inputs
            .iter()
            .all(|input| !matches!(input.witness, Witness::Empty));
    let mut value = json!({
        "hex": hex::encode(tx.encode()),
        "complete": complete,
    });
    if !errors.is_empty() {
        value["errors"] = json!(errors);
    }
    Ok(value)
}

// ---------- coin locks ----------

/// `lockunspent unlock ( [{"txid":"hex","vout":n},...] persistent )`.
/// Locked coins are left out of `sendtoaddress`, `sendmany`,
/// `fundrawtransaction` and `listunspent`. Persistent locks are kept in
/// `lockedunspent.json` and survive a restart; others last until then.
fn lock_unspent(
    shared: &Shared,
    unlock: &Value,
    list: &Value,
    persistent: &Value,
) -> Result<Value, RpcError> {
    let unlock = unlock
        .as_bool()
        .ok_or_else(|| RpcError::new(RPC_TYPE_ERROR, "unlock must be true or false"))?;
    let persistent = bool_param(persistent, "persistent", false)?;
    if unlock && persistent {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            "Invalid parameter, the persistent option can only be used when locking",
        ));
    }
    let owned: HashSet<Script> = records(shared)?
        .iter()
        .filter_map(|record| canary_wallet::script_from_address(&record.address).ok())
        .collect();
    let items = match list {
        Value::Null if unlock => {
            let mut locked = shared.locked.lock().unwrap();
            let had_persistent = locked.values().any(|p| *p);
            locked.clear();
            drop(locked);
            if had_persistent {
                shared
                    .save_locks()
                    .map_err(|err| RpcError::new(RPC_WALLET_ERROR, err))?;
            }
            return Ok(json!(true));
        }
        Value::Null => return Ok(json!(true)),
        Value::Array(items) => items,
        _ => {
            return Err(RpcError::new(
                RPC_TYPE_ERROR,
                "transactions must be an array",
            ))
        }
    };
    let mut ops = Vec::new();
    {
        let chain = shared.chain.lock().unwrap();
        let pool = shared.mempool.lock().unwrap();
        let locked = shared.locked.lock().unwrap();
        for item in items {
            let op = outpoint_param(item)?;
            let is_locked = locked.contains_key(&op);
            if unlock {
                if !is_locked {
                    return Err(RpcError::new(
                        RPC_INVALID_PARAMETER,
                        "Invalid parameter, expected locked output",
                    ));
                }
            } else {
                let exists = chain.tx_block(&op.txid).is_some() || pool.get(&op.txid).is_some();
                if !exists {
                    return Err(RpcError::new(
                        RPC_INVALID_PARAMETER,
                        "Invalid parameter, unknown transaction",
                    ));
                }
                let (script, _) = unspent_output(&chain, &pool, &op).ok_or_else(|| {
                    RpcError::new(
                        RPC_INVALID_PARAMETER,
                        "Invalid parameter, expected unspent output",
                    )
                })?;
                if !owned.contains(&script) {
                    return Err(RpcError::new(
                        RPC_INVALID_PARAMETER,
                        "Invalid parameter, not an output of this wallet",
                    ));
                }
                if is_locked {
                    return Err(RpcError::new(
                        RPC_INVALID_PARAMETER,
                        "Invalid parameter, output already locked",
                    ));
                }
            }
            ops.push(op);
        }
    }
    let mut changed_persistent = persistent;
    {
        let mut locked = shared.locked.lock().unwrap();
        for op in ops {
            if unlock {
                changed_persistent |= locked.remove(&op).unwrap_or(false);
            } else {
                locked.insert(op, persistent);
            }
        }
    }
    if changed_persistent {
        shared
            .save_locks()
            .map_err(|err| RpcError::new(RPC_WALLET_ERROR, err))?;
    }
    Ok(json!(true))
}

/// `listlockunspent`.
fn list_locked(shared: &Shared) -> Value {
    let mut list: Vec<(String, u32)> = shared
        .locked
        .lock()
        .unwrap()
        .keys()
        .map(|op| (hex::encode(op.txid.0), op.vout))
        .collect();
    list.sort();
    json!(list
        .into_iter()
        .map(|(txid, vout)| json!({ "txid": txid, "vout": vout }))
        .collect::<Vec<_>>())
}

// ---------- balances and history ----------

/// `getbalances`: `trusted` is confirmed, mature and not spent by a waiting
/// payment, plus unconfirmed change from the wallet's own payments;
/// `untrusted_pending` is unconfirmed money from others; `immature` is mined
/// coins that cannot be spent yet.
fn balances(shared: &Shared) -> Result<Value, RpcError> {
    let records = records(shared)?;
    let owned = owned_scripts(&records);
    let chain = shared.chain.lock().unwrap();
    let pool = shared.mempool.lock().unwrap();
    let spent: HashSet<OutPoint> = pool
        .iter()
        .flat_map(|tx| tx.inputs.iter().map(|input| input.prev.clone()))
        .collect();
    let (mut trusted, mut pending, mut immature) = (0u64, 0u64, 0u64);
    for script in owned.keys() {
        for (op, entry) in chain.unspent(script) {
            if spent.contains(&op) {
                continue;
            }
            if mature(&chain, entry.height, entry.coinbase) {
                trusted = trusted.saturating_add(entry.value);
            } else {
                immature = immature.saturating_add(entry.value);
            }
        }
    }
    for tx in pool.iter() {
        let txid = tx.txid();
        let from_self = tx.inputs.iter().all(|input| {
            crate::explorer_http::resolve_prevout(
                &chain,
                Some(&pool),
                &input.prev.txid,
                input.prev.vout,
            )
            .is_some_and(|(script, _)| owned.contains_key(&script))
        });
        for (vout, output) in tx.outputs.iter().enumerate() {
            let op = OutPoint {
                txid,
                vout: vout as u32,
            };
            if !owned.contains_key(&output.script) || spent.contains(&op) {
                continue;
            }
            if from_self {
                trusted = trusted.saturating_add(output.value);
            } else {
                pending = pending.saturating_add(output.value);
            }
        }
    }
    let tip = chain.tip();
    Ok(json!({
        "mine": {
            "trusted": coins(trusted),
            "untrusted_pending": coins(pending),
            "immature": coins(immature),
            "trusted_feathers": trusted,
            "untrusted_pending_feathers": pending,
            "immature_feathers": immature,
        },
        "lastprocessedblock": {
            "hash": hex::encode(tip.0),
            "height": chain.height(),
        },
    }))
}

/// Does `tx` pay or spend one of `owned`?
fn touches_wallet(
    chain: &Chain,
    pool: &Mempool,
    owned: &HashMap<Script, canary_wallet::AddressRecord>,
    tx: &Tx,
) -> bool {
    if tx
        .outputs
        .iter()
        .any(|output| owned.contains_key(&output.script))
    {
        return true;
    }
    !is_coinbase(tx)
        && tx.inputs.iter().any(|input| {
            crate::explorer_http::resolve_prevout(
                chain,
                Some(pool),
                &input.prev.txid,
                input.prev.vout,
            )
            .is_some_and(|(script, _)| owned.contains_key(&script))
        })
}

/// One row per `gettransaction` detail, with the transaction's own fields,
/// as `listsinceblock` and `listtransactions` give them in Bitcoin Core.
fn flatten(view: &Value) -> Vec<Value> {
    let keys = [
        "confirmations",
        "generated",
        "trusted",
        "blockhash",
        "blockheight",
        "blockindex",
        "blocktime",
        "txid",
        "time",
    ];
    view["details"]
        .as_array()
        .map(|details| {
            details
                .iter()
                .map(|detail| {
                    let mut row = detail.clone();
                    for key in keys {
                        if let Some(value) = view.get(key) {
                            row[key] = value.clone();
                        }
                    }
                    if let Some(time) = view.get("time") {
                        row["timereceived"] = time.clone();
                    }
                    row
                })
                .collect()
        })
        .unwrap_or_default()
}

/// `listsinceblock ( "blockhash" target_confirmations include_watchonly
/// include_removed )`: wallet transactions in blocks after `blockhash` (all
/// blocks when it is left out) and in the mempool. `lastblock` is the block
/// `target_confirmations` deep, to pass on the next call. `removed` is
/// always empty: a `blockhash` that is not in the active chain is refused,
/// so the caller starts again from a block it knows.
fn list_since_block(
    shared: &Shared,
    blockhash: &Value,
    target: &Value,
    include_removed: &Value,
) -> Result<Value, RpcError> {
    let target = u64_param(target, "target_confirmations", 1)?;
    if target < 1 {
        return Err(RpcError::new(RPC_INVALID_PARAMETER, "Invalid parameter"));
    }
    let include_removed = bool_param(include_removed, "include_removed", true)?;
    let records = records(shared)?;
    let owned = owned_scripts(&records);
    let chain = shared.chain.lock().unwrap();
    let pool = shared.mempool.lock().unwrap();
    let start = match blockhash {
        Value::Null => 1,
        Value::String(text) if text.is_empty() => 1,
        value => {
            let hash = parse_hash(&text_param(value, "blockhash")?)?;
            let height = chain
                .height_of_hash(&hash)
                .ok_or_else(|| RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Block not found"))?;
            height + 1
        }
    };
    let tip = chain.height();
    let mut rows = Vec::new();
    for height in start.max(1)..=tip {
        let Some(hash) = chain.canon_hashes().get(height as usize).copied() else {
            break;
        };
        let Some(block) = chain.block(&hash) else {
            continue;
        };
        for (index, tx) in block.txs.iter().enumerate() {
            if !touches_wallet(&chain, &pool, &owned, tx) {
                continue;
            }
            let place: TxPlace = (hash, height, block.header.time, index);
            if let Some(view) =
                wallet_tx_view(shared.params.hrp, &chain, &pool, &owned, tx, Some(place))
            {
                rows.extend(flatten(&view));
            }
        }
    }
    let mut waiting: Vec<&Tx> = pool.iter().collect();
    waiting.sort_by_key(|tx| tx.txid());
    for tx in waiting {
        if touches_wallet(&chain, &pool, &owned, tx) {
            if let Some(view) = wallet_tx_view(shared.params.hrp, &chain, &pool, &owned, tx, None) {
                rows.extend(flatten(&view));
            }
        }
    }
    let last_height = (tip + 1).saturating_sub(target);
    let last = chain
        .canon_hashes()
        .get(last_height as usize)
        .copied()
        .unwrap_or_else(|| chain.tip());
    let mut value = json!({
        "transactions": rows,
        "lastblock": hex::encode(last.0),
    });
    if include_removed {
        value["removed"] = json!([]);
    }
    Ok(value)
}

/// `listreceivedbyaddress ( minconf include_empty include_watchonly
/// "address_filter" include_immature_coinbase )`: what each wallet address
/// has ever been paid, spent or not.
fn list_received(
    shared: &Shared,
    minconf: &Value,
    include_empty: &Value,
    filter: &Value,
    include_immature: &Value,
) -> Result<Value, RpcError> {
    let minconf = u64_param(minconf, "minconf", 1)?;
    let include_empty = bool_param(include_empty, "include_empty", false)?;
    let include_immature = bool_param(include_immature, "include_immature_coinbase", false)?;
    let only = match filter {
        Value::Null => None,
        Value::String(text) if text.is_empty() => None,
        value => Some(network_script(shared, value)?.1),
    };
    let records = records(shared)?;
    let owned = owned_scripts(&records);
    // amount, confirmations of the newest payment, txids
    let mut got: HashMap<Script, (u64, u64, Vec<String>)> = HashMap::new();
    let chain = shared.chain.lock().unwrap();
    let tip = chain.height();
    let mut note = |script: &Script, value: u64, confirmations: u64, txid: &Hash| {
        let row = got
            .entry(script.clone())
            .or_insert((0, u64::MAX, Vec::new()));
        row.0 = row.0.saturating_add(value);
        row.1 = row.1.min(confirmations);
        let txid = hex::encode(txid.0);
        if row.2.last() != Some(&txid) {
            row.2.push(txid);
        }
    };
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
            let txid = tx.txid();
            for output in tx.outputs.iter().filter(|o| owned.contains_key(&o.script)) {
                note(&output.script, output.value, confirmations, &txid);
            }
        }
    }
    if minconf == 0 {
        let pool = shared.mempool.lock().unwrap();
        for tx in pool.iter() {
            let txid = tx.txid();
            for output in tx.outputs.iter().filter(|o| owned.contains_key(&o.script)) {
                note(&output.script, output.value, 0, &txid);
            }
        }
    }
    let mut rows: BTreeMap<String, Value> = BTreeMap::new();
    for (script, record) in &owned {
        if only.as_ref().is_some_and(|wanted| wanted != script) {
            continue;
        }
        let entry = got.get(script);
        if entry.is_none() && !include_empty {
            continue;
        }
        let (amount, confirmations, txids) = entry.cloned().unwrap_or((0, 0, Vec::new()));
        rows.insert(
            record.address.clone(),
            json!({
                "address": record.address,
                "amount": coins(amount),
                "amount_feathers": amount,
                "confirmations": if confirmations == u64::MAX { 0 } else { confirmations },
                "label": record.label,
                "txids": txids,
            }),
        );
    }
    Ok(json!(rows.into_values().collect::<Vec<_>>()))
}

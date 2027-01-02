//! JSON-RPC 2.0 on 127.0.0.1. Every call needs HTTP Basic auth: the cookie
//! user `__cookie__`, or the optional configured user `canary`.
//! The methods an indexer will want later are included here. The indexer
//! itself is a separate project and is not built.

use crate::Shared;
use canary_consensus::{Block, OutPoint, Tx};
use canary_primitives::{format_canary, format_feathers, SchemeId, TICKER};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub fn serve(shared: Arc<Shared>, port: u16) -> Result<SocketAddr, String> {
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let active = Arc::new(AtomicUsize::new(0));
    std::thread::spawn(move || {
        while !shared.stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let Some(guard) = crate::http_limit::try_acquire(&active) else {
                        drop(stream);
                        continue;
                    };
                    let shared = shared.clone();
                    std::thread::spawn(move || {
                        let _guard = guard;
                        let _ = handle_conn(shared, stream);
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });
    Ok(addr)
}

pub fn request(
    addr: SocketAddr,
    user: &str,
    pass: &str,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let mut stream = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(180))).ok();
    let auth = base64_encode(format!("{user}:{pass}").as_bytes());
    let req = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nAuthorization: Basic {auth}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut buf = String::new();
    stream.read_to_string(&mut buf).map_err(|e| e.to_string())?;
    let json_at = buf.find('{').ok_or("no json in rpc response")?;
    serde_json::from_str(&buf[json_at..]).map_err(|e| e.to_string())
}

/// Largest request body. A full block is at most 4,000,000 bytes, which is
/// 8,000,000 hex characters in `submitblock`, plus the JSON around it.
const MAX_BODY: usize = 9 * 1024 * 1024;
const MAX_HEAD: usize = 16 * 1024;

/// Reads the head, then the body up to `Content-Length`. A request without
/// that header is whatever arrived with the head. The body of a caller
/// without valid credentials is not read.
fn read_request(shared: &Shared, stream: &mut TcpStream) -> Result<(String, String), String> {
    let mut buf = Vec::with_capacity(64 * 1024);
    let mut chunk = vec![0u8; 64 * 1024];
    let split = loop {
        let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            break None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break Some(at);
        }
        if buf.len() > MAX_HEAD {
            return Err("request head too large".into());
        }
    };
    let Some(at) = split else {
        return Ok((String::new(), String::new()));
    };
    let head = String::from_utf8_lossy(&buf[..at]).to_string();
    if !head.starts_with("OPTIONS") && !authorized(shared, &head) {
        return Ok((head, String::new()));
    }
    let mut body = buf.split_off(at + 4);
    let length = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().ok())
            .flatten()
    });
    if let Some(length) = length {
        if length > MAX_BODY {
            return Err("request body too large".into());
        }
        while body.len() < length {
            let n = stream.read(&mut chunk).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(length);
    }
    Ok((head, String::from_utf8_lossy(&body).to_string()))
}

fn handle_conn(shared: Arc<Shared>, mut stream: TcpStream) -> Result<(), String> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let (head, body) = read_request(&shared, &mut stream)?;
    let (head, body) = (head.as_str(), body.as_str());
    if head.starts_with("OPTIONS") {
        let resp = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Headers: content-type, authorization\r\nAccess-Control-Allow-Methods: POST, OPTIONS\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        stream.write_all(resp.as_bytes()).ok();
        return Ok(());
    }
    if !authorized(&shared, head) {
        let payload =
            json!({"jsonrpc":"2.0","id":null,"error":{"code":401,"message":"unauthorized"}})
                .to_string();
        let resp = format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nWWW-Authenticate: Basic realm=\"canary\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        stream.write_all(resp.as_bytes()).ok();
        return Ok(());
    }
    let value = if body.is_empty() {
        json!({"jsonrpc":"2.0","id":null,"error":{"code":crate::rpc_btc::RPC_PARSE_ERROR,"message":"empty body"}})
    } else {
        match serde_json::from_str::<Value>(body) {
            Ok(Value::Array(batch)) => dispatch_batch(&shared, &batch),
            Ok(req) => dispatch(&shared, &req),
            Err(err) => {
                json!({"jsonrpc":"2.0","id":null,"error":{"code":crate::rpc_btc::RPC_PARSE_ERROR,"message":err.to_string()}})
            }
        }
    };
    let payload = value.to_string();
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    stream.write_all(resp.as_bytes()).ok();
    Ok(())
}

/// Most requests one batch may carry.
const MAX_BATCH: usize = 1000;

/// An RPC failure with a Bitcoin Core error code.
#[derive(Debug)]
pub(crate) struct RpcError {
    pub code: i64,
    pub message: String,
}

impl RpcError {
    pub(crate) fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Plain error text keeps its message. The code follows Bitcoin Core for
/// the messages that have a Bitcoin equivalent, and is -1 otherwise.
impl From<String> for RpcError {
    fn from(message: String) -> Self {
        use crate::rpc_btc::*;
        let code = if message.starts_with("unknown method") {
            RPC_METHOD_NOT_FOUND
        } else if message == "unknown block" || message == "unknown transaction" {
            RPC_INVALID_ADDRESS_OR_KEY
        } else if message == "no wallet" {
            RPC_WALLET_NOT_FOUND
        } else if message == "wallet is locked" {
            crate::rpc_wallet::RPC_WALLET_UNLOCK_NEEDED
        } else {
            RPC_MISC_ERROR
        };
        Self { code, message }
    }
}

impl From<&str> for RpcError {
    fn from(message: &str) -> Self {
        message.to_string().into()
    }
}

/// A JSON array body: each request answered in order, as Bitcoin Core does.
fn dispatch_batch(shared: &Shared, batch: &[Value]) -> Value {
    use crate::rpc_btc::RPC_INVALID_REQUEST;
    if batch.is_empty() || batch.len() > MAX_BATCH {
        return json!({"jsonrpc":"2.0","id":null,"error":{
            "code": RPC_INVALID_REQUEST,
            "message": format!("a batch must hold 1 to {MAX_BATCH} requests"),
        }});
    }
    Value::Array(batch.iter().map(|req| dispatch(shared, req)).collect())
}

/// One request. A request that says `"jsonrpc": "2.0"` gets a JSON-RPC 2.0
/// reply, exactly as before. Any other request gets Bitcoin Core's legacy
/// reply, which always carries both `result` and `error`.
fn dispatch(shared: &Shared, req: &Value) -> Value {
    use crate::rpc_btc::RPC_INVALID_REQUEST;
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let v2 = req.get("jsonrpc").and_then(|v| v.as_str()) == Some("2.0");
    let outcome = if !req.is_object() {
        Err(RpcError::new(
            RPC_INVALID_REQUEST,
            "request must be a JSON object",
        ))
    } else {
        match req.get("method") {
            Some(Value::String(method)) => {
                let params = req.get("params").cloned().unwrap_or(json!([]));
                call(shared, method, &params)
            }
            _ => Err(RpcError::new(
                RPC_INVALID_REQUEST,
                "method must be a string",
            )),
        }
    };
    match (outcome, v2) {
        (Ok(result), true) => json!({"jsonrpc":"2.0","id":id,"result":result}),
        (Err(err), true) => {
            json!({"jsonrpc":"2.0","id":id,"error":{"code":err.code,"message":err.message}})
        }
        (Ok(result), false) => json!({"result":result,"error":null,"id":id}),
        (Err(err), false) => {
            json!({"result":null,"error":{"code":err.code,"message":err.message},"id":id})
        }
    }
}

fn u32_arg(value: &Value, name: &str) -> Result<u32, String> {
    value
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| name.to_string())
}

fn call(shared: &Shared, method: &str, params: &Value) -> Result<Value, RpcError> {
    // A `walletpassphrase` timeout holds to the second, not to the next
    // auto-lock tick.
    shared.lock_if_deadline_due();
    if let Some(result) = crate::rpc_btc::call(shared, method, params) {
        return result;
    }
    if let Some(result) = crate::rpc_wallet::call(shared, method, params) {
        return result;
    }
    if let Some(result) = crate::rpc_spend::call(shared, method, params) {
        return result;
    }
    let p = |i: usize| params.get(i).cloned().unwrap_or(Value::Null);
    let text = |i: usize| -> Result<String, String> {
        params
            .get(i)
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| format!("param {i}"))
    };
    let opt = |i: usize| {
        params
            .get(i)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    match method {
        "getblockchaininfo" => {
            let chain = shared.chain.lock().unwrap();
            let status = chain.canary().status(chain.params());
            let upgrade = chain.params().difficulty_upgrade.map(|upgrade| {
                let anchor = chain.difficulty_upgrade_anchor();
                json!({
                    "activation_mtp_ms": upgrade.activation_mtp_ms,
                    "median_time_past_ms": chain.tip_median_time_past(),
                    "active": anchor.is_some(),
                    "anchor_height": anchor,
                })
            });
            let retune = chain.params().asert_retune.map(|retune| {
                let anchor = chain.asert_retune_anchor();
                json!({
                    "activation_mtp_ms": retune.activation_mtp_ms,
                    "half_life_ms": retune.half_life_ms,
                    "active": anchor.is_some(),
                    "anchor_height": anchor,
                })
            });
            let height = chain.height();
            let (progress, ibd) = crate::rpc_btc::sync_progress(shared, height);
            let peer_height = shared.best_peer_height.load(Ordering::Relaxed);
            Ok(json!({
                "chain": bitcoin_chain_name(chain.params().name),
                "headers": peer_height.max(height),
                "difficulty": crate::rpc_btc::tip_difficulty(&chain),
                "time": chain.tip_time(),
                "mediantime": chain.tip_median_time_past(),
                "verificationprogress": progress,
                "initialblockdownload": ibd,
                "chainwork": chain.tip_work().to_str_radix(16),
                "pruned": false,
                "warnings": Vec::<String>::new(),
                "network": chain.params().name,
                "ticker": TICKER,
                "blocks": chain.height(),
                "bestblockhash": hex::encode(chain.tip().0),
                "genesis": hex::encode(chain.genesis().0),
                "canary": format!("{status:?}").to_lowercase(),
                "relay_fee": format_feathers(chain.params().relay_fee_feathers_per_byte),
                "save_error": shared.save_error.lock().unwrap().clone(),
                "difficulty_upgrade": upgrade,
                "asert_retune": retune,
                "tokens_active": chain.tokens_active(),
                "tokens_activation_mtp_ms": chain.params().tokens_activation_mtp_ms,
                "contracts_active": chain.contracts_active(),
                "contracts_activation_mtp_ms": chain.params().contracts_activation_mtp_ms,
                "ladder_active": chain.ladder_active(),
                "ladder_activation_mtp_ms": chain.params().ladder_activation_mtp_ms,
            }))
        }
        "getbestblockhash" => Ok(json!(hex::encode(shared.chain.lock().unwrap().tip().0))),
        "getblockcount" => Ok(json!(shared.chain.lock().unwrap().height())),
        "getblockhash" => {
            let height = p(0)
                .as_u64()
                .ok_or_else(|| RpcError::new(crate::rpc_btc::RPC_INVALID_PARAMETER, "height"))?;
            let chain = shared.chain.lock().unwrap();
            let hash = chain.canon_hashes().get(height as usize).ok_or_else(|| {
                RpcError::new(
                    crate::rpc_btc::RPC_INVALID_PARAMETER,
                    "Block height out of range",
                )
            })?;
            Ok(json!(hex::encode(hash.0)))
        }
        "getblockheader" | "getblock" => {
            let hash = parse_hash(p(0).as_str().unwrap_or(""))?;
            let chain = shared.chain.lock().unwrap();
            let block = chain.block(&hash).ok_or("unknown block")?;
            // `false` or `0` as the second parameter gives the encoded bytes as hex,
            // like bitcoind: the whole block for getblock, the header for getblockheader.
            let raw = matches!(p(1), Value::Bool(false)) || p(1).as_u64() == Some(0);
            if raw {
                let bytes = if method == "getblock" {
                    block.encode()
                } else {
                    block.encode_header()
                };
                return Ok(json!(hex::encode(bytes)));
            }
            let mut value = header_json(block, chain.height_of_hash(&hash));
            crate::rpc_btc::add_bitcoin_header_fields(&mut value, &chain, block);
            if method == "getblock" {
                value["size"] = json!(block.encode().len());
                // Verbosity 2 or more decodes every transaction, as in bitcoind.
                let decoded = p(1).as_u64().is_some_and(|level| level >= 2);
                value["tx"] = if decoded {
                    json!(block
                        .txs
                        .iter()
                        .map(|tx| crate::rpc_btc::tx_json(&chain, None, shared.params.hrp, tx))
                        .collect::<Vec<_>>())
                } else {
                    json!(block
                        .txs
                        .iter()
                        .map(|tx| hex::encode(tx.txid().0))
                        .collect::<Vec<_>>())
                };
            }
            Ok(value)
        }
        "getrawtransaction" => {
            // No flag keeps the original {hex, blockhash} reply. `false` or 0
            // gives bitcoind's plain hex; `true` or 1 its decoded JSON.
            let flag = p(1);
            let verbose = match &flag {
                Value::Null => None,
                Value::Bool(on) => Some(*on),
                Value::Number(n) => Some(n.as_u64().unwrap_or(0) > 0),
                _ => {
                    return Err(RpcError::new(
                        crate::rpc_btc::RPC_TYPE_ERROR,
                        "verbose must be a boolean or a number",
                    ))
                }
            };
            let base = raw_tx(shared, &p(0))?;
            match verbose {
                None => Ok(base),
                Some(false) => Ok(base["hex"].clone()),
                Some(true) => verbose_raw_tx(shared, &base),
            }
        }
        "gettxout" => {
            let txid = parse_hash(p(0).as_str().unwrap_or(""))?;
            let vout = p(1)
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or("vout")?;
            let chain = shared.chain.lock().unwrap();
            let op = canary_consensus::OutPoint { txid, vout };
            match chain.utxo(&op) {
                Some(entry) => Ok(json!({
                    "value_feathers": entry.value,
                    "value": format_canary(entry.value),
                    "height": entry.height,
                    "coinbase": entry.coinbase,
                })),
                None => Ok(Value::Null),
            }
        }
        "getrawmempool" if p(0).as_bool() == Some(true) => {
            let chain = shared.chain.lock().unwrap();
            let pool = shared.mempool.lock().unwrap();
            Ok(crate::rpc_btc::mempool_verbose(&chain, &pool))
        }
        "getrawmempool" => {
            let ids: Vec<String> = shared
                .mempool
                .lock()
                .unwrap()
                .iter()
                .map(|tx| hex::encode(tx.txid().0))
                .collect();
            Ok(json!(ids))
        }
        "getmempoolinfo" => {
            let chain = shared.chain.lock().unwrap();
            let pool = shared.mempool.lock().unwrap();
            let total_fee: u64 = pool.iter().filter_map(|tx| pool.fee(&chain, tx).ok()).sum();
            let rate = shared.params.relay_fee_feathers_per_byte;
            Ok(json!({
                "loaded": true,
                "size": pool.len(),
                "bytes": pool.bytes(),
                "usage": pool.bytes(),
                "total_fee": crate::rpc_btc::coins(total_fee),
                "total_fee_feathers": total_fee,
                "maxmempool": 8_000_000,
                "mempoolminfee": crate::rpc_btc::per_kb(rate),
                "minrelaytxfee": crate::rpc_btc::per_kb(rate),
                "fee_rate": format_feathers(rate),
            }))
        }
        "sendrawtransaction" => {
            let tx = crate::rpc_btc::decode_tx_hex(p(0).as_str().unwrap_or(""))?;
            let id = shared
                .accept_tx(tx, true)
                .map_err(|err| RpcError::new(crate::rpc_btc::RPC_VERIFY_REJECTED, err))?;
            Ok(json!(hex::encode(id.0)))
        }
        "getcanarystatus" => {
            let chain = shared.chain.lock().unwrap();
            let state = chain.canary();
            Ok(json!({
                "status": format!("{:?}", state.status(chain.params())).to_lowercase(),
                "max_solved_dimension": state.max_solved,
                "active_scheme": state.active.to_string(),
                "migration_deadline": state.migration_deadline,
                "disabled": state.disabled,
                "tripped": state.tripped,
                "honeypot_tripped": state.tripped[state.active as u8 as usize],
                "next_scheme": state.active.next().map(|scheme| scheme.to_string()),
            }))
        }
        "walletstatus" => {
            let (has_wallet, unlocked) = shared.wallet_status();
            let watch_only = shared
                .wallet
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|wallet| wallet.is_watch_only());
            Ok(json!({
                "has_wallet": has_wallet,
                "unlocked": unlocked,
                "watch_only": watch_only,
                "autolock_seconds": shared.autolock_secs.load(Ordering::Relaxed),
            }))
        }
        "lock" => {
            shared.lock_wallet();
            Ok(json!(true))
        }
        "walletactivity" => {
            shared.touch();
            Ok(json!(true))
        }
        "draftwallet" => Ok(json!({
            "mnemonic": shared.draft_wallet()?,
            "warning": "shown once; the node does not log it"
        })),
        "sealwallet" => {
            let password = text(0)?;
            let passphrase = opt(1);
            shared.seal_wallet(&password, &passphrase)?;
            Ok(json!(true))
        }
        "canceldraft" => {
            shared.cancel_draft();
            Ok(json!(true))
        }
        "createwallet" => {
            let password = text(0)?;
            let passphrase = opt(1);
            let phrase = shared.create_wallet_with(&password, &passphrase)?;
            Ok(json!({"mnemonic": phrase, "warning": "shown once; the node does not log it"}))
        }
        "restore" | "restorewallet" => {
            let phrase = text(0)?;
            let password = text(1)?;
            let passphrase = opt(2);
            if shared.wallet_path.exists() {
                return Err("a wallet already exists in this datadir".into());
            }
            let mut wallet = canary_wallet::Wallet::restore_with_passphrase(
                &phrase,
                &password,
                shared.kdf(),
                &passphrase,
            )
            .map_err(|e| e.to_string())?;
            wallet.set_hrp(&shared.params.hrp);
            let (seen, height) = shared.snapshot_outputs();
            wallet.rescan_scripts(&seen).map_err(|e| e.to_string())?;
            wallet.set_scanned_height(height);
            canary_wallet::Wallet::save(&wallet, &shared.wallet_path).map_err(|e| e.to_string())?;
            *shared.wallet.lock().unwrap() = Some(wallet);
            shared.touch();
            Ok(json!(true))
        }
        "rescan" => {
            let (seen, height) = shared.snapshot_outputs();
            let mut slot = shared.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("no wallet")?;
            let added = wallet.rescan_scripts(&seen).map_err(|e| e.to_string())?;
            wallet.set_scanned_height(height);
            wallet
                .save(&shared.wallet_path)
                .map_err(|e| e.to_string())?;
            drop(slot);
            shared.touch();
            Ok(json!({"added": added}))
        }
        "unlock" => {
            let password = text(0)?;
            let passphrase = opt(1);
            shared.unlock_wallet(&password, &passphrase)?;
            Ok(json!(true))
        }
        "migrate" => {
            let early = p(0).as_bool().unwrap_or(false);
            let report = shared.migrate(early)?;
            Ok(json!({
                "txid": report.txid,
                "address": report.address,
                "txids": report.txids,
                "moved_feathers": report.moved_feathers,
                "left_feathers": report.left_feathers,
                "left": report.left,
                "complete": report.complete,
                "note": report.note,
            }))
        }
        "getreceivingaddress" => {
            let scheme = shared.chain.lock().unwrap().healthy_scheme();
            let mut slot = shared.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("no wallet")?;
            if let Some(address) = wallet.receive_address() {
                return Ok(json!(address));
            }
            let address = wallet.new_address(scheme).map_err(|e| e.to_string())?;
            wallet
                .save(&shared.wallet_path)
                .map_err(|e| e.to_string())?;
            drop(slot);
            shared.touch();
            Ok(json!(address))
        }
        "getnewaddress" => {
            let scheme = if p(0).is_null() {
                shared.chain.lock().unwrap().healthy_scheme()
            } else {
                parse_scheme(&text(0).unwrap_or_else(|_| "falcon-512".to_string()))?
            };
            let mut slot = shared.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("no wallet")?;
            let address = wallet.new_address(scheme).map_err(|e| e.to_string())?;
            wallet
                .save(&shared.wallet_path)
                .map_err(|e| e.to_string())?;
            drop(slot);
            shared.touch();
            Ok(json!(address))
        }
        "listaddresses" => Ok(list_addresses(shared)?),
        "setaddresslabel" => {
            let address = text(0)?;
            let label = opt(1);
            let mut slot = shared.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("no wallet")?;
            wallet
                .set_label(&address, &label)
                .map_err(|e| e.to_string())?;
            wallet
                .save(&shared.wallet_path)
                .map_err(|e| e.to_string())?;
            drop(slot);
            shared.touch();
            Ok(json!(true))
        }
        "getminingpayout" => {
            let slot = shared.wallet.lock().unwrap();
            if let Some(wallet) = slot.as_ref() {
                if let Some(address) = wallet.mining_payout() {
                    return Ok(json!(address));
                }
            }
            Ok(Value::Null)
        }
        "setminingpayout" => {
            let address = text(0)?;
            {
                let mut slot = shared.wallet.lock().unwrap();
                let wallet = slot.as_mut().ok_or("no wallet")?;
                wallet
                    .set_mining_payout(&address)
                    .map_err(|e| e.to_string())?;
                wallet
                    .save(&shared.wallet_path)
                    .map_err(|e| e.to_string())?;
            }
            shared.set_payout_address(&address)?;
            shared.touch();
            Ok(json!(address))
        }
        "getbalance" => Ok(get_balance(shared)?),
        "sendtoaddress" => {
            let address = text(0)?;
            let amount = text(1)?;
            let scheme = opt(2);
            let scheme = if scheme.trim().is_empty() {
                None
            } else {
                Some(scheme)
            };
            Ok(json!(shared.send_scheme(
                &address,
                &amount,
                scheme.as_deref()
            )?))
        }
        "listtransactions" => Ok(list_transactions(shared)?),
        "setmining" => {
            let on = p(0).as_bool().ok_or("bool")?;
            shared.set_mining(on)?;
            Ok(json!(on))
        }
        "setminerconfig" => {
            let threads = p(0).as_u64().unwrap_or(0) as usize;
            let eco = p(1).as_bool().unwrap_or(false);
            Ok(json!(shared.set_miner_config(threads, eco)))
        }
        "previewsend" => {
            let amount = text(0)?;
            let scheme = opt(1);
            Ok(preview_send(
                shared,
                &amount,
                if scheme.trim().is_empty() {
                    None
                } else {
                    Some(scheme.as_str())
                },
            )?)
        }
        "setpausewithoutpeers" => {
            let on = p(0).as_bool().ok_or("bool")?;
            shared.set_pause_without_peers(on);
            Ok(json!(on))
        }
        "setautolock" => {
            let seconds = p(0).as_u64().ok_or("seconds")?;
            Ok(json!(shared.set_autolock(seconds)))
        }
        "verifyphrase" => {
            let phrase = text(0)?;
            let passphrase = opt(1);
            let slot = shared.wallet.lock().unwrap();
            let wallet = slot.as_ref().ok_or("no wallet")?;
            let ok = wallet
                .verify_phrase(&phrase, &passphrase)
                .map_err(|e| e.to_string())?;
            drop(slot);
            shared.touch();
            Ok(json!(ok))
        }
        "getmininginfo" => Ok(mining_info(shared)?),
        "validateaddress" => {
            let address = text(0)?;
            let address = address.trim();
            let checked = canary_crypto::address_hrp(address)
                .map_err(|e| e.to_string())
                .and_then(|hrp| {
                    canary_wallet::script_from_address(address)
                        .map(|_| hrp)
                        .map_err(|e| e.to_string())
                });
            Ok(match checked {
                Ok(hrp) if hrp == shared.params.hrp => {
                    let mut value = json!({"isvalid": true, "address": address});
                    if let Ok(script) = canary_wallet::script_from_address(address) {
                        value["scriptPubKey"] = json!(hex::encode(script.encode()));
                        value["isscript"] = json!(false);
                    }
                    value
                }
                Ok(hrp) => json!({
                    "isvalid": false,
                    "address": address,
                    "error": format!("address is for another network ({hrp})"),
                }),
                Err(err) => json!({"isvalid": false, "address": address, "error": err}),
            })
        }
        "getblocktemplate" => {
            let block = shared.pool_template(&opt(0))?;
            let h = &block.header;
            let height = shared
                .chain
                .lock()
                .unwrap()
                .height_of_hash(&h.prev)
                .map(|parent| parent.saturating_add(1));
            Ok(json!({
                "height": height,
                "previousblockhash": hex::encode(h.prev.0),
                "time": h.time,
                "dimension": h.dimension,
                "f_millis": h.f_millis,
                "lottery_target": hex::encode(h.lottery_target.0),
                "coinbase_value": block.txs[0].outputs[0].value,
                "tx_count": h.tx_count,
                "transactions": block
                    .txs
                    .iter()
                    .skip(1)
                    .map(|tx| hex::encode(tx.txid().0))
                    .collect::<Vec<_>>(),
                "block": hex::encode(block.encode()),
                "reduction_bound": shared.chain.lock().unwrap().reduction_bound(),
            }))
        }
        "submitblock" => {
            let bytes = hex::decode(p(0).as_str().unwrap_or("").trim())
                .map_err(|e| format!("block hex: {e}"))?;
            let block = Block::decode(&bytes).map_err(|e| format!("block decode: {e}"))?;
            let hash = block.hash();
            let result = shared
                .accept_block(block)
                .map_err(|e| format!("rejected: {e}"))?;
            let chain = shared.chain.lock().unwrap();
            Ok(json!({
                "result": format!("{result:?}").to_lowercase(),
                "hash": hex::encode(hash.0),
                "height": chain.height_of_hash(&hash),
                "tip": hex::encode(chain.tip().0),
            }))
        }
        "getpeerinfo" => Ok(json!(shared.peers.lock().unwrap().clone())),
        "addnode" => {
            let seed = text(0)?;
            let seed = seed.trim();
            if seed.is_empty() || seed.starts_with('#') {
                return Err("empty seed".into());
            }
            if seed.contains('\n') || seed.contains('\r') {
                return Err("seed must be one line".into());
            }
            let resolved = crate::resolve_seed(seed, shared.params.p2p_port)
                .ok_or_else(|| format!("seed not resolved: {seed}"))?;
            let cmd = shared
                .cmd
                .lock()
                .unwrap()
                .clone()
                .ok_or("network is not up")?;
            cmd.send(crate::Cmd::Dial(resolved.clone()))
                .map_err(|_| "network is not up".to_string())?;
            let path = shared
                .wallet_path
                .parent()
                .unwrap_or(std::path::Path::new("."))
                .join("seeds.txt");
            let saved = crate::append_seed_line(&path, seed)?;
            Ok(json!({"dial": resolved, "saved": saved}))
        }
        "getnetworkinfo" => {
            let dir = shared
                .wallet_path
                .parent()
                .unwrap_or(std::path::Path::new("."));
            let path = dir.join("seeds.txt");
            let peers = shared.peers.lock().unwrap().len();
            let height = shared.chain.lock().unwrap().height();
            let peer_height = shared.best_peer_height.load(Ordering::Relaxed);
            Ok(json!({
                "version": node_version_number(),
                "subversion": format!("/Canary:{}/", env!("CARGO_PKG_VERSION")),
                "connections": peers,
                "networkactive": shared.cmd.lock().unwrap().is_some(),
                "relayfee": crate::rpc_btc::per_kb(shared.params.relay_fee_feathers_per_byte),
                "warnings": Vec::<String>::new(),
                "network": shared.params.name,
                "peers": peers,
                "banned": shared.net_banned(),
                "listen": shared.listen.lock().unwrap().clone(),
                "height": height,
                "peer_height": peer_height,
                "sync": sync_copy(peers, height, peer_height),
                "seeds": crate::read_seed_file(&path).unwrap_or_default(),
                "remembered": crate::read_seed_file(&dir.join("peers.txt")).unwrap_or_default(),
            }))
        }
        "listtokens" => Ok(list_tokens(shared)),
        "gettoken" => {
            let id = parse_hash(&text(0)?)?;
            token_json(shared, &id).ok_or_else(|| "unknown token".into())
        }
        "issuetoken" => {
            let name = text(0)?;
            let ticker = text(1)?;
            let supply = parse_token_amount(&p(2)).ok_or("supply")?;
            Ok(json!(shared.issue_token(&name, &ticker, supply)?))
        }
        "sendtoken" => {
            let id = text(0)?;
            let address = text(1)?;
            let amount = parse_token_amount(&p(2)).ok_or("amount")?;
            Ok(json!(shared.send_token(&id, &address, amount)?))
        }
        "burntoken" => {
            let id = text(0)?;
            let amount = parse_token_amount(&p(1)).ok_or("amount")?;
            Ok(json!(shared.burn_token(&id, amount)?))
        }
        "listcontracts" => shared.list_contracts().map_err(Into::into),
        "createescrow" => {
            let buyer = text(0)?;
            let seller = text(1)?;
            let arbiter = text(2)?;
            let amount = parse_token_amount(&p(3)).ok_or("amount")?;
            let timeout_blocks = u32_arg(&p(4), "timeout blocks")?;
            let claim_blocks = u32_arg(&p(5), "claim blocks")?;
            let token = optional_token(&p(6), &p(7))?;
            Ok(json!(shared.create_escrow(
                &buyer,
                &seller,
                &arbiter,
                amount,
                timeout_blocks,
                claim_blocks,
                token
            )?))
        }
        "createmulti" => {
            let threshold = p(0).as_u64().ok_or("threshold")? as u8;
            let signers = p(1)
                .as_array()
                .ok_or("signers")?
                .iter()
                .map(|item| item.as_str().unwrap_or("").to_string())
                .collect();
            let amount = parse_token_amount(&p(2)).ok_or("amount")?;
            let token = optional_token(&p(3), &p(4))?;
            Ok(json!(
                shared.create_multi(threshold, signers, amount, token)?
            ))
        }
        "createswap" => {
            let offer_id = text(0)?;
            let offer_amount = parse_token_amount(&p(1)).ok_or("offer amount")?;
            let want_id = text(2)?;
            let want_amount = parse_token_amount(&p(3)).ok_or("want amount")?;
            let expiry_blocks = u32_arg(&p(4), "expiry blocks")?;
            Ok(json!(shared.create_swap(
                Some(&offer_id),
                offer_amount,
                Some(&want_id),
                want_amount,
                expiry_blocks
            )?))
        }
        "spendescrow" => {
            let txid = text(0)?;
            let vout = u32_arg(&p(1), "vout")?;
            let action = text(2)?;
            Ok(json!(shared.spend_escrow(&txid, vout, &action)?))
        }
        "spendmulti" => {
            let txid = text(0)?;
            let vout = u32_arg(&p(1), "vout")?;
            let address = text(2)?;
            Ok(json!(shared.spend_multi(&txid, vout, &address)?))
        }
        "fillswap" => {
            let txid = text(0)?;
            let vout = u32_arg(&p(1), "vout")?;
            Ok(json!(shared.fill_swap(&txid, vout)?))
        }
        "cancelswap" => {
            let txid = text(0)?;
            let vout = u32_arg(&p(1), "vout")?;
            Ok(json!(shared.cancel_swap(&txid, vout)?))
        }
        "signcontract" => {
            let raw = text(0)?;
            Ok(json!(shared.sign_contract(&raw)?))
        }
        "exportwatch" => Ok(json!(shared.export_watch()?)),
        "loadwatch" => {
            let text = text(0)?;
            shared.load_watch(&text)?;
            Ok(json!(true))
        }
        "preparerequest" => {
            let kind = text(0)?;
            let args = p(1);
            Ok(shared.prepare_request(&kind, &args)?)
        }
        "reviewrequest" => {
            let raw = text(0)?;
            let request = canary_wallet::request_from_json(&raw).map_err(|e| e.to_string())?;
            let review = canary_wallet::review_request(&request).map_err(|e| e.to_string())?;
            Ok(json!({
                "fingerprint": review.fingerprint,
                "fee_feathers": review.fee_feathers,
                "lines": review.lines,
            }))
        }
        "signoffline" => {
            let raw = text(0)?;
            let confirm = text(1)?;
            Ok(shared.sign_offline(&raw, &confirm)?)
        }
        "submitsigned" => {
            let raw = text(0)?;
            let signed = text(1)?;
            Ok(json!(shared.submit_signed(&raw, &signed)?))
        }
        _ => Err(format!("unknown method {method}").into()),
    }
}

fn list_tokens(shared: &Shared) -> Value {
    let chain = shared.chain.lock().unwrap();
    let mut rows: Vec<_> = chain.tokens().values().cloned().collect();
    rows.sort_by(|a, b| b.issue_height.cmp(&a.issue_height).then(a.id.cmp(&b.id)));
    rows.truncate(100);
    json!(rows
        .iter()
        .map(|record| token_record_json(&chain, record))
        .collect::<Vec<_>>())
}

fn token_json(shared: &Shared, id: &canary_primitives::Hash) -> Option<Value> {
    let chain = shared.chain.lock().unwrap();
    let record = chain.token(id)?;
    Some(token_record_json(&chain, record))
}

fn token_record_json(
    chain: &canary_consensus::Chain,
    record: &canary_consensus::TokenRecord,
) -> Value {
    let creator =
        canary_consensus::script_address(chain.params().hrp, &record.creator).unwrap_or_default();
    json!({
        "id": hex::encode(record.id.0),
        "name": record.name,
        "ticker": record.ticker,
        "supply": record.supply,
        "burned": record.burned,
        "circulating": record.circulating(),
        "creator": creator,
        "creator_holds": chain.token_balance(&record.creator, &record.id),
        "issue_txid": hex::encode(record.issue_txid.0),
        "issue_height": record.issue_height,
    })
}

fn raw_tx(shared: &Shared, id: &Value) -> Result<Value, String> {
    let txid = parse_hash(id.as_str().unwrap_or(""))?;
    let chain = shared.chain.lock().unwrap();
    if let Some(block_hash) = chain.tx_block(&txid) {
        let block = chain.block(&block_hash).ok_or("block")?;
        let tx = block.txs.iter().find(|tx| tx.txid() == txid).ok_or("tx")?;
        let pruned = tx.inputs.iter().any(|input| {
            !canary_consensus::is_coinbase(tx)
                && matches!(input.witness, canary_consensus::Witness::Empty)
        });
        return Ok(json!({
            "hex": hex::encode(tx.encode()),
            "blockhash": hex::encode(block_hash.0),
            "witness_pruned": pruned,
        }));
    }
    drop(chain);
    if let Some(tx) = shared.mempool.lock().unwrap().get(&txid) {
        return Ok(json!({"hex": hex::encode(tx.encode()), "mempool": true}));
    }
    Err("unknown transaction".into())
}

fn list_transactions(shared: &Shared) -> Result<Value, String> {
    use canary_primitives::Hash;
    use std::collections::HashMap;
    let slot = shared.wallet.lock().unwrap();
    let wallet = slot.as_ref().ok_or("no wallet")?;
    let scripts = wallet.scripts();
    let chain = shared.chain.lock().unwrap();
    let tip = chain.height();
    let ours = |script: &canary_consensus::Script| scripts.iter().any(|item| item == script);
    let mut owned: HashMap<(Hash, u32), u64> = HashMap::new();
    let mut rows = Vec::new();
    let mut consider = |tx: &Tx, height: u64, time: u64, mempool: bool| {
        let mut spent = 0u64;
        let mut got = 0u64;
        let mut our_inputs = !canary_consensus::is_coinbase(tx);
        let mut any_input = false;
        if !canary_consensus::is_coinbase(tx) {
            for input in &tx.inputs {
                any_input = true;
                if let Some(value) = owned.remove(&(input.prev.txid, input.prev.vout)) {
                    spent = spent.saturating_add(value);
                } else {
                    our_inputs = false;
                }
            }
        }
        let output_sum: u64 = tx.outputs.iter().map(|o| o.value).sum();
        let mut paid_out = 0u64;
        for (vout, output) in tx.outputs.iter().enumerate() {
            if ours(&output.script) {
                got = got.saturating_add(output.value);
                owned.insert((tx.txid(), vout as u32), output.value);
            } else {
                paid_out = paid_out.saturating_add(output.value);
            }
        }
        let category = if canary_consensus::is_coinbase(tx) {
            if got == 0 {
                return;
            }
            "mined"
        } else if any_input && our_inputs && spent > 0 {
            "sent"
        } else if got > 0 {
            "received"
        } else {
            return;
        };
        let to_self = category == "sent" && paid_out == 0;
        let feathers = match category {
            "sent" if paid_out > 0 => paid_out,
            "sent" => spent.saturating_sub(got),
            _ => got,
        };
        let fee = if category == "sent" && our_inputs {
            Some(spent.saturating_sub(output_sum))
        } else {
            None
        };
        let confirmations = if mempool {
            0
        } else {
            tip.saturating_sub(height).saturating_add(1)
        };
        rows.push(json!({
            "txid": hex::encode(tx.txid().0),
            "height": if mempool { Value::Null } else { json!(height) },
            "time": time,
            "feathers": feathers,
            "amount": format_canary(feathers),
            "fee_feathers": fee,
            "fee": fee.map(format_canary),
            "category": category,
            "to_self": to_self,
            "confirmations": confirmations,
            "mempool": mempool,
        }));
    };
    for hash in chain.canon_hashes().iter().skip(1) {
        let Some(block) = chain.block(hash) else {
            continue;
        };
        let height = chain.height_of_hash(hash).unwrap_or(0);
        for tx in &block.txs {
            consider(tx, height, block.header.time, false);
        }
    }
    let mut pooled: Vec<Tx> = shared.mempool.lock().unwrap().iter().cloned().collect();
    pooled.sort_by(|a, b| a.txid().cmp(&b.txid()));
    let mut ordered = Vec::new();
    let mut ready = std::collections::HashSet::new();
    while !pooled.is_empty() {
        let mut progress = false;
        let mut still = Vec::new();
        for tx in pooled {
            let ok = tx
                .inputs
                .iter()
                .all(|input| chain.utxo(&input.prev).is_some() || ready.contains(&input.prev.txid));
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
        pooled = still;
    }
    for tx in ordered {
        consider(&tx, 0, 0, true);
    }
    if rows.len() > 200 {
        rows = rows.split_off(rows.len() - 200);
    }
    rows.reverse();
    Ok(json!(rows))
}

fn preview_send(shared: &Shared, amount: &str, scheme: Option<&str>) -> Result<Value, String> {
    let feathers = if amount == "max" {
        u64::MAX
    } else {
        canary_primitives::parse_coin(amount).map_err(|_| "bad amount".to_string())?
    };
    let skip = shared.spend_skip();
    let slot = shared.wallet.lock().unwrap();
    let wallet = slot.as_ref().ok_or("no wallet")?;
    let chain = shared.chain.lock().unwrap();
    let only = match scheme {
        Some(name) => Some(parse_scheme(name)?),
        None => None,
    };
    let (pay, fee, change, bytes) = wallet
        .preview_scheme(&chain, feathers, &skip, only)
        .map_err(|e| e.to_string())?;
    Ok(json!({
        "amount": format_canary(pay),
        "amount_feathers": pay,
        "fee": format_canary(fee),
        "fee_feathers": fee,
        "change": format_canary(change),
        "change_feathers": change,
        "bytes": bytes,
    }))
}

fn get_balance(shared: &Shared) -> Result<Value, String> {
    let skip = shared.reserved();
    let slot = shared.wallet.lock().unwrap();
    let wallet = slot.as_ref().ok_or("no wallet")?;
    let scripts = wallet.scripts();
    let chain = shared.chain.lock().unwrap();
    let mut feathers = 0u64;
    for script in &scripts {
        for (op, entry) in chain.unspent(script) {
            if skip.contains(&op) {
                continue;
            }
            feathers = feathers.saturating_add(entry.value);
        }
    }
    let pool = shared.mempool.lock().unwrap();
    let spent: HashSet<OutPoint> = pool
        .iter()
        .flat_map(|tx| tx.inputs.iter().map(|input| input.prev.clone()))
        .collect();
    for tx in pool.iter() {
        let txid = tx.txid();
        for (vout, output) in tx.outputs.iter().enumerate() {
            let op = OutPoint {
                txid,
                vout: vout as u32,
            };
            if spent.contains(&op) {
                continue;
            }
            if scripts.iter().any(|script| script == &output.script) {
                feathers = feathers.saturating_add(output.value);
            }
        }
    }
    let mut schemes = Vec::new();
    for (scheme, value) in wallet.scheme_balances(&chain) {
        schemes.push(json!({
            "scheme": scheme.to_string(),
            "feathers": value,
            "amount": format_canary(value),
        }));
    }
    let tokens: Vec<Value> = wallet
        .token_balances(&chain)
        .into_iter()
        .map(|(record, amount)| {
            json!({
                "id": hex::encode(record.id.0),
                "name": record.name,
                "ticker": record.ticker,
                "amount": amount,
                "creator_holds": chain.token_balance(&record.creator, &record.id),
            })
        })
        .collect();
    Ok(json!({
        "feathers": feathers,
        "amount": format_canary(feathers),
        "schemes": schemes,
        "tokens": tokens,
        "tokens_active": chain.tokens_active(),
        "tokens_activation_mtp_ms": chain.params().tokens_activation_mtp_ms,
        "contracts_active": chain.contracts_active(),
        "contracts_activation_mtp_ms": chain.params().contracts_activation_mtp_ms,
    }))
}

fn list_addresses(shared: &Shared) -> Result<Value, String> {
    let slot = shared.wallet.lock().unwrap();
    let wallet = slot.as_ref().ok_or("no wallet")?;
    let chain = shared.chain.lock().unwrap();
    let payout = wallet.mining_payout();
    let mut rows = Vec::new();
    for record in wallet.address_records() {
        let (feathers, utxos) = wallet
            .address_balance(&chain, &record.address)
            .unwrap_or((0, 0));
        rows.push(json!({
            "address": record.address,
            "kind": record.kind,
            "scheme": record.scheme,
            "label": record.label,
            "index": record.index,
            "utxos": utxos,
            "feathers": feathers,
            "amount": format_canary(feathers),
            "payout": payout.as_deref() == Some(record.address.as_str()),
        }));
    }
    Ok(json!(rows))
}

fn mining_info(shared: &Shared) -> Result<Value, String> {
    let (chain_height, difficulty) = {
        let chain = shared.chain.lock().unwrap();
        (chain.height(), crate::rpc_btc::tip_difficulty(&chain))
    };
    let networkhashps = crate::rpc_btc::default_hashps(shared);
    let pooledtx = shared.mempool.lock().unwrap().len();
    let stats = shared.miner_stats.lock().unwrap();
    let per_sec = if stats.mining_ms == 0 {
        0.0
    } else {
        stats.tickets as f64 / (stats.mining_ms as f64 / 1000.0)
    };
    let eta = stats.last_interval_ms.map(|ms| ms / 1000);
    let peers = shared.peer_count_now();
    let requested = shared.mine_requested.load(Ordering::Relaxed);
    let pause = shared.pause_without_peers.load(Ordering::Relaxed);
    let paused = crate::mining_paused_without_peers(requested, pause, peers);
    let warning = if requested && peers == 0 {
        Some("Mining with 0 connected peers. Blocks found while disconnected may end up on an isolated fork.")
    } else {
        None
    };
    Ok(json!({
        "mining": requested,
        "hashing": shared.mining.load(Ordering::Relaxed) && !paused,
        "paused": paused,
        "pause_without_peers": pause,
        "peers": peers,
        "warning": warning,
        "height": shared.chain.lock().unwrap().height(),
        "threads": shared.threads.load(Ordering::Relaxed),
        "eco": shared.eco.load(Ordering::Relaxed),
        "attempts": stats.attempts,
        "tickets": stats.tickets,
        "blocks_found": stats.blocks,
        "tickets_per_second": per_sec,
        "last_interval_seconds": eta,
        "last_interval_ms": stats.last_interval_ms,
        "payout": shared.wallet.lock().unwrap().as_ref().and_then(|wallet| wallet.mining_payout()),
        "blocks": chain_height,
        "difficulty": difficulty,
        "networkhashps": networkhashps,
        "pooledtx": pooledtx,
        "chain": bitcoin_chain_name(shared.params.name),
        "warnings": Vec::<String>::new(),
    }))
}

/// Bitcoin Core's `chain` names: `main` and `test`; other networks keep
/// their Canary name.
fn bitcoin_chain_name(name: &str) -> &str {
    match name {
        "mainnet" => "main",
        "testnet" => "test",
        other => other,
    }
}

/// Version as one number, the way bitcoind reports it: 0.2.2 is 202.
fn node_version_number() -> u64 {
    let mut parts = env!("CARGO_PKG_VERSION")
        .split('.')
        .map(|part| part.parse::<u64>().unwrap_or(0));
    let major = parts.next().unwrap_or(0);
    let minor = parts.next().unwrap_or(0);
    let patch = parts.next().unwrap_or(0);
    major * 10_000 + minor * 100 + patch
}

/// Verbose `getrawtransaction`: bitcoind's decoded JSON plus `hex`, and the
/// block fields when the transaction is confirmed.
fn verbose_raw_tx(shared: &Shared, base: &Value) -> Result<Value, RpcError> {
    let tx = crate::rpc_btc::decode_tx_hex(base["hex"].as_str().unwrap_or(""))?;
    let chain = shared.chain.lock().unwrap();
    let pool = shared.mempool.lock().unwrap();
    let mut value = crate::rpc_btc::tx_json(&chain, Some(&pool), shared.params.hrp, &tx);
    value["hex"] = base["hex"].clone();
    if let Some(block_hash) = base["blockhash"].as_str() {
        value["blockhash"] = json!(block_hash);
        let hash = parse_hash(block_hash)?;
        if let (Some(height), Some(block)) = (chain.height_of_hash(&hash), chain.block(&hash)) {
            value["confirmations"] = json!(chain.height().saturating_sub(height) + 1);
            value["time"] = json!(block.header.time);
            value["blocktime"] = json!(block.header.time);
        }
    }
    for key in ["witness_pruned", "mempool"] {
        if !base[key].is_null() {
            value[key] = base[key].clone();
        }
    }
    Ok(value)
}

fn authorized(shared: &Shared, head: &str) -> bool {
    let Some(line) = head
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("authorization:"))
    else {
        return false;
    };
    let Some((_, value)) = line.split_once(':') else {
        return false;
    };
    let Some(token) = value.trim().strip_prefix("Basic ") else {
        return false;
    };
    let Some(bytes) = base64_decode(token) else {
        return false;
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return false;
    };
    let Some((user, pass)) = text.split_once(':') else {
        return false;
    };
    (user == "__cookie__" && secret_eq(pass, &shared.rpc_cookie))
        || shared.rpc_password.as_deref().is_some_and(|secret| {
            user == "canary" && secret_eq(pass, secret)
        })
}

/// Compare secrets without returning early on the first differing byte.
fn secret_eq(left: &str, right: &str) -> bool {
    let a = left.as_bytes();
    let b = right.as_bytes();
    let mut diff = a.len() ^ b.len();
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= (x ^ y) as usize;
    }
    diff == 0
}

pub(crate) fn base64_encode(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = text.trim().as_bytes();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().filter(|c| **c == b'=').count();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = if pad < 2 { val(chunk[2])? } else { 0 };
        let d = if pad < 1 { val(chunk[3])? } else { 0 };
        let n = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | d as u32;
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

fn header_json(block: &Block, height: Option<u64>) -> Value {
    let h = &block.header;
    json!({
        "hash": hex::encode(block.hash().0),
        "height": height,
        "previous": hex::encode(h.prev.0),
        "merkle": hex::encode(h.merkle.0),
        "time": h.time,
        "dimension": h.dimension,
        "f_millis": h.f_millis,
        "nonce": h.nonce,
        "tx_count": h.tx_count,
    })
}

fn sync_copy(peers: usize, height: u64, peer_height: u64) -> String {
    if peers == 0 {
        return format!("connecting to peers; local height {height}");
    }
    if peer_height == 0 {
        return format!("connected to {peers} peer(s); waiting for a reported peer height; local height {height}");
    }
    if peer_height > height {
        return format!(
            "syncing; local height {height}; peer height {peer_height}; {peers} peer(s)"
        );
    }
    format!("synced at height {height}; {peers} peer(s)")
}

/// Whole token units only. Rejects signs, spaces, leading zeros, and fractions.
fn optional_token(
    id: &Value,
    amount: &Value,
) -> Result<Option<(canary_primitives::Hash, u64)>, String> {
    let id_text = id.as_str().unwrap_or("").trim();
    if id_text.is_empty() || id_text == "CANARY" {
        return Ok(None);
    }
    let units = parse_token_amount(amount).ok_or("token amount")?;
    Ok(Some((parse_hash(id_text)?, units)))
}

fn parse_token_amount(value: &Value) -> Option<u64> {
    if let Some(n) = value.as_u64() {
        return Some(n);
    }
    let text = value.as_str()?;
    if text.is_empty()
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

fn parse_hash(text: &str) -> Result<canary_primitives::Hash, String> {
    let bytes = hex::decode(text).map_err(|e| e.to_string())?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "hash must be 32 bytes".to_string())?;
    Ok(canary_primitives::Hash(bytes))
}

#[cfg(test)]
mod tests {
    use super::u32_arg;
    use serde_json::json;

    #[test]
    fn an_output_index_past_u32_is_refused() {
        assert_eq!(u32_arg(&json!(7), "vout").unwrap(), 7);
        assert!(u32_arg(&json!(u64::from(u32::MAX) + 1), "vout").is_err());
    }
}

fn parse_scheme(name: &str) -> Result<SchemeId, String> {
    match name {
        "falcon-512" => Ok(SchemeId::Falcon512),
        "ml-dsa-65" => Ok(SchemeId::MlDsa65),
        "falcon-1024" => Ok(SchemeId::Falcon1024),
        "slh-dsa-shake-128s" => Ok(SchemeId::SlhDsaShake128s),
        _ => Err("unknown scheme".into()),
    }
}

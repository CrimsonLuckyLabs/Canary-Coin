//! JSON-RPC 2.0 on 127.0.0.1. Every call needs HTTP Basic auth: the cookie
//! user `__cookie__`, or the optional configured user `canary`.
//! The methods an indexer will want later are included here. The indexer
//! itself is a separate project and is not built.

use crate::Shared;
use canary_consensus::{Block, Tx};
use canary_primitives::{format_canary, format_feathers, SchemeId, TICKER};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

pub fn serve(shared: Arc<Shared>, port: u16) -> Result<SocketAddr, String> {
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        while !shared.stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let shared = shared.clone();
                    std::thread::spawn(move || {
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
        let resp = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: content-type, authorization\r\nAccess-Control-Allow-Methods: POST, OPTIONS\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        stream.write_all(resp.as_bytes()).ok();
        return Ok(());
    }
    if !authorized(&shared, head) {
        let payload =
            json!({"jsonrpc":"2.0","id":null,"error":{"code":401,"message":"unauthorized"}})
                .to_string();
        let resp = format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\nWWW-Authenticate: Basic realm=\"canary\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        stream.write_all(resp.as_bytes()).ok();
        return Ok(());
    }
    let value = if body.is_empty() {
        json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"empty body"}})
    } else {
        match serde_json::from_str::<Value>(body) {
            Ok(req) => dispatch(&shared, &req),
            Err(err) => {
                json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":err.to_string()}})
            }
        }
    };
    let payload = value.to_string();
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        payload.len(),
        payload
    );
    stream.write_all(resp.as_bytes()).ok();
    Ok(())
}

fn dispatch(shared: &Shared, req: &Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(json!([]));
    match call(shared, method, &params) {
        Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
        Err(err) => json!({"jsonrpc":"2.0","id":id,"error":{"code":-1,"message":err}}),
    }
}

fn call(shared: &Shared, method: &str, params: &Value) -> Result<Value, String> {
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
            Ok(json!({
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
            }))
        }
        "getbestblockhash" => Ok(json!(hex::encode(shared.chain.lock().unwrap().tip().0))),
        "getblockcount" => Ok(json!(shared.chain.lock().unwrap().height())),
        "getblockhash" => {
            let height = p(0).as_u64().ok_or("height")?;
            let chain = shared.chain.lock().unwrap();
            let hash = chain.canon_hashes().get(height as usize).ok_or("height")?;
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
            if method == "getblock" {
                value["tx"] = json!(block
                    .txs
                    .iter()
                    .map(|tx| hex::encode(tx.txid().0))
                    .collect::<Vec<_>>());
            }
            Ok(value)
        }
        "getrawtransaction" => raw_tx(shared, &p(0)),
        "gettxout" => {
            let txid = parse_hash(p(0).as_str().unwrap_or(""))?;
            let vout = p(1).as_u64().ok_or("vout")? as u32;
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
        "getmempoolinfo" => Ok(json!({
            "size": shared.mempool.lock().unwrap().len(),
            "fee_rate": format_feathers(shared.params.relay_fee_feathers_per_byte),
        })),
        "sendrawtransaction" => {
            let bytes = hex::decode(p(0).as_str().unwrap_or("")).map_err(|e| e.to_string())?;
            let tx = Tx::decode(&bytes).map_err(|e| e.to_string())?;
            let id = shared.accept_tx(tx, true)?;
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
            Ok(json!({
                "has_wallet": has_wallet,
                "unlocked": unlocked,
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
            let (txid, address) = shared.migrate()?;
            Ok(json!({"txid": txid, "address": address}))
        }
        "getreceivingaddress" => {
            let mut slot = shared.wallet.lock().unwrap();
            let wallet = slot.as_mut().ok_or("no wallet")?;
            if let Some(address) = wallet.receive_address() {
                return Ok(json!(address));
            }
            let address = wallet
                .new_address(SchemeId::Falcon512)
                .map_err(|e| e.to_string())?;
            wallet
                .save(&shared.wallet_path)
                .map_err(|e| e.to_string())?;
            drop(slot);
            shared.touch();
            Ok(json!(address))
        }
        "getnewaddress" => {
            let scheme = if p(0).is_null() {
                "falcon-512".to_string()
            } else {
                text(0).unwrap_or_else(|_| "falcon-512".to_string())
            };
            let scheme = parse_scheme(&scheme)?;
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
        "listaddresses" => list_addresses(shared),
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
        "getbalance" => get_balance(shared),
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
        "listtransactions" => list_transactions(shared),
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
            preview_send(
                shared,
                &amount,
                if scheme.trim().is_empty() {
                    None
                } else {
                    Some(scheme.as_str())
                },
            )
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
        "getmininginfo" => mining_info(shared),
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
                Ok(hrp) if hrp == shared.params.hrp => json!({"isvalid": true, "address": address}),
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
        _ => Err(format!("unknown method {method}")),
    }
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
    for tx in shared.mempool.lock().unwrap().iter() {
        consider(tx, 0, 0, true);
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
    let skip = shared.reserved();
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
    for tx in pool.iter() {
        for output in &tx.outputs {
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
    Ok(json!({
        "feathers": feathers,
        "amount": format_canary(feathers),
        "schemes": schemes,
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
    }))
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
    (user == "__cookie__" && pass == shared.rpc_cookie)
        || shared
            .rpc_password
            .as_deref()
            .is_some_and(|secret| user == "canary" && pass == secret)
}

fn base64_encode(bytes: &[u8]) -> String {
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

fn parse_hash(text: &str) -> Result<canary_primitives::Hash, String> {
    let bytes = hex::decode(text).map_err(|e| e.to_string())?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "hash must be 32 bytes".to_string())?;
    Ok(canary_primitives::Hash(bytes))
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

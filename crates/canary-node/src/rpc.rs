//! JSON-RPC 2.0 on 127.0.0.1. There is no authentication.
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

pub fn request(addr: SocketAddr, method: &str, params: Value) -> Result<Value, String> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let mut stream = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(180))).ok();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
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

fn handle_conn(shared: Arc<Shared>, mut stream: TcpStream) -> Result<(), String> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut buf = vec![0u8; 64 * 1024];
    let n = stream.read(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf[..n]);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or(("", ""));
    if head.starts_with("OPTIONS") {
        let resp = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: content-type\r\nAccess-Control-Allow-Methods: POST, OPTIONS\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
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
            Ok(json!({
                "network": chain.params().name,
                "ticker": TICKER,
                "blocks": chain.height(),
                "bestblockhash": hex::encode(chain.tip().0),
                "genesis": hex::encode(chain.genesis().0),
                "canary": format!("{status:?}").to_lowercase(),
                "relay_fee": format_feathers(chain.params().relay_fee_feathers_per_byte),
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
                "next_scheme": state.active.next().map(|scheme| scheme.to_string()),
            }))
        }
        "walletstatus" => {
            let (has_wallet, unlocked) = shared.wallet_status();
            Ok(json!({
                "has_wallet": has_wallet,
                "unlocked": unlocked,
                "autolock_seconds": crate::AUTOLOCK.as_secs(),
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
            let wallet = canary_wallet::Wallet::restore_with_passphrase(
                &phrase,
                &password,
                shared.kdf(),
                &passphrase,
            )
            .map_err(|e| e.to_string())?;
            canary_wallet::Wallet::save(&wallet, &shared.wallet_path).map_err(|e| e.to_string())?;
            *shared.wallet.lock().unwrap() = Some(wallet);
            shared.touch();
            Ok(json!(true))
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
            if let Some(address) = wallet.last_address() {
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
            let scheme = text(0).unwrap_or_else(|_| "falcon-512".to_string());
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
        "getbalance" => {
            let slot = shared.wallet.lock().unwrap();
            let wallet = slot.as_ref().ok_or("no wallet")?;
            let chain = shared.chain.lock().unwrap();
            let feathers = wallet.balance(&chain);
            Ok(json!({"feathers": feathers, "amount": format_canary(feathers)}))
        }
        "sendtoaddress" => {
            let address = text(0)?;
            let amount = text(1)?;
            Ok(json!(shared.send(&address, &amount)?))
        }
        "listtransactions" => list_transactions(shared),
        "setmining" => {
            let on = p(0).as_bool().ok_or("bool")?;
            shared.set_mining(on)?;
            Ok(json!(on))
        }
        "getmininginfo" => Ok(json!({
            "mining": shared.mining.load(Ordering::Relaxed),
            "height": shared.chain.lock().unwrap().height(),
        })),
        "getpeerinfo" => Ok(json!(shared.peers.lock().unwrap().clone())),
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
    let slot = shared.wallet.lock().unwrap();
    let wallet = slot.as_ref().ok_or("no wallet")?;
    let chain = shared.chain.lock().unwrap();
    let scripts = wallet.scripts();
    let mut rows = Vec::new();
    for hash in chain.canon_hashes().iter().skip(1) {
        let Some(block) = chain.block(hash) else {
            continue;
        };
        let height = chain.height_of_hash(hash);
        for tx in &block.txs {
            for output in &tx.outputs {
                if scripts.iter().any(|script| script == &output.script) {
                    rows.push(json!({
                        "txid": hex::encode(tx.txid().0),
                        "height": height,
                        "feathers": output.value,
                        "amount": format_canary(output.value),
                        "category": "receive",
                    }));
                }
            }
        }
    }
    Ok(json!(rows))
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

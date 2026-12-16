//! Public read-only explorer. It is a separate listener from JSON-RPC.
//! Wallet, mining, and admin methods are not served here.

use crate::Shared;
use canary_consensus::{AddressView, ExplorerView, Script, Tx};
use canary_primitives::{format_canary, Hash};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

/// Pending transactions shown on the page. The pool can hold more.
const MEMPOOL_LIMIT: usize = 20;

pub fn serve(shared: Arc<Shared>, addr: SocketAddr) -> Result<SocketAddr, String> {
    let listener = TcpListener::bind(addr).map_err(|e| e.to_string())?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let bound = listener.local_addr().map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        while !shared.stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let shared = shared.clone();
                    std::thread::spawn(move || {
                        let _ = handle(shared, stream);
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });
    Ok(bound)
}

fn handle(shared: Arc<Shared>, mut stream: TcpStream) -> Result<(), String> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut buf = vec![0u8; 8 * 1024];
    let n = stream.read(&mut buf).unwrap_or(0);
    let text = String::from_utf8_lossy(&buf[..n]);
    let line = text.lines().next().unwrap_or("");
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let (status, body) = match method {
        "OPTIONS" => {
            let resp = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, OPTIONS\r\nAccess-Control-Allow-Headers: content-type\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.write_all(resp.as_bytes()).ok();
            return Ok(());
        }
        "GET" if path == "/api/explorer" => (200, explorer_json(&shared)),
        "GET" if path == "/api/address" => address_json(&shared, query),
        "GET" if path == "/api/mempool" => (200, mempool_json(&shared)),
        "GET" => (404, json!({"error": "Not found."}).to_string()),
        _ => (
            405,
            json!({"error": "This endpoint only answers read requests."}).to_string(),
        ),
    };
    let code = match status {
        200 => "200 OK",
        400 => "400 Bad Request",
        405 => "405 Method Not Allowed",
        _ => "404 Not Found",
    };
    let resp = format!(
        "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes()).ok();
    Ok(())
}

fn explorer_json(shared: &Shared) -> String {
    let view = shared.chain.lock().unwrap().explorer();
    view_json(&view).to_string()
}

fn address_json(shared: &Shared, query: &str) -> (u16, String) {
    let Some(raw) = query_value(query, "q") else {
        return (400, json!({"error": "Missing address."}).to_string());
    };
    let chain = shared.chain.lock().unwrap();
    let mut follow = match chain.follow_address(&raw) {
        Ok(follow) => follow,
        Err(err) => return (400, json!({"error": err}).to_string()),
    };
    let pool = shared.mempool.lock().unwrap();
    for tx in pending_txs(&chain, &pool) {
        follow.observe(
            &tx,
            &|txid, vout| {
                chain.script_of(txid, vout).or_else(|| {
                    pool.get(txid).and_then(|parent| {
                        parent
                            .outputs
                            .get(vout as usize)
                            .map(|output| output.script.clone())
                    })
                })
            },
            None,
            0,
            true,
        );
    }
    let view = follow.newest();
    (200, address_body(&view))
}

fn address_body(view: &AddressView) -> String {
    let row = &view.balance;
    json!({
        "address": row.address,
        "feathers": row.feathers,
        "amount": format_canary(row.feathers),
        "spendable_feathers": row.spendable,
        "spendable": format_canary(row.spendable),
        "outputs": row.outputs,
        "truncated": view.truncated,
        "activity": view.moves.iter().map(|row| json!({
            "kind": row.kind,
            "pending": row.pending,
            "height": row.height,
            "time_ms": row.time_ms,
            "txid": row.txid,
            "feathers": row.feathers,
            "amount": format_canary(row.feathers),
            "fee_feathers": row.fee,
            "fee": row.fee.map(format_canary),
            "counterparty": row.counterparty,
        })).collect::<Vec<_>>(),
    })
    .to_string()
}

fn mempool_json(shared: &Shared) -> String {
    let chain = shared.chain.lock().unwrap();
    let pool = shared.mempool.lock().unwrap();
    let ordered = pending_txs(&chain, &pool);
    let count = ordered.len();
    let hrp = chain.params().hrp;
    let txs: Vec<Value> = ordered
        .iter()
        .take(MEMPOOL_LIMIT)
        .map(|tx| {
            let fee = pool.fee(&chain, tx).ok();
            json!({
                "txid": hex::encode(tx.txid().0),
                "size": tx.encode().len(),
                "inputs": tx.inputs.len(),
                "fee_feathers": fee,
                "fee": fee.map(format_canary),
                "outputs": tx.outputs.iter().map(|output| output_json(hrp, &output.script, output.value)).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({
        "count": count,
        "truncated": count > MEMPOOL_LIMIT,
        "txs": txs,
    })
    .to_string()
}

fn pending_txs(chain: &canary_consensus::Chain, pool: &canary_mempool::Mempool) -> Vec<Tx> {
    let mut ordered = pool.candidates(chain);
    let seen: HashSet<Hash> = ordered.iter().map(|tx| tx.txid()).collect();
    for tx in pool.iter() {
        if !seen.contains(&tx.txid()) {
            ordered.push(tx.clone());
        }
    }
    ordered
}

fn output_json(hrp: &str, script: &Script, feathers: u64) -> Value {
    let (address, kind) = match script {
        Script::PayToKey { .. } | Script::Vault { .. } => {
            (canary_consensus::script_address(hrp, script), "address")
        }
        Script::Honeypot { .. } => (None, "honeypot"),
        Script::Treasury { .. } => (None, "treasury"),
        Script::Null => (None, "null"),
        Script::Note(_) => (None, "note"),
    };
    json!({
        "kind": kind,
        "address": address,
        "feathers": feathers,
        "amount": format_canary(feathers),
    })
}

fn view_json(view: &ExplorerView) -> Value {
    json!({
        "network": view.network,
        "genesis": view.genesis,
        "height": view.height,
        "tip": view.tip,
        "maturity": view.maturity,
        "supply": {
            "circulating_feathers": view.supply.circulating,
            "circulating": format_canary(view.supply.circulating),
            "immature_feathers": view.supply.immature,
            "immature": format_canary(view.supply.immature),
            "ladder_feathers": view.supply.ladder,
            "ladder": format_canary(view.supply.ladder),
            "burned_feathers": view.supply.burned,
            "burned": format_canary(view.supply.burned),
        },
        "ladder": {
            "status": view.ladder_status,
            "active": view.ladder_active,
            "max_solved_dimension": view.ladder_max_solved,
            "tripped": view.ladder_tripped,
            "migration_deadline": view.migration_deadline,
        },
        "honeypots": view.honeypots.iter().map(|row| json!({
            "scheme": row.scheme,
            "fingerprint": row.fingerprint,
            "feathers": row.feathers,
            "amount": format_canary(row.feathers),
            "spendable": format_canary(row.spendable),
        })).collect::<Vec<_>>(),
        "richest": view.richest.iter().map(|row| json!({
            "address": row.address,
            "feathers": row.feathers,
            "amount": format_canary(row.feathers),
            "spendable": format_canary(row.spendable),
            "outputs": row.outputs,
        })).collect::<Vec<_>>(),
        "recent": view.recent.iter().map(|row| json!({
            "height": row.height,
            "hash": row.hash,
            "time_ms": row.time_ms,
            "tx_count": row.tx_count,
            "one_in": row.one_in,
        })).collect::<Vec<_>>(),
        "difficulty": view.difficulty.iter().map(|row| json!({
            "height": row.height,
            "one_in": row.one_in,
        })).collect::<Vec<_>>(),
    })
}

fn query_value(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name == key {
            return Some(percent_decode(value));
        }
    }
    None
}

fn percent_decode(value: &str) -> String {
    let bytes = value.replace('+', " ").into_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(byte) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
            {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

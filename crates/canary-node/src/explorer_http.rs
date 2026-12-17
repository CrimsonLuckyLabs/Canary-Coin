//! Public read-only explorer. It is a separate listener from JSON-RPC.
//! Wallet, mining, and admin methods are not served here.

use crate::Shared;
use canary_consensus::{
    activity_of, take_page, AddressBalance, AddressMove, ExplorerView, Script, Tx, ACTIVITY_PAGE,
    ACTIVITY_PAGE_MAX_OFFSET,
};
use canary_primitives::format_canary;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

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
        "GET" if path == "/api/mempool" => (200, mempool_json(&shared, query)),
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
    let offset = query_offset(query);
    let chain = shared.chain.lock().unwrap();
    if offset > ACTIVITY_PAGE_MAX_OFFSET {
        let balance = match chain.lookup_address(&raw) {
            Ok(balance) => balance,
            Err(err) => return (400, json!({"error": err}).to_string()),
        };
        return (200, address_page_body(&balance, &[], offset, false));
    }
    let scan = match chain.open_activity(&raw) {
        Ok(scan) => scan,
        Err(err) => return (400, json!({"error": err}).to_string()),
    };
    let script = scan.script().clone();
    let hrp = scan.hrp().to_string();
    let balance = scan.balance.clone();
    // Own the pending rows, then drop the mempool lock before walking blocks.
    // Stop once this page and its one lookahead row are filled.
    let need = offset.saturating_add(ACTIVITY_PAGE).saturating_add(1);
    let mut pending_rows = Vec::new();
    {
        let pool = shared.mempool.lock().unwrap();
        let mut pending = PendingActivity::new(&chain, &pool, script, hrp);
        while pending_rows.len() < need {
            match pending.next() {
                Some(row) => pending_rows.push(row),
                None => break,
            }
        }
    }
    let (moves, has_more) = take_page(pending_rows.into_iter().chain(scan), offset, ACTIVITY_PAGE);
    let has_more = has_more && offset < ACTIVITY_PAGE_MAX_OFFSET;
    (200, address_page_body(&balance, &moves, offset, has_more))
}

fn address_page_body(
    row: &AddressBalance,
    moves: &[AddressMove],
    offset: usize,
    has_more: bool,
) -> String {
    json!({
        "address": row.address,
        "feathers": row.feathers,
        "amount": format_canary(row.feathers),
        "spendable_feathers": row.spendable,
        "spendable": format_canary(row.spendable),
        "outputs": row.outputs,
        "offset": offset,
        "limit": ACTIVITY_PAGE,
        "has_more": has_more,
        "truncated": has_more,
        "activity": moves.iter().map(|row| json!({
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

struct PendingActivity<'a> {
    txs: Vec<&'a Tx>,
    index: usize,
    chain: &'a canary_consensus::Chain,
    pool: &'a canary_mempool::Mempool,
    script: Script,
    hrp: String,
}

impl<'a> PendingActivity<'a> {
    fn new(
        chain: &'a canary_consensus::Chain,
        pool: &'a canary_mempool::Mempool,
        script: Script,
        hrp: String,
    ) -> Self {
        Self {
            txs: pool.explorer_refs(chain),
            index: 0,
            chain,
            pool,
            script,
            hrp,
        }
    }
}

impl Iterator for PendingActivity<'_> {
    type Item = AddressMove;

    fn next(&mut self) -> Option<AddressMove> {
        while self.index < self.txs.len() {
            let tx = self.txs[self.index];
            self.index += 1;
            let chain = self.chain;
            let pool = self.pool;
            if let Some(row) = activity_of(
                &self.hrp,
                &self.script,
                tx,
                &|txid, vout| {
                    chain.output_parts(txid, vout).or_else(|| {
                        let parent = pool.get(txid)?;
                        let output = parent.outputs.get(vout as usize)?;
                        Some((output.script.clone(), output.value))
                    })
                },
                None,
                0,
                true,
            ) {
                return Some(row);
            }
        }
        None
    }
}

fn mempool_json(shared: &Shared, query: &str) -> String {
    let offset = query_offset(query);
    let chain = shared.chain.lock().unwrap();
    let pool = shared.mempool.lock().unwrap();
    if offset > ACTIVITY_PAGE_MAX_OFFSET {
        return json!({
            "offset": offset,
            "limit": ACTIVITY_PAGE,
            "has_more": false,
            "count": pool.len(),
            "truncated": false,
            "txs": [],
        })
        .to_string();
    }
    let ordered = pool.explorer_refs(&chain);
    let count = ordered.len();
    let start = offset.min(count);
    let end = start.saturating_add(ACTIVITY_PAGE).min(count);
    let has_more = end < count && offset < ACTIVITY_PAGE_MAX_OFFSET;
    let hrp = chain.params().hrp;
    let txs: Vec<Value> = ordered[start..end]
        .iter()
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
        "offset": offset,
        "limit": ACTIVITY_PAGE,
        "has_more": has_more,
        "count": count,
        "truncated": has_more,
        "txs": txs,
    })
    .to_string()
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
        "hashrate": {
            "hashes_per_second": view.hashrate.hashes_per_second,
            "display": view.hashrate.display,
            "window_blocks": view.hashrate.window_blocks,
            "window_ms": view.hashrate.window_ms,
            "idle_ms": view.hashrate.idle_ms,
            "stale": view.hashrate.stale,
            "basis": view.hashrate.basis,
        },
    })
}

fn query_offset(query: &str) -> usize {
    let Some(raw) = query_value(query, "offset") else {
        return 0;
    };
    raw.parse::<u64>()
        .ok()
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0)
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

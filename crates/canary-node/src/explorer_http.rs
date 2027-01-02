//! Public read-only explorer. It is a separate listener from JSON-RPC.
//! Wallet, mining, and admin methods are not served here.

use crate::Shared;
use canary_consensus::{
    activity_of, contract_script_ok, is_coinbase, script_address, take_page, AddressBalance,
    AddressMove, ExplorerView, Party, Script, TokenHold, TokenOp, Tx, Witness, ACTIVITY_PAGE,
    ACTIVITY_PAGE_MAX_OFFSET, ESCROW_CLAIM, ESCROW_REFUND, ESCROW_RELEASE, MULTI_SPEND, SWAP_CANCEL,
    SWAP_FILL,
};
use canary_primitives::{format_canary, format_feathers, Hash};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub fn serve(shared: Arc<Shared>, addr: SocketAddr) -> Result<SocketAddr, String> {
    let listener = TcpListener::bind(addr).map_err(|e| e.to_string())?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let bound = listener.local_addr().map_err(|e| e.to_string())?;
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
        "GET" if path == "/api/tx" => tx_json(&shared, query),
        "GET" if path == "/api/block" => block_json(&shared, query),
        "GET" if path == "/api/tokens" => (200, tokens_json(&shared)),
        "GET" if path == "/api/token" => token_json(&shared, query),
        "GET" if path == "/api/contracts" => (200, contracts_json(&shared)),
        "GET" if path == "/api/contract" => contract_json(&shared, query),
        "GET" => (404, json!({"error": "Not found."}).to_string()),
        _ => (
            405,
            json!({"error": "This endpoint only answers read requests."}).to_string(),
        ),
    };
    let code = match status {
        200 => "200 OK",
        400 => "400 Bad Request",
        404 => "404 Not Found",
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
    let tip = shared.chain.lock().unwrap().tip();
    if let Some((cached_tip, body)) = shared.explorer_cache.lock().unwrap().clone() {
        if cached_tip == tip {
            return body;
        }
    }
    let chain = shared.chain.lock().unwrap().clone();
    let view = chain.explorer();
    let mut value = view_json(&view);
    value["tokens_active"] = json!(chain.tokens_active());
    value["contracts_active"] = json!(chain.contracts_active());
    value["tokens_activation_mtp_ms"] = json!(chain.params().tokens_activation_mtp_ms);
    value["contracts_activation_mtp_ms"] = json!(chain.params().contracts_activation_mtp_ms);
    value["mediantime"] = json!(chain.tip_median_time_past());
    let body = value.to_string();
    *shared.explorer_cache.lock().unwrap() = Some((chain.tip(), body.clone()));
    body
}

fn address_json(shared: &Shared, query: &str) -> (u16, String) {
    let Some(raw) = query_value(query, "q") else {
        return (400, json!({"error": "Missing address."}).to_string());
    };
    let offset = query_offset(query);
    // Copy the chain, then drop the lock so a long address walk does not
    // stall block connection.
    let chain = shared.chain.lock().unwrap().clone();
    if offset > ACTIVITY_PAGE_MAX_OFFSET {
        let balance = match chain.lookup_address(&raw) {
            Ok(balance) => balance,
            Err(err) => return (400, json!({"error": err}).to_string()),
        };
        return (
            200,
            address_page_body(&chain, None, &balance, &[], offset, false, &[], &[]),
        );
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
        let mut pending = PendingActivity::new(&chain, &pool, script.clone(), hrp);
        while pending_rows.len() < need {
            match pending.next() {
                Some(row) => pending_rows.push(row),
                None => break,
            }
        }
    }
    let mut scan = scan;
    let (moves, has_more) = take_page(
        pending_rows.into_iter().chain(&mut scan),
        offset,
        ACTIVITY_PAGE,
    );
    let has_more = (has_more || scan.budget_hit()) && offset < ACTIVITY_PAGE_MAX_OFFSET;
    let tokens = chain.address_tokens(&script);
    let contracts = address_contracts(&chain, &script);
    let pool = shared.mempool.lock().unwrap();
    (
        200,
        address_page_body(
            &chain,
            Some(&pool),
            &balance,
            &moves,
            offset,
            has_more,
            &tokens,
            &contracts,
        ),
    )
}

fn tokens_json(shared: &Shared) -> String {
    let chain = shared.chain.lock().unwrap().clone();
    let mut rows: Vec<_> = chain.tokens().values().cloned().collect();
    rows.sort_by(|a, b| b.issue_height.cmp(&a.issue_height).then(a.id.cmp(&b.id)));
    rows.truncate(50);
    json!({
        "tokens_active": chain.tokens_active(),
        "tokens": rows.iter().map(|record| explorer_token(&chain, record)).collect::<Vec<_>>(),
    })
    .to_string()
}

fn contracts_json(shared: &Shared) -> String {
    let chain = shared.chain.lock().unwrap().clone();
    let mut open: Vec<_> = chain
        .utxos()
        .filter(|(_, entry)| contract_script_ok(&entry.script))
        .map(|(op, entry)| (op.clone(), entry.clone()))
        .collect();
    open.sort_by(|a, b| b.1.height.cmp(&a.1.height).then(a.0.txid.cmp(&b.0.txid)));
    let truncated = open.len() > 50;
    open.truncate(50);
    let rows: Vec<Value> = open
        .iter()
        .map(|(op, entry)| contract_row(&chain, op, entry, "open", None))
        .collect();
    json!({
        "contracts_active": chain.contracts_active(),
        "height": chain.height(),
        "truncated": truncated,
        "contracts": rows,
        "settled": recent_settlements(&chain, 20),
    })
    .to_string()
}

fn contract_json(shared: &Shared, query: &str) -> (u16, String) {
    let Some(txid_raw) = query_value(query, "txid") else {
        return (400, json!({"error": "Missing contract transaction id."}).to_string());
    };
    let Some(vout_raw) = query_value(query, "vout") else {
        return (400, json!({"error": "Missing contract output index."}).to_string());
    };
    let txid = match parse_hash_id(&txid_raw, "That is not a transaction id.") {
        Ok(txid) => txid,
        Err(err) => return (400, json!({"error": err}).to_string()),
    };
    let Ok(vout) = vout_raw.parse::<u32>() else {
        return (400, json!({"error": "That is not an output index."}).to_string());
    };
    let chain = shared.chain.lock().unwrap().clone();
    let Some(created) = find_output(&chain, &txid, vout) else {
        return (404, json!({"error": "Contract output was not found on this chain."}).to_string());
    };
    if !contract_script_ok(&created.0) {
        return (404, json!({"error": "That output is not a contract."}).to_string());
    }
    let op = canary_consensus::OutPoint { txid, vout };
    if let Some(entry) = chain.utxo(&op) {
        return (200, contract_row(&chain, &op, entry, "open", None).to_string());
    }
    let spent = find_spend(&chain, &created.0, &txid, vout);
    let entry = canary_consensus::UtxoEntry {
        value: created.1,
        script: created.0,
        height: created.2,
        coinbase: false,
        token: created.3,
    };
    (200, contract_row(&chain, &op, &entry, "settled", spent).to_string())
}

fn token_json(shared: &Shared, query: &str) -> (u16, String) {
    let Some(raw) = query_value(query, "id") else {
        return (400, json!({"error": "Missing token id."}).to_string());
    };
    let Ok(bytes) = hex_id(&raw) else {
        return (400, json!({"error": "Token id must be 64 hex characters."}).to_string());
    };
    let chain = shared.chain.lock().unwrap().clone();
    match chain.token(&bytes) {
        Some(record) => {
            let mut value = explorer_token(&chain, record);
            let mut events = token_events(&chain, &bytes, 21);
            let truncated = events.len() > 20;
            events.truncate(20);
            value["events"] = json!(events);
            value["events_truncated"] = json!(truncated);
            (200, value.to_string())
        }
        None => (404, json!({"error": "Unknown token."}).to_string()),
    }
}

fn hex_id(raw: &str) -> Result<canary_primitives::Hash, ()> {
    let raw = raw.trim();
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(());
    }
    let mut out = [0u8; 32];
    for (i, chunk) in raw.as_bytes().chunks(2).enumerate() {
        let text = std::str::from_utf8(chunk).map_err(|_| ())?;
        out[i] = u8::from_str_radix(text, 16).map_err(|_| ())?;
    }
    Ok(canary_primitives::Hash(out))
}

fn explorer_token(chain: &canary_consensus::Chain, record: &canary_consensus::TokenRecord) -> Value {
    let creator = canary_consensus::script_address(chain.params().hrp, &record.creator).unwrap_or_default();
    json!({
        "id": record.id.to_string(),
        "name": record.name,
        "ticker": record.ticker,
        "supply": record.supply,
        "burned": record.burned,
        "circulating": record.circulating(),
        "creator": creator,
        "creator_holds": chain.token_balance(&record.creator, &record.id),
        "issue_height": record.issue_height,
        "issue_txid": record.issue_txid.to_string(),
    })
}

fn address_page_body(
    chain: &canary_consensus::Chain,
    pool: Option<&canary_mempool::Mempool>,
    row: &AddressBalance,
    moves: &[AddressMove],
    offset: usize,
    has_more: bool,
    tokens: &[(canary_consensus::TokenRecord, u64)],
    contracts: &[Value],
) -> String {
    json!({
        "address": row.address,
        "feathers": row.feathers,
        "amount": format_canary(row.feathers),
        "spendable_feathers": row.spendable,
        "spendable": format_canary(row.spendable),
        "outputs": row.outputs,
        "tokens": tokens.iter().map(|(record, amount)| json!({
            "id": record.id.to_string(),
            "name": record.name,
            "ticker": record.ticker,
            "amount": amount,
        })).collect::<Vec<_>>(),
        "contracts": contracts,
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
            "detail": move_detail(chain, pool, &row.txid),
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
    let chain = shared.chain.lock().unwrap().clone();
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
                "outputs": tx.outputs.iter().enumerate().map(|(vout, output)| {
                    let mut row = output_json(hrp, &output.script, output.value);
                    attach_token(&mut row, &chain, tx.output_token(vout));
                    row
                }).collect::<Vec<_>>(),
                "token_op": token_op_json(&chain, &tx.token_op),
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

pub(crate) fn output_json(hrp: &str, script: &Script, feathers: u64) -> Value {
    let (address, kind) = match script {
        Script::PayToKey { .. } | Script::Vault { .. } => {
            (canary_consensus::script_address(hrp, script), "address")
        }
        Script::Honeypot { .. } => (None, "honeypot"),
        Script::Treasury { .. } => (None, "treasury"),
        Script::Null => (None, "null"),
        Script::Note(_) => (None, "note"),
        Script::Escrow { .. } => (None, "escrow"),
        Script::Multi { .. } => (None, "multisig"),
        Script::Swap { .. } => (None, "swap"),
    };
    let mut value = json!({
        "kind": kind,
        "address": address,
        "feathers": feathers,
        "amount": format_canary(feathers),
    });
    if let Script::Honeypot { scheme } = script {
        value["scheme"] = json!(scheme.to_string());
    }
    if let Script::Treasury { kind } = script {
        value["treasury"] = json!(match kind {
            canary_consensus::TreasuryKind::Bounty => "bounty",
            canary_consensus::TreasuryKind::Ladder => "ladder",
        });
    }
    if let Script::Escrow {
        buyer,
        seller,
        arbiter,
        timeout_height,
        claim_height,
    } = script
    {
        value["timeout_height"] = json!(timeout_height);
        value["claim_height"] = json!(claim_height);
        value["buyer"] = json!(party_address(hrp, buyer));
        value["seller"] = json!(party_address(hrp, seller));
        value["arbiter"] = json!(party_address(hrp, arbiter));
    }
    if let Script::Multi { threshold, signers } = script {
        value["threshold"] = json!(threshold);
        value["signers"] = json!(signers.len());
        value["signer_addresses"] = json!(signers
            .iter()
            .map(|party| party_address(hrp, party))
            .collect::<Vec<_>>());
    }
    if let Script::Swap {
        maker,
        offer_id,
        offer_amount,
        want_id,
        want_amount,
        expiry_height,
    } = script
    {
        value["maker"] = json!(party_address(hrp, maker));
        value["offer_id"] = json!(asset_id(offer_id));
        value["offer_amount"] = json!(offer_amount);
        value["want_id"] = json!(asset_id(want_id));
        value["want_amount"] = json!(want_amount);
        value["expiry_height"] = json!(expiry_height);
    }
    if let Script::Note(bytes) = script {
        value["note_hex"] = json!(hex::encode(bytes));
        if let Ok(text) = std::str::from_utf8(bytes) {
            if text.chars().all(|ch| !ch.is_control()) {
                value["note"] = json!(text);
            }
        }
    }
    value
}

fn tx_json(shared: &Shared, query: &str) -> (u16, String) {
    let Some(raw) = query_value(query, "q") else {
        return (400, json!({"error": "Missing transaction id."}).to_string());
    };
    let txid = match parse_hash_id(&raw, "That is not a transaction id.") {
        Ok(txid) => txid,
        Err(err) => return (400, json!({"error": err}).to_string()),
    };
    let chain = shared.chain.lock().unwrap().clone();
    if let Some(block_hash) = chain.tx_block(&txid) {
        let Some(block) = chain.block(&block_hash) else {
            return (
                404,
                json!({"error": "Transaction is not on this chain."}).to_string(),
            );
        };
        let Some(tx) = block.txs.iter().find(|tx| tx.txid() == txid) else {
            return (
                404,
                json!({"error": "Transaction is not on this chain."}).to_string(),
            );
        };
        let height = chain.height_of_hash(&block_hash);
        return (
            200,
            tx_view_json(
                &chain,
                None,
                tx,
                Some(ConfirmLoc {
                    height,
                    hash: block_hash,
                    time_ms: block.header.time,
                    tip: chain.height(),
                }),
            ),
        );
    }
    let pool = shared.mempool.lock().unwrap();
    if let Some(tx) = pool.get(&txid) {
        return (200, tx_view_json(&chain, Some(&pool), tx, None));
    }
    (
        404,
        json!({"error": "Transaction was not found in a block or the mempool."}).to_string(),
    )
}

struct ConfirmLoc {
    height: Option<u64>,
    hash: Hash,
    time_ms: u64,
    tip: u64,
}

fn tx_view_json(
    chain: &canary_consensus::Chain,
    pool: Option<&canary_mempool::Mempool>,
    tx: &Tx,
    confirmed: Option<ConfirmLoc>,
) -> String {
    let hrp = chain.params().hrp;
    let size = tx.encode().len();
    let coinbase = is_coinbase(tx);
    let fee = tx_fee(chain, pool, tx);
    let fee_rate = fee.and_then(|value| {
        if size == 0 {
            None
        } else {
            Some(value / size as u64)
        }
    });
    let pending = confirmed.is_none();
    let confirmations = confirmed.as_ref().and_then(|loc| {
        loc.height
            .map(|height| loc.tip.saturating_sub(height).saturating_add(1))
    });
    let witness_pruned = !coinbase
        && tx
            .inputs
            .iter()
            .any(|input| matches!(input.witness, Witness::Empty));
    json!({
        "txid": hex::encode(tx.txid().0),
        "status": if pending { "mempool" } else { "confirmed" },
        "pending": pending,
        "coinbase": coinbase,
        "size": size,
        "version": tx.version,
        "lock_time": tx.lock_time,
        "extra": tx.extra,
        "fee_feathers": fee,
        "fee": fee.map(format_canary),
        "fee_feathers_label": fee.map(format_feathers),
        "fee_rate_feathers": fee_rate,
        "fee_rate": fee_rate.map(|rate| format!("{} / byte", format_feathers(rate))),
        "height": confirmed.as_ref().and_then(|loc| loc.height),
        "block_hash": confirmed.as_ref().map(|loc| hex::encode(loc.hash.0)),
        "time_ms": confirmed.as_ref().map(|loc| loc.time_ms),
        "confirmations": confirmations,
        "witness_pruned": witness_pruned,
        "input_count": tx.inputs.len(),
        "output_count": tx.outputs.len(),
        "inputs": tx.inputs.iter().map(|input| input_json(chain, pool, hrp, coinbase, input)).collect::<Vec<_>>(),
        "outputs": tx.outputs.iter().enumerate().map(|(vout, output)| {
            let mut row = output_json(hrp, &output.script, output.value);
            row["vout"] = json!(vout);
            attach_token(&mut row, chain, tx.output_token(vout));
            row
        }).collect::<Vec<_>>(),
        "token_op": token_op_json(chain, &tx.token_op),
        "signed_with": signed_with(tx),
        "signature_note": "The chain records the signature scheme. It does not record whether the signature was made on this computer or offline.",
    })
    .to_string()
}

fn input_json(
    chain: &canary_consensus::Chain,
    pool: Option<&canary_mempool::Mempool>,
    hrp: &str,
    coinbase: bool,
    input: &canary_consensus::TxIn,
) -> Value {
    if coinbase {
        return json!({
            "coinbase": true,
            "txid": hex::encode(input.prev.txid.0),
            "vout": input.prev.vout,
            "sequence": input.sequence,
        });
    }
    let prev = resolve_prevout(chain, pool, &input.prev.txid, input.prev.vout);
    let mut row = json!({
        "coinbase": false,
        "txid": hex::encode(input.prev.txid.0),
        "vout": input.prev.vout,
        "sequence": input.sequence,
    });
    let prev_script = prev.as_ref().map(|(script, _)| script.clone());
    if let Some((script, feathers)) = prev {
        let spent = output_json(hrp, &script, feathers);
        if let Some(map) = spent.as_object() {
            for (key, value) in map {
                row[key] = value.clone();
            }
        }
        let hold = spent_token(chain, pool, &input.prev.txid, input.prev.vout);
        attach_token(&mut row, chain, hold.as_ref());
    }
    attach_witness(&mut row, prev_script.as_ref(), &input.witness);
    row
}

pub(crate) fn resolve_prevout(
    chain: &canary_consensus::Chain,
    pool: Option<&canary_mempool::Mempool>,
    txid: &Hash,
    vout: u32,
) -> Option<(Script, u64)> {
    if let Some(parts) = chain.output_parts(txid, vout) {
        return Some(parts);
    }
    let parent = pool?.get(txid)?;
    let output = parent.outputs.get(vout as usize)?;
    Some((output.script.clone(), output.value))
}

pub(crate) fn tx_fee(
    chain: &canary_consensus::Chain,
    pool: Option<&canary_mempool::Mempool>,
    tx: &Tx,
) -> Option<u64> {
    if is_coinbase(tx) {
        return None;
    }
    if let Some(pool) = pool {
        return pool.fee(chain, tx).ok();
    }
    let mut input_sum = 0u64;
    let mut output_sum = 0u64;
    for input in &tx.inputs {
        let (_, value) = chain.output_parts(&input.prev.txid, input.prev.vout)?;
        input_sum = input_sum.checked_add(value)?;
    }
    for output in &tx.outputs {
        output_sum = output_sum.checked_add(output.value)?;
    }
    input_sum.checked_sub(output_sum)
}

fn block_json(shared: &Shared, query: &str) -> (u16, String) {
    let Some(raw) = query_value(query, "q") else {
        return (
            400,
            json!({"error": "Missing block height or hash."}).to_string(),
        );
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return (
            400,
            json!({"error": "Missing block height or hash."}).to_string(),
        );
    }
    let chain = shared.chain.lock().unwrap().clone();
    let hash = if raw.bytes().all(|b| b.is_ascii_digit()) {
        let Ok(height) = raw.parse::<u64>() else {
            return (
                400,
                json!({"error": "That is not a block height."}).to_string(),
            );
        };
        match chain.canon_hashes().get(height as usize).copied() {
            Some(hash) => hash,
            None => {
                return (
                    404,
                    json!({"error": "Block was not found on this chain."}).to_string(),
                )
            }
        }
    } else {
        match parse_hash_id(raw, "That is not a block hash.") {
            Ok(hash) => hash,
            Err(err) => return (400, json!({"error": err}).to_string()),
        }
    };
    let Some(height) = chain.height_of_hash(&hash) else {
        return (
            404,
            json!({"error": "Block was not found on this chain."}).to_string(),
        );
    };
    let Some(block) = chain.block(&hash) else {
        return (
            404,
            json!({"error": "Block was not found on this chain."}).to_string(),
        );
    };
    let tip = chain.height();
    let confirmations = tip.saturating_sub(height).saturating_add(1);
    let prev = if height == 0 {
        None
    } else {
        chain
            .canon_hashes()
            .get((height - 1) as usize)
            .map(|hash| hex::encode(hash.0))
    };
    let next = chain
        .canon_hashes()
        .get((height + 1) as usize)
        .map(|hash| hex::encode(hash.0));
    (
        200,
        json!({
            "height": height,
            "hash": hex::encode(hash.0),
            "prev": prev,
            "next": next,
            "time_ms": block.header.time,
            "tx_count": block.header.tx_count,
            "size": block.encode().len(),
            "nonce": block.header.nonce,
            "dimension": block.header.dimension,
            "one_in": canary_consensus::lottery_odds(&block.header.lottery_target),
            "confirmations": confirmations,
            "txs": block.txs.iter().map(|tx| hex::encode(tx.txid().0)).collect::<Vec<_>>(),
            "tx_summaries": block.txs.iter().map(|tx| tx_summary(tx)).collect::<Vec<_>>(),
        })
        .to_string(),
    )
}

fn parse_hash_id(raw: &str, invalid: &str) -> Result<Hash, String> {
    let raw = raw.trim();
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid.to_string());
    }
    let bytes = hex::decode(raw).map_err(|_| invalid.to_string())?;
    let bytes: [u8; 32] = bytes.try_into().map_err(|_| invalid.to_string())?;
    Ok(Hash(bytes))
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

fn party_address(hrp: &str, party: &Party) -> String {
    script_address(hrp, &party.payout_script()).unwrap_or_default()
}

fn asset_id(id: &canary_primitives::Hash) -> String {
    if id.is_zero() {
        "CANARY".into()
    } else {
        hex::encode(id.0)
    }
}

fn attach_token(row: &mut Value, chain: &canary_consensus::Chain, hold: Option<&TokenHold>) {
    let Some(hold) = hold else {
        return;
    };
    row["token"] = json!(hex::encode(hold.id.0));
    row["token_amount"] = json!(hold.amount);
    if let Some(record) = chain.token(&hold.id) {
        row["token_ticker"] = json!(record.ticker);
        row["token_name"] = json!(record.name);
    }
}

fn token_op_json(chain: &canary_consensus::Chain, op: &TokenOp) -> Value {
    match op {
        TokenOp::Transfer => json!({"kind": "transfer"}),
        TokenOp::Issue {
            name,
            ticker,
            supply,
        } => json!({
            "kind": "issue",
            "name": name,
            "ticker": ticker,
            "supply": supply,
        }),
        TokenOp::Burn { id, amount } => {
            let mut value = json!({
                "kind": "burn",
                "id": hex::encode(id.0),
                "amount": amount,
            });
            if let Some(record) = chain.token(id) {
                value["ticker"] = json!(record.ticker);
                value["name"] = json!(record.name);
            }
            value
        }
    }
}

fn attach_witness(row: &mut Value, script: Option<&Script>, witness: &Witness) {
    match witness {
        Witness::Empty => {
            row["witness"] = json!("empty");
        }
        Witness::Standard { scheme, .. } => {
            row["witness"] = json!("standard");
            row["signed_with"] = json!(scheme.to_string());
        }
        Witness::Emergency { .. } => {
            row["witness"] = json!("emergency");
            row["signed_with"] = json!("slh-dsa-shake-128s");
        }
        Witness::Contract { action, auths } => {
            row["witness"] = json!("contract");
            row["action"] = json!(script.map(|script| action_name(script, *action)).unwrap_or("unknown"));
            row["signatures"] = json!(auths.len());
            row["signed_with"] = json!(auths
                .iter()
                .map(|auth| auth.scheme.to_string())
                .collect::<Vec<_>>());
        }
    }
}

fn action_name(script: &Script, action: u8) -> &'static str {
    match script {
        Script::Escrow { .. } => match action {
            ESCROW_RELEASE => "release",
            ESCROW_REFUND => "refund",
            ESCROW_CLAIM => "claim",
            _ => "unknown",
        },
        Script::Multi { .. } if action == MULTI_SPEND => "spend",
        Script::Swap { .. } => match action {
            SWAP_FILL => "fill",
            SWAP_CANCEL => "cancel",
            _ => "unknown",
        },
        _ => "unknown",
    }
}

fn signed_with(tx: &Tx) -> Value {
    let mut schemes = Vec::new();
    for input in &tx.inputs {
        match &input.witness {
            Witness::Standard { scheme, .. } => {
                let name = scheme.to_string();
                if !schemes.contains(&name) {
                    schemes.push(name);
                }
            }
            Witness::Emergency { .. } => {
                let name = "slh-dsa-shake-128s".to_string();
                if !schemes.contains(&name) {
                    schemes.push(name);
                }
            }
            Witness::Contract { auths, .. } => {
                for auth in auths {
                    let name = auth.scheme.to_string();
                    if !schemes.contains(&name) {
                        schemes.push(name);
                    }
                }
            }
            Witness::Empty => {}
        }
    }
    json!(schemes)
}

fn tx_summary(tx: &Tx) -> Value {
    let kind = match &tx.token_op {
        TokenOp::Issue { ticker, .. } => format!("issue {ticker}"),
        TokenOp::Burn { .. } => "burn".into(),
        TokenOp::Transfer
            if tx
                .outputs
                .iter()
                .any(|output| contract_script_ok(&output.script)) =>
        {
            "contract".into()
        }
        TokenOp::Transfer if tx.output_tokens.iter().any(|hold| hold.is_some()) => "token".into(),
        TokenOp::Transfer
            if tx
                .inputs
                .iter()
                .any(|input| matches!(input.witness, Witness::Contract { .. })) =>
        {
            "contract spend".into()
        }
        TokenOp::Transfer if is_coinbase(tx) => "coinbase".into(),
        TokenOp::Transfer => "payment".into(),
    };
    json!({
        "txid": hex::encode(tx.txid().0),
        "kind": kind,
        "version": tx.version,
    })
}

fn move_detail(chain: &canary_consensus::Chain, pool: Option<&canary_mempool::Mempool>, txid: &str) -> Option<String> {
    let Ok(id) = parse_hash_id(txid, "") else {
        return None;
    };
    let tx = if let Some(hash) = chain.tx_block(&id) {
        chain.block(&hash)?.txs.iter().find(|tx| tx.txid() == id)?.clone()
    } else {
        pool?.get(&id)?.clone()
    };
    match &tx.token_op {
        TokenOp::Issue { ticker, name, .. } => Some(format!("issued {ticker} · {name}")),
        TokenOp::Burn { amount, .. } => Some(format!("burned {amount} tokens")),
        TokenOp::Transfer if tx.output_tokens.iter().any(|hold| hold.is_some()) => {
            Some("token transfer".into())
        }
        TokenOp::Transfer
            if tx
                .outputs
                .iter()
                .any(|output| contract_script_ok(&output.script)) =>
        {
            Some("contract created".into())
        }
        TokenOp::Transfer
            if tx
                .inputs
                .iter()
                .any(|input| matches!(input.witness, Witness::Contract { .. })) =>
        {
            Some("contract settled".into())
        }
        _ => None,
    }
}

fn spent_token(
    chain: &canary_consensus::Chain,
    pool: Option<&canary_mempool::Mempool>,
    txid: &canary_primitives::Hash,
    vout: u32,
) -> Option<TokenHold> {
    let op = canary_consensus::OutPoint {
        txid: *txid,
        vout,
    };
    if let Some(entry) = chain.utxo(&op) {
        return entry.token.clone();
    }
    if let Some((_, _, _, token)) = find_output(chain, txid, vout) {
        return token;
    }
    let parent = pool?.get(txid)?;
    parent.output_token(vout as usize).cloned()
}

fn find_output(
    chain: &canary_consensus::Chain,
    txid: &canary_primitives::Hash,
    vout: u32,
) -> Option<(Script, u64, u64, Option<TokenHold>)> {
    let hash = chain.tx_block(txid)?;
    let height = chain.height_of_hash(&hash)?;
    let block = chain.block(&hash)?;
    let tx = block.txs.iter().find(|tx| tx.txid() == *txid)?;
    let output = tx.outputs.get(vout as usize)?;
    Some((
        output.script.clone(),
        output.value,
        height,
        tx.output_token(vout as usize).cloned(),
    ))
}

fn find_spend(
    chain: &canary_consensus::Chain,
    script: &Script,
    txid: &canary_primitives::Hash,
    vout: u32,
) -> Option<Value> {
    let created = chain.tx_block(txid).and_then(|hash| chain.height_of_hash(&hash))?;
    for height in created.saturating_add(1)..=chain.height() {
        let hash = chain.canon_hashes().get(height as usize)?;
        let block = chain.block(hash)?;
        for tx in &block.txs {
            for input in &tx.inputs {
                if input.prev.txid == *txid && input.prev.vout == vout {
                    let action = match &input.witness {
                        Witness::Contract { action, auths } => json!({
                            "action": action_name(script, *action),
                            "signatures": auths.len(),
                        }),
                        _ => json!(null),
                    };
                    return Some(json!({
                        "txid": hex::encode(tx.txid().0),
                        "height": height,
                        "action": action.get("action").cloned().unwrap_or(json!(null)),
                        "witness": action,
                    }));
                }
            }
        }
    }
    None
}

fn contract_row(
    chain: &canary_consensus::Chain,
    op: &canary_consensus::OutPoint,
    entry: &canary_consensus::UtxoEntry,
    status: &str,
    spent: Option<Value>,
) -> Value {
    let mut row = output_json(chain.params().hrp, &entry.script, entry.value);
    row["txid"] = json!(hex::encode(op.txid.0));
    row["vout"] = json!(op.vout);
    row["height"] = json!(entry.height);
    row["status"] = json!(status);
    attach_token(&mut row, chain, entry.token.as_ref());
    if let Some(spent) = spent {
        row["settlement"] = spent;
    }
    row
}

fn address_contracts(chain: &canary_consensus::Chain, script: &Script) -> Vec<Value> {
    let mut rows = Vec::new();
    for (op, entry) in chain.utxos() {
        if !contract_script_ok(&entry.script) || !party_owns(&entry.script, script) {
            continue;
        }
        rows.push(contract_row(chain, op, entry, "open", None));
        if rows.len() >= 20 {
            break;
        }
    }
    rows
}

fn party_owns(contract: &Script, script: &Script) -> bool {
    let parties: Vec<Party> = match contract {
        Script::Escrow {
            buyer,
            seller,
            arbiter,
            ..
        } => vec![buyer.clone(), seller.clone(), arbiter.clone()],
        Script::Multi { signers, .. } => signers.clone(),
        Script::Swap { maker, .. } => vec![maker.clone()],
        _ => Vec::new(),
    };
    parties.iter().any(|party| party.payout_script() == *script)
}

fn token_events(chain: &canary_consensus::Chain, id: &canary_primitives::Hash, limit: usize) -> Vec<Value> {
    let mut rows = Vec::new();
    for height in (0..=chain.height()).rev() {
        let Some(hash) = chain.canon_hashes().get(height as usize) else {
            continue;
        };
        let Some(block) = chain.block(hash) else {
            continue;
        };
        for tx in block.txs.iter().rev() {
            let kind = match &tx.token_op {
                TokenOp::Issue { .. }
                    if tx.output_tokens.iter().flatten().any(|hold| hold.id == *id) =>
                {
                    "issue"
                }
                TokenOp::Burn { id: burned, .. } if burned == id => "burn",
                _ if tx.output_tokens.iter().flatten().any(|hold| hold.id == *id) => "transfer",
                _ => continue,
            };
            rows.push(json!({
                "kind": kind,
                "txid": hex::encode(tx.txid().0),
                "height": height,
                "time_ms": block.header.time,
            }));
            if rows.len() >= limit {
                return rows;
            }
        }
    }
    rows
}

fn recent_settlements(chain: &canary_consensus::Chain, limit: usize) -> Vec<Value> {
    let mut rows = Vec::new();
    for height in (1..=chain.height()).rev() {
        let Some(hash) = chain.canon_hashes().get(height as usize) else {
            continue;
        };
        let Some(block) = chain.block(hash) else {
            continue;
        };
        for tx in block.txs.iter().rev() {
            for input in &tx.inputs {
                let Some((script, value, created, token)) =
                    find_output(chain, &input.prev.txid, input.prev.vout)
                else {
                    continue;
                };
                if !contract_script_ok(&script) {
                    continue;
                }
                let op = input.prev.clone();
                let action = match &input.witness {
                    Witness::Contract { action, .. } => action_name(&script, *action),
                    _ => "unknown",
                };
                let entry = canary_consensus::UtxoEntry {
                    value,
                    script,
                    height: created,
                    coinbase: false,
                    token,
                };
                let spent = json!({
                    "txid": hex::encode(tx.txid().0),
                    "height": height,
                    "action": action,
                });
                rows.push(contract_row(chain, &op, &entry, "settled", Some(spent)));
                if rows.len() >= limit {
                    return rows;
                }
            }
        }
    }
    rows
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

//! `canary pool-mine`: mine for a pool over Canary stratum.
//!
//! One JSON object per line, in both directions:
//!
//! ```text
//! -> {"id":1,"method":"mining.subscribe","params":["canary/<version>"]}
//! <- {"id":1,"result":["<session>","<extranonce: 4 hex digits>"],"error":null}
//! -> {"id":2,"method":"mining.authorize","params":["<address>[.<worker>]","<password>"]}
//! <- {"id":2,"result":true,"error":null}
//! <- {"id":null,"method":"mining.set_target","params":["<share target: 64 hex digits>"]}
//! <- {"id":null,"method":"mining.notify","params":["<job>","<header hex>",<height>,<clean>]}
//! An optional fifth parameter, when true, binds the lattice reduction into the header.
//! -> {"id":3,"method":"mining.submit","params":["<address>[.<worker>]","<job>","<nonce: 16 hex digits>","<vector>"]}
//! <- {"id":3,"result":true,"error":null}
//! ```
//!
//! The header is the block header with the nonce zeroed and no vector. The
//! top 16 bits of every nonce are the extranonce the pool gave this
//! connection, so two miners never search the same nonce. A nonce is a share
//! when it has a ticket (a short lattice vector) and the block hash is below
//! the share target. The pool repeats that one attempt to check it.
//!
//! The fourth submit parameter is the vector the miner found, as
//! comma-separated integers. With it a pool can refuse a junk share cheaply
//! (`canary_precheck`) before it repeats the attempt. Pools that do not
//! read it ignore it.

use canary_consensus::{Block, Header, SealAttempt};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const NONCE_BITS: u32 = 48;
const LOW_MASK: u64 = (1u64 << NONCE_BITS) - 1;

struct Job {
    id: String,
    header: Header,
    height: u64,
    bind_reduction: bool,
}

struct State {
    user: String,
    job: Mutex<Option<Arc<Job>>>,
    generation: AtomicU64,
    target: Mutex<[u8; 32]>,
    prefix: AtomicU64,
    next: AtomicU64,
    writer: Mutex<Option<TcpStream>>,
    next_id: AtomicU64,
    attempts: AtomicU64,
    tickets: AtomicU64,
    submitted: AtomicU64,
    accepted: AtomicU64,
    rejected: AtomicU64,
    stop: Arc<AtomicBool>,
}

pub struct PoolMineArgs {
    pub pool: String,
    pub user: String,
    pub password: String,
    pub threads: usize,
    pub eco: bool,
}

pub fn run(args: PoolMineArgs, stop: Arc<AtomicBool>) -> Result<(), String> {
    if args.pool.trim().is_empty() {
        return Err("--pool needs host:port".into());
    }
    if args.user.trim().is_empty() {
        return Err("--user needs your payout address, optionally .worker".into());
    }
    let threads = if args.threads == 0 {
        canary_miner::default_threads()
    } else {
        args.threads
    };
    let state = Arc::new(State {
        user: args.user.trim().to_string(),
        job: Mutex::new(None),
        generation: AtomicU64::new(0),
        target: Mutex::new([0u8; 32]),
        prefix: AtomicU64::new(0),
        next: AtomicU64::new(0),
        writer: Mutex::new(None),
        next_id: AtomicU64::new(10),
        attempts: AtomicU64::new(0),
        tickets: AtomicU64::new(0),
        submitted: AtomicU64::new(0),
        accepted: AtomicU64::new(0),
        rejected: AtomicU64::new(0),
        stop,
    });
    println!(
        "pool {}  user {}  threads {}{}",
        args.pool,
        state.user,
        threads,
        if args.eco { "  eco" } else { "" }
    );
    let mut workers = Vec::new();
    for _ in 0..threads {
        let state = state.clone();
        let eco = args.eco;
        workers.push(std::thread::spawn(move || work(&state, eco)));
    }
    let reporter = {
        let state = state.clone();
        std::thread::spawn(move || report(&state))
    };
    while !state.stop.load(Ordering::Relaxed) {
        match session(&state, &args.pool, &args.password) {
            Ok(()) => {}
            Err(err) if err.starts_with("authorize:") => {
                state.stop.store(true, Ordering::Relaxed);
                eprintln!("{err}");
                break;
            }
            Err(err) => eprintln!("pool connection: {err}"),
        }
        *state.job.lock().unwrap() = None;
        *state.writer.lock().unwrap() = None;
        state.generation.fetch_add(1, Ordering::Relaxed);
        for _ in 0..50 {
            if state.stop.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    for worker in workers {
        let _ = worker.join();
    }
    let _ = reporter.join();
    Ok(())
}

fn session(state: &Arc<State>, pool: &str, password: &str) -> Result<(), String> {
    let stream = TcpStream::connect(pool).map_err(|e| e.to_string())?;
    stream.set_nodelay(true).ok();
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .map_err(|e| e.to_string())?;
    let reader = stream.try_clone().map_err(|e| e.to_string())?;
    *state.writer.lock().unwrap() = Some(stream);
    send(
        state,
        json!({"id": 1, "method": "mining.subscribe", "params": [format!("canary/{}", env!("CARGO_PKG_VERSION"))]}),
    )?;
    send(
        state,
        json!({"id": 2, "method": "mining.authorize", "params": [state.user, password]}),
    )?;
    println!("connected to {pool}");
    let mut reader = BufReader::new(reader);
    let mut line = String::new();
    let mut last_message = Instant::now();
    while !state.stop.load(Ordering::Relaxed) {
        line.clear();
        match read_line_capped(&mut reader, &mut line, 2 * 1024 * 1024) {
            Ok(0) => return Err("pool closed the connection".into()),
            Ok(_) => {
                last_message = Instant::now();
                let Ok(message) = serde_json::from_str::<Value>(line.trim()) else {
                    continue;
                };
                handle(state, &message)?;
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                if last_message.elapsed() > Duration::from_secs(600) {
                    return Err("no message from the pool for 10 minutes".into());
                }
            }
            Err(err) => return Err(err.to_string()),
        }
    }
    Ok(())
}

/// Read one line, stopping once `max` bytes have arrived without a newline.
fn read_line_capped(
    reader: &mut impl BufRead,
    line: &mut String,
    max: usize,
) -> std::io::Result<usize> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        if let Some(at) = available.iter().position(|b| *b == b'\n') {
            if buf.len() + at + 1 > max {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "message too large",
                ));
            }
            buf.extend_from_slice(&available[..=at]);
            reader.consume(at + 1);
            break;
        }
        if buf.len() + available.len() > max {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "message too large",
            ));
        }
        let n = available.len();
        buf.extend_from_slice(available);
        reader.consume(n);
    }
    let n = buf.len();
    *line = String::from_utf8_lossy(&buf).into_owned();
    Ok(n)
}

fn handle(state: &Arc<State>, message: &Value) -> Result<(), String> {
    if let Some(method) = message.get("method").and_then(Value::as_str) {
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        match method {
            "mining.set_target" => {
                let target = params
                    .get(0)
                    .and_then(Value::as_str)
                    .and_then(parse_hash)
                    .ok_or("set_target: bad target")?;
                *state.target.lock().unwrap() = target;
            }
            "mining.notify" => {
                let id = params
                    .get(0)
                    .and_then(Value::as_str)
                    .ok_or("notify: job id")?
                    .to_string();
                let header = params
                    .get(1)
                    .and_then(Value::as_str)
                    .and_then(|text| hex::decode(text).ok())
                    .ok_or("notify: header hex")?;
                let header = Block::decode_header(&header).map_err(|e| format!("notify: {e}"))?;
                let height = params.get(2).and_then(Value::as_u64).unwrap_or(0);
                let bind_reduction = params.get(4).and_then(Value::as_bool).unwrap_or(false);
                let new = state
                    .job
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|job| job.height != height)
                    .unwrap_or(true);
                if new {
                    println!("job {id} height {height}");
                }
                *state.job.lock().unwrap() = Some(Arc::new(Job {
                    id,
                    header,
                    height,
                    bind_reduction,
                }));
                state.next.store(start_nonce(), Ordering::Relaxed);
                state.generation.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        return Ok(());
    }
    let id = message.get("id").and_then(Value::as_u64).unwrap_or(0);
    let ok = message
        .get("result")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let error = message
        .get("error")
        .filter(|e| !e.is_null())
        .map(Value::to_string);
    match id {
        1 => {
            let extranonce = message
                .get("result")
                .and_then(|r| r.get(1))
                .and_then(Value::as_str)
                .and_then(|text| u16::from_str_radix(text, 16).ok())
                .ok_or("subscribe: no extranonce")?;
            state.prefix.store(u64::from(extranonce), Ordering::Relaxed);
        }
        2 => {
            if !ok {
                return Err(format!(
                    "authorize: the pool refused {} ({})",
                    state.user,
                    error.unwrap_or_else(|| "no reason".into())
                ));
            }
            println!("authorized");
        }
        _ => {
            if ok {
                state.accepted.fetch_add(1, Ordering::Relaxed);
            } else {
                state.rejected.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "share rejected: {}",
                    error.unwrap_or_else(|| "no reason".into())
                );
            }
        }
    }
    Ok(())
}

fn work(state: &State, eco: bool) {
    canary_miner::lower_priority();
    while !state.stop.load(Ordering::Relaxed) {
        let job = state.job.lock().unwrap().clone();
        let Some(job) = job else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        let generation = state.generation.load(Ordering::Relaxed);
        let prefix = state.prefix.load(Ordering::Relaxed) << NONCE_BITS;
        let mut header = job.header.clone();
        while !state.stop.load(Ordering::Relaxed)
            && state.generation.load(Ordering::Relaxed) == generation
        {
            let began = Instant::now();
            let nonce = prefix | (state.next.fetch_add(1, Ordering::Relaxed) & LOW_MASK);
            state.attempts.fetch_add(1, Ordering::Relaxed);
            if header.attempt_for(nonce, job.bind_reduction) != SealAttempt::Miss {
                state.tickets.fetch_add(1, Ordering::Relaxed);
                let target = *state.target.lock().unwrap();
                if header.hash().0 < target {
                    let id = state.next_id.fetch_add(1, Ordering::Relaxed);
                    let message = json!({
                        "id": id,
                        "method": "mining.submit",
                        "params": [state.user, job.id, format!("{nonce:016x}"), vector_text(&header.vector)],
                    });
                    if send(state, message).is_ok() {
                        state.submitted.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            if eco {
                std::thread::sleep(began.elapsed().saturating_mul(3));
            }
        }
    }
}

/// The share's vector as comma-separated integers.
fn vector_text(vector: &[i64]) -> String {
    vector
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn report(state: &State) {
    let started = Instant::now();
    let mut last = Instant::now();
    while !state.stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(200));
        if last.elapsed() < Duration::from_secs(30) {
            continue;
        }
        last = Instant::now();
        let secs = started.elapsed().as_secs_f64().max(1.0);
        let height = state
            .job
            .lock()
            .unwrap()
            .as_ref()
            .map(|job| job.height)
            .unwrap_or(0);
        println!(
            "height {height}  {:.2} tickets/s  shares {} sent, {} accepted, {} rejected",
            state.tickets.load(Ordering::Relaxed) as f64 / secs,
            state.submitted.load(Ordering::Relaxed),
            state.accepted.load(Ordering::Relaxed),
            state.rejected.load(Ordering::Relaxed),
        );
    }
}

fn send(state: &State, message: Value) -> Result<(), String> {
    let mut slot = state.writer.lock().unwrap();
    let stream = slot.as_mut().ok_or("not connected")?;
    let mut line = message.to_string();
    line.push('\n');
    stream.write_all(line.as_bytes()).map_err(|e| e.to_string())
}

fn parse_hash(text: &str) -> Option<[u8; 32]> {
    hex::decode(text.trim()).ok()?.try_into().ok()
}

/// A fresh low-nonce start per job, so a reconnect does not repeat work.
fn start_nonce() -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    (now ^ (now >> 17)).wrapping_mul(0x9E37_79B9_7F4A_7C15) & (LOW_MASK >> 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// A stand-in pool on localhost: one job on a devnet template, an easy
    /// share target, and every submit checked the way a pool checks it.
    #[test]
    fn pool_mine_submits_shares_that_a_pool_can_verify() {
        use canary_consensus::{Chain, NetworkParams, Script};
        use canary_primitives::{Hash, SchemeId};

        let chain = Chain::open(NetworkParams::devnet());
        let payout = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: Hash::sha3(b"pool-mine-test", &[b"x"]),
            backup_hash: Hash::zero(),
        };
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let mut template = chain.template(payout, 7, time, Vec::new()).unwrap();
        template.header.nonce = 0;
        let header_hex = hex::encode(template.encode_header());
        let header = template.header.clone();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let pool = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let mut verified = 0;
            while verified < 3 {
                line.clear();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                let msg: Value = serde_json::from_str(line.trim()).unwrap();
                let id = msg["id"].clone();
                let reply = match msg["method"].as_str().unwrap() {
                    "mining.subscribe" => {
                        json!({"id": id, "result": ["s1", "00a5"], "error": null})
                    }
                    "mining.authorize" => {
                        assert_eq!(msg["params"][0], "dcanary1test.rig");
                        let auth = json!({"id": id, "result": true, "error": null});
                        writeln!(writer, "{auth}").unwrap();
                        let easy = "ff".repeat(32);
                        writeln!(
                            writer,
                            "{}",
                            json!({"id": null, "method": "mining.set_target", "params": [easy]})
                        )
                        .unwrap();
                        writeln!(writer, "{}", json!({"id": null, "method": "mining.notify", "params": ["j1", header_hex, 1, true]})).unwrap();
                        continue;
                    }
                    "mining.submit" => {
                        assert_eq!(msg["params"][1], "j1");
                        let nonce =
                            u64::from_str_radix(msg["params"][2].as_str().unwrap(), 16).unwrap();
                        assert_eq!(nonce >> NONCE_BITS, 0x00a5, "extranonce prefix");
                        let mut check = header.clone();
                        assert_ne!(check.attempt(nonce), SealAttempt::Miss);
                        // the miner sends the vector it found, which is the
                        // one the full check finds
                        let sent: Vec<i64> = msg["params"][3]
                            .as_str()
                            .unwrap()
                            .split(',')
                            .map(|c| c.parse().unwrap())
                            .collect();
                        assert_eq!(sent, check.vector);
                        verified += 1;
                        json!({"id": id, "result": true, "error": null})
                    }
                    other => panic!("unexpected {other}"),
                };
                writeln!(writer, "{reply}").unwrap();
            }
            verified
        });

        let stop = Arc::new(AtomicBool::new(false));
        let miner_stop = stop.clone();
        let miner = std::thread::spawn(move || {
            run(
                PoolMineArgs {
                    pool: addr,
                    user: "dcanary1test.rig".into(),
                    password: "x".into(),
                    threads: 1,
                    eco: false,
                },
                miner_stop,
            )
        });
        assert_eq!(pool.join().unwrap(), 3);
        stop.store(true, Ordering::Relaxed);
        miner.join().unwrap().unwrap();
    }

    #[test]
    fn capped_line_rejects_a_line_past_the_limit() {
        let data = vec![b'a'; 64];
        let mut reader = BufReader::new(&data[..]);
        let mut line = String::new();
        let err = read_line_capped(&mut reader, &mut line, 16).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let mut reader = BufReader::new(&b"{\"ok\":true}\n"[..]);
        let n = read_line_capped(&mut reader, &mut line, 16).unwrap();
        assert_eq!(n, 12);
        assert_eq!(line, "{\"ok\":true}\n");
    }
}

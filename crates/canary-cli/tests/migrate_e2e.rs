//! Local node plus `canary wallet migrate` across a test ladder activation.

use canary_consensus::{sighash, NetworkParams, OutPoint, Script, Tx, TxIn, TxOut, Witness};
use canary_node::{Node, NodeConfig};
use serde_json::json;
use std::process::Command;
use std::time::{Duration, Instant};

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn wait_until(label: &str, mut pred: impl FnMut() -> bool) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(90) {
        if pred() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("{label} timed out");
}

fn ok_rpc(node: &Node, method: &str, params: serde_json::Value) -> serde_json::Value {
    let reply = node.rpc(method, params).unwrap();
    assert!(reply["error"].is_null(), "{method}: {reply}");
    reply["result"].clone()
}

fn mine_blocks(node: &Node, count: u64) {
    let start = node.height();
    let target = start + count;
    node.limit_mining_to(target);
    node.set_mining(true).unwrap();
    wait_until("blocks mined", || {
        node.height() >= target
            && node
                .rpc("getmempoolinfo", json!([]))
                .ok()
                .and_then(|reply| reply["result"]["size"].as_u64())
                == Some(0)
    });
    node.set_mining(false).unwrap();
    assert_eq!(
        node.height(),
        target,
        "mined {} blocks, expected {count}",
        node.height().saturating_sub(start)
    );
}

fn fund_and_trip_mldsa(node: &Node) {
    let coins = ok_rpc(node, "listunspent", json!([]));
    let pay = 100_000_000u64;
    let fee = 20_000u64;
    let coin = coins
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["spendable"].as_bool() != Some(false))
        .max_by_key(|row| row["amount_feathers"].as_u64().unwrap_or(0))
        .expect("spendable coin");
    let txid = coin["txid"].as_str().unwrap();
    let vout = coin["vout"].as_u64().unwrap() as u32;
    let value = coin["amount_feathers"].as_u64().unwrap();
    assert!(
        value > pay + fee,
        "need a coin large enough to fund the honeypot"
    );
    let change_addr = ok_rpc(node, "getreceivingaddress", json!([]))
        .as_str()
        .unwrap()
        .to_string();
    let change_script = canary_wallet::script_from_address(&change_addr).unwrap();
    let tx = Tx {
        version: 1,
        inputs: vec![TxIn {
            prev: OutPoint {
                txid: canary_primitives::Hash(hex::decode(txid).unwrap().try_into().unwrap()),
                vout,
            },
            sequence: 0,
            witness: Witness::Empty,
        }],
        outputs: vec![
            TxOut {
                value: pay,
                script: Script::Honeypot {
                    scheme: canary_primitives::SchemeId::MlDsa65,
                },
            },
            TxOut {
                value: value - pay - fee,
                script: change_script,
            },
        ],
        lock_time: 0,
        extra: 0,
        output_tokens: Vec::new(),
        token_op: canary_consensus::TokenOp::Transfer,
    };
    let signed = ok_rpc(
        node,
        "signrawtransactionwithwallet",
        json!([hex::encode(tx.encode())]),
    );
    assert_eq!(signed["complete"], true, "{signed}");
    ok_rpc(
        node,
        "sendrawtransaction",
        json!([signed["hex"].as_str().unwrap()]),
    );
    mine_blocks(node, 1);

    let pot = Script::Honeypot {
        scheme: canary_primitives::SchemeId::MlDsa65,
    };
    let pot_hex = hex::encode(pot.encode());
    let (prev, entry) = {
        // Coinbase also pays the active-scheme honeypot, so match the ML-DSA
        // script. Mining can leave the funding transaction below the tip.
        let height = ok_rpc(node, "getblockcount", json!([])).as_u64().unwrap();
        let mut found = None;
        for block_height in (1..=height).rev() {
            let hash = ok_rpc(node, "getblockhash", json!([block_height]));
            let block = ok_rpc(node, "getblock", json!([hash, 2]));
            found = block["tx"].as_array().unwrap().iter().find_map(|tx| {
                tx["vout"].as_array()?.iter().find_map(|out| {
                    if out["scriptPubKey"]["hex"].as_str() == Some(pot_hex.as_str()) {
                        Some((
                            tx["txid"].as_str().unwrap().to_string(),
                            out["n"].as_u64().unwrap() as u32,
                            out["value_feathers"].as_u64().unwrap_or(pay),
                        ))
                    } else {
                        None
                    }
                })
            });
            if found.is_some() {
                break;
            }
        }
        let found = found.expect("ML-DSA honeypot output");
        (
            OutPoint {
                txid: canary_primitives::Hash(hex::decode(found.0).unwrap().try_into().unwrap()),
                vout: found.1,
            },
            found.2,
        )
    };
    let honeypot = canary_crypto::honeypot_test_keypair(
        NetworkParams::devnet().network_id,
        canary_primitives::SchemeId::MlDsa65,
    )
    .unwrap();
    let dest = canary_wallet::script_from_address(&change_addr).unwrap();
    let mut trip = Tx {
        version: 1,
        inputs: vec![TxIn {
            prev,
            sequence: 0,
            witness: Witness::Empty,
        }],
        outputs: vec![TxOut {
            value: entry.saturating_sub(8_000).max(1),
            script: dest,
        }],
        lock_time: 0,
        extra: 0,
        output_tokens: Vec::new(),
        token_op: canary_consensus::TokenOp::Transfer,
    };
    let genesis = {
        let info = ok_rpc(node, "getblockhash", json!([0]));
        let raw = ok_rpc(node, "getblock", json!([info, 0]));
        let bytes = hex::decode(raw.as_str().unwrap()).unwrap();
        canary_consensus::Block::decode(&bytes)
            .unwrap()
            .header
            .hash()
    };
    let msg = sighash(&genesis, &trip, 0, entry, &pot);
    trip.inputs[0].witness = Witness::Standard {
        scheme: honeypot.scheme,
        public: honeypot.public.clone(),
        signature: canary_crypto::sign(honeypot.scheme, &honeypot.secret, &msg.0).unwrap(),
    };
    ok_rpc(
        node,
        "sendrawtransaction",
        json!([hex::encode(trip.encode())]),
    );
    mine_blocks(node, 1);
}

#[test]
fn cli_migrate_sweeps_after_ladder_activation() {
    let dir = std::env::temp_dir().join(format!(
        "canary-cli-migrate-{}-{}",
        std::process::id(),
        now_ms()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let mut params = NetworkParams::devnet();
    // Setup mining can add several blocks per call. Keep activation far
    // enough out that the pre-activation spend check still runs first.
    params.ladder_activation_mtp_ms = Some(params.genesis_time + params.target_spacing_ms * 80);
    let node = Node::start(NodeConfig {
        datadir: dir.clone(),
        rpc_port: 0,
        params,
        fast_kdf: true,
        rpc_password: None,
        seeds: Vec::new(),
        listen_public: false,
        threads: 1,
        eco: false,
        public_addr: None,
        max_peers: 0,
        max_peers_per_ip: 0,
    })
    .expect("devnet starts");
    node.create_wallet("pw").unwrap();
    let port = node.rpc_addr().port().to_string();
    let empty = Command::new(env!("CARGO_BIN_EXE_canary"))
        .args([
            "wallet",
            "migrate",
            "--early",
            "--datadir",
            dir.to_str().unwrap(),
            "--network",
            "devnet",
            "--rpc-port",
            &port,
        ])
        .output()
        .expect("run empty early migrate");
    assert!(!empty.status.success());
    let empty_err = String::from_utf8_lossy(&empty.stderr);
    assert!(
        empty_err.contains("no coins on the active scheme to move"),
        "empty early migrate message: {empty_err}"
    );
    mine_blocks(&node, 4);
    let mldsa = ok_rpc(&node, "getnewaddress", json!(["ml-dsa-65"]))
        .as_str()
        .unwrap()
        .to_string();
    ok_rpc(&node, "sendtoaddress", json!([mldsa, "1"]));
    mine_blocks(&node, 1);
    fund_and_trip_mldsa(&node);
    assert!(
        !ok_rpc(&node, "getblockchaininfo", json!([]))["ladder_active"]
            .as_bool()
            .unwrap(),
        "setup must finish before the test activation time"
    );
    let before = node
        .rpc("sendtoaddress", json!([mldsa, "0.1", "ml-dsa-65"]))
        .unwrap();
    assert!(
        before.get("result").is_none(),
        "tripped ML-DSA stays unspendable before activation: {before}"
    );
    while !ok_rpc(&node, "getblockchaininfo", json!([]))["ladder_active"]
        .as_bool()
        .unwrap()
    {
        mine_blocks(&node, 1);
    }
    let early_too_soon = Command::new(env!("CARGO_BIN_EXE_canary"))
        .args([
            "wallet",
            "migrate",
            "--early",
            "--datadir",
            dir.to_str().unwrap(),
            "--network",
            "devnet",
            "--rpc-port",
            &port,
        ])
        .output()
        .expect("run early migrate before the sweep");
    assert!(
        !early_too_soon.status.success(),
        "early migrate must wait for the sweep"
    );
    let early_too_soon_err = String::from_utf8_lossy(&early_too_soon.stderr);
    assert!(
        early_too_soon_err.contains("sweep coins on a tripped or disabled scheme first"),
        "early migrate message: {early_too_soon_err}"
    );
    let output = Command::new(env!("CARGO_BIN_EXE_canary"))
        .args([
            "wallet",
            "migrate",
            "--datadir",
            dir.to_str().unwrap(),
            "--network",
            "devnet",
            "--rpc-port",
            &port,
        ])
        .output()
        .expect("run canary wallet migrate");
    assert!(
        output.status.success(),
        "cli migrate failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.lines().any(|line| line.len() == 64),
        "cli migrate printed no txid: {stdout}"
    );
    assert!(
        stdout.contains("moved "),
        "cli migrate printed no moved amount: {stdout}"
    );
    mine_blocks(&node, 1);
    let schemes = ok_rpc(&node, "getbalance", json!([]));
    let mldsa_left = schemes["schemes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["scheme"] == "ml-dsa-65")
        .and_then(|row| row["feathers"].as_u64())
        .unwrap_or(0);
    let falcon_left = schemes["schemes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["scheme"] == "falcon-512")
        .and_then(|row| row["feathers"].as_u64())
        .unwrap_or(0);
    assert_eq!(mldsa_left, 0, "{schemes}");
    assert!(falcon_left > 0, "healthy Falcon coins stay put: {schemes}");
    let refused = Command::new(env!("CARGO_BIN_EXE_canary"))
        .args([
            "wallet",
            "migrate",
            "--datadir",
            dir.to_str().unwrap(),
            "--network",
            "devnet",
            "--rpc-port",
            &port,
        ])
        .output()
        .expect("run canary wallet migrate again");
    assert!(
        !refused.status.success(),
        "automatic migrate must not hop healthy Falcon coins"
    );
    let refused_err = String::from_utf8_lossy(&refused.stderr);
    assert!(
        refused_err.contains("nothing to migrate"),
        "automatic migrate message: {refused_err}"
    );
    let early = Command::new(env!("CARGO_BIN_EXE_canary"))
        .args([
            "wallet",
            "migrate",
            "--early",
            "--datadir",
            dir.to_str().unwrap(),
            "--network",
            "devnet",
            "--rpc-port",
            &port,
        ])
        .output()
        .expect("run canary wallet migrate --early");
    assert!(
        early.status.success(),
        "cli early migrate failed: {}",
        String::from_utf8_lossy(&early.stderr)
    );
    let early_out = String::from_utf8_lossy(&early.stdout);
    assert!(
        early_out.contains("moved "),
        "cli early migrate printed no moved amount: {early_out}"
    );
    mine_blocks(&node, 1);
    let schemes = ok_rpc(&node, "getbalance", json!([]));
    let falcon_1024 = schemes["schemes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["scheme"] == "falcon-1024")
        .and_then(|row| row["feathers"].as_u64())
        .unwrap_or(0);
    assert!(
        falcon_1024 > 0,
        "early migrate skips tripped ML-DSA: {schemes}"
    );
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}

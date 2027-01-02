use super::*;
use canary_crypto::{keygen, mnemonic_from_phrase, sign, subseed};
use canary_primitives::{Hash, SchemeId, FEATHERS_PER_CANARY};

/// Filled in after the first deterministic run. A change here means the
/// devnet genesis commitment moved.
const DEVNET_GENESIS: &str = "211831479b14bbe451a6e56317fc3e4b61956105f794dd444026482cb9d2fb08";
const TESTNET_GENESIS: &str = "234d281f21f1ae73262946f87d591a7b2a294d4d41fbf1c2327551ad4ab3c78f";
const MAINNET_GENESIS: &str = "2e3eda3849a528b9496cb3d9c258523dade38bbb1ee1a3e741e959c85d3bb1db";

fn keys_at(master: &[u8; 64], scheme: SchemeId, index: u32) -> canary_crypto::Keypair {
    let seed = subseed(master, scheme, index);
    keygen(scheme, &seed).expect("seeded keygen")
}

struct Wallet {
    falcon: canary_crypto::Keypair,
    backup: canary_crypto::Keypair,
    mldsa: canary_crypto::Keypair,
}

impl Wallet {
    fn new(index: u32) -> Self {
        let parsed = mnemonic_from_phrase(TEST_PHRASE).unwrap();
        let master = parsed.to_seed("");
        Self {
            falcon: keys_at(&master, SchemeId::Falcon512, index),
            backup: keys_at(&master, SchemeId::SlhDsaShake128s, index),
            mldsa: keys_at(&master, SchemeId::MlDsa65, index),
        }
    }

    fn script(&self) -> Script {
        Script::PayToKey {
            scheme: self.falcon.scheme,
            pk_hash: canary_crypto::pk_hash(self.falcon.scheme, &self.falcon.public),
            backup_hash: canary_crypto::backup_hash(&self.backup.public),
        }
    }

    fn mldsa_script(&self) -> Script {
        Script::PayToKey {
            scheme: self.mldsa.scheme,
            pk_hash: canary_crypto::pk_hash(self.mldsa.scheme, &self.mldsa.public),
            backup_hash: canary_crypto::backup_hash(&self.backup.public),
        }
    }
}

const TEST_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

fn stamp(chain: &Chain) -> u64 {
    chain.tip_time() + chain.params().target_spacing_ms
}

fn mine_to(chain: &Chain, payout: Script, extra: u64, txs: Vec<Tx>) -> Block {
    let time = stamp(chain);
    chain
        .mine(payout, extra, time, txs, 48)
        .expect("devnet seal")
}

fn apply(chain: &mut Chain, block: Block) -> Apply {
    let now = block.header.time;
    chain.consider(block, now).expect("block should connect")
}

fn pay(
    chain: &Chain,
    from: &canary_crypto::Keypair,
    prev: OutPoint,
    entry: &UtxoEntry,
    outputs: Vec<TxOut>,
    emergency: bool,
) -> Tx {
    let mut tx = Tx {
        version: 1,
        inputs: vec![TxIn {
            prev,
            sequence: 0,
            witness: Witness::Empty,
        }],
        outputs,
        lock_time: 0,
        extra: 0,
        output_tokens: Vec::new(),
        token_op: TokenOp::Transfer,
    };
    let msg = sighash(&chain.genesis(), &tx, 0, entry.value, &entry.script);
    if emergency {
        let sig = sign(SchemeId::SlhDsaShake128s, &from.secret, &msg.0).unwrap();
        tx.inputs[0].witness = Witness::Emergency {
            public: from.public.clone(),
            signature: sig,
        };
    } else {
        let sig = sign(from.scheme, &from.secret, &msg.0).unwrap();
        tx.inputs[0].witness = Witness::Standard {
            scheme: from.scheme,
            public: from.public.clone(),
            signature: sig,
        };
    }
    tx
}

#[test]
fn address_activity_lists_a_mined_coinbase_and_a_send() {
    let alice = Wallet::new(7);
    let bob = Wallet::new(8);
    let mut chain = Chain::open(NetworkParams::devnet());
    let block = mine_to(&chain, alice.script(), 0, vec![]);
    apply(&mut chain, block);
    let alice_addr = party(&chain, &alice.script());
    let bob_addr = party(&chain, &bob.script());
    let mined = chain.follow_address(&alice_addr).unwrap().newest();
    let (winner, _, _) = split_subsidy(subsidy(1));
    assert_eq!(mined.balance.feathers, winner);
    assert_eq!(mined.moves.len(), 1);
    assert_eq!(mined.moves[0].kind, "mined");
    assert!(!mined.moves[0].pending);
    assert_eq!(mined.moves[0].height, Some(1));
    assert_eq!(mined.moves[0].feathers, winner);
    assert!(!mined.truncated);

    let notes = chain.unspent(&alice.script());
    let (prev, entry) = notes[0].clone();
    let sent = entry.value / 2;
    let tx = pay(
        &chain,
        &alice.falcon,
        prev,
        &entry,
        vec![
            TxOut {
                value: sent,
                script: bob.script(),
            },
            TxOut {
                value: entry.value - sent,
                script: alice.script(),
            },
        ],
        false,
    );
    let block = mine_to(&chain, bob.script(), 1, vec![tx]);
    apply(&mut chain, block);

    let alice_now = chain.follow_address(&alice_addr).unwrap().newest();
    let send = alice_now
        .moves
        .iter()
        .find(|row| row.kind == "sent")
        .expect("send");
    assert_eq!(send.feathers, sent);
    assert_eq!(send.counterparty.as_deref(), Some(bob_addr.as_str()));
    assert_eq!(send.height, Some(2));
    assert!(alice_now.moves.iter().any(|row| row.kind == "mined"));

    let bob_now = chain.follow_address(&bob_addr).unwrap().newest();
    let got = bob_now
        .moves
        .iter()
        .find(|row| row.kind == "received")
        .expect("receive");
    assert_eq!(got.feathers, sent);
    assert_eq!(got.counterparty.as_deref(), Some(alice_addr.as_str()));
    assert!(bob_now.moves.iter().any(|row| row.kind == "mined"));

    // The paged walk is newest-first and must agree with the full forward scan.
    let alice_page = chain.address_history(&alice_addr, 0, 20).unwrap();
    assert_eq!(alice_page.moves, alice_now.moves);
    assert!(!alice_page.has_more);
    let alice_older = chain.address_history(&alice_addr, 1, 20).unwrap();
    assert_eq!(alice_older.moves.len(), 1);
    assert_eq!(alice_older.moves[0].kind, "mined");
    let bob_page = chain.address_history(&bob_addr, 0, 20).unwrap();
    assert_eq!(bob_page.moves, bob_now.moves);
}

fn party(chain: &Chain, script: &Script) -> String {
    script_address(chain.params().hrp, script).expect("address")
}

#[test]
fn emission_matches_the_published_schedule() {
    assert_eq!(main_subsidy(0), INITIAL_SUBSIDY);
    assert_eq!(main_subsidy(HALVING_INTERVAL - 1), INITIAL_SUBSIDY);
    assert_eq!(main_subsidy(HALVING_INTERVAL), INITIAL_SUBSIDY / 2);
    assert_eq!(main_subsidy(29 * HALVING_INTERVAL), 1);
    assert_eq!(main_subsidy(30 * HALVING_INTERVAL), 0);
    assert_eq!(subsidy(0), INITIAL_SUBSIDY + TAIL_SUBSIDY);
    assert_eq!(subsidy(30 * HALVING_INTERVAL), TAIL_SUBSIDY);
    assert_eq!(subsidy(100 * HALVING_INTERVAL), TAIL_SUBSIDY);
    let mut total: u128 = 0;
    let mut era = 0u64;
    loop {
        let reward = main_subsidy(era * HALVING_INTERVAL);
        if reward == 0 {
            break;
        }
        total += reward as u128 * HALVING_INTERVAL as u128;
        era += 1;
        assert!(era < 64);
    }
    let target = 21_000_000u128 * FEATHERS_PER_CANARY as u128;
    assert!(
        total < target,
        "main supply must sit under 21,000,000 CANARY"
    );
    assert!(
        target - total <= FEATHERS_PER_CANARY as u128,
        "main supply is more than 1 CANARY under 21,000,000"
    );
    assert_eq!(total, MAIN_SUPPLY_FEATHERS);
    assert_eq!(target - total, 13_650_000);
    for height in [0u64, 1, HALVING_INTERVAL, 30 * HALVING_INTERVAL] {
        let amount = subsidy(height);
        assert_eq!(amount, main_subsidy(height) + TAIL_SUBSIDY);
        let (winner, bounty, ladder) = split_subsidy(amount);
        assert_eq!(winner + bounty + ladder, amount);
        assert_eq!(bounty, amount * 10 / 100);
        assert_eq!(ladder, amount * 5 / 100);
    }
}

fn hex_bytes(raw: &str) -> Vec<u8> {
    let hex = raw.trim();
    assert!(
        hex.len() % 2 == 0 && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        "pinned hex is not even-length hexadecimal"
    );
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn mainnet_honeypot_keys_match_the_supplied_hex_and_decode() {
    let supplied = [
        include_str!("keys/falcon512.hex"),
        include_str!("keys/mldsa65.hex"),
        include_str!("keys/falcon1024.hex"),
        include_str!("keys/slh128s.hex"),
    ];
    for (i, scheme) in SchemeId::all().into_iter().enumerate() {
        let decoded = hex_bytes(supplied[i]);
        assert_eq!(decoded.as_slice(), MAINNET_HONEYPOT_PUBLIC[i]);
        assert_eq!(decoded.len(), canary_crypto::public_len(scheme));
        canary_crypto::parse_public(scheme, &decoded).expect("public key decodes");
    }
    assert_eq!(
        MAINNET_HEADLINE,
        "2026-12-05 UK backs 11 firms with over 140m pounds for quantum testbeds"
    );
}

#[test]
fn genesis_hashes_stay_pinned() {
    let genesis = NetworkParams::devnet().genesis_block();
    assert!(genesis.header.vector.is_empty());
    assert!(genesis.header.aux.is_zero());
    assert_eq!(genesis.txs[0].outputs[0].script, Script::Null);
    assert_eq!(genesis.txs[0].outputs[0].value, subsidy(0));
    let encoded = genesis.encode();
    assert_eq!(Block::decode(&encoded).unwrap().hash(), genesis.hash());
    let testnet = NetworkParams::testnet().genesis_block();
    let mainnet = NetworkParams::mainnet_draft().genesis_block();
    if DEVNET_GENESIS == "unpinned"
        || TESTNET_GENESIS == "unpinned"
        || MAINNET_GENESIS == "unpinned"
    {
        panic!(
            "pin devnet {} testnet {} mainnet {}",
            genesis.hash(),
            testnet.hash(),
            mainnet.hash()
        );
    }
    assert_eq!(testnet.hash().to_string(), TESTNET_GENESIS);
    assert_eq!(mainnet.hash().to_string(), MAINNET_GENESIS);
    assert_ne!(genesis.hash(), testnet.hash());
    assert_ne!(testnet.hash(), mainnet.hash());
    assert!(matches!(
        genesis.txs[0].outputs[1].script,
        Script::Note(ref bytes) if bytes == b"canary-devnet-1"
    ));
    let commitment = NetworkParams::devnet().honeypot_commitment();
    assert!(matches!(
        genesis.txs[0].outputs[2].script,
        Script::Note(ref bytes) if bytes.as_slice() == commitment.0
    ));
    assert!(NetworkParams::devnet().honeypot_keys_configured());
    assert!(NetworkParams::testnet().honeypot_keys_configured());
    assert!(NetworkParams::mainnet_draft().honeypot_keys_configured());
    assert!(NetworkParams::mainnet_draft().launchable);
    assert_eq!(
        NetworkParams::mainnet_draft().headline,
        "2026-12-05 UK backs 11 firms with over 140m pounds for quantum testbeds"
    );
    assert!(NetworkParams::testnet().launchable);
    assert!(NetworkParams::devnet().launchable);
    assert_eq!(NetworkParams::devnet().hrp, "dcanary");
    assert_eq!(NetworkParams::testnet().hrp, "tcanary");
    assert_eq!(NetworkParams::mainnet_draft().hrp, "canary");
    assert_eq!(NetworkParams::testnet().initial_dimension, 16);
    assert_ne!(
        NetworkParams::devnet().network_id,
        NetworkParams::testnet().network_id
    );
}

#[test]
fn asert_stays_on_schedule_and_ignores_one_fast_block() {
    let params = NetworkParams::testnet();
    let spacing = params.target_spacing_ms;
    let anchor_target = params.initial_target;
    let anchor_time = 1_000_000u64;
    let child = required_work(
        &params,
        &[header_at(0, params.genesis_time)],
    )
    .unwrap();
    assert_eq!(child.lottery_target, anchor_target);
    assert_eq!(child.dimension, params.initial_dimension);
    assert_eq!(child.f_millis, params.initial_f_millis);

    let on_schedule = asert_target(
        &anchor_target,
        anchor_time,
        anchor_time,
        0,
        spacing,
        ASERT_HALF_LIFE_MS,
        &params.target_min,
        &params.target_max,
    );
    assert_eq!(on_schedule, anchor_target);

    let mut time = anchor_time;
    let mut headers = vec![header_at(0, params.genesis_time), header_at(time, time)];
    for _ in 0..20 {
        time += spacing;
        let next = required_work(&params, &headers).unwrap();
        assert_eq!(next.lottery_target, anchor_target);
        headers.push(header_at(time, time));
    }

    let fast = asert_target(
        &anchor_target,
        anchor_time + spacing / 5,
        anchor_time,
        1,
        spacing,
        ASERT_HALF_LIFE_MS,
        &params.target_min,
        &params.target_max,
    );
    let per_mille = target_ratio_permille(&fast, &anchor_target);
    assert!(
        (990..1_010).contains(&per_mille),
        "one fast block moved the target by {per_mille} permille"
    );
    let long = asert_target(
        &anchor_target,
        anchor_time + spacing * 4,
        anchor_time,
        1,
        spacing,
        ASERT_HALF_LIFE_MS,
        &params.target_min,
        &params.target_max,
    );
    let eased = target_ratio_permille(&long, &anchor_target);
    assert!(
        eased < 1_100,
        "a 4x long interval eased the target to {eased} permille"
    );
}

fn header_at(time: u64, _tag: u64) -> Header {
    Header {
        time,
        ..empty_header()
    }
}

fn target_ratio_permille(left: &Hash, right: &Hash) -> u64 {
    use num_bigint::BigUint;
    let l = BigUint::from_bytes_be(&left.0).max(BigUint::from(1u32));
    let r = BigUint::from_bytes_be(&right.0).max(BigUint::from(1u32));
    let q = l * 1_000u32 / r;
    q.to_u32_digits().first().copied().unwrap_or(0) as u64
}

#[test]
fn asert_simulation_reports_block_times() {
    let params = NetworkParams::testnet();
    let spacing = params.target_spacing_ms;
    let anchor = params.initial_target;
    let steady = simulate(&params, &anchor, spacing, &[(500, 1, 1)], 0);
    let steady_stats = sample_stats(&steady);
    eprintln!(
        "asert steady n={} mean_ms={} stdev_ms={} p10={} p50={} p90={}",
        steady.len(),
        steady_stats.mean,
        steady_stats.stdev,
        steady_stats.p10,
        steady_stats.p50,
        steady_stats.p90
    );
    assert_eq!(steady_stats.mean, spacing);
    assert_eq!(steady_stats.stdev, 0);

    let mut jump = simulate(&params, &anchor, spacing, &[(100, 1, 1), (2_000, 10, 1)], 0);
    let jump_tail = sample_stats(&jump.split_off(jump.len() - 200));
    let jump_head = sample_stats(&jump[100..130]);
    eprintln!(
        "asert jump10x first30 mean_ms={} stdev_ms={} p10={} p50={} p90={} last200 mean_ms={} stdev_ms={} p10={} p50={} p90={}",
        jump_head.mean, jump_head.stdev, jump_head.p10, jump_head.p50, jump_head.p90,
        jump_tail.mean, jump_tail.stdev, jump_tail.p10, jump_tail.p50, jump_tail.p90
    );
    assert!(jump_head.mean < spacing / 4, "first intervals after 10x: {}", jump_head.mean);
    assert!(jump_tail.mean > spacing * 8 / 10 && jump_tail.mean < spacing * 12 / 10);

    let mut drop = simulate(&params, &anchor, spacing, &[(100, 1, 1), (800, 1, 10)], 0);
    let drop_tail = sample_stats(&drop.split_off(drop.len() - 100));
    let drop_head = sample_stats(&drop[100..120]);
    eprintln!(
        "asert drop10x first20 mean_ms={} stdev_ms={} p10={} p50={} p90={} last100 mean_ms={} stdev_ms={} p10={} p50={} p90={}",
        drop_head.mean, drop_head.stdev, drop_head.p10, drop_head.p50, drop_head.p90,
        drop_tail.mean, drop_tail.stdev, drop_tail.p10, drop_tail.p50, drop_tail.p90
    );
    assert!(drop_head.mean > spacing * 5, "first intervals after 10x drop: {}", drop_head.mean);
    assert!(drop_tail.mean < spacing * 3, "tail after 10x drop: {}", drop_tail.mean);

    let switched = simulate_on_off(&params, &anchor, spacing, 40, 10 * 60 * 1000, 10 * 60 * 1000);
    let switched_stats = sample_stats(&switched);
    eprintln!(
        "asert onoff n={} mean_ms={} stdev_ms={} p10={} p50={} p90={} max_ms={}",
        switched.len(),
        switched_stats.mean,
        switched_stats.stdev,
        switched_stats.p10,
        switched_stats.p50,
        switched_stats.p90,
        switched.iter().copied().max().unwrap_or(0)
    );
    assert!(switched.iter().any(|dt| *dt > 10 * 60 * 1000));
    assert!(switched.iter().any(|dt| *dt < spacing));
}

struct SampleStats {
    mean: u64,
    stdev: u64,
    p10: u64,
    p50: u64,
    p90: u64,
}

fn sample_stats(samples: &[u64]) -> SampleStats {
    assert!(!samples.is_empty());
    let n = samples.len() as u128;
    let sum: u128 = samples.iter().map(|v| *v as u128).sum();
    let mean = (sum / n) as u64;
    let mut sq: u128 = 0;
    for v in samples {
        let d = *v as i128 - mean as i128;
        sq += (d * d) as u128;
    }
    let stdev = (sq / n).isqrt() as u64;
    let mut ordered = samples.to_vec();
    ordered.sort_unstable();
    let at = |p: usize| ordered[(ordered.len() - 1) * p / 100];
    SampleStats {
        mean,
        stdev,
        p10: at(10),
        p50: at(50),
        p90: at(90),
    }
}

fn simulate(
    params: &NetworkParams,
    anchor: &Hash,
    spacing: u64,
    phases: &[(u64, u64, u64)],
    _pad: u64,
) -> Vec<u64> {
    let mut parent_time = 5_000_000u64;
    let anchor_time = parent_time;
    let mut height_diff = 0u64;
    let mut out = Vec::new();
    for &(count, hr_num, hr_den) in phases {
        for _ in 0..count {
            let target = asert_target(
                anchor,
                parent_time,
                anchor_time,
                height_diff,
                spacing,
                ASERT_HALF_LIFE_MS,
                &params.target_min,
                &params.target_max,
            );
            let dt = deterministic_interval_ms(spacing, anchor, &target, hr_num, hr_den);
            parent_time = parent_time.saturating_add(dt);
            out.push(dt);
            height_diff += 1;
        }
    }
    out
}

fn simulate_on_off(
    params: &NetworkParams,
    anchor: &Hash,
    spacing: u64,
    cycles: u64,
    on_ms: u64,
    off_ms: u64,
) -> Vec<u64> {
    let mut parent_time = 5_000_000u64;
    let anchor_time = parent_time;
    let mut height_diff = 0u64;
    let mut out = Vec::new();
    for _ in 0..cycles {
        let mut spent = 0u64;
        while spent < on_ms {
            let target = asert_target(
                anchor,
                parent_time,
                anchor_time,
                height_diff,
                spacing,
                ASERT_HALF_LIFE_MS,
                &params.target_min,
                &params.target_max,
            );
            let dt = deterministic_interval_ms(spacing, anchor, &target, 1, 1);
            if spent > 0 && spent.saturating_add(dt) > on_ms {
                break;
            }
            parent_time = parent_time.saturating_add(dt);
            out.push(dt);
            height_diff += 1;
            spent = spent.saturating_add(dt);
        }
        parent_time = parent_time.saturating_add(off_ms);
        let target = asert_target(
            anchor,
            parent_time,
            anchor_time,
            height_diff,
            spacing,
            ASERT_HALF_LIFE_MS,
            &params.target_min,
            &params.target_max,
        );
        let dt = deterministic_interval_ms(spacing, anchor, &target, 1, 1);
        let gap = off_ms.saturating_add(dt);
        parent_time = parent_time.saturating_add(dt);
        out.push(gap);
        height_diff += 1;
    }
    out
}

fn empty_header() -> Header {
    Header {
        version: 1,
        network_id: 0,
        prev: Hash::zero(),
        merkle: Hash::zero(),
        tx_count: 0,
        time: 0,
        dimension: 8,
        f_millis: 1_600,
        lottery_target: Hash::zero(),
        nonce: 0,
        aux: Hash::zero(),
        witness_root: Hash::zero(),
        utxo_root: Hash::zero(),
        vector: Vec::new(),
    }
}

#[test]
fn txid_ignores_the_witness() {
    let mut tx = Tx {
        version: 1,
        inputs: vec![TxIn {
            prev: OutPoint {
                txid: Hash::zero(),
                vout: 1,
            },
            sequence: 7,
            witness: Witness::Standard {
                scheme: SchemeId::Falcon512,
                public: vec![1, 2, 3],
                signature: vec![4, 5],
            },
        }],
        outputs: vec![TxOut {
            value: 5,
            script: Script::Null,
        }],
        lock_time: 0,
        extra: 0,
        output_tokens: Vec::new(),
        token_op: TokenOp::Transfer,
    };
    let id = tx.txid();
    tx.inputs[0].witness = Witness::Empty;
    assert_eq!(tx.txid(), id);
}

#[test]
fn payment_confirms_and_a_heavier_fork_replaces_it() {
    let wallet = Wallet::new(0);
    let alice = Wallet::new(1);
    let miner = wallet.script();
    let mut chain = Chain::open(NetworkParams::devnet());
    let b1 = mine_to(&chain, miner.clone(), 0, vec![]);
    apply(&mut chain, b1);
    let (prev, entry) = chain.unspent(&miner)[0].clone();
    assert!(entry.coinbase);
    let tx = pay(
        &chain,
        &wallet.falcon,
        prev.clone(),
        &entry,
        vec![TxOut {
            value: entry.value,
            script: alice.script(),
        }],
        false,
    );
    let b2 = mine_to(&chain, miner.clone(), 1, vec![tx.clone()]);
    let applied = apply(&mut chain, b2.clone());
    assert_eq!(applied.result, ApplyResult::Extended);
    assert_eq!(chain.balance(&alice.script()), entry.value);
    assert_eq!(chain.balance(&miner), split_subsidy(subsidy(2)).0);
    assert_eq!(chain.tx_block(&tx.txid()), Some(b2.hash()));

    let b1_saved = chain.block(&chain.canon_hashes()[1]).unwrap().clone();
    let mut stripped = b2.clone();
    stripped.strip_witnesses();
    assert_eq!(stripped.txs[1].txid(), tx.txid());
    let mut replay = Chain::open(NetworkParams::devnet());
    replay
        .consider_stored(b1_saved.clone(), b1_saved.header.time)
        .unwrap();
    assert!(
        replay
            .consider_stored(stripped.clone(), stripped.header.time)
            .is_err(),
        "a body with its witnesses removed no longer replays"
    );
    let mut full = Chain::open(NetworkParams::devnet());
    full.consider_stored(b1_saved.clone(), b1_saved.header.time)
        .unwrap();
    full.consider_stored(b2.clone(), b2.header.time).unwrap();
    assert_eq!(full.balance(&alice.script()), entry.value);
    let mut reject = Chain::open(NetworkParams::devnet());
    let b1_time = b1_saved.header.time;
    reject.consider(b1_saved, b1_time).unwrap();
    let stripped_time = stripped.header.time;
    assert!(reject.consider(stripped, stripped_time).is_err());

    let parent = chain.header_at(1).unwrap().clone();
    let parent_hash = parent.hash();
    let b2b = chain
        .mine_on(
            &parent_hash,
            miner.clone(),
            9,
            parent.time + chain.params().target_spacing_ms,
            vec![],
            48,
        )
        .unwrap();
    let side = chain.consider(b2b.clone(), b2b.header.time).unwrap();
    let b3b = chain
        .mine_on(
            &b2b.hash(),
            miner.clone(),
            10,
            b2b.header.time + chain.params().target_spacing_ms,
            vec![],
            48,
        )
        .unwrap();
    let reorg = chain.consider(b3b.clone(), b3b.header.time).unwrap();
    assert!(
        matches!(
            (side.result, reorg.result),
            (ApplyResult::Side, ApplyResult::Reorg)
                | (ApplyResult::Reorg, ApplyResult::Extended)
                | (ApplyResult::Reorg, ApplyResult::Reorg)
        ),
        "side {:?}, reorg {:?}",
        side.result,
        reorg.result
    );
    assert_eq!(chain.tip(), b3b.hash());
    assert_eq!(chain.height(), 3);
    assert_eq!(chain.balance(&alice.script()), 0);
    assert!(chain.tx_block(&tx.txid()).is_none());
    assert!(chain.utxo(&prev).is_some(), "spent input returns on reorg");
    assert_eq!(chain.canary().max_solved, 8);
    assert_eq!(chain.canary().status(chain.params()), CanaryStatus::Green);
}

#[test]
fn red_canary_opens_a_migration_window_then_disables_falcon() {
    let mut params = NetworkParams::devnet();
    params.param_dim[SchemeId::Falcon512 as u8 as usize] = 16;
    params.migration_window = 2;
    let wallet = Wallet::new(2);
    let next = Wallet::new(3);
    let mut chain = Chain::open(params);
    let b1 = mine_to(&chain, wallet.script(), 0, vec![]);
    apply(&mut chain, b1);
    assert_eq!(chain.canary().status(chain.params()), CanaryStatus::Red);
    assert_eq!(chain.canary().migration_deadline, Some(3));

    let notes = chain.unspent(&wallet.script());
    let (prev, entry) = notes[0].clone();
    let half = entry.value / 2;
    let split = pay(
        &chain,
        &wallet.falcon,
        prev,
        &entry,
        vec![
            TxOut {
                value: half,
                script: wallet.script(),
            },
            TxOut {
                value: entry.value - half,
                script: wallet.script(),
            },
        ],
        false,
    );
    let block = mine_to(&chain, wallet.script(), 1, vec![split]);
    apply(&mut chain, block);
    assert!(!chain.canary().disabled[0]);

    let mut outs = chain.unspent(&wallet.script());
    outs.retain(|(_, e)| !e.coinbase);
    assert_eq!(outs.len(), 2);
    let (e_prev, e_entry) = outs[0].clone();
    let (p_prev, p_entry) = outs[1].clone();
    let emergency = pay(
        &chain,
        &wallet.backup,
        e_prev,
        &e_entry,
        vec![TxOut {
            value: e_entry.value,
            script: next.mldsa_script(),
        }],
        true,
    );
    let block = mine_to(&chain, wallet.script(), 2, vec![emergency]);
    apply(&mut chain, block);
    assert!(chain.canary().disabled[SchemeId::Falcon512 as u8 as usize]);
    assert_eq!(chain.canary().active, SchemeId::MlDsa65);
    assert_eq!(chain.balance(&next.mldsa_script()), e_entry.value);

    let rejected = pay(
        &chain,
        &wallet.falcon,
        p_prev.clone(),
        &p_entry,
        vec![TxOut {
            value: p_entry.value,
            script: wallet.script(),
        }],
        false,
    );
    let err = chain.mine(wallet.script(), 3, stamp(&chain), vec![rejected], 8);
    assert_eq!(err, Err(Error::Witness));
    assert_eq!(chain.height(), 3);

    let saved = pay(
        &chain,
        &wallet.backup,
        p_prev,
        &p_entry,
        vec![TxOut {
            value: p_entry.value,
            script: next.mldsa_script(),
        }],
        true,
    );
    let block = mine_to(&chain, next.mldsa_script(), 4, vec![saved]);
    apply(&mut chain, block);
    assert!(chain.balance(&next.mldsa_script()) > e_entry.value);
}

#[test]
fn emergency_spend_is_rejected_while_the_canary_is_green() {
    let wallet = Wallet::new(4);
    let mut chain = Chain::open(NetworkParams::devnet());
    let block = mine_to(&chain, wallet.script(), 0, vec![]);
    apply(&mut chain, block);
    let (prev, entry) = chain.unspent(&wallet.script())[0].clone();
    let tx = pay(
        &chain,
        &wallet.backup,
        prev,
        &entry,
        vec![TxOut {
            value: entry.value,
            script: wallet.script(),
        }],
        true,
    );
    assert_eq!(
        chain.mine(wallet.script(), 1, stamp(&chain), vec![tx], 8),
        Err(Error::Witness)
    );
}

#[test]
fn null_genesis_output_cannot_be_spent() {
    let wallet = Wallet::new(5);
    let chain = Chain::open(NetworkParams::devnet());
    let genesis_script = Script::Null;
    let (prev, entry) = chain.unspent(&genesis_script)[0].clone();
    let tx = Tx {
        version: 1,
        inputs: vec![TxIn {
            prev,
            sequence: 0,
            witness: Witness::Empty,
        }],
        outputs: vec![TxOut {
            value: entry.value,
            script: wallet.script(),
        }],
        lock_time: 0,
        extra: 0,
        output_tokens: Vec::new(),
        token_op: TokenOp::Transfer,
    };
    let _ = tx.txid();
    let block = {
        let time = stamp(&chain);
        // The coinbase is valid; the null spend is not. mine() simulates first.
        chain.mine(wallet.script(), 0, time, vec![tx], 8)
    };
    assert_eq!(block, Err(Error::Witness));
}

#[test]
fn a_timestamp_past_the_future_limit_is_rejected() {
    let mut chain = Chain::open(NetworkParams::devnet());
    let payout = Script::PayToKey {
        scheme: SchemeId::Falcon512,
        pk_hash: Hash::zero(),
        backup_hash: Hash::zero(),
    };
    let time = chain.tip_time() + chain.params().target_spacing_ms;
    let block = chain.mine(payout, 1, time, vec![], 48).unwrap();
    let now = time - chain.params().max_future_ms - 1;
    assert_eq!(chain.consider(block, now).unwrap_err(), Error::Time);
}

#[test]
fn honeypot_spend_turns_falcon_red_and_opens_the_backup() {
    let wallet = Wallet::new(6);
    let params = NetworkParams::devnet();
    let honeypot = canary_crypto::honeypot_test_keypair(params.network_id, SchemeId::Falcon512)
        .unwrap();
    assert_eq!(
        honeypot.public,
        params.honeypot_key(SchemeId::Falcon512),
        "the devnet honeypot is the published test key"
    );
    let mut chain = Chain::open(params);
    let b1 = mine_to(&chain, wallet.script(), 0, vec![]);
    apply(&mut chain, b1);
    let pot_script = Script::Honeypot {
        scheme: SchemeId::Falcon512,
    };
    let (pot_prev, pot_entry) = chain.unspent(&pot_script)[0].clone();
    let spend = pay(
        &chain,
        &honeypot,
        pot_prev,
        &pot_entry,
        vec![TxOut {
            value: pot_entry.value,
            script: wallet.script(),
        }],
        false,
    );
    let b2 = mine_to(&chain, wallet.script(), 1, vec![spend]);
    apply(&mut chain, b2);
    assert!(chain.canary().tripped[SchemeId::Falcon512 as u8 as usize]);
    assert_eq!(chain.canary().status(chain.params()), CanaryStatus::Red);
    assert_eq!(
        chain.canary().migration_deadline,
        Some(2 + chain.params().migration_window)
    );

    let (prev, entry) = chain
        .unspent(&wallet.script())
        .into_iter()
        .find(|(_, e)| !e.coinbase || e.height == 1)
        .unwrap();
    let rejected = pay(
        &chain,
        &wallet.falcon,
        prev.clone(),
        &entry,
        vec![TxOut {
            value: entry.value,
            script: wallet.script(),
        }],
        false,
    );
    assert_eq!(
        chain.mine(wallet.script(), 2, stamp(&chain), vec![rejected], 8),
        Err(Error::Witness)
    );
    let emergency = pay(
        &chain,
        &wallet.backup,
        prev,
        &entry,
        vec![TxOut {
            value: entry.value,
            script: wallet.script(),
        }],
        true,
    );
    let block = mine_to(&chain, wallet.script(), 3, vec![emergency]);
    apply(&mut chain, block);
    assert!(chain.balance(&wallet.script()) >= entry.value);
}

#[test]
fn consensus_sources_have_no_floating_point_tokens() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for entry in std::fs::read_dir(&root).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let stripped = strip_comments(&text);
        for bits in [32, 64] {
            let token = format!("f{bits}");
            assert!(
                !stripped.contains(&token),
                "{} contains {token}",
                path.display()
            );
        }
    }
}

#[test]
fn coinbase_extra_commits_the_height_once_the_rule_starts() {
    let mut loose = NetworkParams::devnet();
    loose.coinbase_unique_from = 10_000;
    let mut strict = loose.clone();
    strict.coinbase_unique_from = 2;
    let payout = Wallet::new(3).script();

    let mut loose_chain = Chain::open(loose);
    let first = mine_to(&loose_chain, payout.clone(), 1, vec![]);
    apply(&mut loose_chain, first.clone());
    let second = mine_to(&loose_chain, payout.clone(), 1, vec![]);
    apply(&mut loose_chain, second.clone());
    assert_eq!(first.txs[0].extra, 1);
    assert_eq!(second.txs[0].extra, 1);
    assert_eq!(first.txs[0].txid(), second.txs[0].txid());

    let mut strict_chain = Chain::open(strict.clone());
    apply(&mut strict_chain, first.clone());
    let err = strict_chain
        .consider(second.clone(), second.header.time)
        .expect_err("old extra at the new height");
    assert_eq!(err, Error::Coinbase);

    let mut tagged = Chain::open(strict);
    let earlier = mine_to(&tagged, payout.clone(), 1, vec![]);
    apply(&mut tagged, earlier.clone());
    let later = mine_to(&tagged, payout, 1, vec![]);
    apply(&mut tagged, later.clone());
    assert_eq!(earlier.txs[0].extra, 1);
    assert_eq!(later.txs[0].extra >> 32, 2);
    assert_ne!(earlier.txs[0].txid(), later.txs[0].txid());

    assert_eq!(COINBASE_UNIQUE_FROM, 1);
    assert!(coinbase_extra_ok(COINBASE_UNIQUE_FROM, 0, 0));
    assert!(!coinbase_extra_ok(COINBASE_UNIQUE_FROM, 1, 1));
    assert!(coinbase_extra_ok(
        COINBASE_UNIQUE_FROM,
        1,
        tag_coinbase_extra(COINBASE_UNIQUE_FROM, 1, 1)
    ));

    let mut restarted = Chain::open(NetworkParams::devnet());
    assert_eq!(restarted.params().coinbase_unique_from, 1);
    let err = restarted
        .consider(first.clone(), first.header.time)
        .expect_err("a plain counter is not a height-1 coinbase");
    assert_eq!(err, Error::Coinbase);
    assert_eq!(restarted.height(), 0);
    let payout = Wallet::new(4).script();
    let one = mine_to(&restarted, payout.clone(), 1, vec![]);
    apply(&mut restarted, one.clone());
    let two = mine_to(&restarted, payout, 1, vec![]);
    apply(&mut restarted, two.clone());
    assert_eq!(one.txs[0].extra >> 32, 1);
    assert_eq!(two.txs[0].extra >> 32, 2);
    assert_ne!(one.txs[0].txid(), two.txs[0].txid());
}

#[test]
fn an_old_coinbase_is_not_kept_as_a_side_block() {
    let payout = Wallet::new(8).script();
    let mut live = Chain::open(NetworkParams::devnet());
    let first = mine_to(&live, payout.clone(), 1, vec![]);
    apply(&mut live, first);
    let second = mine_to(&live, payout.clone(), 1, vec![]);
    apply(&mut live, second);
    assert_eq!(live.height(), 2);

    let mut old_params = NetworkParams::devnet();
    old_params.coinbase_unique_from = 10_000;
    let old = Chain::open(old_params);
    let foreign = mine_to(&old, payout, 1, vec![]);
    let hash = foreign.hash();
    let err = live
        .consider(foreign, live.tip_time())
        .expect_err("old extra must fail before it is stored");
    assert_eq!(err, Error::Coinbase);
    assert!(live.block(&hash).is_none());
    assert!(live.resting_blocks().iter().all(|block| block.hash() != hash));
    assert_eq!(live.height(), 2);
}

#[test]
fn a_longer_competing_branch_replaces_the_shorter_one() {
    let payout = Wallet::new(11).script();
    let mut short = Chain::open(NetworkParams::devnet());
    let short_one = mine_to(&short, payout.clone(), 1, vec![]);
    apply(&mut short, short_one);
    let short_two = mine_to(&short, payout.clone(), 2, vec![]);
    apply(&mut short, short_two);
    assert_eq!(short.height(), 2);

    let mut long = Chain::open(NetworkParams::devnet());
    let long_one = mine_to(&long, payout.clone(), 3, vec![]);
    apply(&mut long, long_one);
    let long_two = mine_to(&long, payout.clone(), 4, vec![]);
    apply(&mut long, long_two);
    let long_three = mine_to(&long, payout.clone(), 5, vec![]);
    apply(&mut long, long_three);
    assert_eq!(long.height(), 3);

    let mut switched = false;
    for hash in long.canon_hashes().into_iter().skip(1) {
        let block = long.block(&hash).unwrap().clone();
        let applied = short.consider(block, long.tip_time()).unwrap();
        if applied.result == ApplyResult::Reorg {
            switched = true;
        }
    }
    assert!(switched);
    assert_eq!(short.height(), 3);
    assert_eq!(short.tip(), long.tip());
}

#[test]
fn equal_work_keeps_the_lower_header_hash() {
    let payout = Wallet::new(12).script();
    let mut base = Chain::open(NetworkParams::devnet());
    let parent = mine_to(&base, payout.clone(), 1, vec![]);
    apply(&mut base, parent.clone());
    let time = stamp(&base);
    let left = base
        .mine_on(&parent.hash(), payout.clone(), 2, time, vec![], 64)
        .unwrap();
    let right = base
        .mine_on(&parent.hash(), payout, 3, time, vec![], 64)
        .unwrap();
    let (low, high) = if left.hash() < right.hash() {
        (left, right)
    } else {
        (right, left)
    };

    let mut chain = Chain::open(NetworkParams::devnet());
    apply(&mut chain, parent.clone());
    let first = chain.consider(high.clone(), high.header.time).unwrap();
    assert_eq!(first.result, ApplyResult::Extended);
    let second = chain.consider(low.clone(), low.header.time).unwrap();
    assert_eq!(second.result, ApplyResult::Reorg);
    assert_eq!(chain.tip(), low.hash());

    let mut other = Chain::open(NetworkParams::devnet());
    apply(&mut other, parent);
    apply(&mut other, low.clone());
    let stay = other.consider(high.clone(), high.header.time).unwrap();
    assert_eq!(stay.result, ApplyResult::Side);
    assert_eq!(other.tip(), low.hash());
}

#[test]
fn stored_replay_matches_full_verification_and_is_fast() {
    let wallet = Wallet::new(0);
    let miner = wallet.script();
    let mut live = Chain::open(NetworkParams::devnet());
    let mut blocks = Vec::new();
    for extra in 0..8 {
        let block = mine_to(&live, miner.clone(), extra, vec![]);
        apply(&mut live, block.clone());
        blocks.push(block);
    }

    let mut full = Chain::open(NetworkParams::devnet());
    let full_started = std::time::Instant::now();
    for block in &blocks {
        full.consider(block.clone(), block.header.time).unwrap();
    }
    let full_elapsed = full_started.elapsed();

    let mut stored = Chain::open(NetworkParams::devnet());
    let stored_started = std::time::Instant::now();
    for block in &blocks {
        stored
            .consider_stored(block.clone(), block.header.time)
            .unwrap();
    }
    let stored_elapsed = stored_started.elapsed();

    assert_eq!(stored.tip(), full.tip());
    assert_eq!(stored.tip(), live.tip());
    assert_eq!(stored.height(), live.height());
    assert_eq!(stored.tip_work(), full.tip_work());
    assert_eq!(stored.tip_work(), live.tip_work());
    let mut live_utxo: Vec<_> = live
        .utxos()
        .map(|(op, entry)| (op.clone(), entry.clone()))
        .collect();
    let mut stored_utxo: Vec<_> = stored
        .utxos()
        .map(|(op, entry)| (op.clone(), entry.clone()))
        .collect();
    live_utxo.sort_by(|a, b| a.0.txid.cmp(&b.0.txid).then(a.0.vout.cmp(&b.0.vout)));
    stored_utxo.sort_by(|a, b| a.0.txid.cmp(&b.0.txid).then(a.0.vout.cmp(&b.0.vout)));
    assert_eq!(stored_utxo, live_utxo);
    assert!(
        stored_elapsed < full_elapsed,
        "stored replay {stored_elapsed:?} was not faster than full verify {full_elapsed:?}"
    );
}

#[test]
fn untrusted_blocks_still_reject_invalid_proof_of_work() {
    let wallet = Wallet::new(0);
    let mut chain = Chain::open(NetworkParams::devnet());
    let mut block = mine_to(&chain, wallet.script(), 0, vec![]);
    block.header.vector[0] = block.header.vector[0].saturating_add(1);
    let err = chain
        .consider(block.clone(), block.header.time)
        .expect_err("tampered proof must fail full verification");
    assert!(
        matches!(err, crate::Error::Pow) || err.to_string().to_lowercase().contains("pow"),
        "{err}"
    );
    assert_eq!(chain.height(), 0);
}

fn strip_comments(src: &str) -> String {
    let mut out = String::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// Difficulty upgrade

fn target_int(target: &Hash) -> num_bigint::BigUint {
    num_bigint::BigUint::from_bytes_be(&target.0)
}

fn without_upgrade(params: &NetworkParams) -> NetworkParams {
    let mut old = params.clone();
    old.difficulty_upgrade = None;
    old
}

/// Small deterministic generator for test timestamps.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self, bound: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % bound.max(1)
    }
}

/// Appends a header at `time` whose target is the one `params` requires.
fn push_header(params: &NetworkParams, headers: &mut Vec<Header>, time: u64) -> WorkParams {
    let work = required_work(params, headers).unwrap();
    headers.push(Header {
        time,
        lottery_target: work.lottery_target,
        ..empty_header()
    });
    work
}

#[test]
fn difficulty_upgrade_is_set_for_mainnet_and_testnet_only() {
    let upgrade = DifficultyUpgrade::launch();
    // 2026-12-24 09:00:00 UTC is day 20,811 after 1970-01-01, plus 9 hours.
    assert_eq!(
        DIFFICULTY_UPGRADE_MTP_MS,
        20_811 * 86_400_000 + 9 * 60 * 60 * 1000
    );
    assert_eq!(upgrade.activation_mtp_ms, DIFFICULTY_UPGRADE_MTP_MS);
    assert_eq!(
        target_int(&upgrade.target_min),
        num_bigint::BigUint::from(1u32)
    );
    assert_eq!(
        NetworkParams::mainnet_draft().difficulty_upgrade,
        Some(upgrade)
    );
    assert_eq!(NetworkParams::testnet().difficulty_upgrade, Some(upgrade));
    assert_eq!(NetworkParams::devnet().difficulty_upgrade, None);
    // The launch ceiling is unchanged: about one hash in 2^20.
    let mainnet = NetworkParams::mainnet_draft();
    assert_eq!(lottery_odds(&mainnet.target_min), "1048576");
}

#[test]
fn difficulty_upgrade_leaves_blocks_before_activation_unchanged() {
    let params = NetworkParams::mainnet_draft();
    let old = without_upgrade(&params);
    let spacing = params.target_spacing_ms;
    let mut rng = Lcg(7);
    let mut headers = vec![header_at(params.genesis_time, 0)];
    let mut time = 1_797_531_848_780u64;
    let mut capped = 0;
    for i in 0..3_000u64 {
        // Mostly fast blocks, so the ceiling is reached, with slow ones mixed in.
        let dt = if i % 50 == 49 {
            spacing * (1 + rng.next(20))
        } else {
            1 + rng.next(spacing / 10)
        };
        let new = required_work(&params, &headers).unwrap();
        let reference = required_work(&old, &headers).unwrap();
        assert_eq!(new, reference, "height {}", headers.len());
        if new.lottery_target == params.target_min {
            capped += 1;
        }
        headers.push(Header {
            time,
            lottery_target: new.lottery_target,
            ..empty_header()
        });
        time += dt;
    }
    assert!(median_time_past(&headers) < DIFFICULTY_UPGRADE_MTP_MS);
    assert!(
        capped > 100,
        "the test chain reached the ceiling {capped} times"
    );
}

#[test]
fn difficulty_upgrade_boundary_is_0900_utc_on_24_dec_2026() {
    // 2026-12-24 09:00:00 UTC.
    assert_eq!(DIFFICULTY_UPGRADE_MTP_MS, 1_798_102_800_000);
    assert_eq!(
        DIFFICULTY_UPGRADE_MTP_MS,
        20_811 * 86_400_000 + 9 * 60 * 60 * 1000
    );

    let params = NetworkParams::mainnet_draft();
    let old = without_upgrade(&params);
    let activation = DIFFICULTY_UPGRADE_MTP_MS;
    let old_cap = target_int(&params.target_min);
    // Fast 8-second blocks so the launch rule is sitting on the old ceiling
    // when median time past reaches 09:00 UTC.
    let fast = 8_000u64;
    let mut headers = vec![header_at(params.genesis_time, 0)];
    let mut time = activation - 2_500 * fast;
    while median_time_past(&headers) < activation {
        let reference = required_work(&old, &headers).unwrap();
        let work = push_header(&params, &mut headers, time);
        assert_eq!(
            work,
            reference,
            "parent MTP {} is still before 09:00 UTC",
            median_time_past(&headers)
        );
        time += fast;
    }
    // The parent of the next block is the first header whose MTP is at least
    // 09:00 UTC. One millisecond earlier, the launch rule still applied.
    assert!(median_time_past(&headers) >= activation);
    let before_anchor = &headers[..headers.len() - 1];
    assert!(median_time_past(before_anchor) < activation);
    assert_eq!(
        required_work(&params, before_anchor).unwrap(),
        required_work(&old, before_anchor).unwrap()
    );

    let anchor = headers.last().unwrap().clone();
    assert_eq!(anchor.lottery_target, params.target_min);
    let child = push_header(&params, &mut headers, time);
    assert_eq!(
        child.lottery_target, anchor.lottery_target,
        "the first block after activation keeps the anchor target"
    );
    time += fast;
    for _ in 0..200 {
        push_header(&params, &mut headers, time);
        time += fast;
    }
    let harder = required_work(&params, &headers).unwrap();
    assert!(
        target_int(&harder.lottery_target) < old_cap,
        "difficulty after the upgrade should be able to exceed 1 in 1,048,576"
    );
    assert_eq!(
        required_work(&old, &headers).unwrap().lottery_target,
        params.target_min
    );
}

#[test]
fn difficulty_upgrade_reanchors_at_the_first_block_past_activation() {
    let mut params = NetworkParams::mainnet_draft();
    let spacing = params.target_spacing_ms;
    let start = 1_797_531_848_780u64;
    // Blocks every 8 seconds: 15 times faster than the schedule.
    let fast = 8_000u64;
    let activation = start + 2_500 * fast;
    params.difficulty_upgrade = Some(DifficultyUpgrade {
        activation_mtp_ms: activation,
        ..DifficultyUpgrade::launch()
    });
    let old = without_upgrade(&params);
    let old_cap = target_int(&params.target_min);

    let mut headers = vec![header_at(params.genesis_time, 0)];
    let mut time = start;
    while median_time_past(&headers) < activation {
        let reference = required_work(&old, &headers).unwrap();
        let work = push_header(&params, &mut headers, time);
        assert_eq!(work, reference);
        time += fast;
    }
    // The last header pushed is the anchor: the first with a median time past
    // at or after activation. Before it, the chain sat at the old ceiling.
    let anchor_height = headers.len() - 1;
    let anchor = headers[anchor_height].clone();
    assert!(median_time_past(&headers[..anchor_height]) < activation);
    assert_eq!(anchor.lottery_target, params.target_min);

    // The anchor's child keeps the anchor's target.
    let child = push_header(&params, &mut headers, time);
    assert_eq!(child.lottery_target, anchor.lottery_target);
    time += fast;

    // Fast blocks now make the target harder than the old ceiling.
    for _ in 0..200 {
        push_header(&params, &mut headers, time);
        time += fast;
    }
    let after_fast = required_work(&params, &headers).unwrap();
    assert!(target_int(&after_fast.lottery_target) < old_cap);
    // The launch rule would still give the old ceiling.
    assert_eq!(
        required_work(&old, &headers).unwrap().lottery_target,
        params.target_min
    );

    // The anchor of every later block stays the same.
    let found = (1..headers.len())
        .find(|&i| median_time_past(&headers[..=i]) >= activation)
        .unwrap();
    assert_eq!(found, anchor_height);

    // No schedule debt from before the anchor: slow blocks after the upgrade
    // ease the target past the old ceiling, while the launch rule stays at the
    // ceiling because it still counts the chain days ahead.
    // 202 blocks at 8 s put the chain about 6.3 hours ahead of the new
    // schedule; 100 blocks at 4 spacings put it about 3.7 hours behind.
    for _ in 0..100 {
        time += spacing * 4;
        push_header(&params, &mut headers, time);
    }
    let eased = required_work(&params, &headers).unwrap();
    assert!(target_int(&eased.lottery_target) > old_cap);
    assert_eq!(
        required_work(&old, &headers).unwrap().lottery_target,
        params.target_min
    );
}

/// Block intervals from a chain with constant hashrate `rate` (relative to
/// the hashrate that solves `reference` once per spacing), with ASERT
/// anchored at (`anchor_target`, `anchor_time`), starting from a parent
/// `height_diff` blocks above the anchor at `parent_time`.
#[allow(clippy::too_many_arguments)]
fn simulate_anchored(
    anchor_target: &Hash,
    anchor_time: u64,
    mut height_diff: u64,
    mut parent_time: u64,
    spacing: u64,
    target_min: &Hash,
    target_max: &Hash,
    reference: &Hash,
    rate: (u64, u64),
    count: usize,
) -> Vec<u64> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let target = asert_target(
            anchor_target,
            parent_time,
            anchor_time,
            height_diff,
            spacing,
            ASERT_HALF_LIFE_MS,
            target_min,
            target_max,
        );
        let dt = deterministic_interval_ms(spacing, reference, &target, rate.0, rate.1);
        parent_time = parent_time.saturating_add(dt);
        height_diff += 1;
        out.push(dt);
    }
    out
}

#[test]
fn difficulty_upgrade_brings_block_times_back_to_the_spacing() {
    let params = NetworkParams::mainnet_draft();
    let upgrade = DifficultyUpgrade::launch();
    let spacing = params.target_spacing_ms;
    let cap = params.target_min;
    // A network 15 times stronger than the old ceiling expects, already 150
    // hours ahead of schedule (mainnet at height 8,670).
    let behind_ms = 150 * 60 * 60 * 1000u64;
    let height_diff = 8_669u64;
    let anchor_time = 1_000_000_000u64;
    let parent_time = anchor_time + spacing * height_diff - behind_ms;

    let launch_rule = simulate_anchored(
        &params.initial_target,
        anchor_time,
        height_diff - 1,
        parent_time,
        spacing,
        &params.target_min,
        &params.target_max,
        &cap,
        (15, 1),
        3_000,
    );
    let stuck = sample_stats(&launch_rule);
    eprintln!("launch rule at 15x the ceiling: mean_ms={}", stuck.mean);
    assert_eq!(stuck.mean, spacing / 15);

    let upgraded = simulate_anchored(
        &cap,
        parent_time,
        0,
        parent_time,
        spacing,
        &upgrade.target_min,
        &params.target_max,
        &cap,
        (15, 1),
        3_000,
    );
    let head = sample_stats(&upgraded[..100]);
    let tail = sample_stats(&upgraded[upgraded.len() - 500..]);
    eprintln!(
        "upgrade at 15x the ceiling: first100 mean_ms={} last500 mean_ms={} p10={} p90={}",
        head.mean, tail.mean, tail.p10, tail.p90
    );
    assert!(head.mean < spacing / 5);
    assert!(tail.mean > spacing * 9 / 10 && tail.mean < spacing * 11 / 10);

    // If that hashrate then drops 150 times, the upgraded rule eases by one
    // halving per 8 hours late (about 58 hours for 150 times) and settles
    // back on the spacing. It carries no debt from before the upgrade.
    let mut elapsed = 0u64;
    let mut height = 0u64;
    for dt in &upgraded {
        elapsed += dt;
        height += 1;
    }
    let after = simulate_anchored(
        &cap,
        parent_time,
        height,
        parent_time + elapsed,
        spacing,
        &upgrade.target_min,
        &params.target_max,
        &cap,
        (1, 10),
        2_000,
    );
    let drop_head = sample_stats(&after[..20]);
    let drop_tail = sample_stats(&after[after.len() - 300..]);
    let hours: u64 = after.iter().sum::<u64>() / 3_600_000;
    eprintln!(
        "upgrade after a 150x drop: first20 mean_ms={} last300 mean_ms={} over {hours} h",
        drop_head.mean, drop_tail.mean
    );
    assert!(drop_head.mean > spacing * 20);
    assert!(drop_tail.mean > spacing * 9 / 10 && drop_tail.mean < spacing * 11 / 10);
}

fn ancestors_of(chain: &Chain, tip: &Hash) -> Vec<Header> {
    let mut out = Vec::new();
    let mut hash = *tip;
    loop {
        let header = chain.block(&hash).unwrap().header.clone();
        let prev = header.prev;
        out.push(header);
        if prev.is_zero() {
            break;
        }
        hash = prev;
    }
    out.reverse();
    out
}

/// Devnet with an 8-hour spacing, so every instant block doubles the
/// difficulty and a few blocks reach the ceiling.
fn upgrade_test_params(activation_mtp_ms: u64) -> NetworkParams {
    let mut params = NetworkParams::devnet();
    params.target_spacing_ms = ASERT_HALF_LIFE_MS;
    params.initial_target = target_one_in(2);
    params.target_min = target_one_in(8);
    params.difficulty_upgrade = Some(DifficultyUpgrade {
        activation_mtp_ms,
        target_min: target_one_in(1 << 40),
    });
    params
}

fn mine_at(chain: &Chain, parent: &Hash, payout: &Script, extra: u64, time: u64) -> Block {
    chain
        .mine_on(parent, payout.clone(), extra, time, vec![], 1 << 20)
        .expect("devnet seal")
}

#[test]
fn difficulty_upgrade_on_a_mined_chain_with_reorgs() {
    let payout = Wallet::new(21).script();
    let genesis_time = NetworkParams::devnet().genesis_time;
    // Main chain: one block a second, so median time past at height h (h >= 10)
    // is the time of height h - 5 and the anchor is height 17.
    let activation = genesis_time + 12_000;
    let params = upgrade_test_params(activation);
    let old_params = without_upgrade(&params);
    let mut chain = Chain::open(params.clone());
    let mut old_chain = Chain::open(old_params.clone());
    let old_cap = target_int(&params.target_min);

    let check = |chain: &Chain, block: &Block, rules: &NetworkParams| {
        let ancestors = ancestors_of(chain, &block.header.prev);
        let expect = required_work(rules, &ancestors).unwrap();
        assert_eq!(block.header.lottery_target, expect.lottery_target);
    };

    let mut hit_cap = false;
    for height in 1..=18u64 {
        let tip = chain.tip();
        let block = mine_at(&chain, &tip, &payout, height, genesis_time + height * 1_000);
        check(&chain, &block, &params);
        if height <= 18 {
            // Until the anchor's child, both rules agree.
            check(&chain, &block, &old_params);
            old_chain
                .consider(block.clone(), block.header.time)
                .unwrap();
        }
        hit_cap |= block.header.lottery_target == params.target_min;
        assert!(target_int(&block.header.lottery_target) >= old_cap);
        chain.consider(block.clone(), block.header.time).unwrap();
    }
    assert!(hit_cap, "the launch rule never reached the ceiling");
    assert_eq!(chain.difficulty_upgrade_anchor(), Some(17));
    assert_eq!(old_chain.difficulty_upgrade_anchor(), None);
    let anchor_hash = chain.canon_hashes()[17];
    let anchor_target = chain.block(&anchor_hash).unwrap().header.lottery_target;
    let child = chain.block(&chain.canon_hashes()[18]).unwrap();
    assert_eq!(child.header.lottery_target, anchor_target);

    // Height 19 differs: the upgrade doubles the difficulty past the ceiling,
    // the launch rule stays at the ceiling. Each node rejects the other's block.
    let tip = chain.tip();
    let new_19 = mine_at(&chain, &tip, &payout, 19, genesis_time + 19_000);
    let old_19 = mine_at(&old_chain, &tip, &payout, 19, genesis_time + 19_000);
    assert!(target_int(&new_19.header.lottery_target) < old_cap);
    assert_eq!(old_19.header.lottery_target, params.target_min);
    assert!(matches!(
        chain.consider(old_19.clone(), old_19.header.time),
        Err(Error::Message("unexpected work parameters"))
    ));
    assert!(matches!(
        old_chain.consider(new_19.clone(), new_19.header.time),
        Err(Error::Message("unexpected work parameters"))
    ));
    chain.consider(new_19.clone(), new_19.header.time).unwrap();
    for height in 20..=21u64 {
        let tip = chain.tip();
        let block = mine_at(&chain, &tip, &payout, height, genesis_time + height * 1_000);
        check(&chain, &block, &params);
        chain
            .consider(block, genesis_time + height * 1_000)
            .unwrap();
    }
    let main_tip = chain.tip();
    assert_eq!(chain.height(), 21);

    // A side branch from height 19 (after the anchor) uses the same anchor.
    let late_fork = chain.canon_hashes()[19];
    let side = mine_at(&chain, &late_fork, &payout, 1_020, genesis_time + 20_500);
    check(&chain, &side, &params);
    let applied = chain.consider(side, genesis_time + 20_500).unwrap();
    assert_eq!(applied.result, ApplyResult::Side);

    // Chain only builds templates on canonical parents, so other branches
    // are mined on copies and handed to `chain` the way a peer would send them.
    let copy_to = |height: u64| {
        let mut copy = Chain::open(params.clone());
        for hash in chain.canon_hashes().iter().skip(1).take(height as usize) {
            let block = chain.block(hash).unwrap().clone();
            copy.consider(block.clone(), block.header.time).unwrap();
        }
        copy
    };
    let mut main_copy = copy_to(21);
    assert_eq!(main_copy.tip(), main_tip);

    // A branch from height 9 (before the anchor) with blocks 0.3 s apart
    // reaches activation later (anchor 24), so it has its own anchor. Mine it
    // until it carries more work and replaces the main chain.
    let mut early = copy_to(9);
    let mut parent = early.tip();
    let mut time = genesis_time + 9_000;
    let mut branch_height = 9u64;
    let mut reorged = false;
    for _ in 0..40 {
        time += 300;
        branch_height += 1;
        let block = mine_at(&early, &parent, &payout, 2_000 + branch_height, time);
        check(&early, &block, &params);
        parent = block.hash();
        early.consider(block.clone(), time).unwrap();
        let applied = chain.consider(block, time).unwrap();
        if applied.result == ApplyResult::Reorg {
            reorged = true;
            break;
        }
    }
    assert!(reorged, "the early branch never overtook the main chain");
    assert_eq!(chain.tip(), parent);
    let branch_anchor = chain.difficulty_upgrade_anchor().unwrap();
    let branch = ancestors_of(&chain, &parent);
    let expect_anchor = (1..branch.len())
        .find(|&i| median_time_past(&branch[..=i]) >= activation)
        .unwrap() as u64;
    assert_eq!(branch_anchor, expect_anchor);
    assert_eq!(branch_anchor, 24);

    // The old main chain is now a side branch, and its blocks still check
    // against its own anchor when it grows.
    let back = mine_at(&main_copy, &main_tip, &payout, 3_022, genesis_time + 22_000);
    main_copy
        .consider(back.clone(), genesis_time + 22_000)
        .unwrap();
    let ancestors = ancestors_of(&chain, &main_tip);
    assert_eq!(
        back.header.lottery_target,
        required_work(&params, &ancestors).unwrap().lottery_target
    );
    chain.consider(back, genesis_time + 22_000).unwrap();
}

#[test]
fn mined_chain_crosses_the_0900_utc_activation_and_rejects_the_old_rule() {
    let payout = Wallet::new(21).script();
    let activation = DIFFICULTY_UPGRADE_MTP_MS;
    let params = upgrade_test_params(activation);
    // First block jumps from genesis into the hour before the real activation.
    let start = activation - 30_000;
    let old_params = without_upgrade(&params);
    let mut chain = Chain::open(params.clone());
    let mut old_chain = Chain::open(old_params.clone());
    let old_cap = target_int(&params.target_min);

    let mut time = start;
    let mut height = 0u64;
    let mut hit_cap = false;
    loop {
        let new_ancestors = ancestors_of(&chain, &chain.tip());
        let old_ancestors = ancestors_of(&old_chain, &old_chain.tip());
        let new_work = required_work(&params, &new_ancestors).unwrap();
        let old_work = required_work(&old_params, &old_ancestors).unwrap();
        if new_work != old_work {
            break;
        }
        height += 1;
        assert!(height < 80, "the two rules never diverged");
        if median_time_past(&new_ancestors) < activation {
            assert_eq!(new_work, old_work);
        }
        let block = mine_at(&chain, &chain.tip(), &payout, height, time);
        hit_cap |= block.header.lottery_target == params.target_min;
        chain.consider(block.clone(), time).unwrap();
        old_chain.consider(block, time).unwrap();
        time += 1_000;
    }
    assert!(hit_cap, "the launch rule never reached the ceiling");
    assert!(chain.difficulty_upgrade_anchor().is_some());
    assert_eq!(chain.tip(), old_chain.tip());

    let new_block = mine_at(&chain, &chain.tip(), &payout, height + 1, time);
    let old_block = mine_at(&old_chain, &old_chain.tip(), &payout, height + 1, time);
    assert_ne!(
        new_block.header.lottery_target,
        old_block.header.lottery_target
    );
    assert!(target_int(&new_block.header.lottery_target) <= old_cap);
    assert!(matches!(
        chain.consider(old_block.clone(), old_block.header.time),
        Err(Error::Message("unexpected work parameters"))
    ));
    assert!(matches!(
        old_chain.consider(new_block.clone(), new_block.header.time),
        Err(Error::Message("unexpected work parameters"))
    ));
    chain.consider(new_block.clone(), time).unwrap();

    // Fast blocks after the split push difficulty past the old cap.
    time += 1_000;
    for extra in 0..8u64 {
        let block = mine_at(&chain, &chain.tip(), &payout, height + 2 + extra, time);
        chain.consider(block, time).unwrap();
        time += 1_000;
    }
    let after = required_work(&params, &ancestors_of(&chain, &chain.tip())).unwrap();
    assert!(
        target_int(&after.lottery_target) < old_cap,
        "difficulty after the upgrade should be able to exceed the old cap"
    );
}

fn without_retune(params: &NetworkParams) -> NetworkParams {
    let mut old = params.clone();
    old.asert_retune = None;
    old
}

#[test]
fn asert_retune_is_set_for_mainnet_and_testnet_only() {
    let retune = AsertRetune::launch();
    // 2026-12-25 12:00:00 UTC is noon of day 20,812 after 1970-01-01,
    // 27 hours after the difficulty upgrade.
    assert_eq!(ASERT_RETUNE_MTP_MS, 20_812 * 86_400_000 + 12 * 3_600_000);
    assert_eq!(ASERT_RETUNE_MTP_MS, 1_798_200_000_000);
    assert_eq!(ASERT_RETUNE_MTP_MS - DIFFICULTY_UPGRADE_MTP_MS, 27 * 3_600_000);
    assert!(ASERT_RETUNE_MTP_MS > DIFFICULTY_UPGRADE_MTP_MS);
    assert_eq!(retune.activation_mtp_ms, ASERT_RETUNE_MTP_MS);
    assert_eq!(retune.half_life_ms, 2 * 60 * 60 * 1000);
    assert_eq!(ASERT_RETUNE_HALF_LIFE_MS, retune.half_life_ms);
    assert_eq!(NetworkParams::mainnet_draft().asert_retune, Some(retune));
    assert_eq!(NetworkParams::testnet().asert_retune, Some(retune));
    assert_eq!(NetworkParams::devnet().asert_retune, None);
}

#[test]
fn asert_retune_switches_without_a_jump_and_then_uses_two_hours() {
    let mut params = NetworkParams::mainnet_draft();
    // Bring the retune close to the upgrade so the test chain stays short.
    let upgrade_at = DIFFICULTY_UPGRADE_MTP_MS;
    let retune_at = upgrade_at + 60 * 60 * 1000;
    params.asert_retune = Some(AsertRetune {
        activation_mtp_ms: retune_at,
        half_life_ms: ASERT_RETUNE_HALF_LIFE_MS,
    });
    let old = without_retune(&params);
    let upgrade = params.difficulty_upgrade.unwrap();
    let spacing = params.target_spacing_ms;
    // 66-second blocks, as on mainnet the day after the upgrade.
    let step = 66_000u64;
    let mut headers = vec![header_at(params.genesis_time, 0)];
    let mut time = upgrade_at - 40 * step;
    while median_time_past(&headers) < retune_at {
        let reference = required_work(&old, &headers).unwrap();
        let work = push_header(&params, &mut headers, time);
        assert_eq!(
            work,
            reference,
            "height {} is before the retune",
            headers.len() - 1
        );
        time += step;
    }
    // The parent of the next block is the first header whose median time past
    // reaches the retune, so it is the anchor, and its child keeps its target.
    let anchor_height = headers.len() as u64 - 1;
    let anchor = headers.last().unwrap().clone();
    assert!(median_time_past(&headers[..headers.len() - 1]) < retune_at);
    let child = push_header(&params, &mut headers, time);
    assert_eq!(child.lottery_target, anchor.lottery_target);
    time += step;

    let mut differs = false;
    for _ in 0..200 {
        let parent = headers.last().unwrap();
        let expect = asert_target(
            &anchor.lottery_target,
            parent.time,
            anchor.time,
            headers.len() as u64 - 1 - anchor_height,
            spacing,
            ASERT_RETUNE_HALF_LIFE_MS,
            &upgrade.target_min,
            &params.target_max,
        );
        let reference = required_work(&old, &headers).unwrap();
        let work = push_header(&params, &mut headers, time);
        assert_eq!(work.lottery_target, expect);
        differs |= work.lottery_target != reference.lottery_target;
        // Blocks come faster than 2 minutes, so the retune is harder than
        // the 8-hour rule from the same chain.
        assert!(target_int(&work.lottery_target) <= target_int(&reference.lottery_target));
        time += step;
    }
    assert!(differs, "the retune never changed a target");
}

/// Deterministic ASERT run with a chosen half-life. Returns block intervals.
fn simulate_half_life(
    params: &NetworkParams,
    half_life_ms: u64,
    phases: &[(u64, u64, u64)],
) -> Vec<u64> {
    let anchor = params.initial_target;
    let spacing = params.target_spacing_ms;
    let mut parent_time = 5_000_000u64;
    let anchor_time = parent_time;
    let mut out = Vec::new();
    for &(count, hr_num, hr_den) in phases {
        for _ in 0..count {
            let target = asert_target(
                &anchor,
                parent_time,
                anchor_time,
                out.len() as u64,
                spacing,
                half_life_ms,
                &target_one_in(1 << 40),
                &params.target_max,
            );
            let dt = deterministic_interval_ms(spacing, &anchor, &target, hr_num, hr_den);
            parent_time = parent_time.saturating_add(dt);
            out.push(dt);
        }
    }
    out
}

/// Hours from the start of `from` until the block interval is within 10% of
/// the 2-minute spacing.
fn hours_until_on_spacing(intervals: &[u64], from: usize, spacing: u64) -> u64 {
    let mut spent = 0u64;
    for dt in &intervals[from..] {
        if dt * 10 >= spacing * 9 && dt * 10 <= spacing * 11 {
            return spent / (60 * 60 * 1000);
        }
        spent += dt;
    }
    u64::MAX
}

#[test]
fn asert_retune_recovers_from_hashrate_swings_more_than_twice_as_fast() {
    let params = NetworkParams::mainnet_draft();
    let spacing = params.target_spacing_ms;
    for (label, phases) in [
        ("5x drop", [(300u64, 5u64, 1u64), (3_000, 1, 1)]),
        ("5x jump", [(300, 1, 1), (6_000, 5, 1)]),
        ("1.8x jump", [(300, 1, 1), (6_000, 9, 5)]),
    ] {
        let slow = simulate_half_life(&params, ASERT_HALF_LIFE_MS, &phases);
        let fast = simulate_half_life(&params, ASERT_RETUNE_HALF_LIFE_MS, &phases);
        let slow_hours = hours_until_on_spacing(&slow, 300, spacing);
        let fast_hours = hours_until_on_spacing(&fast, 300, spacing);
        eprintln!("{label}: 8h half-life {slow_hours} h, 2h half-life {fast_hours} h");
        assert!(
            fast_hours * 2 < slow_hours,
            "{label}: {fast_hours} h vs {slow_hours} h"
        );
        // Both settle on 2 minutes once the hashrate is steady.
        for last in [*fast.last().unwrap(), *slow.last().unwrap()] {
            assert!(
                last.abs_diff(spacing) * 100 <= spacing,
                "{label}: last interval {last} ms"
            );
        }
    }
}

/// Devnet with 1-second spacing, a 1-in-8 start, the upgrade, and a retune
/// with a 4-second half-life, for mined chains. Blocks in these tests come on
/// schedule or slower, so the target never gets harder and mining stays quick.
fn retune_test_params(upgrade_mtp_ms: u64, retune_mtp_ms: u64) -> NetworkParams {
    let mut params = NetworkParams::devnet();
    params.target_spacing_ms = 1_000;
    params.initial_target = target_one_in(8);
    params.difficulty_upgrade = Some(DifficultyUpgrade {
        activation_mtp_ms: upgrade_mtp_ms,
        target_min: target_one_in(1 << 40),
    });
    params.asert_retune = Some(AsertRetune {
        activation_mtp_ms: retune_mtp_ms,
        half_life_ms: 4_000,
    });
    params
}

fn first_anchor(headers: &[Header], activation_mtp_ms: u64) -> u64 {
    (1..headers.len())
        .find(|&i| median_time_past(&headers[..=i]) >= activation_mtp_ms)
        .unwrap() as u64
}

#[test]
fn asert_retune_on_a_mined_chain_with_a_side_branch() {
    let payout = Wallet::new(22).script();
    let genesis_time = NetworkParams::devnet().genesis_time;
    let upgrade_at = genesis_time + 12_000;
    let retune_at = genesis_time + 40_000;
    let params = retune_test_params(upgrade_at, retune_at);
    let old_params = without_retune(&params);
    let mut chain = Chain::open(params.clone());
    let mut old_chain = Chain::open(old_params.clone());
    let check = |chain: &Chain, block: &Block, rules: &NetworkParams| {
        let ancestors = ancestors_of(chain, &block.header.prev);
        let expect = required_work(rules, &ancestors).unwrap();
        assert_eq!(block.header.lottery_target, expect.lottery_target);
    };
    // One block a second, on schedule: median time past at height h (h >= 10)
    // is the time of height h - 5, so the upgrade anchor is 17 and the retune
    // anchor 45. After the retune anchor, blocks are 1.25 s apart, behind
    // schedule, so the 4-second half-life makes them easier while the
    // 8-hour rule hardly moves.
    let time_at = |height: u64| {
        if height <= 45 {
            genesis_time + height * 1_000
        } else {
            genesis_time + 45_000 + (height - 45) * 1_250
        }
    };
    let mut old_rejected = false;
    for height in 1..=60u64 {
        let tip = chain.tip();
        let time = time_at(height);
        let block = mine_at(&chain, &tip, &payout, height, time);
        check(&chain, &block, &params);
        if height <= 46 {
            // Until the retune anchor's child, both rules agree.
            check(&chain, &block, &old_params);
            old_chain.consider(block.clone(), time).unwrap();
        } else if !old_rejected {
            // A node without the retune refuses the first block that differs.
            old_rejected = old_chain.consider(block.clone(), time).is_err();
        }
        chain.consider(block, time).unwrap();
    }
    assert!(
        old_rejected,
        "a node without the retune accepted every block"
    );
    let main = ancestors_of(&chain, &chain.tip());
    assert_eq!(first_anchor(&main, upgrade_at), 17);
    assert_eq!(first_anchor(&main, retune_at), 45);
    assert_eq!(chain.difficulty_upgrade_anchor(), Some(17));
    assert_eq!(chain.asert_retune_anchor(), Some(45));
    assert_eq!(old_chain.asert_retune_anchor(), None);
    let anchor = chain
        .block(&chain.canon_hashes()[45])
        .unwrap()
        .header
        .clone();
    let child = chain
        .block(&chain.canon_hashes()[46])
        .unwrap()
        .header
        .clone();
    assert_eq!(child.lottery_target, anchor.lottery_target);
    let tip = chain.block(&chain.tip()).unwrap().header.clone();
    assert!(target_int(&tip.lottery_target) > target_int(&anchor.lottery_target));

    // Chain builds templates on its own tip only, so a side branch from
    // height 30 (before the retune anchor) is mined on a copy. Its blocks are
    // 2 s apart, so it reaches the retune later and has its own anchor.
    let mut copy = Chain::open(params.clone());
    for hash in chain.canon_hashes().iter().skip(1).take(30) {
        let block = chain.block(hash).unwrap().clone();
        copy.consider(block.clone(), block.header.time).unwrap();
    }
    let mut parent = copy.tip();
    let mut time = genesis_time + 30_000;
    for n in 0..20u64 {
        time += 2_000;
        let block = mine_at(&copy, &parent, &payout, 5_000 + n, time);
        check(&copy, &block, &params);
        parent = block.hash();
        copy.consider(block.clone(), time).unwrap();
        // The main chain stores it as a side branch and checks its target
        // against the branch's own anchor.
        chain.consider(block, time).unwrap();
    }
    let branch = ancestors_of(&copy, &parent);
    let branch_anchor = first_anchor(&branch, retune_at);
    assert_eq!(copy.asert_retune_anchor(), Some(branch_anchor));
    assert!(
        branch_anchor > 30 && branch_anchor != 45,
        "branch anchor {branch_anchor}"
    );
}

#[test]
fn mainnet_pins_settled_checkpoints() {
    let params = NetworkParams::mainnet_draft();
    let heights: Vec<u64> = params
        .checkpoints
        .iter()
        .map(|(height, _)| *height)
        .collect();
    assert_eq!(heights, vec![1, 10_000, 20_000, 29_000]);
    for (_, hash) in &params.checkpoints {
        assert!(!hash.is_zero());
    }
    assert!(NetworkParams::devnet().checkpoints.is_empty());
    assert!(NetworkParams::testnet().checkpoints.is_empty());
}

#[test]
fn an_over_depth_reorg_leaves_the_tip_untouched() {
    let payout = Script::PayToKey {
        scheme: SchemeId::Falcon512,
        pk_hash: Hash::zero(),
        backup_hash: Hash::zero(),
    };
    let mut chain = Chain::open(NetworkParams::devnet());
    for extra in 1..=3 {
        let block = mine_to(&chain, payout.clone(), extra, vec![]);
        apply(&mut chain, block);
    }
    let tip = chain.tip();
    let height = chain.height();
    let work = chain.tip_work();
    chain.set_reorg_limit(1);

    let mut rival = Chain::open(NetworkParams::devnet());
    for extra in 10..14 {
        let block = mine_to(&rival, payout.clone(), extra, vec![]);
        apply(&mut rival, block);
    }
    let rival_tip = rival.tip();
    for hash in rival.canon_hashes().iter().skip(1) {
        let block = rival.block(hash).unwrap().clone();
        let _ = chain.consider(block, rival.tip_time());
    }
    assert_eq!(chain.tip(), tip);
    assert_eq!(chain.height(), height);
    assert_eq!(chain.tip_work(), work);
    assert!(
        chain.block(&rival_tip).is_none(),
        "a rejected reorg candidate must not stay in the index"
    );
}

#[test]
fn a_failed_reorg_rolls_back_when_old_blocks_are_newer_than_now() {
    let payout = Script::PayToKey {
        scheme: SchemeId::Falcon512,
        pk_hash: Hash::zero(),
        backup_hash: Hash::zero(),
    };
    let mut chain = Chain::open(NetworkParams::devnet());
    for extra in 1..=3 {
        let block = mine_to(&chain, payout.clone(), extra, vec![]);
        apply(&mut chain, block);
    }
    let tip = chain.tip();
    let height = chain.height();
    let balance = chain.balance(&payout);

    let mut rival = Chain::open(NetworkParams::devnet());
    for extra in 20..24 {
        let block = mine_to(&rival, payout.clone(), extra, vec![]);
        apply(&mut rival, block);
    }
    for hash in rival.canon_hashes().iter().skip(1).take(3) {
        let block = rival.block(hash).unwrap().clone();
        chain.consider(block, chain.tip_time()).unwrap();
    }
    let mut bad = rival.block(&rival.tip()).unwrap().clone();
    bad.txs[0].outputs[0].value = 1;
    let txids: Vec<Hash> = bad.txs.iter().map(Tx::txid).collect();
    bad.header.merkle = merkle_root(&txids);
    bad.header.witness_root = witness_commitment(&bad.txs);
    bad.header.vector.clear();
    assert!(bad.header.try_seal(10_000), "re-seal the edited rival tip");
    chain.remember_side_for_test(bad.clone());

    // `now` is earlier than every honest tip block. Rollback must still
    // reconnect those blocks.
    let stale_now = 1;
    let err = chain.reorg_to_for_test(bad.hash(), stale_now).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Time
                | Error::Coinbase
                | Error::Tx
                | Error::Message(_)
                | Error::Witness
                | Error::Pow
        ),
        "unexpected reorg error: {err:?}"
    );
    assert_eq!(chain.tip(), tip);
    assert_eq!(chain.height(), height);
    assert_eq!(chain.balance(&payout), balance);
}

#[test]
fn orphan_overflow_drops_only_the_oldest_entry() {
    let payout = Script::PayToKey {
        scheme: SchemeId::Falcon512,
        pk_hash: Hash::zero(),
        backup_hash: Hash::zero(),
    };
    let mut chain = Chain::open(NetworkParams::devnet());
    let mut first = None;
    for n in 0..33u64 {
        let mut orphan_chain = Chain::open(NetworkParams::devnet());
        let mined = mine_to(&orphan_chain, payout.clone(), 100 + n, vec![]);
        apply(&mut orphan_chain, mined);
        // Point the block at a parent this chain has never seen.
        let mut block = orphan_chain.block(&orphan_chain.tip()).unwrap().clone();
        block.header.prev = Hash([n as u8 + 1; 32]);
        block.header.vector.clear();
        assert!(block.header.try_seal(10_000));
        let hash = block.hash();
        if first.is_none() {
            first = Some(hash);
        }
        let applied = chain.consider(block, chain.tip_time().saturating_add(1_000));
        assert_eq!(applied.unwrap().result, ApplyResult::Orphan);
    }
    assert_eq!(chain.orphan_len(), 32);
    assert!(!chain.has_orphan(&first.unwrap()));
}

fn apply_mined(chain: &mut Chain, payout: Script, extra: u64, txs: Vec<Tx>) {
    let block = mine_to(chain, payout, extra, txs);
    apply(chain, block);
}

fn mature_falcon(chain: &Chain, wallet: &Wallet) -> (OutPoint, UtxoEntry) {
    chain
        .unspent(&wallet.script())
        .into_iter()
        .find(|(_, entry)| {
            !entry.coinbase
                || chain.height().saturating_sub(entry.height) >= chain.params().coinbase_maturity
        })
        .expect("mature falcon output")
}

fn fund_honeypot(chain: &mut Chain, wallet: &Wallet, scheme: SchemeId, extra: u64) {
    let (prev, entry) = mature_falcon(chain, wallet);
    let fund = pay(
        chain,
        &wallet.falcon,
        prev,
        &entry,
        vec![TxOut {
            value: entry.value,
            script: Script::Honeypot { scheme },
        }],
        false,
    );
    apply_mined(chain, wallet.script(), extra, vec![fund]);
}

fn trip_scheme(chain: &mut Chain, scheme: SchemeId, payout: Script, extra: u64) {
    let honeypot = canary_crypto::honeypot_test_keypair(chain.params().network_id, scheme).unwrap();
    let pot_script = Script::Honeypot { scheme };
    let (pot_prev, pot_entry) = chain.unspent(&pot_script)[0].clone();
    let spend = pay(
        chain,
        &honeypot,
        pot_prev,
        &pot_entry,
        vec![TxOut {
            value: pot_entry.value,
            script: payout.clone(),
        }],
        false,
    );
    apply_mined(chain, payout, extra, vec![spend]);
}

fn trip_later_scheme(chain: &mut Chain, wallet: &Wallet, scheme: SchemeId, extra: u64) {
    fund_honeypot(chain, wallet, scheme, extra);
    trip_scheme(chain, scheme, wallet.script(), extra + 1);
}

#[test]
fn ladder_rules_stay_off_until_the_scheduled_median_time() {
    assert_eq!(
        NetworkParams::mainnet_draft().ladder_activation_mtp_ms,
        Some(TOKEN_CONTRACT_ACTIVATION_MTP_MS)
    );
    assert_eq!(
        NetworkParams::testnet().ladder_activation_mtp_ms,
        Some(TOKEN_CONTRACT_ACTIVATION_MTP_MS)
    );
    assert!(NetworkParams::devnet().ladder_activation_mtp_ms.is_none());

    let wallet = Wallet::new(21);
    let mut chain = Chain::open(NetworkParams::devnet());
    apply_mined(&mut chain, wallet.script(), 0, vec![]);
    apply_mined(&mut chain, wallet.mldsa_script(), 1, vec![]);
    trip_later_scheme(&mut chain, &wallet, SchemeId::MlDsa65, 2);
    assert!(chain.canary().tripped[SchemeId::MlDsa65 as u8 as usize]);
    assert_eq!(chain.canary().active, SchemeId::Falcon512);
    let (prev, entry) = chain
        .unspent(&wallet.mldsa_script())
        .into_iter()
        .find(|(_, item)| item.height == 2)
        .unwrap();
    let emergency = pay(
        &chain,
        &wallet.backup,
        prev,
        &entry,
        vec![TxOut {
            value: entry.value,
            script: wallet.script(),
        }],
        true,
    );
    assert_eq!(
        chain.mine(wallet.script(), 4, stamp(&chain), vec![emergency], 8),
        Err(Error::Witness)
    );

    let falcon = Wallet::new(22);
    let mut tripped = Chain::open(NetworkParams::devnet());
    apply_mined(&mut tripped, falcon.script(), 0, vec![]);
    trip_scheme(&mut tripped, SchemeId::Falcon512, falcon.script(), 1);
    let next = mine_to(&tripped, falcon.script(), 2, vec![]);
    assert_eq!(
        next.txs[0].outputs[1].script,
        Script::Honeypot {
            scheme: SchemeId::Falcon512,
        }
    );
}

#[test]
fn ladder_allows_a_backup_spend_of_a_tripped_scheme_that_is_not_active() {
    let wallet = Wallet::new(23);
    let mut params = NetworkParams::devnet();
    params.ladder_activation_mtp_ms = Some(0);
    let mut chain = Chain::open(params);
    apply_mined(&mut chain, wallet.script(), 0, vec![]);
    apply_mined(&mut chain, wallet.mldsa_script(), 1, vec![]);
    trip_later_scheme(&mut chain, &wallet, SchemeId::MlDsa65, 2);
    assert!(chain.ladder_active());
    assert_eq!(chain.canary().active, SchemeId::Falcon512);
    let (prev, entry) = chain
        .unspent(&wallet.mldsa_script())
        .into_iter()
        .find(|(_, item)| item.height == 2)
        .unwrap();
    let primary = pay(
        &chain,
        &wallet.mldsa,
        prev.clone(),
        &entry,
        vec![TxOut {
            value: entry.value,
            script: wallet.script(),
        }],
        false,
    );
    assert_eq!(
        chain.mine(wallet.script(), 4, stamp(&chain), vec![primary], 8),
        Err(Error::Witness)
    );
    let emergency = pay(
        &chain,
        &wallet.backup,
        prev,
        &entry,
        vec![TxOut {
            value: entry.value,
            script: wallet.script(),
        }],
        true,
    );
    apply_mined(&mut chain, wallet.script(), 5, vec![emergency]);
}

#[test]
fn ladder_moves_the_bounty_off_a_tripped_scheme_and_skips_that_rung() {
    let wallet = Wallet::new(24);
    let mut params = NetworkParams::devnet();
    params.ladder_activation_mtp_ms = Some(0);
    params.migration_window = 2;
    let mut chain = Chain::open(params);
    apply_mined(&mut chain, wallet.script(), 0, vec![]);
    apply_mined(&mut chain, wallet.script(), 1, vec![]);
    trip_later_scheme(&mut chain, &wallet, SchemeId::MlDsa65, 2);
    trip_scheme(&mut chain, SchemeId::Falcon512, wallet.script(), 4);
    let bounty = mine_to(&chain, wallet.script(), 5, vec![]);
    assert_eq!(
        bounty.txs[0].outputs[1].script,
        Script::Honeypot {
            scheme: SchemeId::Falcon1024,
        }
    );
    apply(&mut chain, bounty);
    let deadline = chain.canary().migration_deadline.unwrap();
    while chain.height() < deadline {
        let extra = 10 + chain.height();
        apply_mined(&mut chain, wallet.script(), extra, vec![]);
    }
    assert!(chain.canary().disabled[SchemeId::Falcon512 as u8 as usize]);
    assert_eq!(chain.canary().active, SchemeId::Falcon1024);
}

#[test]
fn upgrade_binds_the_reduction_and_caps_the_easy_target() {
    let wallet = Wallet::new(31);
    let mut params = NetworkParams::devnet();
    params.ladder_activation_mtp_ms = Some(0);
    let mut chain = Chain::open(params);
    assert!(chain.reduction_bound());
    let block = mine_to(&chain, wallet.script(), 0, vec![]);
    assert!(!block.header.aux.is_zero());
    let seed = block.header.lattice_seed_for(true);
    let (vector, commitment) =
        canary_pow::find_vector_commitment(&seed.0, block.header.dimension, block.header.f_millis)
            .expect("bound search");
    assert_eq!(vector, block.header.vector);
    assert_eq!(commitment, block.header.aux);
    let mut unbound = block.clone();
    unbound.header.aux = Hash::zero();
    assert!(unbound.header.try_seal(48));
    assert!(chain.consider(unbound, block.header.time).is_err());
    apply(&mut chain, block);

    let mut before = NetworkParams::mainnet_draft();
    before.ladder_activation_mtp_ms = Some(u64::MAX);
    assert_eq!(before.easy_target_cap(0), before.target_max);
    let mut after = NetworkParams::mainnet_draft();
    after.ladder_activation_mtp_ms = Some(0);
    assert_ne!(after.initial_target, after.target_max);
    assert_eq!(after.easy_target_cap(0), after.initial_target);
    let anchor_time = 1_000_000u64;
    let parent_time = anchor_time + 10_000 * after.target_spacing_ms;
    let open = asert_target(
        &after.initial_target,
        parent_time,
        anchor_time,
        8,
        after.target_spacing_ms,
        ASERT_HALF_LIFE_MS,
        &after.target_min,
        &before.easy_target_cap(0),
    );
    let capped = asert_target(
        &after.initial_target,
        parent_time,
        anchor_time,
        8,
        after.target_spacing_ms,
        ASERT_HALF_LIFE_MS,
        &after.target_min,
        &after.easy_target_cap(0),
    );
    assert_eq!(open, before.target_max);
    assert_eq!(capped, after.initial_target);
}

#[test]
fn upgrade_rejects_a_padded_falcon_signature() {
    let wallet = Wallet::new(41);
    let mut params = NetworkParams::devnet();
    params.ladder_activation_mtp_ms = Some(0);
    let mut chain = Chain::open(params);
    let mined = mine_to(&chain, wallet.script(), 0, vec![]);
    apply(&mut chain, mined);
    let (prev, entry) = chain.unspent(&wallet.script())[0].clone();
    let mut tx = pay(
        &chain,
        &wallet.falcon,
        prev.clone(),
        &entry,
        vec![TxOut {
            value: entry.value,
            script: wallet.script(),
        }],
        false,
    );
    let Witness::Standard { signature, .. } = &mut tx.inputs[0].witness else {
        panic!("standard witness");
    };
    assert!(signature.len() < 666);
    signature.resize(666, 0);
    let mut block = mine_to(
        &chain,
        wallet.script(),
        1,
        vec![pay(
            &chain,
            &wallet.falcon,
            prev,
            &entry,
            vec![TxOut {
                value: entry.value,
                script: wallet.script(),
            }],
            false,
        )],
    );
    block.txs[1] = tx;
    let txids: Vec<Hash> = block.txs.iter().map(Tx::txid).collect();
    block.header.merkle = merkle_root(&txids);
    block.header.witness_root = witness_commitment(&block.txs);
    block.header.vector.clear();
    assert!(block.header.try_seal_for(48, true));
    assert!(chain
        .consider(block, chain.tip_time() + chain.params().target_spacing_ms)
        .is_err());

    let mut legacy = Chain::open(NetworkParams::devnet());
    let mined = mine_to(&legacy, wallet.script(), 0, vec![]);
    apply(&mut legacy, mined);
    let (prev, entry) = legacy.unspent(&wallet.script())[0].clone();
    let mut tx = pay(
        &legacy,
        &wallet.falcon,
        prev,
        &entry,
        vec![TxOut {
            value: entry.value,
            script: wallet.script(),
        }],
        false,
    );
    let Witness::Standard { signature, .. } = &mut tx.inputs[0].witness else {
        panic!("standard witness");
    };
    signature.resize(666, 0);
    let block = mine_to(&legacy, wallet.script(), 1, vec![tx]);
    apply(&mut legacy, block);
}

#[test]
fn resting_blocks_stop_at_the_cap() {
    let payout = Script::PayToKey {
        scheme: SchemeId::Falcon512,
        pk_hash: Hash::zero(),
        backup_hash: Hash::zero(),
    };
    let mut chain = Chain::open(NetworkParams::devnet());
    chain.set_resting_cap_for_test(2);
    for extra in 1..=4 {
        let block = mine_to(&chain, payout.clone(), extra, vec![]);
        apply(&mut chain, block);
    }
    let mut side = Chain::open(NetworkParams::devnet());
    for extra in 20..23 {
        let block = mine_to(&side, payout.clone(), extra, vec![]);
        let hash = block.hash();
        apply(&mut side, block);
        let kept = side.block(&hash).unwrap().clone();
        let result = chain.consider(kept, side.tip_time()).unwrap();
        assert_eq!(result.result, ApplyResult::Side);
    }
    assert!(chain.resting_len() <= 2, "{}", chain.resting_len());
    assert_eq!(chain.height(), 4);
}

#[test]
fn an_unsaved_tip_leaves_the_index() {
    let payout = Script::PayToKey {
        scheme: SchemeId::Falcon512,
        pk_hash: Hash::zero(),
        backup_hash: Hash::zero(),
    };
    let mut chain = Chain::open(NetworkParams::devnet());
    let block = mine_to(&chain, payout, 1, vec![]);
    let hash = block.hash();
    apply(&mut chain, block);
    chain.drop_unsaved_tip(hash).unwrap();
    assert_eq!(chain.height(), 0);
    assert!(chain.block(&hash).is_none());
}

#[test]
fn target_one_in_one_is_the_easy_end_of_the_range() {
    let easy = target_one_in(1);
    assert_eq!(easy, Hash([0xff; 32]));
    assert_eq!(target_one_in(0), easy);
    let half = target_one_in(2);
    assert_ne!(half, Hash([0; 32]));
    assert_ne!(half, easy);
    // Launch odds stay the same 32-byte encoding as before.
    let launch = target_one_in(LAUNCH_LOTTERY_ODDS);
    assert_ne!(launch, Hash([0; 32]));
    assert_ne!(launch, easy);
}

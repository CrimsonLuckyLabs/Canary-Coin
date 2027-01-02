//! Token issue, transfer, burn, and the checks that reject bad transactions.

use super::*;
use crate::tokens::{token_id, TokenHold, TokenOp, TOKEN_CARRIER_FEATHERS};
use canary_crypto::{keygen, sign};
use canary_primitives::{Hash, SchemeId};

fn keys(seed: u8) -> canary_crypto::Keypair {
    keygen(SchemeId::Falcon512, &[seed; 32]).unwrap()
}

fn script(key: &canary_crypto::Keypair) -> Script {
    Script::PayToKey {
        scheme: key.scheme,
        pk_hash: canary_crypto::pk_hash(key.scheme, &key.public),
        backup_hash: Hash::zero(),
    }
}

fn token_params() -> NetworkParams {
    let mut params = NetworkParams::devnet();
    params.tokens_activation_mtp_ms = Some(0);
    params
}

fn mine_to(chain: &Chain, payout: Script, extra: u64, txs: Vec<Tx>) -> Block {
    let time = chain.tip_time() + chain.params().target_spacing_ms;
    chain.mine(payout, extra, time, txs, 48).expect("seal")
}

fn apply(chain: &mut Chain, block: Block) {
    let now = block.header.time;
    chain.consider(block, now).expect("connect");
}

fn sign_one(chain: &Chain, key: &canary_crypto::Keypair, mut tx: Tx, entry: &UtxoEntry) -> Tx {
    let msg = sighash(&chain.genesis(), &tx, 0, entry.value, &entry.script);
    let signature = sign(key.scheme, &key.secret, &msg.0).unwrap();
    tx.inputs[0].witness = Witness::Standard {
        scheme: key.scheme,
        public: key.public.clone(),
        signature,
    };
    tx
}

fn funded() -> (Chain, canary_crypto::Keypair, OutPoint, UtxoEntry) {
    let key = keys(3);
    let mut chain = Chain::open(token_params());
    let block = mine_to(&chain, script(&key), 1, vec![]);
    apply(&mut chain, block);
    let (prev, entry) = chain.unspent(&script(&key))[0].clone();
    (chain, key, prev, entry)
}

fn issue_tx(
    chain: &Chain,
    key: &canary_crypto::Keypair,
    prev: OutPoint,
    entry: &UtxoEntry,
    name: &str,
    ticker: &str,
    supply: u64,
) -> Tx {
    let creator = script(key);
    let id = token_id(
        &chain.genesis(),
        &prev.txid,
        prev.vout,
        name,
        ticker,
        supply,
        &creator,
    );
    let fee = 20_000;
    let change = entry.value - TOKEN_CARRIER_FEATHERS - fee;
    let tx = Tx {
        version: 2,
        inputs: vec![TxIn {
            prev,
            sequence: 0,
            witness: Witness::Empty,
        }],
        outputs: vec![
            TxOut {
                value: TOKEN_CARRIER_FEATHERS,
                script: creator.clone(),
            },
            TxOut {
                value: change,
                script: creator,
            },
        ],
        lock_time: 0,
        extra: 0,
        output_tokens: vec![Some(TokenHold { id, amount: supply }), None],
        token_op: TokenOp::Issue {
            name: name.into(),
            ticker: ticker.into(),
            supply,
        },
    };
    sign_one(chain, key, tx, entry)
}

fn token_utxo(chain: &Chain, owner: &Script, id: Hash) -> (OutPoint, UtxoEntry) {
    chain
        .unspent(owner)
        .into_iter()
        .find(|(_, entry)| entry.token.as_ref().map(|hold| hold.id) == Some(id))
        .expect("token output")
}

#[test]
fn mainnet_and_testnet_schedule_token_activation() {
    assert_eq!(TOKEN_CONTRACT_ACTIVATION_MTP_MS, 1_799_236_800_000);
    assert_eq!(
        NetworkParams::mainnet_draft().tokens_activation_mtp_ms,
        Some(TOKEN_CONTRACT_ACTIVATION_MTP_MS)
    );
    assert_eq!(
        NetworkParams::testnet().tokens_activation_mtp_ms,
        Some(TOKEN_CONTRACT_ACTIVATION_MTP_MS)
    );
    assert_eq!(NetworkParams::devnet().tokens_activation_mtp_ms, None);
    assert!(!Chain::open(NetworkParams::mainnet_draft()).tokens_active());
    assert!(!Chain::open(NetworkParams::testnet()).tokens_active());
}

#[test]
fn tokens_are_rejected_until_activation() {
    let key = keys(4);
    let mut chain = Chain::open(NetworkParams::devnet());
    let block = mine_to(&chain, script(&key), 1, vec![]);
    apply(&mut chain, block);
    let (prev, entry) = chain.unspent(&script(&key))[0].clone();
    let mut active = Chain::open(token_params());
    let first = mine_to(&active, script(&key), 1, vec![]);
    apply(&mut active, first);
    let tx = issue_tx(&active, &key, prev, &entry, "Blue Jay", "JAY", 50);
    let time = chain.tip_time() + chain.params().target_spacing_ms;
    assert!(chain.mine(script(&key), 2, time, vec![tx], 48).is_err());
}

#[test]
fn issue_transfer_and_burn_conserve_supply() {
    let (mut chain, alice, prev, entry) = funded();
    let bob = keys(9);
    let issue = issue_tx(&chain, &alice, prev, &entry, "Blue Jay", "JAY", 50);
    let id = issue.output_tokens[0].clone().unwrap().id;
    let block = mine_to(&chain, script(&alice), 2, vec![issue]);
    apply(&mut chain, block);
    let record = chain.token(&id).expect("issued");
    assert_eq!(record.supply, 50);
    assert_eq!(record.creator, script(&alice));
    assert_eq!(chain.token_balance(&script(&alice), &id), 50);

    let held = token_utxo(&chain, &script(&alice), id);
    let pay = chain
        .unspent(&script(&alice))
        .into_iter()
        .find(|(_, item)| item.token.is_none())
        .unwrap();
    let mut send = Tx {
        version: 2,
        inputs: vec![
            TxIn {
                prev: held.0.clone(),
                sequence: 0,
                witness: Witness::Empty,
            },
            TxIn {
                prev: pay.0.clone(),
                sequence: 0,
                witness: Witness::Empty,
            },
        ],
        outputs: vec![
            TxOut {
                value: TOKEN_CARRIER_FEATHERS,
                script: script(&bob),
            },
            TxOut {
                value: TOKEN_CARRIER_FEATHERS,
                script: script(&alice),
            },
            TxOut {
                value: held.1.value + pay.1.value - TOKEN_CARRIER_FEATHERS * 2 - 20_000,
                script: script(&alice),
            },
        ],
        lock_time: 0,
        extra: 0,
        output_tokens: vec![
            Some(TokenHold { id, amount: 20 }),
            Some(TokenHold { id, amount: 30 }),
            None,
        ],
        token_op: TokenOp::Transfer,
    };
    for (index, item) in [(0usize, &held.1), (1, &pay.1)] {
        let msg = sighash(&chain.genesis(), &send, index, item.value, &item.script);
        let signature = sign(alice.scheme, &alice.secret, &msg.0).unwrap();
        send.inputs[index].witness = Witness::Standard {
            scheme: alice.scheme,
            public: alice.public.clone(),
            signature,
        };
    }
    let block = mine_to(&chain, script(&alice), 3, vec![send]);
    apply(&mut chain, block);
    assert_eq!(chain.token_balance(&script(&bob), &id), 20);
    assert_eq!(chain.token_balance(&script(&alice), &id), 30);

    let bob_token = token_utxo(&chain, &script(&bob), id);
    let burn = Tx {
        version: 2,
        inputs: vec![TxIn {
            prev: bob_token.0.clone(),
            sequence: 0,
            witness: Witness::Empty,
        }],
        outputs: vec![TxOut {
            value: bob_token.1.value,
            script: script(&bob),
        }],
        lock_time: 0,
        extra: 0,
        output_tokens: vec![Some(TokenHold { id, amount: 5 })],
        token_op: TokenOp::Burn { id, amount: 15 },
    };
    let burn = sign_one(&chain, &bob, burn, &bob_token.1);
    let block = mine_to(&chain, script(&alice), 4, vec![burn]);
    apply(&mut chain, block);
    assert_eq!(chain.token_balance(&script(&bob), &id), 5);
    assert_eq!(chain.token(&id).unwrap().burned, 15);
    assert_eq!(chain.token(&id).unwrap().circulating(), 35);

    let parent = chain.block(&chain.tip()).unwrap().header.prev;
    let mut alt = Chain::open(token_params());
    for hash in chain.canon_hashes().iter().skip(1) {
        let stored = chain.block(hash).unwrap().clone();
        let now = stored.header.time;
        alt.consider_stored(stored, now).unwrap();
        if alt.tip() == parent {
            break;
        }
    }
    let side = mine_to(&alt, script(&alice), 40, vec![]);
    apply(&mut alt, side.clone());
    let heavier = mine_to(&alt, script(&alice), 41, vec![]);
    let first = chain.consider(side.clone(), side.header.time).unwrap();
    let second = chain.consider(heavier.clone(), heavier.header.time).unwrap();
    assert!(
        matches!(
            (first.result, second.result),
            (ApplyResult::Side, ApplyResult::Reorg) | (ApplyResult::Reorg, ApplyResult::Extended)
        ),
        "first {:?}, second {:?}",
        first.result,
        second.result
    );
    assert_eq!(chain.token(&id).unwrap().burned, 0);
    assert_eq!(chain.token_balance(&script(&bob), &id), 20);
}

#[test]
fn inflation_theft_plain_spends_and_foreign_issue_payouts_are_rejected() {
    let (mut chain, alice, prev, entry) = funded();
    let bob = keys(8);
    let issue = issue_tx(&chain, &alice, prev, &entry, "Nest", "NEST", 10);
    let id = issue.output_tokens[0].clone().unwrap().id;
    let block = mine_to(&chain, script(&alice), 2, vec![issue]);
    apply(&mut chain, block);
    let held = token_utxo(&chain, &script(&alice), id);
    let time = chain.tip_time() + chain.params().target_spacing_ms;

    let inflated = sign_one(
        &chain,
        &alice,
        Tx {
            version: 2,
            inputs: vec![TxIn {
                prev: held.0.clone(),
                sequence: 0,
                witness: Witness::Empty,
            }],
            outputs: vec![TxOut {
                value: held.1.value,
                script: script(&alice),
            }],
            lock_time: 0,
            extra: 0,
            output_tokens: vec![Some(TokenHold { id, amount: 11 })],
            token_op: TokenOp::Transfer,
        },
        &held.1,
    );
    assert!(chain.mine(script(&alice), 3, time, vec![inflated], 48).is_err());

    let stolen = sign_one(
        &chain,
        &bob,
        Tx {
            version: 2,
            inputs: vec![TxIn {
                prev: held.0.clone(),
                sequence: 0,
                witness: Witness::Empty,
            }],
            outputs: vec![TxOut {
                value: held.1.value,
                script: script(&bob),
            }],
            lock_time: 0,
            extra: 0,
            output_tokens: vec![Some(TokenHold { id, amount: 10 })],
            token_op: TokenOp::Transfer,
        },
        &held.1,
    );
    assert!(chain.mine(script(&alice), 3, time, vec![stolen], 48).is_err());

    let plain = sign_one(
        &chain,
        &alice,
        Tx {
            version: 1,
            inputs: vec![TxIn {
                prev: held.0.clone(),
                sequence: 0,
                witness: Witness::Empty,
            }],
            outputs: vec![TxOut {
                value: held.1.value,
                script: script(&bob),
            }],
            lock_time: 0,
            extra: 0,
            output_tokens: Vec::new(),
            token_op: TokenOp::Transfer,
        },
        &held.1,
    );
    assert!(chain.mine(script(&alice), 3, time, vec![plain], 48).is_err());

    let overburn = sign_one(
        &chain,
        &alice,
        Tx {
            version: 2,
            inputs: vec![TxIn {
                prev: held.0.clone(),
                sequence: 0,
                witness: Witness::Empty,
            }],
            outputs: vec![TxOut {
                value: held.1.value,
                script: script(&alice),
            }],
            lock_time: 0,
            extra: 0,
            output_tokens: vec![None],
            token_op: TokenOp::Burn { id, amount: 11 },
        },
        &held.1,
    );
    assert!(chain.mine(script(&alice), 3, time, vec![overburn], 48).is_err());
    assert_eq!(chain.token_balance(&script(&alice), &id), 10);
}

#[test]
fn a_copied_ticker_is_a_different_token() {
    let (mut chain, alice, prev, entry) = funded();
    let first = issue_tx(&chain, &alice, prev, &entry, "Blue Jay", "JAY", 5);
    let first_id = first.output_tokens[0].clone().unwrap().id;
    let block = mine_to(&chain, script(&alice), 2, vec![first]);
    apply(&mut chain, block);
    let pay = chain
        .unspent(&script(&alice))
        .into_iter()
        .find(|(_, item)| item.token.is_none())
        .unwrap();
    let second = issue_tx(&chain, &alice, pay.0, &pay.1, "Other Jay", "JAY", 5);
    let second_id = second.output_tokens[0].clone().unwrap().id;
    assert_ne!(first_id, second_id);
    let block = mine_to(&chain, script(&alice), 3, vec![second]);
    apply(&mut chain, block);
    assert_eq!(chain.token(&first_id).unwrap().ticker, "JAY");
    assert_eq!(chain.token(&second_id).unwrap().ticker, "JAY");
    assert_eq!(chain.token_balance(&script(&alice), &first_id), 5);
    assert_eq!(chain.token_balance(&script(&alice), &second_id), 5);
}

#[test]
fn a_reorg_drops_tokens_from_the_losing_branch() {
    let (mut chain, alice, prev, entry) = funded();
    let issue = issue_tx(&chain, &alice, prev, &entry, "Fork", "FORK", 7);
    let id = issue.output_tokens[0].clone().unwrap().id;
    let block = mine_to(&chain, script(&alice), 2, vec![issue]);
    apply(&mut chain, block);
    assert!(chain.token(&id).is_some());

    let anchor = chain.block(&chain.canon_hashes()[1]).unwrap().clone();
    let mut alt = Chain::open(token_params());
    apply(&mut alt, anchor);
    let side = mine_to(&alt, script(&alice), 9, vec![]);
    apply(&mut alt, side.clone());
    let heavier = mine_to(&alt, script(&alice), 10, vec![]);
    let first = chain.consider(side.clone(), side.header.time).unwrap();
    let second = chain.consider(heavier.clone(), heavier.header.time).unwrap();
    assert!(
        matches!(
            (first.result, second.result),
            (ApplyResult::Side, ApplyResult::Reorg) | (ApplyResult::Reorg, ApplyResult::Extended)
        ),
        "first {:?}, second {:?}",
        first.result,
        second.result
    );
    assert_eq!(chain.tip(), heavier.hash());
    assert!(chain.token(&id).is_none());
    assert_eq!(chain.token_balance(&script(&alice), &id), 0);
}

#[test]
fn replay_rebuilds_the_same_token_balances() {
    let (mut chain, alice, prev, entry) = funded();
    let issue = issue_tx(&chain, &alice, prev, &entry, "Disk", "DISK", 9);
    let id = issue.output_tokens[0].clone().unwrap().id;
    let block = mine_to(&chain, script(&alice), 2, vec![issue]);
    apply(&mut chain, block);
    let mut replay = Chain::open(token_params());
    for hash in chain.canon_hashes().iter().skip(1) {
        let block = chain.block(hash).unwrap().clone();
        let now = block.header.time;
        replay.consider_stored(block, now).unwrap();
    }
    assert_eq!(replay.tip(), chain.tip());
    assert_eq!(replay.token_balance(&script(&alice), &id), 9);
    assert_eq!(replay.token(&id).unwrap().supply, 9);
}

#[test]
fn changing_a_token_amount_breaks_the_signature() {
    let (chain, alice, prev, entry) = funded();
    let mut issue = issue_tx(&chain, &alice, prev, &entry, "Sig", "SIG", 4);
    if let Some(hold) = issue.output_tokens[0].as_mut() {
        hold.amount = 5;
    }
    let decoded = Tx::decode(&issue.encode()).unwrap();
    assert_eq!(decoded.output_tokens[0].as_ref().unwrap().amount, 5);
    let msg = sighash(&chain.genesis(), &decoded, 0, entry.value, &entry.script);
    let Witness::Standard {
        signature, public, ..
    } = &decoded.inputs[0].witness
    else {
        panic!("witness");
    };
    assert!(canary_crypto::verify(alice.scheme, public, &msg.0, signature).is_err());
}

#[test]
fn markup_names_unknown_versions_and_trailing_bytes_are_rejected() {
    let (chain, alice, prev, entry) = funded();
    let issue = issue_tx(&chain, &alice, prev, &entry, "Ok", "OK", 1);
    let mut raw = issue.encode();
    let at = raw.windows(2).rposition(|window| window == b"Ok").unwrap();
    raw[at] = b'<';
    raw[at + 1] = b'>';
    assert!(Tx::decode(&raw).is_err());

    let mut trailing = issue.encode();
    trailing.push(0);
    assert!(Tx::decode(&trailing).is_err());

    let mut version = issue.encode();
    version[0] = 3;
    assert!(Tx::decode(&version).is_err());

    let mut short = issue;
    short.outputs[0].value = TOKEN_CARRIER_FEATHERS - 1;
    assert!(Tx::decode(&short.encode()).is_err());
}

fn mine_at(chain: &Chain, payout: Script, extra: u64, time: u64, txs: Vec<Tx>) -> Block {
    chain.mine(payout, extra, time, txs, 48).expect("seal")
}

fn tip_commitment_is_v2(chain: &Chain) -> bool {
    let mut entries = Vec::new();
    for (op, entry) in chain.utxos() {
        entries.push((
            op.txid,
            op.vout,
            entry.value,
            &entry.script,
            entry.height,
            entry.coinbase,
            entry.token.as_ref(),
        ));
    }
    let tip = chain.block(&chain.tip()).unwrap();
    tip.header.utxo_root == utxo_commitment_v2(&entries)
}

#[test]
fn tokens_follow_parent_median_time_across_the_boundary() {
    let key = keys(9);
    let payout = script(&key);
    let mut params = NetworkParams::devnet();
    let activation = params.genesis_time + params.target_spacing_ms * 8;
    params.tokens_activation_mtp_ms = Some(activation);
    let mut chain = Chain::open(params);
    let mut extra = 1u64;
    while chain.tip_median_time_past() < activation {
        let before = chain.tip_median_time_past();
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = mine_at(&chain, payout.clone(), extra, time, vec![]);
        extra += 1;
        apply(&mut chain, block);
        assert!(chain.tip_median_time_past() >= before);
        if chain.tip_median_time_past() < activation {
            assert!(!chain.tokens_active());
            assert!(!tip_commitment_is_v2(&chain));
            if chain.height() >= 2 {
                let (prev, entry) = chain
                    .unspent(&payout)
                    .into_iter()
                    .find(|(_, item)| chain.height() - item.height >= 1)
                    .expect("mature");
                let early = issue_tx(&chain, &key, prev, &entry, "Early", "EARLY", 1);
                let next = chain.tip_time() + chain.params().target_spacing_ms;
                assert!(chain
                    .mine(payout.clone(), extra, next, vec![early], 48)
                    .is_err());
            }
        }
    }
    assert!(chain.tokens_active());
    assert!(chain.tip_median_time_past() >= activation);
    // The block that first carries median time past across the activation
    // time was built on a parent that was still below it, so that block
    // keeps the old commitment. The next block uses the token commitment.
    assert!(!tip_commitment_is_v2(&chain));
    let time = chain.tip_time() + chain.params().target_spacing_ms;
    let crossed = mine_at(&chain, payout.clone(), extra, time, vec![]);
    extra += 1;
    apply(&mut chain, crossed);
    assert!(tip_commitment_is_v2(&chain));

    let (prev, entry) = chain
        .unspent(&payout)
        .into_iter()
        .find(|(_, item)| chain.height() - item.height >= 1)
        .expect("spendable");
    let issue = issue_tx(&chain, &key, prev, &entry, "Edge", "EDGE", 3);
    let time = chain.tip_time() + chain.params().target_spacing_ms;
    let block = mine_at(&chain, payout.clone(), extra, time, vec![issue]);
    apply(&mut chain, block);
    assert!(chain.tokens_active());

    let mut replay = Chain::open(chain.params().clone());
    for hash in chain.canon_hashes().iter().skip(1) {
        let stored = chain.block(hash).unwrap().clone();
        let now = stored.header.time;
        replay.consider_stored(stored, now).unwrap();
    }
    assert_eq!(replay.tip(), chain.tip());
    assert!(replay.tokens_active());
    assert!(tip_commitment_is_v2(&replay));
}

#[test]
fn a_reorg_below_the_token_boundary_turns_tokens_off() {
    let key = keys(11);
    let payout = script(&key);
    let mut params = NetworkParams::devnet();
    let activation = params.genesis_time + params.target_spacing_ms * 6;
    params.tokens_activation_mtp_ms = Some(activation);
    let mut chain = Chain::open(params.clone());
    let first = mine_at(
        &chain,
        payout.clone(),
        1,
        chain.tip_time() + params.target_spacing_ms,
        vec![],
    );
    apply(&mut chain, first);
    let anchor_hash = chain.tip();
    let mut extra = 2u64;
    while chain.tip_median_time_past() < activation {
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = mine_at(&chain, payout.clone(), extra, time, vec![]);
        extra += 1;
        apply(&mut chain, block);
    }
    assert!(chain.tokens_active());
    let (prev, entry) = chain
        .unspent(&payout)
        .into_iter()
        .find(|(_, item)| chain.height() - item.height >= 1)
        .expect("mature");
    let issue = issue_tx(&chain, &key, prev, &entry, "Side", "SIDE", 2);
    let time = chain.tip_time() + params.target_spacing_ms;
    let issued = mine_at(&chain, payout.clone(), extra, time, vec![issue]);
    apply(&mut chain, issued);
    let main_height = chain.height();

    let mut alt = Chain::open(params);
    for hash in chain.canon_hashes() {
        if *hash == chain.genesis() {
            continue;
        }
        let block = chain.block(hash).unwrap().clone();
        let now = block.header.time;
        alt.consider_stored(block, now).unwrap();
        if alt.tip() == anchor_hash {
            break;
        }
    }
    let mut side_blocks = Vec::new();
    let mut side_extra = 40u64;
    while alt.height() <= main_height {
        let time = alt.tip_time() + 1;
        let block = mine_at(&alt, payout.clone(), side_extra, time, vec![]);
        side_extra += 1;
        apply(&mut alt, block.clone());
        side_blocks.push(block);
        assert!(alt.tip_median_time_past() < activation);
    }
    let mut saw_reorg = false;
    for block in side_blocks {
        let now = block.header.time;
        let applied = chain.consider(block, now).unwrap();
        if applied.result == ApplyResult::Reorg {
            saw_reorg = true;
        }
    }
    assert!(saw_reorg);
    assert_eq!(chain.tip(), alt.tip());
    assert!(chain.tip_median_time_past() < activation);
    assert!(!chain.tokens_active());
    assert!(!tip_commitment_is_v2(&chain));
    let (prev, entry) = chain
        .unspent(&payout)
        .into_iter()
        .find(|(_, item)| chain.height() - item.height >= 1)
        .expect("mature");
    let again = issue_tx(&chain, &key, prev, &entry, "Back", "BACK", 2);
    let time = chain.tip_time() + 1;
    assert!(chain
        .mine(payout, side_extra, time, vec![again], 48)
        .is_err());
}

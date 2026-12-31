//! Escrow, multisig, and atomic swap, including the spends that must fail.

use super::*;
use crate::tokens::{TokenHold, TokenOp, TOKEN_CARRIER_FEATHERS};
use canary_crypto::{backup_hash, keygen, pk_hash, sign};
use canary_primitives::{Hash, SchemeId};

fn keys(seed: u8) -> canary_crypto::Keypair {
    keygen(SchemeId::Falcon512, &[seed; 32]).unwrap()
}

fn backup(seed: u8) -> canary_crypto::Keypair {
    keygen(SchemeId::SlhDsaShake128s, &[seed.wrapping_add(80); 32]).unwrap()
}

fn bak_hash(seed: u8) -> Hash {
    Hash([seed.wrapping_add(80); 32])
}

fn party(key: &canary_crypto::Keypair, bak: Hash) -> Party {
    Party::PayToKey {
        scheme: key.scheme,
        pk_hash: pk_hash(key.scheme, &key.public),
        backup_hash: bak,
    }
}

fn script(key: &canary_crypto::Keypair, bak: Hash) -> Script {
    party(key, bak).payout_script()
}

fn contract_params() -> NetworkParams {
    let mut params = NetworkParams::devnet();
    params.tokens_activation_mtp_ms = Some(0);
    params.contracts_activation_mtp_ms = Some(0);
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

fn mine_empty(chain: &mut Chain, payout: Script, extra: u64) {
    let block = mine_to(chain, payout, extra, vec![]);
    apply(chain, block);
}

fn auth(
    role: u8,
    key: &canary_crypto::Keypair,
    msg: &Hash,
) -> PartyAuth {
    PartyAuth {
        role,
        emergency: false,
        scheme: key.scheme,
        public: key.public.clone(),
        signature: sign(key.scheme, &key.secret, &msg.0).unwrap(),
    }
}

fn emergency_auth(role: u8, backup: &canary_crypto::Keypair, msg: &Hash) -> PartyAuth {
    PartyAuth {
        role,
        emergency: true,
        scheme: SchemeId::SlhDsaShake128s,
        public: backup.public.clone(),
        signature: sign(SchemeId::SlhDsaShake128s, &backup.secret, &msg.0).unwrap(),
    }
}

fn funded() -> (
    Chain,
    canary_crypto::Keypair,
    Hash,
    OutPoint,
    UtxoEntry,
) {
    let key = keys(3);
    let bak = bak_hash(3);
    let mut chain = Chain::open(contract_params());
    let block = mine_to(&chain, script(&key, bak), 1, vec![]);
    apply(&mut chain, block);
    let (prev, entry) = chain.unspent(&script(&key, bak))[0].clone();
    (chain, key, bak, prev, entry)
}

fn pay(
    chain: &Chain,
    key: &canary_crypto::Keypair,
    prev: OutPoint,
    entry: &UtxoEntry,
    outputs: Vec<TxOut>,
    holds: Vec<Option<TokenHold>>,
    version: u32,
) -> Tx {
    let mut tx = Tx {
        version,
        inputs: vec![TxIn {
            prev,
            sequence: 0,
            witness: Witness::Empty,
        }],
        outputs,
        lock_time: 0,
        extra: 0,
        output_tokens: if version == 2 { holds } else { Vec::new() },
        token_op: TokenOp::Transfer,
    };
    let msg = sighash(&chain.genesis(), &tx, 0, entry.value, &entry.script);
    tx.inputs[0].witness = Witness::Standard {
        scheme: key.scheme,
        public: key.public.clone(),
        signature: sign(key.scheme, &key.secret, &msg.0).unwrap(),
    };
    tx
}

fn escrow_script(
    buyer: Party,
    seller: Party,
    arbiter: Party,
    timeout_height: u32,
    claim_height: u32,
) -> Script {
    Script::Escrow {
        buyer,
        seller,
        arbiter,
        timeout_height,
        claim_height,
    }
}

fn open_escrow(
    chain: &mut Chain,
    funder: &canary_crypto::Keypair,
    funder_bak: Hash,
    buyer: Party,
    seller: Party,
    arbiter: Party,
    value: u64,
) -> (OutPoint, UtxoEntry) {
    let (prev, entry) = chain
        .unspent(&script(funder, funder_bak))
        .into_iter()
        .max_by_key(|(_, item)| item.value)
        .expect("funding output");
    let timeout = (chain.height() + 3) as u32;
    let claim = (chain.height() + 5) as u32;
    let locked = escrow_script(buyer, seller, arbiter, timeout, claim);
    let fee = 20_000;
    let change = entry.value - value - fee;
    let tx = pay(
        chain,
        funder,
        prev,
        &entry,
        vec![
            TxOut {
                value,
                script: locked.clone(),
            },
            TxOut {
                value: change,
                script: script(funder, funder_bak),
            },
        ],
        vec![None, None],
        1,
    );
    let block = mine_to(chain, script(funder, funder_bak), 2, vec![tx]);
    apply(chain, block);
    chain.unspent(&locked)[0].clone()
}

fn spend_contract(
    chain: &Chain,
    locked: &(OutPoint, UtxoEntry),
    fee: &(OutPoint, UtxoEntry),
    fee_key: &canary_crypto::Keypair,
    dest: Script,
    action: u8,
    auths_for: impl Fn(&Hash) -> Vec<PartyAuth>,
) -> Tx {
    let dest_value = locked.1.value;
    let fee_paid = 20_000;
    let change = fee.1.value - fee_paid;
    let mut tx = Tx {
        version: 1,
        inputs: vec![
            TxIn {
                prev: locked.0.clone(),
                sequence: 0,
                witness: Witness::Empty,
            },
            TxIn {
                prev: fee.0.clone(),
                sequence: 0,
                witness: Witness::Empty,
            },
        ],
        outputs: vec![
            TxOut {
                value: dest_value,
                script: dest,
            },
            TxOut {
                value: change,
                script: fee.1.script.clone(),
            },
        ],
        lock_time: 0,
        extra: 0,
        output_tokens: Vec::new(),
        token_op: TokenOp::Transfer,
    };
    let msg = sighash(
        &chain.genesis(),
        &tx,
        0,
        locked.1.value,
        &locked.1.script,
    );
    tx.inputs[0].witness = Witness::Contract {
        action,
        auths: auths_for(&msg),
    };
    let fee_msg = sighash(&chain.genesis(), &tx, 1, fee.1.value, &fee.1.script);
    tx.inputs[1].witness = Witness::Standard {
        scheme: fee_key.scheme,
        public: fee_key.public.clone(),
        signature: sign(fee_key.scheme, &fee_key.secret, &fee_msg.0).unwrap(),
    };
    tx
}

fn fee_utxo(chain: &Chain, owner: &Script) -> (OutPoint, UtxoEntry) {
    chain
        .unspent(owner)
        .into_iter()
        .find(|(_, entry)| entry.token.is_none() && !entry.coinbase)
        .or_else(|| chain.unspent(owner).into_iter().next())
        .expect("fee output")
}

#[test]
fn mainnet_and_testnet_schedule_contract_activation() {
    assert_eq!(
        NetworkParams::mainnet_draft().contracts_activation_mtp_ms,
        Some(TOKEN_CONTRACT_ACTIVATION_MTP_MS)
    );
    assert_eq!(
        NetworkParams::testnet().contracts_activation_mtp_ms,
        Some(TOKEN_CONTRACT_ACTIVATION_MTP_MS)
    );
    assert_eq!(NetworkParams::devnet().contracts_activation_mtp_ms, None);
    assert!(!Chain::open(NetworkParams::mainnet_draft()).contracts_active());
    assert!(!Chain::open(NetworkParams::testnet()).contracts_active());
}

#[test]
fn contracts_are_rejected_until_activation() {
    let key = keys(4);
    let bak = bak_hash(4);
    let mut chain = Chain::open(NetworkParams::devnet());
    let block = mine_to(&chain, script(&key, bak), 1, vec![]);
    apply(&mut chain, block);
    let (prev, entry) = chain.unspent(&script(&key, bak))[0].clone();
    let buyer = party(&key, bak);
    let seller = party(&keys(5), bak_hash(5));
    let arbiter = party(&keys(6), bak_hash(6));
    let locked = escrow_script(buyer, seller, arbiter, 8, 10);
    let tx = pay(
        &chain,
        &key,
        prev,
        &entry,
        vec![
            TxOut {
                value: 40_000,
                script: locked,
            },
            TxOut {
                value: entry.value - 60_000,
                script: script(&key, bak),
            },
        ],
        vec![None, None],
        1,
    );
    let time = chain.tip_time() + chain.params().target_spacing_ms;
    assert!(chain.mine(script(&key, bak), 2, time, vec![tx], 48).is_err());
}

#[test]
fn escrow_release_refund_and_claim_follow_the_covenant() {
    let (mut chain, buyer_key, buyer_bak, _, _) = funded();
    let seller_key = keys(7);
    let seller_bak = bak_hash(7);
    let arbiter_key = keys(8);
    let arbiter_bak = bak_hash(8);
    let buyer = party(&buyer_key, buyer_bak);
    let seller = party(&seller_key, seller_bak);
    let arbiter = party(&arbiter_key, arbiter_bak);
    let locked = open_escrow(
        &mut chain,
        &buyer_key,
        buyer_bak,
        buyer.clone(),
        seller.clone(),
        arbiter.clone(),
        50_000,
    );
    let fee = fee_utxo(&chain, &script(&buyer_key, buyer_bak));
    let time = chain.tip_time() + chain.params().target_spacing_ms;

    let buyer_only = spend_contract(
        &chain,
        &locked,
        &fee,
        &buyer_key,
        seller.payout_script(),
        ESCROW_RELEASE,
        |msg| vec![auth(1, &buyer_key, msg)],
    );
    assert!(chain
        .mine(script(&buyer_key, buyer_bak), 3, time, vec![buyer_only], 48)
        .is_err());

    let early_refund = spend_contract(
        &chain,
        &locked,
        &fee,
        &buyer_key,
        buyer.payout_script(),
        ESCROW_REFUND,
        |msg| vec![auth(1, &buyer_key, msg)],
    );
    assert!(chain
        .mine(
            script(&buyer_key, buyer_bak),
            3,
            time,
            vec![early_refund],
            48
        )
        .is_err());

    let stolen = spend_contract(
        &chain,
        &locked,
        &fee,
        &buyer_key,
        script(&keys(9), bak_hash(9)),
        ESCROW_RELEASE,
        |msg| vec![auth(1, &buyer_key, msg), auth(2, &seller_key, msg)],
    );
    assert!(chain
        .mine(script(&buyer_key, buyer_bak), 3, time, vec![stolen], 48)
        .is_err());

    let release = spend_contract(
        &chain,
        &locked,
        &fee,
        &buyer_key,
        seller.payout_script(),
        ESCROW_RELEASE,
        |msg| vec![auth(1, &buyer_key, msg), auth(2, &seller_key, msg)],
    );
    let block = mine_to(&chain, script(&buyer_key, buyer_bak), 3, vec![release]);
    apply(&mut chain, block);
    assert_eq!(chain.balance(&seller.payout_script()), 50_000);

    let locked = open_escrow(
        &mut chain,
        &buyer_key,
        buyer_bak,
        buyer.clone(),
        seller.clone(),
        arbiter.clone(),
        40_000,
    );
    let timeout_height = match &locked.1.script {
        Script::Escrow { timeout_height, .. } => *timeout_height as u64,
        _ => panic!("escrow"),
    };
    while chain.height() < timeout_height {
        let extra = 20 + chain.height();
        mine_empty(&mut chain, script(&buyer_key, buyer_bak), extra);
    }
    let fee = fee_utxo(&chain, &script(&buyer_key, buyer_bak));
    let refund = spend_contract(
        &chain,
        &locked,
        &fee,
        &buyer_key,
        buyer.payout_script(),
        ESCROW_REFUND,
        |msg| vec![auth(1, &buyer_key, msg)],
    );
    let block = mine_to(&chain, script(&buyer_key, buyer_bak), 30, vec![refund]);
    apply(&mut chain, block);
    assert!(chain.balance(&buyer.payout_script()) >= 40_000);

    let locked = open_escrow(
        &mut chain,
        &buyer_key,
        buyer_bak,
        buyer.clone(),
        seller.clone(),
        arbiter,
        30_000,
    );
    let claim_height = match &locked.1.script {
        Script::Escrow { claim_height, .. } => *claim_height as u64,
        _ => panic!("escrow"),
    };
    while chain.height() < claim_height {
        let extra = 40 + chain.height();
        mine_empty(&mut chain, script(&buyer_key, buyer_bak), extra);
    }
    if chain.unspent(&script(&seller_key, seller_bak)).is_empty() {
        let pay_seller = {
            let (prev, entry) = fee_utxo(&chain, &script(&buyer_key, buyer_bak));
            pay(
                &chain,
                &buyer_key,
                prev,
                &entry,
                vec![
                    TxOut {
                        value: 80_000,
                        script: script(&seller_key, seller_bak),
                    },
                    TxOut {
                        value: entry.value - 100_000,
                        script: script(&buyer_key, buyer_bak),
                    },
                ],
                vec![None, None],
                1,
            )
        };
        let block = mine_to(
            &chain,
            script(&buyer_key, buyer_bak),
            50,
            vec![pay_seller],
        );
        apply(&mut chain, block);
    }
    let fee = fee_utxo(&chain, &script(&seller_key, seller_bak));
    let claim = spend_contract(
        &chain,
        &locked,
        &fee,
        &seller_key,
        seller.payout_script(),
        ESCROW_CLAIM,
        |msg| vec![auth(2, &seller_key, msg)],
    );
    let block = mine_to(&chain, script(&buyer_key, buyer_bak), 51, vec![claim]);
    apply(&mut chain, block);
    assert!(chain.balance(&seller.payout_script()) >= 30_000);
}

#[test]
fn arbiter_can_refund_and_a_forged_role_is_rejected() {
    let (mut chain, buyer_key, buyer_bak, _, _) = funded();
    let seller_key = keys(11);
    let seller_bak = bak_hash(11);
    let arbiter_key = keys(12);
    let arbiter_bak = bak_hash(12);
    let buyer = party(&buyer_key, buyer_bak);
    let seller = party(&seller_key, seller_bak);
    let arbiter = party(&arbiter_key, arbiter_bak);
    let locked = open_escrow(
        &mut chain,
        &buyer_key,
        buyer_bak,
        buyer.clone(),
        seller,
        arbiter,
        45_000,
    );
    let fee = fee_utxo(&chain, &script(&buyer_key, buyer_bak));
    let time = chain.tip_time() + chain.params().target_spacing_ms;
    let forged = spend_contract(
        &chain,
        &locked,
        &fee,
        &buyer_key,
        buyer.payout_script(),
        ESCROW_REFUND,
        |msg| vec![auth(3, &buyer_key, msg)],
    );
    assert!(chain
        .mine(script(&buyer_key, buyer_bak), 3, time, vec![forged], 48)
        .is_err());

    let refund = spend_contract(
        &chain,
        &locked,
        &fee,
        &buyer_key,
        buyer.payout_script(),
        ESCROW_REFUND,
        |msg| vec![auth(3, &arbiter_key, msg)],
    );
    let block = mine_to(&chain, script(&buyer_key, buyer_bak), 3, vec![refund]);
    apply(&mut chain, block);
    assert!(chain.unspent(&locked.1.script).is_empty());
}

#[test]
fn multisig_requires_distinct_threshold_signers() {
    let (mut chain, a_key, a_bak, prev, entry) = funded();
    let b_key = keys(13);
    let b_bak = bak_hash(13);
    let c_key = keys(14);
    let c_bak = bak_hash(14);
    let mut signers = vec![
        party(&a_key, a_bak),
        party(&b_key, b_bak),
        party(&c_key, c_bak),
    ];
    signers.sort_by_key(|party| {
        let mut raw = Vec::new();
        party.encode(&mut raw);
        raw
    });
    let multi = Script::Multi {
        threshold: 2,
        signers: signers.clone(),
    };
    let create = pay(
        &chain,
        &a_key,
        prev,
        &entry,
        vec![
            TxOut {
                value: 60_000,
                script: multi.clone(),
            },
            TxOut {
                value: entry.value - 80_000,
                script: script(&a_key, a_bak),
            },
        ],
        vec![None, None],
        1,
    );
    let block = mine_to(&chain, script(&a_key, a_bak), 2, vec![create]);
    apply(&mut chain, block);
    let locked = chain.unspent(&multi)[0].clone();
    let fee = fee_utxo(&chain, &script(&a_key, a_bak));
    let time = chain.tip_time() + chain.params().target_spacing_ms;
    let dest = script(&b_key, b_bak);

    let one = spend_contract(
        &chain,
        &locked,
        &fee,
        &a_key,
        dest.clone(),
        MULTI_SPEND,
        |msg| {
            let role = signers
                .iter()
                .position(|party| party == &party_of(&a_key, a_bak))
                .unwrap() as u8;
            vec![auth(role, &a_key, msg)]
        },
    );
    assert!(chain
        .mine(script(&a_key, a_bak), 3, time, vec![one], 48)
        .is_err());

    let outsider = spend_contract(
        &chain,
        &locked,
        &fee,
        &a_key,
        dest.clone(),
        MULTI_SPEND,
        |msg| vec![auth(0, &a_key, msg), auth(1, &keys(15), msg)],
    );
    assert!(chain
        .mine(script(&a_key, a_bak), 3, time, vec![outsider], 48)
        .is_err());

    let two = spend_contract(
        &chain,
        &locked,
        &fee,
        &a_key,
        dest.clone(),
        MULTI_SPEND,
        |msg| {
            let mut auths = vec![
                auth(
                    signers
                        .iter()
                        .position(|party| party == &party_of(&a_key, a_bak))
                        .unwrap() as u8,
                    &a_key,
                    msg,
                ),
                auth(
                    signers
                        .iter()
                        .position(|party| party == &party_of(&b_key, b_bak))
                        .unwrap() as u8,
                    &b_key,
                    msg,
                ),
            ];
            auths.sort_by_key(|auth| auth.role);
            auths
        },
    );
    let block = mine_to(&chain, script(&a_key, a_bak), 3, vec![two]);
    apply(&mut chain, block);
    assert_eq!(chain.balance(&dest), 60_000);
}

fn party_of(key: &canary_crypto::Keypair, bak: Hash) -> Party {
    party(key, bak)
}

#[test]
fn swap_fill_is_atomic_and_maker_can_cancel() {
    let (chain, maker_key, maker_bak, prev, entry) = funded();
    let maker = party(&maker_key, maker_bak);
    let expiry = (chain.height() + 4) as u32;
    let swap = Script::Swap {
        maker: maker.clone(),
        offer_id: Hash::zero(),
        offer_amount: 70_000,
        want_id: Hash::zero(),
        want_amount: 25_000,
        expiry_height: expiry,
    };
    // offer and want ids must differ, so a CANARY-for-CANARY swap is rejected.
    let bad = pay(
        &chain,
        &maker_key,
        prev.clone(),
        &entry,
        vec![
            TxOut {
                value: 70_000,
                script: swap.clone(),
            },
            TxOut {
                value: entry.value - 90_000,
                script: script(&maker_key, maker_bak),
            },
        ],
        vec![None, None],
        1,
    );
    let time = chain.tip_time() + chain.params().target_spacing_ms;
    assert!(chain
        .mine(script(&maker_key, maker_bak), 2, time, vec![bad], 48)
        .is_err());

    // Fund a second chain path: issue a token, then offer CANARY for that token.
    let mut params = contract_params();
    params.tokens_activation_mtp_ms = Some(0);
    let mut chain = Chain::open(params);
    let block = mine_to(&chain, script(&maker_key, maker_bak), 1, vec![]);
    apply(&mut chain, block);
    let (prev, entry) = chain.unspent(&script(&maker_key, maker_bak))[0].clone();
    let creator = script(&maker_key, maker_bak);
    let id = crate::tokens::token_id(
        &chain.genesis(),
        &prev.txid,
        prev.vout,
        "Swap Jay",
        "SWJ",
        9,
        &creator,
    );
    let issue = {
        let mut tx = Tx {
            version: 2,
            inputs: vec![TxIn {
                prev: prev.clone(),
                sequence: 0,
                witness: Witness::Empty,
            }],
            outputs: vec![
                TxOut {
                    value: TOKEN_CARRIER_FEATHERS,
                    script: creator.clone(),
                },
                TxOut {
                    value: entry.value - TOKEN_CARRIER_FEATHERS - 20_000,
                    script: creator.clone(),
                },
            ],
            lock_time: 0,
            extra: 0,
            output_tokens: vec![Some(TokenHold { id, amount: 9 }), None],
            token_op: TokenOp::Issue {
                name: "Swap Jay".into(),
                ticker: "SWJ".into(),
                supply: 9,
            },
        };
        let msg = sighash(&chain.genesis(), &tx, 0, entry.value, &entry.script);
        tx.inputs[0].witness = Witness::Standard {
            scheme: maker_key.scheme,
            public: maker_key.public.clone(),
            signature: sign(maker_key.scheme, &maker_key.secret, &msg.0).unwrap(),
        };
        tx
    };
    let block = mine_to(&chain, creator.clone(), 2, vec![issue]);
    apply(&mut chain, block);

    let pay_out = chain
        .unspent(&creator)
        .into_iter()
        .find(|(_, item)| item.token.is_none())
        .unwrap();
    let expiry = (chain.height() + 4) as u32;
    let swap = Script::Swap {
        maker: maker.clone(),
        offer_id: Hash::zero(),
        offer_amount: 70_000,
        want_id: id,
        want_amount: 4,
        expiry_height: expiry,
    };
    let create = pay(
        &chain,
        &maker_key,
        pay_out.0.clone(),
        &pay_out.1,
        vec![
            TxOut {
                value: 70_000,
                script: swap.clone(),
            },
            TxOut {
                value: pay_out.1.value - 90_000,
                script: creator.clone(),
            },
        ],
        vec![None, None],
        2,
    );
    let block = mine_to(&chain, creator.clone(), 3, vec![create]);
    apply(&mut chain, block);
    let locked = chain.unspent(&swap)[0].clone();

    let token_utxo = chain
        .unspent(&creator)
        .into_iter()
        .find(|(_, item)| item.token.as_ref().map(|hold| hold.id) == Some(id))
        .unwrap();
    let fee = chain
        .unspent(&creator)
        .into_iter()
        .find(|(_, item)| item.token.is_none())
        .unwrap();
    let time = chain.tip_time() + chain.params().target_spacing_ms;

    let unpaid = Tx {
        version: 2,
        inputs: vec![
            TxIn {
                prev: locked.0.clone(),
                sequence: 0,
                witness: Witness::Contract {
                    action: SWAP_FILL,
                    auths: vec![],
                },
            },
            TxIn {
                prev: fee.0.clone(),
                sequence: 0,
                witness: Witness::Empty,
            },
        ],
        outputs: vec![
            TxOut {
                value: locked.1.value,
                script: creator.clone(),
            },
            TxOut {
                value: fee.1.value - 20_000,
                script: creator.clone(),
            },
        ],
        lock_time: 0,
        extra: 0,
        output_tokens: vec![None, None],
        token_op: TokenOp::Transfer,
    };
    let mut unpaid = unpaid;
    let fee_msg = sighash(&chain.genesis(), &unpaid, 1, fee.1.value, &fee.1.script);
    unpaid.inputs[1].witness = Witness::Standard {
        scheme: maker_key.scheme,
        public: maker_key.public.clone(),
        signature: sign(maker_key.scheme, &maker_key.secret, &fee_msg.0).unwrap(),
    };
    assert!(chain
        .mine(creator.clone(), 4, time, vec![unpaid], 48)
        .is_err());

    let fill = {
        let mut tx = Tx {
            version: 2,
            inputs: vec![
                TxIn {
                    prev: locked.0.clone(),
                    sequence: 0,
                    witness: Witness::Contract {
                        action: SWAP_FILL,
                        auths: vec![],
                    },
                },
                TxIn {
                    prev: token_utxo.0.clone(),
                    sequence: 0,
                    witness: Witness::Empty,
                },
                TxIn {
                    prev: fee.0.clone(),
                    sequence: 0,
                    witness: Witness::Empty,
                },
            ],
            outputs: vec![
                TxOut {
                    value: TOKEN_CARRIER_FEATHERS,
                    script: maker.payout_script(),
                },
                TxOut {
                    value: locked.1.value,
                    script: creator.clone(),
                },
                TxOut {
                    value: token_utxo.1.value + fee.1.value - TOKEN_CARRIER_FEATHERS - 20_000,
                    script: creator.clone(),
                },
            ],
            lock_time: 0,
            extra: 0,
            output_tokens: vec![
                Some(TokenHold { id, amount: 4 }),
                None,
                Some(TokenHold { id, amount: 5 }),
            ],
            token_op: TokenOp::Transfer,
        };
        for (index, item) in [(1usize, &token_utxo.1), (2, &fee.1)] {
            let msg = sighash(&chain.genesis(), &tx, index, item.value, &item.script);
            tx.inputs[index].witness = Witness::Standard {
                scheme: maker_key.scheme,
                public: maker_key.public.clone(),
                signature: sign(maker_key.scheme, &maker_key.secret, &msg.0).unwrap(),
            };
        }
        tx
    };
    let block = mine_to(&chain, creator.clone(), 4, vec![fill]);
    apply(&mut chain, block);
    assert_eq!(chain.token_balance(&maker.payout_script(), &id), 9);
    assert!(chain.unspent(&swap).is_empty());
    assert_eq!(chain.balance(&swap), 0);

    // Fresh swap, then maker cancel after expiry.
    let pay_out = chain
        .unspent(&creator)
        .into_iter()
        .find(|(_, item)| item.token.is_none() && item.value > 100_000)
        .unwrap();
    let expiry = (chain.height() + 2) as u32;
    let swap = Script::Swap {
        maker: maker.clone(),
        offer_id: Hash::zero(),
        offer_amount: 55_000,
        want_id: id,
        want_amount: 2,
        expiry_height: expiry,
    };
    let create = pay(
        &chain,
        &maker_key,
        pay_out.0.clone(),
        &pay_out.1,
        vec![
            TxOut {
                value: 55_000,
                script: swap.clone(),
            },
            TxOut {
                value: pay_out.1.value - 75_000,
                script: creator.clone(),
            },
        ],
        vec![None, None],
        2,
    );
    let block = mine_to(&chain, creator.clone(), 5, vec![create]);
    apply(&mut chain, block);
    while chain.height() < expiry as u64 {
        let extra = 60 + chain.height();
        mine_empty(&mut chain, creator.clone(), extra);
    }
    let locked = chain.unspent(&swap)[0].clone();
    let token_utxo = chain
        .unspent(&creator)
        .into_iter()
        .find(|(_, item)| item.token.as_ref().map(|hold| hold.id) == Some(id))
        .unwrap();
    let fee = chain
        .unspent(&creator)
        .into_iter()
        .find(|(_, item)| item.token.is_none())
        .unwrap();
    let time = chain.tip_time() + chain.params().target_spacing_ms;
    let late_fill = {
        let mut tx = Tx {
            version: 2,
            inputs: vec![
                TxIn {
                    prev: locked.0.clone(),
                    sequence: 0,
                    witness: Witness::Contract {
                        action: SWAP_FILL,
                        auths: vec![],
                    },
                },
                TxIn {
                    prev: token_utxo.0.clone(),
                    sequence: 0,
                    witness: Witness::Empty,
                },
                TxIn {
                    prev: fee.0.clone(),
                    sequence: 0,
                    witness: Witness::Empty,
                },
            ],
            outputs: vec![
                TxOut {
                    value: TOKEN_CARRIER_FEATHERS,
                    script: maker.payout_script(),
                },
                TxOut {
                    value: locked.1.value,
                    script: creator.clone(),
                },
                TxOut {
                    value: token_utxo.1.value + fee.1.value - TOKEN_CARRIER_FEATHERS - 20_000,
                    script: creator.clone(),
                },
            ],
            lock_time: 0,
            extra: 0,
            output_tokens: vec![
                Some(TokenHold { id, amount: 2 }),
                None,
                Some(TokenHold {
                    id,
                    amount: token_utxo.1.token.as_ref().unwrap().amount - 2,
                }),
            ],
            token_op: TokenOp::Transfer,
        };
        for (index, item) in [(1usize, &token_utxo.1), (2, &fee.1)] {
            let msg = sighash(&chain.genesis(), &tx, index, item.value, &item.script);
            tx.inputs[index].witness = Witness::Standard {
                scheme: maker_key.scheme,
                public: maker_key.public.clone(),
                signature: sign(maker_key.scheme, &maker_key.secret, &msg.0).unwrap(),
            };
        }
        tx
    };
    assert!(chain
        .mine(creator.clone(), 6, time, vec![late_fill], 48)
        .is_err());

    let cancel = {
        let mut tx = Tx {
            version: 1,
            inputs: vec![
                TxIn {
                    prev: locked.0.clone(),
                    sequence: 0,
                    witness: Witness::Empty,
                },
                TxIn {
                    prev: fee.0.clone(),
                    sequence: 0,
                    witness: Witness::Empty,
                },
            ],
            outputs: vec![
                TxOut {
                    value: locked.1.value,
                    script: maker.payout_script(),
                },
                TxOut {
                    value: fee.1.value - 20_000,
                    script: creator.clone(),
                },
            ],
            lock_time: 0,
            extra: 0,
            output_tokens: Vec::new(),
            token_op: TokenOp::Transfer,
        };
        let msg = sighash(
            &chain.genesis(),
            &tx,
            0,
            locked.1.value,
            &locked.1.script,
        );
        tx.inputs[0].witness = Witness::Contract {
            action: SWAP_CANCEL,
            auths: vec![auth(1, &maker_key, &msg)],
        };
        let fee_msg = sighash(&chain.genesis(), &tx, 1, fee.1.value, &fee.1.script);
        tx.inputs[1].witness = Witness::Standard {
            scheme: maker_key.scheme,
            public: maker_key.public.clone(),
            signature: sign(maker_key.scheme, &maker_key.secret, &fee_msg.0).unwrap(),
        };
        tx
    };
    let block = mine_to(&chain, creator, 7, vec![cancel]);
    apply(&mut chain, block);
    assert!(chain.unspent(&swap).is_empty());
    assert!(chain.balance(&maker.payout_script()) >= 55_000);
}

#[test]
fn backup_key_can_refund_after_the_primary_scheme_is_disabled() {
    let buyer_key = keys(3);
    let buyer_bak = backup(3);
    let buyer_hash = backup_hash(&buyer_bak.public);
    let mut chain = Chain::open(contract_params());
    let block = mine_to(&chain, script(&buyer_key, buyer_hash), 1, vec![]);
    apply(&mut chain, block);
    let seller_key = keys(16);
    let arbiter_key = keys(17);
    let buyer = party(&buyer_key, buyer_hash);
    let seller = party(&seller_key, bak_hash(16));
    let arbiter = party(&arbiter_key, bak_hash(17));
    let locked = open_escrow(
        &mut chain,
        &buyer_key,
        buyer_hash,
        buyer.clone(),
        seller,
        arbiter,
        35_000,
    );
    let timeout_height = match &locked.1.script {
        Script::Escrow { timeout_height, .. } => *timeout_height as u64,
        _ => panic!("escrow"),
    };
    while chain.height() < timeout_height {
        let extra = 20 + chain.height();
        mine_empty(&mut chain, script(&buyer_key, buyer_hash), extra);
    }
    chain.disable_scheme_for_tests(SchemeId::Falcon512);
    let fee = fee_utxo(&chain, &script(&buyer_key, buyer_hash));
    let time = chain.tip_time() + chain.params().target_spacing_ms;
    let primary = spend_contract(
        &chain,
        &locked,
        &fee,
        &buyer_key,
        buyer.payout_script(),
        ESCROW_REFUND,
        |msg| vec![auth(1, &buyer_key, msg)],
    );
    assert!(chain
        .mine(script(&buyer_key, buyer_hash), 30, time, vec![primary], 48)
        .is_err());

    let mut refund = spend_contract(
        &chain,
        &locked,
        &fee,
        &buyer_key,
        buyer.payout_script(),
        ESCROW_REFUND,
        |msg| vec![emergency_auth(1, &buyer_bak, msg)],
    );
    // Fee input still needs a valid spend. After Falcon is disabled the fee
    // output must use the backup path too.
    let fee_msg = sighash(&chain.genesis(), &refund, 1, fee.1.value, &fee.1.script);
    refund.inputs[1].witness = Witness::Emergency {
        public: buyer_bak.public.clone(),
        signature: sign(SchemeId::SlhDsaShake128s, &buyer_bak.secret, &fee_msg.0).unwrap(),
    };
    let block = mine_to(&chain, script(&buyer_key, buyer_hash), 31, vec![refund]);
    apply(&mut chain, block);
    assert!(chain.unspent(&locked.1.script).is_empty());
}

#[test]
fn a_reorg_drops_a_contract_from_the_losing_branch() {
    let (mut chain, key, bak, prev, entry) = funded();
    let seller = party(&keys(18), bak_hash(18));
    let arbiter = party(&keys(19), bak_hash(19));
    let locked_script = escrow_script(
        party(&key, bak),
        seller,
        arbiter,
        (chain.height() + 3) as u32,
        (chain.height() + 5) as u32,
    );
    let tx = pay(
        &chain,
        &key,
        prev,
        &entry,
        vec![
            TxOut {
                value: 40_000,
                script: locked_script.clone(),
            },
            TxOut {
                value: entry.value - 60_000,
                script: script(&key, bak),
            },
        ],
        vec![None, None],
        1,
    );
    let block = mine_to(&chain, script(&key, bak), 2, vec![tx]);
    apply(&mut chain, block);
    assert_eq!(chain.unspent(&locked_script).len(), 1);

    let anchor = chain.block(&chain.canon_hashes()[1]).unwrap().clone();
    let mut alt = Chain::open(contract_params());
    apply(&mut alt, anchor);
    let side = mine_to(&alt, script(&key, bak), 9, vec![]);
    apply(&mut alt, side.clone());
    let heavier = mine_to(&alt, script(&key, bak), 10, vec![]);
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
    assert!(chain.unspent(&locked_script).is_empty());
}

#[test]
fn replay_rebuilds_the_same_contract_outputs() {
    let (mut chain, key, bak, prev, entry) = funded();
    let locked_script = escrow_script(
        party(&key, bak),
        party(&keys(20), bak_hash(20)),
        party(&keys(21), bak_hash(21)),
        (chain.height() + 3) as u32,
        (chain.height() + 5) as u32,
    );
    let tx = pay(
        &chain,
        &key,
        prev,
        &entry,
        vec![
            TxOut {
                value: 40_000,
                script: locked_script.clone(),
            },
            TxOut {
                value: entry.value - 60_000,
                script: script(&key, bak),
            },
        ],
        vec![None, None],
        1,
    );
    let block = mine_to(&chain, script(&key, bak), 2, vec![tx]);
    apply(&mut chain, block);
    let mut replay = Chain::open(contract_params());
    for hash in chain.canon_hashes().iter().skip(1) {
        let block = chain.block(hash).unwrap().clone();
        let now = block.header.time;
        replay.consider_stored(block, now).unwrap();
    }
    assert_eq!(replay.unspent(&locked_script).len(), 1);
    assert_eq!(replay.balance(&locked_script), 40_000);
}

#[test]
fn changing_escrow_terms_breaks_the_signature() {
    let (chain, key, bak, prev, entry) = funded();
    let locked = escrow_script(
        party(&key, bak),
        party(&keys(22), bak_hash(22)),
        party(&keys(23), bak_hash(23)),
        8,
        10,
    );
    let mut tx = pay(
        &chain,
        &key,
        prev,
        &entry,
        vec![
            TxOut {
                value: 40_000,
                script: locked,
            },
            TxOut {
                value: entry.value - 60_000,
                script: script(&key, bak),
            },
        ],
        vec![None, None],
        1,
    );
    if let Script::Escrow { timeout_height, .. } = &mut tx.outputs[0].script {
        *timeout_height = 9;
    }
    let decoded = Tx::decode(&tx.encode()).unwrap();
    let msg = sighash(&chain.genesis(), &decoded, 0, entry.value, &entry.script);
    let Witness::Standard {
        signature, public, ..
    } = &decoded.inputs[0].witness
    else {
        panic!("witness");
    };
    assert!(canary_crypto::verify(key.scheme, public, &msg.0, signature).is_err());
}

fn sign_plain(
    chain: &Chain,
    tx: &mut Tx,
    spent: &[UtxoEntry],
    key: &canary_crypto::Keypair,
    skip: &[usize],
) {
    for index in 0..tx.inputs.len() {
        if skip.contains(&index) {
            continue;
        }
        let msg = sighash(
            &chain.genesis(),
            tx,
            index,
            spent[index].value,
            &spent[index].script,
        );
        tx.inputs[index].witness = Witness::Standard {
            scheme: key.scheme,
            public: key.public.clone(),
            signature: sign(key.scheme, &key.secret, &msg.0).unwrap(),
        };
    }
}

#[test]
fn two_swap_fills_cannot_share_one_payment() {
    let (mut chain, maker_key, maker_bak, prev, entry) = funded();
    let maker = party(&maker_key, maker_bak);
    let creator = script(&maker_key, maker_bak);
    let taker_key = keys(5);
    let taker = script(&taker_key, bak_hash(5));
    let id = crate::tokens::token_id(
        &chain.genesis(),
        &prev.txid,
        prev.vout,
        "Twin Jay",
        "TWJ",
        8,
        &creator,
    );
    let mut issue = Tx {
        version: 2,
        inputs: vec![TxIn {
            prev: prev.clone(),
            sequence: 0,
            witness: Witness::Empty,
        }],
        outputs: vec![
            TxOut {
                value: TOKEN_CARRIER_FEATHERS,
                script: creator.clone(),
            },
            TxOut {
                value: TOKEN_CARRIER_FEATHERS,
                script: creator.clone(),
            },
            TxOut {
                value: entry.value - 2 * TOKEN_CARRIER_FEATHERS - 20_000,
                script: creator.clone(),
            },
        ],
        lock_time: 0,
        extra: 0,
        output_tokens: vec![
            Some(TokenHold { id, amount: 4 }),
            Some(TokenHold { id, amount: 4 }),
            None,
        ],
        token_op: TokenOp::Issue {
            name: "Twin Jay".into(),
            ticker: "TWJ".into(),
            supply: 8,
        },
    };
    sign_plain(&chain, &mut issue, &[entry.clone()], &maker_key, &[]);
    let block = mine_to(&chain, creator.clone(), 2, vec![issue.clone()]);
    apply(&mut chain, block);
    let issued = issue.txid();
    let held = |chain: &Chain, vout: u32| {
        let op = OutPoint {
            txid: issued,
            vout,
        };
        let entry = chain
            .unspent(&creator)
            .into_iter()
            .find(|(seen, _)| *seen == op)
            .unwrap()
            .1;
        (op, entry)
    };
    let (first, first_entry) = held(&chain, 0);
    let (second, second_entry) = held(&chain, 1);
    let (change, change_entry) = held(&chain, 2);
    let expiry = (chain.height() + 20) as u32;
    let swap = Script::Swap {
        maker: maker.clone(),
        offer_id: id,
        offer_amount: 4,
        want_id: Hash::zero(),
        want_amount: 25_000,
        expiry_height: expiry,
    };
    let mut open = Tx {
        version: 2,
        inputs: vec![
            TxIn {
                prev: first,
                sequence: 0,
                witness: Witness::Empty,
            },
            TxIn {
                prev: second,
                sequence: 0,
                witness: Witness::Empty,
            },
            TxIn {
                prev: change,
                sequence: 0,
                witness: Witness::Empty,
            },
        ],
        outputs: vec![
            TxOut {
                value: TOKEN_CARRIER_FEATHERS,
                script: swap.clone(),
            },
            TxOut {
                value: TOKEN_CARRIER_FEATHERS,
                script: swap.clone(),
            },
            TxOut {
                value: change_entry.value - 20_000,
                script: creator.clone(),
            },
        ],
        lock_time: 0,
        extra: 0,
        output_tokens: vec![
            Some(TokenHold { id, amount: 4 }),
            Some(TokenHold { id, amount: 4 }),
            None,
        ],
        token_op: TokenOp::Transfer,
    };
    sign_plain(
        &chain,
        &mut open,
        &[first_entry, second_entry, change_entry],
        &maker_key,
        &[],
    );
    let block = mine_to(&chain, taker.clone(), 3, vec![open.clone()]);
    apply(&mut chain, block);
    mine_empty(&mut chain, creator.clone(), 4);
    mine_empty(&mut chain, creator.clone(), 5);
    let opened = open.txid();
    let swaps: Vec<(OutPoint, UtxoEntry)> = (0..2u32)
        .map(|vout| {
            let op = OutPoint {
                txid: opened,
                vout,
            };
            let entry = chain
                .unspent(&swap)
                .into_iter()
                .find(|(seen, _)| *seen == op)
                .unwrap()
                .1;
            (op, entry)
        })
        .collect();
    let (coin_op, coin) = chain.unspent(&taker).into_iter().next().unwrap();
    let fill = |pay_second: bool| {
        let maker_pay = if pay_second { 50_000 } else { 25_000 };
        let mut tx = Tx {
            version: 2,
            inputs: vec![
                TxIn {
                    prev: swaps[0].0.clone(),
                    sequence: 0,
                    witness: Witness::Contract {
                        action: SWAP_FILL,
                        auths: vec![],
                    },
                },
                TxIn {
                    prev: swaps[1].0.clone(),
                    sequence: 0,
                    witness: Witness::Contract {
                        action: SWAP_FILL,
                        auths: vec![],
                    },
                },
                TxIn {
                    prev: coin_op.clone(),
                    sequence: 0,
                    witness: Witness::Empty,
                },
            ],
            outputs: vec![
                TxOut {
                    value: 25_000,
                    script: creator.clone(),
                },
                TxOut {
                    value: if pay_second { 25_000 } else { 2 * TOKEN_CARRIER_FEATHERS },
                    script: if pay_second {
                        creator.clone()
                    } else {
                        taker.clone()
                    },
                },
                TxOut {
                    value: coin.value - maker_pay - 20_000,
                    script: taker.clone(),
                },
            ],
            lock_time: 0,
            extra: 0,
            output_tokens: if pay_second {
                vec![None, None, Some(TokenHold { id, amount: 8 })]
            } else {
                vec![None, Some(TokenHold { id, amount: 8 }), None]
            },
            token_op: TokenOp::Transfer,
        };
        sign_plain(
            &chain,
            &mut tx,
            &[swaps[0].1.clone(), swaps[1].1.clone(), coin.clone()],
            &taker_key,
            &[0, 1],
        );
        tx
    };
    let time = chain.tip_time() + chain.params().target_spacing_ms;
    assert!(chain
        .mine(taker.clone(), 6, time, vec![fill(false)], 48)
        .is_err());
    let block = mine_to(&chain, taker.clone(), 6, vec![fill(true)]);
    apply(&mut chain, block);
    assert_eq!(chain.token_balance(&taker, &id), 8);
    assert!(chain.balance(&creator) >= 50_000);
}

#[test]
fn two_escrow_releases_cannot_share_one_payment() {
    let (mut chain, buyer_key, buyer_bak, _, _) = funded();
    let seller_key = keys(7);
    let seller_bak = bak_hash(7);
    let arbiter_key = keys(8);
    let buyer = party(&buyer_key, buyer_bak);
    let seller = party(&seller_key, seller_bak);
    let arbiter = party(&arbiter_key, bak_hash(8));
    let first = open_escrow(
        &mut chain,
        &buyer_key,
        buyer_bak,
        buyer.clone(),
        seller.clone(),
        arbiter.clone(),
        40_000,
    );
    let second = open_escrow(
        &mut chain,
        &buyer_key,
        buyer_bak,
        buyer,
        seller.clone(),
        arbiter,
        30_000,
    );
    let fee = fee_utxo(&chain, &script(&buyer_key, buyer_bak));
    let release = |pay_second: bool| {
        let mut tx = Tx {
            version: 1,
            inputs: vec![
                TxIn {
                    prev: first.0.clone(),
                    sequence: 0,
                    witness: Witness::Empty,
                },
                TxIn {
                    prev: second.0.clone(),
                    sequence: 0,
                    witness: Witness::Empty,
                },
                TxIn {
                    prev: fee.0.clone(),
                    sequence: 0,
                    witness: Witness::Empty,
                },
            ],
            outputs: if pay_second {
                vec![
                    TxOut {
                        value: 40_000,
                        script: seller.payout_script(),
                    },
                    TxOut {
                        value: 30_000,
                        script: seller.payout_script(),
                    },
                    TxOut {
                        value: fee.1.value - 20_000,
                        script: script(&buyer_key, buyer_bak),
                    },
                ]
            } else {
                vec![
                    TxOut {
                        value: 40_000,
                        script: seller.payout_script(),
                    },
                    TxOut {
                        value: 30_000 + fee.1.value - 20_000,
                        script: script(&buyer_key, buyer_bak),
                    },
                ]
            },
            lock_time: 0,
            extra: 0,
            output_tokens: Vec::new(),
            token_op: TokenOp::Transfer,
        };
        for index in 0..2 {
            let msg = sighash(
                &chain.genesis(),
                &tx,
                index,
                if index == 0 { first.1.value } else { second.1.value },
                if index == 0 {
                    &first.1.script
                } else {
                    &second.1.script
                },
            );
            tx.inputs[index].witness = Witness::Contract {
                action: ESCROW_RELEASE,
                auths: vec![auth(3, &arbiter_key, &msg)],
            };
        }
        let msg = sighash(&chain.genesis(), &tx, 2, fee.1.value, &fee.1.script);
        tx.inputs[2].witness = Witness::Standard {
            scheme: buyer_key.scheme,
            public: buyer_key.public.clone(),
            signature: sign(buyer_key.scheme, &buyer_key.secret, &msg.0).unwrap(),
        };
        tx
    };
    let time = chain.tip_time() + chain.params().target_spacing_ms;
    assert!(chain
        .mine(
            script(&buyer_key, buyer_bak),
            8,
            time,
            vec![release(false)],
            48
        )
        .is_err());
    let block = mine_to(
        &chain,
        script(&buyer_key, buyer_bak),
        8,
        vec![release(true)],
    );
    apply(&mut chain, block);
    assert_eq!(chain.balance(&seller.payout_script()), 70_000);
}

#[test]
fn contracts_follow_parent_median_time_across_the_boundary() {
    let key = keys(30);
    let bak = bak_hash(30);
    let payout = script(&key, bak);
    let mut params = NetworkParams::devnet();
    let activation = params.genesis_time + params.target_spacing_ms * 8;
    params.contracts_activation_mtp_ms = Some(activation);
    let mut chain = Chain::open(params);
    let locked = escrow_script(
        party(&key, bak),
        party(&keys(31), bak_hash(31)),
        party(&keys(32), bak_hash(32)),
        40,
        50,
    );
    let mut extra = 1u64;
    while chain.tip_median_time_past() < activation {
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain
            .mine(payout.clone(), extra, time, vec![], 48)
            .expect("seal");
        extra += 1;
        apply(&mut chain, block);
        assert!(!chain.contracts_active() || chain.tip_median_time_past() >= activation);
        if chain.height() >= 2 && !chain.contracts_active() {
            let (prev, entry) = chain
                .unspent(&payout)
                .into_iter()
                .find(|(_, item)| chain.height() - item.height >= 1)
                .expect("mature");
            let tx = pay(
                &chain,
                &key,
                prev,
                &entry,
                vec![
                    TxOut {
                        value: 40_000,
                        script: locked.clone(),
                    },
                    TxOut {
                        value: entry.value - 60_000,
                        script: payout.clone(),
                    },
                ],
                vec![None, None],
                1,
            );
            let next = chain.tip_time() + chain.params().target_spacing_ms;
            assert!(chain
                .mine(payout.clone(), extra, next, vec![tx], 48)
                .is_err());
        }
    }
    assert!(chain.contracts_active());
    let (prev, entry) = chain
        .unspent(&payout)
        .into_iter()
        .find(|(_, item)| chain.height() - item.height >= 1)
        .expect("mature");
    let tx = pay(
        &chain,
        &key,
        prev,
        &entry,
        vec![
            TxOut {
                value: 40_000,
                script: locked.clone(),
            },
            TxOut {
                value: entry.value - 60_000,
                script: payout.clone(),
            },
        ],
        vec![None, None],
        1,
    );
    let time = chain.tip_time() + chain.params().target_spacing_ms;
    let block = chain
        .mine(payout.clone(), extra, time, vec![tx], 48)
        .expect("escrow after activation");
    apply(&mut chain, block);
    assert_eq!(chain.unspent(&locked).len(), 1);

    let mut replay = Chain::open(chain.params().clone());
    for hash in chain.canon_hashes().iter().skip(1) {
        let stored = chain.block(hash).unwrap().clone();
        let now = stored.header.time;
        replay.consider_stored(stored, now).unwrap();
    }
    assert_eq!(replay.tip(), chain.tip());
    assert!(replay.contracts_active());
    assert_eq!(replay.unspent(&locked).len(), 1);
}

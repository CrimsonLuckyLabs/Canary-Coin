//! Canonical little-endian block and transaction encoding.
//!
//! Txids hash the body with witnesses removed, under the domain
//! `canary-txid-v1`. The block hash covers the full header, including the
//! proof vector. The lattice seed covers the same header with the vector
//! omitted, so the miner can search for a vector without a cycle.
//!
//! `aux` is reserved for a future STARK signature-aggregate commitment. v0.1
//! requires it to be zero. Commit-reveal of record canary vectors is not
//! built: the solved dimension is public in the header immediately.

use crate::contracts::{
    contract_sigops, decode_contract, decode_contract_witness, encode_contract_tail,
    encode_contract_witness, Party, PartyAuth,
};
use crate::error::Error;
use crate::tokens::{
    decode_token_trailer, encode_token_trailer, token_shape_ok, TokenHold, TokenOp,
};
use canary_pow::find_vector_mine;
use canary_primitives::{
    put_bytes, put_hash, put_i64, put_u16, put_u32, put_u64, put_u8, take_bytes, take_hash,
    take_i64, take_u16, take_u32, take_u64, take_u8, Hash, SchemeId,
};

const MAX_INPUTS: usize = 4_096;
const MAX_OUTPUTS: usize = 4_096;
const MAX_TXS: usize = 50_000;
pub(crate) const MAX_WITNESS: usize = 16_384;
const MAX_VECTOR: usize = 128;
/// One signature check per non-empty witness.
pub const MAX_SIGOPS: usize = 4_096;
pub const MAX_TX_BYTES: usize = 100_000;
pub const MAX_NOTE_BYTES: usize = 80;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TreasuryKind {
    Bounty = 1,
    Ladder = 2,
}

impl TreasuryKind {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Bounty),
            2 => Some(Self::Ladder),
            _ => None,
        }
    }
}

/// Spending conditions. Treasury and null outputs have no spend path in v0.1.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Script {
    PayToKey {
        scheme: SchemeId,
        pk_hash: Hash,
        backup_hash: Hash,
    },
    Vault {
        pk_hash: Hash,
    },
    Treasury {
        kind: TreasuryKind,
    },
    Null,
    /// Unspendable bytes. The genesis coinbase uses this for the launch headline.
    /// Other transactions must not create one.
    Note(Vec<u8>),
    /// Bounty output for one ladder scheme. The only public key that spends it
    /// is the published honeypot key. A valid spend trips that scheme.
    Honeypot {
        scheme: SchemeId,
    },
    /// Buyer and seller lock funds. The arbiter can release or refund.
    /// After `timeout_height` the buyer can refund. After `claim_height` the
    /// seller can claim. Both heights are absolute block heights.
    Escrow {
        buyer: Party,
        seller: Party,
        arbiter: Party,
        timeout_height: u32,
        claim_height: u32,
    },
    /// `threshold` distinct parties from `signers` must authorize a spend.
    /// Signers are stored in canonical encoded order, with no duplicates.
    Multi {
        threshold: u8,
        signers: Vec<Party>,
    },
    /// Maker locks `offer_amount` of `offer_id` (zero id means CANARY feathers).
    /// A fill pays the maker `want_amount` of `want_id` before `expiry_height`.
    /// The maker can cancel at any time, including after expiry.
    Swap {
        maker: Party,
        offer_id: Hash,
        offer_amount: u64,
        want_id: Hash,
        want_amount: u64,
        expiry_height: u32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Witness {
    Empty,
    Standard {
        scheme: SchemeId,
        public: Vec<u8>,
        signature: Vec<u8>,
    },
    /// SPHINCS+ backup key. Valid only while the canary is red, or after the
    /// primary scheme has been disabled.
    Emergency {
        public: Vec<u8>,
        signature: Vec<u8>,
    },
    /// Signatures for an escrow, multisig, or swap input. A swap fill carries
    /// no signatures: the payment in the same transaction is the authorization.
    Contract {
        action: u8,
        auths: Vec<PartyAuth>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OutPoint {
    pub txid: Hash,
    pub vout: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxIn {
    pub prev: OutPoint,
    pub sequence: u32,
    pub witness: Witness,
}

impl TxIn {
    pub fn coinbase() -> Self {
        Self {
            prev: OutPoint {
                txid: Hash::zero(),
                vout: u32::MAX,
            },
            sequence: 0,
            witness: Witness::Empty,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TxOut {
    pub value: u64,
    pub script: Script,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tx {
    pub version: u32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    /// Absolute block height. Zero means unlocked. Relative locktime is not built.
    pub lock_time: u32,
    /// Coinbase-only extra. Included in the txid so a miner can grind it.
    /// Non-coinbase transactions must set this to zero.
    pub extra: u64,
    /// Parallel to `outputs` on version 2. Empty on version 1.
    pub output_tokens: Vec<Option<TokenHold>>,
    /// Version 1 stores [`TokenOp::Transfer`] and carries no tokens.
    pub token_op: TokenOp,
}

impl Tx {
    /// Token hold on output `vout`, if this transaction placed one there.
    pub fn output_token(&self, vout: usize) -> Option<&TokenHold> {
        self.output_tokens.get(vout).and_then(|hold| hold.as_ref())
    }
}

impl Tx {
    pub fn txid(&self) -> Hash {
        let mut buf = Vec::new();
        encode_tx(self, false, &mut buf);
        Hash::sha3(b"canary-txid-v1", &[&buf])
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        encode_tx(self, true, &mut buf);
        buf
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_TX_BYTES {
            return Err(Error::Codec);
        }
        let mut input = bytes;
        let tx = decode_tx(&mut input)?;
        if !input.is_empty() {
            return Err(Error::Codec);
        }
        Ok(tx)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: u32,
    pub network_id: u32,
    pub prev: Hash,
    pub merkle: Hash,
    pub tx_count: u32,
    pub time: u64,
    pub dimension: u16,
    pub f_millis: u32,
    pub lottery_target: Hash,
    pub nonce: u64,
    /// Reserved. Must be all zeros until a STARK aggregate is defined.
    pub aux: Hash,
    /// SHA3-256 of every witness, in order. Included in the block hash.
    /// The stored body keeps those witnesses so the commitment can be rechecked.
    pub witness_root: Hash,
    /// SHA3-256 of the UTXO set after this block. Included in the block hash.
    pub utxo_root: Hash,
    pub vector: Vec<i64>,
}

impl Header {
    pub fn hash(&self) -> Hash {
        let mut buf = Vec::new();
        encode_header(self, true, &mut buf);
        Hash::sha3(b"canary-block-v1", &[&buf])
    }

    pub fn lattice_seed(&self) -> Hash {
        self.lattice_seed_for(false)
    }

    /// Lattice seed for this header.
    ///
    /// Before the upgrade the seed covers `aux`, which is zero. After the
    /// upgrade `aux` holds the LLL basis hash, so the seed leaves `aux` out
    /// and uses a separate domain. The miner can then fill `aux` after the
    /// search without changing the lattice.
    pub fn lattice_seed_for(&self, bind_reduction: bool) -> Hash {
        let mut buf = Vec::new();
        if bind_reduction {
            let mut bare = self.clone();
            bare.aux = Hash::zero();
            encode_header(&bare, false, &mut buf);
            Hash::sha3(b"canary-lattice-seed-v2", &[&buf])
        } else {
            encode_header(self, false, &mut buf);
            Hash::sha3(b"canary-lattice-seed-v1", &[&buf])
        }
    }

    /// Try successive nonces. Each nonce is one lattice and at most one ticket.
    pub fn try_seal(&mut self, max_nonces: u64) -> bool {
        self.try_seal_for(max_nonces, false)
    }

    pub fn try_seal_for(&mut self, max_nonces: u64, bind_reduction: bool) -> bool {
        let start = self.nonce;
        let end = start.saturating_add(max_nonces);
        let mut n = start;
        while n < end {
            if self.attempt_for(n, bind_reduction) != SealAttempt::Miss
                && self.hash().below_target(&self.lottery_target)
            {
                return true;
            }
            n = n.saturating_add(1);
        }
        false
    }

    /// One nonce. A ticket is a short vector. Solved means the lottery also hit.
    pub fn attempt(&mut self, nonce: u64) -> SealAttempt {
        self.attempt_for(nonce, false)
    }

    pub fn attempt_for(&mut self, nonce: u64, bind_reduction: bool) -> SealAttempt {
        self.nonce = nonce;
        self.vector.clear();
        self.aux = Hash::zero();
        let seed = self.lattice_seed_for(bind_reduction);
        let found = if bind_reduction {
            canary_pow::find_vector_commitment(&seed.0, self.dimension, self.f_millis)
        } else {
            find_vector_mine(&seed.0, self.dimension, self.f_millis).map(|v| (v, Hash::zero()))
        };
        match found {
            Some((v, commitment)) => {
                self.vector = v;
                if bind_reduction {
                    self.aux = commitment;
                }
                if self.hash().below_target(&self.lottery_target) {
                    SealAttempt::Solved
                } else {
                    SealAttempt::Ticket
                }
            }
            None => SealAttempt::Miss,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealAttempt {
    Miss,
    Ticket,
    Solved,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub header: Header,
    pub txs: Vec<Tx>,
}

impl Block {
    pub fn hash(&self) -> Hash {
        self.header.hash()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        encode_header(&self.header, true, &mut buf);
        put_u32(&mut buf, self.txs.len() as u32);
        for tx in &self.txs {
            encode_tx(tx, true, &mut buf);
        }
        buf
    }

    pub fn encode_header(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        encode_header(&self.header, true, &mut buf);
        buf
    }

    pub fn decode_header(bytes: &[u8]) -> Result<Header, Error> {
        let mut input = bytes;
        let header = decode_header(&mut input)?;
        if !input.is_empty() {
            return Err(Error::Codec);
        }
        Ok(header)
    }

    /// Drops witnesses. The txid and the header's witness root do not change.
    pub fn strip_witnesses(&mut self) {
        for tx in &mut self.txs {
            for input in &mut tx.inputs {
                input.witness = Witness::Empty;
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut input = bytes;
        let header = decode_header(&mut input)?;
        let n = take_u32(&mut input).map_err(|_| Error::Codec)? as usize;
        if n > MAX_TXS || n as u32 != header.tx_count {
            return Err(Error::Codec);
        }
        // Do not reserve `n` slots up front. `n` is untrusted and can be
        // 50,000 while the remaining bytes are only a few dozen.
        let mut txs = Vec::new();
        for _ in 0..n {
            txs.push(decode_tx(&mut input)?);
        }
        if !input.is_empty() {
            return Err(Error::Codec);
        }
        Ok(Block { header, txs })
    }
}

pub fn is_coinbase(tx: &Tx) -> bool {
    tx.inputs.len() == 1
        && tx.inputs[0].prev.txid.is_zero()
        && tx.inputs[0].prev.vout == u32::MAX
        && matches!(tx.inputs[0].witness, Witness::Empty)
}

pub fn merkle_root(txids: &[Hash]) -> Hash {
    if txids.is_empty() {
        return Hash::zero();
    }
    let mut level = txids.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(Hash::zero());
        }
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks(2) {
            next.push(Hash::sha3(b"canary-merkle-v1", &[&pair[0].0, &pair[1].0]));
        }
        level = next;
    }
    level[0]
}

/// Sighash covers the witness-free body, the input index, the prevout value
/// and script, and the genesis hash. Only SIGHASH_ALL (0x01) exists.
pub fn sighash(
    genesis: &Hash,
    tx: &Tx,
    index: usize,
    prev_value: u64,
    prev_script: &Script,
) -> Hash {
    let mut body = Vec::new();
    encode_tx(tx, false, &mut body);
    let mut tail = Vec::new();
    put_u32(&mut tail, index as u32);
    put_u64(&mut tail, prev_value);
    encode_script(prev_script, &mut tail);
    tail.push(0x01);
    Hash::sha3(b"canary-sighash-v1", &[&genesis.0, &body, &tail])
}

/// Commitment to every witness in block order. Empty witnesses still contribute
/// their tag, so stripping them changes this hash. The header keeps the value
/// from mining time.
pub fn witness_commitment(txs: &[Tx]) -> Hash {
    let mut buf = Vec::new();
    for tx in txs {
        for input in &tx.inputs {
            encode_witness(&input.witness, &mut buf);
        }
    }
    Hash::sha3(b"canary-witness-v1", &[&buf])
}

/// Commitment to a UTXO set. Entries are sorted by txid, then vout.
/// Used for every block until the token upgrade. Token holds are not part of
/// this hash, so history before the upgrade keeps the same roots.
pub fn utxo_commitment(entries: &[(Hash, u32, u64, &Script, u64, bool)]) -> Hash {
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by(|&i, &j| {
        entries[i]
            .0
            .cmp(&entries[j].0)
            .then(entries[i].1.cmp(&entries[j].1))
    });
    let mut buf = Vec::new();
    for i in order {
        let (txid, vout, value, script, height, coinbase) = entries[i];
        put_hash(&mut buf, &txid);
        put_u32(&mut buf, vout);
        put_u64(&mut buf, value);
        encode_script(script, &mut buf);
        put_u64(&mut buf, height);
        put_u8(&mut buf, u8::from(coinbase));
    }
    Hash::sha3(b"canary-utxo-v1", &[&buf])
}

/// UTXO commitment from the token upgrade onward. Each entry also commits to
/// its token hold, so a miner cannot change a token amount without changing
/// the header root.
pub fn utxo_commitment_v2(
    entries: &[(Hash, u32, u64, &Script, u64, bool, Option<&TokenHold>)],
) -> Hash {
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by(|&i, &j| {
        entries[i]
            .0
            .cmp(&entries[j].0)
            .then(entries[i].1.cmp(&entries[j].1))
    });
    let mut buf = Vec::new();
    for i in order {
        let (txid, vout, value, script, height, coinbase, token) = entries[i];
        put_hash(&mut buf, &txid);
        put_u32(&mut buf, vout);
        put_u64(&mut buf, value);
        encode_script(script, &mut buf);
        put_u64(&mut buf, height);
        put_u8(&mut buf, u8::from(coinbase));
        match token {
            None => put_u8(&mut buf, 0),
            Some(hold) => {
                put_u8(&mut buf, 1);
                put_hash(&mut buf, &hold.id);
                put_u64(&mut buf, hold.amount);
            }
        }
    }
    Hash::sha3(b"canary-utxo-v2", &[&buf])
}

/// Non-empty witnesses. Consensus rejects a block with more than [`MAX_SIGOPS`].
pub fn sigop_count(txs: &[Tx]) -> usize {
    txs.iter()
        .flat_map(|tx| tx.inputs.iter())
        .map(|input| contract_sigops(&input.witness))
        .sum()
}

impl Script {
    /// The script's consensus encoding, as it appears inside a transaction.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_script(self, &mut out);
        out
    }

    /// Reads a script back from [`Script::encode`]'s bytes. Every byte must
    /// be used.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut input = bytes;
        let script = decode_script(&mut input)?;
        if !input.is_empty() {
            return Err(Error::Codec);
        }
        Ok(script)
    }
}

fn encode_script(script: &Script, out: &mut Vec<u8>) {
    match script {
        Script::PayToKey {
            scheme,
            pk_hash,
            backup_hash,
        } => {
            put_u8(out, 0);
            put_u8(out, *scheme as u8);
            put_hash(out, pk_hash);
            put_hash(out, backup_hash);
        }
        Script::Vault { pk_hash } => {
            put_u8(out, 1);
            put_hash(out, pk_hash);
        }
        Script::Treasury { kind } => {
            put_u8(out, 2);
            put_u8(out, *kind as u8);
        }
        Script::Null => put_u8(out, 3),
        Script::Note(bytes) => {
            put_u8(out, 4);
            put_u8(out, bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
        Script::Honeypot { scheme } => {
            put_u8(out, 5);
            put_u8(out, *scheme as u8);
        }
        other => {
            let _ = encode_contract_tail(other, out);
        }
    }
}

fn decode_script(input: &mut &[u8]) -> Result<Script, Error> {
    match take_u8(input).map_err(|_| Error::Codec)? {
        0 => {
            let scheme =
                SchemeId::from_u8(take_u8(input).map_err(|_| Error::Codec)?).ok_or(Error::Codec)?;
            let pk_hash = take_hash(input).map_err(|_| Error::Codec)?;
            let backup_hash = take_hash(input).map_err(|_| Error::Codec)?;
            Ok(Script::PayToKey {
                scheme,
                pk_hash,
                backup_hash,
            })
        }
        1 => Ok(Script::Vault {
            pk_hash: take_hash(input).map_err(|_| Error::Codec)?,
        }),
        2 => {
            let kind = TreasuryKind::from_u8(take_u8(input).map_err(|_| Error::Codec)?)
                .ok_or(Error::Codec)?;
            Ok(Script::Treasury { kind })
        }
        3 => Ok(Script::Null),
        4 => {
            let n = take_u8(input).map_err(|_| Error::Codec)? as usize;
            if n > MAX_NOTE_BYTES || input.len() < n {
                return Err(Error::Codec);
            }
            let bytes = input[..n].to_vec();
            *input = &input[n..];
            Ok(Script::Note(bytes))
        }
        5 => {
            let scheme =
                SchemeId::from_u8(take_u8(input).map_err(|_| Error::Codec)?).ok_or(Error::Codec)?;
            Ok(Script::Honeypot { scheme })
        }
        tag @ 6..=8 => decode_contract(tag, input),
        _ => Err(Error::Codec),
    }
}

fn encode_witness(w: &Witness, out: &mut Vec<u8>) {
    match w {
        Witness::Empty => put_u8(out, 0),
        Witness::Standard {
            scheme,
            public,
            signature,
        } => {
            put_u8(out, 1);
            put_u8(out, *scheme as u8);
            put_bytes(out, public);
            put_bytes(out, signature);
        }
        Witness::Emergency { public, signature } => {
            put_u8(out, 2);
            put_bytes(out, public);
            put_bytes(out, signature);
        }
        Witness::Contract { action, auths } => encode_contract_witness(*action, auths, out),
    }
}

fn decode_witness(input: &mut &[u8]) -> Result<Witness, Error> {
    match take_u8(input).map_err(|_| Error::Codec)? {
        0 => Ok(Witness::Empty),
        1 => {
            let scheme =
                SchemeId::from_u8(take_u8(input).map_err(|_| Error::Codec)?).ok_or(Error::Codec)?;
            Ok(Witness::Standard {
                scheme,
                public: take_bytes(input, MAX_WITNESS).map_err(|_| Error::Codec)?,
                signature: take_bytes(input, MAX_WITNESS).map_err(|_| Error::Codec)?,
            })
        }
        2 => Ok(Witness::Emergency {
            public: take_bytes(input, MAX_WITNESS).map_err(|_| Error::Codec)?,
            signature: take_bytes(input, MAX_WITNESS).map_err(|_| Error::Codec)?,
        }),
        3 => decode_contract_witness(input),
        _ => Err(Error::Codec),
    }
}

fn encode_tx(tx: &Tx, witness: bool, out: &mut Vec<u8>) {
    put_u32(out, tx.version);
    put_u32(out, tx.inputs.len() as u32);
    for inp in &tx.inputs {
        put_hash(out, &inp.prev.txid);
        put_u32(out, inp.prev.vout);
        put_u32(out, inp.sequence);
        if witness {
            encode_witness(&inp.witness, out);
        }
    }
    put_u32(out, tx.outputs.len() as u32);
    for o in &tx.outputs {
        put_u64(out, o.value);
        encode_script(&o.script, out);
    }
    put_u32(out, tx.lock_time);
    put_u64(out, tx.extra);
    if tx.version == 2 {
        encode_token_trailer(tx, out);
    }
}

fn decode_tx(input: &mut &[u8]) -> Result<Tx, Error> {
    let start = input.len();
    let version = take_u32(input).map_err(|_| Error::Codec)?;
    let n_in = take_u32(input).map_err(|_| Error::Codec)? as usize;
    if n_in > MAX_INPUTS {
        return Err(Error::Codec);
    }
    let mut inputs = Vec::new();
    for _ in 0..n_in {
        let prev = OutPoint {
            txid: take_hash(input).map_err(|_| Error::Codec)?,
            vout: take_u32(input).map_err(|_| Error::Codec)?,
        };
        let sequence = take_u32(input).map_err(|_| Error::Codec)?;
        let witness = decode_witness(input)?;
        inputs.push(TxIn {
            prev,
            sequence,
            witness,
        });
    }
    let n_out = take_u32(input).map_err(|_| Error::Codec)? as usize;
    if n_out > MAX_OUTPUTS {
        return Err(Error::Codec);
    }
    let mut outputs = Vec::new();
    for _ in 0..n_out {
        outputs.push(TxOut {
            value: take_u64(input).map_err(|_| Error::Codec)?,
            script: decode_script(input)?,
        });
    }
    let lock_time = take_u32(input).map_err(|_| Error::Codec)?;
    let extra = take_u64(input).map_err(|_| Error::Codec)?;
    let (output_tokens, token_op) = if version == 1 {
        (Vec::new(), TokenOp::Transfer)
    } else if version == 2 {
        decode_token_trailer(input, outputs.len())?
    } else {
        return Err(Error::Codec);
    };
    if start - input.len() > MAX_TX_BYTES {
        return Err(Error::Codec);
    }
    let tx = Tx {
        version,
        inputs,
        outputs,
        lock_time,
        extra,
        output_tokens,
        token_op,
    };
    if !token_shape_ok(&tx) {
        return Err(Error::Codec);
    }
    Ok(tx)
}

fn encode_header(h: &Header, with_vector: bool, out: &mut Vec<u8>) {
    put_u32(out, h.version);
    put_u32(out, h.network_id);
    put_hash(out, &h.prev);
    put_hash(out, &h.merkle);
    put_u32(out, h.tx_count);
    put_u64(out, h.time);
    put_u16(out, h.dimension);
    put_u32(out, h.f_millis);
    put_hash(out, &h.lottery_target);
    put_u64(out, h.nonce);
    put_hash(out, &h.aux);
    put_hash(out, &h.witness_root);
    put_hash(out, &h.utxo_root);
    if with_vector {
        put_u32(out, h.vector.len() as u32);
        for c in &h.vector {
            put_i64(out, *c);
        }
    }
}

fn decode_header(input: &mut &[u8]) -> Result<Header, Error> {
    let header = Header {
        version: take_u32(input).map_err(|_| Error::Codec)?,
        network_id: take_u32(input).map_err(|_| Error::Codec)?,
        prev: take_hash(input).map_err(|_| Error::Codec)?,
        merkle: take_hash(input).map_err(|_| Error::Codec)?,
        tx_count: take_u32(input).map_err(|_| Error::Codec)?,
        time: take_u64(input).map_err(|_| Error::Codec)?,
        dimension: take_u16(input).map_err(|_| Error::Codec)?,
        f_millis: take_u32(input).map_err(|_| Error::Codec)?,
        lottery_target: take_hash(input).map_err(|_| Error::Codec)?,
        nonce: take_u64(input).map_err(|_| Error::Codec)?,
        aux: take_hash(input).map_err(|_| Error::Codec)?,
        witness_root: take_hash(input).map_err(|_| Error::Codec)?,
        utxo_root: take_hash(input).map_err(|_| Error::Codec)?,
        vector: Vec::new(),
    };
    let n = take_u32(input).map_err(|_| Error::Codec)? as usize;
    if n > MAX_VECTOR {
        return Err(Error::Codec);
    }
    let mut vector = Vec::with_capacity(n);
    for _ in 0..n {
        vector.push(take_i64(input).map_err(|_| Error::Codec)?);
    }
    Ok(Header { vector, ..header })
}

#[cfg(test)]
mod fuzz {
    use super::*;

    #[test]
    fn random_bytes_do_not_panic_the_decoders() {
        let mut state = 0xC0FFEE_u64;
        for n in 0..400 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let len = (state % 240) as usize;
            let mut bytes = vec![0u8; len];
            for byte in &mut bytes {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                *byte = (state >> 33) as u8;
            }
            if n % 5 == 0 {
                bytes.splice(0..0, [1, 0, 0, 0].iter().copied());
            }
            let _ = Tx::decode(&bytes);
            let _ = Block::decode(&bytes);
            let _ = Block::decode_header(&bytes);
        }
    }

    #[test]
    fn a_huge_tx_count_does_not_decode_as_a_block() {
        let mut bytes = vec![0u8; 200];
        // version, network, prev, merkle, tx_count = 50_000, then a short tail.
        bytes[0..4].copy_from_slice(&1u32.to_le_bytes());
        let count_at = 4 + 4 + 32 + 32;
        bytes[count_at..count_at + 4].copy_from_slice(&50_000u32.to_le_bytes());
        assert!(Block::decode(&bytes).is_err());
        let mut huge_inputs = Vec::new();
        huge_inputs.extend_from_slice(&1u32.to_le_bytes());
        huge_inputs.extend_from_slice(&4_096u32.to_le_bytes());
        assert!(Tx::decode(&huge_inputs).is_err());
    }

    #[test]
    fn attempt_matches_reference_vector_and_hash() {
        let mut mined = Header {
            version: 1,
            network_id: 0,
            prev: Hash::zero(),
            merkle: Hash::zero(),
            tx_count: 0,
            time: 1_700_000_000,
            dimension: 16,
            f_millis: 1_600,
            lottery_target: Hash([0xff; 32]),
            nonce: 7,
            aux: Hash::zero(),
            witness_root: Hash::zero(),
            utxo_root: Hash::zero(),
            vector: Vec::new(),
        };
        let outcome = mined.attempt(7);
        assert_ne!(outcome, SealAttempt::Miss);
        let seed = mined.lattice_seed();
        let reference = canary_pow::find_vector(&seed.0, 16, 1_600).expect("reference ticket");
        assert_eq!(mined.vector, reference);
        let mut checked = mined.clone();
        checked.vector = reference;
        assert_eq!(mined.hash(), checked.hash());
        let easy = Hash([0xff; 32]);
        canary_pow::verify(&seed.0, 16, 1_600, &mined.vector, &mined.hash(), &easy).unwrap();
    }
}

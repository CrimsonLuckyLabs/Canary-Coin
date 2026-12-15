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

use crate::error::Error;
use canary_pow::find_vector;
use canary_primitives::{
    put_bytes, put_hash, put_i64, put_u16, put_u32, put_u64, put_u8, take_bytes, take_hash,
    take_i64, take_u16, take_u32, take_u64, take_u8, Hash, SchemeId,
};

const MAX_INPUTS: usize = 4_096;
const MAX_OUTPUTS: usize = 4_096;
const MAX_TXS: usize = 50_000;
const MAX_WITNESS: usize = 16_384;
const MAX_VECTOR: usize = 128;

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
    pub vector: Vec<i64>,
}

impl Header {
    pub fn hash(&self) -> Hash {
        let mut buf = Vec::new();
        encode_header(self, true, &mut buf);
        Hash::sha3(b"canary-block-v1", &[&buf])
    }

    pub fn lattice_seed(&self) -> Hash {
        let mut buf = Vec::new();
        encode_header(self, false, &mut buf);
        Hash::sha3(b"canary-lattice-seed-v1", &[&buf])
    }

    /// Try successive nonces. Each nonce is one lattice and at most one ticket.
    pub fn try_seal(&mut self, max_nonces: u64) -> bool {
        let start = self.nonce;
        let end = start.saturating_add(max_nonces);
        let mut n = start;
        while n < end {
            self.nonce = n;
            self.vector.clear();
            let seed = self.lattice_seed();
            if let Some(v) = find_vector(&seed.0, self.dimension, self.f_millis) {
                self.vector = v;
                if self.hash().below_target(&self.lottery_target) {
                    return true;
                }
            }
            n = n.saturating_add(1);
        }
        false
    }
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

    /// Drops witnesses. The txid does not change. Used after deep confirmation.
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
        let mut txs = Vec::with_capacity(n);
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
    }
}

fn decode_script(input: &mut &[u8]) -> Result<Script, Error> {
    match take_u8(input).map_err(|_| Error::Codec)? {
        0 => {
            let scheme = SchemeId::from_u8(take_u8(input).map_err(|_| Error::Codec)?)
                .ok_or(Error::Codec)?;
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
    }
}

fn decode_witness(input: &mut &[u8]) -> Result<Witness, Error> {
    match take_u8(input).map_err(|_| Error::Codec)? {
        0 => Ok(Witness::Empty),
        1 => {
            let scheme = SchemeId::from_u8(take_u8(input).map_err(|_| Error::Codec)?)
                .ok_or(Error::Codec)?;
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
}

fn decode_tx(input: &mut &[u8]) -> Result<Tx, Error> {
    let version = take_u32(input).map_err(|_| Error::Codec)?;
    let n_in = take_u32(input).map_err(|_| Error::Codec)? as usize;
    if n_in > MAX_INPUTS {
        return Err(Error::Codec);
    }
    let mut inputs = Vec::with_capacity(n_in);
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
    let mut outputs = Vec::with_capacity(n_out);
    for _ in 0..n_out {
        outputs.push(TxOut {
            value: take_u64(input).map_err(|_| Error::Codec)?,
            script: decode_script(input)?,
        });
    }
    let lock_time = take_u32(input).map_err(|_| Error::Codec)?;
    let extra = take_u64(input).map_err(|_| Error::Codec)?;
    Ok(Tx {
        version,
        inputs,
        outputs,
        lock_time,
        extra,
    })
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

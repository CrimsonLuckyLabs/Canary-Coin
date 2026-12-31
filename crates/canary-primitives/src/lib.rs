//! Shared types for Canary. Consensus commitments use SHA3-256. SHAKE256 is
//! used for XOF expansion (lattice seeds, key derivation). BLAKE3 is only for
//! non-consensus fast fingerprints; see [`blake3_32`].

mod codec;

pub use codec::{
    put_bytes, put_hash, put_i64, put_u16, put_u32, put_u64, put_u8, take_bytes, take_hash,
    take_i64, take_u16, take_u32, take_u64, take_u8, CodecError,
};

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Shake256};
use std::fmt;

/// Display ticker. Amounts on the wire are integer feathers.
pub const TICKER: &str = "CANARY";

/// Bech32m human-readable part. Addresses start with `canary1`.
pub const ADDRESS_HRP: &str = "canary";

/// One CANARY, in feathers. 1 CANARY = 100,000,000 feathers.
pub const FEATHERS_PER_CANARY: u64 = 100_000_000;

/// Alias for [`FEATHERS_PER_CANARY`].
pub const COIN: u64 = FEATHERS_PER_CANARY;

/// Wallet and relay default. Consensus still accepts a lower fee.
pub const DEFAULT_FEE_FEATHERS_PER_BYTE: u64 = 1;

/// Scheme ladder, in consensus order. Values are stable wire identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SchemeId {
    Falcon512 = 0,
    MlDsa65 = 1,
    Falcon1024 = 2,
    /// SLH-DSA-SHAKE-128s (SPHINCS+). Hash-based, not a lattice scheme.
    SlhDsaShake128s = 3,
}

impl SchemeId {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Falcon512),
            1 => Some(Self::MlDsa65),
            2 => Some(Self::Falcon1024),
            3 => Some(Self::SlhDsaShake128s),
            _ => None,
        }
    }

    pub fn next(self) -> Option<Self> {
        match self {
            Self::Falcon512 => Some(Self::MlDsa65),
            Self::MlDsa65 => Some(Self::Falcon1024),
            Self::Falcon1024 => Some(Self::SlhDsaShake128s),
            Self::SlhDsaShake128s => None,
        }
    }

    pub fn all() -> [Self; 4] {
        [
            Self::Falcon512,
            Self::MlDsa65,
            Self::Falcon1024,
            Self::SlhDsaShake128s,
        ]
    }

    /// Reference dimension used by the canary gauge. These are policy numbers,
    /// not a proof that the schemes are comparable. SLH-DSA is hash-based, so
    /// the lattice gauge does not apply (`u16::MAX`).
    pub fn default_param_dimension(self) -> u16 {
        match self {
            // Falcon-512 ring dimension n. The full NTRU lattice is 2n.
            // The gauge uses n, and docs say the comparison is a heuristic.
            Self::Falcon512 => 512,
            // Placeholder scale for ML-DSA-65 (module ring dimension). Not a
            // reduction to Falcon's lattice.
            Self::MlDsa65 => 256,
            Self::Falcon1024 => 1024,
            Self::SlhDsaShake128s => u16::MAX,
        }
    }
}

impl fmt::Display for SchemeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Falcon512 => "falcon-512",
            Self::MlDsa65 => "ml-dsa-65",
            Self::Falcon1024 => "falcon-1024",
            Self::SlhDsaShake128s => "slh-dsa-shake-128s",
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    pub const fn zero() -> Self {
        Self([0u8; 32])
    }

    pub fn is_zero(self) -> bool {
        self.0 == [0u8; 32]
    }

    /// Parse 64 lowercase or uppercase hex digits. Any other length or
    /// character is rejected.
    pub fn from_hex(text: &str) -> Option<Self> {
        if text.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        let bytes = text.as_bytes();
        for i in 0..32 {
            let hi = hex_nibble(bytes[i * 2])?;
            let lo = hex_nibble(bytes[i * 2 + 1])?;
            out[i] = (hi << 4) | lo;
        }
        Some(Self(out))
    }

    /// Strict big-endian comparison. Array order matches integer order.
    pub fn below_target(self, target: &Hash) -> bool {
        self.0 < target.0
    }

    pub fn sha3(domain: &[u8], parts: &[&[u8]]) -> Self {
        let mut h = Sha3_256::new();
        Digest::update(&mut h, domain);
        for p in parts {
            Digest::update(&mut h, p);
        }
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        Hash(out)
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub fn shake256(domain: &[u8], parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    Update::update(&mut h, domain);
    for p in parts {
        Update::update(&mut h, p);
    }
    h.finalize_xof().read(out);
}

/// Non-consensus fingerprint. Do not use this for txids, block hashes,
/// addresses, or proof-of-work. Callers: the p2p frame checksum that is
/// re-checked with SHA3 after decode, and nothing else.
pub fn blake3_32(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

/// Fixed 8-decimal encoding with no ticker. The unit of `value` is feathers.
pub fn format_coin(value: u64) -> String {
    let whole = value / FEATHERS_PER_CANARY;
    let frac = value % FEATHERS_PER_CANARY;
    format!("{whole}.{frac:08}")
}

/// Balance label. Trailing zeros are dropped: `1250000000` feathers is `12.5 CANARY`.
pub fn format_canary(feathers: u64) -> String {
    let whole = feathers / FEATHERS_PER_CANARY;
    let frac = feathers % FEATHERS_PER_CANARY;
    if frac == 0 {
        return format!("{whole} {TICKER}");
    }
    let mut frac_s = format!("{frac:08}");
    while frac_s.ends_with('0') {
        frac_s.pop();
    }
    format!("{whole}.{frac_s} {TICKER}")
}

/// Fee and other small amounts, for example `240 feathers` or `1 feather`.
pub fn format_feathers(feathers: u64) -> String {
    let digits = feathers.to_string();
    let mut grouped = String::new();
    for (i, c) in digits.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(c);
    }
    let grouped: String = grouped.chars().rev().collect();
    if feathers == 1 {
        format!("{grouped} feather")
    } else {
        format!("{grouped} feathers")
    }
}

/// A balance. Fees use [`format_feathers`] instead, including amounts under one CANARY.
pub fn format_amount(feathers: u64) -> String {
    format_canary(feathers)
}

/// Fee for a serialized transaction. Rate is feathers per byte.
pub fn fee_feathers(size_bytes: u64, feathers_per_byte: u64) -> Option<u64> {
    size_bytes.checked_mul(feathers_per_byte)
}

pub fn parse_coin(s: &str) -> Result<u64, ()> {
    let s = s.trim();
    let s = s.strip_suffix(TICKER).unwrap_or(s).trim();
    if s.is_empty() || s.starts_with('-') || s.starts_with('+') {
        return Err(());
    }
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    if whole.is_empty() || !whole.bytes().all(|c| c.is_ascii_digit()) {
        return Err(());
    }
    if frac.len() > 8 || !frac.bytes().all(|c| c.is_ascii_digit()) {
        return Err(());
    }
    let whole: u64 = whole.parse().map_err(|_| ())?;
    let mut frac_padded = frac.to_string();
    while frac_padded.len() < 8 {
        frac_padded.push('0');
    }
    let frac: u64 = if frac_padded.is_empty() {
        0
    } else {
        frac_padded.parse().map_err(|_| ())?
    };
    whole
        .checked_mul(FEATHERS_PER_CANARY)
        .and_then(|v| v.checked_add(frac))
        .ok_or(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha3_256_empty_kat() {
        // NIST FIPS 202, SHA3-256("").
        let h = Hash::sha3(b"", &[]);
        assert_eq!(
            h.to_string(),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
    }

    #[test]
    fn shake256_empty_kat() {
        // First 32 bytes of SHAKE256(""), from the Falcon reference KATs.
        let mut out = [0u8; 32];
        shake256(b"", &[], &mut out);
        assert_eq!(
            hex::encode(out),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
    }

    #[test]
    fn coin_parse_roundtrip() {
        assert_eq!(parse_coin("10").unwrap(), 10 * COIN);
        assert_eq!(parse_coin("0.3").unwrap(), 30_000_000);
        assert_eq!(parse_coin("0.30000000").unwrap(), 30_000_000);
        assert_eq!(format_coin(parse_coin("1.25").unwrap()), "1.25000000");
        assert!(parse_coin("-1").is_err());
        assert!(parse_coin("1.123456789").is_err());
        assert_eq!(parse_coin("10").unwrap(), 1_000_000_000);
        assert_eq!(parse_coin("0.3").unwrap(), 30_000_000);
        assert_eq!(format_canary(1_000_000_000), "10 CANARY");
        assert_eq!(format_canary(1_250_000_000), "12.5 CANARY");
        assert_eq!(format_canary(30_000_000), "0.3 CANARY");
        assert_eq!(format_canary(1), "0.00000001 CANARY");
        assert_eq!(format_feathers(1), "1 feather");
        assert_eq!(format_feathers(240), "240 feathers");
        assert_eq!(format_feathers(30_000_000), "30,000,000 feathers");
        assert_eq!(format_amount(1_250_000_000), "12.5 CANARY");
        assert_eq!(format_amount(FEATHERS_PER_CANARY), "1 CANARY");
        assert_eq!(fee_feathers(240, DEFAULT_FEE_FEATHERS_PER_BYTE), Some(240));
    }

    #[test]
    fn target_compare_is_big_endian() {
        let low = Hash([
            0x00, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0,
        ]);
        let high = Hash([
            0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0,
        ]);
        assert!(low.below_target(&high));
        assert!(!high.below_target(&low));
        assert!(!high.below_target(&high));
    }

    #[test]
    fn hash_from_hex_roundtrip() {
        let text = "000ea1071bfeedacf50430b84b5eaa0709a5973d55157f1a1986c0312c6a4858";
        let hash = Hash::from_hex(text).unwrap();
        assert_eq!(hash.to_string(), text);
        assert!(Hash::from_hex("00").is_none());
        assert!(Hash::from_hex(&"g".repeat(64)).is_none());
    }
}

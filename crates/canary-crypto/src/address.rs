//! Bech32m addresses, human-readable part `canary` (so strings start with `canary1`).
//!
//! A standard address commits to `SHA3-256("canary-pk-v1" || scheme || pk)` and
//! `SHA3-256("canary-backup-v1" || slh-dsa || backup_pk)`. The public keys
//! themselves appear only in the spend witness. A vault address commits only
//! to an SLH-DSA key.
use crate::Error;
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};
use canary_primitives::{Hash, SchemeId, ADDRESS_HRP};

const HRP: &str = ADDRESS_HRP;
const VERSION_STANDARD: u8 = 0;
const VERSION_VAULT: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressKind {
    Standard,
    Vault,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub kind: AddressKind,
    pub scheme: SchemeId,
    pub pk_hash: Hash,
    pub backup_hash: Hash,
}

pub fn pk_hash(scheme: SchemeId, public: &[u8]) -> Hash {
    Hash::sha3(b"canary-pk-v1", &[&[scheme as u8], public])
}

pub fn backup_hash(public: &[u8]) -> Hash {
    Hash::sha3(
        b"canary-backup-v1",
        &[&[SchemeId::SlhDsaShake128s as u8], public],
    )
}

pub fn address_for(
    kind: AddressKind,
    scheme: SchemeId,
    pk_hash: Hash,
    backup_hash: Hash,
) -> Result<String, Error> {
    if kind == AddressKind::Vault && scheme != SchemeId::SlhDsaShake128s {
        return Err(Error::Message("vault addresses are SLH-DSA only"));
    }
    let mut payload = Vec::new();
    match kind {
        AddressKind::Standard => {
            payload.push(VERSION_STANDARD);
            payload.push(scheme as u8);
            payload.extend_from_slice(&pk_hash.0);
            payload.extend_from_slice(&backup_hash.0);
        }
        AddressKind::Vault => {
            payload.push(VERSION_VAULT);
            payload.extend_from_slice(&pk_hash.0);
        }
    }
    let hrp = Hrp::parse(HRP).map_err(|_| Error::Message("hrp"))?;
    bech32::encode::<Bech32m>(hrp, &payload).map_err(|_| Error::Message("bech32"))
}

pub fn decode_address(s: &str) -> Result<Address, Error> {
    let checked = CheckedHrpstring::new::<Bech32m>(s).map_err(|_| Error::Message("bad address"))?;
    let expect = Hrp::parse(HRP).map_err(|_| Error::Message("hrp"))?;
    if checked.hrp() != expect {
        return Err(Error::Message("wrong address prefix"));
    }
    let bytes: Vec<u8> = checked.byte_iter().collect();
    if bytes.is_empty() {
        return Err(Error::Message("empty address"));
    }
    match bytes[0] {
        VERSION_STANDARD => {
            if bytes.len() != 2 + 32 + 32 {
                return Err(Error::Message("bad standard address length"));
            }
            let scheme = SchemeId::from_u8(bytes[1]).ok_or(Error::Message("bad scheme"))?;
            let mut pk = [0u8; 32];
            let mut bak = [0u8; 32];
            pk.copy_from_slice(&bytes[2..34]);
            bak.copy_from_slice(&bytes[34..66]);
            Ok(Address {
                kind: AddressKind::Standard,
                scheme,
                pk_hash: Hash(pk),
                backup_hash: Hash(bak),
            })
        }
        VERSION_VAULT => {
            if bytes.len() != 1 + 32 {
                return Err(Error::Message("bad vault address length"));
            }
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&bytes[1..33]);
            Ok(Address {
                kind: AddressKind::Vault,
                scheme: SchemeId::SlhDsaShake128s,
                pk_hash: Hash(pk),
                backup_hash: Hash::zero(),
            })
        }
        _ => Err(Error::Message("unknown address version")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bech32m_roundtrip_and_checksum() {
        let pk = Hash::sha3(b"t", &[b"pk"]);
        let bak = Hash::sha3(b"t", &[b"bak"]);
        let s = address_for(AddressKind::Standard, SchemeId::Falcon512, pk, bak).unwrap();
        assert!(s.starts_with("canary1"), "{s}");
        let decoded = decode_address(&s).unwrap();
        assert_eq!(decoded.scheme, SchemeId::Falcon512);
        assert_eq!(decoded.pk_hash, pk);
        assert_eq!(decoded.backup_hash, bak);
        let mut bad: Vec<u8> = s.into_bytes();
        let idx = bad.len() - 3;
        bad[idx] = if bad[idx] == b'q' { b'p' } else { b'q' };
        let bad = String::from_utf8(bad).unwrap();
        assert!(decode_address(&bad).is_err());

        let other = address_for(AddressKind::Standard, SchemeId::MlDsa65, pk, bak).unwrap();
        assert_ne!(decode_address(&other).unwrap().scheme, SchemeId::Falcon512);
        let vault = address_for(
            AddressKind::Vault,
            SchemeId::SlhDsaShake128s,
            pk,
            Hash::zero(),
        )
        .unwrap();
        assert_eq!(decode_address(&vault).unwrap().kind, AddressKind::Vault);
        assert!(address_for(AddressKind::Vault, SchemeId::Falcon512, pk, bak).is_err());
    }
}

//! Quantum-secure signatures and wallet cryptography.
//!
//! Launch signatures are Falcon-512 via PQClean (see `vendor/README.md`).
//! ML-DSA-65 is `fips204` 0.5.1 and SLH-DSA-SHAKE-128s is `fips205` 0.5.0,
//! both pure-Rust FIPS implementations that are not yet 1.0 and are not a
//! substitute for a formal audit. Every scheme's key generation is seeded.
//! There is no silent fallback to an OS-random key.

mod address;
mod falcon;
mod kdf;
mod mldsa;
mod seal;
mod slh;

use canary_primitives::SchemeId;
use fips204::traits::SerDes;
use thiserror::Error;
use zeroize::Zeroizing;

pub use address::{
    address_for, address_hrp, backup_hash, decode_address, pk_hash, Address, AddressKind,
};
pub use kdf::{mnemonic_from_phrase, new_mnemonic, subseed, Mnemonic};
pub use seal::{decrypt_blob, encrypt_blob, EncryptedBlob, KdfParams};

pub const SIGN_CONTEXT: &[u8] = b"canary";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("signature verification failed")]
    BadSignature,
    #[error("key generation failed")]
    Keygen,
    #[error("seeded key generation refused to draw OS randomness")]
    SeedUnavailable,
    #[error("wrong public key or signature length")]
    Length,
    #[error("wallet cipher failed")]
    Cipher,
    #[error("{0}")]
    Message(&'static str),
}

#[derive(Clone)]
pub struct Keypair {
    pub scheme: SchemeId,
    pub public: Vec<u8>,
    pub secret: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keypair")
            .field("scheme", &self.scheme)
            .field("public_len", &self.public.len())
            .field("secret", &"(redacted)")
            .finish()
    }
}

pub fn public_len(scheme: SchemeId) -> usize {
    match scheme {
        SchemeId::Falcon512 => falcon::PK512,
        SchemeId::Falcon1024 => falcon::PK1024,
        SchemeId::MlDsa65 => mldsa::PK,
        SchemeId::SlhDsaShake128s => slh::PK,
    }
}

pub fn secret_len(scheme: SchemeId) -> usize {
    match scheme {
        SchemeId::Falcon512 => falcon::SK512,
        SchemeId::Falcon1024 => falcon::SK1024,
        SchemeId::MlDsa65 => mldsa::SK,
        SchemeId::SlhDsaShake128s => slh::SK,
    }
}

pub fn max_sig_len(scheme: SchemeId) -> usize {
    match scheme {
        SchemeId::Falcon512 => falcon::SIG512,
        SchemeId::Falcon1024 => falcon::SIG1024,
        SchemeId::MlDsa65 => mldsa::SIG,
        SchemeId::SlhDsaShake128s => slh::SIG,
    }
}

/// Consensus honeypot public key. No private key is produced.
///
/// Falcon uses [`falcon::nums_public`]: a uniform polynomial, not keygen.
/// ML-DSA and SLH-DSA public keys are SHAKE256(`canary-honeypot-v1` || scheme)
/// bytes of the scheme's public length. ML-DSA's decoder rejects some
/// encodings; those are replaced by the same stream with the `t1` half
/// cleared, which is a valid encoding and still has no known secret.
/// SLH-DSA's public key is an unstructured byte string of the right length.
/// Spending any of these requires a signature the verifier accepts. See
/// `docs/SECURITY.md`.
pub fn honeypot_public(scheme: SchemeId) -> Vec<u8> {
    match scheme {
        SchemeId::Falcon512 => falcon::nums_public(9),
        SchemeId::Falcon1024 => falcon::nums_public(10),
        SchemeId::MlDsa65 => mldsa_nums(),
        SchemeId::SlhDsaShake128s => shake_public(scheme),
    }
}

fn shake_public(scheme: SchemeId) -> Vec<u8> {
    let mut out = vec![0u8; public_len(scheme)];
    canary_primitives::shake256(
        b"canary-honeypot-v1",
        &[&[scheme as u8]],
        &mut out,
    );
    out
}

fn mldsa_nums() -> Vec<u8> {
    let mut pk = shake_public(SchemeId::MlDsa65);
    if mldsa_bytes_ok(&pk) {
        return pk;
    }
    for byte in pk.iter_mut().skip(32) {
        *byte = 0;
    }
    pk
}

fn mldsa_bytes_ok(pk: &[u8]) -> bool {
    if pk.len() != mldsa::PK {
        return false;
    }
    let mut arr = [0u8; mldsa::PK];
    arr.copy_from_slice(pk);
    fips204::ml_dsa_65::PublicKey::try_from_bytes(arr).is_ok()
}

pub fn keygen(scheme: SchemeId, subseed: &[u8; 32]) -> Result<Keypair, Error> {
    let (public, secret) = match scheme {
        SchemeId::Falcon512 => falcon::keygen512(subseed)?,
        SchemeId::Falcon1024 => falcon::keygen1024(subseed)?,
        SchemeId::MlDsa65 => mldsa::keygen(subseed)?,
        SchemeId::SlhDsaShake128s => slh::keygen(subseed)?,
    };
    Ok(Keypair {
        scheme,
        public,
        secret,
    })
}

pub fn sign(scheme: SchemeId, secret: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    match scheme {
        SchemeId::Falcon512 => falcon::sign512(secret, message),
        SchemeId::Falcon1024 => falcon::sign1024(secret, message),
        SchemeId::MlDsa65 => mldsa::sign(secret, message),
        SchemeId::SlhDsaShake128s => slh::sign(secret, message),
    }
}

pub fn verify(
    scheme: SchemeId,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    match scheme {
        SchemeId::Falcon512 => falcon::verify512(public, message, signature),
        SchemeId::Falcon1024 => falcon::verify1024(public, message, signature),
        SchemeId::MlDsa65 => mldsa::verify(public, message, signature),
        SchemeId::SlhDsaShake128s => slh::verify(public, message, signature),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use canary_primitives::SchemeId;

    fn roundtrip(scheme: SchemeId) {
        let seed = [7u8; 32];
        let a = keygen(scheme, &seed).unwrap();
        let b = keygen(scheme, &seed).unwrap();
        assert_eq!(a.public, b.public, "{scheme} keygen is not deterministic");
        let other = keygen(scheme, &[8u8; 32]).unwrap();
        assert_ne!(a.public, other.public);
        let msg = b"canary-kat-message";
        let sig1 = sign(scheme, &a.secret, msg).unwrap();
        let sig2 = sign(scheme, &a.secret, msg).unwrap();
        assert_eq!(sig1, sig2, "{scheme} signatures are not deterministic");
        verify(scheme, &a.public, msg, &sig1).unwrap();
        let mut bad = sig1.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert!(verify(scheme, &a.public, msg, &bad).is_err());
        assert!(verify(scheme, &a.public, b"other", &sig1).is_err());
    }

    #[test]
    fn falcon512_deterministic_roundtrip() {
        roundtrip(SchemeId::Falcon512);
    }

    #[test]
    fn falcon1024_deterministic_roundtrip() {
        roundtrip(SchemeId::Falcon1024);
    }

    #[test]
    fn mldsa65_deterministic_roundtrip() {
        roundtrip(SchemeId::MlDsa65);
    }

    #[test]
    fn slh_deterministic_roundtrip() {
        roundtrip(SchemeId::SlhDsaShake128s);
    }

    #[test]
    fn mldsa65_c2sp_accumulated_kat() {
        // C2SP CCTV accumulated ML-DSA-65 keygen + deterministic signature.
        // https://github.com/C2SP/CCTV  (100 iterations; the debug hash)
        use fips204::ml_dsa_65;
        use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        use sha3::Shake128;

        let n = 100;
        let expected = "8358a1843220194417cadbc2651295cd8fc65125b5a5c1a239a16dc8b57ca199";
        let mut seeds = Shake128::default().finalize_xof();
        let mut acc = Shake128::default();
        for _ in 0..n {
            let mut xi = [0u8; 32];
            seeds.read(&mut xi);
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
            let sig = sk.try_sign_with_seed(&[0u8; 32], b"", b"").unwrap();
            assert!(pk.verify(b"", &sig, b""));
            acc.update(&pk.into_bytes());
            acc.update(&sig);
        }
        let mut out = [0u8; 32];
        acc.finalize_xof().read(&mut out);
        assert_eq!(hex::encode(out), expected);
    }
}

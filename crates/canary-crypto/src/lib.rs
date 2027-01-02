//! Quantum-secure signatures and wallet cryptography.
//!
//! Launch signatures are Falcon-512 via PQClean (see `vendor/README.md`).
//! ML-DSA-65 is `fips204` 0.5.1 and SLH-DSA-SHAKE-128s is `fips205` 0.5.0,
//! both pure-Rust FIPS implementations that are not yet 1.0 and are not a
//! substitute for a formal audit. Every scheme's key generation is seeded.
//! There is no silent fallback to an OS-random key.

mod address;
mod falcon;
mod honeypot;
mod kdf;
mod mldsa;
mod seal;
mod slh;

use canary_primitives::SchemeId;
use thiserror::Error;
use zeroize::Zeroizing;

pub use address::{
    address_for, address_hrp, backup_hash, decode_address, pk_hash, Address, AddressKind,
};
pub use kdf::{mnemonic_from_phrase, new_mnemonic, subseed, subseed_hd, Mnemonic};
pub use honeypot::{
    honeypot_test_keypair, honeypot_test_public, honeypot_test_subseed, open_honeypot_keys,
    seal_honeypot_keys, HONEYPOT_TEST_DOMAIN,
};
pub use seal::{
    decrypt_blob, decrypt_blob_with_aad, encrypt_blob, encrypt_blob_with_aad, EncryptedBlob,
    KdfParams,
};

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

/// Accept a public key only when the scheme's own decoder accepts it.
pub fn parse_public(scheme: SchemeId, public: &[u8]) -> Result<(), Error> {
    match scheme {
        SchemeId::Falcon512 => falcon::parse_public(9, public),
        SchemeId::Falcon1024 => falcon::parse_public(10, public),
        SchemeId::MlDsa65 => mldsa::parse_public(public),
        SchemeId::SlhDsaShake128s => slh::parse_public(public),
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

/// Same check as [`verify`], and Falcon signatures must use the compressed
/// length with no trailing padding. Other schemes are unchanged.
pub fn verify_canonical(
    scheme: SchemeId,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    match scheme {
        SchemeId::Falcon512 if !falcon::canonical512(signature) => Err(Error::BadSignature),
        SchemeId::Falcon1024 if !falcon::canonical1024(signature) => Err(Error::BadSignature),
        _ => verify(scheme, public, message, signature),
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
        verify_canonical(scheme, &a.public, msg, &sig1).unwrap();
    }

    #[test]
    fn falcon_padding_is_accepted_only_by_the_legacy_check() {
        for scheme in [SchemeId::Falcon512, SchemeId::Falcon1024] {
            let keys = keygen(scheme, &[3u8; 32]).unwrap();
            let msg = b"pad";
            let sig = sign(scheme, &keys.secret, msg).unwrap();
            let padded_len = if scheme == SchemeId::Falcon512 { 666 } else { 1280 };
            assert!(sig.len() < padded_len, "{scheme} signature already padded");
            let mut padded = sig.clone();
            padded.resize(padded_len, 0);
            verify(scheme, &keys.public, msg, &padded).unwrap();
            assert!(verify_canonical(scheme, &keys.public, msg, &padded).is_err());
            verify_canonical(scheme, &keys.public, msg, &sig).unwrap();
        }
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

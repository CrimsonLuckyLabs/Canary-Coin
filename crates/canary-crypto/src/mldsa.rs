//! ML-DSA-65 via `fips204` 0.5.1 (`keygen_from_seed`, deterministic signing).
use crate::{Error, SIGN_CONTEXT};
use canary_primitives::shake256;
use fips204::ml_dsa_65::{self, PrivateKey, PublicKey};
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use zeroize::{Zeroize, Zeroizing};

pub const PK: usize = ml_dsa_65::PK_LEN;
pub const SK: usize = ml_dsa_65::SK_LEN;
pub const SIG: usize = ml_dsa_65::SIG_LEN;

pub fn keygen(subseed: &[u8; 32]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(subseed);
    let public = pk.into_bytes().to_vec();
    let secret = Zeroizing::new(sk.into_bytes().to_vec());
    Ok((public, secret))
}

fn sign_seed(secret: &[u8], message: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    shake256(b"canary-mldsa-rnd-v1", &[secret, message], &mut out);
    out
}

pub fn sign(secret: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    if secret.len() != SK {
        return Err(Error::Length);
    }
    let mut arr = [0u8; SK];
    arr.copy_from_slice(secret);
    let sk = PrivateKey::try_from_bytes(arr).map_err(|_| Error::Keygen);
    arr.zeroize();
    let sk = sk?;
    let rnd = sign_seed(secret, message);
    let sig = sk
        .try_sign_with_seed(&rnd, message, SIGN_CONTEXT)
        .map_err(|_| Error::Keygen)?;
    Ok(sig.to_vec())
}

pub fn parse_public(public: &[u8]) -> Result<(), Error> {
    if public.len() != PK {
        return Err(Error::Length);
    }
    let mut pk_arr = [0u8; PK];
    pk_arr.copy_from_slice(public);
    PublicKey::try_from_bytes(pk_arr).map(|_| ()).map_err(|_| Error::Length)
}

pub fn verify(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    if public.len() != PK || signature.len() != SIG {
        return Err(Error::Length);
    }
    let mut pk_arr = [0u8; PK];
    pk_arr.copy_from_slice(public);
    let mut sig_arr = [0u8; SIG];
    sig_arr.copy_from_slice(signature);
    let pk = PublicKey::try_from_bytes(pk_arr).map_err(|_| Error::Length)?;
    if pk.verify(message, &sig_arr, SIGN_CONTEXT) {
        Ok(())
    } else {
        Err(Error::BadSignature)
    }
}

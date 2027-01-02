//! SLH-DSA-SHAKE-128s via `fips205` 0.5.0. Signing uses the deterministic
//! (non-hedged) variant, so the RNG is not consulted. If it is, signing fails.
use crate::{Error, SIGN_CONTEXT};
use canary_primitives::shake256;
use fips205::slh_dsa_shake_128s::{self, PrivateKey, PublicKey};
use fips205::traits::{KeyGen, SerDes, Signer, Verifier};
use rand_core::{CryptoRng, Error as RngError, RngCore};
use std::num::NonZeroU32;
use zeroize::{Zeroize, Zeroizing};

pub const PK: usize = slh_dsa_shake_128s::PK_LEN;
pub const SK: usize = slh_dsa_shake_128s::SK_LEN;
pub const SIG: usize = slh_dsa_shake_128s::SIG_LEN;
const N: usize = 16;

struct RefuseRng;

impl RngCore for RefuseRng {
    fn next_u32(&mut self) -> u32 {
        panic!("SLH-DSA deterministic signing must not draw randomness");
    }
    fn next_u64(&mut self) -> u64 {
        panic!("SLH-DSA deterministic signing must not draw randomness");
    }
    fn fill_bytes(&mut self, _dest: &mut [u8]) {
        panic!("SLH-DSA deterministic signing must not draw randomness");
    }
    fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), RngError> {
        Err(RngError::from(
            NonZeroU32::new(RngError::CUSTOM_START).unwrap(),
        ))
    }
}

impl CryptoRng for RefuseRng {}

pub fn keygen(subseed: &[u8; 32]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    let mut expanded = [0u8; N * 3];
    shake256(b"canary-slh-expand-v1", &[subseed], &mut expanded);
    let sk_seed: [u8; N] = expanded[0..N].try_into().unwrap();
    let sk_prf: [u8; N] = expanded[N..2 * N].try_into().unwrap();
    let pk_seed: [u8; N] = expanded[2 * N..].try_into().unwrap();
    let (pk, sk) = slh_dsa_shake_128s::KG::keygen_from_seed::<N>(&sk_seed, &sk_prf, &pk_seed);
    Ok((
        pk.into_bytes().to_vec(),
        Zeroizing::new(sk.into_bytes().to_vec()),
    ))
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
    let sig = sk
        .try_sign_with_rng(&mut RefuseRng, message, SIGN_CONTEXT, false)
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

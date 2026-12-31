//! Wallet encryption at rest: Argon2id (password) and XChaCha20-Poly1305.
//! Recommended parameters follow the OWASP memory floor (19 MiB, t=2, p=1).
//! Tests use a tiny KDF so the suite stays fast; production callers must use
//! [`KdfParams::recommended`].
use crate::Error;
use aead::{Aead, KeyInit, Payload};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use getrandom::getrandom;
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfParams {
    pub fn recommended() -> Self {
        Self {
            m_kib: 19_456,
            t: 2,
            p: 1,
        }
    }

    pub fn fast_for_tests() -> Self {
        Self {
            m_kib: 8,
            t: 1,
            p: 1,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedBlob {
    pub kdf: KdfParams,
    pub salt: [u8; 16],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

fn derive(password: &[u8], salt: &[u8], kdf: &KdfParams) -> Result<Zeroizing<[u8; 32]>, Error> {
    let params = Params::new(kdf.m_kib, kdf.t, kdf.p, None).map_err(|_| Error::Cipher)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password, salt, key.as_mut())
        .map_err(|_| Error::Cipher)?;
    Ok(key)
}

pub fn encrypt_blob(
    password: &[u8],
    plaintext: &[u8],
    kdf: KdfParams,
) -> Result<EncryptedBlob, Error> {
    encrypt_blob_with_aad(password, plaintext, kdf, &[])
}

pub fn encrypt_blob_with_aad(
    password: &[u8],
    plaintext: &[u8],
    kdf: KdfParams,
    aad: &[u8],
) -> Result<EncryptedBlob, Error> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    getrandom(&mut salt).map_err(|_| Error::SeedUnavailable)?;
    getrandom(&mut nonce).map_err(|_| Error::SeedUnavailable)?;
    let key = derive(password, &salt, &kdf)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| Error::Cipher)?;
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Cipher)?;
    Ok(EncryptedBlob {
        kdf,
        salt,
        nonce,
        ciphertext,
    })
}

pub fn decrypt_blob(password: &[u8], blob: &EncryptedBlob) -> Result<Zeroizing<Vec<u8>>, Error> {
    decrypt_blob_with_aad(password, blob, &[])
}

pub fn decrypt_blob_with_aad(
    password: &[u8],
    blob: &EncryptedBlob,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let key = derive(password, &blob.salt, &blob.kdf)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| Error::Cipher)?;
    let plain = cipher
        .decrypt(
            XNonce::from_slice(&blob.nonce),
            Payload {
                msg: blob.ciphertext.as_slice(),
                aad,
            },
        )
        .map_err(|_| Error::Cipher)?;
    Ok(Zeroizing::new(plain))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_roundtrip_and_wrong_password() {
        let blob = encrypt_blob(
            b"correct horse",
            b"seed-material",
            KdfParams::fast_for_tests(),
        )
        .unwrap();
        let opened = decrypt_blob(b"correct horse", &blob).unwrap();
        assert_eq!(&opened[..], b"seed-material");
        assert!(decrypt_blob(b"nope", &blob).is_err());
        assert_eq!(KdfParams::recommended().m_kib, 19_456);
    }
}

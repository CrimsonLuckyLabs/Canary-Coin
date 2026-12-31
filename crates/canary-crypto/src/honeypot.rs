//! Honeypot key generation.
//!
//! Mainnet keys come from the operating system's randomness and are sealed
//! with Argon2id and XChaCha20-Poly1305. The process prints public keys and
//! writes secrets only into that file. Devnet and testnet use a published
//! test seed. Anyone who can read this source can spend those outputs.
//! Do not use the test seed for mainnet.

use crate::{keygen, public_len, Error, KdfParams, Keypair};
use canary_primitives::{shake256, SchemeId};
use getrandom::getrandom;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroizing;

/// Domain for devnet and testnet honeypot seeds. The string is the warning:
/// this seed is public.
pub const HONEYPOT_TEST_DOMAIN: &[u8] = b"canary-honeypot-TEST-ONLY-v1";

const FILE_MAGIC_V1: &[u8; 8] = b"CNYHPOT1";
const FILE_MAGIC_V2: &[u8; 8] = b"CNYHPOT2";
const SECRET_MAGIC: &[u8; 8] = b"CNHPSEC1";

pub fn honeypot_test_subseed(network_id: u32, scheme: SchemeId) -> [u8; 32] {
    let mut out = [0u8; 32];
    let id = network_id.to_le_bytes();
    shake256(HONEYPOT_TEST_DOMAIN, &[&id, &[scheme as u8]], &mut out);
    out
}

pub fn honeypot_test_keypair(network_id: u32, scheme: SchemeId) -> Result<Keypair, Error> {
    keygen(scheme, &honeypot_test_subseed(network_id, scheme))
}

pub fn honeypot_test_public(network_id: u32, scheme: SchemeId) -> Vec<u8> {
    let cache = TEST_PUBLICS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().expect("honeypot test key cache");
    let keys = guard.entry(network_id).or_insert_with(|| {
        SchemeId::all().map(|scheme| {
            honeypot_test_keypair(network_id, scheme)
                .expect("test honeypot keygen")
                .public
        })
    });
    keys[scheme as u8 as usize].clone()
}

static TEST_PUBLICS: OnceLock<Mutex<HashMap<u32, [Vec<u8>; 4]>>> = OnceLock::new();

/// Four real keypairs from OS randomness, sealed. The returned byte string is
/// the file contents. Public keys are returned in ladder order. Secret keys
/// are not returned.
pub fn seal_honeypot_keys(
    network: &str,
    password: &[u8],
    kdf: KdfParams,
) -> Result<(Vec<(SchemeId, Vec<u8>)>, Vec<u8>), Error> {
    if network.is_empty() || network.len() > 32 || password.is_empty() {
        return Err(Error::Message("honeypot network or password is empty"));
    }
    let mut pairs = Vec::with_capacity(4);
    let mut plain = Zeroizing::new(Vec::new());
    plain.extend_from_slice(SECRET_MAGIC);
    for scheme in SchemeId::all() {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom(seed.as_mut()).map_err(|_| Error::SeedUnavailable)?;
        let kp = keygen(scheme, &seed)?;
        if kp.public.len() != public_len(scheme) {
            return Err(Error::Keygen);
        }
        put_u8(&mut plain, scheme as u8);
        put_bytes(&mut plain, &kp.public);
        put_bytes(&mut plain, kp.secret.as_ref());
        pairs.push((scheme, kp.public));
    }
    // Associated data is the header prefix that does not depend on the salt
    // or nonce. Salt and nonce already feed key derivation and the AEAD, so
    // changing them fails decryption on their own.
    let mut aad = Vec::new();
    aad.extend_from_slice(FILE_MAGIC_V2);
    put_u8(&mut aad, network.len() as u8);
    aad.extend_from_slice(network.as_bytes());
    put_u32(&mut aad, kdf.m_kib);
    put_u32(&mut aad, kdf.t);
    put_u32(&mut aad, kdf.p);
    let blob = crate::encrypt_blob_with_aad(password, plain.as_slice(), kdf, &aad)?;
    let mut file = aad;
    file.extend_from_slice(&blob.salt);
    file.extend_from_slice(&blob.nonce);
    put_u32(&mut file, blob.ciphertext.len() as u32);
    file.extend_from_slice(&blob.ciphertext);
    Ok((pairs, file))
}

/// Opens a sealed honeypot file. Used by tests. The CLI does not print this.
pub fn open_honeypot_keys(
    file: &[u8],
    password: &[u8],
) -> Result<(String, Vec<Keypair>), Error> {
    let mut input = file;
    let magic = take_exact(&mut input, 8)?;
    let version_v2 = magic == FILE_MAGIC_V2.as_slice();
    if magic != FILE_MAGIC_V1.as_slice() && !version_v2 {
        return Err(Error::Cipher);
    }
    let n = take_u8(&mut input)? as usize;
    if input.len() < n {
        return Err(Error::Cipher);
    }
    let network = std::str::from_utf8(&input[..n])
        .map_err(|_| Error::Cipher)?
        .to_string();
    input = &input[n..];
    let m_kib = take_u32(&mut input)?;
    let t = take_u32(&mut input)?;
    let p = take_u32(&mut input)?;
    let aad_len = file.len() - input.len();
    let mut salt = [0u8; 16];
    salt.copy_from_slice(take_exact(&mut input, 16)?);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(take_exact(&mut input, 24)?);
    let ct_len = take_u32(&mut input)? as usize;
    if input.len() != ct_len {
        return Err(Error::Cipher);
    }
    let blob = crate::EncryptedBlob {
        kdf: KdfParams { m_kib, t, p },
        salt,
        nonce,
        ciphertext: input.to_vec(),
    };
    let plain = if version_v2 {
        crate::decrypt_blob_with_aad(password, &blob, &file[..aad_len])?
    } else {
        crate::decrypt_blob(password, &blob)?
    };
    let mut body = plain.as_slice();
    if take_exact(&mut body, 8)? != SECRET_MAGIC.as_slice() {
        return Err(Error::Cipher);
    }
    let mut keys = Vec::with_capacity(4);
    for _ in 0..4 {
        let scheme = SchemeId::from_u8(take_u8(&mut body)?).ok_or(Error::Cipher)?;
        let public = take_vec(&mut body)?;
        let secret = Zeroizing::new(take_vec(&mut body)?);
        if public.len() != public_len(scheme) || secret.is_empty() {
            return Err(Error::Cipher);
        }
        keys.push(Keypair {
            scheme,
            public,
            secret,
        });
    }
    if !body.is_empty() {
        return Err(Error::Cipher);
    }
    Ok((network, keys))
}

fn put_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}

fn take_exact<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8], Error> {
    if input.len() < n {
        return Err(Error::Cipher);
    }
    let (head, tail) = input.split_at(n);
    *input = tail;
    Ok(head)
}

fn take_u8(input: &mut &[u8]) -> Result<u8, Error> {
    Ok(take_exact(input, 1)?[0])
}

fn take_u32(input: &mut &[u8]) -> Result<u32, Error> {
    let b = take_exact(input, 4)?;
    Ok(u32::from_le_bytes(b.try_into().map_err(|_| Error::Cipher)?))
}

fn take_vec(input: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let n = take_u32(input)? as usize;
    if n > 1_000_000 || input.len() < n {
        return Err(Error::Cipher);
    }
    let out = input[..n].to_vec();
    *input = &input[n..];
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{sign, verify};

    #[test]
    fn sealed_file_roundtrips_without_embedding_the_secret() {
        let (pubs, file) = seal_honeypot_keys(
            "mainnet",
            b"offline-password",
            KdfParams::fast_for_tests(),
        )
        .unwrap();
        assert_eq!(pubs.len(), 4);
        let (network, keys) = open_honeypot_keys(&file, b"offline-password").unwrap();
        assert_eq!(network, "mainnet");
        assert!(open_honeypot_keys(&file, b"wrong").is_err());
        assert_eq!(&file[..8], FILE_MAGIC_V2);
        let mut renamed = file.clone();
        renamed[9] = b'x';
        assert!(open_honeypot_keys(&renamed, b"offline-password").is_err());
        for ((scheme, public), key) in pubs.iter().zip(keys.iter()) {
            assert_eq!(*scheme, key.scheme);
            assert_eq!(public, &key.public);
            assert!(
                !file.windows(key.secret.len()).any(|w| w == key.secret.as_slice()),
                "secret bytes are in the sealed file"
            );
        }
        let msg = b"canary-honeypot-file";
        let sig = sign(keys[0].scheme, keys[0].secret.as_ref(), msg).unwrap();
        verify(keys[0].scheme, &keys[0].public, msg, &sig).unwrap();
    }

    #[test]
    fn version_one_files_still_open() {
        let (pubs, file) = seal_honeypot_keys(
            "testnet",
            b"offline-password",
            KdfParams::fast_for_tests(),
        )
        .unwrap();
        // Rebuild the previous layout: same ciphertext, magic CNYHPOT1, no
        // associated data. Existing backups stay readable.
        let mut input = file.as_slice();
        input = &input[8..];
        let n = input[0] as usize;
        let header_end = 8 + 1 + n + 12;
        let salt = &file[header_end..header_end + 16];
        let nonce = &file[header_end + 16..header_end + 40];
        let ct_len = u32::from_le_bytes(file[header_end + 40..header_end + 44].try_into().unwrap())
            as usize;
        let ciphertext = &file[header_end + 44..];
        assert_eq!(ciphertext.len(), ct_len);
        let blob = crate::EncryptedBlob {
            kdf: KdfParams::fast_for_tests(),
            salt: salt.try_into().unwrap(),
            nonce: nonce.try_into().unwrap(),
            ciphertext: ciphertext.to_vec(),
        };
        let plain = crate::decrypt_blob_with_aad(b"offline-password", &blob, &file[..header_end])
            .unwrap();
        let legacy_blob =
            crate::encrypt_blob(b"offline-password", plain.as_slice(), KdfParams::fast_for_tests())
                .unwrap();
        let mut v1 = Vec::new();
        v1.extend_from_slice(FILE_MAGIC_V1);
        v1.extend_from_slice(&file[8..header_end]);
        v1.extend_from_slice(&legacy_blob.salt);
        v1.extend_from_slice(&legacy_blob.nonce);
        put_u32(&mut v1, legacy_blob.ciphertext.len() as u32);
        v1.extend_from_slice(&legacy_blob.ciphertext);
        let (network, keys) = open_honeypot_keys(&v1, b"offline-password").unwrap();
        assert_eq!(network, "testnet");
        assert_eq!(keys.len(), pubs.len());
        assert_eq!(keys[0].public, pubs[0].1);
    }

    #[test]
    fn test_seed_is_marked_and_produces_a_real_falcon_key() {
        let domain = std::str::from_utf8(HONEYPOT_TEST_DOMAIN).unwrap();
        assert!(domain.contains("TEST-ONLY"));
        let kp = honeypot_test_keypair(0x434E_4456, SchemeId::Falcon512).unwrap();
        assert_eq!(
            kp.public,
            honeypot_test_public(0x434E_4456, SchemeId::Falcon512)
        );
        let msg = b"canary-honeypot-test-key";
        let sig = sign(SchemeId::Falcon512, kp.secret.as_ref(), msg).unwrap();
        verify(SchemeId::Falcon512, &kp.public, msg, &sig).unwrap();
    }
}

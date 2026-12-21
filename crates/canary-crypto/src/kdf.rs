//! 24-word BIP39 mnemonics. The master seed is the BIP39 seed (PBKDF2-HMAC-SHA512,
//! so an optional passphrase matches BIP39). Per-address sub-seeds are SHAKE256
//! with domain separation — this is not BIP-32.
use crate::Error;
use bip39::{Mnemonic as BipMnemonic, WordCount};
use canary_primitives::{shake256, SchemeId};
use getrandom::getrandom;
use zeroize::Zeroizing;

pub struct Mnemonic {
    inner: BipMnemonic,
}

impl Mnemonic {
    pub fn phrase(&self) -> String {
        self.inner.words().collect::<Vec<_>>().join(" ")
    }

    pub fn to_seed(&self, passphrase: &str) -> Zeroizing<[u8; 64]> {
        Zeroizing::new(self.inner.to_seed(passphrase))
    }
}

pub fn new_mnemonic() -> Result<Mnemonic, Error> {
    let mut entropy = [0u8; 32];
    getrandom(&mut entropy).map_err(|_| Error::SeedUnavailable)?;
    let inner = BipMnemonic::from_entropy(&entropy).map_err(|_| Error::Message("mnemonic"))?;
    entropy.iter_mut().for_each(|b| *b = 0);
    let _ = WordCount::Words24;
    if inner.word_count() != 24 {
        return Err(Error::Message("mnemonic entropy was not 256 bits"));
    }
    Ok(Mnemonic { inner })
}

pub fn mnemonic_from_phrase(phrase: &str) -> Result<Mnemonic, Error> {
    let inner = BipMnemonic::parse(phrase).map_err(|_| Error::Message("bad mnemonic"))?;
    if inner.word_count() != 24 {
        return Err(Error::Message("Canary mnemonics are 24 words"));
    }
    Ok(Mnemonic { inner })
}

pub fn subseed(master: &[u8; 64], scheme: SchemeId, index: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    shake256(
        b"canary-subseed-v1",
        &[master, &[scheme as u8], &index.to_le_bytes()],
        &mut out,
    );
    out
}

/// HD receive (`chain` 0) and change (`chain` 1) sub-seeds.
/// Domain-separated from [`subseed`], so a restored legacy wallet still finds
/// every address derived before this split.
pub fn subseed_hd(master: &[u8; 64], scheme: SchemeId, chain: u8, index: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    shake256(
        b"canary-subseed-v2",
        &[master, &[scheme as u8], &[chain], &index.to_le_bytes()],
        &mut out,
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mnemonic_roundtrip_and_domain_separation() {
        let m = new_mnemonic().unwrap();
        let phrase = m.phrase();
        assert_eq!(phrase.split_whitespace().count(), 24);
        let again = mnemonic_from_phrase(&phrase).unwrap();
        let seed = m.to_seed("");
        assert_eq!(seed.as_ref(), again.to_seed("").as_ref());
        assert_ne!(seed.as_ref(), m.to_seed("hunter2").as_ref());
        let a = subseed(&seed, SchemeId::Falcon512, 0);
        let b = subseed(&seed, SchemeId::Falcon512, 0);
        let c = subseed(&seed, SchemeId::Falcon512, 1);
        let d = subseed(&seed, SchemeId::SlhDsaShake128s, 0);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
        let receive = subseed_hd(&seed, SchemeId::Falcon512, 0, 0);
        let change = subseed_hd(&seed, SchemeId::Falcon512, 1, 0);
        assert_ne!(receive, a);
        assert_ne!(receive, change);
        assert_eq!(receive, subseed_hd(&seed, SchemeId::Falcon512, 0, 0));
    }
}

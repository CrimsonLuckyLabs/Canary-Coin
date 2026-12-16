//! Wallet. Keys are derived from a 24-word BIP39 seed. The seed is encrypted
//! with Argon2id and XChaCha20-Poly1305. Falcon key generation is seeded from
//! that secret; there is no silent fallback to an OS-random key.
//!
//! Fees are feathers per byte of the canonical transaction encoding.

use canary_consensus::{sighash, Chain, OutPoint, Script, Tx, TxIn, TxOut, UtxoEntry, Witness};
use canary_crypto::{
    address_for, backup_hash, decode_address, decrypt_blob, encrypt_blob, keygen, max_sig_len,
    mnemonic_from_phrase, new_mnemonic, pk_hash, public_len, sign, subseed, AddressKind,
    EncryptedBlob, KdfParams, Keypair,
};
use canary_primitives::{fee_feathers, parse_coin, Hash, SchemeId, FEATHERS_PER_CANARY};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum WalletError {
    #[error("{0}")]
    Message(String),
    #[error("wallet is locked")]
    Locked,
    #[error("the canary is not red, so the backup key cannot spend")]
    NotRed,
    #[error("not enough feathers")]
    Funds,
}

#[derive(Clone, Serialize, Deserialize)]
struct Known {
    index: u32,
    scheme: u8,
    address: String,
    pk_hash: [u8; 32],
    backup_hash: [u8; 32],
}

#[derive(Clone, Serialize, Deserialize, Default)]
struct Meta {
    next_index: u32,
    known: Vec<Known>,
    /// SHA3-256 of the BIP39 seed. Detects a wrong passphrase without storing it.
    #[serde(default)]
    seed_tag: String,
    /// Bech32m prefix for this wallet's network. Not a secret.
    #[serde(default = "default_hrp")]
    hrp: String,
    /// True after a rescan has looked for used indexes. Stops an empty wallet
    /// from deriving the gap again on every unlock.
    #[serde(default)]
    scanned: bool,
    /// Chain height covered by the last rescan. Missing on older wallets.
    #[serde(default)]
    scanned_height: Option<u64>,
}

fn default_hrp() -> String {
    "dcanary".into()
}

#[derive(Serialize, Deserialize)]
struct FileBody {
    meta: Meta,
    kdf_m: u32,
    kdf_t: u32,
    kdf_p: u32,
    salt: String,
    nonce: String,
    ciphertext: String,
}

struct Opened {
    phrase: Zeroizing<String>,
    passphrase: Zeroizing<String>,
    cache: HashMap<(u8, u32), Keypair>,
}

pub struct Wallet {
    meta: Meta,
    opened: Option<Opened>,
    blob: EncryptedBlob,
}

impl Wallet {
    pub fn create(password: &str, kdf: KdfParams) -> Result<(Self, String), WalletError> {
        Self::create_with_passphrase(password, kdf, "")
    }

    pub fn create_with_passphrase(
        password: &str,
        kdf: KdfParams,
        passphrase: &str,
    ) -> Result<(Self, String), WalletError> {
        let mnemonic = new_mnemonic().map_err(|e| WalletError::Message(e.to_string()))?;
        let phrase = mnemonic.phrase();
        let wallet = Self::open_new(&phrase, password, passphrase, kdf)?;
        Ok((wallet, phrase))
    }

    pub fn restore(phrase: &str, password: &str, kdf: KdfParams) -> Result<Self, WalletError> {
        Self::restore_with_passphrase(phrase, password, kdf, "")
    }

    /// `passphrase` is the optional BIP39 passphrase. It is not written to disk.
    /// Losing it means the 24 words open a different wallet.
    pub fn restore_with_passphrase(
        phrase: &str,
        password: &str,
        kdf: KdfParams,
        passphrase: &str,
    ) -> Result<Self, WalletError> {
        Self::open_new(phrase, password, passphrase, kdf)
    }

    fn open_new(
        phrase: &str,
        password: &str,
        passphrase: &str,
        kdf: KdfParams,
    ) -> Result<Self, WalletError> {
        let mnemonic =
            mnemonic_from_phrase(phrase).map_err(|e| WalletError::Message(e.to_string()))?;
        let master = mnemonic.to_seed(passphrase);
        let blob = encrypt_blob(password.as_bytes(), phrase.as_bytes(), kdf)
            .map_err(|e| WalletError::Message(e.to_string()))?;
        let mut meta = Meta::default();
        meta.hrp = default_hrp();
        meta.seed_tag = seed_tag(&*master);
        Ok(Self {
            meta,
            opened: Some(Opened {
                phrase: Zeroizing::new(phrase.to_string()),
                passphrase: Zeroizing::new(passphrase.to_string()),
                cache: HashMap::new(),
            }),
            blob,
        })
    }

    pub fn save(&self, path: &Path) -> Result<(), WalletError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| WalletError::Message(e.to_string()))?;
            }
        }
        let body = FileBody {
            meta: self.meta.clone(),
            kdf_m: self.blob.kdf.m_kib,
            kdf_t: self.blob.kdf.t,
            kdf_p: self.blob.kdf.p,
            salt: hex::encode(self.blob.salt),
            nonce: hex::encode(self.blob.nonce),
            ciphertext: hex::encode(&self.blob.ciphertext),
        };
        let text =
            serde_json::to_string_pretty(&body).map_err(|e| WalletError::Message(e.to_string()))?;
        std::fs::write(path, text).map_err(|e| WalletError::Message(e.to_string()))
    }

    pub fn load(path: &Path) -> Result<Self, WalletError> {
        let text =
            std::fs::read_to_string(path).map_err(|e| WalletError::Message(e.to_string()))?;
        let body: FileBody =
            serde_json::from_str(&text).map_err(|e| WalletError::Message(e.to_string()))?;
        let salt = hex_array::<16>(&body.salt)?;
        let nonce = hex_array::<24>(&body.nonce)?;
        Ok(Self {
            meta: body.meta,
            opened: None,
            blob: EncryptedBlob {
                kdf: KdfParams {
                    m_kib: body.kdf_m,
                    t: body.kdf_t,
                    p: body.kdf_p,
                },
                salt,
                nonce,
                ciphertext: hex::decode(&body.ciphertext)
                    .map_err(|e| WalletError::Message(e.to_string()))?,
            },
        })
    }

    pub fn unlock(&mut self, password: &str) -> Result<(), WalletError> {
        self.unlock_with_passphrase(password, "")
    }

    pub fn unlock_with_passphrase(
        &mut self,
        password: &str,
        passphrase: &str,
    ) -> Result<(), WalletError> {
        let plain = decrypt_blob(password.as_bytes(), &self.blob)
            .map_err(|_| WalletError::Message("wrong password".into()))?;
        let phrase =
            String::from_utf8(plain.to_vec()).map_err(|e| WalletError::Message(e.to_string()))?;
        let mnemonic =
            mnemonic_from_phrase(&phrase).map_err(|e| WalletError::Message(e.to_string()))?;
        let master = mnemonic.to_seed(passphrase);
        let tag = seed_tag(&*master);
        if self.meta.seed_tag.is_empty() {
            if !passphrase.is_empty() {
                return Err(WalletError::Message(
                    "this wallet was created without a BIP39 passphrase".into(),
                ));
            }
            self.meta.seed_tag = tag;
        } else if tag != self.meta.seed_tag {
            return Err(WalletError::Message(
                "passphrase does not match this wallet".into(),
            ));
        }
        self.opened = Some(Opened {
            phrase: Zeroizing::new(phrase),
            passphrase: Zeroizing::new(passphrase.to_string()),
            cache: HashMap::new(),
        });
        Ok(())
    }

    pub fn lock(&mut self) {
        self.opened = None;
    }

    pub fn is_unlocked(&self) -> bool {
        self.opened.is_some()
    }

    pub fn set_hrp(&mut self, hrp: &str) {
        self.meta.hrp = hrp.to_string();
    }

    pub fn verify_phrase(&self, phrase: &str, passphrase: &str) -> Result<bool, WalletError> {
        let opened = self.opened.as_ref().ok_or(WalletError::Locked)?;
        Ok(opened.phrase.as_str() == phrase && opened.passphrase.as_str() == passphrase)
    }

    /// Fee estimate that does not sign. `amount_feathers` of `u64::MAX` means spend the balance.
    /// Coin selection matches a real send: only enough inputs to cover the payment and fee.
    pub fn preview(
        &self,
        chain: &Chain,
        amount_feathers: u64,
        skip: &HashSet<OutPoint>,
    ) -> Result<(u64, u64, u64, u64), WalletError> {
        let rate = chain.params().relay_fee_feathers_per_byte;
        let mut need = if amount_feathers == u64::MAX {
            u64::MAX
        } else {
            amount_feathers.saturating_add(1)
        };
        for _ in 0..8 {
            let inputs = self.gather(chain, None, need, skip)?;
            if inputs.is_empty() {
                return Err(WalletError::Funds);
            }
            let sum: u64 = inputs.iter().map(|(_, e, _)| e.value).sum();
            let scheme = SchemeId::from_u8(inputs[0].2.scheme).unwrap_or(SchemeId::Falcon512);
            let bytes = estimated_size(inputs.len(), 2, scheme);
            let fee =
                fee_feathers(bytes, rate).ok_or_else(|| WalletError::Message("fee".into()))?;
            let pay = if amount_feathers == u64::MAX {
                sum.checked_sub(fee).ok_or(WalletError::Funds)?
            } else {
                amount_feathers
            };
            if sum >= pay.saturating_add(fee) {
                return Ok((pay, fee, sum - pay - fee, bytes));
            }
            if amount_feathers == u64::MAX {
                return Err(WalletError::Funds);
            }
            need = pay.saturating_add(fee);
        }
        Err(WalletError::Funds)
    }

    pub fn new_address(&mut self, scheme: SchemeId) -> Result<String, WalletError> {
        let index = self.meta.next_index;
        self.meta.next_index += 1;
        let known = self.known_for(scheme, index)?;
        let address = known.address.clone();
        self.meta.known.push(known);
        Ok(address)
    }

    pub fn receive_script(&mut self) -> Result<Script, WalletError> {
        if self.meta.known.is_empty() {
            self.new_address(SchemeId::Falcon512)?;
        }
        let last = self.meta.known.last().unwrap().clone();
        Ok(script_of(&last))
    }

    pub fn last_address(&self) -> Option<String> {
        self.meta.known.last().map(|known| known.address.clone())
    }

    pub fn scripts(&self) -> Vec<Script> {
        self.meta.known.iter().map(script_of).collect()
    }

    pub fn known_len(&self) -> usize {
        self.meta.known.len()
    }

    pub fn scanned(&self) -> bool {
        self.meta.scanned
    }

    /// Height of the chain the last rescan saw. `None` means this wallet file
    /// was written before that height was recorded.
    pub fn scanned_height(&self) -> Option<u64> {
        self.meta.scanned_height
    }

    pub fn set_scanned_height(&mut self, height: u64) {
        self.meta.scanned = true;
        self.meta.scanned_height = Some(height);
    }

    /// True when a later block may have arrived after the last rescan.
    pub fn scan_is_behind(&self, height: u64) -> bool {
        self.meta
            .scanned_height
            .map(|seen| seen < height)
            .unwrap_or(false)
    }

    /// Rebuild receive and change addresses by trying indexes until 20 in a
    /// row never appear in `seen`. `seen` is every output script on the chain
    /// and in the mempool. Indexes the user already saved are kept.
    pub fn rescan_scripts(&mut self, seen: &HashSet<Script>) -> Result<u32, WalletError> {
        let mut found = Vec::new();
        let mut gap = 0u32;
        let mut index = 0u32;
        let mut last_used = 0u32;
        while gap < 20 && index < 10_000 {
            let mut hit = None;
            for scheme in SchemeId::all() {
                let known = self.known_for(scheme, index)?;
                if seen.contains(&script_of(&known)) {
                    hit = Some(known);
                    break;
                }
            }
            if let Some(known) = hit {
                found.push(known);
                last_used = index + 1;
                gap = 0;
            } else {
                gap += 1;
            }
            index += 1;
        }
        let mut added = 0u32;
        for known in found {
            if self
                .meta
                .known
                .iter()
                .any(|have| have.address == known.address)
            {
                continue;
            }
            self.meta.known.push(known);
            added += 1;
        }
        self.meta.known.sort_by_key(|known| known.index);
        if last_used > self.meta.next_index {
            self.meta.next_index = last_used;
        }
        self.meta.scanned = true;
        Ok(added)
    }

    pub fn rescan(&mut self, chain: &Chain) -> Result<u32, WalletError> {
        let mut seen = HashSet::new();
        for hash in chain.canon_hashes() {
            let Some(block) = chain.block(hash) else {
                continue;
            };
            for tx in &block.txs {
                for output in &tx.outputs {
                    seen.insert(output.script.clone());
                }
            }
        }
        self.rescan_scripts(&seen)
    }

    pub fn balance(&self, chain: &Chain) -> u64 {
        self.meta
            .known
            .iter()
            .map(|k| chain.balance(&script_of(k)))
            .fold(0u64, |a, b| a.saturating_add(b))
    }

    /// Pay `amount` feathers to `address`. The fee is `relay_fee_feathers_per_byte` times the encoded size.
    pub fn send(
        &mut self,
        chain: &Chain,
        address: &str,
        amount_feathers: u64,
    ) -> Result<Tx, WalletError> {
        self.spend(
            chain,
            script_from_address(address)?,
            amount_feathers,
            false,
            &HashSet::new(),
        )
    }

    pub fn send_canary(
        &mut self,
        chain: &Chain,
        address: &str,
        amount: &str,
        skip: &HashSet<OutPoint>,
    ) -> Result<Tx, WalletError> {
        let dest = script_from_address(address)?;
        if amount.trim() == "max" {
            let inputs = self.gather(chain, None, u64::MAX, skip)?;
            return self.finish(chain, inputs, dest, None, false);
        }
        let feathers = parse_coin(amount).map_err(|_| WalletError::Message("bad amount".into()))?;
        self.spend(chain, dest, feathers, false, skip)
    }

    /// Move every unlocked Falcon-512 output to a fresh address on the next scheme.
    /// Uses the backup key only when Falcon-512 is already disabled or the canary is red
    /// and the caller sets `emergency`.
    pub fn migrate(
        &mut self,
        chain: &Chain,
        emergency: bool,
        skip: &HashSet<OutPoint>,
    ) -> Result<Tx, WalletError> {
        let active = chain.canary().active;
        let next = active
            .next()
            .ok_or_else(|| WalletError::Message("no further scheme".into()))?;
        let dest_addr = self.new_address(next)?;
        let dest = script_from_address(&dest_addr)?;
        let inputs = self.collect(chain, Some(active), u64::MAX, skip)?;
        if inputs.is_empty() {
            return Err(WalletError::Funds);
        }
        let force = emergency || chain.canary().disabled[active as u8 as usize];
        self.finish(chain, inputs, dest, None, force)
    }

    fn spend(
        &mut self,
        chain: &Chain,
        dest: Script,
        amount: u64,
        emergency: bool,
        skip: &HashSet<OutPoint>,
    ) -> Result<Tx, WalletError> {
        let inputs = self.collect(chain, None, amount.saturating_add(100_000), skip)?;
        self.finish(chain, inputs, dest, Some(amount), emergency)
    }

    fn finish(
        &mut self,
        chain: &Chain,
        inputs: Vec<(OutPoint, UtxoEntry, Known)>,
        dest: Script,
        amount: Option<u64>,
        mut emergency: bool,
    ) -> Result<Tx, WalletError> {
        if inputs.is_empty() {
            return Err(WalletError::Funds);
        }
        let rate = chain.params().relay_fee_feathers_per_byte;
        let sum: u64 = inputs.iter().map(|(_, e, _)| e.value).sum();
        let scheme = SchemeId::from_u8(inputs[0].2.scheme)
            .ok_or_else(|| WalletError::Message("scheme".into()))?;
        if inputs
            .iter()
            .any(|(_, _, known)| known.scheme != scheme as u8)
        {
            return Err(WalletError::Message(
                "this spend mixes schemes; send a smaller amount so one scheme pays it".into(),
            ));
        }
        if chain.canary().disabled[scheme as u8 as usize] {
            emergency = true;
        }
        if emergency && !backup_allowed(chain, scheme) {
            return Err(WalletError::NotRed);
        }
        let change_known = self.known_for(scheme, self.meta.next_index)?;
        self.meta.next_index += 1;
        let change_script = script_of(&change_known);
        let estimate = estimated_size(inputs.len(), 2, scheme);
        let mut fee =
            fee_feathers(estimate, rate).ok_or_else(|| WalletError::Message("fee".into()))?;
        for _ in 0..6 {
            let pay = match amount {
                Some(value) => value,
                None => sum.checked_sub(fee).ok_or(WalletError::Funds)?,
            };
            if sum < pay.saturating_add(fee) {
                return Err(WalletError::Funds);
            }
            let change = sum - pay - fee;
            let tx = self.sign_tx(
                chain,
                &inputs,
                &dest,
                pay,
                &change_script,
                change,
                emergency,
            )?;
            let need = fee_feathers(tx.encode().len() as u64, rate).unwrap_or(fee);
            let paid = sum
                - tx.outputs
                    .iter()
                    .map(|o| o.value)
                    .fold(0u64, u64::saturating_add);
            if paid >= need {
                if change > 0 {
                    self.meta.known.push(change_known);
                }
                return Ok(tx);
            }
            fee = need;
        }
        Err(WalletError::Message("fee did not settle".into()))
    }

    fn sign_tx(
        &mut self,
        chain: &Chain,
        inputs: &[(OutPoint, UtxoEntry, Known)],
        dest: &Script,
        amount: u64,
        change_script: &Script,
        change: u64,
        emergency: bool,
    ) -> Result<Tx, WalletError> {
        let mut outputs = vec![TxOut {
            value: amount,
            script: dest.clone(),
        }];
        if change > 0 {
            outputs.push(TxOut {
                value: change,
                script: change_script.clone(),
            });
        }
        let mut tx = Tx {
            version: 1,
            inputs: inputs
                .iter()
                .map(|(op, _, _)| TxIn {
                    prev: op.clone(),
                    sequence: 0,
                    witness: Witness::Empty,
                })
                .collect(),
            outputs,
            lock_time: 0,
            extra: 0,
        };
        for (index, (op, entry, known)) in inputs.iter().enumerate() {
            let _ = op;
            let scheme = SchemeId::from_u8(known.scheme)
                .ok_or_else(|| WalletError::Message("scheme".into()))?;
            let msg = sighash(&chain.genesis(), &tx, index, entry.value, &entry.script);
            if emergency {
                let backup = self.keypair(SchemeId::SlhDsaShake128s, known.index)?;
                let sig = sign(SchemeId::SlhDsaShake128s, &backup.secret, &msg.0)
                    .map_err(|e| WalletError::Message(e.to_string()))?;
                tx.inputs[index].witness = Witness::Emergency {
                    public: backup.public.clone(),
                    signature: sig,
                };
            } else {
                let key = self.keypair(scheme, known.index)?;
                let sig = sign(scheme, &key.secret, &msg.0)
                    .map_err(|e| WalletError::Message(e.to_string()))?;
                tx.inputs[index].witness = Witness::Standard {
                    scheme,
                    public: key.public.clone(),
                    signature: sig,
                };
            }
        }
        Ok(tx)
    }

    fn collect(
        &mut self,
        chain: &Chain,
        only: Option<SchemeId>,
        need: u64,
        skip: &HashSet<OutPoint>,
    ) -> Result<Vec<(OutPoint, UtxoEntry, Known)>, WalletError> {
        self.gather(chain, only, need, skip)
    }

    fn gather(
        &self,
        chain: &Chain,
        only: Option<SchemeId>,
        need: u64,
        skip: &HashSet<OutPoint>,
    ) -> Result<Vec<(OutPoint, UtxoEntry, Known)>, WalletError> {
        let mut out = Vec::new();
        let mut sum = 0u64;
        for known in self.meta.known.clone() {
            if let Some(scheme) = only {
                if known.scheme != scheme as u8 {
                    continue;
                }
            }
            for (op, entry) in chain.unspent(&script_of(&known)) {
                if skip.contains(&op) {
                    continue;
                }
                if entry.coinbase
                    && chain.height() - entry.height < chain.params().coinbase_maturity
                {
                    continue;
                }
                sum = sum.saturating_add(entry.value);
                out.push((op, entry, known.clone()));
                if need != u64::MAX && sum >= need && only.is_none() {
                    return Ok(out);
                }
            }
        }
        if only.is_some() || need == u64::MAX {
            return Ok(out);
        }
        if sum < need {
            return Err(WalletError::Funds);
        }
        Ok(out)
    }

    fn known_for(&mut self, scheme: SchemeId, index: u32) -> Result<Known, WalletError> {
        let primary = self.keypair(scheme, index)?;
        let backup = self.keypair(SchemeId::SlhDsaShake128s, index)?;
        let pk = pk_hash(scheme, &primary.public);
        let bak = backup_hash(&backup.public);
        let hrp = if self.meta.hrp.is_empty() {
            default_hrp()
        } else {
            self.meta.hrp.clone()
        };
        let address = address_for(&hrp, AddressKind::Standard, scheme, pk, bak)
            .map_err(|e| WalletError::Message(e.to_string()))?;
        Ok(Known {
            index,
            scheme: scheme as u8,
            address,
            pk_hash: pk.0,
            backup_hash: bak.0,
        })
    }

    fn keypair(&mut self, scheme: SchemeId, index: u32) -> Result<Keypair, WalletError> {
        let opened = self.opened.as_mut().ok_or(WalletError::Locked)?;
        if let Some(hit) = opened.cache.get(&(scheme as u8, index)) {
            return Ok(hit.clone());
        }
        let mnemonic = mnemonic_from_phrase(&opened.phrase)
            .map_err(|e| WalletError::Message(e.to_string()))?;
        let master = mnemonic.to_seed(&opened.passphrase);
        let seed = subseed(&master, scheme, index);
        let kp = keygen(scheme, &seed).map_err(|e| WalletError::Message(e.to_string()))?;
        opened.cache.insert((scheme as u8, index), kp.clone());
        Ok(kp)
    }
}

fn seed_tag(master: &[u8]) -> String {
    hex::encode(Hash::sha3(b"canary-seed-tag-v1", &[master]).0)
}

fn backup_allowed(chain: &Chain, scheme: SchemeId) -> bool {
    let status = chain.canary().status(chain.params());
    status == canary_consensus::CanaryStatus::Red || chain.canary().disabled[scheme as u8 as usize]
}

fn script_of(known: &Known) -> Script {
    let scheme = SchemeId::from_u8(known.scheme).unwrap_or(SchemeId::Falcon512);
    Script::PayToKey {
        scheme,
        pk_hash: canary_primitives::Hash(known.pk_hash),
        backup_hash: canary_primitives::Hash(known.backup_hash),
    }
}

pub fn script_from_address(address: &str) -> Result<Script, WalletError> {
    let decoded = decode_address(address).map_err(|e| WalletError::Message(e.to_string()))?;
    Ok(match decoded.kind {
        AddressKind::Standard => Script::PayToKey {
            scheme: decoded.scheme,
            pk_hash: decoded.pk_hash,
            backup_hash: decoded.backup_hash,
        },
        AddressKind::Vault => Script::Vault {
            pk_hash: decoded.pk_hash,
        },
    })
}

fn estimated_size(inputs: usize, outputs: usize, scheme: SchemeId) -> u64 {
    let pk = public_len(scheme) as u64;
    let sig = max_sig_len(scheme) as u64;
    96 + inputs as u64 * (48 + pk + sig) + outputs as u64 * 80
}

fn hex_array<const N: usize>(s: &str) -> Result<[u8; N], WalletError> {
    let bytes = hex::decode(s).map_err(|e| WalletError::Message(e.to_string()))?;
    bytes
        .try_into()
        .map_err(|_| WalletError::Message("bad hex length".into()))
}

/// One CANARY in feathers. Re-exported so callers do not hard-code the ticker unit.
pub fn one_canary() -> u64 {
    FEATHERS_PER_CANARY
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_lock_and_restore_roundtrip() {
        let (mut wallet, phrase) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        let address = wallet.new_address(SchemeId::Falcon512).unwrap();
        assert!(address.starts_with("dcanary1"), "{address}");
        assert!(wallet.scanned_height().is_none());
        assert!(!wallet.scan_is_behind(5));
        wallet.set_scanned_height(2);
        assert_eq!(wallet.scanned_height(), Some(2));
        assert!(wallet.scan_is_behind(5));
        assert!(!wallet.scan_is_behind(2));
        let dir = std::env::temp_dir().join(format!("canary-wallet-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("wallet.json");
        wallet.save(&path).unwrap();
        wallet.lock();
        assert!(wallet.new_address(SchemeId::Falcon512).is_err());
        let mut loaded = Wallet::load(&path).unwrap();
        loaded.unlock("nope").unwrap_err();
        loaded.unlock("pw").unwrap();
        assert_eq!(loaded.scanned_height(), Some(2));
        let again = loaded.new_address(SchemeId::Falcon512).unwrap();
        assert!(again.starts_with("dcanary1"));
        let restored = Wallet::restore(&phrase, "pw", KdfParams::fast_for_tests()).unwrap();
        assert_eq!(restored.meta.known.len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bip39_passphrase_changes_the_wallet_and_lock_drops_it() {
        let (mut wallet, phrase) =
            Wallet::create_with_passphrase("pw", KdfParams::fast_for_tests(), "correct horse")
                .unwrap();
        let address = wallet.new_address(SchemeId::Falcon512).unwrap();
        wallet.lock();
        assert!(!wallet.is_unlocked());
        assert!(wallet.unlock("pw").is_err());
        wallet
            .unlock_with_passphrase("pw", "correct horse")
            .unwrap();
        let mut restored = Wallet::restore_with_passphrase(
            &phrase,
            "pw",
            KdfParams::fast_for_tests(),
            "correct horse",
        )
        .unwrap();
        assert_eq!(restored.new_address(SchemeId::Falcon512).unwrap(), address);
        let mut empty =
            Wallet::restore(&phrase, "other-password", KdfParams::fast_for_tests()).unwrap();
        assert_ne!(empty.new_address(SchemeId::Falcon512).unwrap(), address);
    }

    #[test]
    fn restore_rescan_finds_the_change_address() {
        use canary_consensus::{Chain, NetworkParams};

        let params = NetworkParams::devnet();
        let mut chain = Chain::open(params.clone());
        let (mut wallet, phrase) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp(params.hrp);
        let receive = wallet.new_address(SchemeId::Falcon512).unwrap();
        let script = script_from_address(&receive).unwrap();
        for extra in 1..3 {
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain.mine(script.clone(), extra, time, vec![], 48).unwrap();
            let now = block.header.time;
            chain.consider(block, now).unwrap();
        }
        let (mut bob, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        bob.set_hrp(params.hrp);
        let dest = bob.new_address(SchemeId::Falcon512).unwrap();
        let tx = wallet.send(&chain, &dest, 1_000_000).unwrap();
        let change = wallet.last_address().unwrap();
        assert_ne!(change, receive);
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain
            .mine(script, 3, time, vec![tx], 48)
            .unwrap();
        let now = block.header.time;
        chain.consider(block, now).unwrap();
        let left = wallet.balance(&chain);
        assert!(left > 0, "change should remain");

        let mut restored = Wallet::restore(&phrase, "pw", KdfParams::fast_for_tests()).unwrap();
        restored.set_hrp(params.hrp);
        assert_eq!(restored.known_len(), 0);
        assert_eq!(restored.balance(&chain), 0);
        let added = restored.rescan(&chain).unwrap();
        assert!(added >= 2, "receive and change, added {added}");
        assert_eq!(restored.balance(&chain), left);
        assert!(restored
            .scripts()
            .contains(&script_from_address(&change).unwrap()));
        let fresh = restored.new_address(SchemeId::Falcon512).unwrap();
        assert_ne!(fresh, change);
        assert_ne!(fresh, receive);
    }
}

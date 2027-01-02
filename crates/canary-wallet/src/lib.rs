//! Wallet. Keys are derived from a 24-word BIP39 seed. The seed is encrypted
//! with Argon2id and XChaCha20-Poly1305. Falcon key generation is seeded from
//! that secret; there is no silent fallback to an OS-random key.
//!
//! Fees are feathers per byte of the canonical transaction encoding.
//!
//! New addresses use two HD chains: external receive (`chain` 0) and internal
//! change (`chain` 1). Older `wallet.json` files keep their sequential
//! `canary-subseed-v1` addresses. Those legacy keys still load, count toward
//! the balance, and spend.

use canary_consensus::{
    sighash, Chain, OutPoint, Party, PartyAuth, Script, Tx, TxIn, TxOut, UtxoEntry, Witness,
    ESCROW_CLAIM, ESCROW_REFUND, ESCROW_RELEASE, MAX_MULTI_SIGNERS, MAX_TX_BYTES, MULTI_SPEND,
    SWAP_CANCEL, SWAP_FILL,
};
use canary_crypto::{
    address_for, backup_hash, decode_address, decrypt_blob, encrypt_blob, keygen, max_sig_len,
    mnemonic_from_phrase, new_mnemonic, pk_hash, public_len, sign, subseed, subseed_hd, verify,
    AddressKind, EncryptedBlob, KdfParams, Keypair,
};
use canary_primitives::{fee_feathers, parse_coin, Hash, SchemeId, FEATHERS_PER_CANARY};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroizing;

/// External receive chain. Shown on the Receive screen and given to payers.
pub const HD_RECEIVE: u8 = 0;
/// Internal change chain. Never used as the displayed receive address.
pub const HD_CHANGE: u8 = 1;
/// Cache tag for addresses derived with the original sequential sub-seed.
const LEGACY_CHAIN: u8 = 255;
/// Keys added with [`Wallet::import_key`]. Their `index` is the position in
/// the wallet's imported list; they are not derived from the recovery words.
/// The web wallet uses the same tag.
pub const IMPORTED: u8 = 254;
/// Exported key text: `<hrp>-key-` + hex(version, scheme, primary seed,
/// backup seed, checksum), the web wallet's format. The checksum covers the
/// network, so a key cannot be imported on the wrong network by mistake.
const KEY_VERSION: u8 = 1;
const KEY_DOMAIN: &[u8] = b"canary-key-export-v1";
/// Imported keys are sealed under a key derived from the wallet's seed, so
/// importing needs an unlocked wallet but not the password again.
const IMPORTED_KEYS_DOMAIN: &[u8] = b"canary-imported-keys-v1";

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

/// One address this wallet can watch and spend.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AddressRecord {
    pub address: String,
    /// `receive`, `change`, or `legacy`.
    pub kind: String,
    pub scheme: String,
    pub label: String,
    pub index: u32,
}

#[derive(Clone, Serialize, Deserialize)]
struct Known {
    index: u32,
    scheme: u8,
    address: String,
    pk_hash: [u8; 32],
    backup_hash: [u8; 32],
    /// `receive`, `change`, or `legacy`. Missing on wallets written before the split.
    #[serde(default = "default_kind")]
    kind: String,
    /// `0` receive, `1` change. Missing means the original sequential derivation.
    #[serde(default)]
    hd_chain: Option<u8>,
    #[serde(default)]
    label: String,
}

fn default_kind() -> String {
    "legacy".into()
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
    /// Next external receive index on the HD receive chain.
    #[serde(default)]
    next_receive: u32,
    /// Next internal change index on the HD change chain.
    #[serde(default)]
    next_change: u32,
    /// Pinned mining payout. Sends and change never rewrite this.
    #[serde(default)]
    mining_payout: Option<String>,
    /// Imported private keys, encrypted. Left out of the file while there
    /// are none, so a wallet that never imports writes the same file as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    imported_keys: Option<SealedKeys>,
}

/// The imported key texts as one encrypted list.
#[derive(Clone, Serialize, Deserialize)]
struct SealedKeys {
    kdf_m: u32,
    kdf_t: u32,
    kdf_p: u32,
    salt: String,
    nonce: String,
    ciphertext: String,
}

/// One imported key: its scheme and the two 32-byte key seeds.
struct ImportedKey {
    scheme: SchemeId,
    primary: Zeroizing<[u8; 32]>,
    backup: Zeroizing<[u8; 32]>,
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
    cache: HashMap<(u8, u8, u32), Keypair>,
    /// Imported keys, in the order of their `index`.
    imported: Vec<ImportedKey>,
}

pub struct Wallet {
    meta: Meta,
    opened: Option<Opened>,
    blob: EncryptedBlob,
    /// Public scripts only. A watch-only wallet cannot unlock or sign.
    watch_only: bool,
    /// Build the transaction and leave witnesses empty for an offline signer.
    defer_sign: bool,
}

mod offline;
pub use offline::{
    request_from_json, review_request, verify_signed, Review, SigningRequest, SPARE_CHANGE,
};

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
                imported: Vec::new(),
            }),
            blob,
            watch_only: false,
            defer_sign: false,
        })
    }

    pub fn save(&self, path: &Path) -> Result<(), WalletError> {
        if self.watch_only {
            return Err(WalletError::Message(
                "a watch-only wallet has no seed to save".into(),
            ));
        }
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
        write_wallet_file(path, text.as_bytes())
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
            watch_only: false,
            defer_sign: false,
        })
    }

    pub fn is_watch_only(&self) -> bool {
        self.watch_only
    }

    pub fn unlock(&mut self, password: &str) -> Result<(), WalletError> {
        self.unlock_with_passphrase(password, "")
    }

    pub fn unlock_with_passphrase(
        &mut self,
        password: &str,
        passphrase: &str,
    ) -> Result<(), WalletError> {
        if self.watch_only {
            return Err(WalletError::Message(
                "a watch-only wallet cannot unlock; the seed stays on the offline signer".into(),
            ));
        }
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
        let imported = self.open_imported(&master)?;
        self.opened = Some(Opened {
            phrase: Zeroizing::new(phrase),
            passphrase: Zeroizing::new(passphrase.to_string()),
            cache: HashMap::new(),
            imported,
        });
        Ok(())
    }

    /// Decrypt the imported key list with the key derived from `master`.
    fn open_imported(&self, master: &[u8; 64]) -> Result<Vec<ImportedKey>, WalletError> {
        let Some(sealed) = &self.meta.imported_keys else {
            return Ok(Vec::new());
        };
        let blob = EncryptedBlob {
            kdf: KdfParams {
                m_kib: sealed.kdf_m,
                t: sealed.kdf_t,
                p: sealed.kdf_p,
            },
            salt: hex_array::<16>(&sealed.salt)?,
            nonce: hex_array::<24>(&sealed.nonce)?,
            ciphertext: hex::decode(&sealed.ciphertext)
                .map_err(|e| WalletError::Message(e.to_string()))?,
        };
        let secret = imported_secret(master);
        let plain = decrypt_blob(secret.as_ref(), &blob)
            .map_err(|_| WalletError::Message("the imported keys could not be opened".into()))?;
        let texts: Vec<Zeroizing<String>> = serde_json::from_slice::<Vec<String>>(&plain)
            .map_err(|_| WalletError::Message("the imported keys could not be read".into()))?
            .into_iter()
            .map(Zeroizing::new)
            .collect();
        let hrp = self.hrp();
        texts
            .iter()
            .map(|text| {
                let (scheme, primary, backup) = parse_key(&hrp, text)?;
                Ok(ImportedKey {
                    scheme,
                    primary,
                    backup,
                })
            })
            .collect()
    }

    /// Encrypt the imported key list again after a key is added.
    fn seal_imported(&mut self) -> Result<(), WalletError> {
        let hrp = self.hrp();
        let opened = self.opened.as_ref().ok_or(WalletError::Locked)?;
        let texts: Vec<Zeroizing<String>> = opened
            .imported
            .iter()
            .map(|key| key_text(&hrp, key.scheme, &key.primary, &key.backup))
            .collect();
        let list: Vec<&str> = texts.iter().map(|text| text.as_str()).collect();
        let plain = Zeroizing::new(
            serde_json::to_vec(&list).map_err(|e| WalletError::Message(e.to_string()))?,
        );
        let master = self.master()?;
        let secret = imported_secret(&master);
        // The secret is already 256 random-looking bits, so Argon2 here only
        // has to mix in the salt; the slow password stretch is on the seed.
        let blob = encrypt_blob(
            secret.as_ref(),
            &plain,
            KdfParams {
                m_kib: 64,
                t: 1,
                p: 1,
            },
        )
        .map_err(|e| WalletError::Message(e.to_string()))?;
        self.meta.imported_keys = Some(SealedKeys {
            kdf_m: blob.kdf.m_kib,
            kdf_t: blob.kdf.t,
            kdf_p: blob.kdf.p,
            salt: hex::encode(blob.salt),
            nonce: hex::encode(blob.nonce),
            ciphertext: hex::encode(&blob.ciphertext),
        });
        Ok(())
    }

    /// The BIP39 seed of the unlocked wallet.
    fn master(&self) -> Result<Zeroizing<[u8; 64]>, WalletError> {
        let opened = self.opened.as_ref().ok_or(WalletError::Locked)?;
        let mnemonic = mnemonic_from_phrase(&opened.phrase)
            .map_err(|e| WalletError::Message(e.to_string()))?;
        Ok(mnemonic.to_seed(&opened.passphrase))
    }

    fn hrp(&self) -> String {
        if self.meta.hrp.is_empty() {
            default_hrp()
        } else {
            self.meta.hrp.clone()
        }
    }

    /// Private key of one of this wallet's addresses, as `<hrp>-key-<hex>`
    /// (the web wallet's format), for `dumpprivkey`. The text holds both key
    /// seeds of the address: the signing key and its SLH-DSA backup key.
    pub fn export_key(&mut self, address: &str) -> Result<Zeroizing<String>, WalletError> {
        let known = self
            .meta
            .known
            .iter()
            .find(|known| known.address == address.trim())
            .cloned()
            .ok_or_else(|| WalletError::Message("address is not in this wallet".into()))?;
        let scheme =
            SchemeId::from_u8(known.scheme).ok_or_else(|| WalletError::Message("scheme".into()))?;
        let hrp = self.hrp();
        if known.hd_chain == Some(IMPORTED) {
            let opened = self.opened.as_ref().ok_or(WalletError::Locked)?;
            let key = opened
                .imported
                .get(known.index as usize)
                .ok_or_else(|| WalletError::Message("imported key is missing".into()))?;
            return Ok(key_text(&hrp, key.scheme, &key.primary, &key.backup));
        }
        let master = self.master()?;
        let seed = |scheme: SchemeId| {
            Zeroizing::new(match known.hd_chain {
                Some(chain) => subseed_hd(&master, scheme, chain, known.index),
                None => subseed(&master, scheme, known.index),
            })
        };
        let primary = seed(scheme);
        let backup = seed(SchemeId::SlhDsaShake128s);
        Ok(key_text(&hrp, scheme, &primary, &backup))
    }

    /// Add a key exported by [`Wallet::export_key`] or the web wallet, for
    /// `importprivkey`. Returns the address and whether it was new; a key the
    /// wallet already holds only gets `label` (when one is given).
    ///
    /// The recovery words do not cover imported keys. Restoring from the words
    /// alone brings back only derived addresses.
    pub fn import_key(&mut self, text: &str, label: &str) -> Result<(String, bool), WalletError> {
        if self.opened.is_none() {
            return Err(WalletError::Locked);
        }
        let hrp = self.hrp();
        let (scheme, primary, backup) = parse_key(&hrp, text)?;
        let primary_kp =
            keygen(scheme, &primary).map_err(|e| WalletError::Message(e.to_string()))?;
        let backup_kp = if scheme == SchemeId::SlhDsaShake128s {
            primary_kp.clone()
        } else {
            keygen(SchemeId::SlhDsaShake128s, &backup)
                .map_err(|e| WalletError::Message(e.to_string()))?
        };
        let pk = pk_hash(scheme, &primary_kp.public);
        let bak = backup_hash(&backup_kp.public);
        let address = address_for(&hrp, AddressKind::Standard, scheme, pk, bak)
            .map_err(|e| WalletError::Message(e.to_string()))?;
        let label = label.trim();
        if let Some(known) = self.meta.known.iter_mut().find(|k| k.address == address) {
            if !label.is_empty() {
                known.label = label.to_string();
            }
            return Ok((address, false));
        }
        let opened = self.opened.as_mut().ok_or(WalletError::Locked)?;
        let index = u32::try_from(opened.imported.len())
            .map_err(|_| WalletError::Message("too many imported keys".into()))?;
        opened.imported.push(ImportedKey {
            scheme,
            primary,
            backup,
        });
        if let Err(err) = self.seal_imported() {
            if let Some(opened) = self.opened.as_mut() {
                opened.imported.pop();
            }
            return Err(err);
        }
        let opened = self.opened.as_mut().ok_or(WalletError::Locked)?;
        opened
            .cache
            .insert((scheme as u8, IMPORTED, index), primary_kp);
        opened.cache.insert(
            (SchemeId::SlhDsaShake128s as u8, IMPORTED, index),
            backup_kp,
        );
        self.meta.known.push(Known {
            index,
            scheme: scheme as u8,
            address: address.clone(),
            pk_hash: pk.0,
            backup_hash: bak.0,
            kind: "imported".into(),
            hd_chain: Some(IMPORTED),
            label: label.to_string(),
        });
        Ok((address, true))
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
        self.preview_scheme(chain, amount_feathers, skip, None)
    }

    pub fn preview_scheme(
        &self,
        chain: &Chain,
        amount_feathers: u64,
        skip: &HashSet<OutPoint>,
        scheme: Option<SchemeId>,
    ) -> Result<(u64, u64, u64, u64), WalletError> {
        let rate = chain.params().relay_fee_feathers_per_byte;
        let only = self.spend_scheme(chain, amount_feathers, skip, scheme)?;
        let mut need = if amount_feathers == u64::MAX {
            u64::MAX
        } else {
            amount_feathers.saturating_add(1)
        };
        for _ in 0..8 {
            let inputs = self.gather(chain, only, need, skip)?;
            if inputs.is_empty() {
                return Err(WalletError::Funds);
            }
            let sum: u64 = inputs.iter().map(|(_, e, _)| e.value).sum();
            let scheme = SchemeId::from_u8(inputs[0].2.scheme).unwrap_or(SchemeId::Falcon512);
            let sign_scheme = if scheme_needs_backup(chain, scheme) {
                SchemeId::SlhDsaShake128s
            } else {
                scheme
            };
            let bytes = estimated_size(inputs.len(), 2, sign_scheme);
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

    /// Next external receive address on the active HD receive chain.
    pub fn new_address(&mut self, scheme: SchemeId) -> Result<String, WalletError> {
        let index = self.meta.next_receive;
        self.meta.next_receive = self.meta.next_receive.saturating_add(1);
        let known = self.known_hd(scheme, HD_RECEIVE, index, "receive")?;
        let address = known.address.clone();
        self.meta.known.push(known);
        if self.meta.mining_payout.is_none() {
            self.meta.mining_payout = Some(address.clone());
        }
        Ok(address)
    }

    /// Script of the current receive address. A send that creates change does
    /// not move this script. A wallet with no receive address does not invent
    /// one here; the caller names the scheme with [`Self::ensure_receive`].
    pub fn receive_script(&mut self) -> Result<Script, WalletError> {
        let known = self
            .receive_known()
            .cloned()
            .ok_or_else(|| WalletError::Message("no receive address".into()))?;
        Ok(script_of(&known))
    }

    /// Current receive address, creating one on `scheme` when the wallet has none.
    pub fn ensure_receive(&mut self, scheme: SchemeId) -> Result<String, WalletError> {
        if let Some(address) = self.receive_address() {
            return Ok(address);
        }
        self.new_address(scheme)
    }

    /// Current receive address. Change addresses are never returned here.
    pub fn last_address(&self) -> Option<String> {
        self.receive_address()
    }

    pub fn receive_address(&self) -> Option<String> {
        self.receive_known().map(|known| known.address.clone())
    }

    fn receive_known(&self) -> Option<&Known> {
        if let Some(known) = self
            .meta
            .known
            .iter()
            .rev()
            .find(|known| known.kind == "receive")
        {
            return Some(known);
        }
        // Legacy wallets never tagged receive vs change. The first saved
        // address is the original receive; later entries are often change.
        // A rescan sorts HD change and imported keys ahead of them, so take
        // the first original (pre-HD) address; neither change nor an
        // imported key is the wallet's own receive address.
        self.meta
            .known
            .iter()
            .find(|known| known.hd_chain.is_none())
            .or_else(|| {
                self.meta
                    .known
                    .iter()
                    .find(|known| known.hd_chain != Some(IMPORTED))
            })
    }

    pub fn mining_payout(&self) -> Option<String> {
        self.meta
            .mining_payout
            .clone()
            .or_else(|| self.receive_address())
    }

    pub fn set_mining_payout(&mut self, address: &str) -> Result<(), WalletError> {
        let _ = script_from_address(address)?;
        if !self.meta.known.iter().any(|known| known.address == address) {
            return Err(WalletError::Message(
                "mining payout must be an address this wallet already holds".into(),
            ));
        }
        self.meta.mining_payout = Some(address.to_string());
        Ok(())
    }

    pub fn mining_script(&mut self) -> Result<Script, WalletError> {
        if let Some(address) = self.mining_payout() {
            return script_from_address(&address);
        }
        self.receive_script()
    }

    pub fn set_label(&mut self, address: &str, label: &str) -> Result<(), WalletError> {
        let known = self
            .meta
            .known
            .iter_mut()
            .find(|known| known.address == address)
            .ok_or_else(|| WalletError::Message("unknown address".into()))?;
        known.label = label.trim().to_string();
        Ok(())
    }

    pub fn address_records(&self) -> Vec<AddressRecord> {
        self.meta
            .known
            .iter()
            .map(|known| AddressRecord {
                address: known.address.clone(),
                kind: display_kind(known),
                scheme: SchemeId::from_u8(known.scheme)
                    .unwrap_or(SchemeId::Falcon512)
                    .to_string(),
                label: known.label.clone(),
                index: known.index,
            })
            .collect()
    }

    /// Signs `message` with the key of one of this wallet's addresses, for
    /// `signmessage`. An address holds only a hash of its public key, so the
    /// signature carries the key: version (1 byte), scheme (1), public key
    /// length (2, little endian), public key, then the signature over
    /// [`message_digest`].
    pub fn sign_message(&mut self, address: &str, message: &[u8]) -> Result<Vec<u8>, WalletError> {
        let known = self
            .meta
            .known
            .iter()
            .find(|known| known.address == address.trim())
            .cloned()
            .ok_or_else(|| WalletError::Message("address is not in this wallet".into()))?;
        let scheme =
            SchemeId::from_u8(known.scheme).ok_or_else(|| WalletError::Message("scheme".into()))?;
        let key = self.keypair(scheme, known.index, known.hd_chain)?;
        let signature = sign(scheme, &key.secret, &message_digest(message).0)
            .map_err(|e| WalletError::Message(e.to_string()))?;
        let public_len = u16::try_from(key.public.len())
            .map_err(|_| WalletError::Message("public key too long".into()))?;
        let mut out = Vec::with_capacity(4 + key.public.len() + signature.len());
        out.push(MESSAGE_SIG_VERSION);
        out.push(scheme as u8);
        out.extend_from_slice(&public_len.to_le_bytes());
        out.extend_from_slice(&key.public);
        out.extend_from_slice(&signature);
        Ok(out)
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
    ///
    /// Three spaces are scanned: the original sequential derivation used by
    /// older wallets, then the HD receive chain, then the HD change chain.
    pub fn rescan_scripts(&mut self, seen: &HashSet<Script>) -> Result<u32, WalletError> {
        let schemes = schemes_present(seen);
        let mut added = 0u32;
        added += self.scan_legacy(seen, &schemes)?;
        added += self.scan_hd(seen, HD_RECEIVE, "receive", &schemes)?;
        added += self.scan_hd(seen, HD_CHANGE, "change", &schemes)?;
        self.meta.known.sort_by_key(|known| {
            (
                known.hd_chain.unwrap_or(LEGACY_CHAIN),
                known.index,
                known.scheme,
            )
        });
        self.meta.scanned = true;
        if self.meta.mining_payout.is_none() {
            self.meta.mining_payout = self.receive_address();
        }
        Ok(added)
    }

    fn scan_legacy(
        &mut self,
        seen: &HashSet<Script>,
        schemes: &[SchemeId],
    ) -> Result<u32, WalletError> {
        let mut found = Vec::new();
        let mut gap = 0u32;
        let mut index = 0u32;
        let mut last_used = 0u32;
        let mut warmed_until = 0u32;
        while gap < 20 && index < 10_000 {
            if index >= warmed_until {
                self.warm_scan_keys(schemes, None, index, 20)?;
                warmed_until = index.saturating_add(20);
            }
            let mut hits = Vec::new();
            for scheme in schemes {
                let known = self.known_legacy(*scheme, index)?;
                if seen.contains(&script_of(&known)) {
                    hits.push(known);
                }
            }
            if !hits.is_empty() {
                found.extend(hits);
                last_used = index + 1;
                gap = 0;
            } else {
                gap += 1;
            }
            index += 1;
        }
        let added = self.absorb(found);
        if last_used > self.meta.next_index {
            self.meta.next_index = last_used;
        }
        Ok(added)
    }

    fn scan_hd(
        &mut self,
        seen: &HashSet<Script>,
        chain: u8,
        kind: &str,
        schemes: &[SchemeId],
    ) -> Result<u32, WalletError> {
        let mut found = Vec::new();
        let mut gap = 0u32;
        let mut index = 0u32;
        let mut last_used = 0u32;
        let mut warmed_until = 0u32;
        while gap < 20 && index < 10_000 {
            if index >= warmed_until {
                self.warm_scan_keys(schemes, Some(chain), index, 20)?;
                warmed_until = index.saturating_add(20);
            }
            let mut hits = Vec::new();
            for scheme in schemes {
                let known = self.known_hd(*scheme, chain, index, kind)?;
                if seen.contains(&script_of(&known)) {
                    hits.push(known);
                }
            }
            if !hits.is_empty() {
                found.extend(hits);
                last_used = index + 1;
                gap = 0;
            } else {
                gap += 1;
            }
            index += 1;
        }
        let added = self.absorb(found);
        if chain == HD_RECEIVE && last_used > self.meta.next_receive {
            self.meta.next_receive = last_used;
        }
        if chain == HD_CHANGE && last_used > self.meta.next_change {
            self.meta.next_change = last_used;
        }
        Ok(added)
    }

    fn absorb(&mut self, found: Vec<Known>) -> u32 {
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
        added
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

    /// Confirmed balance of each ladder scheme this wallet holds.
    pub fn scheme_balances(&self, chain: &Chain) -> Vec<(SchemeId, u64)> {
        let mut out = Vec::new();
        for scheme in SchemeId::all() {
            let mut feathers = 0u64;
            for known in &self.meta.known {
                if known.scheme != scheme as u8 {
                    continue;
                }
                feathers = feathers.saturating_add(chain.balance(&script_of(known)));
            }
            if feathers > 0 {
                out.push((scheme, feathers));
            }
        }
        out
    }

    pub fn address_balance(&self, chain: &Chain, address: &str) -> Result<(u64, u32), WalletError> {
        let script = script_from_address(address)?;
        let utxos = chain.unspent(&script);
        let feathers = utxos.iter().map(|(_, entry)| entry.value).sum();
        Ok((feathers, utxos.len() as u32))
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
            None,
        )
    }

    pub fn send_canary(
        &mut self,
        chain: &Chain,
        address: &str,
        amount: &str,
        skip: &HashSet<OutPoint>,
    ) -> Result<Tx, WalletError> {
        self.send_canary_scheme(chain, address, amount, skip, None)
    }

    pub fn send_canary_scheme(
        &mut self,
        chain: &Chain,
        address: &str,
        amount: &str,
        skip: &HashSet<OutPoint>,
        scheme: Option<SchemeId>,
    ) -> Result<Tx, WalletError> {
        let dest = script_from_address(address)?;
        let only = if amount.trim() == "max" {
            self.spend_scheme(chain, u64::MAX, skip, scheme)?
        } else {
            let feathers =
                parse_coin(amount).map_err(|_| WalletError::Message("bad amount".into()))?;
            self.spend_scheme(chain, feathers, skip, scheme)?
        };
        if amount.trim() == "max" {
            let inputs = self.gather(chain, only, u64::MAX, skip)?;
            return self.finish(chain, inputs, dest, None, false);
        }
        let feathers = parse_coin(amount).map_err(|_| WalletError::Message("bad amount".into()))?;
        self.spend(chain, dest, feathers, false, skip, only)
    }

    /// Move unlocked outputs to a fresh address on a healthy scheme.
    ///
    /// With `early` false, sweep coins off a tripped or disabled scheme,
    /// including a scheme that is no longer the active one, once a backup
    /// spend of that scheme is allowed. The active scheme moves only when it
    /// is itself tripped or disabled. Healthy coins on the active scheme stay
    /// where they are.
    ///
    /// With `early` true, move the active scheme's coins to the next scheme
    /// that is not tripped or disabled. This is the deliberate early move,
    /// and it works before and after the ladder rules. If the wallet still
    /// holds coins a sweep can move off a tripped or disabled scheme, the
    /// early move is refused so those coins are swept first.
    ///
    /// Inputs are limited so the signed transaction fits in `MAX_TX_BYTES`.
    /// Call again to sweep the next batch. The returned address is the
    /// destination of this batch. No address is created when nothing moves.
    pub fn migrate(
        &mut self,
        chain: &Chain,
        emergency: bool,
        skip: &HashSet<OutPoint>,
        early: bool,
    ) -> Result<(Tx, String), WalletError> {
        if early && self.sweepable_stuck(chain, skip)? {
            return Err(WalletError::Message(
                "sweep coins on a tripped or disabled scheme first".into(),
            ));
        }
        let source = self.migrate_source(chain, skip, early)?;
        let mut inputs = self.collect(chain, Some(source), u64::MAX, skip)?;
        if inputs.is_empty() {
            return Err(WalletError::Message(if early {
                "no coins on the active scheme to move".into()
            } else {
                "nothing to migrate".into()
            }));
        }
        let force = emergency || scheme_needs_backup(chain, source);
        let sign_scheme = if force {
            SchemeId::SlhDsaShake128s
        } else {
            source
        };
        while inputs.len() > 1 && estimated_size(inputs.len(), 2, sign_scheme) > MAX_TX_BYTES as u64
        {
            inputs.pop();
        }
        let sum: u64 = inputs.iter().map(|(_, entry, _)| entry.value).sum();
        let rate = chain.params().relay_fee_feathers_per_byte;
        let fee = fee_feathers(estimated_size(inputs.len(), 2, sign_scheme), rate)
            .ok_or_else(|| WalletError::Message("fee".into()))?;
        if sum <= fee {
            return Err(WalletError::Message(
                "the coins left cannot pay the migration fee".into(),
            ));
        }
        let dest_scheme = migrate_dest(chain, source, early)?;
        let dest_addr = self.new_address(dest_scheme)?;
        let dest = script_from_address(&dest_addr)?;
        let tx = self.finish(chain, inputs, dest, None, force)?;
        Ok((tx, dest_addr))
    }

    /// Coins migrate cannot move yet, grouped by scheme and reason.
    pub fn migrate_left(
        &self,
        chain: &Chain,
        skip: &HashSet<OutPoint>,
        early: bool,
    ) -> Vec<MigrateLeft> {
        let mut rows = Vec::new();
        let mut schemes = self.migrate_schemes(chain);
        if early {
            let active = chain.canary().active;
            if !schemes.contains(&active) {
                schemes.push(active);
            }
        }
        for scheme in schemes {
            let mut immature = 0u64;
            let mut token = 0u64;
            let mut spendable = 0u64;
            for known in &self.meta.known {
                if known.scheme != scheme as u8 {
                    continue;
                }
                for (op, entry) in chain.unspent(&script_of(known)) {
                    if skip.contains(&op) {
                        continue;
                    }
                    if entry.token.is_some() {
                        token = token.saturating_add(entry.value);
                        continue;
                    }
                    if entry.coinbase
                        && chain.height() - entry.height < chain.params().coinbase_maturity
                    {
                        immature = immature.saturating_add(entry.value);
                        continue;
                    }
                    spendable = spendable.saturating_add(entry.value);
                }
            }
            if immature > 0 {
                rows.push(MigrateLeft {
                    scheme,
                    feathers: immature,
                    reason: "immature coinbase",
                });
            }
            if token > 0 {
                rows.push(MigrateLeft {
                    scheme,
                    feathers: token,
                    reason: "token output",
                });
            }
            if spendable > 0 {
                let sign_scheme = SchemeId::SlhDsaShake128s;
                let fee = fee_feathers(
                    estimated_size(1, 2, sign_scheme),
                    chain.params().relay_fee_feathers_per_byte,
                )
                .unwrap_or(u64::MAX);
                rows.push(MigrateLeft {
                    scheme,
                    feathers: spendable,
                    reason: if spendable <= fee { "dust" } else { "fee" },
                });
            }
        }
        rows
    }

    fn migrate_schemes(&self, chain: &Chain) -> Vec<SchemeId> {
        let mut schemes = Vec::new();
        for scheme in SchemeId::all() {
            if scheme_needs_backup(chain, scheme) && backup_allowed(chain, scheme) {
                schemes.push(scheme);
            }
        }
        schemes
    }

    fn sweepable_stuck(
        &self,
        chain: &Chain,
        skip: &HashSet<OutPoint>,
    ) -> Result<bool, WalletError> {
        for scheme in self.migrate_schemes(chain) {
            if !self.collect_preview(chain, scheme, skip)?.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn migrate_source(
        &self,
        chain: &Chain,
        skip: &HashSet<OutPoint>,
        early: bool,
    ) -> Result<SchemeId, WalletError> {
        if early {
            let active = chain.canary().active;
            if self.collect_preview(chain, active, skip)?.is_empty() {
                return Err(WalletError::Message(
                    "no coins on the active scheme to move".into(),
                ));
            }
            return Ok(active);
        }
        for scheme in self.migrate_schemes(chain) {
            if !self.collect_preview(chain, scheme, skip)?.is_empty() {
                return Ok(scheme);
            }
        }
        Err(WalletError::Message("nothing to migrate".into()))
    }

    fn collect_preview(
        &self,
        chain: &Chain,
        scheme: SchemeId,
        skip: &HashSet<OutPoint>,
    ) -> Result<Vec<(OutPoint, UtxoEntry, Known)>, WalletError> {
        self.gather(chain, Some(scheme), u64::MAX, skip)
    }

    /// Receive address on the current healthy scheme.
    pub fn new_healthy_address(&mut self, chain: &Chain) -> Result<String, WalletError> {
        self.new_address(chain.healthy_scheme())
    }

    fn spend_scheme(
        &self,
        chain: &Chain,
        amount_feathers: u64,
        skip: &HashSet<OutPoint>,
        requested: Option<SchemeId>,
    ) -> Result<Option<SchemeId>, WalletError> {
        if let Some(scheme) = requested {
            return Ok(Some(scheme));
        }
        let funded: Vec<SchemeId> = self
            .scheme_balances_spendable(chain, skip)
            .into_iter()
            .filter(|(_, feathers)| *feathers > 0)
            .map(|(scheme, _)| scheme)
            .collect();
        if funded.len() <= 1 {
            return Ok(funded.first().copied());
        }
        if amount_feathers == u64::MAX {
            return Err(WalletError::Message(
                "this wallet holds more than one scheme; pick a scheme to send from".into(),
            ));
        }
        let mut covering = Vec::new();
        for scheme in &funded {
            if self
                .preview_scheme(chain, amount_feathers, skip, Some(*scheme))
                .is_ok()
            {
                covering.push(*scheme);
            }
        }
        if covering.len() == 1 {
            return Ok(Some(covering[0]));
        }
        Err(WalletError::Message(
            "this wallet holds more than one scheme; pick a scheme to send from".into(),
        ))
    }

    fn scheme_balances_spendable(
        &self,
        chain: &Chain,
        skip: &HashSet<OutPoint>,
    ) -> Vec<(SchemeId, u64)> {
        let mut out = Vec::new();
        for scheme in SchemeId::all() {
            let mut feathers = 0u64;
            for known in &self.meta.known {
                if known.scheme != scheme as u8 {
                    continue;
                }
                for (op, entry) in chain.unspent(&script_of(known)) {
                    if skip.contains(&op) {
                        continue;
                    }
                    if entry.coinbase
                        && chain.height() - entry.height < chain.params().coinbase_maturity
                    {
                        continue;
                    }
                    // CANARY locked as a token carrier is not spent by an ordinary payment.
                    if entry.token.is_some() {
                        continue;
                    }
                    feathers = feathers.saturating_add(entry.value);
                }
            }
            out.push((scheme, feathers));
        }
        out
    }

    fn spend(
        &mut self,
        chain: &Chain,
        dest: Script,
        amount: u64,
        emergency: bool,
        skip: &HashSet<OutPoint>,
        scheme: Option<SchemeId>,
    ) -> Result<Tx, WalletError> {
        let inputs = self.collect(chain, scheme, amount.saturating_add(100_000), skip)?;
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
        if scheme_needs_backup(chain, scheme) {
            emergency = true;
        }
        if emergency && !backup_allowed(chain, scheme) {
            return Err(WalletError::NotRed);
        }
        self.require_signer()?;
        let sign_scheme = if emergency {
            SchemeId::SlhDsaShake128s
        } else {
            scheme
        };
        // before a change key is taken, so a refused send changes nothing
        if estimated_size(inputs.len(), 2, sign_scheme) > MAX_TX_BYTES as u64 {
            return Err(too_large(inputs.len()));
        }
        let change_scheme = if scheme_needs_backup(chain, scheme) {
            chain.healthy_scheme()
        } else {
            scheme
        };
        let change_known = self.take_change(change_scheme)?;
        let change_script = script_of(&change_known);
        let estimate = estimated_size(inputs.len(), 2, sign_scheme);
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
            let size = tx.encode().len();
            if size > MAX_TX_BYTES {
                return Err(too_large(inputs.len()));
            }
            let need = fee_feathers(size as u64, rate).unwrap_or(fee);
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
            output_tokens: Vec::new(),
            token_op: canary_consensus::TokenOp::Transfer,
        };
        if self.defer_sign {
            return Ok(tx);
        }
        for (index, (op, entry, known)) in inputs.iter().enumerate() {
            let _ = op;
            let scheme = SchemeId::from_u8(known.scheme)
                .ok_or_else(|| WalletError::Message("scheme".into()))?;
            let msg = sighash(&chain.genesis(), &tx, index, entry.value, &entry.script);
            if emergency {
                let backup =
                    self.keypair(SchemeId::SlhDsaShake128s, known.index, known.hd_chain)?;
                let sig = sign(SchemeId::SlhDsaShake128s, &backup.secret, &msg.0)
                    .map_err(|e| WalletError::Message(e.to_string()))?;
                tx.inputs[index].witness = Witness::Emergency {
                    public: backup.public.clone(),
                    signature: sig,
                };
            } else {
                let key = self.keypair(scheme, known.index, known.hd_chain)?;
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

    fn require_signer(&self) -> Result<(), WalletError> {
        if self.watch_only && !self.defer_sign {
            return Err(WalletError::Message(
                "this wallet is watch-only; prepare an offline signing request".into(),
            ));
        }
        Ok(())
    }

    fn take_change(&mut self, scheme: SchemeId) -> Result<Known, WalletError> {
        let change_index = self.meta.next_change;
        if self.watch_only {
            let known = self
                .meta
                .known
                .iter()
                .find(|known| {
                    known.kind == "change"
                        && known.index == change_index
                        && known.scheme == scheme as u8
                })
                .cloned()
                .ok_or_else(|| {
                    WalletError::Message(
                        "no spare change address left; export the watch file again from the offline wallet"
                            .into(),
                    )
                })?;
            self.meta.next_change = self.meta.next_change.saturating_add(1);
            return Ok(known);
        }
        self.meta.next_change = self.meta.next_change.saturating_add(1);
        self.known_hd(scheme, HD_CHANGE, change_index, "change")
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
                if entry.token.is_some() {
                    continue;
                }
                sum = sum.saturating_add(entry.value);
                out.push((op, entry, known.clone()));
                // Stop once the amount is covered, with or without a scheme
                // filter. Taking every output of the scheme made each send a
                // sweep: fees grew with the wallet, and a wallet with many
                // coinbases built transactions too large to decode.
                if need != u64::MAX && sum >= need {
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

    fn known_legacy(&mut self, scheme: SchemeId, index: u32) -> Result<Known, WalletError> {
        self.known_from(scheme, index, None, "legacy")
    }

    fn known_hd(
        &mut self,
        scheme: SchemeId,
        chain: u8,
        index: u32,
        kind: &str,
    ) -> Result<Known, WalletError> {
        self.known_from(scheme, index, Some(chain), kind)
    }

    fn known_from(
        &mut self,
        scheme: SchemeId,
        index: u32,
        hd_chain: Option<u8>,
        kind: &str,
    ) -> Result<Known, WalletError> {
        let primary = self.keypair(scheme, index, hd_chain)?;
        let backup = self.keypair(SchemeId::SlhDsaShake128s, index, hd_chain)?;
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
            kind: kind.to_string(),
            hd_chain,
            label: String::new(),
        })
    }

    /// Derive the next gap window on several threads. Restore otherwise waits
    /// on one SLH backup key at a time.
    fn warm_scan_keys(
        &mut self,
        schemes: &[SchemeId],
        hd_chain: Option<u8>,
        from: u32,
        count: u32,
    ) -> Result<(), WalletError> {
        if schemes.is_empty() || count == 0 {
            return Ok(());
        }
        let mut jobs = Vec::new();
        let end = from.saturating_add(count).min(10_000);
        for index in from..end {
            for scheme in schemes {
                jobs.push((*scheme, index));
            }
            if !schemes
                .iter()
                .any(|scheme| *scheme == SchemeId::SlhDsaShake128s)
            {
                jobs.push((SchemeId::SlhDsaShake128s, index));
            }
        }
        self.derive_missing(hd_chain, jobs)
    }

    fn derive_missing(
        &mut self,
        hd_chain: Option<u8>,
        jobs: Vec<(SchemeId, u32)>,
    ) -> Result<(), WalletError> {
        let tag = hd_chain.unwrap_or(LEGACY_CHAIN);
        let opened = self.opened.as_ref().ok_or(WalletError::Locked)?;
        let missing: Vec<(SchemeId, u32)> = jobs
            .into_iter()
            .filter(|(scheme, index)| !opened.cache.contains_key(&(*scheme as u8, tag, *index)))
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        let mnemonic = mnemonic_from_phrase(&opened.phrase)
            .map_err(|e| WalletError::Message(e.to_string()))?;
        let master = mnemonic.to_seed(&opened.passphrase);
        let master_bytes = master.clone();
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .clamp(1, 8)
            .min(missing.len());
        let chunk = missing.len().div_ceil(workers);
        let mut produced = Vec::new();
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for part in missing.chunks(chunk) {
                let part = part.to_vec();
                let master_bytes = master_bytes.clone();
                handles.push(scope.spawn(move || {
                    let mut out = Vec::with_capacity(part.len());
                    for (scheme, index) in part {
                        let seed = Zeroizing::new(match hd_chain {
                            Some(chain) => subseed_hd(&master_bytes, scheme, chain, index),
                            None => subseed(&master_bytes, scheme, index),
                        });
                        let kp = keygen(scheme, &seed)
                            .map_err(|e| WalletError::Message(e.to_string()))?;
                        out.push((scheme, index, kp));
                    }
                    Ok::<_, WalletError>(out)
                }));
            }
            for handle in handles {
                let batch = handle
                    .join()
                    .map_err(|_| WalletError::Message("key derivation thread panicked".into()))??;
                produced.push(batch);
            }
            Ok::<_, WalletError>(())
        })?;
        let opened = self.opened.as_mut().ok_or(WalletError::Locked)?;
        for batch in produced {
            for (scheme, index, kp) in batch {
                opened.cache.insert((scheme as u8, tag, index), kp);
            }
        }
        Ok(())
    }

    fn keypair(
        &mut self,
        scheme: SchemeId,
        index: u32,
        hd_chain: Option<u8>,
    ) -> Result<Keypair, WalletError> {
        let tag = hd_chain.unwrap_or(LEGACY_CHAIN);
        let opened = self.opened.as_mut().ok_or(WalletError::Locked)?;
        if let Some(hit) = opened.cache.get(&(scheme as u8, tag, index)) {
            return Ok(hit.clone());
        }
        if tag == IMPORTED {
            let key = opened
                .imported
                .get(index as usize)
                .ok_or_else(|| WalletError::Message("imported key is missing".into()))?;
            let seed = if scheme == SchemeId::SlhDsaShake128s {
                &key.backup
            } else if scheme == key.scheme {
                &key.primary
            } else {
                return Err(WalletError::Message(format!(
                    "imported key {index} is {}, not {scheme}",
                    key.scheme
                )));
            };
            let kp = keygen(scheme, seed).map_err(|e| WalletError::Message(e.to_string()))?;
            opened.cache.insert((scheme as u8, tag, index), kp.clone());
            return Ok(kp);
        }
        let mnemonic = mnemonic_from_phrase(&opened.phrase)
            .map_err(|e| WalletError::Message(e.to_string()))?;
        let master = mnemonic.to_seed(&opened.passphrase);
        let seed = match hd_chain {
            Some(chain) => subseed_hd(&master, scheme, chain, index),
            None => subseed(&master, scheme, index),
        };
        let kp = keygen(scheme, &seed).map_err(|e| WalletError::Message(e.to_string()))?;
        opened.cache.insert((scheme as u8, tag, index), kp.clone());
        Ok(kp)
    }

    /// Confirmed token balances across this wallet's addresses.
    pub fn token_balances(&self, chain: &Chain) -> Vec<(canary_consensus::TokenRecord, u64)> {
        let mut totals: HashMap<Hash, u64> = HashMap::new();
        for known in &self.meta.known {
            for (_, entry) in chain.unspent(&script_of(known)) {
                if let Some(hold) = entry.token {
                    let slot = totals.entry(hold.id).or_insert(0);
                    *slot = slot.checked_add(hold.amount).unwrap_or(u64::MAX);
                }
            }
        }
        let mut out = Vec::new();
        for (id, amount) in totals {
            if let Some(record) = chain.token(&id) {
                out.push((record.clone(), amount));
            }
        }
        out.sort_by(|a, b| a.0.ticker.cmp(&b.0.ticker).then(a.0.id.cmp(&b.0.id)));
        out
    }

    /// Issue a fixed-supply token. The whole supply is paid to the address
    /// that funds the first input. Nothing can mint more later.
    pub fn issue_token(
        &mut self,
        chain: &Chain,
        name: &str,
        ticker: &str,
        supply: u64,
        skip: &HashSet<OutPoint>,
    ) -> Result<Tx, WalletError> {
        if !chain.tokens_active() {
            return Err(WalletError::Message(
                "CHIRPS20 is not active on this network".into(),
            ));
        }
        if !canary_consensus::token_name_ok(name)
            || !canary_consensus::token_ticker_ok(ticker)
            || !canary_consensus::token_supply_ok(supply)
        {
            return Err(WalletError::Message(
                "bad token name, ticker, or supply".into(),
            ));
        }
        let inputs = self.gather(
            chain,
            None,
            canary_consensus::TOKEN_CARRIER_FEATHERS.saturating_add(100_000),
            skip,
        )?;
        if inputs.is_empty() {
            return Err(WalletError::Funds);
        }
        let creator = inputs[0].1.script.clone();
        let id = canary_consensus::token_id(
            &chain.genesis(),
            &inputs[0].0.txid,
            inputs[0].0.vout,
            name,
            ticker,
            supply,
            &creator,
        );
        self.finish_token(
            chain,
            inputs,
            vec![(
                creator,
                canary_consensus::TOKEN_CARRIER_FEATHERS,
                Some(canary_consensus::TokenHold { id, amount: supply }),
            )],
            canary_consensus::TokenOp::Issue {
                name: name.to_string(),
                ticker: ticker.to_string(),
                supply,
            },
        )
    }

    /// Send `amount` units of `id` to `address`. The fee is paid in CANARY.
    pub fn send_token(
        &mut self,
        chain: &Chain,
        id: Hash,
        address: &str,
        amount: u64,
        skip: &HashSet<OutPoint>,
    ) -> Result<Tx, WalletError> {
        if !chain.tokens_active() {
            return Err(WalletError::Message(
                "CHIRPS20 is not active on this network".into(),
            ));
        }
        if amount == 0 {
            return Err(WalletError::Message("amount must be positive".into()));
        }
        let dest = script_from_address(address)?;
        if !canary_consensus::token_script_ok(&dest) {
            return Err(WalletError::Message(
                "tokens can only be sent to a wallet address".into(),
            ));
        }
        let (token_inputs, have) = self.gather_token(chain, &id, amount, skip)?;
        if have < amount {
            return Err(WalletError::Funds);
        }
        let change_tokens = have - amount;
        let mut outputs = vec![(
            dest,
            canary_consensus::TOKEN_CARRIER_FEATHERS,
            Some(canary_consensus::TokenHold { id, amount }),
        )];
        if change_tokens > 0 {
            let change_script = token_inputs[0].1.script.clone();
            outputs.push((
                change_script,
                canary_consensus::TOKEN_CARRIER_FEATHERS,
                Some(canary_consensus::TokenHold {
                    id,
                    amount: change_tokens,
                }),
            ));
        }
        let mut inputs = token_inputs;
        let selected: Vec<_> = inputs
            .iter()
            .map(|(op, entry, _)| (op.clone(), entry.clone()))
            .collect();
        inputs.extend(self.fee_inputs_for(chain, &selected, &outputs, skip)?);
        self.finish_token(chain, inputs, outputs, canary_consensus::TokenOp::Transfer)
    }

    /// Burn `amount` units of `id`. The burn is explicit; leftover units return
    /// to the address that held them.
    pub fn burn_token(
        &mut self,
        chain: &Chain,
        id: Hash,
        amount: u64,
        skip: &HashSet<OutPoint>,
    ) -> Result<Tx, WalletError> {
        if !chain.tokens_active() {
            return Err(WalletError::Message(
                "CHIRPS20 is not active on this network".into(),
            ));
        }
        if amount == 0 {
            return Err(WalletError::Message("amount must be positive".into()));
        }
        let (token_inputs, have) = self.gather_token(chain, &id, amount, skip)?;
        if have < amount {
            return Err(WalletError::Funds);
        }
        let left = have - amount;
        let mut outputs = Vec::new();
        if left > 0 {
            outputs.push((
                token_inputs[0].1.script.clone(),
                canary_consensus::TOKEN_CARRIER_FEATHERS,
                Some(canary_consensus::TokenHold { id, amount: left }),
            ));
        } else {
            // A transaction needs an output. Return the carrier CANARY.
            outputs.push((token_inputs[0].1.script.clone(), 1, None));
        }
        let mut inputs = token_inputs;
        let selected: Vec<_> = inputs
            .iter()
            .map(|(op, entry, _)| (op.clone(), entry.clone()))
            .collect();
        inputs.extend(self.fee_inputs_for(chain, &selected, &outputs, skip)?);
        self.finish_token(
            chain,
            inputs,
            outputs,
            canary_consensus::TokenOp::Burn { id, amount },
        )
    }

    /// Plain CANARY still needed after the inputs already selected.
    /// Token carriers and a swap offer count toward the outputs they fund.
    fn fee_inputs_for(
        &self,
        chain: &Chain,
        inputs: &[(OutPoint, UtxoEntry)],
        payments: &[(Script, u64, Option<canary_consensus::TokenHold>)],
        skip: &HashSet<OutPoint>,
    ) -> Result<Vec<(OutPoint, UtxoEntry, Known)>, WalletError> {
        let already = inputs
            .iter()
            .try_fold(0u64, |acc, (_, entry)| acc.checked_add(entry.value))
            .ok_or(WalletError::Funds)?;
        let pay = payments
            .iter()
            .try_fold(0u64, |acc, (_, value, _)| acc.checked_add(*value))
            .ok_or(WalletError::Funds)?;
        let need = pay.saturating_add(100_000).saturating_sub(already);
        if need == 0 {
            return Ok(Vec::new());
        }
        self.gather(chain, None, need, skip)
    }

    fn gather_token(
        &self,
        chain: &Chain,
        id: &Hash,
        need: u64,
        skip: &HashSet<OutPoint>,
    ) -> Result<(Vec<(OutPoint, UtxoEntry, Known)>, u64), WalletError> {
        let mut out = Vec::new();
        let mut sum = 0u64;
        for known in self.meta.known.clone() {
            for (op, entry) in chain.unspent(&script_of(&known)) {
                if skip.contains(&op) {
                    continue;
                }
                let Some(hold) = &entry.token else {
                    continue;
                };
                if hold.id != *id {
                    continue;
                }
                sum = sum
                    .checked_add(hold.amount)
                    .ok_or_else(|| WalletError::Message("token amount overflow".into()))?;
                out.push((op, entry, known.clone()));
                if sum >= need {
                    return Ok((out, sum));
                }
            }
        }
        Ok((out, sum))
    }

    fn finish_token(
        &mut self,
        chain: &Chain,
        inputs: Vec<(OutPoint, UtxoEntry, Known)>,
        payments: Vec<(Script, u64, Option<canary_consensus::TokenHold>)>,
        op: canary_consensus::TokenOp,
    ) -> Result<Tx, WalletError> {
        if inputs.is_empty() {
            return Err(WalletError::Funds);
        }
        if !chain.tokens_active() {
            return Err(WalletError::Message(
                "CHIRPS20 is not active on this network".into(),
            ));
        }
        self.require_signer()?;
        let scheme = SchemeId::from_u8(inputs[0].2.scheme)
            .ok_or_else(|| WalletError::Message("scheme".into()))?;
        if inputs
            .iter()
            .any(|(_, _, known)| known.scheme != scheme as u8)
        {
            return Err(WalletError::Message(
                "this token transaction mixes schemes".into(),
            ));
        }
        let emergency = scheme_needs_backup(chain, scheme);
        if emergency && !backup_allowed(chain, scheme) {
            return Err(WalletError::NotRed);
        }
        let sum: u64 = inputs
            .iter()
            .try_fold(0u64, |acc, (_, entry, _)| acc.checked_add(entry.value))
            .ok_or(WalletError::Funds)?;
        let pay: u64 = payments
            .iter()
            .try_fold(0u64, |acc, (_, value, _)| acc.checked_add(*value))
            .ok_or(WalletError::Funds)?;
        let rate = chain.params().relay_fee_feathers_per_byte;
        let change_scheme = if emergency {
            chain.healthy_scheme()
        } else {
            scheme
        };
        let change_known = self.take_change(change_scheme)?;
        let change_script = script_of(&change_known);
        let mut fee = fee_feathers(800, rate).unwrap_or(800);
        for _ in 0..8 {
            if sum < pay.saturating_add(fee) {
                return Err(WalletError::Funds);
            }
            let change = sum - pay - fee;
            let mut outputs = Vec::new();
            let mut holds = Vec::new();
            for (script, value, hold) in &payments {
                outputs.push(TxOut {
                    value: *value,
                    script: script.clone(),
                });
                holds.push(hold.clone());
            }
            if change > 0 {
                outputs.push(TxOut {
                    value: change,
                    script: change_script.clone(),
                });
                holds.push(None);
            }
            let mut tx = Tx {
                version: 2,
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
                output_tokens: holds,
                token_op: op.clone(),
            };
            if !self.defer_sign {
                for (index, (_, entry, known)) in inputs.iter().enumerate() {
                    let msg = sighash(&chain.genesis(), &tx, index, entry.value, &entry.script);
                    if emergency {
                        let backup =
                            self.keypair(SchemeId::SlhDsaShake128s, known.index, known.hd_chain)?;
                        let sig = sign(SchemeId::SlhDsaShake128s, &backup.secret, &msg.0)
                            .map_err(|e| WalletError::Message(e.to_string()))?;
                        tx.inputs[index].witness = Witness::Emergency {
                            public: backup.public.clone(),
                            signature: sig,
                        };
                    } else {
                        let key = self.keypair(scheme, known.index, known.hd_chain)?;
                        let sig = sign(scheme, &key.secret, &msg.0)
                            .map_err(|e| WalletError::Message(e.to_string()))?;
                        tx.inputs[index].witness = Witness::Standard {
                            scheme,
                            public: key.public.clone(),
                            signature: sig,
                        };
                    }
                }
            }
            let size = tx.encode().len();
            if size > MAX_TX_BYTES {
                return Err(too_large(inputs.len()));
            }
            let need = fee_feathers(size as u64, rate).unwrap_or(fee);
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

    /// Open contracts this wallet can act on, plus open swaps anyone can fill.
    pub fn list_contracts(&self, chain: &Chain) -> Vec<ContractView> {
        let owned: HashSet<Script> = self.meta.known.iter().map(script_of).collect();
        let mut rows = Vec::new();
        for (op, entry) in chain.utxos() {
            if !canary_consensus::contract_script_ok(&entry.script) {
                continue;
            }
            let involved = contract_parties(&entry.script)
                .iter()
                .any(|party| owned.contains(&party.payout_script()));
            let open_swap = matches!(entry.script, Script::Swap { .. });
            if !involved && !open_swap {
                continue;
            }
            rows.push(ContractView::from_utxo(chain, op, entry, &owned));
        }
        rows.sort_by(|a, b| b.height.cmp(&a.height).then(a.txid.cmp(&b.txid)));
        rows.truncate(100);
        rows
    }

    /// Lock `amount` feathers, and optional tokens, in an escrow.
    pub fn create_escrow(
        &mut self,
        chain: &Chain,
        buyer: &str,
        seller: &str,
        arbiter: &str,
        amount: u64,
        token: Option<(Hash, u64)>,
        timeout_blocks: u32,
        claim_blocks: u32,
        skip: &HashSet<OutPoint>,
    ) -> Result<Tx, WalletError> {
        self.require_contracts(chain)?;
        if amount == 0 {
            return Err(WalletError::Message("amount must be positive".into()));
        }
        let buyer = party_from_address(buyer)?;
        let seller = party_from_address(seller)?;
        let arbiter = party_from_address(arbiter)?;
        let height = chain.height().saturating_add(1);
        let timeout_height = height
            .saturating_add(u64::from(timeout_blocks))
            .min(u32::MAX as u64) as u32;
        let claim_height = u64::from(timeout_height)
            .saturating_add(u64::from(claim_blocks))
            .min(u32::MAX as u64) as u32;
        let script = Script::Escrow {
            buyer,
            seller,
            arbiter,
            timeout_height,
            claim_height,
        };
        if !canary_consensus::contract_create_ok(&script, height) {
            return Err(WalletError::Message(
                "escrow parties must be distinct and the timeout must fit the contract lifetime"
                    .into(),
            ));
        }
        self.fund_contract(chain, script, amount, token, skip)
    }

    /// Lock `amount` feathers in an M-of-N output. Signers are stored in canonical order.
    pub fn create_multi(
        &mut self,
        chain: &Chain,
        threshold: u8,
        signers: &[String],
        amount: u64,
        token: Option<(Hash, u64)>,
        skip: &HashSet<OutPoint>,
    ) -> Result<Tx, WalletError> {
        self.require_contracts(chain)?;
        if amount == 0 {
            return Err(WalletError::Message("amount must be positive".into()));
        }
        if signers.len() < 2 || signers.len() > MAX_MULTI_SIGNERS {
            return Err(WalletError::Message("multisig needs 2 to 5 signers".into()));
        }
        let mut parties = Vec::new();
        for address in signers {
            parties.push(party_from_address(address)?);
        }
        parties.sort_by_key(|party| {
            let mut raw = Vec::new();
            party.encode(&mut raw);
            raw
        });
        let script = Script::Multi {
            threshold,
            signers: parties,
        };
        if !canary_consensus::contract_create_ok(&script, chain.height().saturating_add(1)) {
            return Err(WalletError::Message(
                "multisig signers must be distinct and the threshold must fit".into(),
            ));
        }
        self.fund_contract(chain, script, amount, token, skip)
    }

    /// Offer CANARY or tokens in exchange for the other asset.
    pub fn create_swap(
        &mut self,
        chain: &Chain,
        offer_id: Option<Hash>,
        offer_amount: u64,
        want_id: Option<Hash>,
        want_amount: u64,
        expiry_blocks: u32,
        skip: &HashSet<OutPoint>,
    ) -> Result<Tx, WalletError> {
        self.require_contracts(chain)?;
        if offer_id.is_some() && !chain.tokens_active() {
            return Err(WalletError::Message(
                "CHIRPS20 is not active on this network".into(),
            ));
        }
        if want_id.is_some() && !chain.tokens_active() {
            return Err(WalletError::Message(
                "CHIRPS20 is not active on this network".into(),
            ));
        }
        let maker_script = self
            .meta
            .known
            .first()
            .map(script_of)
            .ok_or_else(|| WalletError::Message("wallet has no address".into()))?;
        let maker = Party::from_script(&maker_script)
            .ok_or_else(|| WalletError::Message("maker".into()))?;
        let height = chain.height().saturating_add(1);
        let expiry_height = height
            .saturating_add(u64::from(expiry_blocks))
            .min(u32::MAX as u64) as u32;
        let offer = offer_id.unwrap_or_else(Hash::zero);
        let want = want_id.unwrap_or_else(Hash::zero);
        let script = Script::Swap {
            maker,
            offer_id: offer,
            offer_amount,
            want_id: want,
            want_amount,
            expiry_height,
        };
        if !canary_consensus::contract_create_ok(&script, height) {
            return Err(WalletError::Message(
                "swap assets must differ and the expiry must fit the contract lifetime".into(),
            ));
        }
        let lock_value = if offer.is_zero() {
            offer_amount
        } else {
            canary_consensus::TOKEN_CARRIER_FEATHERS
        };
        let token = if offer.is_zero() {
            None
        } else {
            Some((offer, offer_amount))
        };
        self.fund_contract(chain, script, lock_value, token, skip)
    }

    /// Spend an escrow. Signs every role this wallet owns. A missing signature
    /// is left for `signcontract` on another wallet.
    pub fn spend_escrow(
        &mut self,
        chain: &Chain,
        txid: Hash,
        vout: u32,
        action: &str,
        skip: &HashSet<OutPoint>,
    ) -> Result<Tx, WalletError> {
        self.require_contracts(chain)?;
        let op = OutPoint { txid, vout };
        let entry = chain
            .utxo(&op)
            .cloned()
            .ok_or_else(|| WalletError::Message("unknown escrow".into()))?;
        let Script::Escrow { buyer, seller, .. } = &entry.script else {
            return Err(WalletError::Message("not an escrow".into()));
        };
        let (code, dest) = match action {
            "release" => (ESCROW_RELEASE, seller.payout_script()),
            "refund" => (ESCROW_REFUND, buyer.payout_script()),
            "claim" => (ESCROW_CLAIM, seller.payout_script()),
            _ => {
                return Err(WalletError::Message(
                    "action must be release, refund, or claim".into(),
                ))
            }
        };
        self.spend_locked(chain, op, entry, dest, code, skip)
    }

    /// Spend a multisig output to `address`. Signs every signer this wallet owns.
    pub fn spend_multi(
        &mut self,
        chain: &Chain,
        txid: Hash,
        vout: u32,
        address: &str,
        skip: &HashSet<OutPoint>,
    ) -> Result<Tx, WalletError> {
        self.require_contracts(chain)?;
        let dest = script_from_address(address)?;
        let op = OutPoint { txid, vout };
        let entry = chain
            .utxo(&op)
            .cloned()
            .ok_or_else(|| WalletError::Message("unknown multisig".into()))?;
        if !matches!(entry.script, Script::Multi { .. }) {
            return Err(WalletError::Message("not a multisig output".into()));
        }
        self.spend_locked(chain, op, entry, dest, MULTI_SPEND, skip)
    }

    /// Fill an open swap by paying the maker the wanted asset.
    pub fn fill_swap(
        &mut self,
        chain: &Chain,
        txid: Hash,
        vout: u32,
        skip: &HashSet<OutPoint>,
    ) -> Result<Tx, WalletError> {
        self.require_contracts(chain)?;
        let op = OutPoint { txid, vout };
        let entry = chain
            .utxo(&op)
            .cloned()
            .ok_or_else(|| WalletError::Message("unknown swap".into()))?;
        let Script::Swap {
            maker,
            offer_id,
            want_id,
            want_amount,
            expiry_height,
            ..
        } = &entry.script
        else {
            return Err(WalletError::Message("not a swap".into()));
        };
        if chain.height().saturating_add(1) >= u64::from(*expiry_height) {
            return Err(WalletError::Message("this swap has expired".into()));
        }
        let receive = self
            .meta
            .known
            .first()
            .map(script_of)
            .ok_or_else(|| WalletError::Message("wallet has no address".into()))?;
        let mut payments = Vec::new();
        if want_id.is_zero() {
            payments.push((maker.payout_script(), *want_amount, None));
        } else {
            payments.push((
                maker.payout_script(),
                canary_consensus::TOKEN_CARRIER_FEATHERS,
                Some(canary_consensus::TokenHold {
                    id: *want_id,
                    amount: *want_amount,
                }),
            ));
        }
        if offer_id.is_zero() {
            payments.push((receive, entry.value, None));
        } else {
            let hold = entry
                .token
                .clone()
                .ok_or_else(|| WalletError::Message("swap is missing its token offer".into()))?;
            payments.push((
                receive,
                entry.value.max(canary_consensus::TOKEN_CARRIER_FEATHERS),
                Some(hold),
            ));
        }
        let mut inputs = vec![(op, entry.clone(), None)];
        if !want_id.is_zero() {
            let (token_inputs, have) = self.gather_token(chain, want_id, *want_amount, skip)?;
            if have < *want_amount {
                return Err(WalletError::Funds);
            }
            let change = have - *want_amount;
            if change > 0 {
                payments.push((
                    token_inputs[0].1.script.clone(),
                    canary_consensus::TOKEN_CARRIER_FEATHERS,
                    Some(canary_consensus::TokenHold {
                        id: *want_id,
                        amount: change,
                    }),
                ));
            }
            for (prev, spent, known) in token_inputs {
                inputs.push((prev, spent, Some(known)));
            }
        }
        // The swap input already contributes the offered CANARY, and token
        // inputs contribute their carriers. Gather only the CANARY still missing.
        let selected: Vec<_> = inputs
            .iter()
            .map(|(op, entry, _)| (op.clone(), entry.clone()))
            .collect();
        for (prev, spent, known) in self.fee_inputs_for(chain, &selected, &payments, skip)? {
            if inputs.iter().any(|(seen, _, _)| seen == &prev) {
                continue;
            }
            inputs.push((prev, spent, Some(known)));
        }
        self.finish_contract(chain, inputs, payments, SWAP_FILL, true)
    }

    /// Cancel a swap and return the offered asset to the maker.
    pub fn cancel_swap(
        &mut self,
        chain: &Chain,
        txid: Hash,
        vout: u32,
        skip: &HashSet<OutPoint>,
    ) -> Result<Tx, WalletError> {
        self.require_contracts(chain)?;
        let op = OutPoint { txid, vout };
        let entry = chain
            .utxo(&op)
            .cloned()
            .ok_or_else(|| WalletError::Message("unknown swap".into()))?;
        let Script::Swap {
            maker,
            offer_id,
            offer_amount,
            ..
        } = &entry.script
        else {
            return Err(WalletError::Message("not a swap".into()));
        };
        if self.known_for_party(maker).is_none() {
            return Err(WalletError::Message(
                "only the maker can cancel this swap".into(),
            ));
        }
        let dest = maker.payout_script();
        let _ = (offer_id, offer_amount);
        self.spend_locked(chain, op, entry, dest, SWAP_CANCEL, skip)
    }

    /// Add this wallet's contract signatures to a transaction built elsewhere.
    pub fn sign_contract(&mut self, chain: &Chain, raw_hex: &str) -> Result<Tx, WalletError> {
        self.require_contracts(chain)?;
        let bytes = hex::decode(raw_hex.trim()).map_err(|e| WalletError::Message(e.to_string()))?;
        let mut tx =
            Tx::decode(&bytes).map_err(|_| WalletError::Message("bad transaction".into()))?;
        for index in 0..tx.inputs.len() {
            let prev = tx.inputs[index].prev.clone();
            let empty = matches!(tx.inputs[index].witness, Witness::Empty);
            let entry = chain
                .utxo(&prev)
                .cloned()
                .ok_or_else(|| WalletError::Message("input is not unspent".into()))?;
            if canary_consensus::contract_script_ok(&entry.script) {
                continue;
            }
            if empty {
                if let Some(known) = self.known_for_script(&entry.script) {
                    let msg = sighash(&chain.genesis(), &tx, index, entry.value, &entry.script);
                    tx.inputs[index].witness = self.sign_plain(chain, &known, &msg)?;
                }
            }
        }
        self.attach_contract_auths(chain, &mut tx)?;
        Ok(tx)
    }

    fn require_contracts(&self, chain: &Chain) -> Result<(), WalletError> {
        if !chain.contracts_active() {
            return Err(WalletError::Message(
                "built-in contracts are not active on this network".into(),
            ));
        }
        Ok(())
    }

    fn fund_contract(
        &mut self,
        chain: &Chain,
        script: Script,
        amount: u64,
        token: Option<(Hash, u64)>,
        skip: &HashSet<OutPoint>,
    ) -> Result<Tx, WalletError> {
        let mut payments = Vec::new();
        let mut inputs = Vec::new();
        if let Some((id, units)) = token {
            if !chain.tokens_active() {
                return Err(WalletError::Message(
                    "CHIRPS20 is not active on this network".into(),
                ));
            }
            let (token_inputs, have) = self.gather_token(chain, &id, units, skip)?;
            if have < units {
                return Err(WalletError::Funds);
            }
            let change = have - units;
            let lock_value = amount.max(canary_consensus::TOKEN_CARRIER_FEATHERS);
            payments.push((
                script,
                lock_value,
                Some(canary_consensus::TokenHold { id, amount: units }),
            ));
            if change > 0 {
                payments.push((
                    token_inputs[0].1.script.clone(),
                    canary_consensus::TOKEN_CARRIER_FEATHERS,
                    Some(canary_consensus::TokenHold { id, amount: change }),
                ));
            }
            for (prev, entry, known) in token_inputs {
                inputs.push((prev, entry, Some(known)));
            }
            let selected: Vec<_> = inputs
                .iter()
                .map(|(op, entry, _)| (op.clone(), entry.clone()))
                .collect();
            for (prev, entry, known) in self.fee_inputs_for(chain, &selected, &payments, skip)? {
                if inputs.iter().any(|(seen, _, _)| seen == &prev) {
                    continue;
                }
                inputs.push((prev, entry, Some(known)));
            }
            return self.finish_contract(chain, inputs, payments, 0, false);
        }
        let gathered = self.gather(chain, None, amount.saturating_add(100_000), skip)?;
        for (prev, entry, known) in gathered {
            inputs.push((prev, entry, Some(known)));
        }
        payments.push((script, amount, None));
        self.finish_contract(chain, inputs, payments, 0, false)
    }

    fn spend_locked(
        &mut self,
        chain: &Chain,
        op: OutPoint,
        entry: UtxoEntry,
        dest: Script,
        action: u8,
        skip: &HashSet<OutPoint>,
    ) -> Result<Tx, WalletError> {
        let mut payments = vec![(dest, entry.value, entry.token.clone())];
        if entry.token.is_some() && entry.value < canary_consensus::TOKEN_CARRIER_FEATHERS {
            return Err(WalletError::Message("token carrier is missing".into()));
        }
        let mut inputs = vec![(op, entry.clone(), None)];
        let fee_inputs = self.gather(chain, None, 100_000, skip)?;
        for (prev, spent, known) in fee_inputs {
            inputs.push((prev, spent, Some(known)));
        }
        let needs_tokens = entry.token.is_some();
        let _ = &mut payments;
        self.finish_contract(chain, inputs, payments, action, needs_tokens)
    }

    fn finish_contract(
        &mut self,
        chain: &Chain,
        inputs: Vec<(OutPoint, UtxoEntry, Option<Known>)>,
        payments: Vec<(Script, u64, Option<canary_consensus::TokenHold>)>,
        action: u8,
        force_v2: bool,
    ) -> Result<Tx, WalletError> {
        if inputs.is_empty() {
            return Err(WalletError::Funds);
        }
        let version = if force_v2
            || payments.iter().any(|(_, _, hold)| hold.is_some())
            || inputs.iter().any(|(_, entry, _)| entry.token.is_some())
        {
            2
        } else {
            1
        };
        if version == 2 && !chain.tokens_active() {
            return Err(WalletError::Message(
                "CHIRPS20 is not active on this network".into(),
            ));
        }
        self.require_signer()?;
        let sum: u64 = inputs
            .iter()
            .try_fold(0u64, |acc, (_, entry, _)| acc.checked_add(entry.value))
            .ok_or(WalletError::Funds)?;
        let pay: u64 = payments
            .iter()
            .try_fold(0u64, |acc, (_, value, _)| acc.checked_add(*value))
            .ok_or(WalletError::Funds)?;
        let rate = chain.params().relay_fee_feathers_per_byte;
        let scheme = inputs
            .iter()
            .find_map(|(_, _, known)| known.as_ref().map(|known| known.scheme))
            .and_then(SchemeId::from_u8)
            .unwrap_or(SchemeId::Falcon512);
        let change_scheme = if scheme_needs_backup(chain, scheme) {
            chain.healthy_scheme()
        } else {
            scheme
        };
        let change_known = self.take_change(change_scheme)?;
        let change_script = script_of(&change_known);
        let mut fee = fee_feathers(1_200, rate).unwrap_or(1_200);
        for _ in 0..8 {
            if sum < pay.saturating_add(fee) {
                return Err(WalletError::Funds);
            }
            let change = sum - pay - fee;
            let mut outputs = Vec::new();
            let mut holds = Vec::new();
            for (script, value, hold) in &payments {
                outputs.push(TxOut {
                    value: *value,
                    script: script.clone(),
                });
                holds.push(hold.clone());
            }
            if change > 0 {
                outputs.push(TxOut {
                    value: change,
                    script: change_script.clone(),
                });
                holds.push(None);
            }
            let mut tx = Tx {
                version,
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
                output_tokens: if version == 2 { holds } else { Vec::new() },
                token_op: canary_consensus::TokenOp::Transfer,
            };
            for (index, (_, entry, known)) in inputs.iter().enumerate() {
                if canary_consensus::contract_script_ok(&entry.script) {
                    tx.inputs[index].witness = Witness::Contract {
                        action,
                        auths: Vec::new(),
                    };
                    continue;
                }
                if self.defer_sign {
                    continue;
                }
                let known = known
                    .as_ref()
                    .ok_or_else(|| WalletError::Message("missing key".into()))?;
                let msg = sighash(&chain.genesis(), &tx, index, entry.value, &entry.script);
                tx.inputs[index].witness = self.sign_plain(chain, known, &msg)?;
            }
            if !self.defer_sign {
                self.attach_contract_auths(chain, &mut tx)?;
            }
            let size = tx.encode().len();
            if size > MAX_TX_BYTES {
                return Err(too_large(inputs.len()));
            }
            let need = fee_feathers(size as u64, rate).unwrap_or(fee);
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

    fn attach_contract_auths(&mut self, chain: &Chain, tx: &mut Tx) -> Result<(), WalletError> {
        for index in 0..tx.inputs.len() {
            let entry = chain
                .utxo(&tx.inputs[index].prev)
                .cloned()
                .ok_or_else(|| WalletError::Message("input is not unspent".into()))?;
            if !canary_consensus::contract_script_ok(&entry.script) {
                continue;
            }
            let action = match &tx.inputs[index].witness {
                Witness::Contract { action, .. } => *action,
                Witness::Empty => default_action(&entry.script),
                _ => {
                    return Err(WalletError::Message(
                        "contract input needs a contract witness".into(),
                    ))
                }
            };
            if matches!(entry.script, Script::Swap { .. }) && action == SWAP_FILL {
                tx.inputs[index].witness = Witness::Contract {
                    action,
                    auths: Vec::new(),
                };
                continue;
            }
            let msg = sighash(&chain.genesis(), tx, index, entry.value, &entry.script);
            let mut auths = match &tx.inputs[index].witness {
                Witness::Contract { auths, .. } => auths.clone(),
                _ => Vec::new(),
            };
            for (role, party) in roles_for(&entry.script, action) {
                if auths.iter().any(|auth| auth.role == role) {
                    continue;
                }
                let Some(known) = self.known_for_party(&party) else {
                    continue;
                };
                auths.push(self.sign_party(chain, &known, &party, role, &msg)?);
            }
            auths.sort_by_key(|auth| auth.role);
            tx.inputs[index].witness = Witness::Contract { action, auths };
        }
        Ok(())
    }

    fn sign_plain(
        &mut self,
        chain: &Chain,
        known: &Known,
        msg: &Hash,
    ) -> Result<Witness, WalletError> {
        let scheme =
            SchemeId::from_u8(known.scheme).ok_or_else(|| WalletError::Message("scheme".into()))?;
        let emergency = chain.canary().disabled[scheme as u8 as usize]
            || chain.canary().tripped[scheme as u8 as usize];
        if emergency {
            if !backup_allowed(chain, scheme) {
                return Err(WalletError::NotRed);
            }
            let backup = self.keypair(SchemeId::SlhDsaShake128s, known.index, known.hd_chain)?;
            let sig = sign(SchemeId::SlhDsaShake128s, &backup.secret, &msg.0)
                .map_err(|e| WalletError::Message(e.to_string()))?;
            Ok(Witness::Emergency {
                public: backup.public.clone(),
                signature: sig,
            })
        } else {
            let key = self.keypair(scheme, known.index, known.hd_chain)?;
            let sig = sign(scheme, &key.secret, &msg.0)
                .map_err(|e| WalletError::Message(e.to_string()))?;
            Ok(Witness::Standard {
                scheme,
                public: key.public.clone(),
                signature: sig,
            })
        }
    }

    fn sign_party(
        &mut self,
        chain: &Chain,
        known: &Known,
        party: &Party,
        role: u8,
        msg: &Hash,
    ) -> Result<PartyAuth, WalletError> {
        match party {
            Party::Vault { .. } => {
                let key = self.keypair(SchemeId::SlhDsaShake128s, known.index, known.hd_chain)?;
                let sig = sign(SchemeId::SlhDsaShake128s, &key.secret, &msg.0)
                    .map_err(|e| WalletError::Message(e.to_string()))?;
                Ok(PartyAuth {
                    role,
                    emergency: false,
                    scheme: SchemeId::SlhDsaShake128s,
                    public: key.public.clone(),
                    signature: sig,
                })
            }
            Party::PayToKey { scheme, .. } => {
                let emergency = chain.canary().disabled[*scheme as u8 as usize]
                    || chain.canary().tripped[*scheme as u8 as usize];
                if emergency {
                    if !backup_allowed(chain, *scheme) {
                        return Err(WalletError::NotRed);
                    }
                    let backup =
                        self.keypair(SchemeId::SlhDsaShake128s, known.index, known.hd_chain)?;
                    let sig = sign(SchemeId::SlhDsaShake128s, &backup.secret, &msg.0)
                        .map_err(|e| WalletError::Message(e.to_string()))?;
                    Ok(PartyAuth {
                        role,
                        emergency: true,
                        scheme: SchemeId::SlhDsaShake128s,
                        public: backup.public.clone(),
                        signature: sig,
                    })
                } else {
                    let key = self.keypair(*scheme, known.index, known.hd_chain)?;
                    let sig = sign(*scheme, &key.secret, &msg.0)
                        .map_err(|e| WalletError::Message(e.to_string()))?;
                    Ok(PartyAuth {
                        role,
                        emergency: false,
                        scheme: *scheme,
                        public: key.public.clone(),
                        signature: sig,
                    })
                }
            }
        }
    }

    fn known_for_script(&self, script: &Script) -> Option<Known> {
        self.meta
            .known
            .iter()
            .find(|known| script_of(known) == *script)
            .cloned()
    }

    fn known_for_party(&self, party: &Party) -> Option<Known> {
        self.known_for_script(&party.payout_script())
    }
}

/// One open contract, as the wallet and RPC show it.
#[derive(Clone, Debug)]
pub struct ContractView {
    pub txid: String,
    pub vout: u32,
    pub kind: String,
    pub height: u64,
    pub feathers: u64,
    pub detail: String,
    pub role: String,
}

impl ContractView {
    fn from_utxo(chain: &Chain, op: &OutPoint, entry: &UtxoEntry, owned: &HashSet<Script>) -> Self {
        let kind = match &entry.script {
            Script::Escrow { .. } => "escrow",
            Script::Multi { .. } => "multisig",
            Script::Swap { .. } => "swap",
            _ => "contract",
        };
        let role = contract_parties(&entry.script)
            .iter()
            .enumerate()
            .filter(|(_, party)| owned.contains(&party.payout_script()))
            .map(|(index, _)| match &entry.script {
                Script::Escrow { .. } => ["buyer", "seller", "arbiter"][index].to_string(),
                Script::Multi { .. } => format!("signer{}", index),
                Script::Swap { .. } => "maker".into(),
                _ => "party".into(),
            })
            .collect::<Vec<_>>()
            .join(",");
        let detail = match &entry.script {
            Script::Escrow {
                timeout_height,
                claim_height,
                ..
            } => format!("timeout {timeout_height} · claim {claim_height}"),
            Script::Multi { threshold, signers } => {
                format!("{threshold} of {}", signers.len())
            }
            Script::Swap {
                expiry_height,
                want_amount,
                offer_amount,
                ..
            } => format!("offer {offer_amount} for {want_amount} · expiry {expiry_height}"),
            _ => String::new(),
        };
        let _ = chain;
        Self {
            txid: hex::encode(op.txid.0),
            vout: op.vout,
            kind: kind.into(),
            height: entry.height,
            feathers: entry.value,
            detail,
            role,
        }
    }
}

fn party_from_address(address: &str) -> Result<Party, WalletError> {
    Party::from_script(&script_from_address(address)?)
        .ok_or_else(|| WalletError::Message("party must be a wallet address".into()))
}

fn contract_parties(script: &Script) -> Vec<Party> {
    match script {
        Script::Escrow {
            buyer,
            seller,
            arbiter,
            ..
        } => vec![buyer.clone(), seller.clone(), arbiter.clone()],
        Script::Multi { signers, .. } => signers.clone(),
        Script::Swap { maker, .. } => vec![maker.clone()],
        _ => Vec::new(),
    }
}

fn roles_for(script: &Script, action: u8) -> Vec<(u8, Party)> {
    match script {
        Script::Escrow {
            buyer,
            seller,
            arbiter,
            ..
        } => match action {
            ESCROW_RELEASE => vec![
                (1, buyer.clone()),
                (2, seller.clone()),
                (3, arbiter.clone()),
            ],
            ESCROW_REFUND => vec![
                (1, buyer.clone()),
                (2, seller.clone()),
                (3, arbiter.clone()),
            ],
            ESCROW_CLAIM => vec![(2, seller.clone())],
            _ => Vec::new(),
        },
        Script::Multi { signers, .. } => signers
            .iter()
            .enumerate()
            .map(|(index, party)| (index as u8, party.clone()))
            .collect(),
        Script::Swap { maker, .. } if action == SWAP_CANCEL => vec![(1, maker.clone())],
        _ => Vec::new(),
    }
}

fn default_action(script: &Script) -> u8 {
    match script {
        Script::Escrow { .. } => ESCROW_REFUND,
        Script::Multi { .. } => MULTI_SPEND,
        Script::Swap { .. } => SWAP_CANCEL,
        _ => 0,
    }
}

fn display_kind(known: &Known) -> String {
    match known.kind.as_str() {
        "receive" => "Receive".into(),
        "change" => "Change".into(),
        "imported" => "Imported".into(),
        _ => "Legacy".into(),
    }
}

/// Key for the sealed imported-key list: a hash of the wallet's seed.
fn imported_secret(master: &[u8; 64]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(Hash::sha3(IMPORTED_KEYS_DOMAIN, &[master]).0)
}

fn key_checksum(hrp: &str, body: &[u8]) -> [u8; 4] {
    let h = Hash::sha3(KEY_DOMAIN, &[hrp.as_bytes(), body]).0;
    [h[0], h[1], h[2], h[3]]
}

/// `<hrp>-key-<hex>`: version, scheme id, primary seed, backup seed, then a
/// 4-byte checksum over the network prefix and those bytes. Same text as the
/// web wallet's key export.
pub fn key_text(
    hrp: &str,
    scheme: SchemeId,
    primary: &[u8; 32],
    backup: &[u8; 32],
) -> Zeroizing<String> {
    let mut body = Zeroizing::new(Vec::with_capacity(70));
    body.push(KEY_VERSION);
    body.push(scheme as u8);
    body.extend_from_slice(primary);
    body.extend_from_slice(backup);
    let sum = key_checksum(hrp, &body);
    body.extend_from_slice(&sum);
    Zeroizing::new(format!("{hrp}-key-{}", hex::encode(&body[..])))
}

/// Read a key written by [`key_text`]. Spaces and line breaks are ignored,
/// so a key copied across lines still reads. Returns the scheme and the
/// primary and backup key seeds.
#[allow(clippy::type_complexity)]
pub fn parse_key(
    hrp: &str,
    text: &str,
) -> Result<(SchemeId, Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), WalletError> {
    let bad = |text: &str| WalletError::Message(text.to_string());
    let clean: Zeroizing<String> = Zeroizing::new(
        text.chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_lowercase(),
    );
    let Some(at) = clean.find("-key-") else {
        return Err(if decode_address(&clean).is_ok() {
            bad("that is an address, not a private key")
        } else {
            WalletError::Message(format!("a private key starts with {hrp}-key-"))
        });
    };
    let net = &clean[..at];
    if net != hrp {
        return Err(WalletError::Message(format!(
            "this key is for another network ({net}); this wallet uses {hrp}"
        )));
    }
    let body = Zeroizing::new(
        hex::decode(&clean[at + 5..]).map_err(|_| bad("this key has a typo (it is not hex)"))?,
    );
    if body.len() != 70 {
        return Err(bad("this key is too short or too long; copy all of it"));
    }
    if body[66..] != key_checksum(hrp, &body[..66]) {
        return Err(bad("this key has a typo (its checksum does not match)"));
    }
    if body[0] != KEY_VERSION {
        return Err(WalletError::Message(format!(
            "this key uses format {}; this wallet reads format {KEY_VERSION}",
            body[0]
        )));
    }
    let scheme = SchemeId::from_u8(body[1])
        .ok_or_else(|| bad("this key names an unknown signature scheme"))?;
    let mut primary = Zeroizing::new([0u8; 32]);
    let mut backup = Zeroizing::new([0u8; 32]);
    primary.copy_from_slice(&body[2..34]);
    backup.copy_from_slice(&body[34..66]);
    // An SLH-DSA address signs with its backup key, so both seeds are one key.
    if scheme == SchemeId::SlhDsaShake128s && primary[..] != backup[..] {
        return Err(bad("this key is damaged (its two SLH-DSA seeds differ)"));
    }
    Ok((scheme, primary, backup))
}

fn seed_tag(master: &[u8]) -> String {
    hex::encode(Hash::sha3(b"canary-seed-tag-v1", &[master]).0)
}

fn scheme_needs_backup(chain: &Chain, scheme: SchemeId) -> bool {
    chain.canary().disabled[scheme as u8 as usize] || chain.canary().tripped[scheme as u8 as usize]
}

/// Coins a migrate sweep left on a tripped or disabled scheme.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrateLeft {
    pub scheme: SchemeId,
    pub feathers: u64,
    pub reason: &'static str,
}

/// Destination scheme for a migrate. An early move goes to the next scheme
/// that is not tripped or disabled. A sweep of a tripped or disabled source
/// goes to the healthy scheme, or to the next scheme when the healthy scheme
/// is the source itself.
fn migrate_dest(chain: &Chain, source: SchemeId, early: bool) -> Result<SchemeId, WalletError> {
    if early {
        let mut candidate = source.next();
        while let Some(scheme) = candidate {
            if !scheme_needs_backup(chain, scheme) {
                return Ok(scheme);
            }
            candidate = scheme.next();
        }
        return Err(WalletError::Message("no further scheme".into()));
    }
    let healthy = chain.healthy_scheme();
    if healthy != source {
        return Ok(healthy);
    }
    source
        .next()
        .ok_or_else(|| WalletError::Message("no further scheme".into()))
}

fn backup_allowed(chain: &Chain, scheme: SchemeId) -> bool {
    canary_consensus::emergency_spend_allowed(
        &chain.canary(),
        chain.params(),
        scheme,
        chain.ladder_active(),
    )
}

/// Schemes that actually appear in `seen`. A gap scan does not derive a scheme
/// the chain never paid, which keeps restore from spending minutes on SLH keys.
fn schemes_present(seen: &HashSet<Script>) -> Vec<SchemeId> {
    SchemeId::all()
        .into_iter()
        .filter(|scheme| {
            seen.iter().any(|script| {
                matches!(script, Script::PayToKey { scheme: found, .. } if found == scheme)
            })
        })
        .collect()
}

fn script_of(known: &Known) -> Script {
    let scheme = SchemeId::from_u8(known.scheme).unwrap_or(SchemeId::Falcon512);
    Script::PayToKey {
        scheme,
        pk_hash: canary_primitives::Hash(known.pk_hash),
        backup_hash: canary_primitives::Hash(known.backup_hash),
    }
}

/// Write `bytes` to `path` by creating a sibling temp file, syncing it, and
/// renaming it over the destination. On Unix the file mode is 0600.
fn write_wallet_file(path: &Path, bytes: &[u8]) -> Result<(), WalletError> {
    let tmp = path.with_extension("json.tmp");
    let write = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .map_err(|e| WalletError::Message(e.to_string()))?;
        file.write_all(bytes)
            .map_err(|e| WalletError::Message(e.to_string()))?;
        file.sync_all()
            .map_err(|e| WalletError::Message(e.to_string()))?;
        Ok(())
    })();
    if let Err(err) = write {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        WalletError::Message(e.to_string())
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| WalletError::Message(e.to_string()))?;
        if let Some(parent) = path.parent() {
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }
    Ok(())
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

/// A transaction over `MAX_TX_BYTES` cannot be decoded by any node, so the
/// wallet refuses to build one instead of handing the node a spend that can
/// never confirm.
fn too_large(inputs: usize) -> WalletError {
    WalletError::Message(format!(
        "this send needs {inputs} inputs, more than fit in one transaction \
         ({MAX_TX_BYTES} bytes); send a smaller amount, then the rest"
    ))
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

/// Version byte at the start of a [`Wallet::sign_message`] signature.
pub const MESSAGE_SIG_VERSION: u8 = 1;

/// What a signed message commits to. The domain is used nowhere else and the
/// length comes first, so it can equal neither a transaction sighash nor the
/// digest of another message.
pub fn message_digest(message: &[u8]) -> Hash {
    Hash::sha3(
        b"canary-message-v1",
        &[&(message.len() as u64).to_le_bytes(), message],
    )
}

/// Checks a [`Wallet::sign_message`] signature against a standard address.
/// `Ok(false)` when it is well formed but signed by another key or over
/// another message; `Err` when the address or the signature cannot be read.
pub fn verify_message(
    address: &str,
    signature: &[u8],
    message: &[u8],
) -> Result<bool, WalletError> {
    let Script::PayToKey {
        scheme,
        pk_hash: expected,
        ..
    } = script_from_address(address.trim())?
    else {
        return Err(WalletError::Message(
            "only standard addresses sign messages".into(),
        ));
    };
    let malformed = || WalletError::Message("malformed signature".into());
    if signature.len() < 4 || signature[0] != MESSAGE_SIG_VERSION {
        return Err(malformed());
    }
    let signed_with = SchemeId::from_u8(signature[1]).ok_or_else(malformed)?;
    let len = u16::from_le_bytes([signature[2], signature[3]]) as usize;
    let public = signature.get(4..4 + len).ok_or_else(malformed)?;
    let body = &signature[4 + len..];
    if signed_with != scheme || pk_hash(scheme, public) != expected {
        return Ok(false);
    }
    Ok(verify(scheme, public, &message_digest(message).0, body).is_ok())
}

/// One CANARY in feathers. Re-exported so callers do not hard-code the ticker unit.
pub fn one_canary() -> u64 {
    FEATHERS_PER_CANARY
}

/// One output of a payment built by [`Wallet::build_payment`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayTo {
    pub script: Script,
    pub value: u64,
    /// Pay an equal share of the fee out of this output (`subtractfeefrom`).
    pub subtract_fee: bool,
}

/// An input the caller fixed, with the output it spends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChosenInput {
    pub prev: OutPoint,
    pub script: Script,
    pub value: u64,
    pub sequence: u32,
}

/// How [`Wallet::build_payment`] picks coins, change and fee.
#[derive(Clone, Debug, Default)]
pub struct BuildOptions {
    /// Coins coin selection must leave alone: spent by the mempool, or locked.
    pub skip: HashSet<OutPoint>,
    /// Scheme of the coins to add. `None` picks as `sendtoaddress` does.
    pub scheme: Option<SchemeId>,
    /// Confirmations an added coin needs. 0 and 1 both mean confirmed, since
    /// the wallet does not spend mempool outputs.
    pub min_conf: u64,
    /// Inputs fixed by the caller, spent whether or not they are needed.
    pub inputs: Vec<ChosenInput>,
    /// Add wallet coins when the fixed inputs do not cover the payment.
    pub add_inputs: bool,
    /// Where change goes. `None` takes a fresh address on the change chain.
    pub change: Option<Script>,
    /// Index of the change output. `None` puts it last.
    pub change_position: Option<usize>,
    /// Feathers per byte. Never below the network's relay fee.
    pub fee_rate: Option<u64>,
    /// Absolute lock height of the transaction.
    pub lock_time: u32,
}

/// A payment from [`Wallet::build_payment`].
#[derive(Clone, Debug)]
pub struct Built {
    pub tx: Tx,
    /// Feathers the transaction pays as fee.
    pub fee: u64,
    /// Index of the change output, if there is one.
    pub change_position: Option<usize>,
}

impl Wallet {
    /// True when `script` is one of this wallet's addresses.
    pub fn owns_script(&self, script: &Script) -> bool {
        self.known_for(script).is_some()
    }

    fn known_for(&self, script: &Script) -> Option<&Known> {
        self.meta
            .known
            .iter()
            .find(|known| &script_of(known) == script)
    }

    /// Bytes one input adds once signed: outpoint, sequence and the largest
    /// witness of its scheme (the SLH-DSA backup witness when the scheme is
    /// disabled and only the backup key spends).
    fn input_bytes(chain: &Chain, script: &Script) -> Result<u64, WalletError> {
        let Script::PayToKey { scheme, .. } = script else {
            return Err(WalletError::Message(
                "only standard (pay-to-key) inputs can be added or signed".into(),
            ));
        };
        let scheme = if chain.canary().disabled[*scheme as u8 as usize] {
            SchemeId::SlhDsaShake128s
        } else {
            *scheme
        };
        Ok(48 + public_len(scheme) as u64 + max_sig_len(scheme) as u64)
    }

    /// Builds a payment to several outputs: the fixed inputs, plus wallet
    /// coins of one scheme (largest first) when `add_inputs` is set, and change
    /// when anything is left. The fee is `fee_rate` times the size with the
    /// largest signatures, so the signed transaction never pays less than the
    /// relay rate. With `sign`, every input must be the wallet's and the
    /// transaction comes back signed; without it the witnesses are left empty
    /// (`fundrawtransaction`). A fresh change address is only kept when the
    /// payment uses it.
    pub fn build_payment(
        &mut self,
        chain: &Chain,
        outputs: &[PayTo],
        opts: &BuildOptions,
        sign: bool,
    ) -> Result<Built, WalletError> {
        if outputs.is_empty() {
            return Err(WalletError::Message("no outputs".into()));
        }
        if outputs.iter().any(|o| o.value == 0) {
            return Err(WalletError::Message(
                "an output amount must be more than zero".into(),
            ));
        }
        let send_total = outputs
            .iter()
            .try_fold(0u64, |sum, o| sum.checked_add(o.value))
            .ok_or_else(|| WalletError::Message("amounts overflow".into()))?;
        let subtract: Vec<usize> = (0..outputs.len())
            .filter(|&i| outputs[i].subtract_fee)
            .collect();
        let relay = chain.params().relay_fee_feathers_per_byte;
        let rate = opts.fee_rate.unwrap_or(relay).max(relay);
        let mut seen = HashSet::new();
        for input in &opts.inputs {
            if !seen.insert(input.prev.clone()) {
                return Err(WalletError::Message("an input is listed twice".into()));
            }
        }

        // Fixed inputs first; with `sign` they must all be the wallet's.
        let mut inputs: Vec<(ChosenInput, u64)> = Vec::new();
        for input in &opts.inputs {
            if sign && self.known_for(&input.script).is_none() {
                return Err(WalletError::Message(format!(
                    "input {}:{} is not this wallet's",
                    hex::encode(input.prev.txid.0),
                    input.prev.vout
                )));
            }
            inputs.push((input.clone(), Self::input_bytes(chain, &input.script)?));
        }
        let mut sum_in = inputs
            .iter()
            .try_fold(0u64, |sum, (i, _)| sum.checked_add(i.value))
            .ok_or_else(|| WalletError::Message("input amounts overflow".into()))?;

        // Scheme of the added coins and of the change address: the caller's,
        // else that of the first fixed wallet input, else sendtoaddress's pick.
        let wallet_scheme = opts.inputs.iter().find_map(|i| match &i.script {
            Script::PayToKey { scheme, .. } if self.known_for(&i.script).is_some() => Some(*scheme),
            _ => None,
        });
        let only = match (opts.scheme, wallet_scheme) {
            (Some(scheme), _) => Some(scheme),
            (None, Some(scheme)) => Some(scheme),
            (None, None) if opts.add_inputs => self.spend_scheme(
                chain,
                send_total.saturating_sub(sum_in).max(1),
                &opts.skip,
                None,
            )?,
            (None, None) => None,
        };
        let mut candidates: Vec<(OutPoint, UtxoEntry, Known)> = Vec::new();
        if opts.add_inputs {
            let tip = chain.height();
            for known in &self.meta.known {
                if only.is_some_and(|scheme| known.scheme != scheme as u8) {
                    continue;
                }
                for (op, entry) in chain.unspent(&script_of(known)) {
                    if opts.skip.contains(&op) || seen.contains(&op) {
                        continue;
                    }
                    if entry.coinbase
                        && chain.height() - entry.height < chain.params().coinbase_maturity
                    {
                        continue;
                    }
                    if tip.saturating_sub(entry.height) + 1 < opts.min_conf.max(1) {
                        continue;
                    }
                    candidates.push((op, entry, known.clone()));
                }
            }
            // Largest first: fewer inputs, a smaller transaction and fee.
            candidates.sort_by(|a, b| {
                b.1.value
                    .cmp(&a.1.value)
                    .then(a.0.txid.cmp(&b.0.txid))
                    .then(a.0.vout.cmp(&b.0.vout))
            });
        }
        let size_of = |inputs: &[(ChosenInput, u64)], outs: usize| -> u64 {
            96 + inputs.iter().map(|(_, bytes)| *bytes).sum::<u64>() + outs as u64 * 80
        };
        let fee_at = |bytes: u64| {
            fee_feathers(bytes, rate).ok_or_else(|| WalletError::Message("fee".into()))
        };
        let mut next = candidates.into_iter();
        loop {
            let fee = fee_at(size_of(&inputs, outputs.len() + 1))?;
            let need = if subtract.is_empty() {
                send_total.saturating_add(fee)
            } else {
                send_total
            };
            if sum_in >= need {
                break;
            }
            if !opts.add_inputs {
                return Err(WalletError::Funds);
            }
            let Some((op, entry, _known)) = next.next() else {
                return Err(WalletError::Funds);
            };
            sum_in = sum_in.saturating_add(entry.value);
            let bytes = Self::input_bytes(chain, &entry.script)?;
            inputs.push((
                ChosenInput {
                    prev: op,
                    script: entry.script.clone(),
                    value: entry.value,
                    sequence: 0,
                },
                bytes,
            ));
            if size_of(&inputs, outputs.len() + 1) > MAX_TX_BYTES as u64 {
                return Err(too_large(inputs.len()));
            }
        }
        if inputs.is_empty() {
            return Err(WalletError::Funds);
        }

        // Change, if anything is left after the outputs and the fee.
        let with_change_fee = fee_at(size_of(&inputs, outputs.len() + 1))?;
        let (fee, change) = if subtract.is_empty() {
            let left = sum_in - send_total - with_change_fee;
            if left > 0 {
                (with_change_fee, left)
            } else {
                (sum_in - send_total, 0)
            }
        } else {
            let left = sum_in - send_total;
            let fee = if left > 0 {
                with_change_fee
            } else {
                fee_at(size_of(&inputs, outputs.len()))?
            };
            (fee, left)
        };
        let mut paid: Vec<TxOut> = outputs
            .iter()
            .map(|o| TxOut {
                value: o.value,
                script: o.script.clone(),
            })
            .collect();
        if !subtract.is_empty() {
            let share = fee / subtract.len() as u64;
            let mut rest = fee % subtract.len() as u64;
            for &i in &subtract {
                let take = share + std::mem::take(&mut rest);
                paid[i].value = paid[i]
                    .value
                    .checked_sub(take)
                    .filter(|v| *v > 0)
                    .ok_or_else(|| {
                        WalletError::Message(format!(
                            "the fee share is larger than output {i}; send more or pay the fee from other outputs"
                        ))
                    })?;
            }
        }
        let change_scheme = only
            .or(wallet_scheme)
            .or_else(|| {
                inputs.iter().find_map(|(i, _)| match &i.script {
                    Script::PayToKey { scheme, .. } => Some(*scheme),
                    _ => None,
                })
            })
            .unwrap_or(SchemeId::Falcon512);
        let mut change_known = None;
        let mut change_position = None;
        if change > 0 {
            let script = match &opts.change {
                Some(script) => script.clone(),
                None => {
                    let known =
                        self.known_hd(change_scheme, HD_CHANGE, self.meta.next_change, "change")?;
                    let script = script_of(&known);
                    change_known = Some(known);
                    script
                }
            };
            let at = opts.change_position.unwrap_or(paid.len());
            if at > paid.len() {
                return Err(WalletError::Message("changePosition out of bounds".into()));
            }
            paid.insert(
                at,
                TxOut {
                    value: change,
                    script,
                },
            );
            change_position = Some(at);
        }
        let mut tx = Tx {
            version: 1,
            inputs: inputs
                .iter()
                .map(|(i, _)| TxIn {
                    prev: i.prev.clone(),
                    sequence: i.sequence,
                    witness: Witness::Empty,
                })
                .collect(),
            outputs: paid,
            lock_time: opts.lock_time,
            extra: 0,
            output_tokens: Vec::new(),
            token_op: canary_consensus::TokenOp::Transfer,
        };
        if sign {
            let prevouts: Vec<Option<(Script, u64)>> = inputs
                .iter()
                .map(|(i, _)| Some((i.script.clone(), i.value)))
                .collect();
            let errors = self.sign_inputs(chain, &mut tx, &prevouts)?;
            if let Some((index, err)) = errors.into_iter().next() {
                return Err(WalletError::Message(format!("input {index}: {err}")));
            }
            let size = tx.encode().len();
            if size > MAX_TX_BYTES {
                return Err(too_large(inputs.len()));
            }
            // The estimate used the largest signatures, so this holds; checked
            // so a wrong estimate can never hand the node a low-fee spend.
            if fee < fee_at(size as u64)? {
                return Err(WalletError::Message("fee did not settle".into()));
            }
        }
        if let Some(known) = change_known {
            self.meta.next_change = self.meta.next_change.saturating_add(1);
            self.meta.known.push(known);
        }
        Ok(Built {
            tx,
            fee,
            change_position,
        })
    }

    /// Signs every input of `tx` that spends one of this wallet's addresses.
    /// `prevouts[i]` is the output input `i` spends, `None` when it is not
    /// known. Inputs of other keys keep their witness. Returns the inputs that
    /// could not be signed, with the reason; signs with the SLH-DSA backup key
    /// where the input's scheme is disabled.
    pub fn sign_inputs(
        &mut self,
        chain: &Chain,
        tx: &mut Tx,
        prevouts: &[Option<(Script, u64)>],
    ) -> Result<Vec<(usize, String)>, WalletError> {
        if !self.is_unlocked() {
            return Err(WalletError::Locked);
        }
        let mut errors = Vec::new();
        for index in 0..tx.inputs.len() {
            let Some((script, value)) = prevouts.get(index).cloned().flatten() else {
                errors.push((index, "Input not found or already spent".to_string()));
                continue;
            };
            let Some(known) = self.known_for(&script).cloned() else {
                if matches!(tx.inputs[index].witness, Witness::Empty) {
                    errors.push((
                        index,
                        "Unable to sign input: not a key of this wallet".to_string(),
                    ));
                }
                continue;
            };
            let scheme = SchemeId::from_u8(known.scheme)
                .ok_or_else(|| WalletError::Message("scheme".into()))?;
            let msg = sighash(&chain.genesis(), tx, index, value, &script);
            if chain.canary().disabled[scheme as u8 as usize] {
                let backup =
                    self.keypair(SchemeId::SlhDsaShake128s, known.index, known.hd_chain)?;
                let sig = sign(SchemeId::SlhDsaShake128s, &backup.secret, &msg.0)
                    .map_err(|e| WalletError::Message(e.to_string()))?;
                tx.inputs[index].witness = Witness::Emergency {
                    public: backup.public.clone(),
                    signature: sig,
                };
            } else {
                let key = self.keypair(scheme, known.index, known.hd_chain)?;
                let sig = sign(scheme, &key.secret, &msg.0)
                    .map_err(|e| WalletError::Message(e.to_string()))?;
                tx.inputs[index].witness = Witness::Standard {
                    scheme,
                    public: key.public.clone(),
                    signature: sig,
                };
            }
        }
        Ok(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ART: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

    #[test]
    fn exported_keys_match_the_web_wallet() {
        // Produced by the web wallet's `export_key` for the same words.
        let mut wallet = Wallet::restore(ART, "pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp("dcanary");
        let receive = wallet.new_address(SchemeId::Falcon512).unwrap();
        let change = wallet
            .known_hd(SchemeId::MlDsa65, HD_CHANGE, 1, "change")
            .unwrap();
        let slh = wallet
            .known_hd(SchemeId::SlhDsaShake128s, HD_RECEIVE, 2, "receive")
            .unwrap();
        let legacy = wallet.known_legacy(SchemeId::Falcon512, 0).unwrap();
        let (change, slh, legacy) = (change.address.clone(), slh.address.clone(), {
            let address = legacy.address.clone();
            wallet.meta.known.extend([change, slh, legacy]);
            address
        });
        let cases = [
            (
                receive,
                "dcanary1qqqym3jyy73ntdrc2mlsftej67gsfj5fdwxfnurxn4u9xmvtveafp3jf2dj4d34ytvqjd3rgyrqaq3dlkjn0nndzacayh0ven82j05s62uf58cl4",
                "dcanary-key-01004d831b134c7e340cb39665b315a3c799e9e4b1986a7109a942838200365df545691eaca4538c01306fd19a04913d5bef234ee4717cef2837a3e2abaf5ee16c424e5ad8a8",
            ),
            (
                change,
                "dcanary1qqq6lfc5deq30zs8hxtdmpyr6nh65wrccppssfmwfamn73uw6x4at6uuthm6rxmav0ureddra8wvawxpl5trnzwacmtvx039z0732z63ysl2nwkv",
                "dcanary-key-01017bd300fec53f351445d7a796fe5d8c00dccf76504662932049a71bf648273a0d50499ce13d4ac65d78c92f1896a4890d03acaac86d28b194503b3ea16108b5175467520e",
            ),
            (
                slh,
                "dcanary1qqpkfl8w8gvceyvmt7t3w4r3jl5st2xfxd78c0504xfmuvmhrnq9yc6s7erwvxy9mq0s6ysfguvnvlnuuhs96kc62a4r799lvr2tu6xdcv9kyh2n",
                "dcanary-key-01036a2d837beb7bd409deed60568f6e8feea15c59519f8067340996dbf07e8f5a736a2d837beb7bd409deed60568f6e8feea15c59519f8067340996dbf07e8f5a7396ded1fc",
            ),
            (
                legacy,
                "dcanary1qqqtkj6zf8ey4eqy59d4nxk9uhv3jf5znjns93dvpjz92sxqpkr4t0q5gktwg5gtr85mu8qvx2tz80wjrkmnaux4nj9pysfxt36t3sqtlgj3yydn",
                "dcanary-key-01003e98e4d48a866f32e2ee2a7a7e6180fad07f6a7a0a800db79e91dca3e54650f9a7594a4951709028aade3182bd4f54bcaf220c0b825585ebb61e13c38ce4eed34da72af6",
            ),
        ];
        for (address, expected_address, expected_key) in cases {
            assert_eq!(address, expected_address);
            assert_eq!(wallet.export_key(&address).unwrap().as_str(), expected_key);
        }
    }

    #[test]
    fn an_imported_key_survives_save_and_unlock_and_spends() {
        use canary_consensus::{Chain, NetworkParams};

        let params = NetworkParams::devnet();
        let mut chain = Chain::open(params.clone());
        let (mut alice, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        alice.set_hrp(params.hrp);
        let shared = alice.new_address(SchemeId::Falcon512).unwrap();
        let key = alice.export_key(&shared).unwrap();
        let script = script_from_address(&shared).unwrap();
        for extra in 1..3 {
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain.mine(script.clone(), extra, time, vec![], 48).unwrap();
            chain.consider(block.clone(), block.header.time).unwrap();
        }

        let (mut bob, _) = Wallet::create("bob-pw", KdfParams::fast_for_tests()).unwrap();
        bob.set_hrp(params.hrp);
        let own = bob.new_address(SchemeId::Falcon512).unwrap();
        // a key copied across lines, in capitals, still reads
        let messy = format!("  {}\n{}  ", key[..40].to_uppercase(), &key[40..]);
        let (address, added) = bob.import_key(&messy, "from alice").unwrap();
        assert_eq!(address, shared);
        assert!(added);
        assert_eq!(bob.balance(&chain), alice.balance(&chain));
        let record = bob
            .address_records()
            .into_iter()
            .find(|row| row.address == shared)
            .unwrap();
        assert_eq!(record.kind, "Imported");
        assert_eq!(record.label, "from alice");
        assert_eq!(bob.export_key(&shared).unwrap().as_str(), key.as_str());
        // importing it again adds nothing
        assert_eq!(bob.import_key(&key, "").unwrap(), (shared.clone(), false));
        assert_eq!(bob.address_records().len(), 2);

        let dir = std::env::temp_dir().join(format!("canary-import-{}", std::process::id()));
        let path = dir.join("wallet.json");
        bob.save(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("imported_keys"));
        assert!(!text.contains(&key[12..]), "the key is stored encrypted");
        let mut bob = Wallet::load(&path).unwrap();
        assert_eq!(
            bob.export_key(&shared).unwrap_err().to_string(),
            "wallet is locked"
        );
        assert!(matches!(bob.import_key(&key, ""), Err(WalletError::Locked)));
        bob.unlock("bob-pw").unwrap();
        assert_eq!(bob.export_key(&shared).unwrap().as_str(), key.as_str());
        let _ = std::fs::remove_dir_all(&dir);

        // the imported key signs a message and a payment the chain accepts
        let signature = bob.sign_message(&shared, b"mine now").unwrap();
        assert!(verify_message(&shared, &signature, b"mine now").unwrap());
        let tx = bob.send(&chain, &own, 1_000_000).unwrap();
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain
            .mine(script_from_address(&own).unwrap(), 9, time, vec![tx], 48)
            .unwrap();
        chain.consider(block.clone(), block.header.time).unwrap();
        assert_eq!(chain.height(), 3);
        assert!(bob.address_balance(&chain, &own).unwrap().0 >= 1_000_000);

        // the recovery words alone do not bring the imported key back
        let saved_without = {
            let (mut fresh, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
            fresh.set_hrp(params.hrp);
            fresh.new_address(SchemeId::Falcon512).unwrap();
            let dir = std::env::temp_dir().join(format!("canary-noimport-{}", std::process::id()));
            let path = dir.join("wallet.json");
            fresh.save(&path).unwrap();
            let text = std::fs::read_to_string(&path).unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            text
        };
        assert!(
            !saved_without.contains("imported_keys"),
            "a wallet that never imports writes the same file as before"
        );
    }

    #[test]
    fn bad_keys_are_refused_with_a_reason() {
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp("dcanary");
        let address = wallet.new_address(SchemeId::Falcon512).unwrap();
        let key = wallet.export_key(&address).unwrap().to_string();
        let refuse = |text: &str| parse_key("dcanary", text).unwrap_err().to_string();
        assert!(refuse(&address).contains("address, not a private key"));
        assert!(refuse("hello").contains("starts with dcanary-key-"));
        assert!(parse_key("canary", &key)
            .unwrap_err()
            .to_string()
            .contains("another network (dcanary)"));
        let mut typo = key.clone();
        let last = typo.pop().unwrap();
        typo.push(if last == '0' { '1' } else { '0' });
        assert!(refuse(&typo).contains("checksum"));
        assert!(refuse(&key[..key.len() - 2]).contains("too short"));
        assert!(refuse(&format!("{}zz", &key[..key.len() - 2])).contains("not hex"));
        // a key on another network cannot be imported here
        let mut main = Wallet::restore(ART, "pw", KdfParams::fast_for_tests()).unwrap();
        main.set_hrp("canary");
        assert!(main.import_key(&key, "").is_err());
        assert_eq!(main.known_len(), 0);
    }

    #[test]
    fn signed_messages_verify_only_for_their_address_and_text() {
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        let first = wallet.new_address(SchemeId::Falcon512).unwrap();
        let second = wallet.new_address(SchemeId::Falcon512).unwrap();
        let signature = wallet.sign_message(&first, b"hello canary").unwrap();
        assert_eq!(signature[0], MESSAGE_SIG_VERSION);
        assert_eq!(signature[1], SchemeId::Falcon512 as u8);
        assert!(verify_message(&first, &signature, b"hello canary").unwrap());
        assert!(!verify_message(&first, &signature, b"hello canary!").unwrap());
        assert!(!verify_message(&second, &signature, b"hello canary").unwrap());
        let mut flipped = signature.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        assert!(!verify_message(&first, &flipped, b"hello canary").unwrap());
        assert!(verify_message(&first, &signature[..3], b"hello canary").is_err());
        let mut wrong_version = signature.clone();
        wrong_version[0] = 9;
        assert!(verify_message(&first, &wrong_version, b"hello canary").is_err());
        let mut long_key = signature.clone();
        long_key[2] = 0xff;
        long_key[3] = 0xff;
        assert!(verify_message(&first, &long_key, b"hello canary").is_err());
        assert!(verify_message("not an address", &signature, b"hello canary").is_err());
        // The digest never equals a sighash: a different domain, length first.
        assert_ne!(message_digest(b""), message_digest(&[0u8; 8]));
        let mut other = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap().0;
        assert!(
            other.sign_message(&first, b"x").is_err(),
            "not this wallet's address"
        );
        wallet.lock();
        assert!(matches!(
            wallet.sign_message(&first, b"x"),
            Err(WalletError::Locked)
        ));
    }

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
        assert_eq!(wallet.last_address().as_deref(), Some(receive.as_str()));
        let change = wallet
            .address_records()
            .into_iter()
            .find(|row| row.kind == "Change")
            .expect("change address")
            .address;
        assert_ne!(change, receive);
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain.mine(script, 3, time, vec![tx], 48).unwrap();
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

    #[test]
    fn a_send_too_large_for_one_transaction_is_refused_and_changes_nothing() {
        use canary_consensus::{Chain, NetworkParams};

        let params = NetworkParams::devnet();
        let mut chain = Chain::open(params.clone());
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp(params.hrp);
        // ML-DSA-65 inputs are about 5 KB each, so 20 of them pass 100 KB
        let receive = wallet.new_address(SchemeId::MlDsa65).unwrap();
        let script = script_from_address(&receive).unwrap();
        let mut reward = 0;
        for extra in 1..=24 {
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain.mine(script.clone(), extra, time, vec![], 48).unwrap();
            reward = block.txs[0].outputs[0].value;
            chain.consider(block.clone(), block.header.time).unwrap();
        }
        let (mut bob, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        bob.set_hrp(params.hrp);
        let dest = bob.new_address(SchemeId::MlDsa65).unwrap();

        let records = wallet.address_records().len();
        let err = wallet.send(&chain, &dest, reward * 20).unwrap_err();
        assert!(
            err.to_string().contains("more than fit in one transaction"),
            "{err}"
        );
        assert_eq!(
            wallet.address_records().len(),
            records,
            "no change key taken"
        );

        let small = wallet.send(&chain, &dest, reward / 2).unwrap();
        assert_eq!(
            small.inputs.len(),
            1,
            "a small send takes one coin, not all 24"
        );

        let tx = wallet.send(&chain, &dest, reward * 3).unwrap();
        assert_eq!(tx.inputs.len(), 4, "three rewards and the fee");
        assert!(tx.encode().len() <= MAX_TX_BYTES);
    }

    #[test]
    fn send_does_not_hijack_receive_or_mining_payout() {
        use canary_consensus::{Chain, NetworkParams};

        let params = NetworkParams::devnet();
        let mut chain = Chain::open(params.clone());
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp(params.hrp);
        let receive = wallet.new_address(SchemeId::Falcon512).unwrap();
        wallet.set_mining_payout(&receive).unwrap();
        let script = script_from_address(&receive).unwrap();
        for extra in 1..3 {
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain.mine(script.clone(), extra, time, vec![], 48).unwrap();
            chain.consider(block.clone(), block.header.time).unwrap();
        }
        let (mut bob, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        bob.set_hrp(params.hrp);
        let dest = bob.new_address(SchemeId::Falcon512).unwrap();
        let _ = wallet.send(&chain, &dest, 1_000_000).unwrap();
        assert_eq!(wallet.receive_address().as_deref(), Some(receive.as_str()));
        assert_eq!(wallet.last_address().as_deref(), Some(receive.as_str()));
        assert_eq!(wallet.mining_payout().as_deref(), Some(receive.as_str()));
        assert_eq!(
            wallet.receive_script().unwrap(),
            script_from_address(&receive).unwrap()
        );
        let kinds: Vec<_> = wallet
            .address_records()
            .into_iter()
            .map(|row| row.kind)
            .collect();
        assert!(kinds.iter().any(|kind| kind == "Receive"));
        assert!(kinds.iter().any(|kind| kind == "Change"));
    }

    #[test]
    fn mining_payout_stays_pinned_after_a_new_receive_address() {
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        let first = wallet.new_address(SchemeId::Falcon512).unwrap();
        wallet.set_mining_payout(&first).unwrap();
        let second = wallet.new_address(SchemeId::Falcon512).unwrap();
        assert_ne!(first, second);
        assert_eq!(wallet.receive_address().as_deref(), Some(second.as_str()));
        assert_eq!(wallet.mining_payout().as_deref(), Some(first.as_str()));
        wallet.set_label(&first, "payroll").unwrap();
        let labeled = wallet
            .address_records()
            .into_iter()
            .find(|row| row.address == first)
            .unwrap();
        assert_eq!(labeled.label, "payroll");
        assert_eq!(labeled.kind, "Receive");
    }

    #[test]
    fn legacy_wallet_json_still_loads_and_spends() {
        use canary_consensus::{Chain, NetworkParams};
        use canary_crypto::{
            address_for, backup_hash, keygen, mnemonic_from_phrase, pk_hash, subseed, AddressKind,
        };

        let params = NetworkParams::devnet();
        let (mut wallet, phrase) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp(params.hrp);
        let mnemonic = mnemonic_from_phrase(&phrase).unwrap();
        let master = mnemonic.to_seed("");
        let primary = keygen(
            SchemeId::Falcon512,
            &subseed(&master, SchemeId::Falcon512, 0),
        )
        .unwrap();
        let backup = keygen(
            SchemeId::SlhDsaShake128s,
            &subseed(&master, SchemeId::SlhDsaShake128s, 0),
        )
        .unwrap();
        let pk = pk_hash(SchemeId::Falcon512, &primary.public);
        let bak = backup_hash(&backup.public);
        let legacy = address_for(
            params.hrp,
            AddressKind::Standard,
            SchemeId::Falcon512,
            pk,
            bak,
        )
        .unwrap();
        wallet.meta.known.push(Known {
            index: 0,
            scheme: 0,
            address: legacy.clone(),
            pk_hash: pk.0,
            backup_hash: bak.0,
            kind: "legacy".into(),
            hd_chain: None,
            label: String::new(),
        });
        wallet.meta.next_index = 1;
        let dir = std::env::temp_dir().join(format!("canary-legacy-wallet-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("wallet.json");
        wallet.save(&path).unwrap();
        let mut raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        if let Some(meta) = raw.get_mut("meta") {
            meta.as_object_mut().unwrap().remove("next_receive");
            meta.as_object_mut().unwrap().remove("next_change");
            meta.as_object_mut().unwrap().remove("mining_payout");
            if let Some(known) = meta.get_mut("known").and_then(|v| v.as_array_mut()) {
                for entry in known {
                    if let Some(obj) = entry.as_object_mut() {
                        obj.remove("kind");
                        obj.remove("hd_chain");
                        obj.remove("label");
                    }
                }
            }
        }
        std::fs::write(&path, serde_json::to_string_pretty(&raw).unwrap()).unwrap();

        let mut loaded = Wallet::load(&path).unwrap();
        loaded.unlock("pw").unwrap();
        loaded.set_hrp(params.hrp);
        assert_eq!(loaded.receive_address().as_deref(), Some(legacy.as_str()));
        assert_eq!(loaded.address_records()[0].kind, "Legacy");

        let mut chain = Chain::open(params.clone());
        let script = script_from_address(&legacy).unwrap();
        for extra in 1..3 {
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain.mine(script.clone(), extra, time, vec![], 48).unwrap();
            chain.consider(block.clone(), block.header.time).unwrap();
        }
        assert!(loaded.balance(&chain) > 0);
        let (mut bob, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        bob.set_hrp(params.hrp);
        let dest = bob.new_address(SchemeId::Falcon512).unwrap();
        let tx = loaded.send(&chain, &dest, 1_000_000).unwrap();
        assert_eq!(loaded.receive_address().as_deref(), Some(legacy.as_str()));
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain.mine(script, 3, time, vec![tx], 48).unwrap();
        chain.consider(block.clone(), block.header.time).unwrap();
        assert!(loaded.balance(&chain) > 0);

        // An imported key sorts before legacy addresses but never becomes
        // the receive address of an old wallet.
        let key = bob.export_key(&dest).unwrap();
        loaded.import_key(&key, "").unwrap();
        loaded.rescan(&chain).unwrap();
        let kinds: Vec<String> = loaded
            .address_records()
            .into_iter()
            .map(|row| row.kind)
            .collect();
        assert_eq!(kinds, ["Change", "Imported", "Legacy"]);
        assert_eq!(loaded.receive_address().as_deref(), Some(legacy.as_str()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn per_scheme_balance_and_send_stay_on_one_scheme() {
        use canary_consensus::{Chain, NetworkParams};

        let params = NetworkParams::devnet();
        let mut chain = Chain::open(params.clone());
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp(params.hrp);
        let falcon = wallet.new_address(SchemeId::Falcon512).unwrap();
        let mldsa = wallet.new_address(SchemeId::MlDsa65).unwrap();
        let falcon_script = script_from_address(&falcon).unwrap();
        let mldsa_script = script_from_address(&mldsa).unwrap();
        for extra in 1..3 {
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain
                .mine(falcon_script.clone(), extra, time, vec![], 48)
                .unwrap();
            chain.consider(block.clone(), block.header.time).unwrap();
        }
        for extra in 3..5 {
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain
                .mine(mldsa_script.clone(), extra, time, vec![], 48)
                .unwrap();
            chain.consider(block.clone(), block.header.time).unwrap();
        }
        let schemes = wallet.scheme_balances(&chain);
        assert_eq!(schemes.len(), 2, "{schemes:?}");
        let (mut bob, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        bob.set_hrp(params.hrp);
        let dest = bob.new_address(SchemeId::Falcon512).unwrap();
        let mixed = wallet.send_canary(&chain, &dest, "0.01", &HashSet::new());
        assert!(mixed.is_err(), "mixed schemes need a picker");
        let tx = wallet
            .send_canary_scheme(
                &chain,
                &dest,
                "0.01",
                &HashSet::new(),
                Some(SchemeId::Falcon512),
            )
            .unwrap();
        for input in &tx.inputs {
            match &input.witness {
                canary_consensus::Witness::Standard { scheme, .. } => {
                    assert_eq!(*scheme, SchemeId::Falcon512);
                }
                other => panic!("unexpected witness {other:?}"),
            }
        }
        let preview = wallet
            .preview_scheme(&chain, 1_000_000, &HashSet::new(), Some(SchemeId::MlDsa65))
            .unwrap();
        assert!(preview.0 > 0);
    }

    #[test]
    fn an_ordinary_payment_cannot_spend_a_token_output() {
        use canary_consensus::{Chain, NetworkParams};

        let mut params = NetworkParams::devnet();
        params.tokens_activation_mtp_ms = Some(0);
        let mut chain = Chain::open(params.clone());
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp(params.hrp);
        let receive = wallet.new_address(SchemeId::Falcon512).unwrap();
        let script = script_from_address(&receive).unwrap();
        for extra in 1..3 {
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain.mine(script.clone(), extra, time, vec![], 48).unwrap();
            chain.consider(block, time).unwrap();
        }
        let issue = wallet
            .issue_token(&chain, "Blue Jay", "JAY", 12, &HashSet::new())
            .unwrap();
        let id = issue.output_tokens[0].clone().unwrap().id;
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain
            .mine(script.clone(), 2, time, vec![issue], 48)
            .unwrap();
        chain.consider(block, time).unwrap();
        assert_eq!(wallet.token_balances(&chain)[0].1, 12);

        let (mut bob, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        bob.set_hrp(params.hrp);
        let dest = bob.new_address(SchemeId::Falcon512).unwrap();
        let tx = wallet.send(&chain, &dest, 1_000_000).unwrap();
        assert_eq!(tx.version, 1);
        for input in &tx.inputs {
            let entry = chain.utxo(&input.prev).unwrap();
            assert!(entry.token.is_none(), "ordinary send spent a token output");
        }
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain.mine(script, 3, time, vec![tx], 48).unwrap();
        chain.consider(block, time).unwrap();
        assert_eq!(
            chain.token_balance(&script_from_address(&receive).unwrap(), &id),
            12
        );

        let mut locked = NetworkParams::devnet();
        locked.tokens_activation_mtp_ms = None;
        let idle = Chain::open(locked);
        assert!(wallet
            .issue_token(&idle, "Blue Jay", "JAY", 1, &HashSet::new())
            .is_err());
    }

    #[test]
    fn contracts_stay_off_until_activation_and_escrow_can_refund() {
        use canary_consensus::{Chain, NetworkParams};

        let mut params = NetworkParams::devnet();
        params.contracts_activation_mtp_ms = Some(0);
        let mut chain = Chain::open(params.clone());
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp(params.hrp);
        let buyer = wallet.new_address(SchemeId::Falcon512).unwrap();
        let seller = wallet.new_address(SchemeId::Falcon512).unwrap();
        let arbiter = wallet.new_address(SchemeId::Falcon512).unwrap();
        let script = script_from_address(&buyer).unwrap();
        for extra in 1..3 {
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain.mine(script.clone(), extra, time, vec![], 48).unwrap();
            chain.consider(block, time).unwrap();
        }
        let idle = Chain::open(NetworkParams::devnet());
        assert!(wallet
            .create_escrow(
                &idle,
                &buyer,
                &seller,
                &arbiter,
                40_000,
                None,
                2,
                2,
                &HashSet::new()
            )
            .is_err());

        let lock = wallet
            .create_escrow(
                &chain,
                &buyer,
                &seller,
                &arbiter,
                40_000,
                None,
                2,
                2,
                &HashSet::new(),
            )
            .unwrap();
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain.mine(script.clone(), 3, time, vec![lock], 48).unwrap();
        chain.consider(block, time).unwrap();
        let listed = wallet.list_contracts(&chain);
        assert_eq!(listed.len(), 1);
        let txid =
            canary_primitives::Hash(hex::decode(&listed[0].txid).unwrap().try_into().unwrap());
        while chain.height() < 4 {
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain
                .mine(script.clone(), 10 + chain.height(), time, vec![], 48)
                .unwrap();
            chain.consider(block, time).unwrap();
        }
        let refund = wallet
            .spend_escrow(&chain, txid, listed[0].vout, "refund", &HashSet::new())
            .unwrap();
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain.mine(script, 20, time, vec![refund], 48).unwrap();
        chain.consider(block, time).unwrap();
        assert!(wallet.list_contracts(&chain).is_empty());
    }

    fn funded_wallet() -> (Chain, Wallet, String) {
        use canary_consensus::{Chain, NetworkParams};
        let params = NetworkParams::devnet();
        let mut chain = Chain::open(params.clone());
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp(params.hrp);
        let receive = wallet.new_address(SchemeId::Falcon512).unwrap();
        let script = script_from_address(&receive).unwrap();
        for extra in 1..3 {
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain.mine(script.clone(), extra, time, vec![], 48).unwrap();
            chain.consider(block, time).unwrap();
        }
        (chain, wallet, receive)
    }

    #[test]
    fn offline_sign_roundtrip_and_rejects_tamper_replay_and_wrong_network() {
        let (mut chain, mut wallet, _) = funded_wallet();
        let (mut bob, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        bob.set_hrp(chain.params().hrp);
        let dest = bob.new_address(SchemeId::Falcon512).unwrap();
        let watch = wallet.export_watch().unwrap();
        assert!(!watch.contains("ciphertext"));
        let mut view = Wallet::from_watch(&watch).unwrap();
        assert!(view.is_watch_only());
        assert!(view.unlock("pw").is_err());
        let request = view
            .prepare(&chain, |wallet| {
                wallet.send_canary(&chain, &dest, "1", &HashSet::new())
            })
            .unwrap();
        let review = review_request(&request).unwrap();
        assert!(review.lines.iter().any(|line| line.contains(&dest)));
        assert!(review.fee_feathers > 0);
        assert!(wallet
            .sign_offline(&request, &chain.genesis(), "nope")
            .is_err());
        let other = Hash::sha3(b"other-genesis", &[]);
        assert!(wallet
            .sign_offline(&request, &other, &review.fingerprint)
            .is_err());
        let mut tampered = request.clone();
        tampered.review[0] = "fingerprint deadbeef".into();
        let text = serde_json::to_string(&tampered).unwrap();
        assert!(request_from_json(&text).is_err());

        let signed = wallet
            .sign_offline(&request, &chain.genesis(), &review.fingerprint)
            .unwrap();
        let (tx, complete) = verify_signed(&chain, &request, &signed.signed_tx).unwrap();
        assert!(complete);
        let mut bad = Tx::decode(&hex::decode(&signed.signed_tx).unwrap()).unwrap();
        bad.outputs[0].value = bad.outputs[0].value.saturating_sub(1);
        assert!(verify_signed(&chain, &request, &hex::encode(bad.encode())).is_err());
        let mut forged = Tx::decode(&hex::decode(&signed.signed_tx).unwrap()).unwrap();
        if let Witness::Standard { signature, .. } = &mut forged.inputs[0].witness {
            let last = signature.len() - 1;
            signature[last] ^= 1;
        }
        assert!(verify_signed(&chain, &request, &hex::encode(forged.encode())).is_err());

        let script = script_from_address(&wallet.address_records()[0].address).unwrap();
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain.mine(script, 3, time, vec![tx], 48).unwrap();
        chain.consider(block, time).unwrap();
        assert!(verify_signed(&chain, &request, &signed.signed_tx).is_err());
    }

    #[test]
    fn offline_review_covers_token_identity_and_escrow_terms() {
        use canary_consensus::{Chain, NetworkParams};
        let mut params = NetworkParams::devnet();
        params.tokens_activation_mtp_ms = Some(0);
        params.contracts_activation_mtp_ms = Some(0);
        let mut chain = Chain::open(params.clone());
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp(params.hrp);
        let receive = wallet.new_address(SchemeId::Falcon512).unwrap();
        let script = script_from_address(&receive).unwrap();
        for extra in 1..3 {
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain.mine(script.clone(), extra, time, vec![], 48).unwrap();
            chain.consider(block, time).unwrap();
        }
        let issue = wallet
            .prepare(&chain, |wallet| {
                wallet.issue_token(&chain, "Gold", "GLD", 50, &HashSet::new())
            })
            .unwrap();
        let issue_review = review_request(&issue).unwrap();
        assert!(issue_review
            .lines
            .iter()
            .any(|line| line.contains("issue token GLD Gold supply 50")));
        let signed = wallet
            .sign_offline(&issue, &chain.genesis(), &issue_review.fingerprint)
            .unwrap();
        let (tx, complete) = verify_signed(&chain, &issue, &signed.signed_tx).unwrap();
        assert!(complete);
        let id = match &tx.token_op {
            canary_consensus::TokenOp::Issue { .. } => tx.output_token(0).unwrap().id,
            _ => panic!("issue"),
        };
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain.mine(script.clone(), 3, time, vec![tx], 48).unwrap();
        chain.consider(block, time).unwrap();

        let (mut bob, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        bob.set_hrp(params.hrp);
        let dest = bob.new_address(SchemeId::Falcon512).unwrap();
        let send = wallet
            .prepare(&chain, |wallet| {
                wallet.send_token(&chain, id, &dest, 7, &HashSet::new())
            })
            .unwrap();
        let send_review = review_request(&send).unwrap();
        let id_hex = hex::encode(id.0);
        assert!(send_review.lines.iter().any(|line| line.contains(&id_hex)));
        assert!(send_review.lines.iter().any(|line| line.contains(&dest)));
        let signed = wallet
            .sign_offline(&send, &chain.genesis(), &send_review.fingerprint)
            .unwrap();
        assert!(verify_signed(&chain, &send, &signed.signed_tx).unwrap().1);

        let seller = wallet.new_address(SchemeId::Falcon512).unwrap();
        let arbiter = wallet.new_address(SchemeId::Falcon512).unwrap();
        let escrow = wallet
            .prepare(&chain, |wallet| {
                wallet.create_escrow(
                    &chain,
                    &receive,
                    &seller,
                    &arbiter,
                    40_000,
                    None,
                    4,
                    4,
                    &HashSet::new(),
                )
            })
            .unwrap();
        let escrow_review = review_request(&escrow).unwrap();
        assert!(escrow_review
            .lines
            .iter()
            .any(|line| line.contains("escrow")
                && line.contains("timeout")
                && line.contains(&seller)));
        let signed = wallet
            .sign_offline(&escrow, &chain.genesis(), &escrow_review.fingerprint)
            .unwrap();
        assert!(verify_signed(&chain, &escrow, &signed.signed_tx).unwrap().1);
    }

    fn mine_to(chain: &mut Chain, script: Script, extra: u64) {
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain.mine(script, extra, time, vec![], 48).unwrap();
        chain.consider(block, time).unwrap();
    }

    fn plain_balance(wallet: &Wallet, chain: &Chain) -> u64 {
        wallet
            .meta
            .known
            .iter()
            .flat_map(|known| chain.unspent(&script_of(known)))
            .filter(|(_, entry)| entry.token.is_none())
            .map(|(_, entry)| entry.value)
            .fold(0u64, |sum, value| sum.saturating_add(value))
    }

    #[test]
    fn a_swap_fill_counts_the_offer_the_swap_already_returns() {
        use canary_consensus::{Chain, NetworkParams};

        let mut params = NetworkParams::devnet();
        params.tokens_activation_mtp_ms = Some(0);
        params.contracts_activation_mtp_ms = Some(0);
        let mut chain = Chain::open(params.clone());
        let (mut maker, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        maker.set_hrp(params.hrp);
        let maker_addr = maker.new_address(SchemeId::Falcon512).unwrap();
        let maker_script = script_from_address(&maker_addr).unwrap();
        let (mut taker, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        taker.set_hrp(params.hrp);
        let taker_addr = taker.new_address(SchemeId::Falcon512).unwrap();
        let taker_script = script_from_address(&taker_addr).unwrap();
        for extra in 1..4 {
            mine_to(&mut chain, maker_script.clone(), extra);
        }
        for extra in 4..6 {
            mine_to(&mut chain, taker_script.clone(), extra);
        }
        let issue = taker
            .issue_token(&chain, "Fill", "FILL", 5, &HashSet::new())
            .unwrap();
        let id = issue.output_tokens[0].clone().unwrap().id;
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain
            .mine(taker_script.clone(), 6, time, vec![issue], 48)
            .unwrap();
        chain.consider(block, time).unwrap();
        let offer = 400_000;
        let open = maker
            .create_swap(&chain, None, offer, Some(id), 5, 20, &HashSet::new())
            .unwrap();
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain.mine(maker_script, 7, time, vec![open], 48).unwrap();
        chain.consider(block, time).unwrap();
        let listed = maker.list_contracts(&chain);
        let swap = listed.iter().find(|row| row.kind == "swap").unwrap();
        let txid = Hash(hex::decode(&swap.txid).unwrap().try_into().unwrap());
        let (mut sink, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        sink.set_hrp(params.hrp);
        let sink_addr = sink.new_address(SchemeId::Falcon512).unwrap();
        let plain = plain_balance(&taker, &chain);
        let leave = 80_000;
        let send_away = taker
            .send(&chain, &sink_addr, plain - leave - 200_000)
            .unwrap();
        let sink_script = script_from_address(&sink_addr).unwrap();
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain
            .mine(sink_script.clone(), 8, time, vec![send_away], 48)
            .unwrap();
        chain.consider(block, time).unwrap();
        let plain = plain_balance(&taker, &chain);
        assert!(
            plain < offer,
            "taker plain balance {plain} must be below the {offer} offer"
        );
        let fill = taker
            .fill_swap(&chain, txid, swap.vout, &HashSet::new())
            .expect("fill must use the CANARY the swap returns");
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain.mine(sink_script, 9, time, vec![fill], 48).unwrap();
        chain.consider(block, time).unwrap();
        assert_eq!(
            taker
                .token_balances(&chain)
                .iter()
                .map(|row| row.1)
                .sum::<u64>(),
            0
        );
        assert_eq!(maker.token_balances(&chain)[0].1, 5);
    }

    #[test]
    fn a_token_send_uses_carriers_already_on_the_token_inputs() {
        use canary_consensus::{Chain, NetworkParams};

        let mut params = NetworkParams::devnet();
        params.tokens_activation_mtp_ms = Some(0);
        let mut chain = Chain::open(params.clone());
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp(params.hrp);
        let receive = wallet.new_address(SchemeId::Falcon512).unwrap();
        let script = script_from_address(&receive).unwrap();
        for extra in 1..3 {
            mine_to(&mut chain, script.clone(), extra);
        }
        let issue = wallet
            .issue_token(&chain, "Send", "SEND", 4, &HashSet::new())
            .unwrap();
        let id = issue.output_tokens[0].clone().unwrap().id;
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain
            .mine(script.clone(), 3, time, vec![issue], 48)
            .unwrap();
        chain.consider(block, time).unwrap();
        let (mut sink, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        sink.set_hrp(params.hrp);
        let sink_addr = sink.new_address(SchemeId::Falcon512).unwrap();
        let sink_script = script_from_address(&sink_addr).unwrap();
        mine_to(&mut chain, sink_script.clone(), 4);
        let spendable = wallet
            .meta
            .known
            .iter()
            .flat_map(|known| chain.unspent(&script_of(known)))
            .filter(|(_, entry)| {
                entry.token.is_none()
                    && !(entry.coinbase
                        && chain.height() - entry.height < chain.params().coinbase_maturity)
            })
            .map(|(_, entry)| entry.value)
            .fold(0u64, |sum, value| sum.saturating_add(value));
        let send_away = wallet
            .send(&chain, &sink_addr, spendable - 120_000)
            .unwrap();
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain
            .mine(sink_script.clone(), 5, time, vec![send_away], 48)
            .unwrap();
        chain.consider(block, time).unwrap();
        mine_to(&mut chain, sink_script.clone(), 6);
        assert!(plain_balance(&wallet, &chain) < 120_000);
        let sent = wallet
            .send_token(&chain, id, &sink_addr, 1, &HashSet::new())
            .expect("token carriers can fund the send fee");
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain.mine(sink_script, 7, time, vec![sent], 48).unwrap();
        chain.consider(block, time).unwrap();
        assert_eq!(sink.token_balances(&chain)[0].1, 1);
    }

    fn drain_plain(
        wallet: &mut Wallet,
        chain: &mut Chain,
        sink_addr: &str,
        sink_script: Script,
        leave: u64,
        extra: u64,
    ) {
        let spendable = wallet
            .meta
            .known
            .iter()
            .flat_map(|known| chain.unspent(&script_of(known)))
            .filter(|(_, entry)| {
                entry.token.is_none()
                    && !(entry.coinbase
                        && chain.height() - entry.height < chain.params().coinbase_maturity)
            })
            .map(|(_, entry)| entry.value)
            .fold(0u64, |sum, value| sum.saturating_add(value));
        let send_away = wallet.send(chain, sink_addr, spendable - leave).unwrap();
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain
            .mine(sink_script, extra, time, vec![send_away], 48)
            .unwrap();
        chain.consider(block, time).unwrap();
    }

    #[test]
    fn a_token_burn_uses_carriers_already_on_the_token_inputs() {
        use canary_consensus::{Chain, NetworkParams};

        let mut params = NetworkParams::devnet();
        params.tokens_activation_mtp_ms = Some(0);
        let mut chain = Chain::open(params.clone());
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp(params.hrp);
        let receive = wallet.new_address(SchemeId::Falcon512).unwrap();
        let script = script_from_address(&receive).unwrap();
        for extra in 1..3 {
            mine_to(&mut chain, script.clone(), extra);
        }
        let issue = wallet
            .issue_token(&chain, "Burn", "BURN", 4, &HashSet::new())
            .unwrap();
        let id = issue.output_tokens[0].clone().unwrap().id;
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain.mine(script, 3, time, vec![issue], 48).unwrap();
        chain.consider(block, time).unwrap();
        let (mut sink, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        sink.set_hrp(params.hrp);
        let sink_addr = sink.new_address(SchemeId::Falcon512).unwrap();
        let sink_script = script_from_address(&sink_addr).unwrap();
        mine_to(&mut chain, sink_script.clone(), 4);
        // A full burn returns 1 feather and keeps the 10,000-feather carrier.
        // The shortfall helper therefore needs about 90,001 plain feathers.
        // Leaving less than 100,000 would fail a gather that ignored the carrier.
        drain_plain(
            &mut wallet,
            &mut chain,
            &sink_addr,
            sink_script.clone(),
            100_000,
            5,
        );
        mine_to(&mut chain, sink_script.clone(), 6);
        let plain = plain_balance(&wallet, &chain);
        assert!(
            plain < 100_000,
            "plain balance {plain} must stay below 100000"
        );
        assert!(
            plain >= 90_001,
            "plain balance {plain} must cover the burn shortfall"
        );
        let burned = wallet
            .burn_token(&chain, id, 4, &HashSet::new())
            .expect("token carriers can fund the burn fee");
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain.mine(sink_script, 7, time, vec![burned], 48).unwrap();
        chain.consider(block, time).unwrap();
        assert!(wallet.token_balances(&chain).is_empty());
    }

    #[test]
    fn a_token_lock_uses_carriers_already_on_the_token_inputs() {
        use canary_consensus::{Chain, NetworkParams};

        let mut params = NetworkParams::devnet();
        params.tokens_activation_mtp_ms = Some(0);
        params.contracts_activation_mtp_ms = Some(0);
        let mut chain = Chain::open(params.clone());
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp(params.hrp);
        let buyer = wallet.new_address(SchemeId::Falcon512).unwrap();
        let seller = wallet.new_address(SchemeId::Falcon512).unwrap();
        let arbiter = wallet.new_address(SchemeId::Falcon512).unwrap();
        let script = script_from_address(&buyer).unwrap();
        for extra in 1..3 {
            mine_to(&mut chain, script.clone(), extra);
        }
        let issue = wallet
            .issue_token(&chain, "Lock", "LOCK", 4, &HashSet::new())
            .unwrap();
        let id = issue.output_tokens[0].clone().unwrap().id;
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain.mine(script, 3, time, vec![issue], 48).unwrap();
        chain.consider(block, time).unwrap();
        let (mut sink, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        sink.set_hrp(params.hrp);
        let sink_addr = sink.new_address(SchemeId::Falcon512).unwrap();
        let sink_script = script_from_address(&sink_addr).unwrap();
        mine_to(&mut chain, sink_script.clone(), 4);
        // Locking 40,000 feathers of tokens needs 40,000 + 100,000 - 10,000.
        // Leaving less than 140,000 would fail a gather that ignored the carrier.
        drain_plain(
            &mut wallet,
            &mut chain,
            &sink_addr,
            sink_script.clone(),
            140_000,
            5,
        );
        mine_to(&mut chain, sink_script.clone(), 6);
        let plain = plain_balance(&wallet, &chain);
        assert!(
            plain < 140_000,
            "plain balance {plain} must stay below 140000"
        );
        assert!(
            plain >= 130_000,
            "plain balance {plain} must cover the lock shortfall"
        );
        let locked = wallet
            .create_escrow(
                &chain,
                &buyer,
                &seller,
                &arbiter,
                40_000,
                Some((id, 4)),
                20,
                10,
                &HashSet::new(),
            )
            .expect("token carriers can fund the escrow lock");
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain.mine(sink_script, 7, time, vec![locked], 48).unwrap();
        chain.consider(block, time).unwrap();
        assert!(wallet
            .list_contracts(&chain)
            .iter()
            .any(|row| row.kind == "escrow"));
    }

    #[test]
    fn migrate_during_a_trip_moves_more_than_thirteen_outputs() {
        use canary_consensus::{Chain, NetworkParams, Script, TxOut};

        let mut params = NetworkParams::devnet();
        params.ladder_activation_mtp_ms = Some(0);
        params.migration_window = 2;
        let mut chain = Chain::open(params.clone());
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp(params.hrp);
        let receive = wallet.new_address(SchemeId::Falcon512).unwrap();
        let script = script_from_address(&receive).unwrap();
        for extra in 1..16 {
            mine_to(&mut chain, script.clone(), extra);
        }
        mine_to(&mut chain, script.clone(), 16);
        let honeypot =
            canary_crypto::honeypot_test_keypair(params.network_id, SchemeId::Falcon512).unwrap();
        let pot = Script::Honeypot {
            scheme: SchemeId::Falcon512,
        };
        let (prev, entry) = chain.unspent(&pot)[0].clone();
        let mut trip = canary_consensus::Tx {
            version: 1,
            inputs: vec![canary_consensus::TxIn {
                prev,
                sequence: 0,
                witness: canary_consensus::Witness::Empty,
            }],
            outputs: vec![TxOut {
                value: entry.value,
                script: script.clone(),
            }],
            lock_time: 0,
            extra: 0,
            output_tokens: Vec::new(),
            token_op: canary_consensus::TokenOp::Transfer,
        };
        let msg = canary_consensus::sighash(&chain.genesis(), &trip, 0, entry.value, &entry.script);
        trip.inputs[0].witness = canary_consensus::Witness::Standard {
            scheme: honeypot.scheme,
            public: honeypot.public.clone(),
            signature: canary_crypto::sign(honeypot.scheme, &honeypot.secret, &msg.0).unwrap(),
        };
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain
            .mine(script.clone(), 17, time, vec![trip], 48)
            .unwrap();
        chain.consider(block, time).unwrap();
        assert!(chain.canary().tripped[SchemeId::Falcon512 as u8 as usize]);
        let deadline = chain.canary().migration_deadline.unwrap();
        let outputs = wallet
            .meta
            .known
            .iter()
            .flat_map(|known| chain.unspent(&script_of(known)))
            .filter(|(_, item)| item.token.is_none())
            .count();
        assert!(outputs > 13, "need more than 13 outputs, got {outputs}");
        let sink = Script::PayToKey {
            scheme: SchemeId::MlDsa65,
            pk_hash: Hash([3; 32]),
            backup_hash: Hash([4; 32]),
        };
        let mut swept = 0usize;
        let mut extra = 18u64;
        loop {
            let left = wallet
                .meta
                .known
                .iter()
                .filter(|known| known.scheme == SchemeId::Falcon512 as u8)
                .flat_map(|known| chain.unspent(&script_of(known)))
                .filter(|(_, item)| {
                    item.token.is_none()
                        && (!item.coinbase
                            || chain.height() - item.height >= params.coinbase_maturity)
                })
                .count();
            if left == 0 {
                break;
            }
            let (moved, _) = wallet
                .migrate(&chain, false, &HashSet::new(), false)
                .expect("migrate uses the backup key during a trip");
            assert!(moved.encode().len() <= canary_consensus::MAX_TX_BYTES);
            assert!(moved
                .inputs
                .iter()
                .all(|input| matches!(input.witness, canary_consensus::Witness::Emergency { .. })));
            swept += moved.inputs.len();
            let time = chain.tip_time() + params.target_spacing_ms;
            let block = chain
                .mine(sink.clone(), extra, time, vec![moved], 48)
                .unwrap();
            chain.consider(block, time).unwrap();
            extra += 1;
        }
        assert!(swept > 13, "swept {swept} outputs");
        while chain.height() < deadline {
            mine_to(&mut chain, sink.clone(), extra);
            extra += 1;
        }
        assert_eq!(chain.canary().active, SchemeId::MlDsa65);
        let next = wallet
            .new_healthy_address(&chain)
            .expect("healthy scheme after advancement");
        let next_script = script_from_address(&next).unwrap();
        assert!(matches!(
            next_script,
            Script::PayToKey {
                scheme: SchemeId::MlDsa65,
                ..
            }
        ));
    }

    #[test]
    fn save_replaces_the_wallet_file_and_keeps_owner_only_mode() {
        let dir = std::env::temp_dir().join(format!("canary-wallet-save-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("wallet.json");
        let (wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.save(&path).unwrap();
        let first = std::fs::read(&path).unwrap();
        wallet.save(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), first);
        assert!(!dir.join("wallet.json.tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let mut loaded = Wallet::load(&path).unwrap();
        loaded.unlock("pw").unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_keeps_every_scheme_found_at_the_same_index() {
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        let falcon = wallet
            .known_hd(SchemeId::Falcon512, HD_RECEIVE, 0, "receive")
            .unwrap();
        let mldsa = wallet
            .known_hd(SchemeId::MlDsa65, HD_RECEIVE, 0, "receive")
            .unwrap();
        let mut seen = HashSet::new();
        seen.insert(script_of(&falcon));
        seen.insert(script_of(&mldsa));
        wallet.set_hrp("dcanary");
        wallet.rescan_scripts(&seen).unwrap();
        let addresses: Vec<String> = wallet
            .address_records()
            .into_iter()
            .map(|row| row.address)
            .collect();
        assert!(addresses.contains(&falcon.address), "{addresses:?}");
        assert!(addresses.contains(&mldsa.address), "{addresses:?}");
    }

    #[test]
    fn migrate_sweeps_coins_left_on_an_earlier_tripped_scheme() {
        use canary_consensus::{Chain, NetworkParams, Script, TxOut};

        let mut params = NetworkParams::devnet();
        params.ladder_activation_mtp_ms = Some(0);
        let mut chain = Chain::open(params.clone());
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp(params.hrp);
        let falcon = wallet.new_address(SchemeId::Falcon512).unwrap();
        let mldsa = wallet.new_address(SchemeId::MlDsa65).unwrap();
        let falcon_script = script_from_address(&falcon).unwrap();
        let mldsa_script = script_from_address(&mldsa).unwrap();
        mine_to(&mut chain, falcon_script.clone(), 1);
        mine_to(&mut chain, mldsa_script.clone(), 2);
        let honeypot =
            canary_crypto::honeypot_test_keypair(params.network_id, SchemeId::MlDsa65).unwrap();
        let (fund_prev, fund_entry) = chain
            .unspent(&falcon_script)
            .into_iter()
            .find(|(_, item)| item.height == 1)
            .unwrap();
        let mut fund = canary_consensus::Tx {
            version: 1,
            inputs: vec![canary_consensus::TxIn {
                prev: fund_prev,
                sequence: 0,
                witness: canary_consensus::Witness::Empty,
            }],
            outputs: vec![TxOut {
                value: fund_entry.value,
                script: Script::Honeypot {
                    scheme: SchemeId::MlDsa65,
                },
            }],
            lock_time: 0,
            extra: 0,
            output_tokens: Vec::new(),
            token_op: canary_consensus::TokenOp::Transfer,
        };
        let msg = canary_consensus::sighash(
            &chain.genesis(),
            &fund,
            0,
            fund_entry.value,
            &fund_entry.script,
        );
        let falcon_key = wallet
            .keypair(
                SchemeId::Falcon512,
                wallet.meta.known[0].index,
                wallet.meta.known[0].hd_chain,
            )
            .unwrap();
        fund.inputs[0].witness = canary_consensus::Witness::Standard {
            scheme: SchemeId::Falcon512,
            public: falcon_key.public.clone(),
            signature: canary_crypto::sign(SchemeId::Falcon512, &falcon_key.secret, &msg.0)
                .unwrap(),
        };
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain
            .mine(falcon_script.clone(), 3, time, vec![fund], 48)
            .unwrap();
        chain.consider(block, time).unwrap();
        let pot = Script::Honeypot {
            scheme: SchemeId::MlDsa65,
        };
        let (prev, entry) = chain.unspent(&pot)[0].clone();
        let mut trip = canary_consensus::Tx {
            version: 1,
            inputs: vec![canary_consensus::TxIn {
                prev,
                sequence: 0,
                witness: canary_consensus::Witness::Empty,
            }],
            outputs: vec![TxOut {
                value: entry.value,
                script: falcon_script.clone(),
            }],
            lock_time: 0,
            extra: 0,
            output_tokens: Vec::new(),
            token_op: canary_consensus::TokenOp::Transfer,
        };
        let msg = canary_consensus::sighash(&chain.genesis(), &trip, 0, entry.value, &entry.script);
        trip.inputs[0].witness = canary_consensus::Witness::Standard {
            scheme: honeypot.scheme,
            public: honeypot.public.clone(),
            signature: canary_crypto::sign(honeypot.scheme, &honeypot.secret, &msg.0).unwrap(),
        };
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain
            .mine(falcon_script.clone(), 4, time, vec![trip], 48)
            .unwrap();
        chain.consider(block, time).unwrap();
        assert!(chain.canary().tripped[SchemeId::MlDsa65 as u8 as usize]);
        assert_eq!(chain.canary().active, SchemeId::Falcon512);
        let leftover = wallet
            .meta
            .known
            .iter()
            .filter(|known| known.scheme == SchemeId::MlDsa65 as u8)
            .flat_map(|known| chain.unspent(&script_of(known)))
            .count();
        assert!(
            leftover > 0,
            "need ML-DSA coins still on the tripped scheme"
        );
        let known_before_early = wallet.meta.known.len();
        let early_err = wallet
            .migrate(&chain, false, &HashSet::new(), true)
            .expect_err("early migrate waits until tripped coins are swept");
        assert!(
            early_err
                .to_string()
                .contains("sweep coins on a tripped or disabled scheme first"),
            "{early_err}"
        );
        assert_eq!(wallet.meta.known.len(), known_before_early);
        let (moved, dest) = wallet
            .migrate(&chain, false, &HashSet::new(), false)
            .expect("migrate sweeps the earlier tripped scheme");
        assert!(wallet.meta.known.iter().any(|known| known.address == dest));
        assert!(moved
            .inputs
            .iter()
            .all(|input| matches!(input.witness, canary_consensus::Witness::Emergency { .. })));
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain.mine(falcon_script, 5, time, vec![moved], 48).unwrap();
        chain.consider(block, time).unwrap();
        let left = wallet
            .meta
            .known
            .iter()
            .filter(|known| known.scheme == SchemeId::MlDsa65 as u8)
            .flat_map(|known| chain.unspent(&script_of(known)))
            .filter(|(_, item)| item.token.is_none())
            .count();
        assert_eq!(left, 0);
        let falcon_left = wallet
            .meta
            .known
            .iter()
            .filter(|known| known.scheme == SchemeId::Falcon512 as u8)
            .flat_map(|known| chain.unspent(&script_of(known)))
            .filter(|(_, item)| item.token.is_none())
            .count();
        assert!(falcon_left > 0);
        let known_before = wallet.meta.known.len();
        let err = wallet
            .migrate(&chain, false, &HashSet::new(), false)
            .expect_err("healthy Falcon coins stay on the active scheme");
        assert!(err.to_string().contains("nothing to migrate"), "{err}");
        assert_eq!(wallet.meta.known.len(), known_before);
        let (moved, dest) = wallet
            .migrate(&chain, false, &HashSet::new(), true)
            .expect("early migrate moves healthy Falcon coins on purpose");
        assert!(moved
            .inputs
            .iter()
            .all(|input| matches!(input.witness, canary_consensus::Witness::Standard { .. })));
        let dest_script = script_from_address(&dest).unwrap();
        assert!(
            matches!(
                dest_script,
                Script::PayToKey {
                    scheme: SchemeId::Falcon1024,
                    ..
                }
            ),
            "tripped ML-DSA is skipped: {dest}"
        );
        assert!(wallet.meta.known.iter().any(|known| known.address == dest));
    }

    #[test]
    fn a_wallet_with_no_receive_address_does_not_invent_a_falcon_script() {
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        assert!(wallet.receive_address().is_none());
        assert!(wallet.receive_script().is_err());
        let address = wallet.ensure_receive(SchemeId::MlDsa65).unwrap();
        let script = script_from_address(&address).unwrap();
        assert!(matches!(
            script,
            Script::PayToKey {
                scheme: SchemeId::MlDsa65,
                ..
            }
        ));
    }

    #[test]
    fn migrate_leaves_healthy_active_coins_and_creates_no_address_when_empty() {
        use canary_consensus::{Chain, NetworkParams};

        let mut params = NetworkParams::devnet();
        params.ladder_activation_mtp_ms = Some(0);
        let mut chain = Chain::open(params.clone());
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp(params.hrp);
        let falcon = wallet.new_address(SchemeId::Falcon512).unwrap();
        let falcon_script = script_from_address(&falcon).unwrap();
        mine_to(&mut chain, falcon_script.clone(), 1);
        let before = wallet.meta.known.len();
        let falcon_before = plain_balance(&wallet, &chain);
        assert!(falcon_before > 0);
        let err = wallet
            .migrate(&chain, false, &HashSet::new(), false)
            .expect_err("healthy active coins stay put");
        assert!(err.to_string().contains("nothing to migrate"), "{err}");
        assert_eq!(wallet.meta.known.len(), before);
        assert_eq!(plain_balance(&wallet, &chain), falcon_before);
    }

    #[test]
    fn migrate_reports_dust_left_on_a_tripped_scheme() {
        use canary_consensus::{Chain, NetworkParams, TxOut};

        let mut params = NetworkParams::devnet();
        params.ladder_activation_mtp_ms = Some(0);
        let mut chain = Chain::open(params.clone());
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp(params.hrp);
        let falcon = wallet.new_address(SchemeId::Falcon512).unwrap();
        let mldsa = wallet.new_address(SchemeId::MlDsa65).unwrap();
        let falcon_script = script_from_address(&falcon).unwrap();
        let mldsa_script = script_from_address(&mldsa).unwrap();
        mine_to(&mut chain, falcon_script.clone(), 1);
        let (prev, entry) = chain.unspent(&falcon_script)[0].clone();
        let dust = 1_000u64;
        let pay = canary_consensus::Tx {
            version: 1,
            inputs: vec![canary_consensus::TxIn {
                prev,
                sequence: 0,
                witness: canary_consensus::Witness::Empty,
            }],
            outputs: vec![
                TxOut {
                    value: dust,
                    script: mldsa_script,
                },
                TxOut {
                    value: entry.value - dust - 20_000,
                    script: falcon_script.clone(),
                },
            ],
            lock_time: 0,
            extra: 0,
            output_tokens: Vec::new(),
            token_op: canary_consensus::TokenOp::Transfer,
        };
        let key = wallet
            .keypair(
                SchemeId::Falcon512,
                wallet.meta.known[0].index,
                wallet.meta.known[0].hd_chain,
            )
            .unwrap();
        let msg = canary_consensus::sighash(&chain.genesis(), &pay, 0, entry.value, &entry.script);
        let mut pay = pay;
        pay.inputs[0].witness = canary_consensus::Witness::Standard {
            scheme: SchemeId::Falcon512,
            public: key.public.clone(),
            signature: canary_crypto::sign(SchemeId::Falcon512, &key.secret, &msg.0).unwrap(),
        };
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain
            .mine(falcon_script.clone(), 2, time, vec![pay], 48)
            .unwrap();
        chain.consider(block, time).unwrap();
        let honeypot =
            canary_crypto::honeypot_test_keypair(params.network_id, SchemeId::MlDsa65).unwrap();
        let pot = Script::Honeypot {
            scheme: SchemeId::MlDsa65,
        };
        let (fund_prev, fund_entry) = chain
            .unspent(&falcon_script)
            .into_iter()
            .max_by_key(|(_, item)| item.value)
            .unwrap();
        let mut fund = canary_consensus::Tx {
            version: 1,
            inputs: vec![canary_consensus::TxIn {
                prev: fund_prev,
                sequence: 0,
                witness: canary_consensus::Witness::Empty,
            }],
            outputs: vec![TxOut {
                value: fund_entry.value - 20_000,
                script: pot.clone(),
            }],
            lock_time: 0,
            extra: 0,
            output_tokens: Vec::new(),
            token_op: canary_consensus::TokenOp::Transfer,
        };
        let msg = canary_consensus::sighash(
            &chain.genesis(),
            &fund,
            0,
            fund_entry.value,
            &fund_entry.script,
        );
        fund.inputs[0].witness = canary_consensus::Witness::Standard {
            scheme: SchemeId::Falcon512,
            public: key.public.clone(),
            signature: canary_crypto::sign(SchemeId::Falcon512, &key.secret, &msg.0).unwrap(),
        };
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain
            .mine(falcon_script.clone(), 3, time, vec![fund], 48)
            .unwrap();
        chain.consider(block, time).unwrap();
        let (trip_prev, trip_entry) = chain.unspent(&pot)[0].clone();
        let mut trip = canary_consensus::Tx {
            version: 1,
            inputs: vec![canary_consensus::TxIn {
                prev: trip_prev,
                sequence: 0,
                witness: canary_consensus::Witness::Empty,
            }],
            outputs: vec![TxOut {
                value: trip_entry.value,
                script: falcon_script,
            }],
            lock_time: 0,
            extra: 0,
            output_tokens: Vec::new(),
            token_op: canary_consensus::TokenOp::Transfer,
        };
        let msg = canary_consensus::sighash(
            &chain.genesis(),
            &trip,
            0,
            trip_entry.value,
            &trip_entry.script,
        );
        trip.inputs[0].witness = canary_consensus::Witness::Standard {
            scheme: honeypot.scheme,
            public: honeypot.public.clone(),
            signature: canary_crypto::sign(honeypot.scheme, &honeypot.secret, &msg.0).unwrap(),
        };
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain
            .mine(
                script_from_address(&falcon).unwrap(),
                4,
                time,
                vec![trip],
                48,
            )
            .unwrap();
        chain.consider(block, time).unwrap();
        assert!(chain.canary().tripped[SchemeId::MlDsa65 as u8 as usize]);
        let known_before = wallet.meta.known.len();
        let err = wallet
            .migrate(&chain, false, &HashSet::new(), false)
            .expect_err("dust cannot pay the backup-spend fee");
        assert!(
            err.to_string().contains("cannot pay the migration fee"),
            "{err}"
        );
        assert_eq!(wallet.meta.known.len(), known_before);
        let left = wallet.migrate_left(&chain, &HashSet::new(), false);
        assert!(
            left.iter().any(|row| row.scheme == SchemeId::MlDsa65
                && row.reason == "dust"
                && row.feathers == dust),
            "{left:?}"
        );
    }

    #[test]
    fn early_migrate_moves_healthy_falcon_before_activation() {
        use canary_consensus::{Chain, NetworkParams, Script};

        let params = NetworkParams::devnet();
        let mut chain = Chain::open(params.clone());
        assert!(!chain.ladder_active());
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp(params.hrp);
        let falcon = wallet.new_address(SchemeId::Falcon512).unwrap();
        let falcon_script = script_from_address(&falcon).unwrap();
        mine_to(&mut chain, falcon_script.clone(), 1);
        mine_to(&mut chain, falcon_script.clone(), 2);
        mine_to(&mut chain, falcon_script.clone(), 3);
        mine_to(&mut chain, falcon_script, 4);
        let err = wallet
            .migrate(&chain, false, &HashSet::new(), false)
            .expect_err("automatic migrate leaves healthy coins");
        assert!(err.to_string().contains("nothing to migrate"), "{err}");
        let (moved, dest) = wallet
            .migrate(&chain, false, &HashSet::new(), true)
            .expect("early migrate works before activation");
        assert!(moved
            .inputs
            .iter()
            .all(|input| matches!(input.witness, canary_consensus::Witness::Standard { .. })));
        let dest_script = script_from_address(&dest).unwrap();
        assert!(matches!(
            dest_script,
            Script::PayToKey {
                scheme: SchemeId::MlDsa65,
                ..
            }
        ));
        let sink = Script::PayToKey {
            scheme: SchemeId::MlDsa65,
            pk_hash: canary_primitives::Hash([9; 32]),
            backup_hash: canary_primitives::Hash([8; 32]),
        };
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain.mine(sink.clone(), 5, time, vec![moved], 48).unwrap();
        chain.consider(block, time).unwrap();
        // The tip coinbase is still immature after the first batch. Mine once
        // more and sweep the rest.
        mine_to(&mut chain, sink.clone(), 6);
        let (rest, _) = wallet
            .migrate(&chain, false, &HashSet::new(), true)
            .expect("early migrate sweeps the remaining active-scheme coin");
        let time = chain.tip_time() + params.target_spacing_ms;
        let block = chain.mine(sink, 7, time, vec![rest], 48).unwrap();
        chain.consider(block, time).unwrap();
        let falcon_left = wallet
            .meta
            .known
            .iter()
            .filter(|known| known.scheme == SchemeId::Falcon512 as u8)
            .flat_map(|known| chain.unspent(&script_of(known)))
            .filter(|(_, item)| item.token.is_none())
            .count();
        assert_eq!(falcon_left, 0);
        let mldsa_held = wallet
            .meta
            .known
            .iter()
            .filter(|known| known.scheme == SchemeId::MlDsa65 as u8)
            .flat_map(|known| chain.unspent(&script_of(known)))
            .filter(|(_, item)| item.token.is_none())
            .count();
        assert!(mldsa_held > 0);
        let known_before = wallet.meta.known.len();
        let err = wallet
            .migrate(&chain, false, &HashSet::new(), true)
            .expect_err("nothing left on the active scheme");
        assert!(
            err.to_string()
                .contains("no coins on the active scheme to move"),
            "{err}"
        );
        assert_eq!(wallet.meta.known.len(), known_before);
    }

    #[test]
    fn early_migrate_with_no_coins_creates_no_address() {
        use canary_consensus::{Chain, NetworkParams};

        let params = NetworkParams::devnet();
        let chain = Chain::open(params.clone());
        let (mut wallet, _) = Wallet::create("pw", KdfParams::fast_for_tests()).unwrap();
        wallet.set_hrp(params.hrp);
        wallet.new_address(SchemeId::Falcon512).unwrap();
        let known_before = wallet.meta.known.len();
        let err = wallet
            .migrate(&chain, false, &HashSet::new(), true)
            .expect_err("empty wallet has nothing to move");
        assert!(
            err.to_string()
                .contains("no coins on the active scheme to move"),
            "{err}"
        );
        assert_eq!(wallet.meta.known.len(), known_before);
        let err = wallet
            .migrate(&chain, false, &HashSet::new(), false)
            .expect_err("empty sweep");
        assert!(err.to_string().contains("nothing to migrate"), "{err}");
        assert_eq!(wallet.meta.known.len(), known_before);
    }
}

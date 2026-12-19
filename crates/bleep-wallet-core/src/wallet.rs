//! # Wallet
//!
//! Argon2id + AES-256-GCM encryption-at-rest for the signing key.
//!
//! ## Key storage model
//! ```text
//! EncryptedWallet.signing_key  ← AES-256-GCM ciphertext of signing key
//!                                Layout: ["BWK3" || salt(16) || nonce(12) ||
//!                                         ciphertext || tag(16)]
//! ```
//!
//! New wallet keys use Argon2id (64 MiB, three passes) and AES-256-GCM with the
//! derived account address as associated data. Older BWK2 and legacy wallet
//! files are unlocked only through `WalletManager::unlock_signing_key`, which
//! upgrades them to BWK3 before returning the secret.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use aes_gcm::{
    aead::{Aead, KeyInit, OsRng, Payload},
    Aes256Gcm, Key, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use pqcrypto_mlkem::mlkem1024;
use pqcrypto_traits::kem::PublicKey as KemPublicKey;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use zeroize::{Zeroize, Zeroizing};

const ENCRYPTED_KEY_MAGIC: &[u8; 4] = b"BWK3";
const ARGON2_V2_MAGIC: &[u8; 4] = b"BWK2";
const ARGON2_SALT_LEN: usize = 16;
const AES_GCM_NONCE_LEN: usize = 12;
const ARGON2_V2_MEMORY_KIB: u32 = 19 * 1024;
const ARGON2_V2_ITERATIONS: u32 = 2;
const ARGON2_MEMORY_KIB: u32 = 64 * 1024;
const ARGON2_ITERATIONS: u32 = 3;
const MAX_WALLET_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_WALLETS: usize = 256;
const MIN_NEW_PASSWORD_CHARS: usize = 12;
const LEGACY_DERIVATION_VERSION: u8 = 1;
const MNEMONIC_DERIVATION_VERSION: u8 = 2;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum KeyProtection {
    Argon2id,
    PlaintextDev,
    #[default]
    Legacy,
}

// ─── EncryptedWallet ──────────────────────────────────────────────────────────

/// One wallet record persisted to disk.
///
/// `falcon_keys`  — legacy field name for the transaction public key.
/// `kyber_keys`   — optional ML-KEM-1024 public key (empty for mnemonic wallets
///                  until deterministic KEM recovery is implemented).
/// `signing_key`  — AES-256-GCM encrypted transaction signing key, or empty for
///                  watch-only records.
#[derive(Serialize, Deserialize)]
pub struct EncryptedWallet {
    /// Transaction public key bytes.
    pub falcon_keys: Vec<u8>,
    /// Optional ML-KEM-1024 public-key metadata. No ML-KEM secret key is stored,
    /// and this field is not used for transaction signing or authentication.
    pub kyber_keys: Vec<u8>,
    /// Protected transaction signing-key bytes. Encrypted wallets use the BWK3
    /// envelope; raw key bytes are allowed only under isolated dev/test policy.
    /// Empty if no signing key is stored.
    #[serde(default)]
    signing_key: Vec<u8>,
    /// How `signing_key` is protected. Missing values identify legacy wallet files.
    #[serde(default)]
    key_protection: KeyProtection,
    /// Key derivation and signature scheme version (1 = legacy, 2 = mnemonic SLH-DSA).
    #[serde(default = "legacy_derivation_version")]
    pub derivation_version: u8,
    /// Persisted wallet balance as a decimal string.
    #[serde(default = "default_balance")]
    pub balance: String,
    /// Versioned BLEEP account address derived from `falcon_keys`.
    pub address: String,
    /// Human-readable label (optional).
    pub label: Option<String>,
}

impl std::fmt::Debug for EncryptedWallet {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EncryptedWallet")
            .field("falcon_keys_len", &self.falcon_keys.len())
            .field("kyber_keys_len", &self.kyber_keys.len())
            .field("signing_key", &"<redacted>")
            .field("key_protection", &self.key_protection)
            .field("derivation_version", &self.derivation_version)
            .field("balance", &self.balance)
            .field("address", &self.address)
            .field("label", &self.label)
            .finish()
    }
}

impl Drop for EncryptedWallet {
    fn drop(&mut self) {
        self.signing_key.zeroize();
    }
}

impl EncryptedWallet {
    // ── Constructors ──────────────────────────────────────────────────────────

    /// Create a watch-only BLEEP1 wallet record from a validated transaction key.
    pub fn new(falcon_keys: Vec<u8>, kyber_keys: Vec<u8>) -> Result<Self, Box<dyn Error>> {
        let address = Self::derive_address(&falcon_keys);
        validate_wallet_public_fields(
            &falcon_keys,
            &kyber_keys,
            LEGACY_DERIVATION_VERSION,
            &address,
        )?;
        Ok(Self {
            falcon_keys,
            kyber_keys,
            signing_key: vec![],
            key_protection: KeyProtection::Legacy,
            derivation_version: LEGACY_DERIVATION_VERSION,
            balance: default_balance(),
            address,
            label: None,
        })
    }

    /// Create a wallet and immediately encrypt the secret key.
    ///
    /// New passwords must contain at least 12 characters and are processed with Argon2id.
    pub fn with_signing_key_encrypted(
        falcon_pk: Vec<u8>,
        falcon_sk: &[u8],
        kyber_keys: Vec<u8>,
        password: &str,
    ) -> Result<Self, Box<dyn Error>> {
        let address = Self::derive_address(&falcon_pk);
        validate_wallet_public_fields(
            &falcon_pk,
            &kyber_keys,
            LEGACY_DERIVATION_VERSION,
            &address,
        )?;
        validate_signing_keypair(
            &falcon_pk,
            falcon_sk,
            &address,
            LEGACY_DERIVATION_VERSION,
        )?;
        let signing_key = encrypt_key(falcon_sk, password, &address)?;
        Ok(Self {
            falcon_keys: falcon_pk,
            kyber_keys,
            signing_key,
            key_protection: KeyProtection::Argon2id,
            derivation_version: LEGACY_DERIVATION_VERSION,
            balance: default_balance(),
            address,
            label: None,
        })
    }

    /// Store a signing key in plaintext for explicitly enabled development networks only.
    pub fn with_signing_key_plaintext_dev(
        falcon_pk: Vec<u8>,
        falcon_sk: &[u8],
        kyber_keys: Vec<u8>,
    ) -> Result<Self, Box<dyn Error>> {
        if !plaintext_dev_mode_enabled() {
            return Err(
                "Plaintext wallet mode requires explicit isolated-dev opt-in"
                    .into(),
            );
        }
        let address = Self::derive_address(&falcon_pk);
        validate_wallet_public_fields(
            &falcon_pk,
            &kyber_keys,
            LEGACY_DERIVATION_VERSION,
            &address,
        )?;
        validate_signing_keypair(
            &falcon_pk,
            falcon_sk,
            &address,
            LEGACY_DERIVATION_VERSION,
        )?;
        Ok(Self {
            falcon_keys: falcon_pk,
            kyber_keys,
            signing_key: falcon_sk.to_vec(),
            key_protection: KeyProtection::PlaintextDev,
            derivation_version: LEGACY_DERIVATION_VERSION,
            balance: default_balance(),
            address,
            label: None,
        })
    }

    /// Create an encrypted version-2 wallet from a deterministic SLH-DSA keypair.
    pub fn with_mnemonic_key_encrypted(
        public_key: Vec<u8>,
        secret_key: &[u8],
        kyber_keys: Vec<u8>,
        password: &str,
    ) -> Result<Self, Box<dyn Error>> {
        let address = bleep_crypto::derive_account_address_v2(&public_key);
        validate_wallet_public_fields(
            &public_key,
            &kyber_keys,
            MNEMONIC_DERIVATION_VERSION,
            &address,
        )?;
        validate_signing_keypair(
            &public_key,
            secret_key,
            &address,
            MNEMONIC_DERIVATION_VERSION,
        )?;
        let signing_key = encrypt_key(secret_key, password, &address)?;
        Ok(Self {
            falcon_keys: public_key,
            kyber_keys,
            signing_key,
            key_protection: KeyProtection::Argon2id,
            derivation_version: MNEMONIC_DERIVATION_VERSION,
            balance: default_balance(),
            address,
            label: None,
        })
    }

    /// Store a deterministic version-2 SLH-DSA key in plaintext on explicit dev/test networks.
    pub fn with_mnemonic_key_plaintext_dev(
        public_key: Vec<u8>,
        secret_key: &[u8],
        kyber_keys: Vec<u8>,
    ) -> Result<Self, Box<dyn Error>> {
        if !plaintext_dev_mode_enabled() {
            return Err(
                "Plaintext wallet mode requires explicit isolated-dev opt-in"
                    .into(),
            );
        }
        let address = bleep_crypto::derive_account_address_v2(&public_key);
        validate_wallet_public_fields(
            &public_key,
            &kyber_keys,
            MNEMONIC_DERIVATION_VERSION,
            &address,
        )?;
        validate_signing_keypair(
            &public_key,
            secret_key,
            &address,
            MNEMONIC_DERIVATION_VERSION,
        )?;
        Ok(Self {
            falcon_keys: public_key,
            kyber_keys,
            signing_key: secret_key.to_vec(),
            key_protection: KeyProtection::PlaintextDev,
            derivation_version: MNEMONIC_DERIVATION_VERSION,
            balance: default_balance(),
            address,
            label: None,
        })
    }

    // ── Key encryption / decryption ───────────────────────────────────────────

    /// Encrypt and store `sk_bytes` as the wallet's signing key.
    ///
    /// Replaces any previously stored signing key ciphertext.
    pub fn lock(&mut self, sk_bytes: &[u8], password: &str) -> Result<(), Box<dyn Error>> {
        validate_signing_keypair(
            &self.falcon_keys,
            sk_bytes,
            &self.address,
            self.derivation_version,
        )?;
        let encrypted = encrypt_key(sk_bytes, password, &self.address)?;
        self.signing_key.zeroize();
        self.signing_key = encrypted;
        self.key_protection = KeyProtection::Argon2id;
        Ok(())
    }

    /// Decrypt and return the plaintext signing key bytes.
    ///
    /// Returns `Err` if no signing key is stored, if decryption fails
    /// (wrong password), or if the ciphertext is malformed.
    pub fn unlock(&self, password: &str) -> Result<Zeroizing<Vec<u8>>, Box<dyn Error>> {
        if self.signing_key.is_empty() {
            return Err("No signing key stored in this wallet".into());
        }
        let plaintext = match self.key_protection {
            KeyProtection::Argon2id if self.signing_key.starts_with(ARGON2_V2_MAGIC) => {
                return Err(
                    "BWK2 wallet keys must be upgraded via WalletManager::unlock_signing_key".into(),
                );
            }
            KeyProtection::Argon2id => decrypt_key(&self.signing_key, password, &self.address)?,
            KeyProtection::PlaintextDev if plaintext_dev_mode_enabled() => {
                Zeroizing::new(self.signing_key.clone())
            }
            KeyProtection::PlaintextDev => {
                return Err(
                    "Plaintext wallet unlock is disabled outside isolated development mode".into(),
                );
            }
            KeyProtection::Legacy => {
                return Err(
                    "Legacy wallet keys must be upgraded via WalletManager::unlock_signing_key"
                        .into(),
                );
            }
        };
        validate_signing_keypair(
            &self.falcon_keys,
            &plaintext,
            &self.address,
            self.derivation_version,
        )?;
        Ok(plaintext)
    }

    // ── Address derivation ────────────────────────────────────────────────────

    /// Derive the legacy BLEEP1 account address from its public key.
    pub fn derive_address(public_key: &[u8]) -> String {
        bleep_crypto::derive_account_address(public_key)
    }

    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn pk_short(&self) -> String {
        hex::encode(&self.falcon_keys[..self.falcon_keys.len().min(8)])
    }

    /// Returns `true` if a (possibly encrypted) signing key is stored.
    pub fn can_sign(&self) -> bool {
        !self.signing_key.is_empty()
    }

    pub fn is_plaintext_dev(&self) -> bool {
        self.key_protection == KeyProtection::PlaintextDev
    }

    /// Check serialized wallet metadata before it can be used for signing.
    pub fn validate(&self) -> Result<(), Box<dyn Error>> {
        validate_wallet_public_fields(
            &self.falcon_keys,
            &self.kyber_keys,
            self.derivation_version,
            &self.address,
        )?;
        if self.signing_key.is_empty() && self.key_protection != KeyProtection::Legacy {
            return Err("Wallet key protection metadata requires a signing key".into());
        }
        if !self.signing_key.is_empty() {
            match self.key_protection {
                KeyProtection::Argon2id => validate_encrypted_key_blob(&self.signing_key)?,
                KeyProtection::PlaintextDev | KeyProtection::Legacy => {
                    if self.signing_key.len() < AES_GCM_NONCE_LEN + 16 {
                        return Err("Wallet signing key blob is too short".into());
                    }
                }
            }
        }
        Ok(())
    }

    fn unlock_for_migration(&self, password: &str) -> Result<Zeroizing<Vec<u8>>, Box<dyn Error>> {
        if self.signing_key.is_empty() {
            return Err("No signing key stored in this wallet".into());
        }
        match self.key_protection {
            KeyProtection::Argon2id => decrypt_key(&self.signing_key, password, &self.address),
            KeyProtection::PlaintextDev if plaintext_dev_mode_enabled() => {
                Ok(Zeroizing::new(self.signing_key.clone()))
            }
            KeyProtection::PlaintextDev => {
                Err("Plaintext wallet unlock is disabled outside isolated development mode".into())
            }
            KeyProtection::Legacy => decrypt_legacy_key(&self.signing_key, password, &self.address),
        }
    }

    fn needs_key_upgrade(&self) -> bool {
        self.key_protection == KeyProtection::Legacy
            || self.signing_key.starts_with(ARGON2_V2_MAGIC)
    }
}

pub fn plaintext_dev_mode_enabled() -> bool {
    let enabled = std::env::var("BLEEP_WALLET_PLAINTEXT_DEV")
        .map(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true"))
        .unwrap_or(false);
    let network = std::env::var("BLEEP_NETWORK_MODE").unwrap_or_default();
    let single_node = std::env::var("BLEEP_SINGLE_NODE_DEV_MODE")
        .map(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true"))
        .unwrap_or(false);
    let seeds = std::env::var("BLEEP_P2P_SEEDS").unwrap_or_default();
    let listen_addr = std::env::var("BLEEP_P2P_LISTEN_ADDR").unwrap_or_default();
    plaintext_dev_mode_allowed(enabled, &network, single_node, &seeds, &listen_addr)
}

fn plaintext_dev_mode_allowed(
    opted_in: bool,
    network: &str,
    single_node: bool,
    seeds: &str,
    listen_addr: &str,
) -> bool {
    let no_seeds = !seeds.split(',').any(|seed| !seed.trim().is_empty());
    let loopback_listener = listen_addr
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|address| address.ip().is_loopback());
    opted_in
        && single_node
        && no_seeds
        && loopback_listener
        && is_dev_or_test_network(network)
}

fn is_dev_or_test_network(network: &str) -> bool {
    matches!(
        network.trim().to_ascii_lowercase().as_str(),
        "dev" | "development" | "test"
    )
}

/// Derive an AES-256 key with the KDF parameters encoded by the envelope magic.
fn derive_aes_key(
    password: &str,
    salt: &[u8],
    magic: &[u8; 4],
) -> Result<Zeroizing<[u8; 32]>, Box<dyn Error>> {
    if password.is_empty() {
        return Err("Wallet password must not be empty".into());
    }
    let (memory_kib, iterations) = if magic == ENCRYPTED_KEY_MAGIC {
        (ARGON2_MEMORY_KIB, ARGON2_ITERATIONS)
    } else if magic == ARGON2_V2_MAGIC {
        (ARGON2_V2_MEMORY_KIB, ARGON2_V2_ITERATIONS)
    } else {
        return Err("Unsupported encrypted wallet key version".into());
    };
    let params = Params::new(memory_kib, iterations, 1, Some(32))
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    Ok(key)
}

fn validate_encrypted_key_blob(blob: &[u8]) -> Result<(), Box<dyn Error>> {
    let recognized_magic = blob.starts_with(ENCRYPTED_KEY_MAGIC)
        || blob.starts_with(ARGON2_V2_MAGIC);
    let minimum_len = ENCRYPTED_KEY_MAGIC.len() + ARGON2_SALT_LEN + AES_GCM_NONCE_LEN + 16;
    if !recognized_magic || blob.len() < minimum_len {
        return Err("Invalid encrypted wallet key envelope".into());
    }
    Ok(())
}

/// The pre-Argon2 key derivation is retained only for unlocking legacy files.
fn derive_legacy_aes_key(password: &str, address: &str) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::new();
    h.update(password.as_bytes());
    h.update(address.as_bytes());
    Zeroizing::new(h.finalize().into())
}

/// Encrypt `plaintext` with Argon2id and AES-256-GCM.
///
/// Returns `BWK3 || salt(16) || nonce(12) || ciphertext || tag(16)`.
pub fn encrypt_key(
    plaintext: &[u8],
    password: &str,
    address: &str,
) -> Result<Vec<u8>, Box<dyn Error>> {
    if password.chars().count() < MIN_NEW_PASSWORD_CHARS {
        return Err(format!(
            "New wallet passwords must contain at least {MIN_NEW_PASSWORD_CHARS} characters"
        )
        .into());
    }
    encrypt_key_with_legacy_password(plaintext, password, address)
}

/// Re-encrypt a verified existing secret while preserving its legacy password.
/// New wallet creation must use `encrypt_key`, which enforces the current
/// password-strength minimum. Password changes use `encrypt_key` with a new
/// password before the old envelope is replaced.
fn encrypt_key_with_legacy_password(
    plaintext: &[u8],
    password: &str,
    address: &str,
) -> Result<Vec<u8>, Box<dyn Error>> {
    if password.is_empty() {
        return Err("Wallet password must not be empty".into());
    }
    let mut salt = [0u8; ARGON2_SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let aes_key = derive_aes_key(password, &salt, ENCRYPTED_KEY_MAGIC)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(aes_key.as_ref()));
    let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: address.as_bytes(),
            },
        )
        .map_err(|e| format!("AES-GCM encrypt failed: {}", e))?;

    let mut out = Vec::with_capacity(
        ENCRYPTED_KEY_MAGIC.len() + salt.len() + nonce_bytes.len() + ciphertext.len(),
    );
    out.extend_from_slice(ENCRYPTED_KEY_MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt a BWK2 or BWK3 encrypted signing-key envelope.
pub fn decrypt_key(
    blob: &[u8],
    password: &str,
    address: &str,
) -> Result<Zeroizing<Vec<u8>>, Box<dyn Error>> {
    if password.is_empty() {
        return Err("Wallet password must not be empty".into());
    }
    validate_encrypted_key_blob(blob)?;
    let magic = if blob.starts_with(ENCRYPTED_KEY_MAGIC) {
        ENCRYPTED_KEY_MAGIC
    } else {
        ARGON2_V2_MAGIC
    };
    let salt_start = magic.len();
    let nonce_start = salt_start + ARGON2_SALT_LEN;
    let ciphertext_start = nonce_start + AES_GCM_NONCE_LEN;
    let salt = &blob[salt_start..nonce_start];
    let nonce_bytes = &blob[nonce_start..ciphertext_start];
    let ciphertext = &blob[ciphertext_start..];
    let nonce = Nonce::from_slice(nonce_bytes);
    let aes_key = derive_aes_key(password, salt, magic)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(aes_key.as_ref()));

    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: address.as_bytes(),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| "AES-GCM decryption failed — wrong password or corrupted key".into())
}

fn decrypt_legacy_key(
    blob: &[u8],
    password: &str,
    address: &str,
) -> Result<Zeroizing<Vec<u8>>, Box<dyn Error>> {
    if password.is_empty() {
        return Err("Wallet password must not be empty".into());
    }
    if blob.len() < AES_GCM_NONCE_LEN + 16 {
        return Err("Legacy wallet key blob is invalid".into());
    }
    let (nonce_bytes, ciphertext) = blob.split_at(AES_GCM_NONCE_LEN);
    let aes_key = derive_legacy_aes_key(password, address);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(aes_key.as_ref()));
    cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
        .map(Zeroizing::new)
        .map_err(|_| "Legacy wallet decryption failed — wrong password or corrupted key".into())
}

fn validate_wallet_public_fields(
    transaction_public_key: &[u8],
    mlkem_public_key: &[u8],
    derivation_version: u8,
    address: &str,
) -> Result<(), Box<dyn Error>> {
    if transaction_public_key.len() != 64 {
        return Err(format!(
            "Transaction public key must be 64 bytes, got {}",
            transaction_public_key.len()
        )
        .into());
    }
    let expected_address = match derivation_version {
        LEGACY_DERIVATION_VERSION => bleep_crypto::derive_account_address(transaction_public_key),
        MNEMONIC_DERIVATION_VERSION => {
            bleep_crypto::derive_account_address_v2(transaction_public_key)
        }
        other => return Err(format!("Unsupported derivation version {other}").into()),
    };
    if expected_address != address {
        return Err("Wallet address does not match its transaction public key/version".into());
    }

    if !mlkem_public_key.is_empty() {
        if mlkem_public_key.len() != mlkem1024::public_key_bytes() {
            return Err(format!(
                "ML-KEM-1024 public key must be {} bytes, got {}",
                mlkem1024::public_key_bytes(),
                mlkem_public_key.len()
            )
            .into());
        }
        mlkem1024::PublicKey::from_bytes(mlkem_public_key)
            .map_err(|error| format!("Invalid ML-KEM-1024 public key: {error:?}"))?;
    }
    Ok(())
}

fn validate_signing_keypair(
    transaction_public_key: &[u8],
    signing_key: &[u8],
    address: &str,
    derivation_version: u8,
) -> Result<(), Box<dyn Error>> {
    validate_wallet_public_fields(transaction_public_key, &[], derivation_version, address)?;
    let challenge = b"BLEEP wallet signing-key consistency check v1";
    let signature = bleep_crypto::tx_signer::sign_tx_payload_for_address(
        challenge,
        signing_key,
        address,
    )
    .map_err(|error| format!("Signing key is invalid: {error}"))?;
    if !bleep_crypto::tx_signer::verify_tx_signature_for_address(
        challenge,
        &signature,
        transaction_public_key,
        address,
    ) {
        return Err("Signing key does not match the wallet transaction public key".into());
    }
    Ok(())
}

fn default_balance() -> String {
    "0".to_string()
}

fn legacy_derivation_version() -> u8 {
    LEGACY_DERIVATION_VERSION
}

// ─── WalletManager ────────────────────────────────────────────────────────────

/// Manages a collection of wallets persisted as JSON.
///
/// Default path: `~/.bleep/wallets.json`
pub struct WalletManager {
    wallets: Vec<EncryptedWallet>,
    path: Option<PathBuf>,
}

impl WalletManager {
    pub fn load_or_create() -> Result<Self, Box<dyn Error>> {
        Self::load_or_create_at(Self::default_path())
    }

    pub fn load_or_create_at<P: AsRef<Path>>(path: P) -> Result<Self, Box<dyn Error>> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            Self::create_private_dir_all(parent)?;
        }
        let mut wallets = if path.exists() {
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink() || !metadata.is_file() {
                return Err("Wallet path must be a regular file, not a symlink".into());
            }
            if metadata.len() > MAX_WALLET_FILE_BYTES {
                return Err("Wallet file exceeds the configured size limit".into());
            }
            Self::ensure_private_file_permissions(&path, &metadata)?;
            let raw = Zeroizing::new(fs::read_to_string(&path)?);
            serde_json::from_str::<Vec<EncryptedWallet>>(&raw)?
        } else {
            Vec::new()
        };
        if wallets.len() > MAX_WALLETS {
            return Err(format!("Wallet file exceeds the {MAX_WALLETS}-wallet limit").into());
        }

        // Earlier CLI builds copied the SLH-DSA public key into the optional
        // ML-KEM field. It is not a KEM key; clear only that recognizable bad
        // value so existing signing wallets remain recoverable.
        let mut repaired_legacy_kem_metadata = false;
        for wallet in &mut wallets {
            if wallet.kyber_keys.len() == 64 && wallet.kyber_keys == wallet.falcon_keys {
                wallet.kyber_keys.zeroize();
                wallet.kyber_keys.clear();
                repaired_legacy_kem_metadata = true;
            }
            wallet.validate()?;
        }
        Self::validate_derivation_versions(&wallets)?;
        log::info!(
            "WalletManager: loaded {} wallets from {:?}",
            wallets.len(),
            path
        );
        let manager = Self {
            wallets,
            path: Some(path),
        };
        if repaired_legacy_kem_metadata {
            manager.persist()?;
        }
        Ok(manager)
    }

    pub fn save_wallet(&mut self, wallet: EncryptedWallet) -> Result<(), Box<dyn Error>> {
        wallet.validate()?;
        if self.wallets.iter().any(|w| w.address == wallet.address) {
            log::warn!("Wallet {} already exists, skipping", wallet.address);
            return Ok(());
        }
        if self.wallets.len() >= MAX_WALLETS {
            return Err(format!("Wallet file is limited to {MAX_WALLETS} wallets").into());
        }
        if let Some(existing) = self.wallets.first() {
            if existing.derivation_version != wallet.derivation_version {
                return Err(format!(
                    "Cannot mix wallet derivation versions {} and {} in one wallet file",
                    existing.derivation_version, wallet.derivation_version
                )
                .into());
            }
        }
        self.wallets.push(wallet);
        self.persist()
    }

    fn validate_derivation_versions(wallets: &[EncryptedWallet]) -> Result<(), Box<dyn Error>> {
        if let Some(first) = wallets.first() {
            if !matches!(
                first.derivation_version,
                LEGACY_DERIVATION_VERSION | MNEMONIC_DERIVATION_VERSION
            ) {
                return Err(format!(
                    "Unsupported wallet derivation version {}",
                    first.derivation_version
                )
                .into());
            }
            if wallets
                .iter()
                .any(|wallet| wallet.derivation_version != first.derivation_version)
            {
                return Err("Wallet file contains mixed derivation versions".into());
            }
        }
        Ok(())
    }

    pub fn list_wallets(&self) -> &[EncryptedWallet] {
        &self.wallets
    }

    pub fn find_by_address(&self, address: &str) -> Option<&EncryptedWallet> {
        self.wallets.iter().find(|w| w.address == address)
    }

    /// Unlock one wallet. Legacy SHA3-derived and BWK2 files are immediately
    /// re-encrypted with the current BWK3 Argon2id settings and persisted.
    pub fn unlock_signing_key(
        &mut self,
        address: &str,
        password: &str,
    ) -> Result<Zeroizing<Vec<u8>>, Box<dyn Error>> {
        let index = self
            .wallets
            .iter()
            .position(|wallet| wallet.address == address)
            .ok_or_else(|| format!("Wallet {address} was not found"))?;
        let plaintext = self.wallets[index].unlock_for_migration(password)?;
        let wallet = &self.wallets[index];
        validate_signing_keypair(
            &wallet.falcon_keys,
            &plaintext,
            &wallet.address,
            wallet.derivation_version,
        )?;
        if wallet.needs_key_upgrade() {
            let upgraded = encrypt_key_with_legacy_password(&plaintext, password, &wallet.address)?;
            let wallet = &mut self.wallets[index];
            wallet.signing_key.zeroize();
            wallet.signing_key = upgraded;
            wallet.key_protection = KeyProtection::Argon2id;
            self.persist()?;
        }
        Ok(plaintext)
    }

    /// Change the wallet password using a fresh BWK3 envelope.
    pub fn change_signing_key_password(
        &mut self,
        address: &str,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), Box<dyn Error>> {
        let index = self
            .wallets
            .iter()
            .position(|wallet| wallet.address == address)
            .ok_or_else(|| format!("Wallet {address} was not found"))?;
        let plaintext = self.wallets[index].unlock_for_migration(current_password)?;
        let wallet = &self.wallets[index];
        validate_signing_keypair(
            &wallet.falcon_keys,
            &plaintext,
            &wallet.address,
            wallet.derivation_version,
        )?;
        let encrypted = encrypt_key(&plaintext, new_password, &wallet.address)?;
        let wallet = &mut self.wallets[index];
        wallet.signing_key.zeroize();
        wallet.signing_key = encrypted;
        wallet.key_protection = KeyProtection::Argon2id;
        self.persist()
    }

    pub fn remove_wallet(&mut self, address: &str) -> Result<bool, Box<dyn Error>> {
        let before = self.wallets.len();
        self.wallets.retain(|w| w.address != address);
        if self.wallets.len() < before {
            self.persist()?;
        }
        Ok(self.wallets.len() < before)
    }

    pub fn update_balance(
        &mut self,
        address: &str,
        balance: impl Into<String>,
    ) -> Result<bool, Box<dyn Error>> {
        let Some(wallet) = self.wallets.iter_mut().find(|w| w.address == address) else {
            return Ok(false);
        };

        wallet.balance = balance.into();
        self.persist()?;
        Ok(true)
    }

    fn persist(&self) -> Result<(), Box<dyn Error>> {
        if let Some(path) = &self.path {
            let json = Zeroizing::new(serde_json::to_string_pretty(&self.wallets)?);
            if let Some(parent) = path.parent() {
                Self::create_private_dir_all(parent)?;
            }
            let temp_path = Self::temporary_path(path);
            let result = (|| -> Result<(), Box<dyn Error>> {
                let mut options = OpenOptions::new();
                options.write(true).create_new(true);
                Self::set_private_file_mode(&mut options);
                let mut file = options.open(&temp_path)?;
                file.write_all(json.as_bytes())?;
                file.sync_all()?;
                fs::rename(&temp_path, path)?;
                #[cfg(unix)]
                if let Some(parent) = path.parent() {
                    fs::File::open(parent)?.sync_all()?;
                }
                Ok(())
            })();
            if result.is_err() {
                let _ = fs::remove_file(&temp_path);
            }
            result?;
        }
        Ok(())
    }

    fn temporary_path(path: &Path) -> PathBuf {
        let nonce = rand::random::<u64>();
        let mut temp_name = path.file_name().unwrap_or_default().to_os_string();
        temp_name.push(format!(".{}.{}.tmp", std::process::id(), nonce));
        path.with_file_name(temp_name)
    }

    #[cfg(unix)]
    fn set_private_file_mode(options: &mut OpenOptions) {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    #[cfg(not(unix))]
    fn set_private_file_mode(_options: &mut OpenOptions) {}

    #[cfg(unix)]
    fn create_private_dir_all(path: &Path) -> Result<(), Box<dyn Error>> {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(path)?;
        Ok(())
    }

    #[cfg(not(unix))]
    fn create_private_dir_all(path: &Path) -> Result<(), Box<dyn Error>> {
        fs::create_dir_all(path)?;
        Ok(())
    }

    #[cfg(unix)]
    fn ensure_private_file_permissions(
        path: &Path,
        metadata: &fs::Metadata,
    ) -> Result<(), Box<dyn Error>> {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn ensure_private_file_permissions(
        _path: &Path,
        _metadata: &fs::Metadata,
    ) -> Result<(), Box<dyn Error>> {
        Ok(())
    }

    fn default_path() -> PathBuf {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home).join(".bleep").join("wallets.json")
    }
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use pqcrypto_traits::kem::PublicKey as _;

    fn legacy_keypair() -> (Vec<u8>, Vec<u8>) {
        bleep_crypto::tx_signer::generate_tx_keypair()
    }

    fn mnemonic_keypair(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        bleep_crypto::derive_tx_keypair(seed).expect("derive test SLH-DSA keypair")
    }

    fn encrypt_v2_envelope(plaintext: &[u8], password: &str, address: &str) -> Vec<u8> {
        let mut salt = [0u8; ARGON2_SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let aes_key = derive_aes_key(password, &salt, ARGON2_V2_MAGIC).unwrap();
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(aes_key.as_ref()));
        let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: address.as_bytes(),
                },
            )
            .unwrap();
        [
            ARGON2_V2_MAGIC.as_slice(),
            salt.as_slice(),
            nonce_bytes.as_slice(),
            ciphertext.as_slice(),
        ]
        .concat()
    }

    fn encrypt_legacy_envelope(plaintext: &[u8], password: &str, address: &str) -> Vec<u8> {
        let aes_key = derive_legacy_aes_key(password, address);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(aes_key.as_ref()));
        let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &[],
                },
            )
            .unwrap();
        [nonce_bytes.as_slice(), ciphertext.as_slice()].concat()
    }

    #[test]
    fn encrypt_decrypt_roundtrip_and_address_binding() {
        let secret = b"sample signing secret material";
        let password = "correct-horse-battery-staple";
        let address = "BLEEP1deadbeef0000000000000000000000000000";
        let blob = encrypt_key(secret, password, address).unwrap();
        assert!(blob.starts_with(ENCRYPTED_KEY_MAGIC));
        assert_eq!(decrypt_key(&blob, password, address).unwrap().as_slice(), secret);
        assert!(decrypt_key(&blob, password, "BLEEP1wrong-address").is_err());
    }

    #[test]
    fn new_wallet_passwords_require_minimum_length() {
        assert!(encrypt_key(b"key", "short", "test-address").is_err());
        assert!(encrypt_key(b"key", "long-enough-password", "test-address").is_ok());
        assert!(decrypt_key(b"invalid", "", "test-address").is_err());
    }

    #[test]
    fn salt_and_nonce_are_random_for_each_encryption() {
        let first = encrypt_key(b"same key", "long-enough-password", "BLEEP1test").unwrap();
        let second = encrypt_key(b"same key", "long-enough-password", "BLEEP1test").unwrap();
        assert_ne!(first, second);
        let salt_start = ENCRYPTED_KEY_MAGIC.len();
        let salt_end = salt_start + ARGON2_SALT_LEN;
        assert_ne!(&first[salt_start..salt_end], &second[salt_start..salt_end]);
    }

    #[test]
    fn plaintext_storage_requires_an_isolated_single_node_dev_network() {
        assert!(plaintext_dev_mode_allowed(
            true,
            "dev",
            true,
            "",
            "127.0.0.1:7700"
        ));
        assert!(plaintext_dev_mode_allowed(
            true,
            "test",
            true,
            "",
            "[::1]:7700"
        ));
        assert!(!plaintext_dev_mode_allowed(
            true,
            "testnet",
            true,
            "",
            "127.0.0.1:7700"
        ));
        assert!(!plaintext_dev_mode_allowed(
            true,
            "test",
            false,
            "",
            "127.0.0.1:7700"
        ));
        assert!(!plaintext_dev_mode_allowed(
            true,
            "dev",
            true,
            "198.51.100.1:7700",
            "127.0.0.1:7700"
        ));
        assert!(!plaintext_dev_mode_allowed(
            true,
            "dev",
            true,
            "",
            "0.0.0.0:7700"
        ));
    }

    #[test]
    fn wallet_constructors_validate_public_key_address_kem_and_signing_key_binding() {
        let (public_key, secret_key) = legacy_keypair();
        let wrong_secret = legacy_keypair().1;
        assert!(EncryptedWallet::with_signing_key_encrypted(
            public_key.clone(),
            &wrong_secret,
            vec![],
            "long-enough-password"
        )
        .is_err());

        let (mlkem_public, _mlkem_secret) = mlkem1024::keypair();
        let wallet = EncryptedWallet::with_signing_key_encrypted(
            public_key.clone(),
            &secret_key,
            mlkem_public.as_bytes().to_vec(),
            "long-enough-password",
        )
        .unwrap();
        assert_eq!(wallet.kyber_keys.as_slice(), mlkem_public.as_bytes());
        assert!(EncryptedWallet::with_signing_key_encrypted(
            public_key,
            &secret_key,
            wallet.falcon_keys.clone(),
            "long-enough-password"
        )
        .is_err());
    }

    #[test]
    fn new_wallet_constructor_validates_watch_only_records() {
        let (public_key, _) = legacy_keypair();
        let watch_only = EncryptedWallet::new(public_key.clone(), vec![]).unwrap();
        assert!(!watch_only.can_sign());
        assert!(EncryptedWallet::new(vec![1, 2, 3], vec![]).is_err());

        let mut tampered = watch_only;
        tampered.address = "BLEEP1deadbeef0000000000000000000000000000".into();
        assert!(tampered.validate().is_err());
    }

    #[test]
    fn wallet_debug_output_redacts_signing_key_bytes() {
        let (public_key, _) = legacy_keypair();
        let mut wallet = EncryptedWallet::new(public_key, vec![]).unwrap();
        wallet.signing_key = b"wallet-debug-secret".to_vec();

        let debug = format!("{wallet:?}");
        assert!(!debug.contains("wallet-debug-secret"));
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn signing_key_roundtrip_uses_valid_address_bound_keys() {
        let (public_key, secret_key) = legacy_keypair();
        let mut wallet = EncryptedWallet::new(public_key, vec![]).unwrap();
        wallet.lock(&secret_key, "long-enough-password").unwrap();
        assert!(wallet.can_sign());
        assert_eq!(
            wallet.unlock("long-enough-password").unwrap().as_slice(),
            secret_key.as_slice()
        );
        assert!(wallet.unlock("incorrect-password").is_err());
    }

    #[test]
    fn mnemonic_wallet_uses_v2_key_and_address_binding() {
        let (public_key, secret_key) = mnemonic_keypair(&[0x42; 32]);
        let wallet = EncryptedWallet::with_mnemonic_key_encrypted(
            public_key.clone(),
            &secret_key,
            vec![],
            "mnemonic-wallet-password",
        )
        .unwrap();
        assert_eq!(wallet.derivation_version, MNEMONIC_DERIVATION_VERSION);
        assert!(wallet.address().starts_with("BLEEP2"));
        assert_eq!(
            wallet.unlock("mnemonic-wallet-password").unwrap().as_slice(),
            secret_key.as_slice()
        );

        let wrong = mnemonic_keypair(&[0x24; 32]).1;
        assert!(EncryptedWallet::with_mnemonic_key_encrypted(
            public_key,
            &wrong,
            vec![],
            "mnemonic-wallet-password"
        )
        .is_err());
    }

    #[test]
    fn legacy_sha3_wallet_unlock_migrates_to_bwk3_and_returns_zeroizing_key() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("wallets.json");
        let password = "legacy";
        let (public_key, secret_key) = legacy_keypair();
        let mut wallet = EncryptedWallet::new(public_key, vec![]).unwrap();
        wallet.signing_key = encrypt_legacy_envelope(&secret_key, password, &wallet.address);
        wallet.key_protection = KeyProtection::Legacy;
        assert!(wallet.unlock(password).is_err());

        let mut manager = WalletManager::load_or_create_at(&path).unwrap();
        let address = wallet.address.clone();
        manager.save_wallet(wallet).unwrap();
        let unlocked = manager.unlock_signing_key(&address, password).unwrap();
        assert_eq!(unlocked.as_slice(), secret_key.as_slice());
        assert!(manager
            .find_by_address(&address)
            .unwrap()
            .signing_key
            .starts_with(ENCRYPTED_KEY_MAGIC));

        let reloaded = WalletManager::load_or_create_at(&path).unwrap();
        assert_eq!(
            reloaded
                .find_by_address(&address)
                .unwrap()
                .unlock(password)
                .unwrap()
                .as_slice(),
            secret_key.as_slice()
        );
    }

    #[test]
    fn weak_password_can_be_rotated_to_a_strong_bwk3_password() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("wallets.json");
        let old_password = "old";
        let new_password = "a-much-stronger-wallet-password";
        let (public_key, secret_key) = legacy_keypair();
        let mut wallet = EncryptedWallet::new(public_key, vec![]).unwrap();
        wallet.signing_key = encrypt_legacy_envelope(&secret_key, old_password, &wallet.address);
        wallet.key_protection = KeyProtection::Legacy;
        let address = wallet.address.clone();

        let mut manager = WalletManager::load_or_create_at(&path).unwrap();
        manager.save_wallet(wallet).unwrap();
        manager
            .change_signing_key_password(&address, old_password, new_password)
            .unwrap();
        let wallet = manager.find_by_address(&address).unwrap();
        assert!(wallet.signing_key.starts_with(ENCRYPTED_KEY_MAGIC));
        assert!(wallet.unlock(old_password).is_err());
        assert_eq!(wallet.unlock(new_password).unwrap().as_slice(), secret_key.as_slice());
    }

    #[test]
    fn bwk2_argon2_wallet_is_upgraded_to_bwk3_on_manager_unlock() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("wallets.json");
        let password = "old-argon2-password";
        let (public_key, secret_key) = mnemonic_keypair(&[0x31; 32]);
        let mut wallet = EncryptedWallet::with_mnemonic_key_encrypted(
            public_key,
            &secret_key,
            vec![],
            password,
        )
        .unwrap();
        wallet.signing_key = encrypt_v2_envelope(&secret_key, password, &wallet.address);
        let address = wallet.address.clone();

        let mut manager = WalletManager::load_or_create_at(&path).unwrap();
        manager.save_wallet(wallet).unwrap();
        assert!(manager.unlock_signing_key(&address, password).is_ok());
        assert!(manager
            .find_by_address(&address)
            .unwrap()
            .signing_key
            .starts_with(ENCRYPTED_KEY_MAGIC));
    }

    #[test]
    fn wallet_manager_repairs_the_old_cli_kem_copy_without_losing_signing_key() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("wallets.json");
        let password = "mnemonic-wallet-password";
        let (public_key, secret_key) = mnemonic_keypair(&[0x73; 32]);
        let mut wallet = EncryptedWallet::with_mnemonic_key_encrypted(
            public_key.clone(),
            &secret_key,
            vec![],
            password,
        )
        .unwrap();
        // Historical CLI bug: it stored the transaction public key as ML-KEM metadata.
        wallet.kyber_keys = public_key;
        let address = wallet.address.clone();
        fs::write(&path, serde_json::to_vec(&vec![wallet]).unwrap()).unwrap();

        let manager = WalletManager::load_or_create_at(&path).unwrap();
        let migrated = manager.find_by_address(&address).unwrap();
        assert!(migrated.kyber_keys.is_empty());
        assert_eq!(migrated.unlock(password).unwrap().as_slice(), secret_key.as_slice());
        let reloaded = WalletManager::load_or_create_at(&path).unwrap();
        assert!(reloaded.find_by_address(&address).unwrap().kyber_keys.is_empty());
    }

    #[test]
    fn wallet_manager_rejects_mixed_derivation_versions_and_bad_wallet_metadata() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("wallets.json");
        let (legacy_pk, legacy_sk) = legacy_keypair();
        let (mnemonic_pk, mnemonic_sk) = mnemonic_keypair(&[0x55; 32]);
        let legacy = EncryptedWallet::with_signing_key_encrypted(
            legacy_pk,
            &legacy_sk,
            vec![],
            "legacy-wallet-password",
        )
        .unwrap();
        let mnemonic = EncryptedWallet::with_mnemonic_key_encrypted(
            mnemonic_pk,
            &mnemonic_sk,
            vec![],
            "mnemonic-wallet-password",
        )
        .unwrap();
        let mut manager = WalletManager::load_or_create_at(&path).unwrap();
        manager.save_wallet(legacy).unwrap();
        assert!(manager.save_wallet(mnemonic).is_err());
        assert_eq!(manager.list_wallets().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn wallet_file_is_created_with_private_permissions_and_reloads() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("wallets.json");
        let mut manager = WalletManager::load_or_create_at(&path).unwrap();
        let (public_key, secret_key) = legacy_keypair();
        let wallet = EncryptedWallet::with_signing_key_encrypted(
            public_key,
            &secret_key,
            vec![],
            "wallet-password-long",
        )
        .unwrap();
        manager.save_wallet(wallet).unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(WalletManager::load_or_create_at(path).unwrap().list_wallets().len(), 1);
    }

    #[test]
    fn malformed_wallet_files_are_not_silently_ignored() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("wallets.json");
        fs::write(&path, b"invalid json").unwrap();
        assert!(WalletManager::load_or_create_at(path).is_err());
    }
}

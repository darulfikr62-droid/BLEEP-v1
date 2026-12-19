# bleep-wallet-core

`bleep-wallet-core` contains local BLEEP account metadata, encrypted signing-key storage, and migration helpers. It does **not** implement networking, consensus, balance queries, swaps, or transaction broadcast. Those operations must go through a real node RPC endpoint; no local success shims are provided.

For normal wallet creation and testnet use, prefer the supported CLI:

```bash
bleep-cli wallet create
bleep-cli wallet import              # hidden recovery-phrase and BIP-39 passphrase prompts
bleep-cli wallet import --stdin      # phrase line, optional passphrase line
bleep-cli wallet change-password BLEEP2...
bleep-cli tx send BLEEP2... <amount-in-base-units>
```

The recovery phrase is never accepted as a command-line argument. Avoid putting it in shell history, process arguments, environment variables, logs, or source files. `--stdin` does not hide text typed directly into a terminal; use a protected pipe. It accepts at most two newline-delimited values: the phrase and an optional BIP-39 passphrase.

## Wallet storage

`EncryptedWallet` stores a versioned BLEEP account address, the corresponding public transaction key, and an encrypted transaction signing key. New keys use Argon2id (64 MiB, three passes), a fresh 16-byte salt, AES-256-GCM, and the address as authenticated associated data. The `BWK3` envelope is:

```text
BWK3 || salt(16) || nonce(12) || ciphertext || tag(16)
```

New wallet passwords must contain at least 12 characters. The CLI prompts without echo; `BLEEP_WALLET_PASSWORD` is supported for automation but is visible to the process environment and should be used only in an appropriately protected environment.

Unix wallet files are atomically replaced and use mode `0600`; newly created wallet directories use mode `0700`. Wallet metadata and key envelopes are validated when loaded. The secret-key/address pair is checked after every successful unlock before signing can proceed.

## Recover, unlock, and rotate

The CLI creates version-2 SLH-DSA SHAKE-256f accounts (`BLEEP2`) from BIP-39. The optional BIP-39 passphrase is part of key derivation: importing with a different passphrase produces a different account. Transaction signing keys and BIP-39 seed buffers are zeroized when dropped.

Legacy `BLEEP1` records using direct SHA3 password derivation are not unlocked through the low-level wallet API. `WalletManager::unlock_signing_key` decrypts them only to validate the key/address binding, then immediately rewrites the key with a salted Argon2id `BWK3` envelope before returning the zeroizing signing-key buffer. Existing passwords are preserved during this automatic migration; use `bleep-cli wallet change-password <address>` to rotate a weak legacy password to a new 12-character-minimum password. Older `BWK2` Argon2id records are also upgraded on manager unlock.

## ML-KEM scope

The wallet does not claim ML-KEM-backed account security. Mnemonic wallets do not generate an ML-KEM keypair, and no ML-KEM private key is stored. The retained `kyber_keys` field is compatibility metadata for a validated public key only; it is not used for transaction signing, authentication, or recovery. Older files that copied the transaction public key into this field are repaired on load by clearing that invalid metadata.

## Rust API sketch

```rust,no_run
use bleep_crypto::{derive_tx_keypair, mnemonic_to_bleep_seed};
use bleep_wallet_core::wallet::{EncryptedWallet, WalletManager};
use zeroize::Zeroizing;

fn create_wallet(phrase: &str, passphrase: &str, password: &str) -> Result<(), Box<dyn std::error::Error>> {
    let seed = mnemonic_to_bleep_seed(phrase, passphrase)
        .map_err(std::io::Error::other)?;
    let (public_key, secret_key) = derive_tx_keypair(seed.as_ref())?;
    let secret_key = Zeroizing::new(secret_key);
    let wallet = EncryptedWallet::with_mnemonic_key_encrypted(
        public_key,
        &secret_key,
        vec![],
        password,
    )?;
    let mut manager = WalletManager::load_or_create()?;
    manager.save_wallet(wallet)?;
    Ok(())
}
```

This library does not send RPC requests. Applications that submit transactions must validate the RPC transport and reported chain ID, bind the public key to the sender address, and use the node's authenticated transaction API.

## Development-only plaintext wallets

Plaintext signing-key storage is disabled by default. It is permitted only with explicit opt-in, a `dev`, `development`, or `test` network, single-node mode, no configured P2P seeds, and a loopback P2P listener. It is not permitted for public testnet or mainnet use.

## Tests

```bash
cargo test -p bleep-wallet-core
```

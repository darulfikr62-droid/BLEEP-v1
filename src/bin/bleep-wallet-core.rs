// src/bin/bleep-wallet-core.rs
//
// Standalone encrypted BLEEP1 key utility. For mnemonic-backed wallets and
// testnet transfers, prefer `bleep-cli wallet create`.

use bleep_crypto::quantum_resistance::generate_sphincs_keypair;
use bleep_wallet_core::wallet::{EncryptedWallet, WalletManager};
use log::{error, info};
use std::error::Error;
use zeroize::Zeroizing;

fn main() {
    env_logger::init();
    info!("Initializing standalone BLEEP1 wallet utility...");

    if let Err(error) = run_wallet_engine() {
        error!("Wallet utility failed: {error}");
        std::process::exit(1);
    }
}

fn run_wallet_engine() -> Result<(), Box<dyn Error>> {
    let (public_key, secret_key) = generate_sphincs_keypair()?;
    let secret_key = Zeroizing::new(secret_key);
    let password = Zeroizing::new(rpassword::prompt_password("Wallet password: ")?);
    let confirmation =
        Zeroizing::new(rpassword::prompt_password("Confirm wallet password: ")?);
    if password.as_str() != confirmation.as_str() {
        return Err("Wallet passwords do not match".into());
    }

    let wallet = EncryptedWallet::with_signing_key_encrypted(
        public_key,
        &secret_key,
        vec![],
        &password,
    )?;
    let address = wallet.address().to_owned();

    let mut manager = WalletManager::load_or_create()?;
    manager.save_wallet(wallet)?;

    info!("Encrypted BLEEP1 signing wallet saved.");
    println!("Address: {address}");
    println!("Key protection: Argon2id + AES-256-GCM (BWK3)");
    println!("Back up the protected wallet file and password separately.");
    println!("ML-KEM keys are not generated or stored by this wallet utility.");
    Ok(())
}

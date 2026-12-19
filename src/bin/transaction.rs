// src/bin/transaction.rs

use bleep_core::transaction::ZKTransaction;
use bleep_crypto::quantum_secure::QuantumSecure;

use log::{error, info};
use std::env;
use std::error::Error;

fn main() {
    env_logger::init();
    info!("🔁 BLEEP Transaction Engine Starting...");

    if let Err(e) = submit_transaction() {
        error!("❌ Transaction submission failed: {}", e);
        std::process::exit(1);
    }
}

fn submit_transaction() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        println!("Usage: transaction <canonical-BLEEP-address> <positive-amount-in-base-units>");
        return Ok(());
    }
    let recipient = &args[1];
    let amount: u64 = args[2].parse()?;
    if amount == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Transaction amount must be greater than zero",
        )
        .into());
    }
    bleep_crypto::validate_account_address(recipient).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Invalid recipient address: {error}"),
        )
    })?;

    info!("Offline-only demo: the signing key is ephemeral and is not persisted.");
    let quantum_secure = QuantumSecure::keygen();
    let tx = ZKTransaction::new("bleep:sender", recipient, amount, &quantum_secure);

    if !tx.verify(&quantum_secure) {
        error!("❌ Transaction signature verification failed.");
        return Err("Transaction signature invalid".into());
    }

    info!(
        "📝 Offline signature verified for placeholder sender bleep:sender -> {} for {}",
        recipient, amount
    );
    println!("⚠️ Offline demo only: this uses an ephemeral key and placeholder sender; it is not network-admissible and is never submitted.");
    println!("Demo transaction: {:?}", tx);
    Ok(())
}

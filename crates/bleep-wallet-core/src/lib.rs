pub mod wallet;
pub mod wallet_core;

/// Initializes wallet-module startup diagnostics.
///
/// Wallet key stores are opened on demand by [`wallet::WalletManager`]; this
/// hook does not create keys, contact a node, or initialize a network service.
pub fn init_wallet_services() -> Result<(), Box<dyn std::error::Error>> {
    log::info!("Wallet APIs ready; wallet storage is initialized on demand");
    Ok(())
}

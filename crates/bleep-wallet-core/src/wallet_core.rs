//! Compatibility re-exports for older BLEEP imports.
//!
//! The previous `Wallet` facade contained local-only mocks for networking,
//! state, consensus, swaps, and authentication. Those mocks have been removed:
//! they returned synthetic transaction IDs and success values that did not
//! represent on-chain effects. Use [`crate::wallet`] for key storage and wallet
//! management, and use the node RPC client for chain operations.

#[deprecated(note = "use `bleep_wallet_core::wallet` directly")]
pub use crate::wallet::{EncryptedWallet, WalletManager};

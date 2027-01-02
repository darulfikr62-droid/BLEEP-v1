//! Adapters between the authoritative core/state types and execution-proof
//! witnesses.
//!
//! These adapters deliberately support only the native transfer semantics that
//! `StateManager` actually implements. Validator stake, issuance, burn, and VM
//! intents need their own ledger/authorization adapters; they must not be
//! relabelled as transfers to make a proof fit.

use std::collections::BTreeMap;

use bleep_state::state_manager::{AccountState, StateManager};
use bleep_zkp::execution_model::{
    ExecutionAccount, ExecutionItem, ExecutionModelError, ExecutionState, NativeAction,
    NativeExecution, NativeTransaction, EXECUTION_MAX_OPERATIONS,
};
use thiserror::Error;

use crate::execution::{canonical_execution_transaction, ExecutionEncodingError};
use crate::transaction::{
    parse_validator_stake_receiver, transaction_execution_receiver, ZKTransaction,
};

/// The fee recipient used by `StateManager::apply_transfer_with_fee`.
pub const CORE_FEE_TREASURY_ADDRESS: &str = "bleep:treasury:transaction-fees";

#[derive(Debug, Error)]
pub enum ExecutionAdapterError {
    #[error("canonical transaction encoding failed: {0}")]
    Encoding(#[from] ExecutionEncodingError),
    #[error("execution model rejected adapted input: {0}")]
    Model(#[from] ExecutionModelError),
    #[error("authoritative state export failed: {0}")]
    State(String),
    #[error("account {0} has a code hash but no bytecode snapshot")]
    UnsupportedCodeState(String),
    #[error("native transfer signature is missing")]
    MissingSignature,
    #[error("validator-stake transactions require a dedicated execution adapter")]
    UnsupportedValidatorStake,
    #[error("invalid native transfer receiver: {0}")]
    InvalidReceiver(String),
}

pub type ExecutionAdapterResult<T> = Result<T, ExecutionAdapterError>;

/// Convert one core ledger transaction into the canonical native transfer
/// witness. The fee treasury is derived from the same address as the authoritative
/// state manager rather than supplied independently by a prover.
///
/// Signature presence is checked here; signature validity remains a separate
/// conventional authentication step in `ExecutionProofGenerator`/`Verifier`.
pub fn adapt_native_transfer(
    transaction: &ZKTransaction,
) -> ExecutionAdapterResult<ExecutionItem> {
    if transaction.signature.is_empty() {
        return Err(ExecutionAdapterError::MissingSignature);
    }
    match parse_validator_stake_receiver(&transaction.receiver) {
        Ok(Some(_)) => return Err(ExecutionAdapterError::UnsupportedValidatorStake),
        Ok(None) => {}
        Err(error) => return Err(ExecutionAdapterError::InvalidReceiver(error)),
    }
    // Use the same receiver rules as block admission. In particular, a
    // self-transfer is not silently converted into a no-op balance update.
    let execution_receiver = transaction_execution_receiver(
        &transaction.sender,
        &transaction.receiver,
        transaction.timestamp,
    )
    .map_err(ExecutionAdapterError::InvalidReceiver)?;
    if execution_receiver != transaction.receiver {
        return Err(ExecutionAdapterError::InvalidReceiver(
            "execution receiver differs from the canonical transfer receiver".into(),
        ));
    }
    let native = NativeTransaction {
        version: transaction.version,
        chain_id: transaction.chain_id.clone(),
        sender: transaction.sender.clone(),
        receiver: transaction.receiver.clone(),
        amount: transaction.amount,
        fee: transaction.fee,
        timestamp: transaction.timestamp,
        nonce: transaction.nonce,
        signature: transaction.signature.clone(),
        action: NativeAction::Transfer,
    };
    native.validate_shape()?;
    // This also enforces the signed-payload money range and canonical size
    // limit at the core boundary, without narrowing the ledger's u128 values.
    canonical_execution_transaction(transaction)?;
    Ok(ExecutionItem::Native(NativeExecution {
        transaction: native,
        fee_treasury: ExecutionState::account_id(CORE_FEE_TREASURY_ADDRESS),
        // `NativeExecution` carries a stake account for other action variants.
        // It is unused for Transfer; zero is not an authorization input here.
        stake_account: [0u8; 32],
    }))
}

/// Adapt an ordered core transaction list without changing its order.
pub fn adapt_native_transfers(
    transactions: &[ZKTransaction],
) -> ExecutionAdapterResult<Vec<ExecutionItem>> {
    if transactions.len() > EXECUTION_MAX_OPERATIONS {
        return Err(ExecutionModelError::TooManyOperations {
            count: transactions.len(),
            max: EXECUTION_MAX_OPERATIONS,
        }
        .into());
    }
    transactions.iter().map(adapt_native_transfer).collect()
}

/// Export an execution state from the authoritative `StateManager`.
///
/// `StateManager` currently persists balances, nonces, and optional code hashes,
/// but not bytecode or storage. A snapshot with any code hash is therefore
/// rejected instead of being converted into an incomplete execution state.
pub fn execution_state_from_manager(
    manager: &StateManager,
) -> ExecutionAdapterResult<ExecutionState> {
    let accounts = manager
        .export_accounts()
        .map_err(|error| ExecutionAdapterError::State(error.to_string()))?;
    execution_state_from_accounts(accounts, manager.total_supply())
}

/// Convert an exported authoritative account set into the versioned execution
/// state. This separate function makes the snapshot boundary explicit and
/// testable without requiring a database.
pub fn execution_state_from_accounts(
    accounts: BTreeMap<String, AccountState>,
    issued_supply: u128,
) -> ExecutionAdapterResult<ExecutionState> {
    let mut state = ExecutionState::new(issued_supply);
    for (address, account) in accounts {
        if account.code_hash.is_some() {
            return Err(ExecutionAdapterError::UnsupportedCodeState(address));
        }
        let id = ExecutionState::account_id(&address);
        if state
            .accounts
            .insert(
                id,
                ExecutionAccount {
                    balance: account.balance,
                    nonce: account.nonce,
                    code_hash: None,
                },
            )
            .is_some()
        {
            return Err(ExecutionModelError::InvalidState(format!(
                "duplicate execution account for {address}"
            ))
            .into());
        }
    }
    state.validate()?;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_secs()
    }

    fn transaction(nonce: u64) -> ZKTransaction {
        ZKTransaction {
            version: 2,
            chain_id: "BLEEP-test".into(),
            sender: "alice".into(),
            receiver: "bob".into(),
            amount: 100,
            fee: 7,
            timestamp: now(),
            nonce,
            signature: vec![7; 64],
        }
    }

    #[test]
    fn native_transfer_adapter_matches_state_manager() {
        let mut manager = StateManager::new();
        manager.mint("alice", 600).expect("fund alice");
        manager.mint("bob", 400).expect("fund bob");
        for _ in 0..4 {
            manager.increment_nonce("alice");
        }
        let before = execution_state_from_manager(&manager).expect("execution snapshot");
        let transaction = transaction(4);
        let item = adapt_native_transfer(&transaction).expect("adapt transfer");
        let (after, _, _) = before.apply_block(&[item]).expect("apply execution item");

        assert!(manager.apply_transfer_with_fee(
            "alice",
            "bob",
            transaction.amount,
            transaction.fee,
            transaction.nonce,
            transaction.timestamp,
        ));
        let expected = execution_state_from_manager(&manager).expect("post-state snapshot");
        assert_eq!(after, expected);
    }

    #[test]
    fn adapter_rejects_missing_signatures_and_incomplete_code_state() {
        let mut transaction = transaction(0);
        transaction.signature.clear();
        assert!(matches!(
            adapt_native_transfer(&transaction),
            Err(ExecutionAdapterError::MissingSignature)
        ));

        let mut accounts = BTreeMap::new();
        accounts.insert(
            "contract".into(),
            AccountState {
                balance: 1,
                nonce: 0,
                code_hash: Some([1u8; 32]),
            },
        );
        assert!(matches!(
            execution_state_from_accounts(accounts, 1),
            Err(ExecutionAdapterError::UnsupportedCodeState(address)) if address == "contract"
        ));
    }

    #[test]
    fn adapter_rejects_non_transfer_receivers() {
        let mut self_transfer = transaction(0);
        self_transfer.receiver = self_transfer.sender.clone();
        assert!(matches!(
            adapt_native_transfer(&self_transfer),
            Err(ExecutionAdapterError::InvalidReceiver(_))
        ));

        let mut malformed = transaction(0);
        malformed.receiver = "bleep:validator-stake:v1:not-hex".into();
        assert!(matches!(
            adapt_native_transfer(&malformed),
            Err(ExecutionAdapterError::InvalidReceiver(_))
        ));

        let mut stake = transaction(0);
        stake.receiver = bleep_crypto::tx_signer::validator_stake_receiver(
            "validator",
            &vec![1u8; 1568],
            &[2u8; 32],
        );
        assert!(matches!(
            adapt_native_transfer(&stake),
            Err(ExecutionAdapterError::UnsupportedValidatorStake)
        ));
    }

    #[test]
    fn adapter_rejects_supply_mismatch_and_preserves_order() {
        let mut accounts = BTreeMap::new();
        accounts.insert(
            "alice".into(),
            AccountState {
                balance: 1,
                nonce: 0,
                code_hash: None,
            },
        );
        assert!(matches!(
            execution_state_from_accounts(accounts, 2),
            Err(ExecutionAdapterError::Model(ExecutionModelError::SupplyInvariant))
        ));

        let transactions = vec![transaction(0), transaction(1)];
        let items = adapt_native_transfers(&transactions).expect("adapt ordered transfers");
        assert_eq!(items.len(), 2);
        assert!(items.iter().all(|item| matches!(item, ExecutionItem::Native(_))));
    }
}

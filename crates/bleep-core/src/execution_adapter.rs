//! Adapters between the authoritative core/state types and execution-proof
//! witnesses.
//!
//! Receiver-based native transactions use the same transfer/stake semantics as
//! `StateManager`. Issuance and burn are not inferred from an ambiguous receiver:
//! callers must select the action explicitly and provide the same ledger policy
//! used by admission. VM intents have a separate diff adapter.

use std::collections::BTreeMap;

use bleep_state::state_manager::{AccountState, StateManager};
use bleep_zkp::execution_model::{
    AccountId, ExecutionAccount, ExecutionItem, ExecutionModelError, ExecutionState, NativeAction,
    NativeExecution, NativeTransaction, EXECUTION_MAX_OPERATIONS,
};
use thiserror::Error;

use crate::execution::{canonical_execution_transaction, ExecutionEncodingError};
use crate::transaction::{
    parse_validator_stake_receiver, transaction_execution_receiver, validator_bond_account,
    ZKTransaction,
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
    #[error("native action does not match the transaction receiver")]
    ActionReceiverMismatch,
    #[error("validator-stake account does not match the canonical bond account")]
    InvalidStakeAccount,
    #[error("invalid native transfer receiver: {0}")]
    InvalidReceiver(String),
}

pub type ExecutionAdapterResult<T> = Result<T, ExecutionAdapterError>;

/// Convert one core ledger transaction into its canonical native witness.
/// Ordinary transfers and validator-stake receivers are inferred from the same
/// receiver parser used by block admission. Issuance and burn deliberately use
/// [`adapt_native_action`] instead of being guessed from a receiver string.
///
/// The fee treasury and validator-bond account are derived from canonical
/// addresses, never supplied independently by a prover. Signature presence is
/// checked here; signature validity remains a separate conventional
/// authentication step in `ExecutionProofGenerator`/`Verifier`.
pub fn adapt_native_transfer(
    transaction: &ZKTransaction,
) -> ExecutionAdapterResult<ExecutionItem> {
    if transaction.signature.is_empty() {
        return Err(ExecutionAdapterError::MissingSignature);
    }
    let stake_action = parse_validator_stake_receiver(&transaction.receiver)
        .map_err(ExecutionAdapterError::InvalidReceiver)?;
    let (action, stake_account) = match stake_action {
        Some(action) => {
            let receiver = validator_bond_account(&action.label, transaction.timestamp);
            (
                NativeAction::ValidatorStake,
                ExecutionState::account_id(&receiver),
            )
        }
        None => (NativeAction::Transfer, [0u8; 32]),
    };
    adapt_native_action_with_checked_receiver(transaction, action, stake_account)
}

/// Adapt a native action explicitly. This is required for issuance and burn,
/// whose semantics cannot be inferred safely from a transfer receiver. The
/// supplied stake account is checked against the canonical bond account for
/// validator-stake actions and must be zero for all other actions.
pub fn adapt_native_action(
    transaction: &ZKTransaction,
    action: NativeAction,
    stake_account: AccountId,
) -> ExecutionAdapterResult<ExecutionItem> {
    if transaction.signature.is_empty() {
        return Err(ExecutionAdapterError::MissingSignature);
    }
    adapt_native_action_with_checked_receiver(transaction, action, stake_account)
}

fn adapt_native_action_with_checked_receiver(
    transaction: &ZKTransaction,
    action: NativeAction,
    stake_account: AccountId,
) -> ExecutionAdapterResult<ExecutionItem> {
    let stake_action = parse_validator_stake_receiver(&transaction.receiver)
        .map_err(ExecutionAdapterError::InvalidReceiver)?;
    // Use the same receiver rules as block admission. In particular, a
    // self-transfer is not silently converted into a no-op balance update.
    let execution_receiver = transaction_execution_receiver(
        &transaction.sender,
        &transaction.receiver,
        transaction.timestamp,
    )
    .map_err(ExecutionAdapterError::InvalidReceiver)?;

    match action {
        NativeAction::Transfer => {
            if stake_action.is_some() || execution_receiver != transaction.receiver {
                return Err(ExecutionAdapterError::ActionReceiverMismatch);
            }
            if stake_account != [0u8; 32] {
                return Err(ExecutionAdapterError::InvalidStakeAccount);
            }
        }
        NativeAction::ValidatorStake => {
            let Some(stake) = stake_action else {
                return Err(ExecutionAdapterError::ActionReceiverMismatch);
            };
            let expected_receiver = validator_bond_account(&stake.label, transaction.timestamp);
            if execution_receiver != expected_receiver {
                return Err(ExecutionAdapterError::ActionReceiverMismatch);
            }
            if stake_account != ExecutionState::account_id(&expected_receiver) {
                return Err(ExecutionAdapterError::InvalidStakeAccount);
            }
        }
        NativeAction::Issuance | NativeAction::Burn => {
            if stake_action.is_some() || execution_receiver != transaction.receiver {
                return Err(ExecutionAdapterError::ActionReceiverMismatch);
            }
            if stake_account != [0u8; 32] {
                return Err(ExecutionAdapterError::InvalidStakeAccount);
            }
        }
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
        action,
    };
    native.validate_shape()?;
    // This also enforces the signed-payload money range and canonical size
    // limit at the core boundary, without narrowing the ledger's u128 values.
    canonical_execution_transaction(transaction)?;
    Ok(ExecutionItem::Native(NativeExecution {
        transaction: native,
        fee_treasury: ExecutionState::account_id(CORE_FEE_TREASURY_ADDRESS),
        stake_account,
    }))
}

/// Adapt an ordered core transaction list without changing its order. The
/// receiver-based adapter covers transfers and validator stakes; explicit
/// issuance/burn actions must be adapted individually with [`adapt_native_action`].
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
    fn validator_stake_adapter_matches_state_manager() {
        let mut manager = StateManager::new();
        manager.mint("alice", 600).expect("fund alice");
        let before = execution_state_from_manager(&manager).expect("execution snapshot");
        let mut transaction = transaction(0);
        transaction.receiver = bleep_crypto::tx_signer::validator_stake_receiver(
            "validator",
            &vec![1u8; 1568],
            &[2u8; 32],
        );
        let bond = validator_bond_account("validator", transaction.timestamp);
        let item = adapt_native_transfer(&transaction).expect("adapt validator stake");
        let (after, _, _) = before.apply_block(&[item]).expect("apply stake");

        assert!(manager.apply_transfer_with_fee(
            "alice",
            &bond,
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
    fn adapter_checks_receivers_and_explicit_native_actions() {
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
        let bond = validator_bond_account("validator", stake.timestamp);
        let expected_stake_account = ExecutionState::account_id(&bond);
        let item = adapt_native_transfer(&stake).expect("adapt validator stake");
        let ExecutionItem::Native(native) = item else {
            panic!("stake must remain a native execution item");
        };
        assert_eq!(native.transaction.action, NativeAction::ValidatorStake);
        assert_eq!(native.stake_account, expected_stake_account);
        assert!(matches!(
            adapt_native_action(&stake, NativeAction::Transfer, [0u8; 32]),
            Err(ExecutionAdapterError::ActionReceiverMismatch)
        ));
        assert!(matches!(
            adapt_native_action(&stake, NativeAction::ValidatorStake, [9u8; 32]),
            Err(ExecutionAdapterError::InvalidStakeAccount)
        ));

        let ordinary = transaction(0);
        assert!(matches!(
            adapt_native_action(&ordinary, NativeAction::Issuance, [0u8; 32]),
            Ok(ExecutionItem::Native(NativeExecution { transaction, .. }))
                if transaction.action == NativeAction::Issuance
        ));
        assert!(matches!(
            adapt_native_action(&ordinary, NativeAction::Burn, [0u8; 32]),
            Ok(ExecutionItem::Native(NativeExecution { transaction, .. }))
                if transaction.action == NativeAction::Burn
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

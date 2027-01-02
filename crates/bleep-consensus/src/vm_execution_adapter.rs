//! Fail-closed conversion from VM state diffs to execution-proof diffs.
//!
//! The VM and proof model use different representations. In particular, VM
//! code deployments carry SHA-256 hashes but no old bytecode, while the
//! execution model derives its own code hash and requires both old and new
//! bytecode. This adapter derives old code from the supplied execution
//! pre-state and rejects evidence that cannot be checked there.
//!
//! Gas and issuance are explicit inputs. `reported_gas_used` must use the same
//! units as `StateDiff::gas_charged`; router values in different units must be
//! normalized and checked by the caller before this function is called.

use bleep_vm::execution::state_transition::StateDiff;
use bleep_zkp::execution_model::{
    AccountId, CodeChange, ExecutionDiff, ExecutionEvent, ExecutionModelError, ExecutionState,
    NonceChange, StorageChange, Word,
};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VmExecutionAdapterError {
    #[error("VM diff key and record disagree: {0}")]
    InconsistentDiff(String),
    #[error("VM code hash does not match bytecode for {0:?}")]
    CodeHashMismatch(AccountId),
    #[error("VM storage old value does not match execution pre-state for {contract:?}/{key:?}")]
    StoragePreStateMismatch { contract: AccountId, key: Word },
    #[error("VM nonce old value does not match execution pre-state for {0:?}")]
    NoncePreStateMismatch(AccountId),
    #[error("VM gas accounting mismatch: diff charged {charged}, reported {reported}")]
    GasMismatch { charged: u64, reported: u64 },
    #[error("VM gas limit {limit} is below gas used {used}")]
    GasUnderflow { limit: u64, used: u64 },
    #[error("VM balance delta {balance_delta} does not match issuance delta {issuance_delta}")]
    SupplyMismatch {
        balance_delta: i128,
        issuance_delta: i128,
    },
    #[error("VM contains duplicate code updates for {0:?}")]
    DuplicateCodeUpdate(AccountId),
    #[error("VM arithmetic overflow")]
    ArithmeticOverflow,
    #[error("VM execution model error: {0}")]
    Model(#[from] ExecutionModelError),
}

pub type VmExecutionAdapterResult<T> = Result<T, VmExecutionAdapterError>;

/// Convert and validate one VM `StateDiff` against an execution pre-state.
///
/// The returned diff is also applied to a clone of `state` before it is
/// returned, so storage, nonce, code, arithmetic, and supply errors fail here
/// rather than later in proof generation. No VM value is silently defaulted:
/// callers must provide the gas limit, reported gas used in diff units, and
/// the intended issuance delta.
pub fn execution_diff_from_vm(
    state: &ExecutionState,
    diff: &StateDiff,
    gas_limit: u64,
    reported_gas_used: u64,
    issuance_delta: i128,
) -> VmExecutionAdapterResult<ExecutionDiff> {
    state.validate()?;
    if diff.gas_charged != reported_gas_used {
        return Err(VmExecutionAdapterError::GasMismatch {
            charged: diff.gas_charged,
            reported: reported_gas_used,
        });
    }
    if reported_gas_used > gas_limit {
        return Err(VmExecutionAdapterError::GasUnderflow {
            limit: gas_limit,
            used: reported_gas_used,
        });
    }

    let mut converted = ExecutionDiff {
        issuance_delta,
        gas_limit,
        gas_used: reported_gas_used,
        ..ExecutionDiff::default()
    };

    let mut balance_delta = 0i128;
    for (account, update) in &diff.balances {
        if update.account != *account {
            return Err(VmExecutionAdapterError::InconsistentDiff(format!(
                "balance map key {account:?} differs from record account {:?}",
                update.account
            )));
        }
        balance_delta = balance_delta
            .checked_add(update.delta)
            .ok_or(VmExecutionAdapterError::ArithmeticOverflow)?;
        converted.balances.insert(*account, update.delta);
    }
    if balance_delta != issuance_delta {
        return Err(VmExecutionAdapterError::SupplyMismatch {
            balance_delta,
            issuance_delta,
        });
    }

    for (account, update) in &diff.nonces {
        if update.account != *account {
            return Err(VmExecutionAdapterError::InconsistentDiff(format!(
                "nonce map key {account:?} differs from record account {:?}",
                update.account
            )));
        }
        let current = state.accounts.get(account).map_or(0, |account| account.nonce);
        if current != update.old_nonce {
            return Err(VmExecutionAdapterError::NoncePreStateMismatch(*account));
        }
        let expected = update
            .old_nonce
            .checked_add(1)
            .ok_or(ExecutionModelError::InvalidNonceIncrement)?;
        if update.new_nonce != expected {
            return Err(ExecutionModelError::InvalidNonceIncrement.into());
        }
        converted.nonces.insert(
            *account,
            NonceChange {
                old_nonce: update.old_nonce,
                new_nonce: update.new_nonce,
            },
        );
    }

    for ((contract, key), update) in &diff.storage {
        if update.contract != *contract || update.key != *key {
            return Err(VmExecutionAdapterError::InconsistentDiff(format!(
                "storage map key ({contract:?}, {key:?}) differs from record ({:?}, {:?})",
                update.contract, update.key
            )));
        }
        let old_value = state.storage.get(&(*contract, *key)).copied();
        if old_value != update.old_value {
            return Err(VmExecutionAdapterError::StoragePreStateMismatch {
                contract: *contract,
                key: *key,
            });
        }
        converted.storage.insert(
            (*contract, *key),
            StorageChange {
                old_value: update.old_value,
                new_value: update.new_value,
            },
        );
    }

    for deployment in &diff.code {
        let address = deployment.address;
        let expected_hash: [u8; 32] = Sha256::digest(&deployment.bytecode).into();
        if deployment.code_hash != expected_hash {
            return Err(VmExecutionAdapterError::CodeHashMismatch(address));
        }
        // `CodeDeployment` has no old-bytecode field. Deriving it from the
        // validated pre-state is safer than accepting an unverified witness.
        let old_code = state.code.get(&address).cloned();
        let change = CodeChange {
            old_code,
            new_code: Some(deployment.bytecode.clone()),
        };
        if converted.code.insert(address, change).is_some() {
            return Err(VmExecutionAdapterError::DuplicateCodeUpdate(address));
        }
    }

    for event in &diff.events {
        converted.events.push(ExecutionEvent {
            contract: event.contract,
            topics: event.topics.clone(),
            data: event.data.clone(),
            log_index: event.log_index,
        });
    }

    converted.validate_shape()?;
    // Check the complete transition, including final supply and code/storage
    // invariants, before exposing the converted diff to a prover.
    let _ = state.apply_diff(&converted)?;
    Ok(converted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bleep_vm::execution::state_transition::CodeDeployment;
    use bleep_zkp::execution_model::ExecutionAccount;

    fn state() -> ExecutionState {
        let mut state = ExecutionState::new(100);
        state.accounts.insert(
            [1u8; 32],
            ExecutionAccount {
                balance: 100,
                nonce: 0,
                code_hash: None,
            },
        );
        state.accounts.insert(
            [2u8; 32],
            ExecutionAccount {
                balance: 0,
                nonce: 0,
                code_hash: None,
            },
        );
        state.validate().expect("valid pre-state");
        state
    }

    #[test]
    fn vm_execution_diff_matches_execution_state_transition() {
        let state = state();
        let bytecode = vec![1u8, 2, 3, 4];
        let mut diff = StateDiff::empty();
        diff.add_balance_update([1u8; 32], -30);
        diff.add_balance_update([2u8; 32], 30);
        diff.increment_nonce([1u8; 32], 0);
        diff.write_storage([2u8; 32], [9u8; 32], None, Some([7u8; 32]));
        diff.deploy_code([2u8; 32], bytecode.clone());
        diff.gas_charged = 21_000;

        let converted = execution_diff_from_vm(&state, &diff, 30_000, 21_000, 0)
            .expect("convert VM diff");
        assert_eq!(converted.balances.get(&[1u8; 32]), Some(&-30));
        assert_eq!(converted.balances.get(&[2u8; 32]), Some(&30));
        assert_eq!(converted.nonces.get(&[1u8; 32]).unwrap().new_nonce, 1);
        assert!(converted.code.get(&[2u8; 32]).unwrap().old_code.is_none());
        assert_eq!(
            converted.code.get(&[2u8; 32]).unwrap().new_code.as_deref(),
            Some(bytecode.as_slice())
        );
        assert_eq!(converted.gas_limit, 30_000);
        assert_eq!(converted.gas_used, 21_000);

        let next = state.apply_diff(&converted).expect("apply converted diff");
        assert_eq!(next.accounts.get(&[1u8; 32]).unwrap().balance, 70);
        assert_eq!(next.accounts.get(&[2u8; 32]).unwrap().balance, 30);
        assert_eq!(
            next.accounts.get(&[2u8; 32]).unwrap().code_hash,
            Some(ExecutionState::code_hash(&bytecode))
        );
        assert_eq!(next.storage.get(&([2u8; 32], [9u8; 32])), Some(&[7u8; 32]));
    }

    #[test]
    fn vm_execution_diff_rejects_inconsistent_pre_state_and_code() {
        let state = state();
        let mut bad_storage = StateDiff::empty();
        bad_storage.write_storage([2u8; 32], [9u8; 32], Some([8u8; 32]), None);
        assert!(matches!(
            execution_diff_from_vm(&state, &bad_storage, 0, 0, 0),
            Err(VmExecutionAdapterError::StoragePreStateMismatch { .. })
        ));

        let mut bad_nonce = StateDiff::empty();
        bad_nonce.increment_nonce([1u8; 32], 1);
        assert!(matches!(
            execution_diff_from_vm(&state, &bad_nonce, 0, 0, 0),
            Err(VmExecutionAdapterError::NoncePreStateMismatch(_))
        ));

        let mut bad_code = StateDiff::empty();
        let mut deployment = CodeDeployment::new([2u8; 32], vec![1, 2, 3]);
        deployment.code_hash[0] ^= 1;
        bad_code.code.push(deployment);
        assert!(matches!(
            execution_diff_from_vm(&state, &bad_code, 0, 0, 0),
            Err(VmExecutionAdapterError::CodeHashMismatch(_))
        ));

        let mut duplicate_code = StateDiff::empty();
        duplicate_code.deploy_code([2u8; 32], vec![1]);
        duplicate_code.deploy_code([2u8; 32], vec![2]);
        assert!(matches!(
            execution_diff_from_vm(&state, &duplicate_code, 0, 0, 0),
            Err(VmExecutionAdapterError::DuplicateCodeUpdate(_))
        ));
    }

    #[test]
    fn vm_execution_diff_rejects_gas_and_supply_mismatch() {
        let state = state();
        let mut gas_diff = StateDiff::empty();
        gas_diff.gas_charged = 10;
        assert!(matches!(
            execution_diff_from_vm(&state, &gas_diff, 100, 11, 0),
            Err(VmExecutionAdapterError::GasMismatch { .. })
        ));
        assert!(matches!(
            execution_diff_from_vm(&state, &gas_diff, 5, 10, 0),
            Err(VmExecutionAdapterError::GasUnderflow { .. })
        ));

        let mut supply_diff = StateDiff::empty();
        supply_diff.add_balance_update([1u8; 32], -1);
        supply_diff.add_balance_update([2u8; 32], 1);
        assert!(matches!(
            execution_diff_from_vm(&state, &supply_diff, 0, 0, 1),
            Err(VmExecutionAdapterError::SupplyMismatch { .. })
        ));
    }
}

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

use bleep_vm::execution::executor::ExecutionOutcome;
use bleep_vm::execution::state_transition::StateDiff;
use bleep_vm::execution_encoding::ExecutionIntentContext;
use bleep_vm::intent::{Intent, IntentKind, TargetVm};
use bleep_vm::runtime::gas_model::GasModel;
use bleep_vm::types::ChainId;
use bleep_zkp::execution_model::{
    AccountId, CanonicalIntent, CodeChange, ExecutionDiff, ExecutionEvent, ExecutionItem,
    ExecutionModelError, ExecutionState, NonceChange, StorageChange, VmEngine, VmExecution, Word,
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
    #[error("VM outcome intent UUID does not match the live intent")]
    IntentMismatch,
    #[error("VM router target does not match the live intent")]
    RouterTargetMismatch,
    #[error("VM engine name does not match the selected proof engine")]
    EngineNameMismatch,
    #[error("VM normalized gas mismatch: expected {expected}, outcome reported {actual}")]
    NormalizedGasMismatch { expected: u64, actual: u64 },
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
    #[error("VM intent has no committed nonzero identifier and submission time")]
    InvalidIntentContext,
    #[error("VM intent authentication bytes are missing")]
    MissingIntentSignature,
    #[error("VM intent gas limit {intent} does not match execution limit {execution}")]
    GasLimitMismatch { intent: u64, execution: u64 },
    #[error("VM intent kind and engine are incompatible")]
    EngineMismatch,
    #[error("VM chain ID is not supported by the execution proof profile: {0}")]
    UnsupportedChainId(String),
    #[error("VM intent is not supported by the execution proof profile")]
    UnsupportedIntent,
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

/// Convert a live VM intent into the deterministic proof representation.
///
/// The random UUID and host timestamp on `Intent` are intentionally not used as
/// proof identifiers. The caller supplies the committed context instead. The
/// legacy intent signature bytes are preserved; their cryptographic verification
/// remains a conventional authentication step.
pub fn canonical_intent_from_intent(
    intent: &Intent,
    context: ExecutionIntentContext,
    engine: VmEngine,
) -> VmExecutionAdapterResult<CanonicalIntent> {
    if context.id == [0u8; 32] || context.submitted_at == 0 {
        return Err(VmExecutionAdapterError::InvalidIntentContext);
    }
    let source_chain = source_chain_tag(&intent.source_chain)?;
    let target_vm = target_vm_tag(&intent.target_vm())?;
    let expected_engine = match intent.target_vm() {
        TargetVm::Wasm => VmEngine::Wasm,
        TargetVm::Evm => VmEngine::Evm,
        TargetVm::Zk => VmEngine::Zk,
        // Auto must be resolved by the router before proof witness export;
        // accepting it here would leave engine selection ambiguous.
        TargetVm::Auto => return Err(VmExecutionAdapterError::EngineMismatch),
        _ => return Err(VmExecutionAdapterError::EngineMismatch),
    };
    if engine != expected_engine {
        return Err(VmExecutionAdapterError::EngineMismatch);
    }

    let mut canonical = CanonicalIntent {
        id: context.id,
        signer: intent.signer,
        signer_pubkey: intent.signer_pubkey.clone(),
        signature: intent.signature.clone(),
        nonce: intent.nonce,
        submitted_at: context.submitted_at,
        source_chain,
        priority: intent.priority,
        target_vm,
        gas_limit: intent.gas_limit(),
        ..CanonicalIntent::default()
    };
    match &intent.kind {
        IntentKind::Transfer(transfer) => {
            canonical.kind = 0;
            canonical.value = transfer.amount;
            canonical.memo = transfer.memo.clone();
        }
        IntentKind::ContractCall(call) => {
            canonical.kind = 1;
            canonical.contract = call.contract;
            canonical.calldata = call.calldata.clone();
            canonical.gas_limit = call.gas_limit;
            canonical.value = call.value;
            canonical.hints = call
                .hints
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
        }
        IntentKind::Deploy(deploy) => {
            canonical.kind = 2;
            canonical.bytecode = deploy.bytecode.clone();
            canonical.init_args = deploy.init_args.clone();
            canonical.gas_limit = deploy.gas_limit;
            canonical.salt = deploy.salt;
            canonical.abi = deploy.abi.clone();
        }
        IntentKind::CrossChain(_) | IntentKind::ZkVerify(_) => {
            return Err(VmExecutionAdapterError::UnsupportedIntent);
        }
    }
    Ok(canonical)
}

fn source_chain_tag(chain_id: &ChainId) -> VmExecutionAdapterResult<u64> {
    match chain_id {
        ChainId::Bleep => Ok(0),
        ChainId::Ethereum => Ok(1),
        ChainId::Bitcoin => Ok(3),
        ChainId::Solana => Ok(4),
        ChainId::CosmosHub => Ok(5),
        ChainId::Polkadot => Ok(6),
        ChainId::Near => Ok(7),
        ChainId::Sui => Ok(8),
        ChainId::Aptos => Ok(9),
        ChainId::EthereumL2(name) => Err(VmExecutionAdapterError::UnsupportedChainId(format!(
            "evm-l2:{name}"
        ))),
        ChainId::Custom(name) => Err(VmExecutionAdapterError::UnsupportedChainId(format!(
            "custom:{name}"
        ))),
    }
}

fn target_vm_tag(target: &TargetVm) -> VmExecutionAdapterResult<u8> {
    match target {
        TargetVm::Wasm => Ok(0),
        TargetVm::Evm => Ok(1),
        TargetVm::Zk => Ok(4),
        TargetVm::Auto => Ok(5),
        _ => Err(VmExecutionAdapterError::EngineMismatch),
    }
}

/// Convert a live, explicitly targeted VM execution outcome into a proof item.
///
/// This is the boundary between the router and the execution model. It rejects
/// ambiguous `Auto` targets, mismatched router outcomes, engine-name changes,
/// and raw/normalized gas discrepancies before any proof is generated. The
/// caller still must authenticate the intent conventionally and authorize the
/// explicit proof identifier/timestamp in `context`.
pub fn execution_item_from_outcome(
    state: &ExecutionState,
    live_intent: &Intent,
    outcome: &ExecutionOutcome,
    context: ExecutionIntentContext,
    engine: VmEngine,
    issuance_delta: i128,
) -> VmExecutionAdapterResult<ExecutionItem> {
    let routed = &outcome.routed_result;
    if routed.intent_id != live_intent.id {
        return Err(VmExecutionAdapterError::IntentMismatch);
    }
    let target = live_intent.target_vm();
    let target_name = match &target {
        TargetVm::Wasm => "Wasm",
        TargetVm::Evm => "Evm",
        TargetVm::Zk => "Zk",
        TargetVm::Auto => "Auto",
        _ => return Err(VmExecutionAdapterError::EngineMismatch),
    };
    if routed.vm.as_str() != target_name {
        return Err(VmExecutionAdapterError::RouterTargetMismatch);
    }
    let expected_engine_name = match engine {
        VmEngine::Evm => "evm-revm",
        VmEngine::Wasm => "wasm-wasmer",
        VmEngine::Zk => "zk-pq",
        VmEngine::Native => return Err(VmExecutionAdapterError::EngineMismatch),
    };
    if routed.engine_name.as_str() != expected_engine_name {
        return Err(VmExecutionAdapterError::EngineNameMismatch);
    }

    let canonical = canonical_intent_from_intent(live_intent, context, engine)?;
    // The router normalizes transfer gas as EVM gas even though transfer
    // intents are routed through the WASM engine. Preserve that rule here.
    let gas_target = if matches!(&live_intent.kind, IntentKind::Transfer(_)) {
        TargetVm::Evm
    } else {
        target
    };
    let expected_bleep_gas =
        GasModel::default().normalise(routed.result.gas_used, &gas_target);
    if outcome.bleep_gas != expected_bleep_gas {
        return Err(VmExecutionAdapterError::NormalizedGasMismatch {
            expected: expected_bleep_gas,
            actual: outcome.bleep_gas,
        });
    }

    execution_item_from_vm(
        state,
        canonical,
        engine,
        &routed.result.state_diff,
        live_intent.gas_limit(),
        routed.result.gas_used,
        issuance_delta,
        routed.result.output.clone(),
        routed.result.success,
    )
}

/// Bind a canonical VM intent, its authenticated engine result, and its state
/// diff into the execution-proof item model.
///
/// This function does not treat a signature commitment as signature validity:
/// the caller must still perform conventional intent authentication. The
/// identifier and timestamp must be explicit, deterministic proof context, and
/// the intent gas limit must be the same limit used for diff conversion.
#[allow(clippy::too_many_arguments)]
pub fn execution_item_from_vm(
    state: &ExecutionState,
    intent: CanonicalIntent,
    engine: VmEngine,
    diff: &StateDiff,
    gas_limit: u64,
    reported_gas_used: u64,
    issuance_delta: i128,
    output: Vec<u8>,
    success: bool,
) -> VmExecutionAdapterResult<ExecutionItem> {
    if intent.id == [0u8; 32] || intent.submitted_at == 0 {
        return Err(VmExecutionAdapterError::InvalidIntentContext);
    }
    if intent.signature.is_empty() {
        return Err(VmExecutionAdapterError::MissingIntentSignature);
    }
    if intent.gas_limit != gas_limit {
        return Err(VmExecutionAdapterError::GasLimitMismatch {
            intent: intent.gas_limit,
            execution: gas_limit,
        });
    }
    let engine_matches_kind = match intent.kind {
        0 => engine != VmEngine::Zk,
        1 | 2 => engine == VmEngine::Wasm || engine == VmEngine::Evm,
        _ => false,
    };
    if !engine_matches_kind {
        return Err(VmExecutionAdapterError::EngineMismatch);
    }

    let converted = execution_diff_from_vm(
        state,
        diff,
        gas_limit,
        reported_gas_used,
        issuance_delta,
    )?;
    let item = ExecutionItem::Vm(VmExecution {
        intent,
        engine,
        diff: converted,
        output,
        success,
    });
    // Apply the same checks used by proof generation, including rejection of
    // failed executions with a nonempty diff and unsupported intent kinds.
    let _ = item.to_diff(state)?;
    Ok(item)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bleep_vm::execution::state_transition::CodeDeployment;
    use bleep_zkp::execution_model::ExecutionAccount;

    fn intent() -> CanonicalIntent {
        CanonicalIntent {
            id: [7u8; 32],
            signature: vec![7u8; 64],
            submitted_at: 42,
            kind: 1,
            target_vm: 0,
            contract: [2u8; 32],
            gas_limit: 30_000,
            ..CanonicalIntent::default()
        }
    }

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
    fn canonical_intent_uses_explicit_context_and_preserves_legacy_signature() {
        use bleep_vm::intent::TransferIntent;

        let make_intent = || {
            Intent::new_unsigned(
                IntentKind::Transfer(TransferIntent {
                    from: [1u8; 32],
                    to: [2u8; 32],
                    amount: 100,
                    memo: Some("memo".into()),
                }),
                ChainId::Bleep,
            )
        };
        let mut live = make_intent();
        live.signature = vec![7u8; 64];
        live.signer = [3u8; 32];
        let context = ExecutionIntentContext {
            id: [7u8; 32],
            submitted_at: 42,
        };
        let canonical = canonical_intent_from_intent(&live, context, VmEngine::Wasm)
            .expect("convert live intent");
        assert_eq!(canonical.id, context.id);
        assert_eq!(canonical.submitted_at, context.submitted_at);
        assert_eq!(canonical.signature, live.signature);
        assert_eq!(canonical.source_chain, 0);
        assert_eq!(canonical.target_vm, 0);
        assert_eq!(canonical.kind, 0);
        assert_eq!(canonical.value, 100);

        // UUID and wall-clock fields on the live intent are not proof inputs.
        let other = make_intent();
        assert_eq!(
            canonical_intent_from_intent(&other, context, VmEngine::Wasm).unwrap(),
            CanonicalIntent {
                signature: Vec::new(),
                signer: [0u8; 32],
                ..canonical.clone()
            }
        );

        let mut named_chain = make_intent();
        named_chain.source_chain = ChainId::Custom("example".into());
        assert!(matches!(
            canonical_intent_from_intent(&named_chain, context, VmEngine::Wasm),
            Err(VmExecutionAdapterError::UnsupportedChainId(_))
        ));
    }

    #[test]
    fn vm_item_binds_intent_diff_and_rejects_unauthenticated_or_failed_results() {
        let state = state();
        let mut diff = StateDiff::empty();
        diff.add_balance_update([1u8; 32], -30);
        diff.add_balance_update([2u8; 32], 30);
        diff.increment_nonce([1u8; 32], 0);
        diff.write_storage([2u8; 32], [9u8; 32], None, Some([7u8; 32]));
        diff.deploy_code([2u8; 32], vec![1u8, 2, 3, 4]);
        diff.gas_charged = 21_000;

        let item = execution_item_from_vm(
            &state,
            intent(),
            VmEngine::Wasm,
            &diff,
            30_000,
            21_000,
            0,
            vec![9, 8, 7],
            true,
        )
        .expect("bind VM item");
        let ExecutionItem::Vm(vm) = &item else {
            panic!("VM adapter returned a non-VM item");
        };
        assert_eq!(vm.intent.id, [7u8; 32]);
        assert_eq!(vm.output, vec![9, 8, 7]);
        assert!(vm.success);
        assert_eq!(vm.diff.gas_used, 21_000);
        assert_eq!(vm.diff.balances.get(&[1u8; 32]), Some(&-30));

        let mut bad_context = intent();
        bad_context.id = [0u8; 32];
        assert!(matches!(
            execution_item_from_vm(
                &state,
                bad_context,
                VmEngine::Wasm,
                &diff,
                30_000,
                21_000,
                0,
                vec![],
                true,
            ),
            Err(VmExecutionAdapterError::InvalidIntentContext)
        ));

        let mut unsigned = intent();
        unsigned.signature.clear();
        assert!(matches!(
            execution_item_from_vm(
                &state,
                unsigned,
                VmEngine::Wasm,
                &diff,
                30_000,
                21_000,
                0,
                vec![],
                true,
            ),
            Err(VmExecutionAdapterError::MissingIntentSignature)
        ));

        let mut wrong_gas = intent();
        wrong_gas.gas_limit = 29_999;
        assert!(matches!(
            execution_item_from_vm(
                &state,
                wrong_gas,
                VmEngine::Wasm,
                &diff,
                30_000,
                21_000,
                0,
                vec![],
                true,
            ),
            Err(VmExecutionAdapterError::GasLimitMismatch { .. })
        ));

        let mut failed_diff = StateDiff::empty();
        failed_diff.add_balance_update([1u8; 32], -1);
        failed_diff.add_balance_update([2u8; 32], 1);
        assert!(matches!(
            execution_item_from_vm(
                &state,
                intent(),
                VmEngine::Wasm,
                &failed_diff,
                30_000,
                0,
                0,
                vec![],
                false,
            ),
            Err(VmExecutionAdapterError::Model(
                ExecutionModelError::FailedExecutionHasDiff
            ))
        ));
    }

    #[test]
    fn live_outcome_preserves_intent_engine_diff_and_gas() {
        let mut live = Intent::new_unsigned(
            IntentKind::ContractCall(bleep_vm::intent::ContractCallIntent {
                target_vm: TargetVm::Evm,
                contract: [2u8; 32],
                calldata: vec![1, 2, 3],
                gas_limit: 30_000,
                value: 0,
                hints: Default::default(),
            }),
            ChainId::Bleep,
        );
        live.signature = vec![7u8; 64];
        let mut diff = StateDiff::empty();
        diff.add_balance_update([1u8; 32], -30);
        diff.add_balance_update([2u8; 32], 30);
        diff.increment_nonce([1u8; 32], 0);
        diff.gas_charged = 21_000;
        let mut outcome = ExecutionOutcome {
            routed_result: bleep_vm::router::vm_router::RoutedResult {
                intent_id: live.id,
                engine_name: "evm-revm".into(),
                vm: "Evm".into(),
                result: bleep_vm::router::vm_router::EngineResult {
                    success: true,
                    output: vec![9],
                    gas_used: 21_000,
                    state_diff: diff,
                    logs: vec![],
                    revert_reason: None,
                    exec_time: std::time::Duration::ZERO,
                },
                bleep_gas: 21_000,
            },
            transition: None,
            bleep_gas: 21_000,
            total_time: std::time::Duration::ZERO,
        };
        let execution_state = state();
        let context = ExecutionIntentContext {
            id: [7u8; 32],
            submitted_at: 42,
        };
        let item = execution_item_from_outcome(
            &execution_state,
            &live,
            &outcome,
            context,
            VmEngine::Evm,
            0,
        )
        .expect("live outcome converts to execution item");
        let ExecutionItem::Vm(vm) = item else {
            panic!("live outcome must remain a VM execution item");
        };
        assert_eq!(vm.intent.id, [7u8; 32]);
        assert_eq!(vm.engine, VmEngine::Evm);
        assert_eq!(vm.output, vec![9]);
        assert_eq!(vm.diff.balances.get(&[1u8; 32]), Some(&-30));

        let other_live = Intent::new_unsigned(live.kind.clone(), ChainId::Bleep);
        assert!(matches!(
            execution_item_from_outcome(
                &execution_state,
                &other_live,
                &outcome,
                context,
                VmEngine::Evm,
                0,
            ),
            Err(VmExecutionAdapterError::IntentMismatch)
        ));

        outcome.bleep_gas += 1;
        assert!(matches!(
            execution_item_from_outcome(
                &execution_state,
                &live,
                &outcome,
                context,
                VmEngine::Evm,
                0,
            ),
            Err(VmExecutionAdapterError::NormalizedGasMismatch { .. })
        ));
        outcome.bleep_gas -= 1;
        outcome.routed_result.engine_name = "unexpected-engine".into();
        assert!(matches!(
            execution_item_from_outcome(
                &execution_state,
                &live,
                &outcome,
                context,
                VmEngine::Evm,
                0,
            ),
            Err(VmExecutionAdapterError::EngineNameMismatch)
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

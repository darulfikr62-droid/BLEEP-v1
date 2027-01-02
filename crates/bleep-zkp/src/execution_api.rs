//! Versioned execution-proof envelopes and block-level prover/verifier API.
//!
//! The STARK proves the canonical operation trace. Conventional authentication
//! is an explicit input to this API: a signature commitment is never treated as
//! signature validity. The verifier also recomputes the ordered state transition
//! from the supplied pre-state so malformed or incomplete witnesses fail closed.

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use thiserror::Error;

use crate::execution_circuit::{
    execution_proof_options, ExecutionCircuitInputs, ExecutionValidityProver,
    ExecutionValidityPublicInputs, EXECUTION_VALIDITY_MAGIC,
    EXECUTION_VALIDITY_STATEMENT_VERSION,
};
use crate::execution_model::{
    operations_commitment, ExecutionItem, ExecutionModelError, ExecutionState,
    EXECUTION_MAX_OPERATIONS,
};

pub const EXECUTION_PAYLOAD_MAX_BYTES: usize = 16 * 1024 * 1024;
const ITEMS_COMMITMENT_DOMAIN: &[u8] = b"BLEEP:EXECUTION:ITEMS:COMMITMENT:V2\0";
const SIGNATURES_COMMITMENT_DOMAIN: &[u8] =
    b"BLEEP:EXECUTION:SIGNATURES:COMMITMENT:V2\0";

#[derive(Debug, Error)]
pub enum ExecutionProofError {
    #[error("execution model error: {0}")]
    Model(#[from] ExecutionModelError),
    #[error("unsupported execution proof envelope")]
    UnknownMagic,
    #[error("invalid execution statement length")]
    InvalidStatementLength,
    #[error("execution proof payload is empty or too large")]
    InvalidPayloadLength,
    #[error("execution proof payload is malformed: {0}")]
    PayloadDecode(String),
    #[error("execution proof payload has trailing bytes")]
    PayloadTrailingBytes,
    #[error("execution proof is empty")]
    EmptyProof,
    #[error("execution proof statement does not match the block context")]
    StatementMismatch,
    #[error("execution proof pre-state does not match the supplied state")]
    PreStateMismatch,
    #[error("execution proof post-state does not match sequential execution")]
    PostStateMismatch,
    #[error("execution proof transaction commitment mismatch")]
    TransactionCommitmentMismatch,
    #[error("execution proof signature commitment mismatch")]
    SignatureCommitmentMismatch,
    #[error("conventional authentication was not verified for every execution item")]
    AuthenticationNotVerified,
    #[error("execution proof has an invalid Winterfell payload: {0}")]
    InvalidStark(String),
    #[error("execution proof verification failed: {0}")]
    Verification(String),
}

pub type ExecutionProofResult<T> = Result<T, ExecutionProofError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionBlockContext {
    pub chain_id: [u8; 32],
    pub block_index: u64,
    pub epoch_id: u64,
    pub shard_id: u64,
    pub blocks_per_epoch: u64,
    pub previous_block_hash: [u8; 32],
    pub block_hash: [u8; 32],
    pub validator_commitment: [u8; 32],
    pub transaction_commitment: [u8; 32],
    pub signature_commitment: [u8; 32],
}

impl ExecutionBlockContext {
    /// Derive the two body commitments from the exact ordered items.
    #[allow(clippy::too_many_arguments)]
    pub fn body_commitments(
        chain_id: [u8; 32],
        block_index: u64,
        epoch_id: u64,
        shard_id: u64,
        blocks_per_epoch: u64,
        previous_block_hash: [u8; 32],
        block_hash: [u8; 32],
        validator_commitment: [u8; 32],
        items: &[ExecutionItem],
    ) -> ExecutionProofResult<Self> {
        Ok(Self {
            chain_id,
            block_index,
            epoch_id,
            shard_id,
            blocks_per_epoch,
            previous_block_hash,
            block_hash,
            validator_commitment,
            transaction_commitment: items_commitment(items)?,
            signature_commitment: signatures_commitment(items)?,
        })
    }

    fn matches(&self, statement: &ExecutionValidityPublicInputs) -> bool {
        statement.chain_id == self.chain_id
            && statement.block_index == self.block_index
            && statement.epoch_id == self.epoch_id
            && statement.shard_id == self.shard_id
            && statement.blocks_per_epoch == self.blocks_per_epoch
            && statement.previous_block_hash == self.previous_block_hash
            && statement.block_hash == self.block_hash
            && statement.validator_commitment == self.validator_commitment
            && statement.transaction_commitment == self.transaction_commitment
            && statement.signature_commitment == self.signature_commitment
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionProofPayload {
    pub before: ExecutionState,
    pub items: Vec<ExecutionItem>,
    pub after: ExecutionState,
    pub stark_proof: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionValidityEnvelope {
    pub public_inputs: ExecutionValidityPublicInputs,
    pub payload: Vec<u8>,
}

impl ExecutionValidityEnvelope {
    pub fn to_bytes(&self) -> ExecutionProofResult<Vec<u8>> {
        self.public_inputs.validate()?;
        if self.payload.is_empty() || self.payload.len() > EXECUTION_PAYLOAD_MAX_BYTES {
            return Err(ExecutionProofError::InvalidPayloadLength);
        }
        let statement = self.public_inputs.to_canonical_bytes()?;
        let statement_len = u32::try_from(statement.len())
            .map_err(|_| ExecutionProofError::InvalidStatementLength)?;
        let payload_len = u32::try_from(self.payload.len())
            .map_err(|_| ExecutionProofError::InvalidPayloadLength)?;
        let mut out = Vec::with_capacity(
            EXECUTION_VALIDITY_MAGIC.len()
                + 4
                + statement.len()
                + 4
                + self.payload.len(),
        );
        out.extend_from_slice(EXECUTION_VALIDITY_MAGIC);
        out.extend_from_slice(&statement_len.to_le_bytes());
        out.extend_from_slice(&statement);
        out.extend_from_slice(&payload_len.to_le_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> ExecutionProofResult<Self> {
        let mut cursor = ApiCursor::new(bytes);
        if cursor.take(EXECUTION_VALIDITY_MAGIC.len())? != EXECUTION_VALIDITY_MAGIC {
            return Err(ExecutionProofError::UnknownMagic);
        }
        let statement_len = cursor.u32()? as usize;
        if statement_len != ExecutionValidityPublicInputs::CANONICAL_LEN {
            return Err(ExecutionProofError::InvalidStatementLength);
        }
        let public_inputs = ExecutionValidityPublicInputs::from_canonical_bytes(
            cursor.take(statement_len)?,
        )?;
        let payload_len = cursor.u32()? as usize;
        if payload_len == 0 || payload_len > EXECUTION_PAYLOAD_MAX_BYTES {
            return Err(ExecutionProofError::InvalidPayloadLength);
        }
        let payload = cursor.take(payload_len)?.to_vec();
        cursor.finish()?;
        // Decode once here so malformed payloads are rejected by the envelope
        // parser before any proof verification work is attempted.
        decode_payload(&payload)?;
        Ok(Self {
            public_inputs,
            payload,
        })
    }

    pub fn decode_payload(&self) -> ExecutionProofResult<ExecutionProofPayload> {
        decode_payload(&self.payload)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionVerificationOutcome {
    pub post_state: ExecutionState,
    pub operations: Vec<crate::execution_model::ExecutionOperation>,
    pub gas_used: u64,
}

pub struct ExecutionProofGenerator;

impl ExecutionProofGenerator {
    /// Generate an execution proof for an ordered block. `authentication_valid`
    /// is the result of the conventional signature verifier, not a STARK
    /// assertion. All items must carry a signature in this execution profile.
    pub fn generate(
        context: &ExecutionBlockContext,
        before: &ExecutionState,
        items: &[ExecutionItem],
        authentication_valid: bool,
    ) -> ExecutionProofResult<ExecutionValidityEnvelope> {
        if !authentication_valid {
            return Err(ExecutionProofError::AuthenticationNotVerified);
        }
        if items.is_empty() || items.len() > EXECUTION_MAX_OPERATIONS {
            return Err(ExecutionModelError::TooManyOperations {
                count: items.len(),
                max: EXECUTION_MAX_OPERATIONS,
            }
            .into());
        }
        let expected_transactions = items_commitment(items)?;
        let expected_signatures = signatures_commitment(items)?;
        if context.transaction_commitment != expected_transactions {
            return Err(ExecutionProofError::TransactionCommitmentMismatch);
        }
        if context.signature_commitment != expected_signatures {
            return Err(ExecutionProofError::SignatureCommitmentMismatch);
        }
        if items
            .iter()
            .any(|item| item_signature(item).is_empty())
        {
            return Err(ExecutionProofError::AuthenticationNotVerified);
        }

        let (after, operations, _) = before.apply_block(items)?;
        let statement = ExecutionValidityPublicInputs {
            protocol_version: EXECUTION_VALIDITY_STATEMENT_VERSION,
            chain_id: context.chain_id,
            block_index: context.block_index,
            epoch_id: context.epoch_id,
            shard_id: context.shard_id,
            blocks_per_epoch: context.blocks_per_epoch,
            previous_block_hash: context.previous_block_hash,
            block_hash: context.block_hash,
            transaction_count: items.len() as u32,
            signature_count: items.len() as u32,
            previous_state: before.commitment()?,
            post_state: after.commitment()?,
            transaction_commitment: expected_transactions,
            signature_commitment: expected_signatures,
            validator_commitment: context.validator_commitment,
            execution_trace_commitment: operations_commitment(&operations),
        };
        statement.validate()?;
        let circuit_inputs = ExecutionCircuitInputs {
            statement: statement.clone(),
            operations,
        };
        let prover = ExecutionValidityProver::new(circuit_inputs, execution_proof_options())?;
        let proof = prover.prove()?;
        let stark_proof = proof.to_bytes();
        let payload = ExecutionProofPayload {
            before: before.clone(),
            items: items.to_vec(),
            after,
            stark_proof,
        };
        let payload = encode_payload(&payload)?;
        let envelope = ExecutionValidityEnvelope {
            public_inputs: statement,
            payload,
        };
        // Never return a proof that the new verifier cannot validate.
        ExecutionProofVerifier::verify(&envelope, context, before, true)?;
        Ok(envelope)
    }
}

pub struct ExecutionProofVerifier;

impl ExecutionProofVerifier {
    /// Verify a proof against the exact block context, pre-state, and the
    /// conventional authentication result. Unsupported versions, malformed
    /// payloads, missing authentication, and verifier errors are all errors.
    pub fn verify(
        envelope: &ExecutionValidityEnvelope,
        context: &ExecutionBlockContext,
        before: &ExecutionState,
        authentication_valid: bool,
    ) -> ExecutionProofResult<ExecutionVerificationOutcome> {
        if !authentication_valid {
            return Err(ExecutionProofError::AuthenticationNotVerified);
        }
        envelope.public_inputs.validate()?;
        if !context.matches(&envelope.public_inputs) {
            return Err(ExecutionProofError::StatementMismatch);
        }
        let payload = envelope.decode_payload()?;
        if payload.before != *before {
            return Err(ExecutionProofError::PreStateMismatch);
        }
        if payload.items.is_empty() || payload.items.len() > EXECUTION_MAX_OPERATIONS {
            return Err(ExecutionModelError::TooManyOperations {
                count: payload.items.len(),
                max: EXECUTION_MAX_OPERATIONS,
            }
            .into());
        }
        if payload.items.iter().any(|item| item_signature(item).is_empty()) {
            return Err(ExecutionProofError::AuthenticationNotVerified);
        }
        if items_commitment(&payload.items)? != context.transaction_commitment {
            return Err(ExecutionProofError::TransactionCommitmentMismatch);
        }
        if signatures_commitment(&payload.items)? != context.signature_commitment {
            return Err(ExecutionProofError::SignatureCommitmentMismatch);
        }
        let (computed_after, operations, gas_used) = before.apply_block(&payload.items)?;
        if computed_after != payload.after {
            return Err(ExecutionProofError::PostStateMismatch);
        }
        if envelope.public_inputs.previous_state != before.commitment()?
            || envelope.public_inputs.post_state != computed_after.commitment()?
        {
            return Err(ExecutionProofError::StatementMismatch);
        }
        if envelope.public_inputs.transaction_count as usize != payload.items.len()
            || envelope.public_inputs.signature_count as usize != payload.items.len()
            || envelope.public_inputs.execution_trace_commitment
                != operations_commitment(&operations)
        {
            return Err(ExecutionProofError::StatementMismatch);
        }
        let proof = decode_stark_proof(&payload.stark_proof)?;
        let inputs = ExecutionCircuitInputs {
            statement: envelope.public_inputs.clone(),
            operations: operations.clone(),
        };
        ExecutionValidityProver::verify(proof, inputs)
            .map_err(|error| ExecutionProofError::Verification(error.to_string()))?;
        Ok(ExecutionVerificationOutcome {
            post_state: computed_after,
            operations,
            gas_used,
        })
    }
}

pub fn items_commitment(items: &[ExecutionItem]) -> ExecutionProofResult<[u8; 32]> {
    let encoded = bincode::serde::encode_to_vec(items, bincode::config::standard())
        .map_err(|error| ExecutionProofError::PayloadDecode(error.to_string()))?;
    if encoded.len() > EXECUTION_PAYLOAD_MAX_BYTES {
        return Err(ExecutionProofError::InvalidPayloadLength);
    }
    let mut hasher = Sha3_256::new();
    hasher.update(ITEMS_COMMITMENT_DOMAIN);
    hasher.update((items.len() as u64).to_le_bytes());
    hasher.update(encoded);
    Ok(hasher.finalize().into())
}

pub fn signatures_commitment(items: &[ExecutionItem]) -> ExecutionProofResult<[u8; 32]> {
    let mut hasher = Sha3_256::new();
    hasher.update(SIGNATURES_COMMITMENT_DOMAIN);
    hasher.update((items.len() as u64).to_le_bytes());
    for item in items {
        let signature = item_signature(item);
        let len = u64::try_from(signature.len())
            .map_err(|_| ExecutionModelError::LengthOverflow)?;
        hasher.update(len.to_le_bytes());
        hasher.update(signature);
    }
    Ok(hasher.finalize().into())
}

pub fn item_signature(item: &ExecutionItem) -> &[u8] {
    match item {
        ExecutionItem::Native(native) => &native.transaction.signature,
        ExecutionItem::Vm(vm) => &vm.intent.signature,
    }
}

fn encode_payload(payload: &ExecutionProofPayload) -> ExecutionProofResult<Vec<u8>> {
    let encoded = bincode::serde::encode_to_vec(payload, bincode::config::standard())
        .map_err(|error| ExecutionProofError::PayloadDecode(error.to_string()))?;
    if encoded.is_empty() || encoded.len() > EXECUTION_PAYLOAD_MAX_BYTES {
        return Err(ExecutionProofError::InvalidPayloadLength);
    }
    Ok(encoded)
}

fn decode_payload(bytes: &[u8]) -> ExecutionProofResult<ExecutionProofPayload> {
    if bytes.is_empty() || bytes.len() > EXECUTION_PAYLOAD_MAX_BYTES {
        return Err(ExecutionProofError::InvalidPayloadLength);
    }
    let config = bincode::config::standard().with_limit::<{ EXECUTION_PAYLOAD_MAX_BYTES }>();
    let (payload, read) = bincode::serde::decode_from_slice::<ExecutionProofPayload, _>(bytes, config)
        .map_err(|error| ExecutionProofError::PayloadDecode(error.to_string()))?;
    if read != bytes.len() {
        return Err(ExecutionProofError::PayloadTrailingBytes);
    }
    if payload.stark_proof.is_empty() {
        return Err(ExecutionProofError::EmptyProof);
    }
    // Envelope parsing is structural, not a substitute for proof verification.
    // Reject truncated, trailing, and non-canonical STARK encodings here; a
    // well-formed but invalid proof is rejected by ExecutionProofVerifier.
    decode_stark_proof(&payload.stark_proof)?;
    payload.before.validate()?;
    payload.after.validate()?;
    Ok(payload)
}

fn decode_stark_proof(bytes: &[u8]) -> ExecutionProofResult<winterfell::Proof> {
    let proof = winterfell::Proof::from_bytes(bytes)
        .map_err(|error| ExecutionProofError::InvalidStark(error.to_string()))?;
    if proof.to_bytes() != bytes {
        return Err(ExecutionProofError::InvalidStark(
            "non-canonical or trailing STARK bytes".into(),
        ));
    }
    Ok(proof)
}

struct ApiCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> ApiCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, len: usize) -> ExecutionProofResult<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(ExecutionProofError::InvalidPayloadLength)?;
        if end > self.bytes.len() {
            return Err(ExecutionProofError::InvalidPayloadLength);
        }
        let start = self.offset;
        self.offset = end;
        Ok(&self.bytes[start..end])
    }

    fn u32(&mut self) -> ExecutionProofResult<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("four bytes")))
    }

    fn finish(self) -> ExecutionProofResult<()> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(ExecutionProofError::PayloadTrailingBytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution_model::{
        ExecutionAccount, ExecutionDiff, NativeAction, NativeExecution, NativeTransaction,
        VmEngine, VmExecution,
    };

    fn fixture() -> (ExecutionBlockContext, ExecutionState, Vec<ExecutionItem>) {
        let alice = ExecutionState::account_id("alice");
        let bob = ExecutionState::account_id("bob");
        let mut state = ExecutionState::new(1_000);
        state.accounts.insert(
            alice,
            ExecutionAccount {
                balance: 600,
                nonce: 4,
                code_hash: None,
            },
        );
        state.accounts.insert(
            bob,
            ExecutionAccount {
                balance: 400,
                nonce: 0,
                code_hash: None,
            },
        );
        let item = ExecutionItem::Native(NativeExecution {
            transaction: NativeTransaction {
                version: 2,
                chain_id: "BLEEP-test".into(),
                sender: "alice".into(),
                receiver: "bob".into(),
                amount: 100,
                fee: 7,
                timestamp: 1_700_000_000,
                nonce: 4,
                signature: vec![7; 64],
                action: NativeAction::Transfer,
            },
            fee_treasury: [9u8; 32],
            stake_account: [8u8; 32],
        });
        let items = vec![item];
        let context = ExecutionBlockContext::body_commitments(
            [1u8; 32],
            25,
            2,
            0,
            10,
            [2u8; 32],
            [3u8; 32],
            [6u8; 32],
            &items,
        )
        .unwrap();
        (context, state, items)
    }

    #[test]
    fn envelope_and_proof_roundtrip() {
        let (context, state, items) = fixture();
        let envelope = ExecutionProofGenerator::generate(&context, &state, &items, true).unwrap();
        let encoded = envelope.to_bytes().unwrap();
        let decoded = ExecutionValidityEnvelope::from_bytes(&encoded).unwrap();
        assert_eq!(decoded.public_inputs, envelope.public_inputs);
        let outcome = ExecutionProofVerifier::verify(&decoded, &context, &state, true).unwrap();
        assert_eq!(outcome.post_state, decoded.decode_payload().unwrap().after);
    }

    #[test]
    fn mixed_native_and_vm_items_compose_sequentially() {
        let (base_context, state, native_items) = fixture();
        let alice = ExecutionState::account_id("alice");
        let bob = ExecutionState::account_id("bob");
        let mut vm_diff = ExecutionDiff {
            gas_limit: 30_000,
            gas_used: 21_000,
            ..ExecutionDiff::default()
        };
        vm_diff.balances.insert(bob, -20);
        vm_diff.balances.insert(alice, 20);
        vm_diff.nonces.insert(
            bob,
            crate::execution_model::NonceChange {
                old_nonce: 0,
                new_nonce: 1,
            },
        );
        let vm_item = ExecutionItem::Vm(VmExecution {
            intent: crate::execution_model::CanonicalIntent {
                id: [7u8; 32],
                signature: vec![8u8; 64],
                submitted_at: 42,
                kind: 1,
                target_vm: 1,
                contract: bob,
                gas_limit: 30_000,
                ..Default::default()
            },
            engine: VmEngine::Evm,
            diff: vm_diff,
            output: vec![9],
            success: true,
        });
        let items = vec![native_items[0].clone(), vm_item];
        let context = ExecutionBlockContext::body_commitments(
            base_context.chain_id,
            base_context.block_index,
            base_context.epoch_id,
            base_context.shard_id,
            base_context.blocks_per_epoch,
            base_context.previous_block_hash,
            base_context.block_hash,
            base_context.validator_commitment,
            &items,
        )
        .unwrap();
        let envelope = ExecutionProofGenerator::generate(&context, &state, &items, true)
            .expect("compose native and VM items");
        let outcome = ExecutionProofVerifier::verify(&envelope, &context, &state, true)
            .expect("verify composed proof");
        assert_eq!(outcome.post_state.accounts.get(&alice).unwrap().balance, 513);
        assert_eq!(outcome.post_state.accounts.get(&bob).unwrap().balance, 480);
        assert_eq!(outcome.post_state.accounts.get(&bob).unwrap().nonce, 1);
        assert!(outcome.operations.len() > 5);
    }

    #[test]
    fn execution_proof_benchmark_reports_timing_and_size() {
        let (context, state, items) = fixture();
        let prove_started = std::time::Instant::now();
        let envelope = ExecutionProofGenerator::generate(&context, &state, &items, true)
            .expect("generate benchmark proof");
        let prove_ms = prove_started.elapsed().as_secs_f64() * 1_000.0;
        let encoded = envelope.to_bytes().expect("encode benchmark envelope");
        let verify_started = std::time::Instant::now();
        let outcome = ExecutionProofVerifier::verify(&envelope, &context, &state, true)
            .expect("verify benchmark proof");
        let verify_ms = verify_started.elapsed().as_secs_f64() * 1_000.0;
        assert_eq!(outcome.post_state, envelope.decode_payload().unwrap().after);
        println!(
            "execution-proof benchmark: items={} prove_ms={prove_ms:.3} verify_ms={verify_ms:.3} envelope_bytes={} stark_bytes={}",
            items.len(),
            encoded.len(),
            envelope.decode_payload().unwrap().stark_proof.len()
        );
    }

    #[test]
    fn authentication_and_tampering_fail_closed() {
        let (context, state, items) = fixture();
        assert!(ExecutionProofGenerator::generate(&context, &state, &items, false).is_err());
        let envelope = ExecutionProofGenerator::generate(&context, &state, &items, true).unwrap();
        assert!(ExecutionProofVerifier::verify(&envelope, &context, &state, false).is_err());
        let mut wrong_context = context.clone();
        wrong_context.block_hash[0] ^= 1;
        assert!(ExecutionProofVerifier::verify(&envelope, &wrong_context, &state, true).is_err());

        let mut bytes = envelope.to_bytes().unwrap();
        bytes.push(0);
        assert!(ExecutionValidityEnvelope::from_bytes(&bytes).is_err());
    }

    #[test]
    fn malformed_payload_and_unsigned_items_are_rejected() {
        let (context, state, mut items) = fixture();
        if let ExecutionItem::Native(native) = &mut items[0] {
            native.transaction.signature.clear();
        }
        let bad_context = ExecutionBlockContext::body_commitments(
            context.chain_id,
            context.block_index,
            context.epoch_id,
            context.shard_id,
            context.blocks_per_epoch,
            context.previous_block_hash,
            context.block_hash,
            context.validator_commitment,
            &items,
        )
        .unwrap();
        assert!(ExecutionProofGenerator::generate(&bad_context, &state, &items, true).is_err());

        let envelope = ExecutionProofGenerator::generate(&context, &state, &fixture().2, true)
            .unwrap();
        let mut bytes = envelope.to_bytes().unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        let rejected = match ExecutionValidityEnvelope::from_bytes(&bytes) {
            Ok(tampered) => {
                ExecutionProofVerifier::verify(&tampered, &context, &state, true).is_err()
            }
            Err(_) => true,
        };
        assert!(rejected, "tampered proof must be rejected by parsing or verification");
    }
}

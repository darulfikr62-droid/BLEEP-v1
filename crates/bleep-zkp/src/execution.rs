//! Canonical data structures for BLEEP execution-validity proofs.
//!
//! This module is the foundation for the new execution circuit. It defines the
//! versioned state commitment, public statement, canonical byte encoding, and
//! strict proof-envelope framing. It does **not** generate or verify a STARK
//! proof yet; serialization of an envelope is not proof verification.
//!
//! The existing `EXTSTARK1` metadata proof remains a separate compatibility
//! format. The execution statement deliberately uses actual state and
//! transaction commitments rather than hashes of display strings.

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use thiserror::Error;

/// Domain-separated magic for the future execution-validity proof envelope.
pub const EXECUTION_PROOF_MAGIC: &[u8] = b"BLEEP_EXEC_V1";
/// Version of the canonical execution public statement.
pub const EXECUTION_STATEMENT_VERSION: u32 = 1;
/// Version of the execution-state commitment. Version 2 adds code and storage
/// commitments to the legacy account balance/nonce state.
pub const EXECUTION_STATE_COMMITMENT_VERSION: u32 = 2;
/// Maximum transaction count admitted by the initial execution statement.
pub const EXECUTION_MAX_TRANSACTIONS: u32 = 4_096;

const STATE_COMMITMENT_DOMAIN: &[u8] = b"BLEEP:EXECUTION:STATE:V2\0";
const STATEMENT_COMMITMENT_DOMAIN: &[u8] = b"BLEEP:EXECUTION:STATEMENT:V1\0";

/// Errors produced while validating or decoding execution proof data.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExecutionError {
    #[error("unrecognized execution proof envelope")]
    UnknownMagic,
    #[error("unsupported execution statement version {0}")]
    UnsupportedStatementVersion(u32),
    #[error("unsupported execution state commitment version {0}")]
    UnsupportedStateVersion(u32),
    #[error("invalid execution statement length: expected {expected}, got {actual}")]
    InvalidStatementLength { expected: usize, actual: usize },
    #[error("canonical encoding is truncated: needed {needed} bytes, remaining {remaining}")]
    Truncated { needed: usize, remaining: usize },
    #[error("canonical encoding has {remaining} trailing bytes")]
    TrailingBytes { remaining: usize },
    #[error("execution proof is empty")]
    EmptyProof,
    #[error("canonical encoding length overflow")]
    LengthOverflow,
    #[error("transaction and signature counts differ")]
    CountMismatch,
    #[error("transaction count {0} exceeds the execution limit")]
    TransactionCountExceeded(u32),
    #[error("invalid epoch configuration")]
    InvalidEpoch,
}

/// A versioned commitment to every state component that can affect execution.
///
/// The roots are commitments to canonical account, contract-code, and contract
/// storage sets respectively. `issued_supply` is included so supply invariants
/// are bound to the same state version. The legacy account root is not
/// reinterpreted as this commitment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionStateCommitment {
    pub version: u32,
    pub account_root: [u8; 32],
    pub code_root: [u8; 32],
    pub storage_root: [u8; 32],
    pub issued_supply: u128,
}

impl ExecutionStateCommitment {
    /// Fixed little-endian canonical encoding length.
    pub const CANONICAL_LEN: usize = 4 + 32 * 3 + 16;

    pub fn new(
        account_root: [u8; 32],
        code_root: [u8; 32],
        storage_root: [u8; 32],
        issued_supply: u128,
    ) -> Self {
        Self {
            version: EXECUTION_STATE_COMMITMENT_VERSION,
            account_root,
            code_root,
            storage_root,
            issued_supply,
        }
    }

    pub fn validate(&self) -> Result<(), ExecutionError> {
        if self.version != EXECUTION_STATE_COMMITMENT_VERSION {
            return Err(ExecutionError::UnsupportedStateVersion(self.version));
        }
        Ok(())
    }

    /// Encode without validation so decoders can reject unsupported versions
    /// explicitly. Call [`Self::validate`] before using this as a proof input.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::CANONICAL_LEN);
        put_u32(&mut out, self.version);
        put_bytes(&mut out, &self.account_root);
        put_bytes(&mut out, &self.code_root);
        put_bytes(&mut out, &self.storage_root);
        put_u128(&mut out, self.issued_supply);
        out
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ExecutionError> {
        let mut cursor = Cursor::new(bytes);
        let version = cursor.u32()?;
        let account_root = cursor.hash()?;
        let code_root = cursor.hash()?;
        let storage_root = cursor.hash()?;
        let issued_supply = cursor.u128()?;
        cursor.finish()?;
        let result = Self {
            version,
            account_root,
            code_root,
            storage_root,
            issued_supply,
        };
        result.validate()?;
        Ok(result)
    }

    /// Commit to the canonical state encoding with a domain separator.
    pub fn commitment(&self) -> Result<[u8; 32], ExecutionError> {
        self.validate()?;
        let mut hasher = Sha3_256::new();
        hasher.update(STATE_COMMITMENT_DOMAIN);
        hasher.update(self.to_canonical_bytes());
        Ok(hasher.finalize().into())
    }
}

impl Default for ExecutionStateCommitment {
    fn default() -> Self {
        Self::new([0u8; 32], [0u8; 32], [0u8; 32], 0)
    }
}

/// Public inputs derived by a verifier for one execution-validity statement.
///
/// `chain_id` and the validator field are canonical 32-byte commitments. The
/// nested state commitments include the state version and issued supply. The
/// transaction and execution-trace fields are commitments to canonical ordered
/// witnesses, not prover-supplied assertions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPublicInputs {
    pub protocol_version: u32,
    pub chain_id: [u8; 32],
    pub block_index: u64,
    pub epoch_id: u64,
    pub shard_id: u64,
    pub blocks_per_epoch: u64,
    pub transaction_count: u32,
    pub signature_count: u32,
    pub previous_state: ExecutionStateCommitment,
    pub post_state: ExecutionStateCommitment,
    pub transaction_commitment: [u8; 32],
    pub signature_commitment: [u8; 32],
    pub validator_commitment: [u8; 32],
    pub execution_trace_commitment: [u8; 32],
}

impl ExecutionPublicInputs {
    /// Fixed little-endian canonical encoding length.
    pub const CANONICAL_LEN: usize = 4
        + 32
        + 8 * 4
        + 4 * 2
        + ExecutionStateCommitment::CANONICAL_LEN * 2
        + 32 * 4;

    /// Validate relationships that must hold before a statement is proved or
    /// verified. Epoch arithmetic uses the same integer division convention as
    /// the existing block metadata proof.
    pub fn validate(&self) -> Result<(), ExecutionError> {
        if self.protocol_version != EXECUTION_STATEMENT_VERSION {
            return Err(ExecutionError::UnsupportedStatementVersion(
                self.protocol_version,
            ));
        }
        self.previous_state.validate()?;
        self.post_state.validate()?;
        if self.transaction_count != self.signature_count {
            return Err(ExecutionError::CountMismatch);
        }
        if self.transaction_count > EXECUTION_MAX_TRANSACTIONS {
            return Err(ExecutionError::TransactionCountExceeded(
                self.transaction_count,
            ));
        }
        if self.blocks_per_epoch == 0
            || self.epoch_id != self.block_index / self.blocks_per_epoch
        {
            return Err(ExecutionError::InvalidEpoch);
        }
        Ok(())
    }

    /// Encode the statement in a stable, fixed-width, little-endian format.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ExecutionError> {
        self.validate()?;
        let mut out = Vec::with_capacity(Self::CANONICAL_LEN);
        put_u32(&mut out, self.protocol_version);
        put_bytes(&mut out, &self.chain_id);
        put_u64(&mut out, self.block_index);
        put_u64(&mut out, self.epoch_id);
        put_u64(&mut out, self.shard_id);
        put_u64(&mut out, self.blocks_per_epoch);
        put_u32(&mut out, self.transaction_count);
        put_u32(&mut out, self.signature_count);
        out.extend_from_slice(&self.previous_state.to_canonical_bytes());
        out.extend_from_slice(&self.post_state.to_canonical_bytes());
        put_bytes(&mut out, &self.transaction_commitment);
        put_bytes(&mut out, &self.signature_commitment);
        put_bytes(&mut out, &self.validator_commitment);
        put_bytes(&mut out, &self.execution_trace_commitment);
        debug_assert_eq!(out.len(), Self::CANONICAL_LEN);
        Ok(out)
    }

    /// Decode exactly one canonical statement and validate it.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ExecutionError> {
        let mut cursor = Cursor::new(bytes);
        let protocol_version = cursor.u32()?;
        let chain_id = cursor.hash()?;
        let block_index = cursor.u64()?;
        let epoch_id = cursor.u64()?;
        let shard_id = cursor.u64()?;
        let blocks_per_epoch = cursor.u64()?;
        let transaction_count = cursor.u32()?;
        let signature_count = cursor.u32()?;
        let previous_state = ExecutionStateCommitment::from_canonical_bytes(
            cursor.take(ExecutionStateCommitment::CANONICAL_LEN)?,
        )?;
        let post_state = ExecutionStateCommitment::from_canonical_bytes(
            cursor.take(ExecutionStateCommitment::CANONICAL_LEN)?,
        )?;
        let transaction_commitment = cursor.hash()?;
        let signature_commitment = cursor.hash()?;
        let validator_commitment = cursor.hash()?;
        let execution_trace_commitment = cursor.hash()?;
        cursor.finish()?;
        let result = Self {
            protocol_version,
            chain_id,
            block_index,
            epoch_id,
            shard_id,
            blocks_per_epoch,
            transaction_count,
            signature_count,
            previous_state,
            post_state,
            transaction_commitment,
            signature_commitment,
            validator_commitment,
            execution_trace_commitment,
        };
        result.validate()?;
        Ok(result)
    }

    /// Domain-separated commitment to the complete public statement.
    pub fn commitment(&self) -> Result<[u8; 32], ExecutionError> {
        let mut hasher = Sha3_256::new();
        hasher.update(STATEMENT_COMMITMENT_DOMAIN);
        hasher.update(self.to_canonical_bytes()?);
        Ok(hasher.finalize().into())
    }
}

/// Framing for a future execution proof. The parser is strict about lengths,
/// trailing data, empty proofs, and unknown versions.
///
/// This type only serializes framing. A verifier must additionally verify the
/// contained STARK proof against [`ExecutionPublicInputs`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionProofEnvelope {
    pub public_inputs: ExecutionPublicInputs,
    pub proof: Vec<u8>,
}

impl ExecutionProofEnvelope {
    pub fn to_bytes(&self) -> Result<Vec<u8>, ExecutionError> {
        if self.proof.is_empty() {
            return Err(ExecutionError::EmptyProof);
        }
        let statement = self.public_inputs.to_canonical_bytes()?;
        let statement_len = u32::try_from(statement.len())
            .map_err(|_| ExecutionError::LengthOverflow)?;
        let proof_len = u32::try_from(self.proof.len())
            .map_err(|_| ExecutionError::LengthOverflow)?;

        let mut out = Vec::new();
        out.extend_from_slice(EXECUTION_PROOF_MAGIC);
        put_u32(&mut out, statement_len);
        out.extend_from_slice(&statement);
        put_u32(&mut out, proof_len);
        out.extend_from_slice(&self.proof);
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ExecutionError> {
        let mut cursor = Cursor::new(bytes);
        if cursor.take(EXECUTION_PROOF_MAGIC.len())? != EXECUTION_PROOF_MAGIC {
            return Err(ExecutionError::UnknownMagic);
        }
        let statement_len = cursor.u32()? as usize;
        if statement_len != ExecutionPublicInputs::CANONICAL_LEN {
            return Err(ExecutionError::InvalidStatementLength {
                expected: ExecutionPublicInputs::CANONICAL_LEN,
                actual: statement_len,
            });
        }
        let public_inputs = ExecutionPublicInputs::from_canonical_bytes(
            cursor.take(statement_len)?,
        )?;
        let proof_len = cursor.u32()? as usize;
        let proof = cursor.take(proof_len)?;
        if proof.is_empty() {
            return Err(ExecutionError::EmptyProof);
        }
        let proof = proof.to_vec();
        cursor.finish()?;
        Ok(Self {
            public_inputs,
            proof,
        })
    }
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes);
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u128(out: &mut Vec<u8>, value: u128) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Bounds-checked cursor used by all decoders. No input-controlled offset is
/// allowed to panic or cause an allocation before the bytes are checked.
struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ExecutionError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(ExecutionError::LengthOverflow)?;
        if end > self.bytes.len() {
            return Err(ExecutionError::Truncated {
                needed: len,
                remaining: self.bytes.len().saturating_sub(self.offset),
            });
        }
        let start = self.offset;
        self.offset = end;
        let bytes = self.bytes;
        Ok(&bytes[start..end])
    }

    fn u32(&mut self) -> Result<u32, ExecutionError> {
        let mut raw = [0u8; 4];
        raw.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(raw))
    }

    fn u64(&mut self) -> Result<u64, ExecutionError> {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(raw))
    }

    fn u128(&mut self) -> Result<u128, ExecutionError> {
        let mut raw = [0u8; 16];
        raw.copy_from_slice(self.take(16)?);
        Ok(u128::from_le_bytes(raw))
    }

    fn hash(&mut self) -> Result<[u8; 32], ExecutionError> {
        let mut raw = [0u8; 32];
        raw.copy_from_slice(self.take(32)?);
        Ok(raw)
    }

    fn finish(self) -> Result<(), ExecutionError> {
        let remaining = self.bytes.len().saturating_sub(self.offset);
        if remaining != 0 {
            return Err(ExecutionError::TrailingBytes { remaining });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(supply: u128) -> ExecutionStateCommitment {
        ExecutionStateCommitment::new([0x11; 32], [0x22; 32], [0x33; 32], supply)
    }

    fn inputs() -> ExecutionPublicInputs {
        ExecutionPublicInputs {
            protocol_version: EXECUTION_STATEMENT_VERSION,
            chain_id: [0x44; 32],
            block_index: 25,
            epoch_id: 2,
            shard_id: 7,
            blocks_per_epoch: 10,
            transaction_count: 3,
            signature_count: 3,
            previous_state: state(1_000),
            post_state: state(1_000),
            transaction_commitment: [0x55; 32],
            signature_commitment: [0x66; 32],
            validator_commitment: [0x77; 32],
            execution_trace_commitment: [0x88; 32],
        }
    }

    #[test]
    fn state_commitment_roundtrip_and_domain_separation() {
        let state = state(1_234_567);
        let encoded = state.to_canonical_bytes();
        assert_eq!(encoded.len(), ExecutionStateCommitment::CANONICAL_LEN);
        assert_eq!(
            ExecutionStateCommitment::from_canonical_bytes(&encoded).unwrap(),
            state
        );

        let mut other = state.clone();
        other.code_root[0] ^= 1;
        assert_ne!(state.commitment().unwrap(), other.commitment().unwrap());
    }

    #[test]
    fn public_inputs_roundtrip_and_tamper_detection() {
        let inputs = inputs();
        let encoded = inputs.to_canonical_bytes().unwrap();
        assert_eq!(encoded.len(), ExecutionPublicInputs::CANONICAL_LEN);
        assert_eq!(
            ExecutionPublicInputs::from_canonical_bytes(&encoded).unwrap(),
            inputs
        );

        let mut changed = inputs.clone();
        changed.transaction_commitment[0] ^= 1;
        assert_ne!(
            inputs.commitment().unwrap(),
            changed.commitment().unwrap()
        );
    }

    #[test]
    fn envelope_roundtrip_rejects_trailing_and_empty_proofs() {
        let envelope = ExecutionProofEnvelope {
            public_inputs: inputs(),
            proof: vec![1, 2, 3, 4],
        };
        let encoded = envelope.to_bytes().unwrap();
        assert_eq!(
            ExecutionProofEnvelope::from_bytes(&encoded).unwrap(),
            envelope
        );

        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(matches!(
            ExecutionProofEnvelope::from_bytes(&trailing),
            Err(ExecutionError::TrailingBytes { .. })
        ));

        let empty = ExecutionProofEnvelope {
            public_inputs: inputs(),
            proof: Vec::new(),
        };
        assert!(matches!(
            empty.to_bytes(),
            Err(ExecutionError::EmptyProof)
        ));
    }

    #[test]
    fn decoders_reject_unknown_versions_and_invalid_relationships() {
        let mut encoded = inputs().to_canonical_bytes().unwrap();
        encoded[..4].copy_from_slice(&99u32.to_le_bytes());
        assert!(matches!(
            ExecutionPublicInputs::from_canonical_bytes(&encoded),
            Err(ExecutionError::UnsupportedStatementVersion(99))
        ));

        let mut invalid = inputs();
        invalid.signature_count += 1;
        assert!(matches!(
            invalid.to_canonical_bytes(),
            Err(ExecutionError::CountMismatch)
        ));

        let mut invalid_epoch = inputs();
        invalid_epoch.epoch_id += 1;
        assert!(matches!(
            invalid_epoch.to_canonical_bytes(),
            Err(ExecutionError::InvalidEpoch)
        ));

        let mut invalid_state = inputs();
        invalid_state.previous_state.version = 1;
        assert!(matches!(
            invalid_state.to_canonical_bytes(),
            Err(ExecutionError::UnsupportedStateVersion(1))
        ));
    }

    #[test]
    fn truncated_envelopes_fail_without_panicking() {
        let envelope = ExecutionProofEnvelope {
            public_inputs: inputs(),
            proof: vec![7; 32],
        };
        let encoded = envelope.to_bytes().unwrap();
        for len in 0..encoded.len() {
            assert!(ExecutionProofEnvelope::from_bytes(&encoded[..len]).is_err());
        }
    }
}

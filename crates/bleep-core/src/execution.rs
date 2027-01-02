//! Canonical native-transaction encoding for execution-validity witnesses.
//!
//! This is a new execution-proof encoding, not the legacy transaction hash or
//! signature payload. It preserves all transaction fields, uses explicit
//! length prefixes, and widens block-body `u64` money values to ledger `u128`
//! values without truncation. Native block production and verification use the
//! same adapter; VM intents have a separate versioned encoding.

use sha3::{Digest, Sha3_256};
use thiserror::Error;

use crate::block::Transaction;
use crate::transaction::{
    from_block_transaction, ZKTransaction, MAX_TRANSACTION_BYTES,
};

pub const EXECUTION_TRANSACTION_DOMAIN: &[u8] = b"BLEEP:EXECUTION:TRANSACTION:V1\0";
pub const EXECUTION_TRANSACTION_COMMITMENT_DOMAIN: &[u8] =
    b"BLEEP:EXECUTION:TRANSACTION:COMMITMENT:V1\0";

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExecutionEncodingError {
    #[error("transaction amount or fee exceeds the signed payload range")]
    MoneyOutOfRange,
    #[error("unsupported native transaction version {0}")]
    UnsupportedVersion(u16),
    #[error("canonical transaction encoding exceeds {max} bytes")]
    TooLarge { max: usize },
    #[error("canonical transaction length overflow")]
    LengthOverflow,
}

/// Encode a ledger transaction for the execution-proof witness.
///
/// The encoding is domain-separated and contains, in order: transaction
/// version, length-delimited chain ID/sender/receiver, `u128` amount and fee,
/// `u64` timestamp and nonce, and a length-delimited signature. The signature
/// is included so the execution witness commits to the exact authenticated
/// transaction; signature validity itself is a separate constraint.
pub fn canonical_execution_transaction(
    transaction: &ZKTransaction,
) -> Result<Vec<u8>, ExecutionEncodingError> {
    if transaction.version != 1 && transaction.version != 2 {
        return Err(ExecutionEncodingError::UnsupportedVersion(
            transaction.version,
        ));
    }
    transaction
        .payload_amount()
        .map_err(|_| ExecutionEncodingError::MoneyOutOfRange)?;
    transaction
        .payload_fee()
        .map_err(|_| ExecutionEncodingError::MoneyOutOfRange)?;

    let encoded_len = canonical_len(transaction)?;
    let mut out = Vec::with_capacity(encoded_len);
    out.extend_from_slice(EXECUTION_TRANSACTION_DOMAIN);
    out.extend_from_slice(&transaction.version.to_le_bytes());
    push_length_delimited(&mut out, transaction.chain_id.as_bytes())?;
    push_length_delimited(&mut out, transaction.sender.as_bytes())?;
    push_length_delimited(&mut out, transaction.receiver.as_bytes())?;
    out.extend_from_slice(&transaction.amount.to_le_bytes());
    out.extend_from_slice(&transaction.fee.to_le_bytes());
    out.extend_from_slice(&transaction.timestamp.to_le_bytes());
    out.extend_from_slice(&transaction.nonce.to_le_bytes());
    push_length_delimited(&mut out, &transaction.signature)?;
    debug_assert_eq!(out.len(), encoded_len);
    Ok(out)
}

/// Encode a block-body transaction using the same canonical representation as
/// its ledger equivalent. Block `u64` values are widened losslessly.
pub fn canonical_execution_block_transaction(
    transaction: &Transaction,
) -> Result<Vec<u8>, ExecutionEncodingError> {
    canonical_execution_transaction(&from_block_transaction(transaction))
}

/// Commit to the exact canonical execution witness for a ledger transaction.
pub fn execution_transaction_commitment(
    transaction: &ZKTransaction,
) -> Result<[u8; 32], ExecutionEncodingError> {
    commitment_from_encoding(canonical_execution_transaction(transaction)?)
}

/// Commit to the exact canonical execution witness for a block transaction.
pub fn execution_block_transaction_commitment(
    transaction: &Transaction,
) -> Result<[u8; 32], ExecutionEncodingError> {
    commitment_from_encoding(canonical_execution_block_transaction(transaction)?)
}

fn commitment_from_encoding(
    encoded: Vec<u8>,
) -> Result<[u8; 32], ExecutionEncodingError> {
    let mut hasher = Sha3_256::new();
    hasher.update(EXECUTION_TRANSACTION_COMMITMENT_DOMAIN);
    hasher.update(encoded);
    Ok(hasher.finalize().into())
}

fn canonical_len(transaction: &ZKTransaction) -> Result<usize, ExecutionEncodingError> {
    // Domain, version, four u64 length prefixes, two u128 money fields, and
    // two u64 timestamp/nonce fields, plus the variable field bytes.
    let mut len = EXECUTION_TRANSACTION_DOMAIN.len();
    for extra in [
        2usize,
        8,
        transaction.chain_id.len(),
        8,
        transaction.sender.len(),
        8,
        transaction.receiver.len(),
        16,
        16,
        8,
        8,
        8,
        transaction.signature.len(),
    ] {
        len = len
            .checked_add(extra)
            .ok_or(ExecutionEncodingError::LengthOverflow)?;
    }
    if len > MAX_TRANSACTION_BYTES {
        return Err(ExecutionEncodingError::TooLarge {
            max: MAX_TRANSACTION_BYTES,
        });
    }
    Ok(len)
}

fn push_length_delimited(
    out: &mut Vec<u8>,
    bytes: &[u8],
) -> Result<(), ExecutionEncodingError> {
    let len = u64::try_from(bytes.len()).map_err(|_| ExecutionEncodingError::LengthOverflow)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transaction() -> ZKTransaction {
        ZKTransaction {
            version: 2,
            chain_id: "BLEEP-test".into(),
            sender: "sender".into(),
            receiver: "receiver".into(),
            amount: 1_000,
            fee: 7,
            timestamp: 1_700_000_000,
            nonce: 9,
            signature: vec![0x42; 64],
        }
    }

    #[test]
    fn block_and_ledger_encodings_are_identical() {
        let ledger = transaction();
        let block = Transaction::from_ledger(&ledger).expect("money fits the block body");
        let ledger_bytes = canonical_execution_transaction(&ledger).unwrap();
        let block_bytes = canonical_execution_block_transaction(&block).unwrap();
        assert_eq!(ledger_bytes, block_bytes);
        assert_eq!(
            execution_transaction_commitment(&ledger).unwrap(),
            execution_block_transaction_commitment(&block).unwrap()
        );
    }

    #[test]
    fn encoding_commits_to_signature_and_uses_execution_domain() {
        let original = transaction();
        let mut changed = original.clone();
        changed.signature[0] ^= 1;
        let original_bytes = canonical_execution_transaction(&original).unwrap();
        let changed_bytes = canonical_execution_transaction(&changed).unwrap();
        assert_ne!(original_bytes, changed_bytes);
        assert_ne!(
            execution_transaction_commitment(&original).unwrap(),
            execution_transaction_commitment(&changed).unwrap()
        );
        assert!(original_bytes.starts_with(EXECUTION_TRANSACTION_DOMAIN));
        assert!(!original_bytes.starts_with(b"BLEEP:TRANSACTION:V2\0"));
    }

    #[test]
    fn encoding_rejects_unknown_versions_and_out_of_range_money() {
        let mut unknown = transaction();
        unknown.version = 99;
        assert!(matches!(
            canonical_execution_transaction(&unknown),
            Err(ExecutionEncodingError::UnsupportedVersion(99))
        ));

        let mut excessive = transaction();
        excessive.amount = crate::transaction::MAX_TRANSACTION_AMOUNT + 1;
        assert!(matches!(
            canonical_execution_transaction(&excessive),
            Err(ExecutionEncodingError::MoneyOutOfRange)
        ));
    }

    #[test]
    fn encoding_uses_explicit_little_endian_lengths_and_money() {
        let mut tx = transaction();
        tx.version = 1;
        tx.chain_id = "c".into();
        tx.sender = "s".into();
        tx.receiver = "r".into();
        tx.amount = 1;
        tx.fee = 0;
        tx.timestamp = 2;
        tx.nonce = 3;
        tx.signature.clear();
        let encoded = canonical_execution_transaction(&tx).unwrap();
        let mut offset = EXECUTION_TRANSACTION_DOMAIN.len();
        assert_eq!(&encoded[offset..offset + 2], &1u16.to_le_bytes());
        offset += 2;
        assert_eq!(&encoded[offset..offset + 8], &1u64.to_le_bytes());
        offset += 8;
        assert_eq!(encoded[offset], b'c');
        offset += 1;
        assert_eq!(&encoded[offset..offset + 8], &1u64.to_le_bytes());
        offset += 8;
        assert_eq!(encoded[offset], b's');
        offset += 1;
        assert_eq!(&encoded[offset..offset + 8], &1u64.to_le_bytes());
        offset += 8;
        assert_eq!(encoded[offset], b'r');
        offset += 1;
        assert_eq!(&encoded[offset..offset + 16], &1u128.to_le_bytes());
        offset += 16;
        assert_eq!(&encoded[offset..offset + 16], &0u128.to_le_bytes());
        offset += 16;
        assert_eq!(&encoded[offset..offset + 8], &2u64.to_le_bytes());
        offset += 8;
        assert_eq!(&encoded[offset..offset + 8], &3u64.to_le_bytes());
        offset += 8;
        assert_eq!(&encoded[offset..offset + 8], &0u64.to_le_bytes());
        offset += 8;
        assert_eq!(offset, encoded.len());
    }
}

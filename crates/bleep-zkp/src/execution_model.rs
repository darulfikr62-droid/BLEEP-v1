//! Engine-independent execution state, diffs, and canonical operation traces.
//!
//! The types in this module deliberately do not depend on `bleep-core`,
//! `bleep-state`, or `bleep-vm`. Adapters at those boundaries convert their
//! native transactions and VM `StateDiff` values into this representation.
//! Legacy Sparse Merkle roots are not used or reinterpreted here.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use thiserror::Error;

use crate::execution::{
    ExecutionError, ExecutionStateCommitment, EXECUTION_STATE_COMMITMENT_VERSION,
};

pub type AccountId = [u8; 32];
pub type Word = [u8; 32];

pub const EXECUTION_ACCOUNT_DOMAIN: &[u8] = b"BLEEP:EXECUTION:ACCOUNT:V1\0";
pub const EXECUTION_CHAIN_ID_DOMAIN: &[u8] = b"BLEEP:EXECUTION:CHAIN_ID:V1\0";
pub const EXECUTION_STATE_ROOT_DOMAIN: &[u8] = b"BLEEP:EXECUTION:STATE:ROOT:V2\0";
pub const EXECUTION_OPERATION_DOMAIN: &[u8] = b"BLEEP:EXECUTION:OPERATION:V1\0";
pub const EXECUTION_OPERATION_COMMITMENT_DOMAIN: &[u8] =
    b"BLEEP:EXECUTION:OPERATION:COMMITMENT:V1\0";
pub const EXECUTION_MAX_OPERATIONS: usize = 64;
pub const EXECUTION_MAX_STATE_BYTES: usize = 16 * 1024 * 1024;
/// Protocol supply cap in the same micro-BLEEP units as `StateManager`.
pub const EXECUTION_MAX_SUPPLY: u128 = 200_000_000 * 100_000_000;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExecutionModelError {
    #[error("invalid execution state: {0}")]
    InvalidState(String),
    #[error("execution state encoding exceeds {max} bytes")]
    StateTooLarge { max: usize },
    #[error("unsupported native transaction version {0}")]
    UnsupportedTransactionVersion(u16),
    #[error("native transaction chain ID is empty")]
    EmptyChainId,
    #[error("native transaction sender or receiver is empty")]
    EmptyAccount,
    #[error("native transaction amount must be greater than zero")]
    ZeroAmount,
    #[error("native transaction version 1 cannot carry a fee")]
    LegacyFee,
    #[error("account arithmetic overflow")]
    Overflow,
    #[error("insufficient balance for {0:?}")]
    InsufficientBalance(AccountId),
    #[error("nonce mismatch for account {account:?}: expected {expected}, got {actual}")]
    NonceMismatch {
        account: AccountId,
        expected: u64,
        actual: u64,
    },
    #[error("nonce increment must be exactly one")]
    InvalidNonceIncrement,
    #[error("storage old value does not match the execution state")]
    StorageMismatch,
    #[error("code old value does not match the execution state")]
    CodeMismatch,
    #[error("issued supply does not equal the sum of account balances")]
    SupplyInvariant,
    #[error("issued supply exceeds the protocol supply cap")]
    SupplyCapExceeded,
    #[error("execution diff has an invalid shape: {0}")]
    InvalidDiff(String),
    #[error("operation count {count} exceeds the execution limit {max}")]
    TooManyOperations { count: usize, max: usize },
    #[error("operation item index {actual} does not match item {expected}")]
    OperationItemMismatch { expected: u32, actual: u32 },
    #[error("operation kind is not supported for this state component")]
    InvalidOperation,
    #[error("VM engine {0} is not enabled for execution proofs")]
    UnsupportedEngine(String),
    #[error("VM intent is not supported by the execution proof profile")]
    UnsupportedIntent,
    #[error("failed VM execution must not contain state changes")]
    FailedExecutionHasDiff,
    #[error("VM gas limit {limit} is below gas used {used}")]
    GasUnderflow { limit: u64, used: u64 },
    #[error("canonical execution encoding is truncated")]
    Truncated,
    #[error("canonical execution encoding has trailing bytes")]
    TrailingBytes,
    #[error("canonical execution length overflow")]
    LengthOverflow,
    #[error("execution state commitment error: {0}")]
    Commitment(#[from] ExecutionError),
}

pub type ExecutionModelResult<T> = Result<T, ExecutionModelError>;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionAccount {
    pub balance: u128,
    pub nonce: u64,
    pub code_hash: Option<Word>,
}

/// Complete execution state covered by the versioned execution-state root.
///
/// `code` contains the actual bytecode, not only its hash. Storage values are
/// 32-byte words and an absent entry is distinct from a present zero word.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionState {
    pub accounts: BTreeMap<AccountId, ExecutionAccount>,
    pub code: BTreeMap<AccountId, Vec<u8>>,
    pub storage: BTreeMap<(AccountId, Word), Word>,
    pub issued_supply: u128,
}

impl ExecutionState {
    pub fn new(issued_supply: u128) -> Self {
        Self {
            issued_supply,
            ..Self::default()
        }
    }

    pub fn account_id(address: &str) -> AccountId {
        let mut hasher = Sha3_256::new();
        hasher.update(EXECUTION_ACCOUNT_DOMAIN);
        hasher.update((address.len() as u64).to_le_bytes());
        hasher.update(address.as_bytes());
        hasher.finalize().into()
    }

    pub fn chain_id_commitment(chain_id: &str) -> [u8; 32] {
        hash_with_domain(EXECUTION_CHAIN_ID_DOMAIN, chain_id.as_bytes())
    }

    pub fn code_hash(bytecode: &[u8]) -> Word {
        let mut hasher = Sha3_256::new();
        hasher.update(b"BLEEP:EXECUTION:CODE:HASH:V1\0");
        hasher.update((bytecode.len() as u64).to_le_bytes());
        hasher.update(bytecode);
        hasher.finalize().into()
    }

    pub fn validate(&self) -> ExecutionModelResult<()> {
        let mut total = 0u128;
        for (address, account) in &self.accounts {
            total = total
                .checked_add(account.balance)
                .ok_or_else(|| ExecutionModelError::InvalidState("balance sum overflow".into()))?;
            if let Some(expected) = account.code_hash {
                let bytecode = self.code.get(address).ok_or_else(|| {
                    ExecutionModelError::InvalidState(format!(
                        "account {address:?} has a code hash but no code"
                    ))
                })?;
                if Self::code_hash(bytecode) != expected {
                    return Err(ExecutionModelError::InvalidState(
                        "account code hash does not match bytecode".into(),
                    ));
                }
            }
        }
        if total > EXECUTION_MAX_SUPPLY || self.issued_supply > EXECUTION_MAX_SUPPLY {
            return Err(ExecutionModelError::SupplyCapExceeded);
        }
        if total != self.issued_supply {
            return Err(ExecutionModelError::SupplyInvariant);
        }
        for (address, bytecode) in &self.code {
            let account = self.accounts.get(address).ok_or_else(|| {
                ExecutionModelError::InvalidState("code entry has no account".into())
            })?;
            if account.code_hash != Some(Self::code_hash(bytecode)) {
                return Err(ExecutionModelError::InvalidState(
                    "code entry and account code hash differ".into(),
                ));
            }
        }
        if self
            .storage
            .keys()
            .any(|(address, _)| !self.accounts.contains_key(address))
        {
            return Err(ExecutionModelError::InvalidState(
                "storage entry has no account".into(),
            ));
        }
        Ok(())
    }

    /// Compute the version-2 execution-state commitment.
    ///
    /// Each set has its own domain and a deterministic ordered Merkle root.
    /// Odd nodes are promoted unchanged; this rule is part of version 2 and is
    /// never applied to historical BLEEP Sparse Merkle roots.
    pub fn commitment(&self) -> ExecutionModelResult<ExecutionStateCommitment> {
        self.validate()?;
        let mut account_leaves = Vec::with_capacity(self.accounts.len());
        for (address, account) in &self.accounts {
            let mut encoded = Vec::new();
            put_bytes(&mut encoded, address)?;
            put_u128(&mut encoded, account.balance);
            put_u64(&mut encoded, account.nonce);
            match account.code_hash {
                Some(hash) => {
                    encoded.push(1);
                    encoded.extend_from_slice(&hash);
                }
                None => encoded.push(0),
            }
            account_leaves.push(hash_with_domain(
                b"BLEEP:EXECUTION:ACCOUNT:LEAF:V2\0",
                &encoded,
            ));
        }

        let mut code_leaves = Vec::with_capacity(self.code.len());
        for (address, bytecode) in &self.code {
            let mut encoded = Vec::new();
            put_bytes(&mut encoded, address)?;
            put_bytes(&mut encoded, bytecode)?;
            code_leaves.push(hash_with_domain(
                b"BLEEP:EXECUTION:CODE:LEAF:V2\0",
                &encoded,
            ));
        }

        let mut storage_leaves = Vec::with_capacity(self.storage.len());
        for ((contract, key), value) in &self.storage {
            let mut encoded = Vec::new();
            put_bytes(&mut encoded, contract)?;
            put_bytes(&mut encoded, key)?;
            put_bytes(&mut encoded, value)?;
            storage_leaves.push(hash_with_domain(
                b"BLEEP:EXECUTION:STORAGE:LEAF:V2\0",
                &encoded,
            ));
        }

        Ok(ExecutionStateCommitment::new(
            merkle_root(b"BLEEP:EXECUTION:ACCOUNT:TREE:V2\0", account_leaves),
            merkle_root(b"BLEEP:EXECUTION:CODE:TREE:V2\0", code_leaves),
            merkle_root(
                b"BLEEP:EXECUTION:STORAGE:TREE:V2\0",
                storage_leaves,
            ),
            self.issued_supply,
        ))
    }

    /// Canonical state encoding used for snapshots and differential tests.
    pub fn to_canonical_bytes(&self) -> ExecutionModelResult<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::new();
        put_u32(&mut out, EXECUTION_STATE_COMMITMENT_VERSION);
        put_u128(&mut out, self.issued_supply);
        put_len(&mut out, self.accounts.len())?;
        for (address, account) in &self.accounts {
            put_bytes(&mut out, address)?;
            put_u128(&mut out, account.balance);
            put_u64(&mut out, account.nonce);
            match account.code_hash {
                Some(hash) => {
                    out.push(1);
                    out.extend_from_slice(&hash);
                }
                None => out.push(0),
            }
        }
        put_len(&mut out, self.code.len())?;
        for (address, bytecode) in &self.code {
            put_bytes(&mut out, address)?;
            put_bytes(&mut out, bytecode)?;
        }
        put_len(&mut out, self.storage.len())?;
        for ((contract, key), value) in &self.storage {
            put_bytes(&mut out, contract)?;
            put_bytes(&mut out, key)?;
            put_bytes(&mut out, value)?;
        }
        if out.len() > EXECUTION_MAX_STATE_BYTES {
            return Err(ExecutionModelError::StateTooLarge {
                max: EXECUTION_MAX_STATE_BYTES,
            });
        }
        Ok(out)
    }

    /// Apply a complete diff to a cloned state. The caller receives a new
    /// value only after every check and the final supply invariant succeed.
    pub fn apply_diff(&self, diff: &ExecutionDiff) -> ExecutionModelResult<Self> {
        self.validate()?;
        diff.validate_shape()?;
        let balance_delta = diff.balances.values().try_fold(0i128, |total, delta| {
            total.checked_add(*delta).ok_or(ExecutionModelError::Overflow)
        })?;
        if balance_delta != diff.issuance_delta {
            return Err(ExecutionModelError::InvalidDiff(format!(
                "balance delta {balance_delta} does not match issuance delta {}",
                diff.issuance_delta
            )));
        }
        let mut next = self.clone();

        for (account, delta) in &diff.balances {
            let delta = *delta;
            let current = next.accounts.get(account).cloned().unwrap_or_default();
            let balance = if delta >= 0 {
                current
                    .balance
                    .checked_add(delta.unsigned_abs())
                    .ok_or(ExecutionModelError::Overflow)?
            } else {
                current
                    .balance
                    .checked_sub(delta.unsigned_abs())
                    .ok_or(ExecutionModelError::InsufficientBalance(*account))?
            };
            next.accounts.insert(
                *account,
                ExecutionAccount {
                    balance,
                    ..current
                },
            );
        }

        for (account, update) in &diff.nonces {
            let current = next.accounts.get(account).cloned().unwrap_or_default();
            if current.nonce != update.old_nonce {
                return Err(ExecutionModelError::NonceMismatch {
                    account: *account,
                    expected: current.nonce,
                    actual: update.old_nonce,
                });
            }
            if update.new_nonce != update.old_nonce.checked_add(1).ok_or(
                ExecutionModelError::InvalidNonceIncrement,
            )? {
                return Err(ExecutionModelError::InvalidNonceIncrement);
            }
            next.accounts.insert(
                *account,
                ExecutionAccount {
                    nonce: update.new_nonce,
                    ..current
                },
            );
        }

        // Apply code before storage so a diff can deploy a new contract and
        // write its initial storage atomically. The original state is never
        // mutated if any later check fails.
        for (address, update) in &diff.code {
            let current = next.code.get(address).cloned();
            if current != update.old_code {
                return Err(ExecutionModelError::CodeMismatch);
            }
            let account = next.accounts.get(address).cloned().unwrap_or_default();
            match &update.new_code {
                Some(bytecode) => {
                    let hash = Self::code_hash(bytecode);
                    next.code.insert(*address, bytecode.clone());
                    next.accounts.insert(
                        *address,
                        ExecutionAccount {
                            code_hash: Some(hash),
                            ..account
                        },
                    );
                }
                None => {
                    next.code.remove(address);
                    next.accounts.insert(
                        *address,
                        ExecutionAccount {
                            code_hash: None,
                            ..account
                        },
                    );
                }
            }
        }

        for ((contract, key), update) in &diff.storage {
            if !next.accounts.contains_key(contract) {
                return Err(ExecutionModelError::InvalidState(
                    "storage update has no contract account".into(),
                ));
            }
            let current = next.storage.get(&(*contract, *key)).copied();
            if current != update.old_value {
                return Err(ExecutionModelError::StorageMismatch);
            }
            match update.new_value {
                Some(value) => next.storage.insert((*contract, *key), value),
                None => next.storage.remove(&(*contract, *key)),
            };
        }

        if diff.issuance_delta >= 0 {
            next.issued_supply = next
                .issued_supply
                .checked_add(diff.issuance_delta.unsigned_abs())
                .ok_or(ExecutionModelError::Overflow)?;
        } else {
            next.issued_supply = next
                .issued_supply
                .checked_sub(diff.issuance_delta.unsigned_abs())
                .ok_or(ExecutionModelError::InsufficientBalance([0u8; 32]))?;
        }
        next.validate()?;
        Ok(next)
    }

    /// Derive the canonical arithmetic trace for a diff against this state.
    pub fn operations_for_diff(
        &self,
        diff: &ExecutionDiff,
        item_index: u32,
    ) -> ExecutionModelResult<Vec<ExecutionOperation>> {
        diff.validate_shape()?;
        self.validate()?;
        let mut operations = Vec::new();
        for (account, delta) in &diff.balances {
            let delta = *delta;
            let old = self.accounts.get(account).map_or(0, |a| a.balance);
            let new = if delta >= 0 {
                old.checked_add(delta.unsigned_abs())
            } else {
                old.checked_sub(delta.unsigned_abs())
            }
            .ok_or(ExecutionModelError::Overflow)?;
            operations.push(ExecutionOperation::balance(
                item_index,
                *account,
                old,
                new,
                delta.unsigned_abs(),
                delta >= 0,
            ));
        }
        for (account, update) in &diff.nonces {
            operations.push(ExecutionOperation {
                item_index,
                kind: ExecutionOperationKind::NonceIncrement,
                account: *account,
                old: word_from_u128(u128::from(update.old_nonce)),
                new: word_from_u128(u128::from(update.new_nonce)),
                amount: 1,
                old_present: true,
                new_present: true,
                aux: 0,
            });
        }
        for ((contract, key), update) in &diff.storage {
            let old = update.old_value.unwrap_or([0u8; 32]);
            let new = update.new_value.unwrap_or([0u8; 32]);
            let mut operation = ExecutionOperation::wide(
                item_index,
                ExecutionOperationKind::StorageWrite,
                *contract,
                old,
                new,
            );
            operation.old_present = update.old_value.is_some();
            operation.new_present = update.new_value.is_some();
            operation.aux = u64::from(key[0]);
            operations.push(operation);
        }
        for (address, update) in &diff.code {
            let old_code = update.old_code.as_deref().or_else(|| self.code.get(address).map(Vec::as_slice));
            let old_hash = old_code.map(Self::code_hash).unwrap_or([0u8; 32]);
            let new_hash = update
                .new_code
                .as_deref()
                .map(Self::code_hash)
                .unwrap_or([0u8; 32]);
            let mut operation = ExecutionOperation::wide(
                item_index,
                ExecutionOperationKind::CodeUpdate,
                *address,
                old_hash,
                new_hash,
            );
            operation.old_present = update.old_code.is_some() || old_code.is_some();
            operation.new_present = update.new_code.is_some();
            operation.aux = update.new_code.as_ref().map_or(0, |c| c.len() as u64);
            operations.push(operation);
        }
        if diff.issuance_delta != 0 {
            let old = self.issued_supply;
            let new = if diff.issuance_delta >= 0 {
                old.checked_add(diff.issuance_delta.unsigned_abs())
            } else {
                old.checked_sub(diff.issuance_delta.unsigned_abs())
            }
            .ok_or(ExecutionModelError::Overflow)?;
            operations.push(ExecutionOperation::supply(
                item_index,
                old,
                new,
                diff.issuance_delta.unsigned_abs(),
                diff.issuance_delta >= 0,
            ));
        }
        if diff.gas_used != 0 || diff.gas_limit != 0 {
            if diff.gas_used > diff.gas_limit {
                return Err(ExecutionModelError::GasUnderflow {
                    limit: diff.gas_limit,
                    used: diff.gas_used,
                });
            }
            operations.push(ExecutionOperation::gas(
                item_index,
                diff.gas_limit,
                diff.gas_limit - diff.gas_used,
                diff.gas_used,
            ));
        }
        for event in &diff.events {
            operations.push(ExecutionOperation::event(
                item_index,
                event,
            ));
        }
        if operations.len() > EXECUTION_MAX_OPERATIONS {
            return Err(ExecutionModelError::TooManyOperations {
                count: operations.len(),
                max: EXECUTION_MAX_OPERATIONS,
            });
        }
        Ok(operations)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonceChange {
    pub old_nonce: u64,
    pub new_nonce: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageChange {
    pub old_value: Option<Word>,
    pub new_value: Option<Word>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeChange {
    pub old_code: Option<Vec<u8>>,
    pub new_code: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionEvent {
    pub contract: AccountId,
    pub topics: Vec<Word>,
    pub data: Vec<u8>,
    pub log_index: u32,
}

/// Complete atomic state mutation produced by one native transaction or VM
/// intent. Maps are ordered so their canonical encoding is deterministic.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionDiff {
    pub balances: BTreeMap<AccountId, i128>,
    pub nonces: BTreeMap<AccountId, NonceChange>,
    pub storage: BTreeMap<(AccountId, Word), StorageChange>,
    pub code: BTreeMap<AccountId, CodeChange>,
    pub events: Vec<ExecutionEvent>,
    pub issuance_delta: i128,
    pub gas_limit: u64,
    pub gas_used: u64,
}

impl ExecutionDiff {
    pub fn validate_shape(&self) -> ExecutionModelResult<()> {
        if self.gas_used > self.gas_limit {
            return Err(ExecutionModelError::GasUnderflow {
                limit: self.gas_limit,
                used: self.gas_used,
            });
        }
        for update in self.nonces.values() {
            if update.new_nonce != update.old_nonce.checked_add(1).ok_or(
                ExecutionModelError::InvalidNonceIncrement,
            )? {
                return Err(ExecutionModelError::InvalidNonceIncrement);
            }
        }
        for (index, event) in self.events.iter().enumerate() {
            if event.log_index as usize != index || event.topics.len() > 4 {
                return Err(ExecutionModelError::InvalidDiff(
                    "event indices must be sequential and topics bounded".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn is_state_empty(&self) -> bool {
        self.balances.is_empty()
            && self.nonces.is_empty()
            && self.storage.is_empty()
            && self.code.is_empty()
            && self.events.is_empty()
            && self.issuance_delta == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ExecutionOperationKind {
    Noop = 0,
    BalanceCredit = 1,
    BalanceDebit = 2,
    NonceIncrement = 3,
    StorageWrite = 4,
    CodeUpdate = 5,
    SupplyCredit = 6,
    SupplyDebit = 7,
    GasCharge = 8,
    Event = 9,
}

impl ExecutionOperationKind {
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            0 => Self::Noop,
            1 => Self::BalanceCredit,
            2 => Self::BalanceDebit,
            3 => Self::NonceIncrement,
            4 => Self::StorageWrite,
            5 => Self::CodeUpdate,
            6 => Self::SupplyCredit,
            7 => Self::SupplyDebit,
            8 => Self::GasCharge,
            9 => Self::Event,
            _ => return None,
        })
    }

    pub fn is_arithmetic(self) -> bool {
        !matches!(
            self,
            Self::Noop | Self::StorageWrite | Self::CodeUpdate | Self::Event
        )
    }

    pub fn is_wide(self) -> bool {
        matches!(self, Self::StorageWrite | Self::CodeUpdate)
    }
}

/// One canonical state operation. `old` and `new` are little-endian 256-bit
/// words; balance, nonce, supply, and gas operations use only the low 128 bits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionOperation {
    pub item_index: u32,
    pub kind: ExecutionOperationKind,
    pub account: AccountId,
    pub old: Word,
    pub new: Word,
    pub amount: u128,
    pub old_present: bool,
    pub new_present: bool,
    pub aux: u64,
}

impl ExecutionOperation {
    pub const CANONICAL_LEN: usize = 4 + 1 + 32 + 32 + 32 + 16 + 1 + 1 + 8;

    fn balance(
        item_index: u32,
        account: AccountId,
        old: u128,
        new: u128,
        amount: u128,
        credit: bool,
    ) -> Self {
        Self {
            item_index,
            kind: if credit {
                ExecutionOperationKind::BalanceCredit
            } else {
                ExecutionOperationKind::BalanceDebit
            },
            account,
            old: word_from_u128(old),
            new: word_from_u128(new),
            amount,
            old_present: true,
            new_present: true,
            aux: 0,
        }
    }

    fn supply(
        item_index: u32,
        old: u128,
        new: u128,
        amount: u128,
        credit: bool,
    ) -> Self {
        Self {
            item_index,
            kind: if credit {
                ExecutionOperationKind::SupplyCredit
            } else {
                ExecutionOperationKind::SupplyDebit
            },
            account: [0u8; 32],
            old: word_from_u128(old),
            new: word_from_u128(new),
            amount,
            old_present: true,
            new_present: true,
            aux: 0,
        }
    }

    fn gas(item_index: u32, limit: u64, remaining: u64, used: u64) -> Self {
        Self {
            item_index,
            kind: ExecutionOperationKind::GasCharge,
            account: [0u8; 32],
            old: word_from_u128(u128::from(limit)),
            new: word_from_u128(u128::from(remaining)),
            amount: u128::from(used),
            old_present: true,
            new_present: true,
            aux: 0,
        }
    }

    fn event(item_index: u32, event: &ExecutionEvent) -> Self {
        Self {
            item_index,
            kind: ExecutionOperationKind::Event,
            account: event.contract,
            old: word_from_u128(u128::from(event.log_index)),
            new: word_from_u128(u128::from(event.log_index) + 1),
            amount: 0,
            old_present: true,
            new_present: true,
            aux: event.data.len() as u64,
        }
    }

    fn wide(
        item_index: u32,
        kind: ExecutionOperationKind,
        account: AccountId,
        old: Word,
        new: Word,
    ) -> Self {
        Self {
            item_index,
            kind,
            account,
            old,
            new,
            amount: 0,
            old_present: true,
            new_present: true,
            aux: 0,
        }
    }

    pub fn noop() -> Self {
        Self {
            item_index: u32::MAX,
            kind: ExecutionOperationKind::Noop,
            account: [0u8; 32],
            old: [0u8; 32],
            new: [0u8; 32],
            amount: 0,
            old_present: false,
            new_present: false,
            aux: 0,
        }
    }

    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::CANONICAL_LEN);
        put_u32(&mut out, self.item_index);
        out.push(self.kind as u8);
        out.extend_from_slice(&self.account);
        out.extend_from_slice(&self.old);
        out.extend_from_slice(&self.new);
        put_u128(&mut out, self.amount);
        out.push(u8::from(self.old_present));
        out.push(u8::from(self.new_present));
        put_u64(&mut out, self.aux);
        debug_assert_eq!(out.len(), Self::CANONICAL_LEN);
        out
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> ExecutionModelResult<Self> {
        if bytes.len() != Self::CANONICAL_LEN {
            return Err(if bytes.len() < Self::CANONICAL_LEN {
                ExecutionModelError::Truncated
            } else {
                ExecutionModelError::TrailingBytes
            });
        }
        let item_index = u32::from_le_bytes(bytes[0..4].try_into().expect("fixed length"));
        let kind = ExecutionOperationKind::from_u8(bytes[4])
            .ok_or(ExecutionModelError::InvalidOperation)?;
        let account: AccountId = bytes[5..37].try_into().expect("fixed length");
        let old: Word = bytes[37..69].try_into().expect("fixed length");
        let new: Word = bytes[69..101].try_into().expect("fixed length");
        let amount = u128::from_le_bytes(bytes[101..117].try_into().expect("fixed length"));
        let old_present = match bytes[117] {
            0 => false,
            1 => true,
            _ => return Err(ExecutionModelError::InvalidOperation),
        };
        let new_present = match bytes[118] {
            0 => false,
            1 => true,
            _ => return Err(ExecutionModelError::InvalidOperation),
        };
        let aux = u64::from_le_bytes(bytes[119..127].try_into().expect("fixed length"));
        let operation = Self {
            item_index,
            kind,
            account,
            old,
            new,
            amount,
            old_present,
            new_present,
            aux,
        };
        operation.validate_shape()?;
        Ok(operation)
    }

    pub fn validate_shape(&self) -> ExecutionModelResult<()> {
        if !self.kind.is_arithmetic() && self.amount != 0 {
            return Err(ExecutionModelError::InvalidOperation);
        }
        if self.kind.is_arithmetic() && (!self.old_present || !self.new_present) {
            return Err(ExecutionModelError::InvalidOperation);
        }
        if self.kind == ExecutionOperationKind::Noop
            && (self.item_index != u32::MAX
                || self.old != [0u8; 32]
                || self.new != [0u8; 32]
                || self.amount != 0
                || self.old_present
                || self.new_present
                || self.aux != 0)
        {
            return Err(ExecutionModelError::InvalidOperation);
        }
        Ok(())
    }
}

pub fn operations_commitment(operations: &[ExecutionOperation]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(EXECUTION_OPERATION_COMMITMENT_DOMAIN);
    hasher.update((operations.len() as u64).to_le_bytes());
    for operation in operations {
        hasher.update(operation.to_canonical_bytes());
    }
    hasher.finalize().into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NativeAction {
    Transfer,
    ValidatorStake,
    Issuance,
    Burn,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeTransaction {
    pub version: u16,
    pub chain_id: String,
    pub sender: String,
    pub receiver: String,
    pub amount: u128,
    pub fee: u128,
    pub timestamp: u64,
    pub nonce: u64,
    pub signature: Vec<u8>,
    pub action: NativeAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeExecution {
    pub transaction: NativeTransaction,
    pub fee_treasury: AccountId,
    pub stake_account: AccountId,
}

impl NativeTransaction {
    /// Validate the engine-independent native transaction shape. Ledger-specific
    /// nonce, balance, and authorization checks remain in `NativeExecution`.
    pub fn validate_shape(&self) -> ExecutionModelResult<()> {
        if self.version != 1 && self.version != 2 {
            return Err(ExecutionModelError::UnsupportedTransactionVersion(self.version));
        }
        if self.version == 1 && self.fee != 0 {
            return Err(ExecutionModelError::LegacyFee);
        }
        if self.chain_id.is_empty() {
            return Err(ExecutionModelError::EmptyChainId);
        }
        if self.sender.is_empty() || self.receiver.is_empty() || self.timestamp == 0 {
            return Err(ExecutionModelError::EmptyAccount);
        }
        if self.amount == 0 {
            return Err(ExecutionModelError::ZeroAmount);
        }
        Ok(())
    }
}

impl NativeExecution {
    pub fn to_diff(&self, state: &ExecutionState) -> ExecutionModelResult<ExecutionDiff> {
        let tx = &self.transaction;
        tx.validate_shape()?;
        let sender = ExecutionState::account_id(&tx.sender);
        let current_nonce = state.accounts.get(&sender).map_or(0, |account| account.nonce);
        if current_nonce != tx.nonce {
            return Err(ExecutionModelError::NonceMismatch {
                account: sender,
                expected: current_nonce,
                actual: tx.nonce,
            });
        }
        let next_nonce = tx.nonce.checked_add(1).ok_or(ExecutionModelError::InvalidNonceIncrement)?;
        let receiver = if tx.action == NativeAction::ValidatorStake {
            self.stake_account
        } else {
            ExecutionState::account_id(&tx.receiver)
        };
        let amount = i128::try_from(tx.amount).map_err(|_| ExecutionModelError::Overflow)?;
        let fee = i128::try_from(tx.fee).map_err(|_| ExecutionModelError::Overflow)?;
        let total = amount
            .checked_add(fee)
            .ok_or(ExecutionModelError::Overflow)?;
        let mut diff = ExecutionDiff::default();
        diff.nonces.insert(
            sender,
            NonceChange {
                old_nonce: tx.nonce,
                new_nonce: next_nonce,
            },
        );
        diff.gas_limit = 21_000;
        diff.gas_used = 21_000;
        match tx.action {
            NativeAction::Transfer | NativeAction::ValidatorStake => {
                add_delta(&mut diff, sender, -total)?;
                add_delta(&mut diff, receiver, amount)?;
                if fee != 0 {
                    add_delta(&mut diff, self.fee_treasury, fee)?;
                }
            }
            NativeAction::Issuance => {
                add_delta(&mut diff, sender, -fee)?;
                add_delta(&mut diff, receiver, amount)?;
                if fee != 0 {
                    add_delta(&mut diff, self.fee_treasury, fee)?;
                }
                diff.issuance_delta = amount;
            }
            NativeAction::Burn => {
                add_delta(&mut diff, sender, -total)?;
                diff.issuance_delta = -total;
            }
        }
        Ok(diff)
    }
}

fn add_delta(
    diff: &mut ExecutionDiff,
    account: AccountId,
    delta: i128,
) -> ExecutionModelResult<()> {
    let entry = diff.balances.entry(account).or_insert(0);
    *entry = entry.checked_add(delta).ok_or(ExecutionModelError::Overflow)?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VmEngine {
    Native,
    Evm,
    Wasm,
    Zk,
}

/// Deterministic, versioned intent fields used by the execution-proof adapter.
/// UUIDv4 and host timestamps are not accepted as proof identifiers: callers
/// must supply the committed 32-byte identifier and explicit timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalIntent {
    pub id: [u8; 32],
    pub signer: AccountId,
    pub signer_pubkey: Vec<u8>,
    pub signature: Vec<u8>,
    pub nonce: u64,
    pub submitted_at: u64,
    pub source_chain: u64,
    pub priority: u8,
    pub kind: u8,
    pub target_vm: u8,
    pub contract: AccountId,
    pub calldata: Vec<u8>,
    pub bytecode: Vec<u8>,
    pub init_args: Vec<u8>,
    pub gas_limit: u64,
    pub value: u128,
    pub salt: Option<Word>,
    pub memo: Option<String>,
    pub hints: BTreeMap<String, String>,
    pub abi: Option<String>,
    pub destination_chain: u64,
    pub bridge_value: u128,
    pub relay_fee: u128,
    pub require_zk_proof: bool,
    pub proof_bytes: Vec<u8>,
    pub public_inputs: Vec<Vec<u8>>,
    pub vk_id: String,
    pub post_verify_wasm: Option<Vec<u8>>,
}

impl Default for CanonicalIntent {
    fn default() -> Self {
        Self {
            id: [0u8; 32],
            signer: [0u8; 32],
            signer_pubkey: Vec::new(),
            signature: Vec::new(),
            nonce: 0,
            submitted_at: 0,
            source_chain: 0,
            priority: 0,
            kind: 0,
            target_vm: 0,
            contract: [0u8; 32],
            calldata: Vec::new(),
            bytecode: Vec::new(),
            init_args: Vec::new(),
            gas_limit: 0,
            value: 0,
            salt: None,
            memo: None,
            hints: BTreeMap::new(),
            abi: None,
            destination_chain: 0,
            bridge_value: 0,
            relay_fee: 0,
            require_zk_proof: false,
            proof_bytes: Vec::new(),
            public_inputs: Vec::new(),
            vk_id: String::new(),
            post_verify_wasm: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmExecution {
    pub intent: CanonicalIntent,
    pub engine: VmEngine,
    pub diff: ExecutionDiff,
    pub output: Vec<u8>,
    pub success: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionItem {
    Native(NativeExecution),
    Vm(VmExecution),
}

impl ExecutionItem {
    pub fn to_diff(&self, state: &ExecutionState) -> ExecutionModelResult<ExecutionDiff> {
        match self {
            Self::Native(native) => native.to_diff(state),
            Self::Vm(vm) => {
                if !vm.success && !vm.diff.is_state_empty() {
                    return Err(ExecutionModelError::FailedExecutionHasDiff);
                }
                if matches!(vm.intent.kind, 3 | 4) {
                    // Cross-chain and generic ZK verification require their own
                    // destination/verifier evidence. They are never accepted as
                    // a local hash or signed transcript.
                    return Err(ExecutionModelError::UnsupportedIntent);
                }
                if vm.intent.kind > 2 {
                    return Err(ExecutionModelError::UnsupportedIntent);
                }
                // Transfer intents can be routed to any supported local engine.
                // Contract calls and deployments are VM-only operations; ZK
                // verification is a separate, unsupported intent kind here.
                if vm.engine == VmEngine::Zk
                    || (vm.intent.kind != 0 && vm.engine == VmEngine::Native)
                {
                    return Err(ExecutionModelError::UnsupportedEngine(format!(
                        "{:?}",
                        vm.engine
                    )));
                }
                vm.diff.validate_shape()?;
                Ok(vm.diff.clone())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionReceipt {
    pub state: ExecutionState,
    pub operations: Vec<ExecutionOperation>,
    pub gas_used: u64,
}

impl ExecutionState {
    /// Apply one ordered item and return the exact operations proved for it.
    pub fn apply_item(
        &self,
        item: &ExecutionItem,
        item_index: u32,
    ) -> ExecutionModelResult<ExecutionReceipt> {
        let diff = item.to_diff(self)?;
        let operations = self.operations_for_diff(&diff, item_index)?;
        let state = self.apply_diff(&diff)?;
        let gas_used = diff.gas_used;
        Ok(ExecutionReceipt {
            state,
            operations,
            gas_used,
        })
    }

    /// Apply an ordered block to a cloned state, failing closed on the first
    /// invalid item and preserving sequential nonce/state dependencies.
    pub fn apply_block(
        &self,
        items: &[ExecutionItem],
    ) -> ExecutionModelResult<(Self, Vec<ExecutionOperation>, u64)> {
        if items.len() > EXECUTION_MAX_OPERATIONS {
            return Err(ExecutionModelError::TooManyOperations {
                count: items.len(),
                max: EXECUTION_MAX_OPERATIONS,
            });
        }
        let mut state = self.clone();
        let mut operations = Vec::new();
        let mut gas_used = 0u64;
        for (index, item) in items.iter().enumerate() {
            let item_index = u32::try_from(index).map_err(|_| ExecutionModelError::Overflow)?;
            let receipt = state.apply_item(item, item_index)?;
            state = receipt.state;
            gas_used = gas_used
                .checked_add(receipt.gas_used)
                .ok_or(ExecutionModelError::Overflow)?;
            operations.extend(receipt.operations);
        }
        if operations.len() > EXECUTION_MAX_OPERATIONS {
            return Err(ExecutionModelError::TooManyOperations {
                count: operations.len(),
                max: EXECUTION_MAX_OPERATIONS,
            });
        }
        Ok((state, operations, gas_used))
    }
}

pub fn word_from_u128(value: u128) -> Word {
    let mut word = [0u8; 32];
    word[..16].copy_from_slice(&value.to_le_bytes());
    word
}

pub fn word_to_u128(word: &Word) -> ExecutionModelResult<u128> {
    if word[16..].iter().any(|byte| *byte != 0) {
        return Err(ExecutionModelError::Overflow);
    }
    Ok(u128::from_le_bytes(word[..16].try_into().expect("fixed length")))
}

pub fn word_limbs(word: &Word) -> [u16; 16] {
    let mut limbs = [0u16; 16];
    for (index, limb) in limbs.iter_mut().enumerate() {
        *limb = u16::from_le_bytes([word[index * 2], word[index * 2 + 1]]);
    }
    limbs
}

pub fn u128_limbs(value: u128) -> [u16; 16] {
    word_limbs(&word_from_u128(value))
}

fn hash_with_domain(domain: &[u8], bytes: &[u8]) -> Word {
    let mut hasher = Sha3_256::new();
    hasher.update(domain);
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
    hasher.finalize().into()
}

fn merkle_root(domain: &[u8], leaves: Vec<Word>) -> Word {
    if leaves.is_empty() {
        return hash_with_domain(domain, b"empty");
    }
    let mut level = leaves;
    while level.len() > 1 {
        let mut next = Vec::with_capacity((level.len() + 1) / 2);
        for pair in level.chunks(2) {
            if pair.len() == 1 {
                next.push(pair[0]);
            } else {
                let mut encoded = Vec::with_capacity(64);
                encoded.extend_from_slice(&pair[0]);
                encoded.extend_from_slice(&pair[1]);
                next.push(hash_with_domain(domain, &encoded));
            }
        }
        level = next;
    }
    level[0]
}

fn put_len(out: &mut Vec<u8>, len: usize) -> ExecutionModelResult<()> {
    let len = u64::try_from(len).map_err(|_| ExecutionModelError::LengthOverflow)?;
    put_u64(out, len);
    Ok(())
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> ExecutionModelResult<()> {
    put_len(out, bytes.len())?;
    out.extend_from_slice(bytes);
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> ExecutionState {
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
        state
    }

    fn transfer() -> ExecutionItem {
        ExecutionItem::Native(NativeExecution {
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
        })
    }

    #[test]
    fn chain_id_commitment_has_a_stable_domain_separated_vector() {
        assert_eq!(
            hex::encode(ExecutionState::chain_id_commitment("BLEEP-test")),
            "9ef31520717d23cc668c3cbb1e18aea1c6b7c801a945b39335d510e194dcc9b9"
        );
        assert_ne!(
            ExecutionState::chain_id_commitment("BLEEP-test"),
            ExecutionState::chain_id_commitment("BLEEP-other")
        );
    }

    #[test]
    fn state_root_covers_code_and_storage() {
        let mut state = state();
        let contract = ExecutionState::account_id("contract");
        state.accounts.insert(
            contract,
            ExecutionAccount {
                balance: 0,
                nonce: 0,
                code_hash: Some(ExecutionState::code_hash(b"code")),
            },
        );
        state.code.insert(contract, b"code".to_vec());
        state.storage.insert((contract, [1u8; 32]), [2u8; 32]);
        let before = state.commitment().unwrap();
        state.code.insert(contract, b"changed".to_vec());
        state.accounts.get_mut(&contract).unwrap().code_hash =
            Some(ExecutionState::code_hash(b"changed"));
        let after_code = state.commitment().unwrap();
        assert_ne!(before.account_root, after_code.account_root);
        assert_ne!(before.code_root, after_code.code_root);
        assert_eq!(before.storage_root, after_code.storage_root);

        state.storage.insert((contract, [1u8; 32]), [3u8; 32]);
        let after_storage = state.commitment().unwrap();
        assert_ne!(after_code.storage_root, after_storage.storage_root);
    }

    #[test]
    fn native_transfer_is_sequential_and_atomic() {
        let state = state();
        let (next, operations, gas) = state.apply_block(&[transfer()]).unwrap();
        let alice = ExecutionState::account_id("alice");
        let bob = ExecutionState::account_id("bob");
        assert_eq!(next.accounts[&alice].balance, 493);
        assert_eq!(next.accounts[&alice].nonce, 5);
        assert_eq!(next.accounts[&bob].balance, 500);
        assert_eq!(next.issued_supply, 1_000);
        assert_eq!(gas, 21_000);
        assert!(!operations.is_empty());

        let mut replay = transfer();
        if let ExecutionItem::Native(native) = &mut replay {
            native.transaction.nonce = 4;
        }
        assert!(matches!(
            next.apply_item(&replay, 0),
            Err(ExecutionModelError::NonceMismatch { .. })
        ));
    }

    #[test]
    fn insufficient_funds_and_bad_storage_roll_back() {
        let state = state();
        let mut item = transfer();
        if let ExecutionItem::Native(native) = &mut item {
            native.transaction.amount = 10_000;
        }
        assert!(state.apply_item(&item, 0).is_err());
        assert_eq!(state, self::state());

        let mut diff = ExecutionDiff::default();
        diff.storage.insert(
            (ExecutionState::account_id("alice"), [1u8; 32]),
            StorageChange {
                old_value: Some([9u8; 32]),
                new_value: Some([2u8; 32]),
            },
        );
        assert!(matches!(
            state.apply_diff(&diff),
            Err(ExecutionModelError::StorageMismatch)
        ));
    }

    #[test]
    fn diff_deploys_code_and_writes_initial_storage_atomically() {
        let state = ExecutionState::new(0);
        let contract = [4u8; 32];
        let key = [5u8; 32];
        let value = [6u8; 32];
        let mut diff = ExecutionDiff::default();
        diff.code.insert(
            contract,
            CodeChange {
                old_code: None,
                new_code: Some(b"bytecode".to_vec()),
            },
        );
        diff.storage.insert(
            (contract, key),
            StorageChange {
                old_value: None,
                new_value: Some(value),
            },
        );

        let next = state.apply_diff(&diff).expect("atomic contract deployment");
        assert_eq!(next.storage.get(&(contract, key)), Some(&value));
        assert_eq!(
            next.accounts.get(&contract).unwrap().code_hash,
            Some(ExecutionState::code_hash(b"bytecode"))
        );

        let mut invalid = diff;
        invalid.storage.get_mut(&(contract, key)).unwrap().old_value = Some([9u8; 32]);
        assert!(state.apply_diff(&invalid).is_err());
        assert_eq!(state, ExecutionState::new(0));
    }

    #[test]
    fn diff_rejects_supply_cap_overflow_without_mutating_state() {
        let alice = ExecutionState::account_id("alice");
        let bob = ExecutionState::account_id("bob");
        let mut state = ExecutionState::new(EXECUTION_MAX_SUPPLY);
        state.accounts.insert(
            alice,
            ExecutionAccount {
                balance: EXECUTION_MAX_SUPPLY - 1,
                nonce: 0,
                code_hash: None,
            },
        );
        state.accounts.insert(
            bob,
            ExecutionAccount {
                balance: 1,
                nonce: 0,
                code_hash: None,
            },
        );
        let mut diff = ExecutionDiff::default();
        diff.balances.insert(alice, 1);
        diff.issuance_delta = 1;
        assert!(matches!(
            state.apply_diff(&diff),
            Err(ExecutionModelError::SupplyCapExceeded)
        ));
        assert_eq!(state.issued_supply, EXECUTION_MAX_SUPPLY);
    }

    #[test]
    fn diff_rejects_supply_mismatch_without_mutating_state() {
        let state = self::state();
        let alice = ExecutionState::account_id("alice");
        let mut diff = ExecutionDiff::default();
        diff.balances.insert(alice, -1);
        assert!(matches!(
            state.apply_diff(&diff),
            Err(ExecutionModelError::InvalidDiff(_))
        ));
        assert_eq!(state, self::state());
    }

    #[test]
    fn operation_encoding_has_fixed_vectors_and_rejects_tampering() {
        let operation = ExecutionOperation::balance(
            3,
            [4u8; 32],
            100,
            60,
            40,
            false,
        );
        let encoded = operation.to_canonical_bytes();
        assert_eq!(encoded.len(), ExecutionOperation::CANONICAL_LEN);
        assert_eq!(
            ExecutionOperation::from_canonical_bytes(&encoded).unwrap(),
            operation
        );
        let mut changed = encoded.clone();
        changed[117] = 2;
        assert!(ExecutionOperation::from_canonical_bytes(&changed).is_err());
        changed = encoded;
        changed.push(0);
        assert!(ExecutionOperation::from_canonical_bytes(&changed).is_err());
    }

    #[test]
    fn issuance_and_burn_update_supply_and_balances_together() {
        let state = state();
        let mut item = transfer();
        if let ExecutionItem::Native(native) = &mut item {
            native.transaction.action = NativeAction::Issuance;
            native.transaction.amount = 50;
            native.transaction.fee = 2;
        }
        let (next, _, _) = state.apply_block(&[item]).unwrap();
        assert_eq!(next.issued_supply, 1_050);

        let mut burn = transfer();
        if let ExecutionItem::Native(native) = &mut burn {
            native.transaction.action = NativeAction::Burn;
        }
        let (next, _, _) = state.apply_block(&[burn]).unwrap();
        assert_eq!(next.issued_supply, 893);
    }
}

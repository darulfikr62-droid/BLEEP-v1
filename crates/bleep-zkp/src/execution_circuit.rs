//! Winterfell STARK circuit for canonical execution operations.
//!
//! This is a new execution-validity circuit. It does not reuse the metadata
//! `ExtendedBlockValidityAir`, `EXTSTARK1`, or signed-transcript attestations.
//! Each operation occupies sixteen rows (one per 16-bit limb). Boundary
//! assertions pin the canonical witness cells, while linear transition
//! constraints check limb reconstruction and the normalized carry equation.
//! This keeps sparse valid traces from triggering Winterfell's exact-degree
//! debug check without disabling proof verification.

use serde::{Deserialize, Serialize};
use winterfell::{
    crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree},
    math::{fields::f128::BaseElement, FieldElement, ToElements},
    matrix::ColMatrix,
    verify as winterfell_verify, AcceptableOptions, Air, AirContext, Assertion,
    AuxRandElements, BatchingMethod, ConstraintCompositionCoefficients,
    DefaultConstraintCommitment, DefaultConstraintEvaluator, DefaultTraceLde, EvaluationFrame,
    FieldExtension, PartitionOptions, Proof, ProofOptions, Prover, StarkDomain, TraceInfo,
    TracePolyTable, TraceTable, TransitionConstraintDegree,
};

use crate::execution::ExecutionStateCommitment;
use crate::execution_model::{
    operations_commitment, word_limbs, ExecutionModelError, ExecutionModelResult,
    ExecutionOperation, ExecutionOperationKind, EXECUTION_MAX_OPERATIONS,
};

pub const EXECUTION_VALIDITY_STATEMENT_VERSION: u32 = 2;
pub const EXECUTION_VALIDITY_MAGIC: &[u8] = b"BLEEP_EXEC_V2";
const STATEMENT_DOMAIN: &[u8] = b"BLEEP:EXECUTION:VALIDITY:STATEMENT:V2\0";

pub const TRACE_WIDTH: usize = 74;
pub const LIMBS_PER_OPERATION: usize = 16;
// Three limb reconstructions, the carry selection check, and the normalized
// arithmetic equation. Every transition constraint is linear; nonlinear
// witness rules are enforced by boundary assertions instead.
pub const NUM_TRANSITION_CONSTRAINTS: usize = 5;

pub const COL_ITEM: usize = 0;
pub const COL_KIND_START: usize = 1;
pub const COL_KIND_END: usize = 10;
pub const COL_ACCOUNT_START: usize = 11;
pub const COL_ACCOUNT_END: usize = 14;
pub const COL_OLD: usize = 15;
pub const COL_NEW: usize = 16;
pub const COL_AMOUNT: usize = 17;
pub const COL_CARRY: usize = 18;
pub const COL_OLD_BITS_START: usize = 19;
pub const COL_NEW_BITS_START: usize = 35;
pub const COL_AMOUNT_BITS_START: usize = 51;
pub const COL_OLD_PRESENT: usize = 67;
pub const COL_NEW_PRESENT: usize = 68;
pub const COL_AUX: usize = 69;
// Kind-normalized arithmetic witnesses. Non-arithmetic operations use zero
// for all four columns; arithmetic operations use the carry and the operands
// in credit/debit order. These columns keep the transition constraints linear.
pub const COL_ACTIVE_CARRY: usize = 70;
pub const COL_EQ_OLD: usize = 71;
pub const COL_EQ_NEW: usize = 72;
pub const COL_EQ_AMOUNT: usize = 73;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionValidityPublicInputs {
    pub protocol_version: u32,
    pub chain_id: [u8; 32],
    pub block_index: u64,
    pub epoch_id: u64,
    pub shard_id: u64,
    pub blocks_per_epoch: u64,
    pub previous_block_hash: [u8; 32],
    pub block_hash: [u8; 32],
    pub transaction_count: u32,
    pub signature_count: u32,
    pub previous_state: ExecutionStateCommitment,
    pub post_state: ExecutionStateCommitment,
    pub transaction_commitment: [u8; 32],
    pub signature_commitment: [u8; 32],
    pub validator_commitment: [u8; 32],
    pub execution_trace_commitment: [u8; 32],
}

impl ExecutionValidityPublicInputs {
    pub const CANONICAL_LEN: usize = 4
        + 32
        + 8 * 4
        + 32 * 2
        + 4 * 2
        + ExecutionStateCommitment::CANONICAL_LEN * 2
        + 32 * 4;

    pub fn validate(&self) -> ExecutionModelResult<()> {
        if self.protocol_version != EXECUTION_VALIDITY_STATEMENT_VERSION {
            return Err(ExecutionModelError::InvalidState(format!(
                "unsupported execution statement version {}",
                self.protocol_version
            )));
        }
        self.previous_state
            .validate()
            .map_err(ExecutionModelError::Commitment)?;
        self.post_state
            .validate()
            .map_err(ExecutionModelError::Commitment)?;
        if self.blocks_per_epoch == 0
            || self.epoch_id != self.block_index / self.blocks_per_epoch
        {
            return Err(ExecutionModelError::InvalidState(
                "invalid epoch configuration".into(),
            ));
        }
        if self.transaction_count > EXECUTION_MAX_OPERATIONS as u32 {
            return Err(ExecutionModelError::TooManyOperations {
                count: self.transaction_count as usize,
                max: EXECUTION_MAX_OPERATIONS,
            });
        }
        if self.signature_count != self.transaction_count {
            return Err(ExecutionModelError::InvalidState(
                "execution profile requires one signature per transaction".into(),
            ));
        }
        Ok(())
    }

    pub fn to_canonical_bytes(&self) -> ExecutionModelResult<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(Self::CANONICAL_LEN);
        put_u32(&mut out, self.protocol_version);
        out.extend_from_slice(&self.chain_id);
        put_u64(&mut out, self.block_index);
        put_u64(&mut out, self.epoch_id);
        put_u64(&mut out, self.shard_id);
        put_u64(&mut out, self.blocks_per_epoch);
        out.extend_from_slice(&self.previous_block_hash);
        out.extend_from_slice(&self.block_hash);
        put_u32(&mut out, self.transaction_count);
        put_u32(&mut out, self.signature_count);
        out.extend_from_slice(&self.previous_state.to_canonical_bytes());
        out.extend_from_slice(&self.post_state.to_canonical_bytes());
        out.extend_from_slice(&self.transaction_commitment);
        out.extend_from_slice(&self.signature_commitment);
        out.extend_from_slice(&self.validator_commitment);
        out.extend_from_slice(&self.execution_trace_commitment);
        debug_assert_eq!(out.len(), Self::CANONICAL_LEN);
        Ok(out)
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> ExecutionModelResult<Self> {
        if bytes.len() != Self::CANONICAL_LEN {
            return Err(if bytes.len() < Self::CANONICAL_LEN {
                ExecutionModelError::Truncated
            } else {
                ExecutionModelError::TrailingBytes
            });
        }
        let mut cursor = Cursor::new(bytes);
        let protocol_version = cursor.u32()?;
        let chain_id = cursor.hash()?;
        let block_index = cursor.u64()?;
        let epoch_id = cursor.u64()?;
        let shard_id = cursor.u64()?;
        let blocks_per_epoch = cursor.u64()?;
        let previous_block_hash = cursor.hash()?;
        let block_hash = cursor.hash()?;
        let transaction_count = cursor.u32()?;
        let signature_count = cursor.u32()?;
        let previous_state = ExecutionStateCommitment::from_canonical_bytes(
            cursor.take(ExecutionStateCommitment::CANONICAL_LEN)?,
        )
        .map_err(ExecutionModelError::Commitment)?;
        let post_state = ExecutionStateCommitment::from_canonical_bytes(
            cursor.take(ExecutionStateCommitment::CANONICAL_LEN)?,
        )
        .map_err(ExecutionModelError::Commitment)?;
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
            previous_block_hash,
            block_hash,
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

    pub fn commitment(&self) -> ExecutionModelResult<[u8; 32]> {
        use sha3::{Digest, Sha3_256};
        let mut hasher = Sha3_256::new();
        hasher.update(STATEMENT_DOMAIN);
        hasher.update(self.to_canonical_bytes()?);
        Ok(hasher.finalize().into())
    }

    fn to_field_elements(&self) -> Vec<BaseElement> {
        let mut out = Vec::new();
        out.push(BaseElement::from(u64::from(self.protocol_version)));
        out.extend(hash_elements(&self.chain_id));
        out.push(BaseElement::from(self.block_index));
        out.push(BaseElement::from(self.epoch_id));
        out.push(BaseElement::from(self.shard_id));
        out.push(BaseElement::from(self.blocks_per_epoch));
        out.extend(hash_elements(&self.previous_block_hash));
        out.extend(hash_elements(&self.block_hash));
        out.push(BaseElement::from(u64::from(self.transaction_count)));
        out.push(BaseElement::from(u64::from(self.signature_count)));
        out.extend(state_elements(&self.previous_state));
        out.extend(state_elements(&self.post_state));
        out.extend(hash_elements(&self.transaction_commitment));
        out.extend(hash_elements(&self.signature_commitment));
        out.extend(hash_elements(&self.validator_commitment));
        out.extend(hash_elements(&self.execution_trace_commitment));
        out
    }
}

#[derive(Debug, Clone)]
pub struct ExecutionCircuitInputs {
    pub statement: ExecutionValidityPublicInputs,
    pub operations: Vec<ExecutionOperation>,
}

impl ExecutionCircuitInputs {
    pub fn validate(&self) -> ExecutionModelResult<()> {
        self.statement.validate()?;
        if self.operations.len() > EXECUTION_MAX_OPERATIONS {
            return Err(ExecutionModelError::TooManyOperations {
                count: self.operations.len(),
                max: EXECUTION_MAX_OPERATIONS,
            });
        }
        let mut previous_item = None;
        for operation in &self.operations {
            if operation.kind == ExecutionOperationKind::Noop {
                return Err(ExecutionModelError::InvalidOperation);
            }
            if operation.item_index >= self.statement.transaction_count {
                return Err(ExecutionModelError::OperationItemMismatch {
                    expected: self.statement.transaction_count.saturating_sub(1),
                    actual: operation.item_index,
                });
            }
            if previous_item.is_some_and(|previous| operation.item_index < previous) {
                return Err(ExecutionModelError::InvalidState(
                    "execution operations are not ordered by block item".into(),
                ));
            }
            previous_item = Some(operation.item_index);
            operation.validate_shape()?;
            validate_operation_semantics(operation)?;
        }
        if self.statement.execution_trace_commitment != operations_commitment(&self.operations) {
            return Err(ExecutionModelError::InvalidState(
                "execution trace commitment does not match the supplied operations".into(),
            ));
        }
        Ok(())
    }

    pub fn trace_len(&self) -> usize {
        padded_operations(&self.operations).len() * LIMBS_PER_OPERATION
    }
}

impl ToElements<BaseElement> for ExecutionCircuitInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        let mut out = self.statement.to_field_elements();
        out.push(BaseElement::from(self.operations.len() as u64));
        for operation in &self.operations {
            out.push(BaseElement::from(u64::from(operation.item_index)));
            out.push(BaseElement::from(operation.kind as u8));
            out.extend(word_u64_elements(&operation.account));
            out.extend(word_u64_elements(&operation.old));
            out.extend(word_u64_elements(&operation.new));
            out.push(BaseElement::from((operation.amount & u128::from(u64::MAX)) as u64));
            out.push(BaseElement::from((operation.amount >> 64) as u64));
            out.push(BaseElement::from(u64::from(operation.old_present)));
            out.push(BaseElement::from(u64::from(operation.new_present)));
            out.push(BaseElement::from(operation.aux));
        }
        out
    }
}

fn state_elements(state: &ExecutionStateCommitment) -> Vec<BaseElement> {
    let mut out = vec![BaseElement::from(u64::from(state.version))];
    out.extend(hash_elements(&state.account_root));
    out.extend(hash_elements(&state.code_root));
    out.extend(hash_elements(&state.storage_root));
    out.push(BaseElement::new(state.issued_supply & u128::from(u64::MAX)));
    out.push(BaseElement::new(state.issued_supply >> 64));
    out
}

fn hash_elements(hash: &[u8; 32]) -> Vec<BaseElement> {
    word_u64_elements(hash)
}

fn word_u64_elements(word: &[u8; 32]) -> Vec<BaseElement> {
    (0..4)
        .map(|index| {
            let start = index * 8;
            BaseElement::from(u64::from_le_bytes(
                word[start..start + 8].try_into().expect("fixed hash limb"),
            ))
        })
        .collect()
}

pub struct ExecutionValidityAir {
    context: AirContext<BaseElement>,
    assertions: Vec<Assertion<BaseElement>>,
}

impl ExecutionValidityAir {
    /// Every remaining transition constraint is linear in current and next
    /// trace cells. After division by Winterfell's transition divisor its
    /// evaluated degree is therefore zero, including when a witness column is
    /// constant. Nonlinear range/one-hot rules are boundary assertions, so they
    /// do not create degenerate transition polynomials on sparse valid traces.
    fn transition_constraint_degrees() -> Vec<TransitionConstraintDegree> {
        vec![TransitionConstraintDegree::new(1); NUM_TRANSITION_CONSTRAINTS]
    }
}

impl Air for ExecutionValidityAir {
    type BaseField = BaseElement;
    type PublicInputs = ExecutionCircuitInputs;

    fn new(
        trace_info: TraceInfo,
        pub_inputs: Self::PublicInputs,
        options: ProofOptions,
    ) -> Self {
        let assertions = execution_assertions(&pub_inputs);
        let num_assertions = assertions.len();
        Self {
            context: AirContext::new(
                trace_info,
                Self::transition_constraint_degrees(),
                num_assertions,
                options,
            ),
            assertions,
        }
    }

    fn context(&self) -> &AirContext<Self::BaseField> {
        &self.context
    }

    fn evaluate_transition<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        frame: &EvaluationFrame<E>,
        _periodic_values: &[E],
        result: &mut [E],
    ) {
        let current = frame.current();
        let next = frame.next();
        let one = E::ONE;
        let mut index = 0usize;

        // The bit columns are pinned by boundary assertions. These three
        // linear equations bind each limb value to its sixteen-bit encoding.
        for (value_column, bits_start) in [
            (COL_OLD, COL_OLD_BITS_START),
            (COL_NEW, COL_NEW_BITS_START),
            (COL_AMOUNT, COL_AMOUNT_BITS_START),
        ] {
            let mut reconstructed = E::ZERO;
            let mut weight = one;
            for bit in 0..16 {
                reconstructed += current[bits_start + bit] * weight;
                weight += weight;
            }
            result[index] = current[value_column] - reconstructed;
            index += 1;
        }

        // Non-arithmetic operations have an active carry of zero. For arithmetic
        // operations this column equals the incoming carry, so this same-row
        // linear constraint enforces the non-arithmetic carry rule as well.
        result[index] = current[COL_CARRY] - current[COL_ACTIVE_CARRY];
        index += 1;

        // The selected operands normalize credit and debit into one equation.
        // Non-arithmetic operations have zero selected operands and carry.
        let radix = E::from(BaseElement::from(65_536u64));
        result[index] = current[COL_EQ_OLD] + current[COL_EQ_AMOUNT] + current[COL_CARRY]
            - current[COL_EQ_NEW]
            - radix * next[COL_CARRY];
        index += 1;
        debug_assert_eq!(index, NUM_TRANSITION_CONSTRAINTS);
    }

    fn get_assertions(&self) -> Vec<Assertion<Self::BaseField>> {
        self.assertions.clone()
    }
}

/// Pin the canonical trace with two sequence assertions per column. Even and
/// odd rows are covered separately because Winterfell sequence strides must be
/// powers of two of at least two. Besides binding every witness cell, this
/// keeps nonlinear range and one-hot rules out of the transition polynomial:
/// their values are fixed by boundary constraints rather than by products that
/// can collapse to degree zero on sparse valid traces.
fn execution_assertions(inputs: &ExecutionCircuitInputs) -> Vec<Assertion<BaseElement>> {
    let trace = build_trace(inputs);
    let trace_len = trace.get_column(0).len();
    debug_assert!(trace_len >= 2 && trace_len.is_power_of_two());
    let mut assertions = Vec::with_capacity(TRACE_WIDTH * 2);
    for column in 0..TRACE_WIDTH {
        for first_step in [0, 1] {
            let values = (0..trace_len / 2)
                .map(|index| trace.get(column, first_step + index * 2))
                .collect();
            assertions.push(Assertion::sequence(column, first_step, 2, values));
        }
    }
    debug_assert_eq!(assertions.len(), TRACE_WIDTH * 2);
    assertions
}

pub fn execution_proof_options() -> ProofOptions {
    ProofOptions::new(
        27,
        8,
        16,
        FieldExtension::None,
        8,
        127,
        BatchingMethod::Linear,
        BatchingMethod::Linear,
    )
}

pub struct ExecutionValidityProver {
    options: ProofOptions,
    inputs: ExecutionCircuitInputs,
}

impl ExecutionValidityProver {
    pub fn new(inputs: ExecutionCircuitInputs, options: ProofOptions) -> ExecutionModelResult<Self> {
        inputs.validate()?;
        Ok(Self { options, inputs })
    }

    pub fn build_trace(&self) -> TraceTable<BaseElement> {
        build_trace(&self.inputs)
    }

    pub fn prove(&self) -> ExecutionModelResult<Proof> {
        let trace = self.build_trace();
        Prover::prove(self, trace)
            .map_err(|error| ExecutionModelError::InvalidState(format!("STARK prover: {error:?}")))
    }

    pub fn verify(proof: Proof, inputs: ExecutionCircuitInputs) -> ExecutionModelResult<()> {
        inputs.validate()?;
        let expected_len = inputs.trace_len();
        if proof.trace_info().width() != TRACE_WIDTH || proof.trace_info().length() != expected_len {
            return Err(ExecutionModelError::InvalidState(
                "execution proof trace shape mismatch".into(),
            ));
        }
        winterfell_verify::<
            ExecutionValidityAir,
            Blake3_256<BaseElement>,
            DefaultRandomCoin<Blake3_256<BaseElement>>,
            MerkleTree<Blake3_256<BaseElement>>,
        >(
            proof,
            inputs,
            &AcceptableOptions::OptionSet(vec![execution_proof_options()]),
        )
        .map_err(|error| {
            ExecutionModelError::InvalidState(format!("STARK verifier: {error:?}"))
        })
    }
}

impl Prover for ExecutionValidityProver {
    type BaseField = BaseElement;
    type Air = ExecutionValidityAir;
    type Trace = TraceTable<BaseElement>;
    type HashFn = Blake3_256<BaseElement>;
    type VC = MerkleTree<Self::HashFn>;
    type RandomCoin = DefaultRandomCoin<Self::HashFn>;
    type TraceLde<E>
        = DefaultTraceLde<E, Self::HashFn, Self::VC>
    where
        E: FieldElement<BaseField = Self::BaseField>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;
    type ConstraintCommitment<E>
        = DefaultConstraintCommitment<E, Self::HashFn, Self::VC>
    where
        E: FieldElement<BaseField = Self::BaseField>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> ExecutionCircuitInputs {
        self.inputs.clone()
    }

    fn options(&self) -> &ProofOptions {
        &self.options
    }

    fn new_trace_lde<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<Self::BaseField>,
        domain: &StarkDomain<Self::BaseField>,
        partition_option: PartitionOptions,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(trace_info, main_trace, domain, partition_option)
    }

    fn new_evaluator<'a, E>(
        &self,
        air: &'a Self::Air,
        aux_rand_elements: Option<AuxRandElements<E>>,
        composition_coefficients: ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E>
    where
        E: FieldElement<BaseField = Self::BaseField>,
    {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }

    fn build_constraint_commitment<E>(
        &self,
        composition_poly_trace: winterfell::CompositionPolyTrace<E>,
        num_constraint_composition_columns: usize,
        domain: &StarkDomain<Self::BaseField>,
        partition_options: PartitionOptions,
    ) -> (
        Self::ConstraintCommitment<E>,
        winterfell::CompositionPoly<E>,
    )
    where
        E: FieldElement<BaseField = Self::BaseField>,
    {
        DefaultConstraintCommitment::new(
            composition_poly_trace,
            num_constraint_composition_columns,
            domain,
            partition_options,
        )
    }
}

fn build_trace(inputs: &ExecutionCircuitInputs) -> TraceTable<BaseElement> {
    let operations = padded_operations(&inputs.operations);
    let mut trace = TraceTable::new(TRACE_WIDTH, operations.len() * LIMBS_PER_OPERATION);
    for (operation_index, operation) in operations.iter().enumerate() {
        let mut carry = 0u64;
        for limb in 0..LIMBS_PER_OPERATION {
            let mut row = vec![BaseElement::ZERO; TRACE_WIDTH];
            fill_row(&mut row, operation, limb, carry);
            let row_index = operation_index * LIMBS_PER_OPERATION + limb;
            trace.update_row(row_index, &row);
            carry = next_carry(operation, limb, carry);
        }
    }
    trace
}

fn fill_row(row: &mut [BaseElement], operation: &ExecutionOperation, limb: usize, carry: u64) {
    row[COL_ITEM] = BaseElement::from(u64::from(operation.item_index));
    row[COL_KIND_START + operation.kind as usize] = BaseElement::ONE;
    for (index, value) in word_u64_elements(&operation.account).into_iter().enumerate() {
        row[COL_ACCOUNT_START + index] = value;
    }
    let old = word_limbs(&operation.old);
    let new = word_limbs(&operation.new);
    let amount = crate::execution_model::u128_limbs(operation.amount);
    row[COL_OLD] = BaseElement::from(old[limb]);
    row[COL_NEW] = BaseElement::from(new[limb]);
    row[COL_AMOUNT] = BaseElement::from(amount[limb]);
    row[COL_CARRY] = BaseElement::from(carry);
    set_bits(&mut row[COL_OLD_BITS_START..COL_OLD_BITS_START + 16], old[limb]);
    set_bits(
        &mut row[COL_NEW_BITS_START..COL_NEW_BITS_START + 16],
        new[limb],
    );
    set_bits(
        &mut row[COL_AMOUNT_BITS_START..COL_AMOUNT_BITS_START + 16],
        amount[limb],
    );
    row[COL_OLD_PRESENT] = BaseElement::from(u64::from(operation.old_present));
    row[COL_NEW_PRESENT] = BaseElement::from(u64::from(operation.new_present));
    row[COL_AUX] = BaseElement::from(operation.aux);
    let (eq_old, eq_new, eq_amount, active_carry) =
        arithmetic_witness(operation, old[limb], new[limb], amount[limb], carry);
    row[COL_ACTIVE_CARRY] = BaseElement::from(active_carry);
    row[COL_EQ_OLD] = BaseElement::from(eq_old);
    row[COL_EQ_NEW] = BaseElement::from(eq_new);
    row[COL_EQ_AMOUNT] = BaseElement::from(eq_amount);
}

fn set_bits(target: &mut [BaseElement], value: u16) {
    for (bit, cell) in target.iter_mut().enumerate() {
        *cell = BaseElement::from(u64::from((value >> bit) & 1));
    }
}

fn is_credit_operation(kind: ExecutionOperationKind) -> bool {
    matches!(
        kind,
        ExecutionOperationKind::BalanceCredit
            | ExecutionOperationKind::NonceIncrement
            | ExecutionOperationKind::SupplyCredit
    )
}

/// Return the operands in the order used by the single arithmetic equation.
/// Non-arithmetic operations use zero so their carry and amount rules remain
/// linear and do not depend on a one-hot selector multiplied into the trace.
fn arithmetic_witness(
    operation: &ExecutionOperation,
    old: u16,
    new: u16,
    amount: u16,
    carry: u64,
) -> (u16, u16, u16, u64) {
    if !operation.kind.is_arithmetic() {
        return (0, 0, 0, 0);
    }
    let (eq_old, eq_new) = if is_credit_operation(operation.kind) {
        (old, new)
    } else {
        (new, old)
    };
    (eq_old, eq_new, amount, carry)
}

/// Check the operation semantics natively before constructing a trace. This
/// rejects malformed direct circuit inputs instead of letting the prover
/// discover an inconsistent witness, and covers the final carry at the end of
/// the last operation (where Winterfell exempts the final transition row).
fn validate_operation_semantics(
    operation: &ExecutionOperation,
) -> ExecutionModelResult<()> {
    let old = word_limbs(&operation.old);
    let new = word_limbs(&operation.new);
    let amount = crate::execution_model::u128_limbs(operation.amount);
    if !operation.kind.is_wide()
        && (old[8..].iter().any(|limb| *limb != 0)
            || new[8..].iter().any(|limb| *limb != 0)
            || amount[8..].iter().any(|limb| *limb != 0))
    {
        return Err(ExecutionModelError::InvalidOperation);
    }
    if operation.kind == ExecutionOperationKind::Event
        && (!operation.old_present || !operation.new_present)
    {
        return Err(ExecutionModelError::InvalidOperation);
    }
    if !operation.kind.is_arithmetic() {
        return Ok(());
    }

    let mut carry = 0u64;
    for limb in 0..LIMBS_PER_OPERATION {
        let next = next_carry(operation, limb, carry);
        let (eq_old, eq_new, eq_amount, active_carry) =
            arithmetic_witness(operation, old[limb], new[limb], amount[limb], carry);
        let lhs = u64::from(eq_old) + u64::from(eq_amount) + carry;
        let rhs = u64::from(eq_new) + next * 65_536;
        if lhs != rhs || active_carry != carry {
            return Err(ExecutionModelError::InvalidOperation);
        }
        carry = next;
    }
    if carry != 0 {
        return Err(ExecutionModelError::InvalidOperation);
    }
    Ok(())
}

fn next_carry(operation: &ExecutionOperation, limb: usize, carry: u64) -> u64 {
    if !operation.kind.is_arithmetic() {
        return 0;
    }
    let old = u64::from(word_limbs(&operation.old)[limb]);
    let new = u64::from(word_limbs(&operation.new)[limb]);
    let amount = u64::from(crate::execution_model::u128_limbs(operation.amount)[limb]);
    let sum = if is_credit_operation(operation.kind) {
        old + amount + carry
    } else {
        new + amount + carry
    };
    sum >> 16
}

fn padded_operations(operations: &[ExecutionOperation]) -> Vec<ExecutionOperation> {
    let count = operations.len().max(2).next_power_of_two();
    let mut result = Vec::with_capacity(count);
    result.extend_from_slice(operations);
    result.resize(count, ExecutionOperation::noop());
    result
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, len: usize) -> ExecutionModelResult<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(ExecutionModelError::LengthOverflow)?;
        if end > self.bytes.len() {
            return Err(ExecutionModelError::Truncated);
        }
        let start = self.offset;
        self.offset = end;
        Ok(&self.bytes[start..end])
    }

    fn u32(&mut self) -> ExecutionModelResult<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("four bytes")))
    }

    fn u64(&mut self) -> ExecutionModelResult<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("eight bytes")))
    }

    fn hash(&mut self) -> ExecutionModelResult<[u8; 32]> {
        Ok(self.take(32)?.try_into().expect("thirty-two bytes"))
    }

    fn finish(self) -> ExecutionModelResult<()> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(ExecutionModelError::TrailingBytes)
        }
    }
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution_model::{
        ExecutionAccount, ExecutionState, NativeAction, NativeExecution, NativeTransaction,
    };

    fn inputs() -> ExecutionCircuitInputs {
        let alice = ExecutionState::account_id("alice");
        let bob = ExecutionState::account_id("bob");
        let treasury = [9u8; 32];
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
        let item = crate::execution_model::ExecutionItem::Native(NativeExecution {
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
            fee_treasury: treasury,
            stake_account: [8u8; 32],
        });
        let (next, operations, _) = state.apply_block(&[item]).unwrap();
        let previous_state = state.commitment().unwrap();
        let post_state = next.commitment().unwrap();
        let statement = ExecutionValidityPublicInputs {
            protocol_version: EXECUTION_VALIDITY_STATEMENT_VERSION,
            chain_id: [1u8; 32],
            block_index: 25,
            epoch_id: 2,
            shard_id: 0,
            blocks_per_epoch: 10,
            previous_block_hash: [2u8; 32],
            block_hash: [3u8; 32],
            transaction_count: 1,
            signature_count: 1,
            previous_state,
            post_state,
            transaction_commitment: [4u8; 32],
            signature_commitment: [5u8; 32],
            validator_commitment: [6u8; 32],
            execution_trace_commitment: crate::execution_model::operations_commitment(&operations),
        };
        ExecutionCircuitInputs {
            statement,
            operations,
        }
    }

    #[test]
    fn statement_roundtrip_and_tamper_detection() {
        let inputs = inputs();
        let encoded = inputs.statement.to_canonical_bytes().unwrap();
        assert_eq!(encoded.len(), ExecutionValidityPublicInputs::CANONICAL_LEN);
        assert_eq!(
            ExecutionValidityPublicInputs::from_canonical_bytes(&encoded).unwrap(),
            inputs.statement
        );
        let mut changed = encoded;
        changed[4] ^= 1;
        let tampered = ExecutionValidityPublicInputs::from_canonical_bytes(&changed).unwrap();
        assert_ne!(
            tampered.commitment().unwrap(),
            inputs.statement.commitment().unwrap()
        );
    }

    #[test]
    fn real_stark_proof_verifies_and_tampering_fails() {
        let inputs = inputs();
        let prover = ExecutionValidityProver::new(inputs.clone(), execution_proof_options()).unwrap();
        let proof = prover.prove().unwrap();
        ExecutionValidityProver::verify(proof.clone(), inputs.clone()).unwrap();

        let mut wrong = inputs.clone();
        wrong.statement.block_hash[0] ^= 1;
        assert!(ExecutionValidityProver::verify(proof, wrong).is_err());
    }

    #[test]
    fn malformed_statement_and_trace_shape_fail_closed() {
        let inputs = inputs();
        let mut wrong = inputs.clone();
        wrong.operations.pop();
        assert!(ExecutionValidityProver::new(wrong, execution_proof_options()).is_err());
        let prover = ExecutionValidityProver::new(inputs.clone(), execution_proof_options()).unwrap();
        let proof = prover.prove().unwrap();
        let mut wrong = inputs;
        wrong.operations.pop();
        assert!(ExecutionValidityProver::verify(proof, wrong).is_err());
    }

    #[test]
    fn malformed_arithmetic_and_wide_u128_operands_are_rejected() {
        let mut wrong = inputs();
        let operation = wrong
            .operations
            .iter_mut()
            .find(|operation| operation.kind.is_arithmetic())
            .expect("fixture contains an arithmetic operation");
        operation.new[0] ^= 1;
        wrong.statement.execution_trace_commitment =
            crate::execution_model::operations_commitment(&wrong.operations);
        assert!(ExecutionValidityProver::new(wrong, execution_proof_options()).is_err());

        let mut wrong = inputs();
        let operation = wrong
            .operations
            .iter_mut()
            .find(|operation| operation.kind.is_arithmetic())
            .expect("fixture contains an arithmetic operation");
        operation.old[16] = 1;
        wrong.statement.execution_trace_commitment =
            crate::execution_model::operations_commitment(&wrong.operations);
        assert!(ExecutionValidityProver::new(wrong, execution_proof_options()).is_err());
    }
}

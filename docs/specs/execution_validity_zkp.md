---
title: BLEEP Execution-Validity ZKP Architecture
document_id: BLEEP-ZKP-EXEC-001
version: 0.1.0
status: Design
category: Protocol Specification
owner: unassigned
reviewers: []
created: 2026-12-27
last_updated: 2026-12-27
implementation_status: Phases A–B in progress
---

# BLEEP Execution-Validity ZKP Architecture

## Decision and scope

Tranche 5 is redirected from the bounded metadata proof and from a transfers-only
circuit to a **full execution-validity proof architecture** covering all three
BLEEP execution layers:

1. canonical native transaction and ledger execution;
2. VM/intent execution and its state diff; and
3. block-level aggregation, commitment binding, and sequential state transition.

The selected backend is **Winterfell STARK**, behind a new execution-validity
API in `bleep-zkp`. The selected state binding is a **protocol-versioned
execution-state commitment** covering account balance, nonce, contract code,
and contract storage. Legacy state roots and legacy proof envelopes remain
available for historical blocks; they are not silently reinterpreted.

This document is a design and implementation plan, not evidence that a circuit
exists. No execution-validity capability is claimed until the implementation,
tests, benchmarks, and review gates below are complete.

## Implementation progress

- Phase A foundation added in `crates/bleep-zkp/src/execution.rs`: versioned
  execution-state commitment, canonical public-input encoding, strict envelope
  framing, and malformed-input tests. `execution_model.rs` covers balances,
  nonces, code, storage, and sequential diffs; `execution_api.rs` retains the
  versioned proof envelope and conventional-authentication boundary.
- A synthetic Winterfell arithmetic execution circuit and real proof/tamper
  tests exist in `execution_circuit.rs`. This is not evidence of live native,
  VM, or block execution validity, and it does not by itself resolve the
  historical Winterfell degree-descriptor issue. Proof verification remains
  enabled; dependency debug-assertion overrides are not an acceptance gate.
- Native witness encoding added in `crates/bleep-core/src/execution.rs`:
  domain-separated transaction encoding, lossless block/ledger equivalence,
  and execution-transaction commitments. `execution_adapter.rs` now covers
  transfers and canonical validator-stake receivers, with explicit action input
  for issuance/burn. Differential tests compare adapted transitions with
  `StateManager`; incomplete code state remains rejected.
- `bleep-vm/src/execution_encoding.rs` adds a separate versioned deterministic
  intent encoding with explicit proof context and sorted hints. It does not
  change legacy intent signatures. `bleep-consensus/src/vm_execution_adapter.rs`
  adds deterministic live-intent conversion, engine/kind checks, and conversion
  of a VM result into an execution item. `execution_item_from_outcome` also
  binds an explicitly targeted live outcome by UUID, router target, engine
  name, raw/normalized gas, canonical intent, and diff; ambiguous `Auto`
  routing is rejected. General router-to-block VM diff and engine-trace
  composition is still not implemented.
- `bleep-core/src/block.rs` adds a versioned inner envelope that nests the
  existing execution envelope beside the unchanged legacy extended-STARK bytes.
  Composite verification derives the exact block body/header/signer context and
  can optionally bind authoritative pre/post snapshots. Legacy envelopes remain
  on their original path.
- `BlockProducer` has an explicit `execution_validity_proofs` configuration gate
  (default off for compatibility). When enabled it captures and differentially
  checks native execution snapshots, composes the proof, and verifies it before
  commit. `BlockchainState` performs the corresponding authoritative pre-state
  preflight for composite blocks. This is native block composition, not yet a
  general VM engine-trace proof or a full state-constrained execution AIR.
- `execution_api` includes a mixed native+VM multi-item proof test for ordered
  state composition and a small benchmark reporting prove/verify latency plus
  envelope/STARK sizes. This proof-set composition is not a live router-to-block
  binding or recursive aggregation. Full native/VM circuit semantics,
  live VM state-diff/trace integration, recursive aggregation, complete
  block/instruction benchmarks, node release gates, and independent
  cryptographic review remain implementation work under Phases B–E.

## Why the current proof cannot be reused as the execution circuit

The active `EXTSTARK1` proof constrains selected block metadata. It does not
constrain transaction execution, derive the transaction or signature
commitments from their preimages, or prove the state transition. The new proof
must therefore have its own statement, constraints, prover, verifier, and test
vectors rather than extending the metadata trace with unproven assertions.

The source review also found prerequisites that must be fixed before a full VM
proof is meaningful:

- `StateManager` is the authoritative ledger, but its sparse Merkle leaf hash
  currently commits only to the address, balance, and nonce. `AccountState`
  contains `code_hash`, and the VM produces storage and code updates, but those
  values are not covered by the current leaf commitment.
- The VM produces `StateDiff` values, while the canonical block producer applies
  native transfers separately. A general VM diff must be applied atomically to
  the same authoritative state, not to a parallel ledger.
- VM intent canonicalization currently uses random UUIDs and serde JSON in
  several paths. A verifier needs a deterministic, versioned byte encoding and
  a committed intent identifier; random or host-dependent values cannot be
  execution inputs.
- The current extended proof hashes encoded root strings as public inputs. A
  full proof must bind the actual canonical state and transaction commitments,
  not merely assert that a string is present in a block header.

## Proof statement

The new proof has a versioned, domain-separated public statement containing at
least:

| Field | Meaning |
| --- | --- |
| `protocol_version` | Execution-proof and state-commitment version |
| `chain_id` | Canonical chain identifier commitment |
| `block_index`, `epoch_id`, `shard_id` | Block and shard context |
| `previous_state_commitment` | Commitment before the block |
| `post_state_commitment` | Commitment after all block transitions |
| `transaction_commitment` | Canonical ordered transaction-set commitment |
| `signature_commitment` | Commitment to the ordered signature hashes |
| `validator_commitment` | Proposer/key binding required by the protocol |
| `execution_trace_commitment` | Commitment to the execution trace or subproof set |

The exact field encoding and lengths are specified before implementation and
are covered by fixed test vectors. Public inputs are derived by the verifier
from the block and the configured state/validator context. Prover-supplied
assertions are never accepted as substitutes for those derivations.

Private witnesses may contain canonical transaction bytes, account and storage
inclusion/exclusion proofs, engine traces, and intermediate state. If the block
body remains public, the proof provides execution validity but does not provide
privacy for that public data; privacy requires a separate data-availability and
encryption design.

## Layered execution architecture

### 1. Canonical admission and encoding

Define one versioned canonical encoding for every native transaction and every
VM intent accepted by the proof. It must specify:

- field order, widths, endianness, length prefixes, and domain separators;
- transaction versions and the `u64` wire to `u128` ledger conversions;
- validator-stake receiver encodings and all native action variants;
- intent identifiers, engine selection, calldata, bytecode, gas limits, hints,
  and cross-chain fields;
- rejection of non-canonical encodings and unsupported versions.

The conventional admission path and the prover must use the same encoding
functions. Test vectors must cover every supported transaction and intent
variant.

### 2. Native transaction execution

The native execution layer proves the canonical ledger rules for the complete
supported native transaction set, not only simple transfers:

- chain/version and money-range checks;
- sender authorization binding, with the signature algorithm explicitly either
  constrained in a subcircuit or verified by a composed authentication proof;
- exact nonce and replay rules using deterministic block context;
- checked `u128` amount, fee, balance, nonce, and supply arithmetic;
- sufficient funds, non-negative resulting balances, and no overflow or wrap;
- receiver, fee-treasury, validator-stake, issuance, and supply-cap effects;
- state inclusion/exclusion proofs and the resulting execution-state root.

A signature commitment alone is not signature validity. If SPHINCS+
verification remains conventional, the verifier must still perform it and the
proof statement must not claim that the STARK proves authentication.

### 3. VM/intent execution

The VM layer proves the deterministic execution semantics of each supported
engine and binds the resulting `StateDiff` to the execution-state commitment:

- canonical intent-to-engine routing and gas/resource limits;
- EVM and WASM execution traces for the explicitly supported instruction and
  host-interface subsets;
- ZK-engine verification as a real verifier call, not a hash or signed
  transcript;
- old/new storage values, code deployment and code hashes, balance deltas,
  nonce updates, events, success/revert behavior, and gas accounting;
- atomic application of the diff to `StateManager` and derivation of the new
  state commitment.

Unsupported engines, non-deterministic host inputs, and incomplete traces fail
closed. Cross-chain execution requires the destination execution proof or a
specified verified relay commitment; a local hash of an untrusted result is not
evidence of foreign-chain execution.

### 4. Block aggregation

The block layer proves the ordered composition of native and VM transitions:

- exact transaction count, order, canonical transaction commitment, and Merkle
  root derivation using the current block algorithm or an explicitly versioned
  replacement;
- exact signature-hash and signature-commitment-root derivation;
- sequential nonce/state dependency between transactions;
- previous-block, epoch, shard, validator, and header commitments;
- the post-state commitment and the block hash bound into the proof.

The genesis exception remains explicit and limited to the existing unsigned
genesis semantics. Consensus finality and validator quorum are separate from
execution validity unless a separate consensus proof is designed.

## State-commitment migration

The execution-state commitment must cover all state that can affect execution:

- account address, balance, nonce, and code hash;
- contract storage keys and values, including deletion semantics;
- domain separation and canonical encoding for every leaf and interior node;
- empty-account and empty-storage behavior;
- shard/context binding required by the protocol.

The new commitment is introduced at a new protocol version. Existing account
roots and `EXTSTARK1` proofs remain historical compatibility formats. A block
must not switch commitment semantics merely because a new proof is present.
Migration, snapshot, rollback, and recovery code must understand the versioned
commitment and reject unknown versions.

## Backend and proof composition

Winterfell STARK is selected to preserve the existing transparent proof
stack and avoid introducing another proving system into the first implementation.
The implementation must benchmark the complete native and VM traces before
claiming production readiness. If general EVM/WASM proving cost is not viable,
the backend decision must be revisited explicitly rather than hiding the cost
or weakening the statement.

The preferred envelope contains a native/VM execution proof set and a block
aggregation proof, all bound to the same public statement. Recursive aggregation
is optional and must not be required for correctness of the initial verifier.
Unknown proof versions, missing subproofs, malformed public inputs, and verifier
errors are rejected fail-closed.

## Crate and integration boundaries

| Area | Required change |
| --- | --- |
| `crates/bleep-zkp` | New execution statement, canonical encoding interfaces, Winterfell AIRs, prover/verifier, versioned envelope, and negative tests |
| `crates/bleep-core` | Canonical transaction/block binding and new proof dispatch; preserve legacy decoding |
| `crates/bleep-state` | Versioned execution-state commitment, code/storage coverage, and atomic `StateDiff` application |
| `crates/bleep-vm` | Deterministic intent encoding, execution trace export, engine-specific trace verification, and state-diff integration |
| `crates/bleep-consensus` | Produce and verify the new proof only at the selected protocol version; retain conventional validation during migration |
| `src/node` | Initialize the new prover/verifier explicitly and report accurate capability status |

No live path may return success for an unimplemented verifier. Legacy disabled
APIs must remain disabled or be removed through an explicit compatibility
decision.

## Implementation sequence

### Phase A — Canonical specification and differential tests

Freeze encodings, state commitments, public inputs, and execution semantics.
Build test vectors and differential tests against conventional native and VM
execution before writing constraints.

### Phase B — State and VM integration prerequisites

Implement the versioned execution-state commitment and deterministic canonical
intent encoding. Connect VM state diffs to the authoritative ledger atomically,
with rollback and snapshot tests. Keep legacy behavior available for old
protocol versions.

### Phase C — Native and block execution circuit

Implement and test the native execution constraints and block aggregation.
Bind actual transaction, signature, state, and header commitments. Verify the
prover and verifier independently and test all negative cases.

### Phase D — VM execution circuit and composition

Implement the supported EVM/WASM/ZK trace semantics and compose them with the
native and block layers. Cross-chain inputs require their specified destination
evidence. Benchmark complete blocks, not only small synthetic traces.

### Phase E — Node integration and release gates

Enable the new proof behind an explicit protocol-version/configuration gate,
update startup and capability claims, and run unit, integration, multi-node,
and adversarial tests. Independent cryptographic review and measured proof size,
proving time, verification time, and memory are required before production use.

## Required tests and acceptance criteria

- Positive native, VM, and multi-transaction block proofs.
- Differential tests showing the proven transition equals conventional execution.
- Rejection of insufficient funds, underflow/overflow, bad nonce/replay, wrong
  chain/version, invalid authorization, invalid state proof, wrong state root,
  wrong transaction/signature root, wrong block header, and unsupported engine.
- Tampering with every public input, witness, proof segment, and version tag.
- Malformed, truncated, trailing, unknown-version, and missing-subproof proofs.
- Determinism across processes and canonical encoding test vectors.
- Snapshot, rollback, recovery, and historical-block compatibility tests.
- Benchmarks at the supported transaction and instruction limits.
- Documentation and capability status that distinguish execution validity,
  authentication, consensus finality, privacy, and post-quantum assumptions.

## Non-goals and security boundaries

This design does not by itself provide privacy for public block data, prove
PBFT finality, prove foreign-chain execution without destination evidence, or
make a proof post-quantum merely because a hash-based or signature scheme is
used. Those claims require separate specifications and evidence.

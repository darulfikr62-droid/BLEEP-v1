---
title: BLEEP Capability Status Register
document_id: BLEEP-CAP-001
version: 1.0.0
status: Draft
category: Capability Register
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Capability Status Register

## Assessment basis

- **Source commit:** `429ebd483ce796d2033f1c8a19ca214df4b38b3a`.
- **Last source review:** 2026-12-19.
- **Working-tree caveat:** pre-existing uncommitted changes were present and preserved. This register is a documentation audit, not a clean-build or security certification.
- **Status meaning:** “Implemented” means a source path was mapped during this review. It does not mean tested, audited, deployed, or production-ready. Test evidence is listed separately and was not rerun for this documentation-only change.

## Capability register

| Capability | Status | Source | Specification | Tests / evidence | Limitations | Owner | Last verified |
|---|---|---|---|---|---|---|---|
| Cargo workspace and pinned Rust toolchain | Implemented | `Cargo.toml`, `rust-toolchain.toml` | [Build guide](08-developers/build-from-source.md) | Source inspection; existing CI definitions in `.github/workflows/` | Pre-existing working-tree changes were not rebuilt | Unassigned | 2026-12-19 |
| PBFT and PoS consensus modules | Partially Implemented | `crates/bleep-consensus/src/pbft_engine.rs`, `pos_engine.rs`, `finality.rs` | [Consensus](02-protocol/consensus.md) | Source modules and historical local-run notes in `benchmark.md`; not rerun | Public-network finality and sustained operation are not established | Unassigned | 2026-12-19 |
| Sparse Merkle state and RocksDB persistence | Implemented | `crates/bleep-state/src/state_merkle.rs`, `state_storage.rs`, `state_manager.rs` | [State management](02-protocol/state-management.md) | Source inspection; existing crate tests identified but not rerun | Migration and recovery behavior require operational validation | Unassigned | 2026-12-19 |
| Cross-shard 2PC and recovery | Partially Implemented | `crates/bleep-state/src/cross_shard_2pc.rs`, `cross_shard_recovery.rs`, `self_healing_orchestrator.rs` | [State management](02-protocol/state-management.md) | Source modules and `docs/shard_recovery.md`; not rerun | No sustained independent-host recovery evidence | Unassigned | 2026-12-19 |
| Bounded metadata Winterfell STARK | Implemented | `crates/bleep-zkp/src/extended_air.rs`, `batch_sig_prover.rs`; `crates/bleep-core/src/block.rs` | [Zero-knowledge proofs](03-cryptography/zero-knowledge-proofs.md) | Source mapping and `crates/bleep-zkp/README.md`; not rerun | Proves bounded metadata only; not signatures, root derivation, or execution validity | Unassigned | 2026-12-19 |
| Execution-validity STARK | Planned | No complete execution-validity circuit mapped | [Zero-knowledge proofs](03-cryptography/zero-knowledge-proofs.md) | No implementation evidence in this audit | Must not be claimed as implemented | Unassigned | 2026-12-19 |
| SPHINCS+ and ML-KEM algorithm APIs | Implemented | `crates/bleep-crypto/src/`, `crates/bleep-wallet-core/src/` | [Post-quantum cryptography](03-cryptography/post-quantum-cryptography.md) | Source and dependency inspection; tests not rerun | FIPS implementation conformance is not claimed; PQClean lifecycle is a risk | Unassigned | 2026-12-19 |
| Wallet and key management | Partially Implemented | `crates/bleep-wallet-core/src/`, `crates/bleep-auth/src/` | [Key management](03-cryptography/key-management.md) | Source and crate documentation inspection | Multiple wallet/key versions and custody paths require review | Unassigned | 2026-12-19 |
| Deterministic AI advisory | Implemented | `crates/bleep-ai/src/deterministic_inference.rs`, `ai_attestation.rs`, `governance_integration.rs` | [Protocol architecture](02-protocol/architecture.md) | Source mapping and crate README; not rerun | Advisory only; not autonomous execution or a security guarantee | Unassigned | 2026-12-19 |
| BLEEP Connect EVM verification and execution | Partially Implemented | `crates/bleep-interop/bleep-connect-adapters/src/verification.rs`, `execution.rs` | [BLEEP Connect](04-interoperability/bleep-connect.md) | Source mapping and `docs/ARCHITECTURE.md`; not rerun | Non-EVM verifiers fail closed; deployment and cross-process assumptions require review | Unassigned | 2026-12-19 |
| BleepFulfill contract | Experimental | `crates/bleep-interop/contracts/src/BleepFulfill.sol` | [BLEEP Connect](04-interoperability/bleep-connect.md) | Contract source present; no deployment or compilation evidence in this audit | No verified deployed address or independent contract audit | Unassigned | 2026-12-19 |
| Public testnet and genesis | Planned | `ROADMAP.md`, `docs/DEPLOYMENT.md` | [Node deployment](07-operations/node-deployment.md) | Roadmap records release gates | Public registry, genesis ceremony, admission, and sustained run remain open | Unassigned | 2026-12-19 |
| Independent security audit | Planned | `SECURITY.md`, `ROADMAP.md` | [Audit status](06-security/audit-status.md) | Existing documents describe internal review only | No independent third-party audit is evidenced | Unassigned | 2026-12-19 |
| Benchmark harness and local measurements | Implemented | `src/bin/bleep-loadgen.rs`, `test_tps.sh`, `benchmark.md` | [Benchmark methodology](09-research/benchmark-methodology.md) | Source and historical local measurements inspected; not rerun | Local/single-host results do not establish network capacity or finality throughput | Unassigned | 2026-12-19 |
| BIP documentation process | Partially Implemented | `docs/10-protocol-governance/` | [Improvement proposals](10-protocol-governance/improvement-proposals.md) | Draft process and templates added | Maintainer approval and real reviewer assignments remain pending | Unassigned | 2026-12-19 |
| Documentation checks | Partially Implemented | `tools/docs/check_docs.py`, `.github/workflows/docs.yml` | [BPDS](BPDS.md) | Local checker result recorded in the change summary; workflow not run here | External links, spelling, examples, and technical claims need separate review | Unassigned | 2026-12-19 |
| Documentation website | Planned | No verified deployment configuration | [Documentation index](README.md) | No deployment evidence in this audit | Domain ownership and hosting readiness are unverified | Unassigned | 2026-12-19 |

## Required next evidence

1. Reconcile this register with a clean checkout containing the intended source changes.
2. Run and record the relevant test commands against an identified commit and build profile.
3. Review cryptographic algorithms, parameters, dependencies, and lifecycle claims with the assigned technical owner.
4. Publish independent audit scope and findings before describing the project as independently audited.
5. Replace Draft overviews with accepted specifications only after technical review.

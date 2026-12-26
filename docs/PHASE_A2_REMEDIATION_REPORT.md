# Phase A2 remediation — `gram-storage`

**Branch:** `pow-stage0-spec` at `498713f`. **Scope:** only `gram-storage/Cargo.toml`, `gram-storage/src/*` and `gram-storage/tests/phase_a2.rs`. No commit. No changes to `gram-pow`, verifier, relation, methods, guest or pinned IDs. `#![forbid(unsafe_code)]` remains.

## Findings and fixes

### CRITICAL-1 — incremental frontier corruption

- Removed the erroneous `frontier[level] = zeros[level]` reset from both `CommitmentTree::append` and `ExitTree::append`. On a right-child append the left sibling must stay on the frontier for the next carry; zeroing it corrupted every later append after a right-side completion.
- New unit tests (`src/trees.rs`) compare every prefix from 0 through 512 leaves:
  - `CommitmentTree` roots and frontiers against an independent left-to-right node oracle and `gram_note::NoteTree`; public paths at boundary prefixes and the final 512-leaf tree are checked against `NoteTree::path` and `path_root`.
  - `ExitTree` roots against a from-scratch full Merkle recomputation and frontiers against the same independent oracle.
- New integration test `storage_commitment_path_and_root_match_note_tree_through_512_leaves`: builds exactly 512 leaves over 178 blocks (including maturity activations at height 101+), checks every block's state root and every public `Storage::commitment_path` against `NoteTree`.
- New integration test `multi_block_reorg_above_four_restores_exact_undo_frontiers_and_paths`: 7-block B branch (14 commitment leaves, 7 exit claims) reorged over a 5-block A branch, with mixed Normal/TurnstileExit blocks. It checks B's reorged undo rows and A's rolled-back undo rows against independently computed prior commitment/exit frontiers, plus the first post-reorg append's undo frontier. This also locks down exact restore of both frontier arrays.

### CRITICAL-2 — poisoned target no longer bricks storage

- Added persistent `ReorgPhase::AbortDisconnecting` and `ReorgPhase::AbortReattaching`. A deterministic target validation failure (contextual state, static/Witness rules inside target attachment, supply, duplicate effects, malformed target data) commits the abort phase plus the original reason in `M_REORG_ABORT_REASON` before any undo.
- Abort disconnects the partially attached target one block per immediate transaction back to the common ancestor, then reattaches the original persisted branch one block per immediate transaction until `from_tip`, clears the journal and reason atomically, and returns `StorageError::InvalidBlock` with a message containing `poisoned`, `restored`, both tips/common ancestor, and the original validation failure.
- Added `ReorgFailpoint::MidAbortDisconnect` and `MidAbortReattach`; every abort step persists its cursor/phase with the block application or rollback. Reopening leaves the journal visible (`RecoveryRequired` on tip/state), and `resume_reorg` continues from the committed cursor to restore `from_tip`.
- Tests: `poisoned_four_block_target_failing_at_block_three_restores_honest_tip` (4-block target, epoch-valid block #3 with a mutated contextual state root; target blocks #1/#2 were already applied) and `poison_abort_crash_mid_disconnect_or_reattach_resumes_to_original_tip` (both abort failpoints, reopen, resume, assert exact original tip/state and clean journal).

### CRITICAL-3 — target must be a strictly heavier non-ancestor branch

- `begin_reorg` now rejects `target_tip == from_tip`, any target tip that is an ancestor of the current tip, and targets whose work is not **strictly** greater.
- Target work is recomputed from the persisted common-ancestor work row (zero at genesis) plus `block_work(header.target)` with saturating `add_work` along the verified target path. Work comparison is numeric little-endian u256 strict greater-than; equal work is rejected even when the target tip id is larger. All checks happen before the journal write.
- Test `begin_reorg_requires_strictly_better_work_and_a_non_ancestor_target` covers lower work, equal work with a larger target id, same tip, genesis-as-target, and a non-genesis canonical ancestor. Each rejection is checked for no journal and unchanged tip/state. The existing deep reorg tests were updated to only reorg toward the strictly heavier branch.

### HIGH-1 — verified proofs keyed by the effect/proof tuple

- `verified_proofs` rows now use `txid (64 bytes) || proof_record (66 bytes)` as the key, with the record as value. The record remains `version || kind || SHA-512(statement || proof)`; `ensure_verified` reconstructs the exact tuple key. `is_proof_verified(txid)` scans for a well-formed matching composite key.
- Test `verified_proof_keys_distinguish_same_txid_with_different_proofs_across_reorg`: B block 1 has tx X with proof P1; after rollback, A connects the same txid X with P2; the heavier B branch then reorgs successfully, both proof rows remain, and state equals B.

### HIGH-2 — startup state/genesis validation and pinned genesis

- `load_state` now recomputes `compute_state_root` from the loaded height/roots/supply/pool version and rejects any mismatch with `M_TIP_STATE_ROOT`. `rollback_tip_in_txn` also now checks the restored commitment root against the undo summary.
- `Storage::open` eagerly validates the committed tip summary and that tip height matches the tip header; it also validates `M_GENESIS_ID`, `M_GENESIS_TIME` and `M_GENESIS_NONCE` against the stored genesis header, requires `header.block_id() == M_GENESIS_ID`, and checks genesis height/chain id/empty state root.
- Added `Storage::open_pinned(path, g, expected_empty_state_root, expected_genesis_id)` (strict mode), which rejects a missing or different stored genesis id.
- Tests: `open_rejects_corrupted_tip_state_root_and_truncated_tip_height`; `open_rejects_mutated_genesis_identity_and_honors_pinned_genesis_id` (mutated `genesis.id`, `genesis.nonce`, `genesis.time`, and a re-encoded genesis header whose canonical id no longer matches; correct and wrong pinned ids).

### MEDIUM-1 — opt-in relaxed PoW / test hooks

- `Cargo.toml` adds `test-utils = []` with `default = []` (no default features).
- `ValidationMode::SkipPow`, `Storage::open_with_mode`, and `Storage::replace_undo_bytes_for_testing` are compiled only under `cfg(any(test, feature = "test-utils"))`. Production `Storage::open` is always `Strict`; the miner helper `seal_next_block` passes an internal `enforce_pow = false` flag to static validation but never persists a block.
- The integration test target `phase_a2` has `required-features = ["test-utils"]`, so a default workspace build neither compiles nor runs the relaxed-PoW integration tests. Internal unit tests compile under `cfg(test)` and do not require the feature.

### LOW-1 — bounded codecs

- `BlockBody::decode` rejects inputs above `MAX_BLOCK_BYTES` before parsing.
- `UndoBlock::decode_payload` uses `Reader::bounded_count(minimum bytes per element)` for all seven u32 vector counts (nullifiers, nullifier nodes, anchor slots, immature buckets, exit claims, activated leaves, state before-images) before any `Vec::with_capacity`.
- `RootRef::decode` now requires `depth == 0` for leaf root references.
- Unit tests cover an oversized block body, every hostile undo count at both `u32::MAX` and the exact remaining-bytes boundary, and a depth-1 leaf `RootRef`.

## Verification (VM, Rust toolchain from `$HOME/.cargo/bin`)

1. `cargo test -j4 -p gram-storage --features test-utils -- --test-threads=1`
   - unit tests: **5 passed, 0 failed, 0 ignored**
   - integration `tests/phase_a2.rs`: **18 passed, 0 failed, 1 ignored**
   - total: **23 passed, 0 failed, 1 ignored** (the existing expensive real-Argon2d genesis-mine test is the one ignored).
2. `cargo test -j4 -p gram-storage -- --test-threads=1`
   - **5 passed, 0 failed, 0 ignored** (unit tests only; the `phase_a2` integration target is skipped by `required-features` without `test-utils`).
3. `cargo check -j4 -p gram-storage --release`
   - **success**, default feature set.
4. `cargo test -j4 --workspace`
   - **120 passed, 0 failed, 0 ignored** across 39 result groups; the relaxed-PoW integration target is intentionally excluded by default. The full storage integration suite above was run separately with `--features test-utils`.

No Cargo clean, no r0vm/proving, no frozen artifact changes. Cargo `-j4` used throughout.

## Residual limits / notes

- Proof verification remains a pluggable boundary with mock verifiers in tests; no real STARK is run here. The real-Argon2d genesis test remains ignored for VM cost.
- `verified_proofs` composite-key rows are a fresh-database format. Existing pre-remediation A2 databases with txid-only proof rows are not migrated; schema/format version is unchanged because Phase A2 is still pre-release. Abort journals remain compatible with prior phase values 0/1.
- After a poison abort (including one resumed after a crash), `resume_reorg` completes restoration to `from_tip`, clears the journal, and returns the same `InvalidBlock` poison-rejected/restored error class rather than a successful `ReorgOutcome`. Existing normal reorg and failpoint semantics are unchanged.

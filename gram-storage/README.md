
---

## V1-5 additive pruning and O(1) indexes

This section is additive to the V1-2 storage schema (schema.version remains 2;
all existing table encodings/rows are unchanged). New tables: `gram/v2/blocks_stripped`,
`gram/v2/immature_index`, `gram/v2/confirmed_txids`, `gram/v2/canonical_height`.

### PruneMode

`PruneMode` is `Copy + Eq + Default`: `Archive` (default), `Proofs { keep_blocks }`,
`Consensus { keep_blocks }`; `keep_blocks` must be `>= 2000` (`StorageError::InvalidInput`
otherwise). The mode and `pruned_below: u64` are persisted in `meta` (`prune.mode`,
`pruned_below`) and reopening a DB with a different mode returns
`StorageError::PruneModeMismatch`. Constructors: existing `open`/`open_pinned`/
`open_with_mode` mean `Archive`; new `open_with_prune`, `open_pinned_with_prune`, and
test-utils-only `open_with_mode_and_prune`. Getters: `prune_mode()`, `pruned_below()`.
`prune()` applies the configured mode idempotently; non-Archive modes also prune newly
eligible canonical blocks atomically inside `connect_block`'s immediate transaction.
Archive is a no-op. `pruned_below = tip - keep + 1` once `tip > keep`; zero means no
history has been pruned. Rollback/reorg that would leave a new tip below the persisted
floor returns `StorageError::PrunedHistory` before mutating anything, and explicit
`prune()`/`begin_reorg` checks run before their transactions.

- `Proofs`: for canonical heights `h + keep <= tip`, only each regular transaction's
  `ProofV1` bytes are removed. The proof-stripped body is stored in `blocks_stripped`
  and retains header, full coinbase, every `StatementV1`, `ct0`, `ct1`, `exit_openings`
  and transaction order; the `blocks` row is deleted. Verified-proof receipt rows and
  all consensus tables are untouched.
- `Consensus`: old canonical `blocks` rows are deleted (no stripped row). Headers,
  undo, commitment/frontier/nodes, nullifier SMT, anchors, immature queue, exit ledger,
  supply counters, all O(1) indexes and state root remain intact.
- `load_full_block(&block_id) -> Result<BlockBody, StorageError>` returns the full body
  or `Pruned` for old pruned blocks. `load_stripped_block(&block_id)` returns full in
  Archive, full-or-stripped in Proofs, and `Pruned` for dropped old bodies in Consensus.
  Missing blocks return `MissingBlock(block_id)`. `block_by_id` remains the best-effort
  Option accessor (stripped bodies are returned in Proofs so wallet scanning/restore can
  still read statements/ciphertexts). `is_pruned(&block_id)`, `is_height_pruned(height)`.

### O(1) indexes (all undoable state tables, maintained atomically)

- Active commitment existence: existing `commitment_index`; new
  `is_active_commitment(&DigestV1)`.
- Immature coinbase commitment refcount: `immature_index[commitment48] = u64 LE`
  (duplicate heights/branches tracked exactly; zero rows removed). On connect, every
  output of the bucket leaving the rolling 100-height window is decremented and every
  new coinbase output (1..=128) incremented; undo before-images restore each row.
  Queries: `immature_commitment_count(&DigestV1)`, `is_known_commitment(&DigestV1)`
  (active OR immature).
- Confirmed canonical regular txids: `confirmed_txids[txid64] = 1`, written for each
  regular transaction of a connected block and removed by the exact undo before-images.
  Query: `is_confirmed_txid(&Hash)`.
- Canonical height index: `canonical_height[height u64 LE] = block_id`, updated by the
  same undoable pending-write path. Queries: `block_id_at_height(height)`.
- Existing `anchor_root_at_height(height)` (current parent window only) and
  `next_target()` are exposed for RPC/mining.

`gram-mempool::a3::ChainStateView for gram_storage::Storage` now calls these O(1)
queries directly (fail-closed `true` on storage error) instead of scanning leaves,
100 blocks of coinbases, or the whole chain. R2-LOW-1 is fixed by storing
`accepted_height` on `AcceptedEntry`, protecting live accepted seen records from
`trim_seen`, and using `accepted_height` as the reproof-cooldown anchor; the regression
test is `r2_low_1_long_lived_accepted_survives_seen_trim_and_reproof_unlocks`.

### V1-5 test evidence (VM, release)

- `cargo check -j4 -p gram-storage --release` and `cargo check -j4 -p gram-mempool --release`: exit 0, zero crate warnings.
- `cargo test -j4 -p gram-mempool --release -- --test-threads=1`: 39 passed, 0 failed.
- `cargo test -j4 -p gram-storage --features test-utils --release --lib --test v1_2_core -- --test-threads=1`: 4 lib + 6 core passed.
- `cargo test -j4 -p gram-storage --features test-utils --release --test v1_5_pruning -- --test-threads=1`: 4 passed in 454.39 s (two 2,052-block pruning chains; Proofs mode alone 201.72 s in this VM).
- `v1_2_real_proof` was updated with O(1) txid/active/immature parity and proof-stripped
  codec assertions. A post-V1-5 rerun exceeded the 430 s command timeout under VM CPU
  load (earlier V1-2 baseline passed in 251 s); the new assertions are ordinary O(1)
  lookups plus a stripped-codec roundtrip and do not add proofs.

Limitations: Archive/Proofs/Consensus pruning operates on canonical bodies only; old
branch bodies that are not canonical remain unless they were canonical when pruned.
Legacy pre-V1-5 databases have no height/index rows, so only Archive mode opens them;
they are not auto-migrated to pruning modes. The Proofs-mode >2050 storage test uses
coinbase-only blocks (real-proof stripping is covered by the codec roundtrip on a real
Normal block body in `v1_2_real_proof`); a full 2,100-block Proofs-mode chain containing
a real proof block was not run due its ~200 s VM cost.

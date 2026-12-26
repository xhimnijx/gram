# gram-storage — Phase A2 durable PoW state

`gram-storage` is the durable state authority for the Phase A2 PoW chain. It
uses pure-Rust `redb = "=5.0.1"`, one writer, and `Durability::Immediate` for
every state-changing transaction. The crate is `#![forbid(unsafe_code)]` and
does not touch the frozen guest, relation, methods, verifier or `gram-pow`.

## Public API (summary)

- `Storage::open(path, g, expected_empty_state_root: Option<Hash>)` — strict
  mode. `open_with_mode` additionally accepts `ValidationMode::SkipPow` for
  tests/debug only.
- `initialize_genesis(header, expected_nonce)`,
  `initialize_genesis_with_time(header, expected_nonce, genesis_time)`,
  `initialize_genesis_with_time_and_id(...)`, `mine_genesis_once(time)`.
  The default-time, time-variant and expected-block-ID variants all check the
  canonical genesis fields and expected least nonce. Strict mode validates
  PoW with `gram_pow::validate_genesis_header_with_time`.
- `seal_next_block(BlockTemplate)` — miner/test helper. It derives height,
  ASERT target, tx_root and the post-block state_root without requiring the
  template nonce to pass PoW and without verifying proofs. Mine the returned
  header by changing only its nonce, then call `connect_block` with a verifier.
- `connect_block(body, verifier)` / `store_block(body, verifier)`;
  `validate_block(body)`; `rollback_tip()`, `rollback_to(ancestor)`.
- `begin_reorg(common, target)`, `resume_reorg()`,
  `reorg_to(common, target)`, and `reorg_to_with_failpoint(...)` with
  `BeforeJournal/AfterJournal/MidDisconnect/AfterDisconnect/MidConnect/BeforeClear`.
- Inspection: `tip`, `state`, `journal`, `recovery_required`, `initialized`,
  `genesis_header`, `header_by_id`, `block_by_id`, `is_nullifier_spent`,
  `spent_nullifiers`, `commitment_leaf`, `commitment_path`, `exit_claim`,
  `exit_claim_txids`, `is_proof_verified`, `anchor_allowed`, `raw_undo_bytes`,
  `counts`.
- `replace_undo_bytes_for_testing` (doc-hidden) lets corruption tests exercise
  the abort path through the public API.
- `UndoBlock::decode_checked/encode_checked`, `ReorgJournal::decode_checked`
  (checked records are public for inspection).

## Tables and versioning

All table names carry `/v1/`; all values are canonical binary, never JSON.
Numerics are little-endian unless a hash formula explicitly uses big-endian.

`meta`, `headers`, `blocks`, `cumulative_work`, `commitment_leaves`,
`commitment_nodes`, `commitment_frontier`, `commitment_index`, `nullifiers`,
`smt_nodes`, `anchors`, `immature`, `exit_claims`, `verified_proofs`, `undo`,
`reorg_journal`.

- Header row: exact 316-byte header, keyed by block_id.
- Block row: storage-local canonical encoding
  `header || coinbase(4129) || tx_count:u8 || (record_len:u32 || record)[count]`,
  where `record = kind:u8 || tx.encode() || [exit_openings:272]`. A genesis
  block is exactly its header. The length framing/kind byte are storage-local
  because the A2 wire form for the kind/openings extension is not fixed by the
  frozen statement or guest; all consensus fields and pattern checks follow
  sections 4-5. Sizes are checked against `MAX_BLOCK_BYTES`.
- `cumulative_work` row: 32-byte u256 LE, keyed by block_id. The canonical tip
  work is also in meta.
- `verified_proofs`: txid -> `version(1) || kind || SHA-512(statement || proof)`.
  Written only after the pluggable verifier accepts the exact 547-byte
  statement. Reorg recovery requires a matching record before attaching a
  persisted branch block.

## Canonical root choices

Sections 4-5 freeze the commitment/nullifier formulas and the state-root
preimage fields, but not the internal formulas for anchors, immature buckets
or the exit ledger. A2 chooses and documents these:

### Commitment tree

Reuses `gram-note`: `empty-leaf(g_pool0)`, `h_leaf`, `h_node` (depth 32).
Stored leaves are raw commitments at index u32 LE; node rows are
`level:u8 || index:u32 LE -> hash`. The frontier is 32 hashes in
`commitment_frontier["frontier"]`. `append` does 32 hashes and writes the
33 touched node rows. `commitment_index` maps commitment -> index so a new
output can be rejected in O(1) if it is already active.

### Nullifier set (compact radix SMT, 512-bit keys, MSB first)

- empty root = `H_tag("gram/v0/nf-empty", [])`
- leaf = `H_tag("gram/v0/nf-leaf", k)` for the full 64-byte key
- branch at depth d = `H_tag("gram/v0/nf-node", depth_u16_be || left || right)`
- branch table key = `depth_u16_be || prefix[64]` (prefix bits after depth are
  zero); value = two 131-byte child references (kind, depth, prefix/key, hash).
- A branch exists only where two child prefixes occur. There are no unary
  nodes. For N distinct keys there are exactly N-1 branch rows and no
  materialized default-zero 512-level nodes. Insertion reads/writes only the
  compressed root-to-leaf path plus at most one new branch and one leaf.
- Insertion handles a new key that diverges from an existing compressed child
  prefix before the child's split point by inserting a branch above that child
  (the existing subtree is reused unchanged).

### Anchor ring

2,000 slots keyed by `height mod 2000`; slot 0 at genesis is the empty
commitment root, other initial slots are absent/zero. Root is a perfect
depth-11 tree over 2,048 leaves (2000 slots + 48 zero leaves):
internal node at depth d = `H_tag("gram/v0/anchor-node", d:u8 || left || right)`.
A slot is updated with `H = height mod 2000` after all effects, so the anchor
of a next-block transaction can only be a post-block root from heights
`[h-2000, h-1]` (or genesis..parent before the window fills). The current
block's root is never admissible.

### Immature queue

100 buckets x 2 commitments, key `bucket:u8` -> two commitments, bucket =
creation height mod 100. At the start of height h > 100 the bucket at h mod 100
(created at h-100) is removed and its two commitments are appended to the
commitment tree in output-index order; the new coinbase then occupies that
bucket. Root is a perfect depth-8 tree over 256 leaves:
- filled leaf i = `H_tag("gram/v0/immature-leaf", i_u16_be || commitment)`
- empty leaf i = `H_tag("gram/v0/immature-empty", i_u16_be)`
- internal node at depth d = `H_tag("gram/v0/immature-node", d:u8 || left || right)`.
Indices 200..255 use the empty-leaf formula.

### Exit ledger

Append-only perfect depth-32 Merkle tree in claim order:
- empty leaf = `H_tag("gram/v0/exit-empty", [])`, zero[d+1] =
  `H_tag("gram/v0/exit-node", d:u8 || zero[d] || zero[d])`
- leaf = `H_tag("gram/v0/exit-leaf", ExitClaim::encode())` where encode is
  `version=1 || txid || height || v0 || v1 || exit_value || openings_digest || nf0 || nf1`
  (289 bytes).
- node at level l = `H_tag("gram/v0/exit-node", l:u8 || left || right)`.
Claims are stored under txid in `exit_claims` and the count/frontier/root are
in meta. The frontier update is O(32).

### State root

`H_tag("gram/v0/state-root", g_pool0 || pool_id:u8=0 || height:u64 LE ||
commitment_root || nullifier_root || anchor_ring_root || immature_queue_root ||
exit_ledger_root || subsidy_issued:u128 LE || coinbase_value:u128 LE ||
fees_charged:u128 LE || fees_reminted:u128 LE || exit_claims:u128 LE ||
burned:u128 LE || pool_version:u8=0)`.

The canonical empty root is exposed as `gram_storage::empty_state_root(g)` and
checked against any `expected_empty_state_root` passed to `open`.

## Atomicity, undo, reorg

`connect_block` validates static rules, verifies all proofs through the
caller's verifier, then in one immediate redb write transaction:

1. revalidates parent/tip, expected ASERT target, MTP, anchors, nullifiers,
   active/immature duplicate commitments, Normal vs TurnstileExit semantics,
   coinbase/subsidy/fees and all checked supply counters;
2. buffers every state-table write (meta, commitments, SMT, anchors, immature,
   exits);
3. applies them while recording a before-image of every touched row;
4. writes the `UndoBlock` with a length-prefixed SHA-512 tag over
   `magic || version || len || payload`, plus header/body/work rows and
   verified-proof records;
5. commits with `Durability::Immediate`.

Undo is independent of replay: it contains the full row-level before-image of
every state write, the structured prior tip/work/state root, commitment
frontier and leaf count, nullifier root/root-ref plus changed SMT node rows,
anchor slot prior value/root, immature bucket prior values/root, exit
ledger root/count/frontier/added txids, supply counters, pool version,
activated leaves and the block's added nullifiers. Rollback verifies the
checksum, applies before-images, then checks the restored summary against the
structured `prior_*` fields before the transaction is allowed to commit; any
mismatch aborts the transaction. Headers, bodies, work rows, proof records and
undo records of disconnected branches persist by block ID.

Reorg journal (`ReorgJournal`) is stored with its own sealed checksum and
`phase` (`Disconnecting`/`Connecting`) plus `cursor` = last fully applied tip.
Each one-block rollback or attach and the journal cursor update commit in one
transaction. The final journal clear is a separate transaction. While a journal
exists, `tip()`/`state()`/`rollback_tip()`/`connect_block()`/`store_block()`
return `RecoveryRequired`; `journal()`, header/block lookup and reopening redb
remain available. `resume_reorg()` continues from the persisted cursor and
requires matching verified-proof records for all attached transactions.
`reorg_to_with_failpoint` injects each of the six crash points; reopening and
resuming is tested.

## Supply rules implemented

At every block boundary, with checked arithmetic:
`fees_reminted == fees_charged`, `burned == 0`,
`active_and_immature_pool_value = coinbase_value - fees_charged - exit_claims >= 0`,
`total_supply = active_and_immature_pool_value + exit_claims + burned == subsidy_issued`,
and `coinbase_value == subsidy_issued + fees_reminted`.
Per block: subsidy = `gram_pow::subsidy_atoms(height)`;
coinbase_value += subsidy + block fees; fees_charged += fees;
fees_reminted += fees; exit_claims += public exit values. A coinbase whose
subsidy/fees_total/output sums/openings are inconsistent is rejected.

## Tests

Run: `cargo test -j4 -p gram-storage` (from the workspace root on the VM).
The suite is `gram-storage/tests/phase_a2.rs`; ten tests run in the A2 VM pass
(about 45 s), one is `#[ignore]`:

1. `genesis_validation_expected_nonce_time_block_id_and_reopen`
2. `normal_and_exit_effects_nullifiers_commitments_and_receipts`
3. `turnstile_isolation_and_malformed_kinds_are_rejected`
4. `coinbase_maturity_across_100_blocks_and_first_spend_at_h_plus_101`
5. `from_genesis_differential_randomized_chains_and_deep_journaled_reorg`
   (independent reference model for all roots/counters; 10-block base,
   28-block B branch, 36-block A branch, reorg both ways)
6. `reorg_failpoints_are_atomic_resumable_and_invisible_before_recovery`
   (all six failpoints, reopen redb, resume)
7. `corrupt_or_truncated_undo_aborts_without_state_change`
8. `supply_invariant_fee_accounting_and_excessive_exit_claim_rejection`
9. `duplicate_nullifiers_commitments_and_proof_rejection_leave_state_unchanged`
10. `compact_radix_smt_matches_naive_root_and_is_linear_in_entries`
11. `mines_genesis_once_with_real_argon2d_pow_and_reuses_it` — ignored in the
    VM pass: at `MAX_TARGET` the expected genesis search is ~4,096 Argon2d
    (8 MiB) evaluations and did not finish in the time budget. The API and
    strict validation call are implemented; this is the one unexecuted path.

## Honest limitations

- **Proof verification is a boundary, not a STARK.** No proving/r0vm was run
  (forbidden for A2). The tests use `AcceptAll`/`AnchorSetVerifier` mocks; they
  establish that storage builds the exact 547-byte statement, calls the
  verifier, persists verification records only on success, and rejects on
  failure. Storage cannot itself detect a false STARK. In particular the
  maturity test proves the anchor/activation boundary (block h+100 cannot use
  the newly activated root because it is not in parent history; block h+101
  can) and uses a witness-aware mock verifier for the no-valid-witness side;
  the real STARK witness constraint is the verifier's responsibility.
- **SkipPow is test-only.** Long chains (100+ blocks) and the randomized
  differential tests run with `ValidationMode::SkipPow`; ASERT targets, MTP,
  header fields, work, tx_root and all state rules are still enforced. Only
  the Argon2d tag check is skipped for those tests. `Storage::open` defaults to
  strict.
- **Real genesis mining test is ignored** (see above). Strict wrong-nonce/time/
  block-ID rejection paths run without mining; valid strict genesis with a
  mined nonce is the ignored test.
- **Block-body framing is storage-local** (length-prefixed tx records with a
  kind byte) because no canonical wire encoding for TurnstileExit openings is
  frozen by the guest/statement.
- **Unfrozen tree domain formulas**: anchor/immature/exit-ledger formulas and
  state-root byte order are the documented A2 choices above; the spec fixes
  only their high-level construction and the state-root field list. They are
  reproducible from this README, not a cross-implementation consensus vector.
- **Mempool/node integration is out of scope.** This is the storage/state core
  only; no node RPC/mempool wiring was changed. `gram-pow`, `gram-zk-verifier`,
  `relation`, `methods`, `guest` and frozen IDs are untouched.
- `store_block` writes candidate headers/bodies/proof records but does not
  assign cumulative work until the block is attached. `begin_reorg` requires
  all target-branch blocks to be persisted (as in the tested build-branch-
  canonical-then-reorg workflow) and reports `MissingBlock` otherwise.
- The ignored mining search may take substantially longer than a unit-test
  budget on this VM; 4,096 is an expected value, not a bound.

# gram-storage — pool_v1 durable state (Phase V1-2, schema v2)

`gram-storage` is the durable `pool_v1` state authority for the PoW chain. It
uses pure-Rust `redb = "=5.0.1"`, one writer, and `Durability::Immediate` for
every state-changing transaction. The crate is `#![forbid(unsafe_code)]`.
It never modifies the frozen `gram-circuit-v1`, `gram-zk-verifier`, `relation`,
`methods`, guest or frozen IDs.

## Public API

- `Storage::open(path, g, expected_empty_state_root: Option<Hash>)` — strict
  production open. `open_pinned(..., expected_genesis_id)` additionally pins
  the canonical genesis block id. `open_with_mode` / `ValidationMode::SkipPow`
  are compiled only for internal tests or the opt-in `test-utils` feature.
- Genesis: `initialize_genesis`, `initialize_genesis_with_time`,
  `initialize_genesis_with_time_and_id`, `initialize_genesis_with_id`,
  `mine_genesis_once`, `mine_genesis_once_default`, `genesis_header`,
  `genesis_time`, `initialized`. Strict mode validates PoW; pinned/corrupted
  identity, tip and state summaries are rejected at open.
- Mining helper: `seal_next_block(BlockTemplate)` derives height, ASERT target,
  tx_root and exact state_root for a candidate. It validates static shape and
  the full state transition but does not require the template nonce to satisfy
  PoW and does not run the STARK. Mine the returned header by changing only
  `nonce`, then call `connect_block`.
- `connect_block(body)` and `store_block(body)` take **no verifier/mock
  argument**. They verify every regular transaction directly with the
  production `RealProofV1Verifier` -> `gram_circuit_v1::verify_spend_v1`.
  `validate_block(body)` is the static (pre-proof) validator.
- `rollback_tip()`, `rollback_to(ancestor)`, `begin_reorg(common, target)`,
  `resume_reorg()`, `reorg_to(common, target)`,
  `reorg_to_with_failpoint(..., ReorgFailpoint)`.
- Inspection: `tip`, `state`, `journal`, `recovery_required`,
  `header_by_id`, `block_by_id`, `is_nullifier_spent(DigestV1)`,
  `spent_nullifiers`, `commitment_leaf(index) -> DigestV1`,
  `commitment_path(index) -> [DigestV1; 32]`, `exit_claim`,
  `exit_claim_txids`, `is_proof_verified`, `verified_proof_records`,
  `anchor_allowed(DigestV1)`, `raw_undo_bytes`, `counts`.
- `UndoBlock::encode_checked/decode_checked`, `ReorgJournal::decode_checked`.
- `RealProofV1Verifier` (production direct `verify_spend_v1` wrapper).
- `gram_storage::empty_state_root(g)`, `commitment_empty_roots(g_pool1)`,
  `anchor_ring_root`, `immature_bucket_root`, `immature_queue_root`,
  `nf_empty_root/nf_leaf_hash/nf_node_hash`.

## schema v2

All tables are named `gram/v2/...`; `meta["schema.version"] = 2u32 LE`.
Any v1 database, a different `g`, a different stored empty root, a genesis id
mismatch, a corrupt journal, or a tip summary that does not recompute is
rejected at open. Tables: `meta`, `headers`, `blocks`, `cumulative_work`,
`commitment_leaves`, `commitment_nodes`, `commitment_frontier`,
`commitment_index`, `nullifiers`, `smt_nodes`, `anchors`, `immature`,
`exit_claims`, `verified_proofs`, `undo`, `reorg_journal`.

`sealed` undo/journal records use magic `GRAMUND2`/`GRAMJRN2`, version 2,
u32 payload length, payload, and a SHA-512 tag over all preceding bytes.

## pool_v1 transaction and block encoding

- `BlockTransaction { statement: StatementV1, ct0, ct1, proof: Vec<u8>,
  exit_openings: Option<[ExitOpeningV1; 2]> }`.
- `ct0/ct1` are full fixed 1,852-byte ciphertext slots. `proof` is the canonical
  bounded `ProofV1` encoding (<= `MAX_PROOF_V1_BYTES = 524,288`); the static
  validator and body decoder decode-validate its canonical shape and the real
  verifier decodes/verifies it again.
- Effect ID: `txid = H_tag("gram/v1/txid", statement.to_bytes() || ct0 || ct1)`
  — proof-independent, binding both ciphertexts and the complete statement.
- Storage record: `statement(345) || ct0(1852) || ct1(1852) ||
  exit_flag:u8 || [openings(176)] || proof_len:u32 || proof`. The flag is 0 for
  Normal and 1 for TurnstileExit; openings are present exactly for exits.
- Block body: genesis is exactly its 316-byte header; otherwise
  `header || coinbase.encode() || tx_count:u8 || (record_len:u32 || record)*`.
  `tx_count <= 16`; total body <= `MAX_BLOCK_BYTES = 8,388,608`; trailing or
  truncated bytes are rejected before unbounded allocation.
- Static validation enforces: header version/g/height/target/PoW gate,
  `statement.validate()`, statement `g_pool1` equals this chain's
  `hash_pool_v1(g)`, `ct_binding_digest_v1(g_pool1,ct0,ct1)` equals the
  statement digest, duplicate txids/nulls/outputs, fee sum/subsidy via
  `validate_coinbase`, Normal vs TurnstileExit layout consistency and
  `validate_turnstile_exit_v1` (public openings + commitments + magic/digest/
  zero-tail/zero ct1/positive exit sum), tx_root over coinbase id + regular
  txids in block order.
- Dynamic execution adds: expected ASERT target, MTP, anchor in parent window,
  unspent nullifiers, output commitments absent from active/index/immature/
  just-activated sets, Normal outputs appended, exit outputs never appended,
  exit claim appended, 100-block activation, anchor ring update, supply
  counters and state root check.

## Roots and hashing (exact choices)

### Commitment tree — exact pool_v1 Poseidon1 depth 32

`gram_circuit_v1::native::{hash_leaf_v1, hash_node_v1, hash_pool_v1}` are the
only hash implementations. A leaf is `hash_leaf_v1(g_pool1, cm)`, an internal
node is `hash_node_v1(g_pool1, level, L, R)`; empty roots start at
`hash_leaf_v1(g_pool1, 0^12)`. Digests are `DigestV1 = [u32; 12]` (12
canonical KoalaBear words, raw 48 bytes). Tables store raw 48-byte canonical
words:
- `commitment_leaves[index u32 LE] = DigestV1` (raw commitment)
- `commitment_nodes[level u8 || index u32 LE] = DigestV1` (leaf/node hash)
- `commitment_index[DigestV1 raw 48] = index u32 LE`
- `commitment_frontier["frontier"] = 32 * 48 bytes` (frontier **without
  wiping**: a right-child append consumes the pending left subtree but keeps
  all other frontier levels, so every count 0..=2^32 has the exact canonical
  sparse-tree root).
`commitment_path(index)` returns 32 sibling **DigestV1** values (each missing
sibling is the canonical empty root at that level). Position bits are simply
`pos_bits[level] = (index >> level) & 1 == 1`, exactly the circuit witness
encoding; `compute_merkle_root_v1(g_pool1, cm_in, pos_bits, path)` reproduces
the stored root. `append` is O(32) Poseidon hashes; undo restores every
touched row and the full prior frontier/root/count.

### Nullifier SMT — full 384-bit (48-byte) key, 64-byte SHA-512 H_tag values

Keys are full `DigestV1` (384 bits, MSB-first bit positions 0..=383), never
truncated. The compact radix trie is the A2 design with v1 domains:
`nf-empty = H_tag("gram/v1/nf-empty", [])`,
`nf-leaf = H_tag("gram/v1/nf-leaf", key[48])`,
`nf-node = H_tag("gram/v1/nf-node", depth_u16_be || left64 || right64)`.
Branch rows are keyed `depth_u16_be || prefix[48]`; child references store
kind, depth, full prefix bits for branches (full key for leaves), and hash.
There are no unary nodes and exactly N-1 branch rows for N distinct keys.
`RootRef` is 115 bytes; a leaf is required to carry depth 0 (position belongs
to the branch structure), enforced on decode. Insertion handles divergence
above the root and above a compressed child prefix by inserting a branch above
that subtree without re-materializing it. Undo keeps the prior root/root-ref
and the exact changed node rows.

### Anchor ring

2,000 slots keyed height mod 2,000, values `Option<DigestV1>` = post-block
commitment root. Leaf i = `H_tag("gram/v1/anchor-leaf", i_u16_be || root48)`
when present, else `H_tag("gram/v1/anchor-empty", i_u16_be)`; the root is a
perfect depth-11 tree over 2,048 leaves (2000 slots + 48 empty padding) with
`H_tag("gram/v1/anchor-node", depth_u8 || left || right)`. Genesis slot 0 is
the empty commitment root. Slot `h mod 2000` is overwritten after block h's
effects. A next-block anchor is allowed iff it equals a slot corresponding to
a height in `[h-2000, h-1]` (or genesis..parent before the window fills).
The 2,000-slot ring therefore evicts exactly when the window passes 2,000.

### Immature queue — dynamic 1..=128 outputs per height bucket

A bucket row is `key = bucket:u8` (0..99) and `value = count:u8 (1..=128) ||
count * 48-byte DigestV1`, in output order. Bucket root:
`H_tag("gram/v1/immature-empty", bucket_u8)` when absent;
`H_tag("gram/v1/immature-bucket", bucket_u8 || count_u8 || outputs...)` when
present. The queue root is a perfect depth-7 tree over 128 leaves: buckets
0..99 use their bucket roots; leaves 100..127 are empty-bucket hashes; internal
nodes are `H_tag("gram/v1/immature-node", depth_u8 || left || right)`.
At the start of height h > 100, bucket `h mod 100` (created at h-100) is taken,
all its commitments are appended to the commitment tree in output order, and
the bucket is cleared; the new coinbase then fills that bucket. Undo stores
the entire prior `Option<Vec<DigestV1>>` for the touched bucket, so variable
multi-output activation rollback is exact. Coinbase output count 0/129, zero
values, duplicate commitments, and sums above subsidy+fees are rejected by
`gram_pow::validate_coinbase` / the block validators.

### Exit ledger

`ExitClaim { txid: Hash, height, v0, v1, exit_value,
openings_digest: DigestV1, nf0: DigestV1, nf1: DigestV1 }`; canonical encoding
(241 bytes): `version=1 || txid64 || height8 || v0_8 || v1_8 || exit_value_8 ||
openings_digest48 || nf0_48 || nf1_48`. Table key is txid. Append-only perfect
depth-32 SHA-512 H_tag tree in claim order:
leaf = `H_tag("gram/v1/exit-leaf", claim_bytes)`;
empty = `H_tag("gram/v1/exit-empty", [])`;
node(level) = `H_tag("gram/v1/exit-node", level_u8 || left || right)`.
Frontier/count/root are in meta. Exit outputs are never inserted into the
commitment tree or immature buckets.

### State root (64-byte SHA-512 H_tag)

`H_tag("gram/v1/state-root", g_pool1[48] || pool_id:u8=1 || height:u64 LE ||
commitment_root[48] || nullifier_root[64] || anchor_ring_root[64] ||
immature_queue_root[64] || exit_ledger_root[64] ||
subsidy_issued:u128 LE || coinbase_value:u128 LE || fees_charged:u128 LE ||
fees_reminted:u128 LE || exit_claims:u128 LE || burned:u128 LE ||
pool_version:u8=1)`.

`empty_state_root(g)` computes this for height 0 with the canonical empty
commitment/nullifier/anchor/immature/exit roots and zero counters.

## Coinbase under-mint and supply law

`gram_pow::validate_coinbase` returns the **actual minted sum** and permits
`1 <= actual <= subsidy + block_fees`. Storage accounts:

- `subsidy_issued += subsidy_atoms(height)`;
- `coinbase_value += actual` (credited, not entitlement);
- `fees_charged += fees`, `fees_reminted += fees`;
- `burned += (subsidy + fees - actual)` — in pool_v1 `burned` is the cumulative
  **unclaimed/unminted entitlement**, not an explicit burn transaction;
- `exit_claims += public exit_value`.

Invariants enforced with checked arithmetic at every block boundary:
`fees_reminted == fees_charged`;
`active_and_immature_pool_value = coinbase_value - fees_charged - exit_claims >= 0`;
`total_supply = pool + exit_claims + burned == subsidy_issued`;
`coinbase_value + burned == subsidy_issued + fees_reminted`.
Fees are still fully counted as charged/reminted (public fee accounting); the
unminted remainder is isolated in `burned`. Exact-mint blocks leave `burned`
unchanged; under-mint increases it by exactly entitlement minus actual.

## Proof receipts, real verifier, and no mocks

`connect_block`/`store_block` run `RealProofV1Verifier` for every regular
transaction. `RealProofV1Verifier::verify` is a direct call to the frozen
`gram_circuit_v1::verify_spend_v1` (real Plonky3 verification); there is no
trait object, mock implementation, default feature, or alternate acceptance
path in this crate. `test-utils` only unlocks `ValidationMode::SkipPow`,
`Storage::open_with_mode`, and corruption hooks for tests; production defaults
are strict and `cargo check -p gram-storage --release` has no test-utils.

A verified-proof row is keyed by the composite
`txid(64) || record(66)`, where `record = version2 || kind:u8 ||
SHA-512(statement_bytes || proof_bytes)`. Two valid hiding proofs P1 != P2 for
the same statement/witness (same txid) therefore occupy two distinct rows and
both bind their statement/proof bytes. Reorg recovery requires the exact
record before attaching a persisted target-branch block.

## Atomicity, undo, reorg, poison abort, tie-break

The A2 transaction boundaries are preserved. One immediate `redb` write
transaction per connected block contains: all state-table writes (meta,
commitment leaves/nodes/frontier/index, nullifiers/SMT nodes, anchors,
immature buckets, exit claims), the full row-level before-image undo record
with sealed SHA-512 tag, header/body/work rows and verified-proof records.
Rollback verifies the checksum, applies before-images, then verifies the
restored structured summary; any mismatch aborts the transaction. Undo decode
uses `bounded_count` before every vector allocation, so hostile counts cannot
request large memory.

Reorg journal phases and failpoints are retained: `Disconnecting`, `Connecting`,
`AbortDisconnecting`, `AbortReattaching`; `BeforeJournal`, `AfterJournal`,
`MidDisconnect`, `AfterDisconnect`, `MidConnect`, `BeforeClear`,
`MidAbortDisconnect`, `MidAbortReattach`. While a journal exists
`tip()/state()/rollback_tip()/connect_block()/store_block()` require recovery,
while `journal()`, header/block lookup and reopening remain available.

`begin_reorg` recomputes target cumulative work from the common ancestor using
`block_work`/`add_work` and requires `gram_pow::better_work(target_work,
target_tip, current_work, current_tip)` — strict work, equal work only with a
lexicographically smaller target tip block id. A target failing contextual
validation after partial attachment triggers the durable poison-abort unwind:
it rolls back attached target blocks, restores the original honest tip and
journal, returns an `InvalidBlock` explaining the rejection/restoration, and
keeps all branch bodies by id. Mid-abort crash failpoints resume the unwind
after reopen and still return the poison error.

## Tests

Run on the VM (release, single test thread):

```text
cargo check -j4 -p gram-storage --release
cargo test -j4 -p gram-storage --features test-utils --release -- --test-threads=1
```

Test targets (auto-discovered, all `required-features = ["test-utils"]`):

- `src/trees.rs` unit tests:
  `v1_384_bit_radix_smt_matches_naive_oracle_and_compresses` (0/382/383-bit
  prefix, split above compressed child, 146 keys, N-1 branches, RootRef depth),
  `v1_poseidon_commitment_tree_zero_to_512_matches_independent_oracle`.
- `src/types.rs` unit tests: `block_body_decode_rejects_input_above_max_block_bytes`,
  `undo_decode_rejects_every_hostile_vector_count_before_allocation`.
- `tests/v1_2_core.rs`: genesis/schema v2/pinned identity; dynamic 1..=128
  coinbase under-mint, maturity activation, rollback/replay, path reproduction;
  all six reorg failpoints; corrupt/truncated/checksum-valid-tampered undo;
  pinned-open corruption; under-mint supply exactness; invalid coinbase
  counts/zero/duplicate/overflow rejection.
- `tests/v1_2_extra.rs`: poison abort at target block #1 and #3; MidAbort
  disconnect/reattach failpoints; equal-work smaller-id winner and larger-id
  rejection; h>100 multi-output maturity reorg both ways; 2,101-block anchor
  ring wraparound with rollback-vs-replay and anchor window eviction.
- `tests/v1_2_real_proof.rs`: real Plonky3 STARK E2E (three proofs: Normal P1,
  hiding re-proof P2 for the same txid, and TurnstileExit for the same input
  notes). Uses `storage.commitment_path` → `prove_spend_v1` →
  `RealProofV1Verifier`/`connect_block`; verifies both same-statement proofs,
  composite record rows=2, real exit claim, heavier branch A(105)→B(107)
  journaled reorg with exact state equality, and MAX_REGULAR_TXS 16 accepted
  statically / 17 rejected.

Final evidence is recorded in `phase-v12-final.log` (see repository working
tree; not committed).

## Honest limitations

- Long coinbase-only chains and the non-proof state tests use
  `ValidationMode::SkipPow` (only under the opt-in `test-utils` feature) so
  they do not mine 4,096 Argon2d(8 MiB) tags per block. Every other header,
  target, MTP, work, body and state rule is the production path. Strict
  production open/validation remains PoW-enforcing; no valid real-PoW genesis
  mining was run in this phase (fresh strict genesis mining is expensive and
  is not part of the V1-2 test suite).
- STARK verification is real for the real-proof test and for every
  `connect_block`/`store_block` call; only the test seed `test-utils` mode
  relaxes PoW. The MAX16 static acceptance test intentionally reuses real proof
  bytes without connecting those synthetic statements; it tests the static
  MAX16 policy, not proof soundness for those dummy statements.
- The v1 un-frozen storage formulas (anchor/immature/exit/state-root tags and
  layout, txid domain, proof record) are documented here as the canonical V1-2
  storage choice; the frozen V1-1 spec fixes only the circuit relation,
  statement, commitment tree and proof codec. They are not external
  cross-implementation vectors.
- No node/mempool/wallet/RPC integration is performed; this crate is the
  storage/state core only. `gram-pow` v1-2 is uncommitted and owned by
  v1-pow-builder; this crate only consumes its published API.
- Real proof E2E is deliberately one proof-heavy test (~4 min, ~400 MB peak per
  proof) because Plonky3 prove time in this VM is ~60-80 s per proof.

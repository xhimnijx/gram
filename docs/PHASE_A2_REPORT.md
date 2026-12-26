# Phase A2 — `gram-storage` durable state report

**Branch:** `pow-stage0-spec`. **Status:** implementation and VM verification complete for Antigravity review; stopped before A3. No Cargo clean, r0vm proving or frozen verifier/relation/guest edits.

## Phase A1 carryovers

- `validate_genesis_header` now takes the expected least nonce and rejects a different nonce **before** Argon2d, so a non-minimal valid PoW nonce cannot burn verifier CPU. `validate_genesis_header_with_time` accepts a testnet/devnet timestamp; the old name remains the mainnet-timestamp wrapper. Storage also accepts/checks the canonical genesis block ID.
- `argon2d_profile` checks raw header version (and `g`) before hashing. `mine_genesis_header_with_time`/mainnet wrapper added. The gram-pow tests verify wrong version, wrong `g`, wrong nonce and custom genesis time without performing a costly valid genesis mine.

## `gram-storage` delivered

New pure-Rust `gram-storage` crate on `redb = "=5.0.1"` (Rust 1.97.0 VM), `#![forbid(unsafe_code)]`.

- Versioned `/v1/` canonical tables: `meta`, `headers`, `blocks`, `cumulative_work`, commitment leaves/nodes/frontier/index, nullifiers and compressed SMT nodes, anchors, immature buckets, exit claims, verified proofs, undo and reorg journal.
- **Incremental accumulators:** depth-32 SHA-512 commitment frontier; path-compressed radix binary SMT keyed by full 512-bit nullifiers with `H_tag("gram/v0/nf-leaf", key)` and depth-bound branch hashes; 2,000-slot ring with depth-11 root; 100×2 immature queue with activation at the start of `h_create+100`.
- **Atomic commit:** block/header/body/work, all roots, supply counters, receipts and a full before-image `UndoBlock` are one redb write transaction with immediate durability. Validation failure aborts with no mutation.
- **Undo:** row-level before-images plus prior roots/counters/frontier; exact SHA-512 checksum and structural validation; corruption aborts without applying.
- **Reorgs:** durable `ReorgJournal`, one atomic block step per transaction, cursors updated with each step, disconnected blocks retained, automatic startup recovery before exposing a tip. Six failpoints cover before/after journal, mid-disconnect, common ancestor, mid-connect and before clear.
- **Supply/turnstile:** checked fee/coinbase/exit counters and invariants; exact `gram-pow` kind binding via `ct0`, zero `ct1`, opening digest, commitment recomputation; Normal inserts both commitments, Exit inserts both nullifiers only and records a public claim keyed by txid. Duplicate nullifier/commitment and oversized exit claims rejected atomically.

## Verification

- `cargo test -j 4 -p gram-pow`: **15 passed, 0 failed** after carryovers.
- `cargo test -j 4 -p gram-storage -- --test-threads=1`: **10 passed, 0 failed, 1 ignored**, 49.63 s. Passing tests cover genesis fields/nonce/time/ID and reopen; Normal/Exit effects, SMT/membership/receipts; Turnstile isolation/malformed kinds; 100-block coinbase maturity boundary; independent from-genesis differential model with randomized competing branches and deep journaled reorg (10 base + 28 B + 36 A blocks); all six crash/reopen failpoints; corrupt/truncated undo abort; supply/fee/forged-exit-claim rejection; duplicate effects/proof rejection; compressed SMT root vs naive tree over 80 nullifiers and exact rollback.
- `cargo test -j 4 --workspace`: **125 passed, 0 failed, 1 ignored** (40 result groups; the single ignored test is the expensive real-Argon2d genesis mine).
- `cargo tree -p gram-storage -e normal,build`: 48 lines, includes `redb v5.0.1`; no RISC Zero, libcrux, ML-DSA, verifier, RSA, EC or classical-PK crate.
- No frozen verifier, relation, guest or `PINNED_GUEST_IMAGE_ID` change. Evidence: [A2 workspace tests](../phase4/a2-workspace-tests.log), [storage tree](../phase4/a2-tree.txt), [carryover test log](../phase4/a2-pow-carry.log).

## Disclosed limits for red-team focus

1. Proof verification is a generic `gram_tx::ProofVerifier` boundary. Tests use mock acceptance/witness-aware verifiers; no STARK is run in storage tests. A false STARK can pass a mock, so maturity/nullifier enforcement against real proofs still requires the later node integration gate.
2. Long differential/state-machine tests use `ValidationMode::SkipPow`; strict PoW is the default `Storage::open` mode. A real native/VM-mining test of the valid strict genesis is ignored because ~4,096 Argon2d(8 MiB) tags exceed the VM budget. Wrong-nonce/time/ID strict checks pass.
3. The exact block-body wire framing is a storage-local canonical length-prefixed encoding because the Stage 0 spec does not yet freeze TurnstileExit/regular tx body bytes. Ancestor ring/immature/exit-ledger/state-root preimage choices are documented A2 implementation definitions, not yet frozen by an external vector suite.
4. No node/mempool/RPC integration, wallet rewind, full STARK/fee audit, or live daemon. No native proof. These belong to A3/A4.

Stop for Antigravity Phase A2 adversarial review.

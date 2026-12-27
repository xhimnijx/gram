# Phase V1-3 red-team remediation report

**Branch:** `pool-v1`, base audited commit `3990eb7d8414f791a5391b8bb3ca2771c87a46e7`. **Scope:** `core/gram-wallet/src/{lib,pow}.rs`, `core/gram-wallet/tests/v1_wallet.rs`, `gram-mempool/src/{a3,a3_tests}.rs`. No Cargo manifest/lock change, no frozen crate or guest/verifier changes. Cargo `-j 4`; no clean or r0vm proving.

## Wallet fixes

- **HIGH-3 atomic scanning:** `PowWallet::scan_block` stages a working copy of state, Poseidon1 tree and telemetry. Header/parent validation, rollback, `prepare_block` and `apply_prepared` execute on the working copy; the premature ancestor `revalidate_pending` call was removed, and `revalidate_pending` runs exactly once after the complete competing block is applied. The staged state is persisted first; only then does live `self` swap. Any validation/apply/persist failure leaves in-memory and reopened redb bit-for-bit unchanged.
  - `invalid_competing_block_is_atomic_in_memory_and_on_reopen` verifies invalid competing block rejection, unchanged tip/balances/commitment log/pending/notes/ancestor/prover count and identical reopened disk state.
  - `valid_reorg_across_coinbase_activation_preserves_pending_and_reproves_once` crosses `h=100 -> B101`, preserves the pending spend (no `InputNotActivated`), and proves exactly one fresh reproof.
- **LOW-1 secret hygiene and uniform scanner errors:** `WalletKeys` zeroizes on drop, including `sk` and its ML-KEM key material; secret sk bytes, KEM seed, shared secret, AEAD key/nonce and plaintext buffers use `Zeroizing` in derivation/encryption/decryption paths. All post-decapsulation failures in `scan_normal` (view-tag miss, malformed/zero plaintext, noncanonical rho/rcm, nonzero padding, AEAD failure, commitment mismatch, internal field conversion) collapse to `WalletError::NotMine`; pre-decapsulation ciphertext version failure stays `InvalidCiphertext`. `encrypt_note_v1` and its randomness-taking variant reject value zero with `InvalidNoteValue`.
  - `scan_normal_collapses_post_decapsulation_failures_and_rejects_zero_encryption` covers AEAD-valid forged notes for bad value/rho/rcm/padding/commitment, tag miss/tamper, foreign-wallet bait ciphertext, both zero-value encrypt entry points and explicit zeroize.

## Mempool fixes

- **HIGH-1 immature coinbase commitments:** `ChainStateView for Storage::is_known_commitment` now scans active leaves **and** canonical blocks in the last 100-height immature coinbase window, recomputing every `CoinbaseOutputV1` commitment. Submit rejects collisions with `CommitmentKnown` at zero token cost; `reconcile` and `resurrect_block` use the same prefilter and evict queued/held collisions. Real-`Storage` regression queues a colliding tx, confirms an immature coinbase block, verifies immediate reconcile eviction, and verifies a fresh colliding submit consumes zero tokens.
- **HIGH-2 cooldown/orphan/backward reorg:**
  - no `seen` write/update on failed/unverified attempts; `last_job_height`/proof hash change only on successful `finish_job` or verified cached acceptance; pending-map dedup stays for concurrency. Failed attempts still consume peer+global tokens.
  - removed the `orphan_pool.contains_key => Some(tip_height)` fallback. Fresh valid proof resubmission of an uncached disconnected orphan is allowed and acceptance removes its stale orphan.
  - `clamp_seen_to_tip` is applied in reconcile, resurrection and defensively in cooldown checks; `on_block_disconnect_at(..., tip_height)` gives explicit backward-height clamping while retaining the prior two-argument API. Regression for `120 -> 112` unlocks at `118`, not `126`.
  - regressions: failed P_bad does not block genuine P_valid or reset an accepted tx cooldown; uncached orphan resubmission succeeds and removes stale orphan; backward height unlock boundary.
- **MEDIUM-1 strict fee-rate eviction:** deterministic victim order is exact `u128` fee-rate ascending then txid descending. A candidate is eligible only if the minimal lowest-priority prefix frees both count and byte budgets and its rate is strictly greater than **every** victim; equal-rate churn is rejected. `submit` performs the direct-fit-or-valid-eviction-plan precheck before peer/global tokens or queueing (zero tokens/verifier calls on full rejection). `finish_job` and cached acceptance re-evaluate the plan against current accepted entries, atomically evict the victim set, release nullifier/commitment reservations/bytes and insert the candidate.
  - regressions fill 64 1-atom entries and verify an equal-rate candidate gets zero-token/zero-verifier rejection; higher-rate candidate evicts lowest-rate victim and releases reservations; multi-victim byte-cap eviction stays within `max_accepted_bytes`; equal-rate highest-txid-first deterministic order.

## Independent verification

- `cargo check -j 4 -p gram-wallet -p gram-mempool --release`: success, **zero crate compiler warnings**. The single remaining Cargo line is the pre-existing workspace-profile warning from frozen `gram-zk-verifier/Cargo.toml`.
- `cargo test -j 4 -p gram-wallet --features test-utils --release -- --test-threads=1`: **13 passed, 0 failed, 0 ignored**, 497.14 s. All ten previous tests, including both real-proof E2E tests and the three-proof wallet→mempool→storage lifecycle, still pass; three remediation tests pass.
- `cargo test -j 4 -p gram-mempool --features test-utils --release -- --test-threads=1`: **40 passed, 0 failed, 0 ignored**, 7.07 s. All previous 32 tests plus eight remediation tests pass.
- Dependency audits: `gram-mempool` tree 254 lines and `gram-wallet` tree 296 lines; **zero forbidden** RISC Zero/ML-DSA (`libcrux-ml-dsa`)/RSA/EC/classical-PK matches. Workspace ML-KEM-1024 for note encryption remains.
- Both crates retain `#![forbid(unsafe_code)]`.
- `git diff --name-only 3990eb7...` shows no frozen `gram-circuit-v1`, `gram-pow`, `gram-storage`, verifier, relation, guest, or pinned-ID changes.
- Evidence: [wallet tests](../phase4/v13fix-wallet-tests.log), [mempool tests](../phase4/v13fix-mempool-tests.log), [release check](../phase4/v13fix-check.log), [wallet tree](../phase4/v13fix-tree-wallet.txt), [mempool tree](../phase4/v13fix-tree-mempool.txt).

## Residual notes

- The explicit backward-tip disconnect helper is `on_block_disconnect_at`; the legacy two-argument call still compiles but has no new tip parameter. Normal callers passing a lower canonical tip to reconcile, or triggering cooldown calculation, get clamping.
- Storage adapter checks remain read-only scans over active leaves plus the 100-height immature window, fail-closed, without a new node-maintained index.
- Eviction/replacement releases effect reservations from victims but valid proof receipts remain cached. Conflicting accepted transactions are still rejected, not evicted by fee.
- The Phase V1-3 lifecycle limitations remain as reported: fresh mempool per real branch stage, real proofs for 2-real Normal/reproof/TurnstileExit, dummy/oracle cases use the test-only prover, and v0 CLI/node/net consumers are not migrated.
- No new real-proof tests were added by this remediation; existing real lifecycle tests were rerun and passed.

Stop for Antigravity Phase V1-3 Round 2 sign-off.

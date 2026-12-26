# Phase A3 — reorg-safe `gram-wallet` and bounded `gram-mempool`

**Branch:** `pow-stage0-spec` (from `95eb29f1e9ef1215f45609be6bbd65107722fcdb`). **Status:** Phase A3 implementation delivered and independently tested in the VM; stopped for Antigravity adversarial review. No Cargo clean, r0vm proving or node/RPC wiring. No `gram-pow` or `gram-storage` changes. `gram-zk-verifier/`, `relation/`, `methods/guest/`, and `PINNED_GUEST_IMAGE_ID` remain untouched.

## Wallet

Added `gram_wallet::pow` and exported `PowWallet`/`TxProver`/`TxProveRequest`/`PendingOutgoing`/`WalletEvent` and re-exports. Existing Phase-3 note primitives/tests are preserved.

- Keys and note handling use `g_pool0 = H_tag("gram/v0/pool-context",[g,0x00])`.
- Persists per-height `block_id`, `parent_id`, `block_work`, cumulative work, commitment log, note creations from shielded outputs and public `CoinbaseV1`, nullifier spends, coinbase activation events at `h_create+100`, exits and pending reservations. State snapshots use redb immediate durability.
- Reorg handling walks back to the common ancestor, removes orphan-created notes and activations, restores notes spent only on the orphan branch, clears orphan reservations, and rebuilds the exact depth-32 witnesses from the authenticated commitment log so `gram_note::path_root` matches storage.
- Confirmations are `tip_height - block_height + 1` only on the canonical ancestor chain (zero otherwise). Default Normal threshold is 6 and is configurable. Coinbase activates at `h_create+100`, is first protocol-spendable at `h_create+101`, and is wallet-spendable only from `h_create+105` (six confirmations on activation, or the higher normal threshold).
- Pending outgoing records store anchor root/height, two spent note IDs/nullifiers/values, txid, fee, valid-until and reproof/replacement lineage. On a conflicting canonical nullifier the pending tx is dropped and remaining reservations released with an explicit event. If inputs remain unspent but the anchor is orphaned/outside the 2,000-root window, fresh witnesses are built against the current canonical root and the pluggable `TxProver` is invoked; the stale proof is never offered for broadcast and a failed proving attempt becomes `NeedsReproof`.
- `TurnstileExit` construction uses exact magic/digest prefix and zero `outputs[1].ct`, validates via `gram-pow`, and records tracked exit claims.

Evidence: `cargo test -j 4 -p gram-wallet` independently passed: **9 existing library tests + 10 Phase A3 integration tests = 19 passed, 0 failed**. The integration suite covers confirmation thresholds, maturity at `h_create+105`, orphan-note/spend restoration, double-spent pending cancellation, orphaned-anchor reproof, anchor-window wraparound, TurnstileExit, durable reopen and a randomized multi-branch storage oracle with maturity/deep reorgs. See [wallet log](../phase4/a3-verify-wallet.log).

## Mempool

Added `gram_mempool::a3` (exported as `PowMempool` and related types) while keeping the legacy BFT API intact for existing workspace crates.

- Exact proof receipt key is `(txid, SHA-512(statement), SHA-512(proof))`, bounded to 8,192 entries with deterministic recency LRU. A receipt is valid only for those exact bytes and cached admission does not call `ProofVerifier`.
- Block disconnect moves non-coinbase txs to a bounded 512-entry orphan pool (not the verification queue). Resurrection against the new canonical view drops canonical-spent nullifiers, known/canonical/accepted commitment collisions, confirmed txids, expired txs and anchors outside the parent 2,000-root window. Eligible txs are ordered by fee-rate descending then txid ascending, max **32 per disconnected block**, and cached receipts re-enter with zero verifier calls. Orphaned-anchor txs are dropped for owner re-proof.
- Injected deterministic `Clock`/`ManualClock`; per-peer limit 8 queued+in-flight, burst 8 and 1 token/10 s; global burst/refill 32/10 s. Already-seen txid re-proof costs one global token, is allowed once per 6 canonical blocks, and allows one outstanding job; replacement atomically removes the prior proof/receipt.
- Static `Normal`/`TurnstileExit` validation, fee range, intra-tx and mempool-wide nullifier/commitment conflicts are checked before token charge. `template`/`select_for_block_with_limits` choose up to 8 conflict-free txs within `MAX_BLOCK_BYTES`, fee-rate descending then txid ascending.
- `#![forbid(unsafe_code)]` retained. `cargo tree -p gram-mempool -e normal,build`: **51 lines**, zero RISC Zero/libcrux/ML-DSA/RSA/EC/classical-PK matches.

Evidence: `cargo test -j 4 -p gram-mempool` independently passed **28 tests, 0 failed** (13 new Phase A3 tests and 15 legacy tests). Coverage includes 25 back-and-forth shallow reorgs with cached proof resurrection at zero additional verifier calls, caps 32/512/8192, exact receipt tuple, deterministic LRU, token-bucket/reproof cooldown/outstanding-job rules, invalid static shapes not consuming tokens, and template selection. See [mempool log](../phase4/a3-verify-mempool.log) and [dependency tree](../phase4/a3-verify-mempool-tree.txt).

## Combined verification

- `cargo test -j 4 --workspace`: **161 passed, 0 failed, 0 ignored** (41 result groups). See [workspace log](../phase4/a3-verify-workspace.log).
- `cargo test -j 4 -p gram-storage --features test-utils -- --test-threads=1`: **23 passed, 0 failed, 1 ignored** (the existing costly real-Argon2d genesis mine). See [storage log](../phase4/a3-verify-storage-feature.log).
- No `gram-pow`/`gram-storage` source changed. `gram-storage` default feature set remains strict (no `test-utils`).

## Disclosed limits

- Wallet proof/tx construction uses a native witness-relation `TxProver` fixture and wallet consumes storage-accepted blocks; it does not run r0vm/STARK or independently verify PoW/proofs. Spend construction requires exactly two owned, spendable, unreserved notes; there is no automatic coin selection/dummy padding. The durable redb snapshot rewrites state per mutation (correct, not optimized for long chains). If an orphaned anchor height is replaced by a block with the same commitment root, a fresh proof request has an identical statement and a deterministic prover may legitimately return identical proof bytes/txid; the wallet still rebuilds witnesses and calls the prover.
- Mempool has no `gram-storage` dependency; caller supplies a `ChainView` (including the parent root window and confirmed-txid lookup) from one committed canonical snapshot. `MempoolTx` carries tx kind/exit openings from storage records; no raw-byte A3 submit API yet. A3 accepted pool rejects at capacity rather than evicting lower-fee accepted txs (legacy eviction API unchanged). Tokens are consumed at proof-job admission (`submit`), not at dequeue.
- No node/mempool/wallet integration, P2P/IBD/RPC, light-wallet feed or native proof. Real proof verification remains later node integration and native-host gate work.

Stop for Antigravity Phase A3 adversarial review.

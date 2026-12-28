# Phase V1-5 red-team remediation report

**Branch:** `pool-v1`; **base:** `8b0f7ab4d57a57ebf810c63a1cee4ccbe7218173`. Scope: `gram-storage`, `gram-net`, `gram-rpc`, the new `gram-node-v1` crate, root workspace metadata, and invariant/hash scripts. Legacy `gram-node`'s temporary V1 files/Cargo additions were removed and its frozen `src/lib.rs` is unchanged. Frozen circuit/pow/verifier/relation/guest/wallet remain untouched.

## High-severity fixes

- **HIGH-1/HIGH-4 (`gram-net`):** full headers-first runtime support: `note_local_header`, startup canonical-header hydration, ingest of validated headers from compact/full block paths, walking missing blocks along the best/heavier path, and per-peer bounded `NotFound` memory with Archive preference and immediate failover. NodeV1 maps unknown-parent blocks to orphan/queued rather than penalties.
- **HIGH-2/HIGH-3 (`gram-net`):** accepted sockets are normalized to blocking mode before handshake timeouts; decoded hello/reply network IDs must equal local `cfg.network` before any KEM/KDF work, returning `NetworkMismatch`.
- **HIGH-7 (`gram-net`):** header cap lowered to 250,000 with deterministic dead-fork leaf eviction. Genesis and every ancestor of `best_tip` are protected; only strictly higher-work incoming headers can replace the lowest-work zero-child fork leaf. A max-64 fork-flood regression admits an honest higher-work chain.
- **HIGH-1 (`gram-node-v1`):** NodeV1 handles canonical extension, known-parent side branches and strictly heavier fork reorgs (`store_block`, `begin_reorg`/`resume_reorg`), mempool disconnect/orphan/resurrection/reconcile, and unknown-parent orphans. Honest fork peers are not banned. Startup hydrates P2P canonical headers.
- **HIGH-5 (`gram-rpc`):** HTTP rejects non-allowlisted `Host`, every `Origin`, and unlisted `Referer` with 403. Loopback allows only localhost, 127.0.0.1 and [::1] with matching optional port; explicit non-loopback allows only its bind IP or configured hosts. Regression covers evil Host/Origin/Referer and valid loopback hosts.
- **HIGH-6 (`gram-rpc`):** each Stratum job tracks submitted nonces; replay returns duplicate error without incrementing accepted shares. Bearer-token mode gates every method except `mining.authorize`, including subscribe, payout and submit paths.
- **HIGH-8:** extracted standalone workspace crate `gram-node-v1/` with its library, binary and tests, pure V1 normal dependencies, `#![forbid(unsafe_code)]`, and no legacy verifier/consensus/crypto-dsa closure. Legacy `gram-node/src/lib.rs` unchanged; old temporary files/Cargo additions removed. Invariant gate adds gram-node-v1 to the full forbidden-crate and unsafe checks.

## Medium/low fixes

- **MEDIUM-1:** Dandelion++ has a 250–500 ms background poll plus manual `poll_dandelion`; `StemTx` is a distinct wire message from fluff/solicited `Tx`; solicited GetTx replies never re-enter stem; expired embargoes/evictions flush; fluff Inv/GetTx/Tx does not re-stem.
- **MEDIUM-2:** encrypted wire length prefix allows plaintext cap + 16-byte tag, decrypted plaintext remains capped, exact max-plaintext test passes.
- **MEDIUM-3:** inbound eviction chooses worst score and newest arrival (`max_by_key((score, connected_ms))`), protecting honest peers. 1 honest + 7 misbehaving regression passes.
- **MEDIUM-4:** `inflight_txs` capped at 256 global / 32 per peer, GetTx per Inv bounded, entries older than 30 s reaped during poll/flood tests.
- **MEDIUM-5:** malformed/strict-failed compact blocks and invalid/unsolicited BlockTxn accrue InvalidCompactBlock penalties; benign collision/missing-mempool paths do not. Repeat offenders ban.
- **MEDIUM-6 + note (`gram-storage`):** `rollback_to` now opens one read transaction and verifies target existence/pruned floor and canonical ancestry before any rollback mutation; side-branch/missing target return errors with tip/state/redb bytes unchanged. O(1) index read APIs begin with `ensure_no_journal`. Regression covers side branch, missing target and fail-closed journal queries.
- **MEDIUM-7 (`gram-rpc`):** body is read once into the final buffer with no redundant full copy; before reading beyond 64 KiB, the first <=8 KiB is inspected for submitblock (16 MiB) or sendrawtransaction (1 MiB); other/unrecognized methods reject 413 immediately. NodeV1 drops storage+mempool locks while real proof verification runs under a 4-permit gate, then reacquires for finish/Dandelion.
- **MEDIUM-7 note:** `proofs_present = !storage.is_pruned(height)`.
- **LOW-1 (`gram-rpc`):** header end is checked against `max_header_bytes` immediately and reads cannot allocate beyond cap+4, returning 431 for a 19 KiB header with a 16 KiB limit.

## New real proof and reorg verification

`gram-node-v1/tests/e2e_real_proof.rs` now runs upstream and passed in release:

- three live loopback nodes configured Archive, Proofs{2000}, Consensus{2000}, over real ephemeral ML-KEM-1024 + AES-256-GCM P2P;
- real hiding Plonky3 `ProofV1` created via wallet, submitted once through `sendrawtransaction`, Dandelion path, verified by `RealMempoolVerifierV1` on all three;
- concurrent `getblockchaininfo` latency assertion while real proof verification runs without storage/mempool locks;
- getblocktemplate/submitblock with a real coinbase, compact relay, identical height/tip/supply on all nodes;
- private heavier two-block fork reorg across all three with zero peer bans and disconnected transaction resurrected into all mempools;
- fresh 25-word wallet restore using only Proofs-node `getstrippedblockrange` (proof-free wire bodies); Consensus returns ERR_PRUNED.

## Verification evidence

- `./scripts/check_invariants.sh`: exit 0; 47 frozen hashes (updated storage, wallet locked), unsafe gate on 8 active V1 crates, default/all-features full forbidden gate including gram-node-v1.
- `gram-net --release`: 32 library + 3 integration passed.
- `gram-rpc --release`: 2 unit + 16 HTTP + 9 Stratum = 27 passed.
- `gram-node-v1 --test v1_node --release`: 7 passed.
- `gram-node-v1 --test e2e_real_proof --release`: 1 passed, 105.41 s (also 111.54 s before final latency assertion).
- `gram-storage --features test-utils --release`: library 4 + V1 core 6 passed; new rollback/query-journal regression passed; pruning floor/archive regression passed. Full 2,052-block mode tests were not rerun after this surgical guard change (their V1-5 baseline was 4/4 passed in 454 s).
- `cargo check --release` scoped crates: zero warnings from the touched crates; only the pre-existing workspace-profile notice from frozen gram-zk-verifier.
- Previously verified mempool 41 feature tests remain green; no a3_tests warning was present in this baseline, so no mempool edit was needed.

## Honest limitations

- The live E2E setup mines at `SkipPow` for speed (STARK proving/verification is real). Its Proofs/Consensus nodes are configured at keep_blocks=2000 and chain height is below the floor, so the E2E does not actually prune a proof-bearing historical block. Real-proof pruning past height 2,110 was verified separately by Antigravity; the new E2E verifies proof-free RPC restore path but not an excavated Proofs body.
- The live topology is an Archive hub star; Dandelion takes its documented zero-outbound immediate-fluff path rather than multi-hop stem relay. Multi-hop/StemTx, embargo and bounds are covered by net unit/integration tests.
- Mempool exposes no accepted-fee iterator; `getmempoolinfo` aggregate fees remain 0 and NodeV1 known-txid cache is bounded/approximate. Header-only IBD is not persisted through storage; canonical headers hydrate at startup. `gram-node-v1` binary is a bootstrap entry, with NodeV1 primarily embeddable via API/tests.

Stop for Antigravity Phase V1-5 Round 2 sign-off.

## Round 2 addendum — six surgical findings

Base `8246ee191d859248b2af690907968365683e9612`. Only `gram-net/src/{chain,node}.rs`, `gram-rpc/src/{http,jsonrpc,stratum}.rs` plus RPC tests/README, `gram-node-v1/src/lib.rs` plus its `v1_node` test, and `gram-storage/tests/v1_5_pruning.rs` changed. `scripts/frozen_hashes.sha256` and all 47 frozen entries remain untouched.

- **R2-HIGH-1:** `HeaderChain::insert_headers_with_pow` validates the entire batch into pending first, protects the correct ancestor sets for winning versus losing batches, simulates lowest-work zero-child leaf eviction using pending child counts, and applies evictions/insertion/best update atomically. Regressions cover max-7 competing three-block heavier fork and max-3 equal-work tie-break eviction.
- **R2-HIGH-2:** block requests now scan best-path ancestors forward from low to high and skip only in-flight or stored blocks, so lower missing ancestors are requested even if a higher orphan tip is stored. NodeV1 maintains a bounded 256-entry orphan-child index and cascades stored descendants when their parent chain connects, reorging/reconciling mempool when the best fully connected descendant has strictly more work. New NodeV1 regression delivers B3 first then B1/B2 and converges to B3 at height 3; net tests verify the forward missing-ancestor request behavior. The exact live wire-level Headers/B1+B2 fetch sequence is not separately asserted in the NodeV1 test, which uses RPC submit paths for B1/B2.
- **R2-MEDIUM-1:** HTTP body sniffing is now a depth-aware streaming JSON lexer with escape and nesting tracking. Only depth-1 method keys select caps, unknown top-level keys reject immediately, arbitrary leading JSON whitespace before `{` is supported, pre-method bodies cap at 1 MiB without reserving declared length beyond 64 KiB, and a 32 MiB global RAII large-body budget returns 503 when exhausted. Tests cover nested fake method/pad bypass, top-level method ambiguity, 70 KiB params-before-method sendrawtransaction, 10 KiB leading-space submitblock, and concurrent budget exhaustion.
- **R2-MEDIUM-2:** Stratum jobs now separate immutable `Arc` template from accepted and in-flight nonce sets. Submission briefly reserves in-flight under the lock, clones only the template Arc, performs Argon2d/meets_target outside the lock, then always removes in-flight and records accepted/increments only on valid work. Invalid low-difficulty nonces never pollute the accepted table. Tests prove repeated invalid nonce returns LowDifficulty both times, 100 invalid nonces leave room for a valid share, and valid replay returns Duplicate with accepted count 1.
- **R2-MEDIUM-3:** `Message::Block` errors from host acceptance always penalize InvalidBlock regardless of parent knowledge; only valid `Queued` unknown-parent blocks request headers and remain unpenalized. Regression covers both paths.
- **R2-LOW-1:** early HTTP errors flush, half-close the write direction, briefly time out and drain up to 64 KiB before close. The pruning rollback test closes Storage before raw `fs::read`, normalizes closed snapshots through the same one-open cycle, compares bytes, then reopens. Targeted test passes.

**Round 2 verification:** `./scripts/check_invariants.sh` exit 0; scoped release check exit 0 with only the pre-existing workspace-profile notice. Release suites: `gram-net` 35 unit + 3 integration passed; `gram-rpc` 2 unit + 19 HTTP + 11 Stratum = 32 passed; `gram-node-v1 --test v1_node` 8 passed; `gram-node-v1 --test e2e_real_proof` 1 passed in 101.39 s (agent run; independently rerun by lead). Targeted storage rollback test passed in 2.04 s. All previous Round 1 limits remain: E2E uses SkipPow setup, nodes are below the pruning floor, Archive-hub star takes zero-outbound Dandelion flush, and no multi-hop live stem E2E is claimed.

Stop for Antigravity Phase V1-5 Round 3 sign-off.

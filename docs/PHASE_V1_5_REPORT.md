# Phase V1-5 implementation report — partial delivery for audit

**Branch:** `pool-v1`; **base:** `97c501a028b96c55d35d83bf316b21812644c0c7`. This is a substantial but **incomplete** V1-5 delivery. It is committed for review, not represented as passing all requested gates. No frozen circuit/pow/verifier/relation/guest/wallet/`gram-node/src/lib.rs` source was modified.

## Delivered

- **`gram-mempool`:** stores `accepted_height` on accepted records and protects live accepted `seen` entries from `trim_seen`; re-proof after `max_seen+1` acceptances has a regression. Removed the test-only unused import. `ChainStateView for Storage` uses O(1) index queries.
- **`gram-storage`:** additive `PruneMode::{Archive(default), Proofs{keep_blocks}, Consensus{keep_blocks}}`, floor 2000, durable mode/pruned-floor metadata, mode mismatch rejection, automatic canonical pruning, `is_pruned`/`load_stripped_block`/`load_full_block`, explicit `PrunedHistory` rollback guard before mutation. O(1) active-commitment, ref-counted immature-coinbase and canonical-txid indexes are maintained with undo on connect/rollback; parity and pruning regressions were added.
- **`gram-net`:** rewritten pure-std PQ transport and sync layer: ephemeral mutual ML-KEM-1024 `GRAMNET1` handshake with transcript-bound directional SHA-512 keys/nonces, AES-256-GCM counter frames/AAD/overflow refusal, bounded frame allocation, headers-first validation/ASERT/PoW, compact-block SipHash reconstruction and collision/malformed fallback, peer scoring/bans/diversity/address cache, SOCKS5h remote-DNS and fail-closed behavior, Dandelion++ epochs/embargo/bounded table, and a blocking loopback `P2pNode`.
- **`gram-rpc`:** new pure-std HTTP/1.1 JSON-RPC server/client, loopback defaults and non-loopback bearer-token opt-in, bounded bodies/headers/connections/timeouts, strict JSON handling, chain/mempool/privacy-sync/template/submit methods, Stratum JSON-lines server with stale/invalid-share rejection. `gram-node/src/v1_node.rs` implements `NodeV1`, `RpcBackend` and a `gram-net` `NetHost`; new auto-discovered `gram-node-v1` binary and tests compile it without editing frozen `gram-node/src/lib.rs`.
- `scripts/frozen_hashes.sha256` now locks the updated storage/mempool and all tracked wallet files at current status (47 entries). `scripts/check_invariants.sh` covers net/rpc unsafe and dependency gates; gram-node is separately gated for TLS crates because its frozen legacy closure still includes RISC Zero/libcrux-ml-dsa.

## Verified locally (release, independent lead run where noted)

- `cargo check -j 4 -p gram-storage -p gram-mempool -p gram-net -p gram-rpc -p gram-node --release`: success; only the pre-existing workspace-profile warning (zero crate warnings in this run).
- `gram-net`: 26 library + 3 integration tests passed; includes collision/malformed fallback and two-node encrypted loopback.
- `gram-mempool --features test-utils`: 41 passed, 0 failed.
- `gram-rpc`: 2 unit + 13 HTTP + 8 Stratum = 23 passed.
- `gram-node --test v1_node`: 6 passed, including real-ML-KEM loopback compact relay of coinbase-only blocks.
- `gram-storage --features test-utils --lib --test v1_2_core`: 4 + 6 passed. `v1_5_pruning`: 4 passed (454.39 s), including 2,052-block Proofs/Consensus runs.
- `./scripts/check_invariants.sh`: exit 0 after manifest update and gates above.

## Missing or not verified — must be addressed before sign-off

1. **No 3-node live real-Plonky3 loopback E2E.** Node tests use `SkipPow`/coinbase-only blocks and do not route a newly proved `ProofV1` through Dandelion++ and compact relay across Archive/Proofs/Consensus nodes. The underlying real verifier paths exist, but this mandatory gate is absent.
2. **`gram-storage` full post-V1-5 suite not finished:** `v1_2_extra` and `v1_2_real_proof` were not rerun to green after index/pruning changes. The real-proof target compiled and was started, but exceeded the command timeout under VM load; this is unverified, not a pass. Proofs-mode pruning E2E with a real proof-bearing tx is also untested.
3. **Forbidden-crate gate exception:** `gram-node`'s legacy frozen dependency closure pulls `risc0*` and `libcrux-ml-dsa` through old verifier/consensus dependencies. The new net/rpc crates and other active crates pass, and gram-node is separately checked for openssl/ring/rustls, but the requested all-forbidden gate across every active crate (including gram-node) is not met without restructuring node packaging/legacy deps.
4. No RPC/browser/TLS/WebSocket or persisted header-only IBD; full block durability works. NodeV1 sendrawtransaction verifies synchronously. Mempool fee aggregates and known-txid cache are approximate.
5. No external audit or final performance claim. Existing frozen/wallet prior limitations remain.

No commit is represented as Phase V1-5 completion; stop for Antigravity audit of this partial state.

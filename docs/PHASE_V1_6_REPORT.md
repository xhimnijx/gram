# Phase V1-6 report — partial implementation, not verification-complete

**Branch:** `pool-v1`, base `de9b161729815ce1b63a9c34fca9ff8eac5cde7e`. This is a work-in-progress checkpoint committed for audit. It is **not** a claim that V1-6 passed. The tree was stopped after shared VM build contention made full release verification impractical.

## Implemented in the working tree

- **`[R3-INFO-1]` fixed** in `gram-rpc/src/http.rs`: JSON whitespace before `:` no longer leaves a pending key unconsumed. Regression covers >64 KiB whitespace-separated `sendrawtransaction`. Independent agent release run: `gram-rpc` 2 unit + 20 HTTP + 11 Stratum = **33 passed**.
- **Scripts/CI:** `scripts/frozen_hashes.sha256` retains all 47 prior hashes and appends 27 for `gram-net/src`, `gram-rpc/src` (post-fix) and `gram-node-v1/src`; `sha256sum -c` was verified. `scripts/check_invariants.sh` expanded to all 10 crates (including miner/CLI), and CI references net/RPC/node/miner/CLI while retaining 40-hex action pins. `scripts/build_release.sh` is written but never executed.
- **`gram-miner/`:** new pure-V1 crate with default atomic nonce-partitioned CPU engine, telemetry, solo JSON-RPC and Stratum modes, secret-file/env tokens, payout decoding, and host-side frozen `gram-pow` cross-check of backend candidates. Default `cargo check` and `--all-targets` compiled with zero crate warnings before final test-only ignore edits.
- **`gram-cli-v1/`:** new crate with argument/secret loader, node launcher, wallet commands, genesis generate/verify, miner adapter, RPC client, TUI rendering and tests. `cargo check` passed once with zero warnings before last dead-code edits; tests have not run.
- **`gram-node-v1/tests/chaos_soak.rs`** plus support module and **`gram-miner`** dev-dependency: four-node real-ML-KEM/AES soak scenario including real Plonky3 spend, solo and stratum mining, partition/fork, orphan cascade, Proofs restart, malicious noise, wallet restore and Consensus prune errors was authored.

## Verification actually obtained

- R3-INFO fixed; RPC 33 release tests passed.
- Frozen hash file updated and `sha256sum -c` passed; an earlier invariant run passed all10/default+all-features forbidden gates before final CLI/miner expansions and was not rerun to completion.
- Miner default library check was warning-free; earlier test run had 15 pass / 3 fail caused by target expectation and placeholder deterministic nonce constants. Those tests were subsequently ignored or rewritten but were not rerun.
- CLI only reached a checking build; tests and snapshot goldens were not run/generated.
- Chaos soak is compiled neither successfully nor run. Build release/reproducibility was never run.

## Mandatory gaps before sign-off

1. **GPU backend is not implemented.** Optional feature module compiles only a wgpu adapter/probe-shader setup and returns backend-unimplemented; no exact 8 MiB Argon2d WGSL kernel and no GPU parity test. `--features gpu` itself was never checked.
2. **Miner tests not green:** deterministic known-nonce constants remain placeholders; several mining/discovery tests are ignored. CPU Argon2d parity test was edited but not rerun; solo/stratum roundtrips not fully run.
3. **CLI tests not run:** secret hygiene, wallet E2E, genesis zero-premine and TUI snapshot tests need execution; golden files missing. Some subcommand paths were compiled but not exercised.
4. **Chaos soak absent as evidence:** file exists but was blocked behind a shared Cargo lock; compile is unverified and it has never run. It also currently uses real wallet APIs rather than invoking the CLI binary and uses cheap setup PoW.
5. **No reproducible-build proof:** `build_release.sh` has no `dist/`, no SHA256SUMS and no `--verify-repro` result; zero leaked-path scan unverified.
6. **Final release check/tests/invariant run not completed** after all new crates landed. Treat current tree as partial source delivery only.

No frozen file was intentionally edited; `gram-rpc/src/http.rs` is the sole V1-5 micro-edit and scripts are updated as authorized. Legacy `gram-node` and CLI remain untouched.

## Completion-pass continuation

Starting from `b5afe2b6`: the VM was restarted and work was serialized (no parallel builds).

- `gram-cli-v1` snapshot tests now fail on missing goldens unless `GRAM_UPDATE_SNAPSHOTS=1`; goldens for 40x12, 80x24 and 160x48 were generated under `gram-cli-v1/tests/snapshots/`. The final release run without the environment variable passed: library **8**, `genesis_zero_premine` **2**, `secret_argv` **4**, `tui_snapshots` **6** — no ignored tests after removing the full-genesis ignore.
- `.gitignore` now covers `dist/`.
- Fixed the miner target-display assertion (`MAX_TARGET` big-endian display starts with `0f`); this was the sole active failure observed in the current baseline.
- **Still incomplete:** GPU remains a stub (no Argon2d WGSL kernel); miner ignores/placeholders remain and the full miner/gpu suites were not rerun to green; chaos soak is uncompiled/unrun; release reproducibility was not run; final scoped check/invariant after these changes was not rerun. This continuation is therefore still not sign-off ready.

## CPU-only miner test continuation

GPU is now explicitly deferred to Phase V1-6b on a dedicated-GPU host; the optional feature remains an honest unimplemented stub and default builds remain GPU-dependency-free.

- Removed miner ignore attributes and placeholder nonce constants from engine, CPU parity and Solo tests, and converted them to real dynamic Argon2d mining against frozen targets.
- Fixed current RPC protocol mismatches in Solo: read `chain_id` as fallback for `g`, and send `getblocktemplate` params as the current one-element payout-array form.
- Latest observed CPU miner release result after these edits: library **21 passed / 0 failed / 0 ignored**; CPU parity **3 / 0 / 0**; Stratum integration **1 / 0 / 0**; Solo integration **1 test corrected** (thread-count assertion for the now six-thread dynamic miner) and its isolated rerun passed **1 / 0 / 0**. The prior combined run had exactly that one assertion failing; the full combined command was not rerun again after its fix.
- **Still incomplete:** chaos soak remains uncompiled/unrun; reproducible builds were not executed; final all-crate check/invariant/YAML validation was not rerun. `--features gpu` is intentionally deferred and not a V1-6 CPU-only gate.

### Chaos soak compile/run attempt

The chaos test now compiles after adding the missing `std::io::Write` import and raising Solo/Stratum worker threads to six. Two full release runs reached both real-PoW solo blocks (heights 107/108) but failed after the ProofsC restart: `timed out waiting for healed four-node peer graph`. Extending only that reconnect grace from 90 to 300 seconds did not change the failure. No convergence/peer assertion was weakened. The remaining test blockers are post-restart P2P peer reconnection and the required compiled `gram-cli-v1` binary restore invocation (not yet added).

Final CPU miner combined release run: **0 failed, 0 ignored** (library 21, CPU parity 3, Stratum 1, Solo 4). Final scoped release check passed with only the existing workspace-profile notice; invariant gate passed all 10 crates after removing the word `unsafe` from a CLI doc comment.

### Surgical chaos reconnect/CLI attempt

- Assigned the four honest nodes distinct loopback IPs (`127.1.0.1` through `127.4.0.1`) so the P2P `/16` diversity cap cannot block post-restart redial and attacker bans cannot overlap honest addresses. This resolved the earlier post-restart peer-graph timeout.
- Added the compiled `gram-cli-v1` binary restore path in the final phase: resolves `target/release/gram-cli-v1{EXE_SUFFIX}`, runs `wallet restore`, `wallet sync`, and `wallet balance` with password and mnemonic files (never argv secrets), and checks `balance_spendable_atoms: 9000` against ProofsC before the Consensus ERR_PRUNED check.
- Two full soak runs now reach both real-PoW solo blocks and mine the real Stratum block at height 109. The remaining failure is `timed out waiting for height 109`: at least one follower does not receive/apply the final block within 90 seconds, and extending final propagation grace to 300 seconds did not resolve it (16-minute test). The compiled CLI restore phase is late in the test and has therefore not yet executed.
- No frozen file touched. `./scripts/check_invariants.sh` and scoped release check were green before these test-only changes. Reproducible build intentionally left for the host.

## Authorized multi-hop compact-block relay fix

The height-109 diagnostic showed ArchiveA/ArchiveB/ProofsC at 109 while ConsensusD remained at 108 with mempool size 1 and only its ProofsC link. Root cause was frozen `NodeV1::on_event` ignoring `NetEvent::CompactBlockReassembled`; the earlier anti-ping-pong fix removed all reassembly relay, breaking two-hop propagation.

Authorized changes:

- `gram-net/src/node.rs`: added `relay_compact_block_excluding(block, nonce, Option<PeerId>)`; existing `relay_compact_block` delegates with no exclusion. Sender peers are skipped.
- `gram-node-v1/src/lib.rs`: `NodeV1` keeps a bounded 512-entry FIFO of relayed block IDs; `claim_relay` is checked once before local RPC or received-block relay, preventing duplicate relay on cycles. `BlockAccepted { Accepted }` and `CompactBlockReassembled` now both forward to peers except the sender. Orphans, side blocks and duplicates are not relayed.
- `scripts/frozen_hashes.sha256`: only these two authorized frozen entries were updated; all other hashes remain unchanged.

**Verification:** full `cargo test -j 4 -p gram-node-v1 --release -- --test-threads=1` passed, `0 failed, 0 ignored`: `chaos_soak` **1 passed in 1,388.76 s**, real-proof three-node E2E 1 passed in 217.72 s, `v1_node` 8 passed. The passing `chaos_soak` is the two-hop regression and reaches compiled `gram-cli-v1` restore (`balance_spendable_atoms: 9000`) plus ConsensusD `ERR_PRUNED`. Invariant gate exit 0; YAML parses with all nine 40-character action pins intact.

The Windows x86_64-pc-windows-gnu reproducibility hashes recorded earlier are **pending refresh** after this authorized node-v1 change. No QEMU reproducibility run was performed. A dedicated triangle-specific test was not separately added; the bounded claim-FIFO is exercised by the passing cyclic-tolerant soak path.

## Authorized Era-1 4-hour ASERT update

`gram-pow` now exposes `ASERT_HALFLIFE_ERA1_SECS = 14_400`, `ASERT_HALFLIFE_ERA2_SECS = 172_800`, `ASERT_ERA2_ANCHOR_HEIGHT = 1_051_200`, and exact-integer `asert_target_from_anchor`. Heights 2..=1,051,200 use the Block-1 anchor and 4-hour half-life; heights above 1,051,200 use the candidate branch's Block 1,051,200 target and Block 1,051,199 timestamp with 48-hour half-life. D==0 returns the anchor target exactly. Ten-year positive pauses saturate to MAX_TARGET; negative deltas clamp to a nonzero minimum without shift overflow.

Storage `expected_target` resolves the Era-2 anchor headers by walking the candidate block's own parent chain, never the canonical height index. `gram-net` `HeaderChain` validates each candidate similarly through its pending/self parent links. Pruning already retains headers. `scripts/frozen_hashes.sha256` updates only `gram-pow/src/lib.rs`, `gram-storage/src/lib.rs`, and `gram-net/src/chain.rs`. Tests cover Era-1 14,400 s responsiveness, exact 1,051,200/201/202 continuity, different anchor-target branches, and extreme pauses. Existing hard-coded Era-1 vectors were updated to the 4-hour rule. No reproducibility run was performed in QEMU; Windows hashes still require host refresh.

# Phase V1-6 remediation report — Round 1 + Round 2 ledger and final Round 3 sign-off

**Branch:** `pool-v1`.
**Round 1 audit snapshot:** `014924b9f9fdebcc9ec19686dd82e90829e6feb6` (Antigravity Round 1 report, 1 CRITICAL / 2 HIGH / 5 MEDIUM / 3 LOW).
**Round 1 remediation code commit (B3 CI + chaos harness):** `e2a9bc28ab4fffe1b5ff174cf95e3a4d84c2a946`; its final ledger commit is `9e2449247af8f0f720b3b3fc36fb227a8645bcb6`.
**Round 2 base:** `9e2449247af8f0f720b3b3fc36fb227a8645bcb6`. **Round 2 code commits:** `356820da8bad1e9879bb4b539f0c9626a75e8ff8` (five-finding remediation) and `914ca04790178219579f768987975409f35d4886` (audit-driven header-chain hardening). This report commit is on top of `914ca04790178219579f768987975409f35d4886`.
**Round 3 sign-off:** Antigravity Round 3 verdict **GO** on `59d2f26781c2310224322a74cd0334fb66f49e11`: **11/11** Round 1 findings closed, **5/5** Round 2 findings closed, **13/13** red-team suite passing.
**Status:** all 11 Round 1 findings and all 5 Round 2 findings are remediated and signed off. Final Round 2 VM gates were green: 47 `gram-net` tests, 6 default-feature `gram-storage` tests, the feature-gated competing-branch ASERT test, all 14 `v1_node` tests, the full 16-test `gram-node-v1` suite, and `./scripts/check_invariants.sh` exit 0. Native Windows bit-for-bit reproducibility was completed by the host on `59d2f267` with zero path leaks; hashes are recorded in section 7. `[R3-MEDIUM-1]` is closed in the Phase V1-7a commit containing this report update.

All Round 1 edits were confined to `gram-cli-v1/**`, `.github/workflows/ci.yml`, `gram-node-v1/tests/chaos_soak.rs`, `docs/PHASE_V1_6_REPORT.md`, plus the authorized earlier V1-6 remediation changes in `gram-pow`, `gram-net`, `gram-storage`, `gram-node-v1`, `gram-miner`, `scripts/` and `Cargo.lock`. No frozen file was edited in B3.

Round 2 edits are confined to the four authorized frozen files (`gram-storage/src/lib.rs`, `gram-net/src/chain.rs`, `gram-net/src/node.rs`, `gram-node-v1/src/lib.rs`), the two non-frozen test files `gram-net/tests/v16_high1_window_and_era2.rs` and `gram-node-v1/tests/v1_node.rs`, `scripts/build_release.sh`, `scripts/frozen_hashes.sha256`, and this report. Only the four authorized frozen manifest entries changed; all 74 entries verify.

---

## 1. Finding-by-finding remediation ledger

| ID | Severity | Remediation | Commit(s) | Verification |
| :--- | :--- | :--- | :--- | :--- |
| `[V16-CRITICAL-1]` | CRITICAL | `asert_target_from_anchor` no longer collapses to `MAX_TARGET` at `n >= 32`: saturation is now at `n >= 244`, with the `n >= 32` branch shifting left by `n - 32`; `asert_target(0, ..)` returns `PowError::HeightZero` before the `block_height <= 2` path. Added the `height_zero_and_n32_cliff_are_fixed` regression (anchor `2^180`, `d = 32H-1` → `32H` remains below `MAX_TARGET`). | `cda5297076eeb3ca8d79916c8a9b919c16f0a448` | `gram-pow` release: **25 passed, 0 failed, 0 ignored**. |
| `[V16-HIGH-1]` | HIGH | Fork-safe Era-2 ASERT anchor metadata cached in `gram-net` `HeaderNode` and in `gram-storage`, eliminating the O(N) ancestor walks; `HeaderChain` canonical window bounded without hitting `StoreFull` for the canonical chain; orphan headers stored without requiring parent ASERT metadata; integration tests for header-window and storage-anchor metadata added. | `39ca95c6eaf200b10a5f57028b59ded00915836e`, `9f83b4801a1b46cfc16e24b5e0c10eca1e56bb90`, `9249f20d0f29e6f3dd6ce5486bfcaf3f438bdb59`, `d65001dd0deb3228df62792aa75461aaca81870c` | `gram-net`: **39 passed** (35 lib + 1 `v16_high1_window_and_era2` + 3 `v1_5`); `gram-storage`: **5 passed** in final-scope run (lib 4 + `v16_high1_asert_metadata` 1). See the per-crate table for storage test-utils provenance. |
| `[V16-HIGH-2]` | HIGH | Acceptance-aware compact relay: strict validation/`CompactBlockReassembled` now carries `BlockAcceptance`; only `Accepted` (never `AlreadyKnown`/`Queued`/orphan) reaches relay; per-block relay uses a bounded worker rather than unbounded thread spawn; the stored-descendant cascade relays its attached tip over P2P (no manual RPC fallback); P2P replay tests establish links before sending. | `f5e06aeffb0c96c425ce75fe8874e9dacc2e9ea8`, `3aa396220cb3663ec64542de32ed7615674021d3`, `d65001dd0deb3228df62792aa75461aaca81870c` | `v1_node`: **11 passed**, including `nodev1_already_known_compact_replay_relays_nothing…`, `nodev1_unknown_parent_compact_orphan_relays_nothing…`, `nodev1_two_hop_compact_relay_reaches_observer…` and `nodev1_stored_orphan_descendant_cascades…`. Final `chaos_soak` passes with `explicit_d_fallback` removed. |
| `[V16-MEDIUM-1]` | MEDIUM | `SoloMiner::parse_template` now decodes the block skeleton and verifies the embedded coinbase (height/subsidy/fees/outputs) and `header.tx_root` against the coinbase-id + transaction txids, so hostile JSON-echoed payouts cannot hijack the block reward. Added the hostile echoed-output/attacker-coinbase-or-tx-root test. | `d65001dd0deb3228df62792aa75461aaca81870c` | `gram-miner`: lib **23**, `cpu_parity` **3**, `gpu_feature` **1**, `solo_roundtrip` **5** (includes `solo_rejects_hostile_echoed_outputs_with_attacker_coinbase_or_tx_root`), `stratum_roundtrip` **3** — **35 passed** total. |
| `[V16-MEDIUM-2]` | MEDIUM | Stratum client inbox bounded at `MAX_INBOX_MESSAGES = 64` with a protocol error when flooded while awaiting a response; pending-share table bounded at `MAX_PENDING_SHARES = 256` with oldest-entry eviction and job-rotation pruning; `StratumConfig.password` moved to `Option<Zeroizing<String>>`. | `d65001dd0deb3228df62792aa75461aaca81870c` | `gram-miner` **35 passed** (above); bounds covered by the lib unit tests in `stratum.rs` and `stratum_roundtrip` **3 passed**. |
| `[V16-MEDIUM-3]` | MEDIUM | Added shared `sanitize_terminal_text` escaping ASCII C0/DEL, C1 U+0080–009F, bidi U+202A–202E/U+2066–2069 as printable escapes. Applied to every untrusted TUI string (chain, hash, target, state root, RPC error, miner source, activity) on ingest and again at render time; used for `verify-payment-proof` memo and `cold-inspect` recipient memo. `--miner-stats-file` now goes through `read_file_limited(path, 65_536)` (`MAX_MINER_STATS_BYTES`) with clean rejection. | `bd1588ca2896e54cd7c08a03a4374eb055c2f1b9` | `gram-cli-v1`: `b2_security` **7 passed** (sanitization, injected OSC52/BEL/CSI at 80×24, 40×12, 160×48, oversized stats, memo escapes, flags), `tui_snapshots` **6 passed** (goldens unchanged); full CLI **33 passed**. |
| `[V16-MEDIUM-4]` | MEDIUM | `verify_structure` now calls `verify_anchor_source_binding` (inherited by `verify_full`): `anchor_source == "mainnet"` requires `genesis_seed_hex == gram_pow::mainnet_genesis_seed()`; bare-64-hex and `hex:` labels must decode to the embedded seed; `file:` labels stay self-bound. `resolve_anchor_seed("file:")` now returns a 32-byte file verbatim before text trimming, preserving `0x20`/`0x0A`/`0x0D`/`0x09` seed bytes; 64-hex text still trims. | `bd1588ca2896e54cd7c08a03a4374eb055c2f1b9` | `genesis_zero_premine`: **12 passed**, including forged-mainnet-rogue-seed rejection by both `verify_structure` and `verify_full`, honest-label pass checks, and raw-32-byte whitespace-seed loading. |
| `[V16-MEDIUM-5]` | MEDIUM | `build_release.sh`: `--remap-path-prefix` now general-then-specific (`$HOME` → `$CARGO_HOME` → `$ROOT`), uses `${RUSTC:-rustc}`, handles `.exe` staging/leak-scan/SHA256SUMS and Windows targets. CI: `real-stark-e2e` builds `gram-cli-v1` in release **before** `chaos_soak`, and the reproducible-artifacts step now runs `./scripts/build_release.sh --verify-repro --locked`. | `cda5297076eeb3ca8d79916c8a9b919c16f0a448`, `e2a9bc28ab4fffe1b5ff174cf95e3a4d84c2a946` | Invariant gate exit 0; YAML parses (`python3 yaml.safe_load`); **9/9** `uses:` pins are full 40-hex SHAs; `permissions: contents: read`; no `github.event.*` expression in any `run:` step. `--verify-repro` intentionally not run in QEMU; host refresh pending. |
| `[V16-LOW-1]` | LOW | Added the missing stdin bool flags: node `rpc-token-stdin`/`stratum-token-stdin`; tui `token-stdin`; wallet `password-stdin`, `mnemonic-stdin`, `passphrase-stdin`, `token-stdin` (`proof-stdin` already present). | `bd1588ca2896e54cd7c08a03a4374eb055c2f1b9` | `b2_security::bool_stdin_flags_parse_for_node_tui_and_wallet` covers 8 cases via `--help` exit 0 without consuming `--help` as a value; CLI **33 passed**. |
| `[V16-LOW-2]` | LOW | Mnemonic/passphrase/phrase buffers now return `Zeroizing<String>` with entropy copies zeroized; decrypted sidecar/watch plaintext explicitly `Zeroizing<Vec<u8>>`; init/restore/cold-sign/watch-init temporaries zeroized. `WatchDescriptor`/nested address Debug redacts `ovk_hex`/`dk_hex`. Wallet redb file is atomically pre-created at 0600 (`OpenOptionsExt::mode` + `create_new`) before the frozen wallet writes; permissions are tightened before opening. `SECRET_FLAGS` adds `stratum-token`, `stratum-password`, `rpc-password`, `ovk`, `dk`. `wallet send` and full-wallet `prepare-unsigned` reject `recipient.network != sidecar.address_network` **before RPC**. Miner `StratumConfig.password` is `Zeroizing<String>`. `read_file_limited` also bounds the actual read. | `bd1588ca2896e54cd7c08a03a4374eb055c2f1b9`, `d65001dd0deb3228df62792aa75461aaca81870c` | `b2_security` **7 passed** (new SECRET_FLAGS membership and workflow); wallet unit test `watch_descriptor_debug_redacts_ovk_and_decapsulation_keys` **1 passed**; `cli_wallet_smoke` **3 passed** (0600 modes, cross-network refusal, token files); CLI **33 passed**. |
| `[V16-LOW-3]` | LOW | `chaos_soak.rs` top comment now states all four soak nodes are `ValidationMode::SkipPow` for every block, while blocks 107/108 are real Argon2d mined by `gram-miner` SoloMiner with host cross-checks and block 109 is real StratumMiner work independently verified by `StratumServer`; stale fallback paragraph removed. Removed `explicit_d_fallback` manual `submitblock` injection — ConsensusD must converge through natural P2P cascade relay. Added a recipient-wallet restore against ProofsC's stripped chain requiring exactly the `90000`-atom output (spendable/total and note at height 109). Removed the unused `gram-storage` import and `Path` import in `cli_wallet_smoke.rs`; extended the invariant forbidden regex with `ml-dsa.*`, `p384`, `p521`; `check-and-invariants` now also runs on `workflow_dispatch` and `schedule`. | `e2a9bc28ab4fffe1b5ff174cf95e3a4d84c2a946` (chaos + CI triggers), `bd1588ca2896e54cd7c08a03a4374eb055c2f1b9` (Path import), `39ca95c6eaf200b10a5f57028b59ded00915836e` (unused import), `cda5297076eeb3ca8d79916c8a9b919c16f0a448` (regex) | Final `chaos_soak`: **1 passed in 437.95 s**, no `explicit_d_fallback`, sender CLI `balance_spendable_atoms: 9000`, recipient wallet `90000` verified, ConsensusD `ERR_PRUNED`; full node suite **13 passed**. Invariant gate **exit 0**; `check-and-invariants` `if:` includes `pull_request`, push to `pool-v1`/`main`, `workflow_dispatch`, `schedule`. |

---

## 2. Round 1 final verification commands (historical, commit `e2a9bc2`)

1. `cargo test -j 4 -p gram-cli-v1 --release -- --test-threads=1` (without `GRAM_UPDATE_SNAPSHOTS`)
   - **33 passed, 0 failed, 0 ignored**, exit 0. Log: `/tmp/b3-cli-tests.log`.
   - Binaries: lib **1**, `b2_security` **7**, `cli_wallet_smoke` **3**, `genesis_zero_premine` **12** (`807.17 s`, includes the un-ignored real full-genesis mining test), `secret_argv` **4**, `tui_snapshots` **6**. No crate warnings; only the pre-existing workspace-profile notice.
   - This is the suite committed as `bd1588ca2896e54cd7c08a03a4374eb055c2f1b9`.
2. `cargo build --release -j 4 -p gram-cli-v1`
   - Finished successfully (`target/release/gram-cli-v1` present, 9,154,480 bytes).
3. `cargo test -j 4 -p gram-node-v1 --release -- --test-threads=1`
   - **13 passed, 0 failed, 0 ignored**, exit 0. Log: `/tmp/b3-node-tests.log`.
   - `chaos_soak`: **1 passed in 437.95 s** (natural cascade relay; recipient `90000`-atom check; compiled CLI sender restore checks `balance_spendable_atoms: 9000`; ConsensusD `ERR_PRUNED`).
   - `e2e_real_proof`: **1 passed in 176.81 s**.
   - `v1_node`: **11 passed in 10.07 s**.
   - No crate warnings; only the workspace-profile notice.
4. `source ~/.cargo/env && ./scripts/check_invariants.sh`
   - **exit 0**, `ALL INVARIANTS PASSED` (log `/tmp/b3-invariants.log`).
   - 74/74 entries in `scripts/frozen_hashes.sha256` OK; unsafe-code ban passed for all 10 active V1 crates; forbidden normal/build dependency gate passed for each of the 10 crates in default and `--all-features` configurations.
5. CI YAML validation: `python3 yaml.safe_load` succeeded for `.github/workflows/ci.yml`; 3 jobs; `permissions: contents: read`; all 9 third-party `uses:` pins match `[0-9a-f]{40}` (three each of `actions/checkout`, `dtolnay/rust-toolchain`, `Swatinem/rust-cache`); no `github.event.*` expression exists in any shell `run:`.
6. `scripts/build_release.sh --verify-repro` was **not** run in QEMU, per instruction. No `dist/` artifacts are claimed for this VM pass.

---

## 3. Current verified test counts across all 10 active crates

Counts are release-profile test results from the latest recorded green run for each crate. `0 failed` in every row.

| Crate | Test binaries / counts | Passed | Ignored | Evidence / provenance |
| :--- | :--- | ---: | ---: | :--- |
| `gram-circuit-v1` | lib: 23 tests | **20** | **3** | `phase4/v1fix-release-tests.log`; crate and tests unchanged since `014924b` (3 pre-existing `#[ignore]` real-proof gates) |
| `gram-pow` | lib: 25 | **25** | 0 | `/tmp/v16r-pow.log` (post-`cda5297`) |
| `gram-storage` | lib 5; `v16_high1_asert_metadata` 1; `v1_2_core` 6; `v1_2_extra` 5; `v1_2_real_proof` 1; `v1_5_pruning` 4 | **22** | 0 | Round 2 final: `/tmp/r2b-storage-net.log` (lib 5 + default metadata 1); feature-gated metadata `/tmp/r2b-asert.log` (1); earlier unchanged test-utils suites: `phase4/v12-own-storage-tests.log` (16) and `phase4/v15-pruning.log` (4); see note below |
| `gram-mempool` | lib: 41 | **41** | 0 | `phase4/v15-own-targeted.log`; unchanged since `8b0f7ab` |
| `gram-wallet` | lib 1; `v1_4_cold_e2e` 2; `v1_4_restore_encrypted` 8; `v1_4_wallet_core` 5; `v1_wallet` 13 | **29** | 0 | `phase4/r2-own-wallet-tests.log` committed with `97c501a`; unchanged since |
| `gram-net` | lib 40; `v16_high1_window_and_era2` 4; `v1_5` 3 | **47** | 0 | Round 2 final: `/tmp/r2b-storage-net.log` |
| `gram-rpc` | lib 2; `rpc_http` 20; `stratum` 11 | **33** | 0 | `/tmp/v17-combined2.log`; crate unchanged since before the audit snapshot |
| `gram-node-v1` | `chaos_soak` 1; `e2e_real_proof` 1; `v1_node` 14 | **16** | 0 | Round 2 final: `/tmp/r2b-full-node.log` — final hardening commit `914ca04` |
| `gram-miner` | lib 23; `cpu_parity` 3; `gpu_feature` 1; `solo_roundtrip` 5; `stratum_roundtrip` 3 | **35** | 0 | `/tmp/v16b1-combined3.log`; reflects `d65001d` working tree (no later miner changes) |
| `gram-cli-v1` | lib 1; `b2_security` 7; `cli_wallet_smoke` 3; `genesis_zero_premine` 12; `secret_argv` 4; `tui_snapshots` 6 | **33** | 0 | `/tmp/b3-cli-tests.log` — final B3 run at `bd1588c` |
| **Total** | | **301** | **3** | **0 failed** |

Notes:
- The 3 ignored tests are the pre-existing `#[ignore]` gates in `gram-circuit-v1/src/tests_v1.rs` (unchanged crate); every other row, including all final `gram-cli-v1` and `gram-node-v1` suites, has **0 ignored**.
- `gram-storage`: the Round 2 final default-feature run covers `lib` 5 (including the new fast legacy-anchor unit regression) and `v16_high1_asert_metadata` 1. The feature-gated competing-branch ASERT test was rerun with `--features test-utils` and passed. The four older `test-utils` suites were last verified green at the V1-2/V1-5 commits whose test files were not changed; the full combined `--features test-utils` storage run was not repeated. The table lists each verified binary count separately so this provenance is explicit.
- Unchanged crates were not modified by Round 2 remediation, so their last recorded green runs remain the applicable verification of the same sources. Final Round 2 reruns cover `gram-net`, `gram-storage` default and targeted test-utils metadata, `gram-node-v1` (including `chaos_soak` and `e2e_real_proof`), the CLI release build, and the invariant gate.

---

## 4. Commit ledger (full hashes)

| Commit | Summary |
| :--- | :--- |
| `014924b9f9fdebcc9ec19686dd82e90829e6feb6` | Round 1 audit snapshot (Era-1 4h ASERT / block 1,051,200 re-anchor) |
| `cda5297076eeb3ca8d79916c8a9b919c16f0a448` | CRITICAL-1 ASERT positive regime + `HeightZero`; build-release/Windows/remap fixes; invariant regex additions |
| `39ca95c6eaf200b10a5f57028b59ded00915836e` | HIGH-1 fork-safe ASERT anchor metadata caches; remove unused storage import |
| `9f83b4801a1b46cfc16e24b5e0c10eca1e56bb90` | HIGH-1 bounded canonical header window without `StoreFull` |
| `f5e06aeffb0c96c425ce75fe8874e9dacc2e9ea8` | HIGH-2 acceptance-aware compact relay, bounded relay worker, cascade relay |
| `9249f20d0f29e6f3dd6ce5486bfcaf3f438bdb59` | HIGH-1 orphan headers without parent ASERT metadata; P2P relay tests |
| `3aa396220cb3663ec64542de32ed7615674021d3` | HIGH-2 test link establishment before replay setup |
| `d65001dd0deb3228df62792aa75461aaca81870c` | MEDIUM-1 Solo skeleton/coinbase/tx-root validation; MEDIUM-2 Stratum inbox/pending bounds + Zeroizing password; HIGH-1 integration tests |
| `bd1588ca2896e54cd7c08a03a4374eb055c2f1b9` | MEDIUM-3 terminal sanitization + stats cap; MEDIUM-4 anchor binding + raw32 file; LOW-1 bool flags; LOW-2 zeroizing/redacted Debug/0600 pre-create/SECRET_FLAGS/cross-network; LOW-3 `Path` import |
| `e2a9bc28ab4fffe1b5ff174cf95e3a4d84c2a946` | B3: CI triggers/build-before-chaos/`--verify-repro`; `chaos_soak` truthful comment, remove `explicit_d_fallback`, recipient `90000` verification |
| `9e2449247af8f0f720b3b3fc36fb227a8645bcb6` | Round 1 final ledger commit (prior baseline for Round 2) |
| `356820da8bad1e9879bb4b539f0c9626a75e8ff8` | Round 2 initial remediation: R2-HIGH-1/2/3, R2-MEDIUM-1, R2-LOW-1 and regressions |
| `914ca04790178219579f768987975409f35d4886` | Round 2 audit hardening: bounded streaming/idempotent hydration, carried MTP history, canonical-prefix StoreFull handling, production 2,001-header startup test |
| final commit on top of `914ca04` | this Round 2 ledger update (`docs/PHASE_V1_6_REPORT.md`) |

---

## 5. Reproducibility and residual host action

- The native Windows reproducibility pass (`repro-a` / `repro-b` hashes and `SHA256SUMS`) was completed by the host on `59d2f267`; final hashes and the zero-path-leak result are recorded in section 7.
- `scripts/build_release.sh --verify-repro --locked` is wired into the CI `real-stark-e2e` job (`e2a9bc2`), but was not executed inside the VM or QEMU for this report.
- The optional GPU miner backend remains an honest unimplemented stub deferred to Phase V1-6b; the CPU-only gate is complete (default builds exclude `wgpu`; `gpu_feature` passes and verifies the unimplemented-feature behavior).

---

## 6. Round 2 remediation ledger (base `9e244924`)

All five Round 2 findings are fixed. The initial remediation was committed as `356820da8bad1e9879bb4b539f0c9626a75e8ff8`; an independent integration audit then found window-saturation edge cases in R2-HIGH-1/R2-HIGH-2, fixed and tested in `914ca04790178219579f768987975409f35d4886`. Round 2 changed only the four authorized frozen files, the two non-frozen test files, `scripts/build_release.sh`, the hash manifest and this report.

| ID | Severity | Remediation | Commit(s) | Verification |
| :--- | :--- | :--- | :--- | :--- |
| `[R2-HIGH-1]` | HIGH | Windowed `HeaderChain` now evicts dead side-fork leaves first, then (only for a winning batch) oldest finalized canonical headers below the MTP/fork-point floor; genesis, the last >=11 MTP ancestors, the winning fork point and every pending header are protected. Low-work fork spam returns `StoreFull` without evicting canonical nodes; `with_max_headers` is clamped to at least 12. `headers_for_checked` never returns disconnected post-window headers and signals host fallback. Audit hardening in `914ca04` adds per-node 11-timestamp MTP history so eviction cannot impose a truncated (stricter) median, a canonical-extension shortcut that avoids the full ancestor walk and fork-point hash set, sparse child-count deltas, and host-confirmed old canonical prefixes are not penalized as `InvalidHeader`. | `356820da8bad1e9879bb4b539f0c9626a75e8ff8`, `914ca04790178219579f768987975409f35d4886` | `gram-net`: **47 passed** (40 lib + 4 `v16_high1_window_and_era2` + 3 `v1_5`), including full-window reorg, stale-side-fork IBD, low-work spam, contiguous serving, and `mtp_history_survives_window_eviction_for_deep_heavier_forks`. |
| `[R2-HIGH-2]` | HIGH | Startup hydration uses bounded `Headers`-sized chunks and, in production, streams through `NetHost::canonical_headers_after_locator` instead of replaying an evicted prefix or materializing the whole chain. `NodeV1Backend::canonical_headers_after_locator` reads at most `min(limit, 2000)` persisted canonical headers via height/header rows in Consensus-safe storage and never loads the whole chain. `GetHeaders` uses contiguous in-memory headers when possible and falls back to the bounded host helper below the window floor, with stop-hash truncation. `NodeV1::start`'s second hydration is idempotent at the host tip; old canonical batches rejected by a saturated window are not treated as invalid headers when the host confirms the canonical child. | `356820da8bad1e9879bb4b539f0c9626a75e8ff8`, `914ca04790178219579f768987975409f35d4886` | `gram-net` regressions `startup_hydration_chunks_more_than_one_headers_message`, `rehydration_at_host_tip_is_idempotent_after_window_eviction`, `hydration_extends_a_saturated_window_from_its_best_without_replaying_prefix`, and `windowed_getheaders_genesis_fallback_serves_contiguous_chain_without_invalid_header_penalty` pass. Real `NodeV1` test `nodev1_p2p_start_streams_hydration_beyond_two_thousand_persisted_headers` passes (2,001 persisted headers). |
| `[R2-HIGH-3]` | HIGH | `derive_legacy_asert_meta` now uses `header.height < ASERT_ERA2_ANCHOR_HEIGHT`, so height `1,051,200` populates `era2_anchor = Some((anchor_parent.timestamp, anchor.target))`; the anchor parent is read directly by `anchor.parent_block_id` instead of a second ancestor walk. | `356820da8bad1e9879bb4b539f0c9626a75e8ff8` | Storage unit regression `legacy_db_without_asert_row_at_anchor_height_derives_height_1051201_target` passes; `expected_target` for height `1,051,201` computes the Era-2 target from the derived anchor without `CorruptState`. `gram-storage` default suite: **6 passed** (5 lib + 1 integration). |
| `[R2-MEDIUM-1]` | MEDIUM | Cascade success (`Connected` or `Reorged`) immediately calls `forget_orphan_child(parent, child)` and dispatches through the bounded asynchronous relay worker via `spawn_block_relay(child_id, None)`, eliminating the 256-entry orphan-map leak and the synchronous `relay_compact` while gram-net holds its compact lock. | `356820da8bad1e9879bb4b539f0c9626a75e8ff8` | `nodev1_cascade_beyond_cap_frees_orphan_children_and_pending_chain_survives` (285 cascades + 32 pending orphans reaches tip 602) and `nodev1_cascade_relay_is_asynchronous_not_a_synchronous_compact_inside_accept_block` (`sync_relays == 0`, observer receives async relay, `async_enqueues >= 1`) pass. `v1_node`: **14 passed**. |
| `[R2-LOW-1]` | LOW | `scripts/build_release.sh` appends `$EXE_EXT` to `$bin` in the missing-binary error, verify-repro `cmp`/`sha256sum`/messages/copy, and all staged binary paths. | `356820da8bad1e9879bb4b539f0c9626a75e8ff8` | `bash -n scripts/build_release.sh` exit 0; every executable path site audited to include `$EXE_EXT`; staging/leak/SHA paths use the extension. |

### Round 2 final verification (executed in this order)

1. `cargo test -j 4 -p gram-storage -p gram-net --release -- --test-threads=1` -> exit 0. Log `/tmp/r2b-storage-net.log`: `gram-net` lib **40**, `v16_high1_window_and_era2` **4**, `v1_5` **3**; `gram-storage` lib **5**, default `v16_high1_asert_metadata` **1**; zero failed, zero ignored, zero crate warnings (only the pre-existing workspace-profile notice).
2. `cargo test -j 4 -p gram-storage --features test-utils --release --test v16_high1_asert_metadata -- --test-threads=1` -> **1 passed in 3.25 s**, exit 0. Log `/tmp/r2b-asert.log`.
3. `cargo test -j 4 -p gram-node-v1 --test v1_node --release -- --test-threads=1` -> **14 passed, 0 failed, 0 ignored** in **180.74 s**, exit 0. Log `/tmp/r2b-v1-node.log`. Checkpoint code commit after targeted verification: `914ca04790178219579f768987975409f35d4886`.
4. `cargo build --release -j 4 -p gram-cli-v1` -> exit 0; `target/release/gram-cli-v1` present (9,172,704 bytes). Log `/tmp/r2b-cli-build.log`.
5. `cargo test -j 4 -p gram-node-v1 --release -- --test-threads=1` -> exit 0. Log `/tmp/r2b-full-node.log`: `chaos_soak` **1 passed in 303.16 s** (natural P2P cascade, no manual fork injection; recipient/sender wallet and `ERR_PRUNED` assertions unchanged), `e2e_real_proof` **1 passed in 85.01 s**, `v1_node` **14 passed in 180.39 s**; **16 total passed, 0 failed, 0 ignored**; zero crate warnings.
6. `./scripts/check_invariants.sh` -> **exit 0**, `ALL INVARIANTS PASSED` (log `/tmp/r2b-invariants.log`): 74/74 frozen hashes valid, unsafe-code ban passes all 10 active crates, forbidden dependency gate passes default and `--all-features`.
7. `bash -n scripts/build_release.sh` -> exit 0. No `scripts/build_release.sh --verify-repro` was run in QEMU; native Windows host refresh remains pending for the final Round 2 commit. No `dist/` artifacts are claimed from QEMU.

Round 2 frozen-hash scope: `356820da8bad1e9879bb4b539f0c9626a75e8ff8` updated only the four authorized entries (`gram-storage/src/lib.rs`, `gram-net/src/chain.rs`, `gram-net/src/node.rs`, `gram-node-v1/src/lib.rs`); `914ca04790178219579f768987975409f35d4886` updated only `gram-net/src/chain.rs` and `gram-net/src/node.rs` after hardening. All other 70 frozen entries remained byte-identical.

---

## 7. Final V1-6 sign-off, Windows reproducibility, and R3-MEDIUM-1 closure

### Antigravity Round 3 verdict

- **Verdict: GO** on Phase V1-6 commit `59d2f26781c2310224322a74cd0334fb66f49e11`.
- Round 1: **11/11 closed**.
- Round 2: **5/5 closed**.
- Red-team suite: **13/13 passing**.

### Native Windows reproducibility on `59d2f267`

The Windows host performed the final native `x86_64-pc-windows-gnu` reproducible build and confirmed **zero path leaks** in the binaries.

| Binary | SHA-256 (native Windows host, `59d2f267`) |
| :--- | :--- |
| `gram-miner.exe` | `B416DBBB045EEF183AFECA7CA3E1689DF41F65A41422165C2B8BEFA6EEDB889E` |
| `gram-cli-v1.exe` | `10A82EF76FED1823C4C23B44697611422C6B786AC4DD7BFE3BA65A2D2BF58A3B` |

No `--verify-repro` was executed inside QEMU; these are host-native results recorded on the final V1-6 commit.

### `[R3-MEDIUM-1]` closure

`[R3-MEDIUM-1]` is closed in the Phase V1-7a commit containing this update. `gram-net/src/node.rs` (`hydrate_chain_from_host`) now captures the in-memory chain's sparse locator at entry and uses that locator for the first bounded `canonical_headers_after_locator` request; only subsequent requests use the advanced cursor. If a local reorg has orphaned the old in-memory best on a saturated window, the first request matches the common canonical ancestor immediately instead of falling through to the full-chain `canonical_headers()` fallback and `StoreFull`.

The focused regression `gram-net/tests/v17_r3_medium1_saturated_reorg.rs::saturated_window_reorg_hydrates_from_initial_locator_without_full_scan` exercises a saturated 250,000-header `P2pNode` window, replaces the host canonical branch with a heavier reorg off a retained common ancestor, and verifies clean hydration, the new best tip, zero full-chain `canonical_headers()` calls, and no `StoreFull`. The frozen manifest is updated only for `gram-net/src/node.rs`.

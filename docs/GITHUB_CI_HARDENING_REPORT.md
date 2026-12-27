# GitHub integration and CI hardening report

**Branch:** `pool-v1`; **base:** `39787807d12a28f20a07d261309da2f9b464d572`. No tracked `.rs`, `Cargo.toml`, or `Cargo.lock` file was modified. `C:\gram-redteam\target-gram\` was intentionally not touched. No push, clean, or r0vm run.

## Repository and history audit

- Branches: `pool-v1` (current), `phase2-core`, `phase3-wallet`, `phase4-consensus`, `phase4-round2-wip`, `pow-stage0-spec`. No Git remotes are configured.
- Tags: `bft-v0-complete`, `pool-v0-archive`. `pool-v0-archive` is an annotated tag object `c6f4403a60c90e2c43218b04cb0575a8102d9f39`, peeled to the required commit `d2315318d33035504e60a740798a8e3e6dce5f25`.
- Current tree before setup was clean at `3978780`. `git log --stat`, combined with path and content scans, found no tracked `target/`, `.git` directory, `.redb`/`.wallet` database, obvious private-key filename, private-key block, GitHub PAT/classic token pattern, or AWS access-key pattern.
- History path scan also found no `target/`, `.redb`, `.wallet`, or obvious key filename.
- The tree does contain **36 tracked `*.log` evidence files** and host-path strings in older documentation/logs: `/home/gram/gram` in phase reports, storage logs and Cargo output; `C:\gram-backend-rnd\...` in historical verifier evidence and README. These are historical informational artifacts. They were **not rewritten**, deleted, or untracked. The largest tracked current blob is 278,927 bytes (`gram-zk-verifier/tests/fixtures/zkverify-3.2.0-succinct_16.cbor`); no tracked blob exceeds 1 MB.
- `.gitignore` now covers `target/`, `**/*.rs.bk`, `*.redb`, `*.redb.bak`, `*.wallet`, `*.log`, `.env*`, `.DS_Store`, `Thumbs.db`, editor state, and VM/temporary artifacts (`*.qcow2`, `*.iso`, `*.pid`, `*.tmp`, `*.bak`, `*.swp`). Ignore rules do not untrack historical evidence logs.

## Installed artifacts

- `rust-toolchain.toml`: exact installed stable `1.97.0` (rustc `2d8144b78`, cargo `c980f4866`), minimal profile so locally installed toolchain is reused.
- `scripts/frozen_hashes.sha256`: 32 SHA-256 entries for circuit/pow/storage/mempool manifests and all Rust sources, verifier Rust sources, relation lib, guest main, and `gram-node/src/lib.rs`. Wallet is intentionally not frozen.
- `scripts/check_invariants.sh`: executable, `set -euo pipefail`; validates SHA manifest, crate-root unsafe ban and token scan, and default/all-features normal+build dependency trees for the five active crates. Crate-name regex uses exact `rsa` and does not match `universal-hash`.
- `.github/workflows/ci.yml`: read-only contents permission, non-default-branch concurrency cancellation, three Ubuntu jobs (`check-and-invariants`, `fast-tests`, `real-stark-e2e`), explicit four-job Cargo cap, rust-cache with `cache-on-failure`, scoped tests only.
- Root `README.md` and `SECURITY.md`: pre-testnet warning, active architecture, native benchmark snapshot, security bounds, honest migration status, private reporting guidance and scope.

## Action pin resolution

Resolved live with `git ls-remote` on 2026-12-27 and pinned by 40-character commit:

- `actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5 # v4.3.1`
- `dtolnay/rust-toolchain@807c3e19403fc1e274490ad35856ac39b69c19a1 # 1.97.0` (toolchain branch commit; explicit `with.toolchain: "1.97.0"` also set)
- `Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2` (peeled commit)

No `TODO_PIN_SHA` remains. Pins should be reviewed when maintainers upgrade Actions.

## Local verification

- `./scripts/check_invariants.sh`: **exit 0** — 32/32 frozen hashes OK; unsafe ban passed for 5 crates; default and `--all-features` trees for all five crates had zero forbidden crate matches.
- `cargo check -j 4 -p gram-circuit-v1 -p gram-pow -p gram-storage -p gram-mempool -p gram-wallet --release` with `CARGO_NET_OFFLINE=true`: **exit 0**, no new download, zero crate compiler warnings. Only the pre-existing workspace-profile warning emitted by frozen `gram-zk-verifier/Cargo.toml`.
- Workflow parsed successfully with PyYAML; three jobs and all nine action references have 40-hex commit SHAs.
- `git diff --name-only 3978780` contains only root `.gitignore`, `README.md`, `SECURITY.md`, `rust-toolchain.toml`, `scripts/`, `.github/`, and this documentation report. No `.rs`, `Cargo.toml`, or `Cargo.lock`.

## Handoff notes

This is hosting/CI preparation only. GitHub private vulnerability reporting must be enabled in repository settings; no remote exists here and nothing was pushed. Host-path strings and tracked logs are reported as historical hygiene findings rather than silently scrubbed. No target-gram export refresh was performed because the Phase V1-4 audit is in progress.

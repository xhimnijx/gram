# gram-miner (Phase V1-6)

Standalone, open-source CPU miner for Gram `pool_v1` (plus optional, non-default
`gpu` feature scaffolding — see **GPU feature status** below). It is deliberately
independent of the node and links only frozen V1 crates:

- `gram-pow` — 316-byte header, `argon2d_profile` (Argon2d v1.3, 8192 KiB,
  t=1, p=1, 32-byte tag), targets, coinbase validation, PoW ABI;
- `gram-rpc` — blocking JSON-RPC client, target arithmetic, block-skeleton
  patching, Stratum wire constants;
- `gram-wallet` — `gram1` / `tgram1` / `rgram1` address validation;
- `gram-types` — tagged hashing for deterministic public coinbase openings;
- `serde`, `serde_json`, `hex` — protocol parsing only.

`#![forbid(unsafe_code)]` covers the whole crate. No consensus or cryptographic
primitive is reimplemented: every candidate that the engine is about to emit is
re-hashed on the host with frozen `gram_pow::argon2d_profile`, regardless of
which `MinerBackend` produced it.

## Build / test

```sh
cargo check -p gram-miner -j4                 # library + binary, default features
cargo test  -p gram-miner -j4                 # see "Test status"
cargo check -p gram-miner --features gpu -j4  # optional wgpu scaffold
```

Default features are empty; the `gpu` feature is the only feature. `wgpu` is an
optional dependency reachable only through `gpu` (never built/resolved in the
default build).

## CLI

```text
gram-miner solo    --rpc <host:port> --payout <ADDR[:ATOMS]>... [OPTIONS]
gram-miner stratum --pool <host:port> [--worker <name>] [OPTIONS]
gram-miner --help | --version
```

- `--payout` is repeatable, 1..=128 entries. `ADDR` must decode as
  `gram1`/`tgram1`/`rgram1` (HRP + checksum + ML-KEM-1024 key validated by the
  wallet codec). ATOMS is an optional decimal value; payouts without ATOMS
  split the remaining subsidy+fees evenly (the first automatic payout gets
  the remainder).
- Common options: `--threads N` (0 = auto), `--nonce-batch N` (default 64),
  `--nonce-start N` (advanced/test, default 0), `--status-ms N` (0 off),
  `--io-timeout-ms N`.
- Solo: `--tip-poll-ms N` (default 2000). Stratum: `--job-poll-ms N` (default
  2000), `--request-timeout-ms N` (default 15000).
- Tokens are read **only** from `--token-file PATH` or the environment
  (`GRAM_MINER_RPC_TOKEN` for solo, `GRAM_MINER_STRATUM_TOKEN` for Stratum),
  32..=1024 bytes after trimming. There is intentionally no `--token` value
  flag; tokens are never printed. Stratum uses the token as the
  `mining.authorize` password.
- Status is printed as `status {json-snapshot}` every `--status-ms` and
  `final {json-snapshot}` at exit (stdout). Errors go to stderr.

No TLS (gram-rpc is plain HTTP / TCP; use loopback or a tunnel). No signal
handler: Ctrl-C terminates the process; the library takes an
`Arc<AtomicBool>` stop flag.

## Library API

```rust
use std::sync::{Arc, atomic::AtomicBool};
use std::sync::atomic::Ordering;
use gram_miner::{PayoutSpec, SoloConfig, SoloMiner};

let stop = Arc::new(AtomicBool::new(false));
let payouts = vec![PayoutSpec::parse("tgram1...")?];      // or "tgram1...:12345"
let mut solo = SoloMiner::new(
    SoloConfig::new("127.0.0.1:8545".parse()?, payouts).with_threads(4),
)?;
let metrics = solo.metrics();                             // Arc<MinerMetrics>
let block = solo.mine_one(&stop)?;                        // Option<MinedBlock>
// or: solo.run(&stop)?;   (loop, bounded retry backoff for transient errors)
```

- `Miner` engine (`Miner::new(Arc<dyn MinerBackend>, MinerConfig)`):
  multi-threaded workers claim contiguous nonce ranges with one
  `compare_exchange` per `nonce_batch` hashes, walk the range with a private
  316-byte header buffer (only the 8 nonce bytes at offset 180 change; no
  `Header`/`Vec` clone per hash) and poll the job cancel flag + caller stop
  flag before every Argon2d call. `u64::MAX` is the exhausted sentinel: nonces
  `start..=u64::MAX-1` are covered exactly once across threads.
  `spawn_job*` return a `JobHandle` (`cancel`, `cancel_and_join`, `join`,
  `is_finished`); events arrive as `MinerEvent::{Share, Exhausted, Failed}`.
- `MinerBackend` trait: `name()`, `pow_tag(&header, &g)` and optional
  `recommended_threads()`. `CpuBackend` calls frozen `gram_pow::argon2d_profile`
  directly. `frozen_pow_tag` re-evaluates any candidate on the host before a
  `FoundShare` is emitted. Backend errors and cross-check disagreements cancel
  the job with `MinerEvent::Failed` and increment `backend_errors` /
  `crosscheck_failures`; they are never submitted.
- `MinerMetrics` (`Arc`-shared, `snapshot()` -> `MinerMetricsSnapshot`):
  `hashes_total`, rolling `hashrate_hps` (16 × 1 s ring), `shares_accepted`,
  `shares_rejected`, `blocks_found` (locally found, host-verified candidates
  meeting the network target), `crosscheck_failures`, `backend_errors`,
  `active_job_id`, `threads`. `begin_job`/`finish_job` use a generation token so
  an old job's workers cannot clear the newly active job id.
- Payouts: `PayoutAddress::parse`, `PayoutSpec::parse`, `plan_payout_values`,
  `coinbase_outputs_v1(specs, g_pool1, height, budget_atoms)`. Only the public
  `pk` from the address is used. Public `rho`/`rcm` openings are derived
  deterministically from `(g_pool1, height, output index, pk)` with the tagged
  hash `gram/v1/miner/coinbase-opening`, reduced to canonical KoalaBear words.
  A single automatic payout receives the whole budget; several automatic
  payouts split it evenly with the remainder on the first; explicit values
  are used verbatim; under-minting is allowed by `pool_v1`.
- Solo (`SoloConfig`, `SoloMiner`): `getblockinfo` → `getblocktemplate` with
  validated payouts → engine → `submitblock`. Before mining, it checks
  `header_hex`/`block_skeleton_hex`/`target`/`target_le`/`height`/
  `parent_block_id`/`timestamp`/`state_root`/`tx_root`/`nonce_offset`/`mutable`/
  `g_pool1` and the echoed coinbase outputs against the frozen codec and the
  requested payouts. If fees > 0 and at least one payout is automatic it
  requests a second template with `subsidy + fees_total` (otherwise explicit
  payouts leave fees unclaimed). While a job runs, `getblockchaininfo` is
  polled every `tip_poll_interval`; a changed tip cancels the job, refetches a
  template and keeps mining ("tip pivot"). Nonce exhaustion does the same.
  The winning nonce is patched with `gram_rpc::wire::patch_block_skeleton` and
  submitted. `mine_one(&Arc<AtomicBool>) -> Result<Option<MinedBlock>, MinerError>`
  returns `Ok(None)` if stopped before acceptance; `run(&Arc<AtomicBool>)`
  retries transient errors with 500 ms → 30 s backoff.
- Stratum (`StratumConfig`, `StratumMiner`, `StratumClient`): newline-delimited
  JSON over TCP. Handshake `mining.authorize` (password/token) then
  `mining.subscribe`. `mining.notify` params `[job_id, prevhash_hex,
  header_hex, share_target_hex, network_target_hex, height, expires_at,
  payout_count, clean_jobs]` are validated (`header.parent_block_id ==
  prevhash`, `height`, big-endian display targets → LE, `network_target ==
  header.target`). Jobs are also accepted from `mining.getjob` objects
  (`nonce_offset == 180`, `mutable == ["nonce"]` checked when present). The
  session loop drains engine events, submits each share as
  `{"job_id","nonce":16-hex,"worker"}`, updates accepted/rejected metrics from
  responses, polls `mining.getjob` every `job_poll_interval`, and proactively
  calls `mining.getjob [true]` within `expiry_margin` of `expires_at`. A new
  job id replaces and joins the old job. Disconnects are retried by
  `StratumMiner::run` with bounded exponential backoff
  (`reconnect_initial`..=`reconnect_max`); `Auth` and `Backend` errors are
  returned, not retried. Low-level helpers: `StratumClient::{connect,
  send_request, call, read_message}`, `mining_job_from_notify`,
  `mining_job_from_job_object`, `validate_subscribe_result`,
  `decode_target_hex`.
- `nonce_start` (engine `spawn_job_with_nonce_start`, `SoloConfig`,
  `StratumConfig`, CLI `--nonce-start`) starts the range somewhere other than
  0. Production default is 0. It exists for deterministic tests with known
  valid nonces and for resuming a known slice of nonce space.

## Mining model notes

- `gram_pow::MAX_TARGET == 2^244 - 1` (the top 12 bits are zero). A random tag
  meets it with probability **2^-12**, so the expected work per share/block at
  the easiest allowed target is **4096 Argon2d hashes** (a geometric
  distribution, so variance is large). On the V1-6 VM one hash is ~56 ms in
  release single-threaded (≈38 s expected per block with 6 threads). The
  `MockBackend` uses `MAX_TARGET`, so mining tests need known valid nonces or
  minutes of CPU; there is no difficulty-bypass / test-utils feature and none
  is wanted.
- Tags are 32-byte little-endian integers; targets are `U256Bytes` little
  endian. Comparisons go through frozen `gram_rpc::target::meets_target`.
- `blocks_found` counts locally found, host-cross-checked candidates that meet
  the network target. The solo loop increments `shares_accepted` only when
  `submitblock` reports `accepted: true`; `shares_rejected` covers rejected
  submissions/HTTP-RPC errors and Stratum error/false responses.
- Stratum at MAX_TARGET: every hash that wins is a share, so a fast miner can
  exceed the server's default share bucket (burst 8, refill 2/s) and the
  per-job accepted-nonce cap (65,536). The client counts `-32029` as rejected
  and ignores `getjob` rate limits; tests/soak should raise the server's
  `share_rate_burst`/`share_rate_refill_per_sec` or accept rejections.

## Test status (honest)

Test files: `tests/cpu_parity.rs`, `tests/solo_roundtrip.rs`,
`tests/stratum_roundtrip.rs`, `tests/gpu_feature.rs`; unit tests live in
`src/{metrics,job,backend,engine,payout,stratum,solo}.rs`.

- `cargo check -p gram-miner --all-targets -j4` passed with **zero gram-miner
  warnings** before the last test-only edits. `cargo check -p gram-miner`
  (lib + binary) likewise passed.
- An earlier `cargo test -p gram-miner --lib` run gave **15 passed, 3 failed**.
  The three failures all came from a wrong assumption that any Argon2d tag
  meets `MAX_TARGET`; the target-hex test and the backend assertion were fixed.
  The third (`engine` share test) needed a real winning tag and was replaced
  by the known-nonce test below.
- Because `MAX_TARGET` only accepts ~1/4096 tags, mining round-trip tests can
  not simply hash nonce 0 and win. Deterministic tests therefore use
  `nonce_start` with a pre-computed valid nonce:
  - **Stratum**: `KNOWN_VALID_SHARE_NONCE = 1180` is the nonce documented in
    `gram-rpc/tests/stratum.rs` for `MockBackend::new()` + `one_payout()` at
    height 1. Our `stratum_roundtrip.rs` uses exactly that payout/template, so
    the high-level round trip, token test and low-level `StratumClient` test
    are expected to pass. (They were not executed after the latest edits
    because final builds were stopped by the lead.)
  - **Solo / engine positive share tests**: these templates are wallet-derived
    and their valid nonces were not discovered yet. Their `KNOWN_*_NONCE`
    constants are still `0`, and the affected tests are marked `#[ignore]`
    with that reason: `engine::tests::known_nonce_job_emits_...`,
    `cpu_parity::engine_only_emits_candidates_...`,
    `solo_roundtrip::{solo_mines_two_blocks_..., solo_run_mines_until_stopped,
    solo_honours_a_bearer_token_...}`. To enable them: run the matching
    `#[ignore]` discovery helper once in **release** (the machine has 6 cores;
    each discovery takes ~4096 hashes with 6 threads), e.g.
    `cargo test --release -p gram-miner --lib discover_known_nonce -- --ignored --nocapture`
    (prints `ENGINE_KNOWN_VALID_NONCE=`), the `cpu_parity` test
    `discover_known_nonce` (`PARITY_KNOWN_VALID_NONCE=`), and
    `solo_roundtrip::discover_known_nonces`
    (`SOLO_KNOWN_NONCE_HEIGHT_1=` / `_HEIGHT_2=`), then paste the values into
    the constants and remove the `#[ignore]`s. This release discovery was
    started but did not finish before the stop instruction.
- Unit tests that need no winning nonce (metrics, job validation, payout
  planning/address codec, target-hex round trip, backend parity/golden vector,
  cross-check rejection with a fake backend, backend error, nonce-range
  exhaustion, cancellation, stratum notify/getjob/subscribe parsing, token
  redaction, solo config checks) do not depend on discovery.
- `tests/gpu_feature.rs` is a compile/syntax harness: with `--features gpu` it
  acquires a real wgpu adapter/device if available, validates the probe WGSL
  shader, asserts the stub refuses to emit tags and that the CPU backend still
  matches frozen `gram-pow`; **with no adapter it prints a skip message and
  passes**. In the default build it only asserts the CPU backend label. It has
  not been run with `--features gpu` (wgpu compile was never attempted here).

## GPU feature status (not a working GPU miner)

`--features gpu` compiles `src/gpu.rs`: `wgpu = 25.0.2` (optional,
dx12/metal/vulkan/gles/webgpu/wgsl features), a `std::task::Wake`-based safe
`block_on`, `WgpuBackend::new()` which really requests an adapter + device and
validates a tiny probe WGSL compute shader under a wgpu validation error scope
(returning a descriptive error if there is no adapter), and
`WgpuBackend::pow_tag()` which **always returns
`MinerError::Backend("... exact Argon2d v1.3 WGSL kernel is not implemented
...")`**. `argon2d_kernel_available()` is `false`.

So this is the allowed **feature-gated stub + honest report**, not the exact
8 MiB / t=1 / p=1 / 32-byte WGSL Argon2d v1.3 kernel. The reasons are in the
module docs: WGSL has no portable 64-bit integers on most adapters, so Argon2d
needs emulated u64 (two u32s), a WGSL Blake2b-512 for H0 / H′ and the full
Argon2d indexing/compression plus an adapter-backed parity harness. None of
that was implemented in this landing; the probe shader is explicitly **not**
Argon2d and is never used for mining. What *is* implemented is the safety
net: the engine cross-checks every backend candidate on the host with frozen
`gram-pow` before it can become a share or a block; the stub cannot produce
candidates at all.

## Known limitations / non-goals

- No TLS, no HTTP/2, no async runtime, no external CLI framework, no signal
  handling in the binary; stop flags are for embedders/tests.
- Only the `u64` nonce at header offset 180 is mined. No timestamp rolling,
  extranonce, version rolling or payout splitting beyond `PayoutSpec`.
- Stratum `clean_jobs`, `payout_count` and `mining.set_difficulty` are accepted
  but not acted upon (every notify switches jobs; difficulty is the job's
  share target). Only the 2/object submit forms are produced (5-element
  Stratum submit is accepted by the server but not sent).
- `mining.notify` is parsed only when subscribed; notifications arriving
  inside a `call` are queued in order and processed by the main loop.
- Solo explicit-only payout plans do not claim fees (under-minting is valid);
  automatic payouts claim fees via a second `getblocktemplate` call.
- The in-flight share table is local diagnostics only; accepted/rejected
  metrics reflect server responses. A disconnect with pending submits counts
  neither.
- This crate does not add tests for real node (`gram-node-v1`) integration;
  see `gram-node-v1/tests/chaos_soak.rs` and `scripts/build_release.sh` owned
  by the CLI/integration agent.

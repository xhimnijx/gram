#![forbid(unsafe_code)]
//! `gram-miner` — the standalone, open-source Gram `pool_v1` miner.
//!
//! This crate is deliberately independent of the node: it links only the
//! frozen V1 primitives (`gram-pow` for Argon2d/header/target rules,
//! `gram-rpc` for the typed JSON-RPC client, target arithmetic and wire
//! helpers, `gram-wallet` for address validation, `gram-types` for tagged
//! hashing) plus `serde_json` and `hex`. It never reimplements proof-of-work:
//! every candidate that the engine is about to emit is re-hashed on the host
//! with frozen [`gram_pow::argon2d_profile`], no matter which backend
//! produced it.
//!
//! The crate contains:
//! * [`MinerBackend`] / [`CpuBackend`] — the hash boundary and the CPU
//!   Argon2d v1.3 backend (`m=8192 KiB, t=1, p=1, 32-byte tag`).
//! * [`Miner`] — multi-threaded engine. Workers claim contiguous nonce
//!   ranges with one atomic `compare_exchange` per range, reuse a private
//!   316-byte header buffer (only the 8 nonce bytes change) and stop within
//!   one Argon2d call when the job cancel flag or the caller's stop flag is
//!   set.
//! * [`MinerMetrics`] — an `Arc`-shared telemetry block with
//!   `hashes_total`, rolling H/s, accepted/rejected shares, `blocks_found`,
//!   the active `job_id` and the worker `threads`.
//! * [`payout`] — validated `gram1`/`tgram1`/`rgram1` payout addresses and
//!   deterministic public coinbase outputs.
//! * [`solo`] — blocking JSON-RPC solo mining (`getblockchaininfo`,
//!   `getblocktemplate`, tip pivoting and `submitblock`).
//! * [`stratum`] — JSON-lines Stratum client (`mining.authorize`,
//!   `mining.subscribe`, `mining.notify`, `mining.getjob`, `mining.submit`)
//!   with bounded reconnect backoff. The token is read from the environment
//!   or a file by the binary and never accepted on the command line.
//! * `gpu` (non-default `gpu` feature) — the optional wgpu backend. The
//!   default build does not compile or resolve `wgpu` at all. See the crate
//!   README for the honest status of the GPU kernel.
//!
//! No consensus or cryptographic primitive is reimplemented here. The
//! `#![forbid(unsafe_code)]` attribute applies to the whole crate.

pub mod backend;
pub mod engine;
pub mod error;
pub mod job;
pub mod metrics;
pub mod payout;
pub mod solo;
pub mod stratum;
mod util;

#[cfg(feature = "gpu")]
pub mod gpu;

pub use backend::{frozen_pow_tag, tag_meets_target, CpuBackend, MinerBackend};
pub use engine::{JobHandle, Miner, MinerConfig, DEFAULT_NONCE_BATCH, MAX_THREADS};
pub use error::MinerError;
pub use job::{FoundShare, MinerEvent, MiningJob, NONCE_OFFSET};
pub use metrics::{MinerMetrics, MinerMetricsSnapshot, SharedMetrics, HASHRATE_WINDOW_SECS};
pub use payout::{
    coinbase_outputs_v1, plan_payout_values, planned_total_atoms, PayoutAddress, PayoutSpec,
};
pub use solo::{MinedBlock, SoloConfig, SoloMiner};
pub use stratum::{StratumClient, StratumConfig, StratumMiner};
pub use util::sleep_interruptible;

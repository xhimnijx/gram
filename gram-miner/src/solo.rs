//! Blocking solo JSON-RPC mining.
//!
//! Flow for one block:
//! 1. `getblockchaininfo` gives the current tip `(height, block_id)` and chain
//!    id `g`. Payout outputs are derived for `height + 1` from the validated
//!    `gram1`/`tgram1`/`rgram1` payout addresses and the subsidy.
//! 2. `getblocktemplate` returns the block skeleton and header. Every field the
//!    miner relies on (`header_hex`, `target`, `target_le`, `height`,
//!    `parent_block_id`, `timestamp`, `nonce_offset`, `mutable`, the skeleton
//!    prefix and the coinbase outputs) is cross-checked against the frozen
//!    codec before a job is spawned. If fees are non-zero and at least one
//!    payout is automatic, a second template claims the fees as well.
//! 3. The engine mines only the `u64` nonce at offset 180. While it runs,
//!    `getblockchaininfo` is polled; a changed tip cancels the job ("pivot")
//!    and the outer loop starts again from step 1. Exhausting the nonce
//!    range does the same.
//! 4. The first host-cross-checked candidate meeting the network target is
//!    patched into the skeleton with
//!    [`gram_rpc::wire::patch_block_skeleton`] and submitted with
//!    `submitblock`.
//!
//! The RPC client is the typed blocking `gram-rpc` one (HTTP/1.1,
//! `POST /rpc`); the optional bearer token is attached as an
//! `Authorization: Bearer` header and never logged.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use gram_pow::{
    encode_digest_v1, hash_pool_v1, subsidy_atoms, CoinbaseOutputV1, Header, COINBASE_V1_VERSION,
    HEADER_LEN, MAX_BLOCK_BYTES,
};
use gram_rpc::client::RpcClient;
use gram_rpc::config::BearerToken;
use gram_rpc::target::{target_hex, target_le_hex};
use gram_rpc::wire::{patch_block_skeleton, HEADER_NONCE_OFFSET};
use gram_storage::BlockBody;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::backend::{CpuBackend, MinerBackend};
use crate::engine::{Miner, MinerConfig, DEFAULT_NONCE_BATCH, MAX_THREADS};
use crate::error::MinerError;
use crate::job::{MinerEvent, MiningJob};
use crate::metrics::SharedMetrics;
use crate::payout::{coinbase_outputs_v1, PayoutSpec};
use crate::util::{decode_hex_fixed, sleep_interruptible};

/// Default interval for polling `getblockchaininfo` while mining to notice a
/// new tip.
pub const DEFAULT_TIP_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Default socket/connect/read timeout for the blocking RPC client.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(20);
/// First retry delay used by [`SoloMiner::run`] after a transient error.
pub const INITIAL_RETRY_BACKOFF: Duration = Duration::from_millis(500);
/// Maximum retry delay used by [`SoloMiner::run`].
pub const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(30);

/// Configuration for [`SoloMiner`].
#[derive(Clone, Debug)]
pub struct SoloConfig {
    /// JSON-RPC server address (HTTP `POST /rpc` on this socket).
    pub rpc_addr: SocketAddr,
    /// Optional bearer token (HTTP `Authorization: Bearer`). Never logged.
    pub bearer_token: Option<Arc<BearerToken>>,
    /// One or more validated payout specs; 1..=128 entries.
    pub payouts: Vec<PayoutSpec>,
    /// Worker threads; `0` selects the backend's/engine's automatic count.
    pub threads: usize,
    /// Nonces per atomic range claim (>= 1).
    pub nonce_batch: u64,
    /// Connect/read/write timeout for one RPC call.
    pub io_timeout: Duration,
    /// How often the tip is polled while a job is running.
    pub tip_poll_interval: Duration,
    /// First nonce tried for every template. Production uses `0`; a non-zero
    /// start is for deterministic tests with pre-computed valid nonces or for
    /// resuming a known slice of the nonce space. The range covered is
    /// `nonce_start..=u64::MAX-1` (`u64::MAX` is the exhausted sentinel).
    pub nonce_start: u64,
}

impl SoloConfig {
    /// Solo configuration with default threads/timeouts and no token.
    pub fn new(rpc_addr: SocketAddr, payouts: Vec<PayoutSpec>) -> Self {
        Self {
            rpc_addr,
            bearer_token: None,
            payouts,
            threads: 0,
            nonce_batch: DEFAULT_NONCE_BATCH,
            io_timeout: DEFAULT_IO_TIMEOUT,
            tip_poll_interval: DEFAULT_TIP_POLL_INTERVAL,
            nonce_start: 0,
        }
    }

    /// Set the first nonce tried for every template (default 0).
    pub fn with_nonce_start(mut self, nonce_start: u64) -> Self {
        self.nonce_start = nonce_start;
        self
    }

    /// Attach a bearer token.
    pub fn with_token(mut self, token: Arc<BearerToken>) -> Self {
        self.bearer_token = Some(token);
        self
    }

    /// Set the worker thread count (`0` = automatic).
    pub fn with_threads(mut self, threads: usize) -> Self {
        self.threads = threads;
        self
    }

    /// Set the nonce range batch size.
    pub fn with_nonce_batch(mut self, nonce_batch: u64) -> Self {
        self.nonce_batch = nonce_batch;
        self
    }

    /// Set the per-RPC timeout.
    pub fn with_io_timeout(mut self, io_timeout: Duration) -> Self {
        self.io_timeout = io_timeout;
        self
    }

    /// Set the tip poll interval.
    pub fn with_tip_poll_interval(mut self, interval: Duration) -> Self {
        self.tip_poll_interval = interval;
        self
    }

    /// Validate the configuration without contacting the node.
    pub fn validate(&self) -> Result<(), MinerError> {
        if self.payouts.is_empty()
            || self.payouts.len() > gram_pow::COINBASE_V1_MAX_OUTPUTS
        {
            return Err(MinerError::payout(format!(
                "payout count must be 1..={}",
                gram_pow::COINBASE_V1_MAX_OUTPUTS
            )));
        }
        if self.nonce_batch == 0 {
            return Err(MinerError::config("nonce_batch must be at least one"));
        }
        if self.threads > MAX_THREADS {
            return Err(MinerError::config(format!(
                "thread count must be at most {MAX_THREADS}"
            )));
        }
        if self.io_timeout.is_zero() {
            return Err(MinerError::config("io_timeout must be non-zero"));
        }
        if self.tip_poll_interval.is_zero() {
            return Err(MinerError::config("tip_poll_interval must be non-zero"));
        }
        if self.nonce_start == u64::MAX {
            return Err(MinerError::config(
                "nonce_start must be below u64::MAX (the exhausted sentinel)",
            ));
        }
        Ok(())
    }
}

/// Result of one accepted solo block submission.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MinedBlock {
    /// Job identifier of the template that produced the block.
    pub job_id: String,
    /// Height that was mined.
    pub height: u64,
    /// Winning nonce.
    pub nonce: u64,
    /// Frozen Argon2d tag (64 hex characters, little-endian byte order).
    pub pow_tag: String,
    /// Block id reported by `submitblock`.
    pub block_id: String,
    /// `submitblock` status (`connected`, `reorged`, `side_chain`, `orphan`).
    pub status: String,
    /// Complete canonical block body that was submitted (hex).
    pub block_hex: String,
    /// Fees included in the template.
    pub fees_total: u64,
    /// Number of coinbase payout outputs.
    pub payout_count: usize,
    /// Raw `submitblock` result object.
    pub submit_result: Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TipSnapshot {
    height: u64,
    block_id: [u8; 64],
    g: [u8; 64],
}

struct PreparedTemplate {
    job: MiningJob,
    skeleton: Arc<Vec<u8>>,
    fees_total: u64,
    payout_count: usize,
}

/// Blocking solo miner.
///
/// Call [`SoloMiner::mine_one`] for one block (or `None` when stopped) or
/// [`SoloMiner::run`] to keep mining with bounded retry backoff until the stop
/// flag is set.
pub struct SoloMiner {
    config: SoloConfig,
    client: RpcClient,
    miner: Arc<Miner>,
    metrics: SharedMetrics,
}

impl SoloMiner {
    /// Build a solo miner with the open-source CPU backend.
    pub fn new(config: SoloConfig) -> Result<Self, MinerError> {
        Self::with_backend(config, Arc::new(CpuBackend))
    }

    /// Build a solo miner with an explicit backend (for example the optional
    /// `gpu::WgpuBackend`).
    pub fn with_backend(
        config: SoloConfig,
        backend: Arc<dyn MinerBackend>,
    ) -> Result<Self, MinerError> {
        config.validate()?;
        let mut client = RpcClient::new(config.rpc_addr).with_timeout(config.io_timeout);
        if let Some(token) = &config.bearer_token {
            client = client.with_token(Arc::clone(token));
        }
        let miner = Arc::new(Miner::new(
            backend,
            MinerConfig::new(config.threads, config.nonce_batch),
        )?);
        let metrics = miner.metrics();
        Ok(Self {
            config,
            client,
            miner,
            metrics,
        })
    }

    /// Shared telemetry (`Arc<MinerMetrics>`).
    pub fn metrics(&self) -> SharedMetrics {
        Arc::clone(&self.metrics)
    }

    /// The underlying engine (for backend name / thread count).
    pub fn miner(&self) -> &Arc<Miner> {
        &self.miner
    }

    /// The configuration in force.
    pub fn config(&self) -> &SoloConfig {
        &self.config
    }

    /// Mine until one network-target-meeting block is accepted.
    ///
    /// Returns `Ok(None)` when `stop` was observed before a block was
    /// accepted. Tip changes and nonce exhaustion are handled internally by
    /// fetching a fresh template. Transient RPC failures are returned as
    /// `Err`; [`SoloMiner::run`] retries them with bounded backoff.
    pub fn mine_one(&mut self, stop: &Arc<AtomicBool>) -> Result<Option<MinedBlock>, MinerError> {
        loop {
            if stop.load(Ordering::Acquire) {
                return Ok(None);
            }
            let tip = self.tip_snapshot()?;
            let Some(template) = self.build_template(&tip, stop)? else {
                continue;
            };
            let job = template.job.clone();
            let (sender, receiver) = mpsc::channel();
            let handle = self.miner.spawn_job_with_nonce_start(
                job.clone(),
                sender,
                Some(Arc::clone(stop)),
                self.config.nonce_start,
            )?;
            let mut last_tip_poll = Instant::now();
            let poll_every = self.config.tip_poll_interval;
            let outcome: Result<Option<MinedBlock>, MinerError> = loop {
                if stop.load(Ordering::Acquire) {
                    break Ok(None);
                }
                match receiver.recv_timeout(Duration::from_millis(20)) {
                    Ok(MinerEvent::Share(share)) => {
                        if share.job_id != job.id {
                            continue;
                        }
                        if !share.network_target_met {
                            // A solo job's share target equals its network
                            // target, so this should not happen; ignore any
                            // candidate below the network target.
                            continue;
                        }
                        break self.submit_share(&template, &share);
                    }
                    Ok(MinerEvent::Failed { message, .. }) => {
                        break Err(MinerError::Backend(message));
                    }
                    Ok(MinerEvent::Exhausted { .. }) => {
                        // Refresh the template from the top of the loop.
                        break Ok(None);
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        break Err(MinerError::Io(
                            "miner workers exited without reporting a share".into(),
                        ));
                    }
                }
                if last_tip_poll.elapsed() >= poll_every {
                    last_tip_poll = Instant::now();
                    match self.tip_snapshot() {
                        Ok(new_tip) if new_tip != tip => {
                            // Tip pivot: abandon this template and refetch.
                            break Ok(None);
                        }
                        Ok(_) => {}
                        Err(error) => break Err(error),
                    }
                }
            };
            let _ = handle.cancel_and_join();
            match outcome? {
                Some(block) => return Ok(Some(block)),
                // Stop, pivot or exhaustion: the loop head decides whether to
                // continue; `stop` was checked above.
                None => continue,
            }
        }
    }

    /// Keep mining until `stop` is set.
    ///
    /// Transient errors (I/O, protocol, RPC, PoW decode) are retried with
    /// exponential backoff from 500 ms up to 30 s; a successful block resets
    /// the backoff. Configuration/payout/backend errors are returned.
    pub fn run(&mut self, stop: &Arc<AtomicBool>) -> Result<(), MinerError> {
        let mut backoff = INITIAL_RETRY_BACKOFF;
        loop {
            if stop.load(Ordering::Acquire) {
                return Ok(());
            }
            match self.mine_one(stop) {
                Ok(Some(_block)) => {
                    backoff = INITIAL_RETRY_BACKOFF;
                }
                Ok(None) => {
                    if stop.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    // Pivot or nonce exhaustion; immediately refetch.
                }
                Err(error) if error.is_transient() => {
                    if sleep_interruptible(backoff, stop) {
                        return Ok(());
                    }
                    backoff = (backoff * 2).min(MAX_RETRY_BACKOFF);
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn tip_snapshot(&mut self) -> Result<TipSnapshot, MinerError> {
        let value = self.client.call("getblockchaininfo", json!([]))?;
        let tip = value
            .get("tip")
            .and_then(Value::as_object)
            .ok_or_else(|| MinerError::protocol("getblockchaininfo: missing tip"))?;
        let height = tip
            .get("height")
            .and_then(Value::as_u64)
            .ok_or_else(|| MinerError::protocol("getblockchaininfo: missing tip.height"))?;
        let block_id = decode_hex_fixed::<64>(
            tip.get("block_id")
                .and_then(Value::as_str)
                .ok_or_else(|| MinerError::protocol("getblockchaininfo: missing tip.block_id"))?,
            "tip.block_id",
        )?;
        let g = decode_hex_fixed::<64>(
            value
                .get("g")
                .or_else(|| value.get("chain_id"))
                .and_then(Value::as_str)
                .ok_or_else(|| MinerError::protocol("getblockchaininfo: missing g"))?,
            "g",
        )?;
        Ok(TipSnapshot {
            height,
            block_id,
            g,
        })
    }

    /// Build a template for `tip.height + 1` and validate every field used for
    /// mining. Returns `Ok(None)` when the node's tip moved meanwhile.
    fn build_template(
        &mut self,
        tip: &TipSnapshot,
        stop: &Arc<AtomicBool>,
    ) -> Result<Option<PreparedTemplate>, MinerError> {
        if stop.load(Ordering::Acquire) {
            return Ok(None);
        }
        let height = tip
            .height
            .checked_add(1)
            .ok_or_else(|| MinerError::protocol("tip height overflow"))?;
        let g_pool1 = hash_pool_v1(&tip.g);
        let subsidy = subsidy_atoms(height);
        if subsidy == 0 {
            return Err(MinerError::protocol("subsidy is zero at the next height"));
        }
        let outputs = coinbase_outputs_v1(&self.config.payouts, &g_pool1, height, subsidy)?;
        let value = self.request_template(&outputs)?;
        let header = parse_header_field(&value)?;
        if header.height != height || header.parent_block_id != tip.block_id {
            return Ok(None);
        }
        let mut template = self.parse_template(&value, &header, &outputs, &g_pool1, height)?;

        // Claim fees by rebuilding the coinbase with subsidy + fees when at
        // least one payout is automatic. Explicit-only payout plans keep the
        // stated amounts and simply leave fees unclaimed (under-minting is
        // valid in pool_v1).
        let has_auto = self
            .config
            .payouts
            .iter()
            .any(|spec| spec.value_atoms.is_none());
        if template.fees_total > 0 && has_auto {
            if stop.load(Ordering::Acquire) {
                return Ok(None);
            }
            let budget = subsidy
                .checked_add(template.fees_total)
                .ok_or_else(|| MinerError::protocol("subsidy+fees overflow u64"))?;
            let outputs = coinbase_outputs_v1(&self.config.payouts, &g_pool1, height, budget)?;
            let value = self.request_template(&outputs)?;
            let header = parse_header_field(&value)?;
            if header.height != height || header.parent_block_id != tip.block_id {
                return Ok(None);
            }
            template = self.parse_template(&value, &header, &outputs, &g_pool1, height)?;
        }
        Ok(Some(template))
    }

    fn request_template(&mut self, outputs: &[CoinbaseOutputV1]) -> Result<Value, MinerError> {
        let payouts: Vec<Value> = outputs
            .iter()
            .map(|output| {
                Ok(json!({
                    "value": output.value,
                    "pk": hex::encode(encode_digest_v1(&output.pk)?),
                    "rho": output.rho,
                    "rcm": output.rcm,
                }))
            })
            .collect::<Result<Vec<_>, gram_pow::PowError>>()?;
        let value = self
            .client
            .call("getblocktemplate", json!([payouts]))?;
        Ok(value)
    }

    /// Validate a `getblocktemplate` result against the requested outputs and
    /// the frozen header codec. All consensus-adjacent fields the miner will
    /// rely on are checked here once per template.
    fn parse_template(
        &self,
        value: &Value,
        header: &Header,
        outputs: &[CoinbaseOutputV1],
        g_pool1: &gram_pow::DigestV1,
        height: u64,
    ) -> Result<PreparedTemplate, MinerError> {
        let object = value
            .as_object()
            .ok_or_else(|| MinerError::protocol("getblocktemplate: result is not an object"))?;
        let header_hex = object
            .get("header_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| MinerError::protocol("getblocktemplate: missing header_hex"))?;
        let header_bytes: [u8; HEADER_LEN] = decode_hex_fixed(header_hex, "header_hex")?;
        if header.encode() != header_bytes {
            return Err(MinerError::protocol(
                "getblocktemplate: header_hex is not the canonical header encoding",
            ));
        }
        if header.nonce != 0 {
            return Err(MinerError::protocol(
                "getblocktemplate: template nonce must be zero",
            ));
        }
        if object.get("height").and_then(Value::as_u64) != Some(height)
            || object.get("timestamp").and_then(Value::as_u64) != Some(header.timestamp)
        {
            return Err(MinerError::protocol(
                "getblocktemplate: height/timestamp disagree with the header",
            ));
        }
        if object.get("parent_block_id").and_then(Value::as_str)
            != Some(hex::encode(header.parent_block_id).as_str())
        {
            return Err(MinerError::protocol(
                "getblocktemplate: parent_block_id disagrees with the header",
            ));
        }
        if object.get("state_root").and_then(Value::as_str)
            != Some(hex::encode(header.state_root).as_str())
            || object.get("tx_root").and_then(Value::as_str)
                != Some(hex::encode(header.tx_root).as_str())
        {
            return Err(MinerError::protocol(
                "getblocktemplate: state_root/tx_root disagree with the header",
            ));
        }
        if object.get("target").and_then(Value::as_str) != Some(target_hex(&header.target).as_str())
            || object.get("target_le").and_then(Value::as_str)
                != Some(target_le_hex(&header.target).as_str())
        {
            return Err(MinerError::protocol(
                "getblocktemplate: target/target_le disagree with the header",
            ));
        }
        if object.get("header_length").and_then(Value::as_u64) != Some(HEADER_LEN as u64)
            || object.get("nonce_offset").and_then(Value::as_u64)
                != Some(HEADER_NONCE_OFFSET as u64)
        {
            return Err(MinerError::protocol(
                "getblocktemplate: header_length/nonce_offset are not the frozen values",
            ));
        }
        let mutable = object
            .get("mutable")
            .and_then(Value::as_array)
            .ok_or_else(|| MinerError::protocol("getblocktemplate: missing mutable"))?;
        if mutable.len() != 1 || mutable[0].as_str() != Some("nonce") {
            return Err(MinerError::protocol(
                "getblocktemplate: mutable must be exactly [\"nonce\"]",
            ));
        }
        let skeleton_hex = object
            .get("block_skeleton_hex")
            .and_then(Value::as_str)
            .ok_or_else(|| MinerError::protocol("getblocktemplate: missing block_skeleton_hex"))?;
        let skeleton = hex::decode(skeleton_hex)
            .map_err(|_| MinerError::protocol("getblocktemplate: block_skeleton_hex is not hex"))?;
        if skeleton.len() < HEADER_LEN || skeleton.len() > MAX_BLOCK_BYTES {
            return Err(MinerError::protocol(
                "getblocktemplate: block skeleton length is out of bounds",
            ));
        }
        if skeleton[..HEADER_LEN] != header_bytes {
            return Err(MinerError::protocol(
                "getblocktemplate: block skeleton does not start with header_hex",
            ));
        }
        if skeleton[HEADER_NONCE_OFFSET..HEADER_NONCE_OFFSET + 8] != [0u8; 8] {
            return Err(MinerError::protocol(
                "getblocktemplate: block skeleton nonce is not zero",
            ));
        }
        let fees_total = object
            .get("fees_total")
            .and_then(Value::as_u64)
            .ok_or_else(|| MinerError::protocol("getblocktemplate: missing fees_total"))?;
        let subsidy = object
            .get("subsidy")
            .and_then(Value::as_u64)
            .ok_or_else(|| MinerError::protocol("getblocktemplate: missing subsidy"))?;
        if subsidy != subsidy_atoms(height) {
            return Err(MinerError::protocol(
                "getblocktemplate: subsidy disagrees with subsidy_atoms(height)",
            ));
        }
        let reward_cap = subsidy
            .checked_add(fees_total)
            .ok_or_else(|| MinerError::protocol("getblocktemplate: subsidy+fees overflow"))?;
        let mut requested_total = 0u64;
        for output in outputs {
            if output.value == 0 {
                return Err(MinerError::payout("payout output has zero value"));
            }
            requested_total = requested_total
                .checked_add(output.value)
                .ok_or_else(|| MinerError::payout("payout total overflows u64"))?;
        }
        if requested_total > reward_cap {
            return Err(MinerError::protocol(
                "getblocktemplate: requested payouts exceed subsidy+fees",
            ));
        }
        if object.get("g_pool1").and_then(Value::as_str)
            != Some(hex::encode(encode_digest_v1(g_pool1)?).as_str())
        {
            return Err(MinerError::protocol(
                "getblocktemplate: g_pool1 disagrees with hash_pool_v1(g)",
            ));
        }
        // The node echoes the coinbase it built. It must be ours: same count
        // and same outputs (value, pk, rho, rcm).
        let coinbase = object
            .get("coinbase")
            .and_then(Value::as_object)
            .ok_or_else(|| MinerError::protocol("getblocktemplate: missing coinbase"))?;
        if coinbase.get("height").and_then(Value::as_u64) != Some(height)
            || coinbase.get("subsidy").and_then(Value::as_u64) != Some(subsidy)
            || coinbase.get("fees_total").and_then(Value::as_u64) != Some(fees_total)
        {
            return Err(MinerError::protocol(
                "getblocktemplate: coinbase header fields disagree with the template",
            ));
        }
        let echoed = coinbase
            .get("outputs")
            .and_then(Value::as_array)
            .ok_or_else(|| MinerError::protocol("getblocktemplate: missing coinbase.outputs"))?;
        if echoed.len() != outputs.len() {
            return Err(MinerError::protocol(
                "getblocktemplate: coinbase output count disagrees with the request",
            ));
        }
        for (index, (requested, got)) in outputs.iter().zip(echoed).enumerate() {
            let pk_hex = hex::encode(encode_digest_v1(&requested.pk)?);
            let same = got.get("value").and_then(Value::as_u64) == Some(requested.value)
                && got.get("pk").and_then(Value::as_str) == Some(pk_hex.as_str())
                && got.get("rho") == Some(&json!(&requested.rho))
                && got.get("rcm") == Some(&json!(&requested.rcm));
            if !same {
                return Err(MinerError::protocol(format!(
                    "getblocktemplate: coinbase output {index} disagrees with the requested payout"
                )));
            }
        }

        // The JSON echo above is not authoritative: the miner hashes the
        // 316-byte header and submits the full `block_skeleton_hex`. Decode
        // that canonical `BlockBody` and require it to carry exactly the
        // header, coinbase and transaction commitment the template claims.
        // The skeleton is what a hostile node would otherwise use to pay an
        // attacker; every disagreement is a Protocol error before any
        // Argon2d work is scheduled.
        let body = BlockBody::decode(&skeleton).map_err(|error| {
            MinerError::protocol(format!(
                "getblocktemplate: block_skeleton_hex is not a canonical BlockBody: {error}"
            ))
        })?;
        if body.header != *header {
            return Err(MinerError::protocol(
                "getblocktemplate: block skeleton header disagrees with header_hex",
            ));
        }
        let body_coinbase = body.coinbase.as_ref().ok_or_else(|| {
            MinerError::protocol("getblocktemplate: block skeleton is missing the coinbase")
        })?;
        if body_coinbase.version != COINBASE_V1_VERSION
            || body_coinbase.height != height
            || body_coinbase.subsidy != subsidy
            || body_coinbase.fees_total != fees_total
            || body_coinbase.outputs.as_slice() != outputs
        {
            return Err(MinerError::protocol(
                "getblocktemplate: block skeleton coinbase disagrees with the template or the requested payouts",
            ));
        }
        let body_txids = body.txids_in_block_order().map_err(|error| {
            MinerError::protocol(format!(
                "getblocktemplate: block skeleton txids cannot be derived: {error}"
            ))
        })?;
        if header.tx_root != gram_pow::tx_merkle_root(&body_txids) {
            return Err(MinerError::protocol(
                "getblocktemplate: header tx_root is not tx_merkle_root(coinbase_id || txids) of the block skeleton",
            ));
        }
        if let Some(regular_count) = object.get("regular_count").and_then(Value::as_u64) {
            if regular_count != body.transactions.len() as u64 {
                return Err(MinerError::protocol(
                    "getblocktemplate: regular_count disagrees with the block skeleton",
                ));
            }
        }

        let job_id = format!(
            "solo-{height}-{}",
            hex::encode(&header.parent_block_id[..8])
        );
        let job = MiningJob::new(
            job_id,
            header_bytes,
            header.target,
            header.target,
            None,
        )?;
        Ok(PreparedTemplate {
            job,
            skeleton: Arc::new(skeleton),
            fees_total,
            payout_count: outputs.len(),
        })
    }

    fn submit_share(
        &mut self,
        template: &PreparedTemplate,
        share: &crate::job::FoundShare,
    ) -> Result<Option<MinedBlock>, MinerError> {
        let skeleton = patch_block_skeleton(&template.skeleton, share.nonce, None)
            .map_err(|error| MinerError::protocol(format!("patch block skeleton: {error}")))?;
        let block_hex = hex::encode(&skeleton);
        let response = self.client.call("submitblock", json!([block_hex]));
        match response {
            Ok(value) => {
                let accepted = value.get("accepted").and_then(Value::as_bool) == Some(true);
                if !accepted {
                    self.metrics.record_share_rejected();
                    return Err(MinerError::Rpc {
                        code: -32012,
                        message: format!("submitblock did not accept the block: {value}"),
                    });
                }
                self.metrics.record_share_accepted();
                Ok(Some(MinedBlock {
                    job_id: template.job.id.clone(),
                    height: value
                        .get("height")
                        .and_then(Value::as_u64)
                        .unwrap_or(template.job.height),
                    nonce: share.nonce,
                    pow_tag: hex::encode(share.pow_tag),
                    block_id: value
                        .get("block_id")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    status: value
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string(),
                    block_hex,
                    fees_total: template.fees_total,
                    payout_count: template.payout_count,
                    submit_result: value,
                }))
            }
            Err(error) => {
                self.metrics.record_share_rejected();
                Err(error.into())
            }
        }
    }
}

fn parse_header_field(value: &Value) -> Result<Header, MinerError> {
    let header_hex = value
        .get("header_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| MinerError::protocol("getblocktemplate: missing header_hex"))?;
    let bytes: [u8; HEADER_LEN] = decode_hex_fixed(header_hex, "header_hex")?;
    Ok(Header::decode(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_rejects_empty_payouts_and_zero_batch() {
        let addr: SocketAddr = "127.0.0.1:8545".parse().unwrap();
        let config = SoloConfig::new(addr, Vec::new());
        assert!(config.validate().is_err());
        let config = SoloConfig {
            nonce_batch: 0,
            ..SoloConfig::new(addr, Vec::new())
        };
        assert!(config.validate().is_err());
    }
}

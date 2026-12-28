//! Pure-std Stratum/P2Pool-style JSON-lines TCP server for `gram-pow`.
//!
//! Wire summary (one JSON object per line, LF terminated):
//!
//! * request: `{"id":<id>,"method":"...","params":[...]}` (a `jsonrpc` member is ignored)
//! * response: `{"id":<id>,"result":<value>,"error":null|{code,message,data}}`
//! * notification: `{"id":null,"method":"mining.notify","params":[job_id, prevhash_hex, header_hex, share_target_hex, network_target_hex, height, expires_at, payout_count, clean_jobs]}`
//!
//! Methods: `mining.subscribe`, `mining.authorize`, `mining.getjob`,
//! `mining.submit`, `mining.suggest_difficulty`, `p2pool.get_payouts`,
//! `p2pool.set_payouts`.
//!
//! A job is fresh only while it is the current job, not expired, and the
//! backend tip is still its parent. Shares are hashed with the frozen
//! `gram_pow::Header::pow_tag` (Argon2d) and compared to an easier *share
//! target* derived by multiplying the network target; a share that meets the
//! network target is submitted as a block. This module never reimplements
//! proof-of-work.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use gram_pow::{CoinbaseOutputV1, U256Bytes};
use serde_json::{json, Map, Value};

use crate::backend::{BlockTemplateData, RpcBackend};
use crate::clock::RpcClock;
use crate::config::StratumConfig;
use crate::error::{RpcError, ServerError};
use crate::format;
use crate::jsonrpc::{json_depth_exceeds, parse_payouts};
use crate::target::{meets_target, share_target, target_hex};
use crate::util::{constant_time_eq, digest_hex, encode_hex};
use crate::wire::{patch_block_skeleton, HEADER_NONCE_OFFSET};

/// Error code for a share whose job is unknown, superseded, expired or built
/// on a different tip.
pub const ERR_STALE_JOB: i64 = -32021;
/// Error code for a share whose frozen Argon2d tag does not meet share target.
pub const ERR_LOW_DIFFICULTY: i64 = -32022;
/// Error code for a share that met the network target but failed block
/// validation/connection.
pub const ERR_BLOCK_REJECTED: i64 = -32023;
/// Error code for a replayed `(job_id, nonce)` share.
pub const ERR_DUPLICATE_SHARE: i64 = -32024;

const READ_CHUNK: usize = 4096;
/// Per-job accepted-nonce cap; a fresh job starts empty.
pub const MAX_ACCEPTED_NONCES: usize = 65_536;
/// Per-job in-flight verification cap (R2-MEDIUM-2).
pub const MAX_INFLIGHT_NONCES: usize = 1024;

/// Immutable job data shared by all in-flight shares via `Arc` (O(1) clone).
#[derive(Clone)]
struct StratumJobTemplate {
    id: String,
    template: BlockTemplateData,
    share_target: U256Bytes,
    expires_at: u64,
}

/// Mutable per-job share bookkeeping. `accepted_nonces` contains ONLY nonces
/// that passed the frozen Argon2d share-target check (never invalid shares).
/// `inflight_nonces` is the pre-Argon2 replay guard and is always cleaned up.
struct StratumJob {
    template: Arc<StratumJobTemplate>,
    accepted_nonces: HashSet<u64>,
    inflight_nonces: HashSet<u64>,
}

impl StratumJob {
    fn new(template: Arc<StratumJobTemplate>) -> Self {
        Self {
            template,
            accepted_nonces: HashSet::new(),
            inflight_nonces: HashSet::new(),
        }
    }
}

struct JobState {
    current: Option<StratumJob>,
    next_job: u64,
    payouts: Vec<CoinbaseOutputV1>,
}

struct StratumShared {
    stop: AtomicBool,
    active: AtomicUsize,
    jobs: Mutex<JobState>,
    next_session: AtomicU64,
    accepted_shares: AtomicU64,
    blocks_found: AtomicU64,
}

impl StratumShared {
    fn acquire(&self, max: usize) -> bool {
        let mut current = self.active.load(Ordering::Acquire);
        loop {
            if current >= max {
                return false;
            }
            match self.active.compare_exchange_weak(
                current,
                current.saturating_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    fn release(&self) {
        let mut current = self.active.load(Ordering::Acquire);
        loop {
            if current == 0 {
                return;
            }
            match self.active.compare_exchange_weak(
                current,
                current - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }

    fn lock_jobs(&self) -> MutexGuard<'_, JobState> {
        self.jobs.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

struct Guard {
    shared: Arc<StratumShared>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.shared.release();
    }
}

/// A bound Stratum server, not yet accepting.
pub struct StratumServer {
    listener: TcpListener,
    config: StratumConfig,
    backend: Arc<dyn RpcBackend>,
    clock: Arc<dyn RpcClock>,
}

impl StratumServer {
    pub fn bind(
        config: StratumConfig,
        backend: Arc<dyn RpcBackend>,
        clock: Arc<dyn RpcClock>,
    ) -> Result<Self, ServerError> {
        config.validate()?;
        let listener = TcpListener::bind(config.bind_addr)?;
        Ok(Self {
            listener,
            config,
            backend,
            clock,
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn run(self) -> Result<StratumServerHandle, ServerError> {
        let StratumServer {
            listener,
            config,
            backend,
            clock,
        } = self;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;
        let shared = Arc::new(StratumShared {
            stop: AtomicBool::new(false),
            active: AtomicUsize::new(0),
            jobs: Mutex::new(JobState {
                current: None,
                next_job: 0,
                payouts: config.payouts.clone(),
            }),
            next_session: AtomicU64::new(1),
            accepted_shares: AtomicU64::new(0),
            blocks_found: AtomicU64::new(0),
        });
        let shared_accept = shared.clone();
        let join = thread::Builder::new()
            .name("gram-stratum-accept".into())
            .spawn(move || accept_loop(listener, config, backend, clock, shared_accept))
            .map_err(|error| ServerError::Thread(error.to_string()))?;
        Ok(StratumServerHandle {
            shared,
            join: Some(join),
            local_addr,
        })
    }
}

/// Running Stratum server handle. Dropping it stops and joins the server.
pub struct StratumServerHandle {
    shared: Arc<StratumShared>,
    join: Option<JoinHandle<()>>,
    local_addr: SocketAddr,
}

impl StratumServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stop(&self) {
        self.shared.stop.store(true, Ordering::SeqCst);
    }

    pub fn accepted_shares(&self) -> u64 {
        self.shared.accepted_shares.load(Ordering::SeqCst)
    }

    pub fn blocks_found(&self) -> u64 {
        self.shared.blocks_found.load(Ordering::SeqCst)
    }

    pub fn active_connections(&self) -> usize {
        self.shared.active.load(Ordering::SeqCst)
    }

    pub fn wait(mut self) -> std::thread::Result<()> {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            join.join()
        } else {
            Ok(())
        }
    }

    pub fn shutdown(self) -> std::thread::Result<()> {
        self.wait()
    }
}

impl Drop for StratumServerHandle {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn accept_loop(
    listener: TcpListener,
    config: StratumConfig,
    backend: Arc<dyn RpcBackend>,
    clock: Arc<dyn RpcClock>,
    shared: Arc<StratumShared>,
) {
    let mut handles: Vec<JoinHandle<()>> = Vec::new();
    while !shared.stop.load(Ordering::SeqCst) {
        let mut index = 0;
        while index < handles.len() {
            if handles[index].is_finished() {
                let handle = handles.swap_remove(index);
                let _ = handle.join();
            } else {
                index += 1;
            }
        }
        match listener.accept() {
            Ok((mut stream, _peer_addr)) => {
                if !shared.acquire(config.max_connections) {
                    let _ = stream.set_nonblocking(true);
                    let _ = stream.write_all(
                        b"{\"id\":null,\"result\":null,\"error\":{\"code\":-32013,\"message\":\"server connection limit reached\"}}\n",
                    );
                    continue;
                }
                let guard = Guard {
                    shared: shared.clone(),
                };
                let configured = stream.set_nonblocking(false).is_ok()
                    && stream.set_nodelay(true).is_ok()
                    && stream.set_read_timeout(Some(config.read_timeout)).is_ok()
                    && stream.set_write_timeout(Some(config.write_timeout)).is_ok();
                if !configured {
                    drop(guard);
                    continue;
                }
                let backend_conn = backend.clone();
                let clock_conn = clock.clone();
                let config_conn = config.clone();
                let shared_conn = shared.clone();
                let spawned = thread::Builder::new()
                    .name("gram-stratum-conn".into())
                    .spawn(move || {
                        let _guard = guard;
                        let _ = serve_connection(
                            stream,
                            &*backend_conn,
                            &*clock_conn,
                            &config_conn,
                            &shared_conn,
                        );
                    });
                if let Ok(handle) = spawned {
                    handles.push(handle);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
    for handle in handles {
        let _ = handle.join();
    }
}

struct TokenBucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last: u64,
}

impl TokenBucket {
    fn new(capacity: u32, refill_per_sec: u32, now: u64) -> Self {
        Self {
            tokens: capacity as f64,
            capacity: capacity as f64,
            refill_per_sec: refill_per_sec as f64,
            last: now,
        }
    }

    fn allow(&mut self, now: u64) -> bool {
        if now > self.last {
            let elapsed = now - self.last;
            self.tokens = (self.tokens + elapsed as f64 * self.refill_per_sec).min(self.capacity);
            self.last = now;
        } else if now < self.last {
            self.last = now;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

struct Session {
    session_id: u64,
    subscribed: bool,
    /// True when the connection presented the configured bearer token (or when
    /// no token is configured).
    token_ok: bool,
    request_bucket: TokenBucket,
    share_bucket: TokenBucket,
}

struct MethodOutcome {
    result: Value,
    notifications: Vec<Value>,
}

fn plain(result: Value) -> MethodOutcome {
    MethodOutcome {
        result,
        notifications: Vec::new(),
    }
}

fn ok(result: Value) -> Result<MethodOutcome, RpcError> {
    Ok(plain(result))
}

fn stratum_success(id: Value, result: Value) -> Value {
    json!({"id": id, "result": result, "error": Value::Null})
}

fn stratum_error(id: Value, error: &RpcError) -> Value {
    json!({"id": id, "result": Value::Null, "error": error.to_json()})
}

fn job_params(job: &StratumJobTemplate) -> Value {
    json!([
        job.id,
        encode_hex(&job.template.header.parent_block_id),
        encode_hex(&job.template.header.encode()),
        target_hex(&job.share_target),
        target_hex(&job.template.header.target),
        job.template.header.height,
        job.expires_at,
        job.template.coinbase.outputs.len(),
        true,
    ])
}

fn job_object(job: &StratumJobTemplate) -> Value {
    json!({
        "job_id": job.id,
        "prevhash": encode_hex(&job.template.header.parent_block_id),
        "header_hex": encode_hex(&job.template.header.encode()),
        "share_target": target_hex(&job.share_target),
        "network_target": target_hex(&job.template.header.target),
        "height": job.template.header.height,
        "expires_at": job.expires_at,
        "payout_count": job.template.coinbase.outputs.len(),
        "mutable": ["nonce"],
        "nonce_offset": HEADER_NONCE_OFFSET,
        "max_regular_txs": job.template.max_regular_txs,
        "max_block_bytes": job.template.max_block_bytes,
        "regular_tx_count": job.template.regular_count,
        "selected_bytes": job.template.selected_bytes,
        "fees_total": job.template.fees_total,
        "subsidy": job.template.subsidy,
        "block_skeleton_len": job.template.block_skeleton.len(),
    })
}

fn notify_message(job: &StratumJobTemplate) -> Value {
    json!({
        "id": Value::Null,
        "method": "mining.notify",
        "params": job_params(job),
    })
}

fn stale_error(detail: &str) -> RpcError {
    RpcError::new(ERR_STALE_JOB, "stale share").with_data(json!({
        "reason": "stale",
        "detail": detail,
    }))
}

fn invalid_share_error(pow_tag: &[u8; 32], wanted: &U256Bytes) -> RpcError {
    RpcError::new(
        ERR_LOW_DIFFICULTY,
        "invalid share: low difficulty share does not meet share target",
    )
    .with_data(json!({
        "reason": "low_difficulty",
        "share_target": target_hex(wanted),
        "pow_tag": encode_hex(pow_tag),
    }))
}

fn payout_json(output: &CoinbaseOutputV1) -> Value {
    json!({
        "value": output.value,
        "pk": digest_hex(&output.pk),
        "rho": output.rho,
        "rcm": output.rcm,
    })
}

fn parse_job_id(value: &Value) -> Result<String, RpcError> {
    match value {
        Value::String(text) if !text.is_empty() && text.len() <= 64 => Ok(text.clone()),
        Value::Number(number) => Ok(number.to_string()),
        _ => Err(RpcError::invalid_params("job_id must be a non-empty string")),
    }
}

fn parse_nonce(value: &Value) -> Result<u64, RpcError> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| RpcError::invalid_params("nonce must be a u64")),
        Value::String(text) => {
            let hex = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")).unwrap_or(text);
            if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(RpcError::invalid_params(
                    "nonce string must be at most 16 hexadecimal digits",
                ));
            }
            u64::from_str_radix(hex, 16)
                .map_err(|_| RpcError::invalid_params("invalid hexadecimal nonce"))
        }
        _ => Err(RpcError::invalid_params("nonce must be a number or hex string")),
    }
}

fn check_object_keys(map: &Map<String, Value>, allowed: &[&str]) -> Result<(), RpcError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(RpcError::invalid_params(format!(
                "unknown parameter: {}",
                if key.len() <= 40 { key.as_str() } else { "name too long" }
            )));
        }
    }
    Ok(())
}

struct SubmitParams {
    job_id: String,
    nonce: u64,
}

fn parse_submit_params(params: Option<&Value>) -> Result<SubmitParams, RpcError> {
    match params {
        Some(Value::Object(map)) => {
            check_object_keys(map, &["job_id", "nonce", "worker"])?;
            let job_id = parse_job_id(
                map.get("job_id")
                    .ok_or_else(|| RpcError::invalid_params("missing job_id"))?,
            )?;
            let nonce = parse_nonce(
                map.get("nonce")
                    .ok_or_else(|| RpcError::invalid_params("missing nonce"))?,
            )?;
            if let Some(worker) = map.get("worker") {
                if !worker.is_string() {
                    return Err(RpcError::invalid_params("worker must be a string"));
                }
            }
            Ok(SubmitParams { job_id, nonce })
        }
        Some(Value::Array(array)) => {
            let (job_value, nonce_value) = match array.len() {
                2 => (&array[0], &array[1]),
                // Standard-ish [worker, job_id, extranonce2, ntime, nonce].
                5 => (&array[1], &array[4]),
                _ => {
                    return Err(RpcError::invalid_params(
                        "mining.submit expects {\"job_id\",\"nonce\"}, [job_id, nonce] or the 5-element Stratum form",
                    ))
                }
            };
            Ok(SubmitParams {
                job_id: parse_job_id(job_value)?,
                nonce: parse_nonce(nonce_value)?,
            })
        }
        _ => Err(RpcError::invalid_params(
            "mining.submit expects parameters",
        )),
    }
}

fn parse_subscribe_payouts(params: Option<&Value>) -> Result<Vec<CoinbaseOutputV1>, RpcError> {
    match params {
        Some(Value::Object(map)) => {
            check_object_keys(map, &["payouts"])?;
            parse_payouts(
                map.get("payouts")
                    .ok_or_else(|| RpcError::invalid_params("missing payouts"))?,
            )
        }
        Some(Value::Array(array)) => {
            if array.len() == 1 && array[0].is_array() {
                parse_payouts(&array[0])
            } else {
                parse_payouts(&Value::Array(array.clone()))
            }
        }
        _ => Err(RpcError::invalid_params(
            "payouts must be a 1..=128 element array",
        )),
    }
}

fn ensure_job(
    shared: &Arc<StratumShared>,
    backend: &dyn RpcBackend,
    clock: &dyn RpcClock,
    config: &StratumConfig,
    refresh: bool,
) -> Result<Arc<StratumJobTemplate>, RpcError> {
    let now = clock.now_secs();
    let tip = backend.get_blockchain_info()?;
    let mut state = shared.lock_jobs();
    let need_new = refresh
        || match &state.current {
            None => true,
            Some(job) => {
                let template = &job.template;
                now > template.expires_at
                    || template.template.header.height != tip.tip.height.saturating_add(1)
                    || template.template.header.parent_block_id != tip.tip.block_id
            }
        };
    if !need_new {
        if let Some(job) = &state.current {
            return Ok(Arc::clone(&job.template));
        }
    }
    let payouts = state.payouts.clone();
    // Hold the job lock while building: this serializes template construction
    // across connections so jobs are strictly ordered. The node never calls
    // back into the Stratum server, so there is no lock inversion.
    let template = backend.get_block_template(&payouts)?;
    let derived_share_target = share_target(&template.header.target, config.share_target_multiplier)
        .ok_or_else(|| RpcError::internal("could not derive a valid share target"))?;
    let sequence = state.next_job;
    state.next_job = sequence.wrapping_add(1);
    let template = Arc::new(StratumJobTemplate {
        id: format!("{sequence:016x}"),
        template,
        share_target: derived_share_target,
        expires_at: now.saturating_add(config.job_max_age_secs),
    });
    state.current = Some(StratumJob::new(Arc::clone(&template)));
    Ok(template)
}

fn duplicate_share_error(job_id: &str, nonce: u64) -> RpcError {
    RpcError::new(
        ERR_DUPLICATE_SHARE,
        "duplicate share: nonce already accepted or in flight for this job",
    )
    .with_data(json!({
        "reason": "duplicate",
        "job_id": job_id,
        "nonce": nonce,
    }))
}

/// Always clean the in-flight marker for this exact job template. If the job
/// was replaced meanwhile its whole state (including the set) is already gone.
fn remove_inflight(shared: &Arc<StratumShared>, template_id: &str, nonce: u64) {
    let mut state = shared.lock_jobs();
    if let Some(job) = state.current.as_mut() {
        if job.template.id == template_id {
            job.inflight_nonces.remove(&nonce);
        }
    }
}

fn handle_line(
    line: &str,
    backend: &dyn RpcBackend,
    clock: &dyn RpcClock,
    config: &StratumConfig,
    shared: &Arc<StratumShared>,
    session: &mut Session,
) -> Vec<Value> {
    let now = clock.now_secs();
    // Charge one request token before parsing any JSON. A flood of malformed
    // lines is therefore bounded exactly like valid requests.
    if !session.request_bucket.allow(now) {
        return vec![stratum_error(
            Value::Null,
            &RpcError::rate_limited("stratum request rate limit exceeded"),
        )];
    }
    if line.len() > config.max_line_bytes || json_depth_exceeds(line.as_bytes(), 32) {
        return vec![stratum_error(
            Value::Null,
            &RpcError::invalid_request("line too long or nested too deeply"),
        )];
    }
    let value: Value = match serde_json::from_str(line) {
        Ok(value) => value,
        Err(error) => {
            return vec![stratum_error(
                Value::Null,
                &RpcError::parse_error(format!("invalid JSON: {error}")),
            )]
        }
    };
    let Some(object) = value.as_object() else {
        return vec![stratum_error(
            Value::Null,
            &RpcError::invalid_request("request must be a JSON object"),
        )];
    };
    let id_present = object.contains_key("id");
    let id = object.get("id").cloned().unwrap_or(Value::Null);
    let id_valid = match object.get("id") {
        None | Some(Value::Null) => true,
        Some(Value::String(text)) => text.len() <= 128,
        Some(Value::Number(number)) => number.is_i64() || number.is_u64(),
        _ => false,
    };
    if !id_valid {
        return vec![stratum_error(
            Value::Null,
            &RpcError::invalid_request("invalid request id"),
        )];
    }
    let method = match object.get("method") {
        Some(Value::String(method)) if !method.is_empty() && method.len() <= 64 => method.clone(),
        _ => {
            return vec![stratum_error(
                if id_present { id } else { Value::Null },
                &RpcError::invalid_request("method must be a non-empty string"),
            )]
        }
    };
    let params = object.get("params");
    if let Some(extra) = params {
        if !extra.is_array() && !extra.is_object() && !extra.is_null() {
            return vec![stratum_error(
                if id_present { id } else { Value::Null },
                &RpcError::invalid_params("params must be an array or object"),
            )];
        }
    }

    let token_required = config.bearer_token.is_some();
    // HIGH-6: when a token is configured, ONLY mining.authorize is reachable
    // before authorization. subscribe, getjob, submit and both payout methods
    // (and every unknown method) are rejected with -32001.
    if token_required && !session.token_ok && method != "mining.authorize" {
        return if id_present {
            vec![stratum_error(id, &RpcError::unauthorized())]
        } else {
            Vec::new()
        };
    }
    let outcome: Result<MethodOutcome, RpcError> = match method.as_str() {
        "mining.subscribe" => {
            session.subscribed = true;
            // Build a job before acknowledging subscription so the client can
            // rely on the notification that follows.
            match ensure_job(shared, backend, clock, config, false) {
                Ok(job) => {
                    let sid = format!("{:08x}", session.session_id);
                    Ok(MethodOutcome {
                        result: json!([
                            [
                                ["mining.notify", sid],
                                ["mining.set_difficulty", sid],
                            ],
                            sid,
                            0
                        ]),
                        notifications: vec![notify_message(&job)],
                    })
                }
                Err(error) => Err(error),
            }
        }
        "mining.authorize" => {
            let password = match params {
                Some(Value::Array(array)) => {
                    if array.len() < 2 {
                        return vec![stratum_error(
                            if id_present { id } else { Value::Null },
                            &RpcError::invalid_params("mining.authorize expects [worker, password]"),
                        )];
                    }
                    array[1].as_str().map(|text| text.to_string())
                }
                Some(Value::Object(map)) => match check_object_keys(map, &["password", "worker"]) {
                    Ok(()) => map.get("password").and_then(Value::as_str).map(str::to_string),
                    Err(error) => {
                        return vec![stratum_error(
                            if id_present { id } else { Value::Null },
                            &error,
                        )]
                    }
                },
                _ => None,
            };
            let accepted = match (&config.bearer_token, password) {
                (None, _) => true,
                (Some(token), Some(password)) => {
                    constant_time_eq(token.as_bytes(), password.as_bytes())
                }
                (Some(_), None) => false,
            };
            session.token_ok = accepted;
            ok(Value::Bool(accepted))
        }
        "mining.getjob" => {
            if !session.subscribed {
                Err(RpcError::invalid_request("not subscribed"))
            } else if token_required && !session.token_ok {
                Err(RpcError::unauthorized())
            } else {
                let refresh = match params {
                    None | Some(Value::Null) => false,
                    Some(Value::Array(array)) if array.len() <= 1 => {
                        array.first().map(|value| value.as_bool().unwrap_or(false)).unwrap_or(false)
                    }
                    Some(Value::Object(map)) => {
                        if let Err(error) = check_object_keys(map, &["refresh"]) {
                            return vec![stratum_error(
                                if id_present { id } else { Value::Null },
                                &error,
                            )];
                        }
                        map.get("refresh").and_then(Value::as_bool).unwrap_or(false)
                    }
                    _ => false,
                };
                match ensure_job(shared, backend, clock, config, refresh) {
                    Ok(job) => ok(job_object(&job)),
                    Err(error) => Err(error),
                }
            }
        }
        "mining.submit" => {
            if !session.subscribed {
                Err(RpcError::invalid_request("not subscribed"))
            } else if !session.share_bucket.allow(now) {
                Err(RpcError::rate_limited("share rate limit exceeded"))
            } else {
                match parse_submit_params(params) {
                    Err(error) => Err(error),
                    Ok(submit) => {
                        // Section 1 (brief lock, O(1)): validate the job, reject
                        // accepted/in-flight replay, cap accepted and in-flight
                        // tables, mark in-flight and clone only the Arc template.
                        let reserved: Result<Arc<StratumJobTemplate>, RpcError> = {
                            let mut state = shared.lock_jobs();
                            match state.current.as_mut() {
                                None => Err(stale_error("no current job")),
                                Some(job) => {
                                    let template = Arc::clone(&job.template);
                                    if template.id != submit.job_id {
                                        Err(stale_error("job is unknown or superseded"))
                                    } else if now > template.expires_at {
                                        Err(stale_error("job has expired"))
                                    } else if job.accepted_nonces.contains(&submit.nonce)
                                        || job.inflight_nonces.contains(&submit.nonce)
                                    {
                                        Err(duplicate_share_error(&submit.job_id, submit.nonce))
                                    } else if job.accepted_nonces.len() >= MAX_ACCEPTED_NONCES
                                        || job.inflight_nonces.len() >= MAX_INFLIGHT_NONCES
                                    {
                                        Err(RpcError::rate_limited(
                                            "job share table limit exceeded",
                                        ))
                                    } else {
                                        job.inflight_nonces.insert(submit.nonce);
                                        Ok(template)
                                    }
                                }
                            }
                        };
                        match reserved {
                            Err(error) => Err(error),
                            Ok(template) => {
                                // The tip must still be the parent the job was
                                // built on, otherwise this share is stale even
                                // if the id was never replaced.
                                let tip_check = backend.get_blockchain_info();
                                let stale_tip = match &tip_check {
                                    Ok(info) => {
                                        info.tip.height.saturating_add(1)
                                            != template.template.header.height
                                            || info.tip.block_id
                                                != template.template.header.parent_block_id
                                    }
                                    Err(_) => false,
                                };
                                if let Err(error) = tip_check {
                                    remove_inflight(shared, &template.id, submit.nonce);
                                    Err(error)
                                } else if stale_tip {
                                    remove_inflight(shared, &template.id, submit.nonce);
                                    Err(stale_error(
                                        "chain tip changed since the job was issued",
                                    ))
                                } else {
                                    // Section 2 (no job/storage/mempool locks):
                                    // frozen Argon2d share-target check.
                                    let mut header = template.template.header.clone();
                                    header.nonce = submit.nonce;
                                    let pow_tag = match header.pow_tag() {
                                        Ok(tag) => tag,
                                        Err(error) => {
                                            remove_inflight(shared, &template.id, submit.nonce);
                                            return vec![stratum_error(
                                                if id_present { id } else { Value::Null },
                                                &RpcError::new(
                                                    ERR_LOW_DIFFICULTY,
                                                    format!("invalid share header: {error}"),
                                                ),
                                            )];
                                        }
                                    };
                                    if !meets_target(&pow_tag, &template.share_target) {
                                        // Invalid share: never enters accepted_nonces.
                                        remove_inflight(shared, &template.id, submit.nonce);
                                        let error =
                                            invalid_share_error(&pow_tag, &template.share_target);
                                        Err(error)
                                    } else {
                                        let network_met = meets_target(
                                            &pow_tag,
                                            &template.template.header.target,
                                        );
                                        let mut result = json!({
                                            "accepted": true,
                                            "job_id": template.id,
                                            "nonce": submit.nonce,
                                            "network_target_met": network_met,
                                            "share_target_met": true,
                                            "share_target": target_hex(&template.share_target),
                                            "payout_count": template.template.coinbase.outputs.len(),
                                        });
                                        if network_met {
                                            let raw = match patch_block_skeleton(
                                                &template.template.block_skeleton,
                                                submit.nonce,
                                                None,
                                            ) {
                                                Ok(raw) => raw,
                                                Err(error) => {
                                                    remove_inflight(
                                                        shared,
                                                        &template.id,
                                                        submit.nonce,
                                                    );
                                                    return vec![stratum_error(
                                                        if id_present { id } else { Value::Null },
                                                        &error,
                                                    )];
                                                }
                                            };
                                            match backend.submit_block(&raw) {
                                                Ok(submitted) => {
                                                    shared
                                                        .blocks_found
                                                        .fetch_add(1, Ordering::SeqCst);
                                                    result["block"] =
                                                        format::submit_block_json(&submitted);
                                                }
                                                Err(error) => {
                                                    remove_inflight(
                                                        shared,
                                                        &template.id,
                                                        submit.nonce,
                                                    );
                                                    let data = error.data.clone().unwrap_or_else(
                                                        || json!({"code": error.code}),
                                                    );
                                                    return vec![stratum_error(
                                                        if id_present { id } else { Value::Null },
                                                        &RpcError::new(
                                                            ERR_BLOCK_REJECTED,
                                                            format!(
                                                                "block rejected on share submission: {}",
                                                                error.message
                                                            ),
                                                        )
                                                        .with_data(data),
                                                    )];
                                                }
                                            }
                                        }
                                        // Section 3: reacquire, ALWAYS clear the
                                        // in-flight marker, and only now (after
                                        // meets_target passed) recheck the accepted
                                        // cap/duplicate and insert accepted.
                                        let committed: Result<(), RpcError> = {
                                            let mut state = shared.lock_jobs();
                                            match state.current.as_mut() {
                                                Some(job)
                                                    if job.template.id == template.id =>
                                                {
                                                    job.inflight_nonces.remove(&submit.nonce);
                                                    if job.accepted_nonces.contains(&submit.nonce)
                                                    {
                                                        Err(duplicate_share_error(
                                                            &submit.job_id,
                                                            submit.nonce,
                                                        ))
                                                    } else if job.accepted_nonces.len()
                                                        >= MAX_ACCEPTED_NONCES
                                                    {
                                                        Err(RpcError::rate_limited(
                                                            "job accepted share table limit exceeded",
                                                        ))
                                                    } else {
                                                        job.accepted_nonces.insert(submit.nonce);
                                                        Ok(())
                                                    }
                                                }
                                                _ => Err(stale_error(
                                                    "job superseded while share was being verified",
                                                )),
                                            }
                                        };
                                        match committed {
                                            Ok(()) => {
                                                shared
                                                    .accepted_shares
                                                    .fetch_add(1, Ordering::SeqCst);
                                                ok(result)
                                            }
                                            Err(error) => Err(error),
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        "p2pool.set_payouts" | "mining.set_payouts" => {
            if token_required && !session.token_ok {
                Err(RpcError::unauthorized())
            } else {
                match parse_subscribe_payouts(params) {
                    Err(error) => Err(error),
                    Ok(payouts) => {
                        {
                            let mut state = shared.lock_jobs();
                            state.payouts = payouts;
                            state.current = None;
                        }
                        match ensure_job(shared, backend, clock, config, true) {
                            Ok(_) => ok(Value::Bool(true)),
                            Err(error) => Err(error),
                        }
                    }
                }
            }
        }
        "p2pool.get_payouts" | "mining.get_payouts" => {
            let payouts = shared.lock_jobs().payouts.clone();
            ok(Value::Array(payouts.iter().map(payout_json).collect()))
        }
        "mining.suggest_difficulty" => ok(Value::Bool(true)),
        other => Err(RpcError::method_not_found(other)),
    };

    let mut outgoing = Vec::new();
    match outcome {
        Ok(outcome) => {
            if id_present {
                outgoing.push(stratum_success(id, outcome.result));
            }
            outgoing.extend(outcome.notifications);
        }
        Err(error) => {
            if id_present {
                outgoing.push(stratum_error(id, &error));
            }
        }
    }
    outgoing
}

fn write_value(stream: &mut TcpStream, value: &Value) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(value)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    bytes.push(b'\n');
    stream.write_all(&bytes)?;
    stream.flush()
}

fn serve_connection(
    mut stream: TcpStream,
    backend: &dyn RpcBackend,
    clock: &dyn RpcClock,
    config: &StratumConfig,
    shared: &Arc<StratumShared>,
) -> std::io::Result<()> {
    let now = clock.now_secs();
    let mut session = Session {
        session_id: shared.next_session.fetch_add(1, Ordering::SeqCst),
        subscribed: false,
        token_ok: config.bearer_token.is_none(),
        request_bucket: TokenBucket::new(
            config.request_rate_burst,
            config.request_rate_refill_per_sec,
            now,
        ),
        share_bucket: TokenBucket::new(
            config.share_rate_burst,
            config.share_rate_refill_per_sec,
            now,
        ),
    };
    let mut incoming: Vec<u8> = Vec::with_capacity(1024);
    let mut served: u64 = 0;
    loop {
        if shared.stop.load(Ordering::SeqCst) {
            return Ok(());
        }
        let newline = incoming.iter().position(|&byte| byte == b'\n');
        let Some(position) = newline else {
            if incoming.len() > config.max_line_bytes {
                let error = RpcError::invalid_request("stratum line exceeds max_line_bytes");
                let _ = write_value(&mut stream, &stratum_error(Value::Null, &error));
                return Ok(());
            }
            let mut chunk = [0u8; READ_CHUNK];
            match stream.read(&mut chunk) {
                Ok(0) => return Ok(()),
                Ok(read) => {
                    incoming.extend_from_slice(&chunk[..read]);
                    continue;
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut =>
                {
                    continue
                }
                Err(_) => return Ok(()),
            }
        };
        let mut line: Vec<u8> = incoming.drain(..=position).collect();
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.is_empty() {
            continue;
        }
        if line.len() > config.max_line_bytes {
            let error = RpcError::invalid_request("stratum line exceeds max_line_bytes");
            let _ = write_value(&mut stream, &stratum_error(Value::Null, &error));
            return Ok(());
        }
        let Ok(text) = std::str::from_utf8(&line) else {
            let error = RpcError::invalid_request("stratum line is not UTF-8");
            if write_value(&mut stream, &stratum_error(Value::Null, &error)).is_err() {
                return Ok(());
            }
            continue;
        };
        served = served.saturating_add(1);
        let outgoing = handle_line(text, backend, clock, config, shared, &mut session);
        for value in outgoing {
            if write_value(&mut stream, &value).is_err() {
                return Ok(());
            }
        }
        if served >= config.max_requests_per_connection {
            return Ok(());
        }
    }
}

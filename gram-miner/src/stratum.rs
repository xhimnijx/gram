//! Stratum/P2Pool JSON-lines client for the `gram-rpc` Stratum server.
//!
//! Wire summary (matches `gram_rpc::stratum`):
//! * requests: `{"id":<id>,"method":"...","params":[...]}` — one JSON object per
//!   LF-terminated line.
//! * responses: `{"id":<id>,"result":...,"error":null|{code,message,data}}`.
//! * `mining.notify` notification params (9):
//!   `[job_id, prevhash_hex, header_hex, share_target_hex,
//!   network_target_hex, height, expires_at, payout_count, clean_jobs]`.
//!   Targets are big-endian display hex (converted here to the little-endian
//!   `U256Bytes` the frozen target helpers use). `header_hex` is the canonical
//!   316-byte header; only its nonce at offset 180 is mined.
//!
//! Handshake: `mining.authorize` first (a token-protected server allows no
//! other method before it), then `mining.subscribe`. The optional password is
//! supplied by the caller (the binary reads `GRAM_MINER_STRATUM_TOKEN` or a
//! token file; it is never a command-line argument and is redacted from this
//! type's `Debug` output).
//!
//! Session loop: engine events are drained non-blockingly, one server message
//! is read with a short timeout, and every `job_poll_interval` (or when the
//! current job is close to `expires_at`) `mining.getjob` is called. A job
//! object with a new id replaces the running job; an invalidated old job is
//! cancelled and joined. `mining.submit` is sent as
//! `{"job_id","nonce":16-hex,"worker"}`; submit responses update the accepted
//! / rejected telemetry. Disconnects are retried by [`StratumMiner::run`] with
//! bounded exponential backoff.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gram_pow::{target_is_valid, Header, U256Bytes, HEADER_LEN};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::backend::{CpuBackend, MinerBackend};
use crate::engine::{JobHandle, Miner, MinerConfig, DEFAULT_NONCE_BATCH, MAX_THREADS};
use crate::error::MinerError;
use crate::job::{MinerEvent, MiningJob, NONCE_OFFSET};
use crate::metrics::SharedMetrics;
use crate::util::{decode_hex_fixed, sleep_interruptible};

/// Maximum accepted length of one Stratum JSON line (defence against a
/// malicious pool sending an unbounded line). The server itself caps lines at
/// 16 KiB by default; 1 MiB leaves ample room for future fields.
pub const MAX_STRATUM_LINE_BYTES: usize = 1024 * 1024;
/// Maximum number of unsolicited / interleaved server messages a single
/// [`StratumClient::call`] queues in its inbox while waiting for its response.
/// The next message beyond this bound fails the call with a Protocol error so
/// a pool cannot grow client memory without bound.
pub const MAX_INBOX_MESSAGES: usize = 64;
/// Maximum number of in-flight `mining.submit` requests tracked per session.
/// When the table is full the oldest entry (lowest request id) is evicted;
/// entries for a job that is no longer active are pruned when the job changes.
pub const MAX_PENDING_SHARES: usize = 256;
/// Default socket connect/read/write timeout.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(15);
/// Default timeout for one request/response round trip.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Default interval for `mining.getjob` polling (tip pivot + expiry refresh).
pub const DEFAULT_JOB_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Refresh the job this long before its advertised `expires_at`.
pub const DEFAULT_EXPIRY_MARGIN: Duration = Duration::from_secs(3);
/// First reconnect delay after a failed/disconnected session.
pub const DEFAULT_RECONNECT_INITIAL: Duration = Duration::from_millis(500);
/// Maximum reconnect delay (bounded backoff).
pub const DEFAULT_RECONNECT_MAX: Duration = Duration::from_secs(30);
/// How long to wait for the first server message before the loop simply
/// services engine events again.
const READ_SLICE: Duration = Duration::from_millis(20);
/// A session that stayed up at least this long resets reconnect backoff.
const HEALTHY_SESSION: Duration = Duration::from_secs(10);

/// Configuration for [`StratumMiner`] / [`StratumClient`] consumers.
#[derive(Clone)]
pub struct StratumConfig {
    /// Pool address (`host:port`).
    pub addr: SocketAddr,
    /// Worker name sent in `mining.authorize` and `mining.submit`.
    pub worker: String,
    /// Optional token used as the `mining.authorize` password. Loaded by the
    /// caller from an environment variable or a file, never from argv. Stored
    /// in a [`Zeroizing<String>`] so the heap buffer is wiped on drop; `Debug`
    /// prints only its length.
    pub password: Option<Zeroizing<String>>,
    /// Worker threads; `0` selects the automatic count.
    pub threads: usize,
    /// Nonces per atomic range claim (>= 1).
    pub nonce_batch: u64,
    /// Socket connect/read/write timeout.
    pub io_timeout: Duration,
    /// `mining.getjob` poll interval.
    pub job_poll_interval: Duration,
    /// Proactive refresh margin before `expires_at`.
    pub expiry_margin: Duration,
    /// First reconnect delay.
    pub reconnect_initial: Duration,
    /// Maximum reconnect delay.
    pub reconnect_max: Duration,
    /// Per-request response timeout.
    pub request_timeout: Duration,
    /// First nonce tried for every job. Production uses `0`; a non-zero start
    /// is for deterministic tests with pre-computed valid nonces or for
    /// resuming a known slice of the nonce space. The range covered is
    /// `nonce_start..=u64::MAX-1` (`u64::MAX` is the exhausted sentinel).
    pub nonce_start: u64,
}

impl fmt::Debug for StratumConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StratumConfig")
            .field("addr", &self.addr)
            .field("worker", &self.worker)
            .field(
                "password",
                &self.password.as_ref().map(|value| format!("[REDACTED; {} bytes]", value.len())),
            )
            .field("threads", &self.threads)
            .field("nonce_batch", &self.nonce_batch)
            .field("io_timeout", &self.io_timeout)
            .field("job_poll_interval", &self.job_poll_interval)
            .field("expiry_margin", &self.expiry_margin)
            .field("reconnect_initial", &self.reconnect_initial)
            .field("reconnect_max", &self.reconnect_max)
            .field("request_timeout", &self.request_timeout)
            .field("nonce_start", &self.nonce_start)
            .finish()
    }
}

impl StratumConfig {
    /// Stratum configuration with default threads/timeouts and no password.
    pub fn new(addr: SocketAddr, worker: impl Into<String>) -> Self {
        Self {
            addr,
            worker: worker.into(),
            password: None,
            threads: 0,
            nonce_batch: DEFAULT_NONCE_BATCH,
            io_timeout: DEFAULT_IO_TIMEOUT,
            job_poll_interval: DEFAULT_JOB_POLL_INTERVAL,
            expiry_margin: DEFAULT_EXPIRY_MARGIN,
            reconnect_initial: DEFAULT_RECONNECT_INITIAL,
            reconnect_max: DEFAULT_RECONNECT_MAX,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            nonce_start: 0,
        }
    }

    /// Set the first nonce tried for every job (default 0).
    pub fn with_nonce_start(mut self, nonce_start: u64) -> Self {
        self.nonce_start = nonce_start;
        self
    }

    /// Set the authorize password/token (normally read from env or a file).
    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(Zeroizing::new(password.into()));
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

    /// Set the `mining.getjob` poll interval.
    pub fn with_job_poll_interval(mut self, interval: Duration) -> Self {
        self.job_poll_interval = interval;
        self
    }

    /// Validate the configuration without contacting the pool.
    pub fn validate(&self) -> Result<(), MinerError> {
        if self.worker.is_empty() || self.worker.len() > 128 {
            return Err(MinerError::config("worker must be 1..=128 bytes"));
        }
        if self.worker.chars().any(|character| character.is_control()) {
            return Err(MinerError::config("worker must not contain control characters"));
        }
        if self.nonce_batch == 0 {
            return Err(MinerError::config("nonce_batch must be at least one"));
        }
        if self.threads > MAX_THREADS {
            return Err(MinerError::config(format!(
                "thread count must be at most {MAX_THREADS}"
            )));
        }
        for (name, value) in [
            ("io_timeout", self.io_timeout),
            ("job_poll_interval", self.job_poll_interval),
            ("expiry_margin", self.expiry_margin),
            ("reconnect_initial", self.reconnect_initial),
            ("reconnect_max", self.reconnect_max),
            ("request_timeout", self.request_timeout),
        ] {
            if value.is_zero() {
                return Err(MinerError::config(format!("{name} must be non-zero")));
            }
        }
        if self.reconnect_initial > self.reconnect_max {
            return Err(MinerError::config(
                "reconnect_initial must not exceed reconnect_max",
            ));
        }
        if self.nonce_start == u64::MAX {
            return Err(MinerError::config(
                "nonce_start must be below u64::MAX (the exhausted sentinel)",
            ));
        }
        Ok(())
    }
}

/// A minimal JSON-lines TCP client used by [`StratumMiner`] and available to
/// embedders/tests that want to drive the protocol themselves.
pub struct StratumClient {
    stream: TcpStream,
    reader: BufReader<TcpStream>,
    next_id: u64,
    partial: Vec<u8>,
    inbox: VecDeque<Value>,
}

impl fmt::Debug for StratumClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StratumClient")
            .field("next_id", &self.next_id)
            .field("buffered_partial_bytes", &self.partial.len())
            .field("queued_messages", &self.inbox.len())
            .finish()
    }
}

impl StratumClient {
    /// Connect to a Stratum server with the given connect/read/write timeout.
    pub fn connect(addr: SocketAddr, timeout: Duration) -> Result<Self, MinerError> {
        let stream = TcpStream::connect_timeout(&addr, timeout)
            .map_err(|error| MinerError::Io(format!("stratum connect: {error}")))?;
        let _ = stream.set_nodelay(true);
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let reader_stream = stream.try_clone()?;
        Ok(Self {
            stream,
            reader: BufReader::new(reader_stream),
            next_id: 1,
            partial: Vec::new(),
            inbox: VecDeque::new(),
        })
    }

    /// Write one request line and return its numeric id. The response is
    /// matched later by id (possibly interleaved with notifications).
    pub fn send_request(&mut self, method: &str, params: Value) -> Result<u64, MinerError> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let request = json!({"id": id, "method": method, "params": params});
        let mut line = serde_json::to_vec(&request)?;
        line.push(b'\n');
        self.write_line(&line)?;
        Ok(id)
    }

    /// Write one arbitrary pre-serialized JSON line (used by tests).
    pub fn write_line(&mut self, line: &[u8]) -> Result<(), MinerError> {
        self.stream
            .write_all(line)
            .map_err(|error| MinerError::Io(format!("stratum write: {error}")))?;
        self.stream
            .flush()
            .map_err(|error| MinerError::Io(format!("stratum flush: {error}")))?;
        Ok(())
    }

    /// Read raw bytes from the socket until one complete line is buffered or
    /// `wait` elapses. Returns `Ok(None)` on timeout; any partial line is kept
    /// for the next call.
    fn read_raw_message(&mut self, wait: Duration) -> Result<Option<Value>, MinerError> {
        let deadline = Instant::now() + wait;
        loop {
            if let Some(position) = self.partial.iter().position(|&byte| byte == b'\n') {
                let mut line: Vec<u8> = self.partial.drain(..=position).collect();
                line.pop(); // newline
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                if line.iter().all(|byte| byte.is_ascii_whitespace()) {
                    continue;
                }
                let text = std::str::from_utf8(&line)
                    .map_err(|_| MinerError::protocol("stratum line is not UTF-8"))?;
                let value: Value = serde_json::from_str(text)
                    .map_err(|error| MinerError::protocol(format!("stratum JSON: {error}")))?;
                return Ok(Some(value));
            }
            if self.partial.len() > MAX_STRATUM_LINE_BYTES {
                return Err(MinerError::protocol(format!(
                    "stratum line exceeds {MAX_STRATUM_LINE_BYTES} bytes"
                )));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let remaining = (deadline - now).max(Duration::from_millis(1));
            self.stream.set_read_timeout(Some(remaining))?;
            let chunk = match self.reader.fill_buf() {
                Ok(chunk) => chunk,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                Err(error) => {
                    return Err(MinerError::Io(format!("stratum read: {error}")));
                }
            };
            if chunk.is_empty() {
                return Err(MinerError::Io(
                    "stratum connection closed by peer".to_string(),
                ));
            }
            let (take, _found) = match chunk.iter().position(|&byte| byte == b'\n') {
                Some(position) => (position + 1, true),
                None => (chunk.len(), false),
            };
            if self.partial.len() + take > MAX_STRATUM_LINE_BYTES {
                self.reader.consume(take);
                return Err(MinerError::protocol(format!(
                    "stratum line exceeds {MAX_STRATUM_LINE_BYTES} bytes"
                )));
            }
            self.partial.extend_from_slice(&chunk[..take]);
            self.reader.consume(take);
        }
    }

    /// Return the next server message: a queued one first, otherwise read from
    /// the socket for at most `wait`. `Ok(None)` means no message arrived.
    pub fn read_message(&mut self, wait: Duration) -> Result<Option<Value>, MinerError> {
        if let Some(message) = self.inbox.pop_front() {
            return Ok(Some(message));
        }
        self.read_raw_message(wait)
    }

    /// Pop a message that was queued while waiting for a response, without
    /// touching the socket. Used to process interleaved responses/notifications
    /// before a job switch prunes the in-flight share table.
    fn take_queued_message(&mut self) -> Option<Value> {
        self.inbox.pop_front()
    }

    /// Queue an interleaved server message for the session loop. Fails closed
    /// once the bounded inbox is full: a flood of unsolicited messages while a
    /// response is outstanding becomes a Protocol error instead of unbounded
    /// memory growth.
    fn enqueue_inbox(&mut self, message: Value) -> Result<(), MinerError> {
        if self.inbox.len() >= MAX_INBOX_MESSAGES {
            return Err(MinerError::protocol(format!(
                "stratum inbox exceeded {MAX_INBOX_MESSAGES} queued messages while waiting for a response"
            )));
        }
        self.inbox.push_back(message);
        Ok(())
    }

    /// Send a request and wait for its response, queueing any interleaved
    /// server notifications/other responses in arrival order (bounded by
    /// [`MAX_INBOX_MESSAGES`]).
    pub fn call(
        &mut self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, MinerError> {
        let id = self.send_request(method, params)?;
        let deadline = Instant::now() + timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(MinerError::Io(format!(
                    "timed out waiting for {method} response"
                )));
            }
            let message = self.read_raw_message(deadline - now)?;
            let Some(message) = message else {
                continue;
            };
            let object = match message.as_object() {
                Some(object) => object,
                None => continue,
            };
            if object.get("method").is_some() {
                self.enqueue_inbox(message)?;
                continue;
            }
            if object.get("id").and_then(Value::as_u64) != Some(id) {
                self.enqueue_inbox(message)?;
                continue;
            }
            if let Some(error) = object.get("error") {
                if !error.is_null() {
                    return Err(rpc_error_from_value(error));
                }
            }
            return Ok(object.get("result").cloned().unwrap_or(Value::Null));
        }
    }
}

fn rpc_error_from_value(error: &Value) -> MinerError {
    let code = error.get("code").and_then(Value::as_i64).unwrap_or(-32603);
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("stratum error");
    let reason = error
        .get("data")
        .and_then(|data| data.get("reason"))
        .and_then(Value::as_str);
    let message = match reason {
        Some(reason) => format!("{message} [reason: {reason}]"),
        None => message.to_string(),
    };
    MinerError::Rpc { code, message }
}

/// Decode a 64-character big-endian display target into the little-endian
/// `U256Bytes` used by frozen target comparisons. Rejects zero/invalid
/// targets (targets above `MAX_TARGET`).
pub fn decode_target_hex(text: &str, what: &str) -> Result<U256Bytes, MinerError> {
    let be: [u8; 32] = decode_hex_fixed(text, what)?;
    let mut le = [0u8; 32];
    for (index, byte) in be.iter().enumerate() {
        le[31 - index] = *byte;
    }
    if !target_is_valid(&le) {
        return Err(MinerError::protocol(format!("{what}: invalid target")));
    }
    Ok(le)
}

fn parse_header_hex(text: &str, what: &str) -> Result<([u8; HEADER_LEN], Header), MinerError> {
    let bytes: [u8; HEADER_LEN] = decode_hex_fixed(text, what)?;
    let header = Header::decode(&bytes)?;
    Ok((bytes, header))
}

fn parse_expires_at(value: Option<&Value>, what: &str) -> Result<Option<u64>, MinerError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| MinerError::protocol(format!("{what}: expires_at is not an unsigned integer"))),
    }
}

/// Build a [`MiningJob`] from the 9 params of a `mining.notify` notification.
///
/// Validates: job id, `prevhash_hex == header.parent_block_id`,
/// `header_hex` decodes under the frozen codec and is version 1,
/// `height == header.height`, both targets are valid big-endian display
/// hex, and `network_target == header.target`.
pub fn mining_job_from_notify(params: &Value) -> Result<MiningJob, MinerError> {
    let array = params
        .as_array()
        .ok_or_else(|| MinerError::protocol("mining.notify: params must be an array"))?;
    if array.len() != 9 {
        return Err(MinerError::protocol(format!(
            "mining.notify: expected 9 params, got {}",
            array.len()
        )));
    }
    let job_id = array[0]
        .as_str()
        .ok_or_else(|| MinerError::protocol("mining.notify: job_id must be a string"))?;
    let prevhash: [u8; 64] = decode_hex_fixed(
        array[1]
            .as_str()
            .ok_or_else(|| MinerError::protocol("mining.notify: prevhash must be a string"))?,
        "mining.notify prevhash",
    )?;
    let header_hex = array[2]
        .as_str()
        .ok_or_else(|| MinerError::protocol("mining.notify: header_hex must be a string"))?;
    let (header_bytes, header) = parse_header_hex(header_hex, "mining.notify header_hex")?;
    let share_target = decode_target_hex(
        array[3]
            .as_str()
            .ok_or_else(|| MinerError::protocol("mining.notify: share_target must be a string"))?,
        "mining.notify share_target",
    )?;
    let network_target = decode_target_hex(
        array[4]
            .as_str()
            .ok_or_else(|| MinerError::protocol("mining.notify: network_target must be a string"))?,
        "mining.notify network_target",
    )?;
    let height = array[5]
        .as_u64()
        .ok_or_else(|| MinerError::protocol("mining.notify: height must be an unsigned integer"))?;
    let expires_at = parse_expires_at(array.get(6), "mining.notify")?;
    // payout_count (7) is informational only; clean_jobs (8) is always true
    // from gram-rpc. The client switches jobs on every notify regardless.
    let _payout_count = array[7].as_u64();
    let _clean_jobs = array[8].as_bool();
    if header.parent_block_id != prevhash {
        return Err(MinerError::protocol(
            "mining.notify: prevhash disagrees with header.parent_block_id",
        ));
    }
    if header.height != height {
        return Err(MinerError::protocol(
            "mining.notify: height disagrees with header.height",
        ));
    }
    MiningJob::new(job_id, header_bytes, share_target, network_target, expires_at)
}

/// Build a [`MiningJob`] from the object returned by `mining.getjob`.
///
/// Validates `job_id`, `header_hex` (frozen codec), `prevhash` (if present),
/// `height`, both targets, `network_target == header.target`, and
/// `nonce_offset == 180` / `mutable == ["nonce"]` when those fields exist.
pub fn mining_job_from_job_object(value: &Value) -> Result<MiningJob, MinerError> {
    let object = value
        .as_object()
        .ok_or_else(|| MinerError::protocol("mining.getjob: result must be an object"))?;
    let job_id = object
        .get("job_id")
        .and_then(Value::as_str)
        .ok_or_else(|| MinerError::protocol("mining.getjob: missing job_id"))?;
    let header_hex = object
        .get("header_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| MinerError::protocol("mining.getjob: missing header_hex"))?;
    let (header_bytes, header) = parse_header_hex(header_hex, "mining.getjob header_hex")?;
    if let Some(prevhash_text) = object.get("prevhash").and_then(Value::as_str) {
        let prevhash: [u8; 64] = decode_hex_fixed(prevhash_text, "mining.getjob prevhash")?;
        if prevhash != header.parent_block_id {
            return Err(MinerError::protocol(
                "mining.getjob: prevhash disagrees with header.parent_block_id",
            ));
        }
    }
    let share_target = decode_target_hex(
        object
            .get("share_target")
            .and_then(Value::as_str)
            .ok_or_else(|| MinerError::protocol("mining.getjob: missing share_target"))?,
        "mining.getjob share_target",
    )?;
    let network_target = decode_target_hex(
        object
            .get("network_target")
            .and_then(Value::as_str)
            .ok_or_else(|| MinerError::protocol("mining.getjob: missing network_target"))?,
        "mining.getjob network_target",
    )?;
    let height = object
        .get("height")
        .and_then(Value::as_u64)
        .ok_or_else(|| MinerError::protocol("mining.getjob: missing height"))?;
    if height != header.height {
        return Err(MinerError::protocol(
            "mining.getjob: height disagrees with header.height",
        ));
    }
    if let Some(nonce_offset) = object.get("nonce_offset").and_then(Value::as_u64) {
        if nonce_offset != NONCE_OFFSET as u64 {
            return Err(MinerError::protocol(
                "mining.getjob: nonce_offset is not the frozen 180",
            ));
        }
    }
    if let Some(mutable) = object.get("mutable").and_then(Value::as_array) {
        if mutable.len() != 1 || mutable[0].as_str() != Some("nonce") {
            return Err(MinerError::protocol(
                "mining.getjob: mutable must be exactly [\"nonce\"]",
            ));
        }
    }
    let expires_at = parse_expires_at(object.get("expires_at"), "mining.getjob")?;
    MiningJob::new(job_id, header_bytes, share_target, network_target, expires_at)
}

/// Validate the `mining.subscribe` result
/// `[[["mining.notify", sid], ...], extranonce1, extranonce2_size]`.
/// Returns `sid` (the extranonce1 / session id) when valid.
pub fn validate_subscribe_result(value: &Value) -> Result<String, MinerError> {
    let array = value
        .as_array()
        .ok_or_else(|| MinerError::protocol("mining.subscribe: result must be an array"))?;
    if array.len() != 3 {
        return Err(MinerError::protocol(
            "mining.subscribe: result must have three elements",
        ));
    }
    let protocols = array[0]
        .as_array()
        .ok_or_else(|| MinerError::protocol("mining.subscribe: protocols must be an array"))?;
    let mut has_notify = false;
    for protocol in protocols {
        let pair = protocol
            .as_array()
            .ok_or_else(|| MinerError::protocol("mining.subscribe: protocol entry is not an array"))?;
        if pair.len() == 2 && pair[0].as_str() == Some("mining.notify") && pair[1].is_string() {
            has_notify = true;
        }
    }
    if !has_notify {
        return Err(MinerError::protocol(
            "mining.subscribe: server does not advertise mining.notify",
        ));
    }
    let extranonce1 = array[1]
        .as_str()
        .ok_or_else(|| MinerError::protocol("mining.subscribe: extranonce1 must be a string"))?;
    if array[2].as_u64().is_none() {
        return Err(MinerError::protocol(
            "mining.subscribe: extranonce2_size must be an unsigned integer",
        ));
    }
    if extranonce1.is_empty() || extranonce1.len() > 64 {
        return Err(MinerError::protocol(
            "mining.subscribe: extranonce1 length is invalid",
        ));
    }
    Ok(extranonce1.to_string())
}

#[derive(Clone, Debug)]
#[allow(dead_code)] // kept for observability of in-flight shares
struct PendingShare {
    job_id: String,
    nonce: u64,
}

/// Record an in-flight `mining.submit`. Request ids are monotonically
/// increasing, so the `BTreeMap`'s first key is the oldest outstanding share.
/// The table is bounded by [`MAX_PENDING_SHARES`]; when it is full the oldest
/// entry is evicted cleanly (its late response is then ignored) so a pool that
/// never answers cannot grow memory without bound.
fn track_pending_share(
    pending: &mut BTreeMap<u64, PendingShare>,
    id: u64,
    share: PendingShare,
) {
    if pending.len() >= MAX_PENDING_SHARES {
        let _ = pending.pop_first();
    }
    pending.insert(id, share);
}

/// Drop in-flight share entries that belong to a job that is no longer the
/// active one. Called whenever a new job replaces (or is chosen after) the
/// current job: entries for the old job can only be stale from now on.
fn prune_pending_shares(pending: &mut BTreeMap<u64, PendingShare>, active_job_id: &str) {
    pending.retain(|_, share| share.job_id.as_str() == active_job_id);
}

enum ServerAction {
    None,
    NewJob(MiningJob),
}

fn classify_server_message(
    message: &Value,
    pending: &mut BTreeMap<u64, PendingShare>,
    metrics: &crate::metrics::MinerMetrics,
) -> Result<ServerAction, MinerError> {
    let object = message
        .as_object()
        .ok_or_else(|| MinerError::protocol("stratum message is not an object"))?;
    if let Some(method) = object.get("method").and_then(Value::as_str) {
        return match method {
            "mining.notify" => {
                let params = object
                    .get("params")
                    .ok_or_else(|| MinerError::protocol("mining.notify: missing params"))?;
                Ok(ServerAction::NewJob(mining_job_from_notify(params)?))
            }
            // mining.set_difficulty and any future notification: ignored.
            _ => Ok(ServerAction::None),
        };
    }
    if let Some(id) = object.get("id").and_then(Value::as_u64) {
        if let Some(pending_share) = pending.remove(&id) {
            let _keep_fields_used = (&pending_share.job_id, pending_share.nonce);
            if let Some(error) = object.get("error") {
                if !error.is_null() {
                    metrics.record_share_rejected();
                    return Ok(ServerAction::None);
                }
            }
            let accepted = object
                .get("result")
                .and_then(|result| result.get("accepted"))
                .and_then(Value::as_bool)
                == Some(true);
            if accepted {
                metrics.record_share_accepted();
            } else {
                metrics.record_share_rejected();
            }
        }
    }
    Ok(ServerAction::None)
}

struct ActiveWork {
    job: MiningJob,
    handle: JobHandle,
    receiver: mpsc::Receiver<MinerEvent>,
}

/// High-level Stratum miner with bounded reconnect backoff.
pub struct StratumMiner {
    config: StratumConfig,
    miner: Arc<Miner>,
    metrics: SharedMetrics,
}

impl StratumMiner {
    /// Build a Stratum miner with the open-source CPU backend.
    pub fn new(config: StratumConfig) -> Result<Self, MinerError> {
        Self::with_backend(config, Arc::new(CpuBackend))
    }

    /// Build a Stratum miner with an explicit backend.
    pub fn with_backend(
        config: StratumConfig,
        backend: Arc<dyn MinerBackend>,
    ) -> Result<Self, MinerError> {
        config.validate()?;
        let miner = Arc::new(Miner::new(
            backend,
            MinerConfig::new(config.threads, config.nonce_batch),
        )?);
        let metrics = miner.metrics();
        Ok(Self {
            config,
            miner,
            metrics,
        })
    }

    /// Shared telemetry (`Arc<MinerMetrics>`).
    pub fn metrics(&self) -> SharedMetrics {
        Arc::clone(&self.metrics)
    }

    /// The underlying engine.
    pub fn miner(&self) -> &Arc<Miner> {
        &self.miner
    }

    /// The configuration in force.
    pub fn config(&self) -> &StratumConfig {
        &self.config
    }

    /// Run until `stop` is set.
    ///
    /// A session runs `mining.authorize` → `mining.subscribe` → the mining
    /// loop. Disconnects and transient protocol/RPC errors are retried with
    /// exponential backoff from `reconnect_initial` to `reconnect_max`
    /// (interruptible by `stop`). Authentication rejection
    /// ([`MinerError::Auth`]) and backend/cross-check failures
    /// ([`MinerError::Backend`]) are returned instead of retried.
    pub fn run(&mut self, stop: &Arc<AtomicBool>) -> Result<(), MinerError> {
        let mut backoff = self.config.reconnect_initial;
        loop {
            if stop.load(Ordering::Acquire) {
                return Ok(());
            }
            let started = Instant::now();
            let result = self.run_session(stop);
            match result {
                Ok(()) => return Ok(()),
                Err(error) => {
                    if stop.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    if !error.is_transient() {
                        return Err(error);
                    }
                    if started.elapsed() >= HEALTHY_SESSION {
                        backoff = self.config.reconnect_initial;
                    }
                    if sleep_interruptible(backoff, stop) {
                        return Ok(());
                    }
                    backoff = (backoff * 2).min(self.config.reconnect_max);
                }
            }
        }
    }

    /// Adopt `job` as the active job: spawn its workers, cancel/join the
    /// previous job, and prune in-flight shares that belong to any other job.
    /// A job with the same id as the active one is a no-op.
    ///
    /// Callers must process already-queued server responses (for example a
    /// `mining.submit` acknowledgement that arrived while waiting for a
    /// `mining.getjob` response) before calling this, so those responses are
    /// counted before their pending entries are pruned.
    fn switch_job(
        &self,
        job: MiningJob,
        active: &mut Option<ActiveWork>,
        pending: &mut BTreeMap<u64, PendingShare>,
        stop: &Arc<AtomicBool>,
    ) -> Result<(), MinerError> {
        let same_job = active.as_ref().is_some_and(|work| work.job.id == job.id);
        if same_job {
            return Ok(());
        }
        let (sender, receiver) = mpsc::channel();
        let handle = self.miner.spawn_job_with_nonce_start(
            job.clone(),
            sender,
            Some(Arc::clone(stop)),
            self.config.nonce_start,
        )?;
        let previous = active.replace(ActiveWork {
            job,
            handle,
            receiver,
        });
        if let Some(previous) = previous {
            let _ = previous.handle.cancel_and_join();
        }
        // In-flight shares for the superseded job can only come back stale;
        // stop tracking them.
        if let Some(work) = active.as_ref() {
            prune_pending_shares(pending, &work.job.id);
        }
        Ok(())
    }

    /// Run exactly one pool session. `Ok(())` means `stop` was observed;
    /// every other ending is an error (including a clean peer disconnect,
    /// reported as `Io`).
    pub fn run_session(&mut self, stop: &Arc<AtomicBool>) -> Result<(), MinerError> {
        let mut client = StratumClient::connect(self.config.addr, self.config.io_timeout)?;
        let password: &str = self
            .config
            .password
            .as_ref()
            .map(|value| value.as_str())
            .unwrap_or("");
        let authorized = client.call(
            "mining.authorize",
            json!([self.config.worker, password]),
            self.config.request_timeout,
        )?;
        if authorized.as_bool() != Some(true) {
            return Err(MinerError::Auth(
                "mining.authorize returned false (wrong token?)".into(),
            ));
        }
        let subscribe = client.call("mining.subscribe", json!([]), self.config.request_timeout)?;
        validate_subscribe_result(&subscribe)?;

        let mut pending: BTreeMap<u64, PendingShare> = BTreeMap::new();
        let mut active: Option<ActiveWork> = None;
        let mut last_poll = Instant::now();
        let poll_every = self.config.job_poll_interval;
        let outcome: Result<(), MinerError> = 'session: loop {
            if stop.load(Ordering::Acquire) {
                break Ok(());
            }

            // 1. Non-blocking drain of engine events. Shares are submitted
            //    immediately; they stay valid only while their job is current.
            {
                let mut submit_error = None;
                if let Some(work) = active.as_ref() {
                    loop {
                        match work.receiver.try_recv() {
                            Ok(MinerEvent::Share(share)) => {
                                if share.job_id != work.job.id {
                                    continue;
                                }
                                let params = json!({
                                    "job_id": share.job_id,
                                    "nonce": format!("{:016x}", share.nonce),
                                    "worker": self.config.worker,
                                });
                                match client.send_request("mining.submit", params) {
                                    Ok(id) => {
                                        track_pending_share(
                                            &mut pending,
                                            id,
                                            PendingShare {
                                                job_id: share.job_id.clone(),
                                                nonce: share.nonce,
                                            },
                                        );
                                    }
                                    Err(error) => {
                                        submit_error = Some(error);
                                        break;
                                    }
                                }
                            }
                            Ok(MinerEvent::Failed { message, .. }) => {
                                submit_error = Some(MinerError::Backend(message));
                                break;
                            }
                            Ok(MinerEvent::Exhausted { .. }) => {
                                // Handled by the timed refresh below.
                            }
                            Err(mpsc::TryRecvError::Empty) => break,
                            Err(mpsc::TryRecvError::Disconnected) => {
                                submit_error = Some(MinerError::Io(
                                    "miner workers exited without a stop request".into(),
                                ));
                                break;
                            }
                        }
                    }
                }
                if let Some(error) = submit_error {
                    break 'session Err(error);
                }
            }

            // 2. One server message (20 ms slice), then loop to drain events.
            match client.read_message(READ_SLICE) {
                Ok(Some(message)) => {
                    match classify_server_message(&message, &mut pending, &self.metrics) {
                        Ok(ServerAction::None) => {}
                        Ok(ServerAction::NewJob(job)) => {
                            if let Err(error) = self.switch_job(job, &mut active, &mut pending, stop) {
                                break 'session Err(error);
                            }
                        }
                        Err(error) => break 'session Err(error),
                    }
                    continue;
                }
                Ok(None) => {}
                Err(error) => break 'session Err(error),
            }

            // 3. Periodic job poll / proactive expiry refresh.
            let expires_soon = active.as_ref().is_some_and(|work| {
                work.job.expires_at.is_some_and(|expires_at| {
                    unix_now_secs().saturating_add(self.config.expiry_margin.as_secs())
                        >= expires_at
                })
            });
            if expires_soon || last_poll.elapsed() >= poll_every {
                last_poll = Instant::now();
                let params = if expires_soon {
                    json!([true])
                } else {
                    json!([false])
                };
                match client.call("mining.getjob", params, self.config.request_timeout) {
                    Ok(value) => match mining_job_from_job_object(&value) {
                        Ok(job) => {
                            // A `mining.submit` acknowledgement may have arrived
                            // while `call` was waiting for this getjob response;
                            // `call` queues such interleaved messages in the inbox.
                            // Process every already-queued message BEFORE adopting
                            // the new job and pruning the pending-share table:
                            // otherwise the acknowledgement for the job being
                            // replaced would be dropped and never counted.
                            let mut queued_jobs: Vec<MiningJob> = Vec::new();
                            while let Some(message) = client.take_queued_message() {
                                match classify_server_message(&message, &mut pending, &self.metrics) {
                                    Ok(ServerAction::None) => {}
                                    Ok(ServerAction::NewJob(queued_job)) => {
                                        queued_jobs.push(queued_job);
                                    }
                                    Err(error) => break 'session Err(error),
                                }
                            }
                            // Every already-received response has now been
                            // counted; only then adopt queued jobs (newest last)
                            // and the getjob response, pruning old pending entries.
                            for queued_job in queued_jobs {
                                if let Err(error) = self.switch_job(
                                    queued_job,
                                    &mut active,
                                    &mut pending,
                                    stop,
                                ) {
                                    break 'session Err(error);
                                }
                            }
                            if let Err(error) =
                                self.switch_job(job, &mut active, &mut pending, stop)
                            {
                                break 'session Err(error);
                            }
                        }
                        Err(error) => break 'session Err(error),
                    },
                    // Request token bucket exhausted: try again next poll.
                    Err(MinerError::Rpc { code: -32029, .. }) => {}
                    Err(error) => break 'session Err(error),
                }
            }
        };

        if let Some(work) = active.take() {
            let _ = work.handle.cancel_and_join();
        }
        outcome
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use gram_pow::{Header, MAX_TARGET};

    fn target_hex_display(target: &U256Bytes) -> String {
        gram_rpc::target::target_hex(target)
    }

    fn sample_header() -> [u8; HEADER_LEN] {
        Header::new(
            [0x67u8; 64],
            9,
            [0x11u8; 64],
            1_800_000_000,
            MAX_TARGET,
            [0x22u8; 64],
            [0x33u8; 64],
        )
        .encode()
    }

    #[test]
    fn target_hex_roundtrip_is_big_endian_display() {
        let mut le = [0u8; 32];
        le[0] = 0x21; // value 33: a valid (tiny) target
        let text = target_hex_display(&le);
        assert!(text.starts_with("0000"));
        assert!(text.ends_with("21"));
        let decoded = decode_target_hex(&text, "test").unwrap();
        assert_eq!(decoded, le);
        assert!(decode_target_hex(&"0".repeat(64), "test").is_err());
        assert!(decode_target_hex("00", "test").is_err());
        assert!(decode_target_hex(&"ff".repeat(32), "test").is_err());
        assert_eq!(
            decode_target_hex(&target_hex_display(&MAX_TARGET), "test").unwrap(),
            MAX_TARGET
        );
    }

    #[test]
    fn notify_params_become_a_validated_job() {
        let header = sample_header();
        let params = json!([
            "0000000000000001",
            hex::encode(&header[76..140]),
            hex::encode(header),
            target_hex_display(&MAX_TARGET),
            target_hex_display(&MAX_TARGET),
            9u64,
            1_900_000_000u64,
            1u64,
            true,
        ]);
        let job = mining_job_from_notify(&params).unwrap();
        assert_eq!(job.id, "0000000000000001");
        assert_eq!(job.header, header);
        assert_eq!(job.height, 9);
        assert_eq!(job.expires_at, Some(1_900_000_000));
        assert_eq!(job.network_target, MAX_TARGET);
        assert_eq!(job.share_target, MAX_TARGET);

        // Wrong prevhash, wrong height, wrong arity and a bad target all fail.
        let mut bad = params.clone();
        bad[1] = Value::String("00".repeat(64));
        assert!(mining_job_from_notify(&bad).is_err());
        let mut bad = params.clone();
        bad[5] = json!(10u64);
        assert!(mining_job_from_notify(&bad).is_err());
        let mut bad = params.clone();
        bad[3] = json!("00".repeat(32));
        assert!(mining_job_from_notify(&bad).is_err());
        let mut bad = params.clone();
        bad.as_array_mut().unwrap().pop();
        assert!(mining_job_from_notify(&bad).is_err());
        // A network target that is not the header target is rejected.
        let mut other = MAX_TARGET;
        other[0] ^= 1;
        let mut bad = params.clone();
        bad[4] = json!(target_hex_display(&other));
        assert!(mining_job_from_notify(&bad).is_err());
    }

    #[test]
    fn getjob_object_and_debug_redaction() {
        let header = sample_header();
        let value = json!({
            "job_id": "0000000000000001",
            "prevhash": hex::encode(&header[76..140]),
            "header_hex": hex::encode(header),
            "share_target": target_hex_display(&MAX_TARGET),
            "network_target": target_hex_display(&MAX_TARGET),
            "height": 9u64,
            "expires_at": 1_900_000_000u64,
            "mutable": ["nonce"],
            "nonce_offset": 180,
        });
        let job = mining_job_from_job_object(&value).unwrap();
        assert_eq!(job.header, header);
        let mut bad = value.clone();
        bad["nonce_offset"] = json!(179);
        assert!(mining_job_from_job_object(&bad).is_err());
        let mut bad = value.clone();
        bad["mutable"] = json!(["nonce", "timestamp"]);
        assert!(mining_job_from_job_object(&bad).is_err());

        let mut config = StratumConfig::new("127.0.0.1:3333".parse().unwrap(), "worker");
        config.password = Some(Zeroizing::new("super-secret-token-value".to_string()));
        let debug = format!("{config:?}");
        assert!(!debug.contains("super-secret-token-value"));
        assert!(debug.contains("REDACTED"));
    }

    #[test]
    fn inbox_flood_beyond_cap_fails_closed_with_protocol_error() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind hostile stratum listener");
        let addr = listener.local_addr().expect("local addr");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept client");
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let mut writer = stream;
            // Consume the client's request line.
            let mut request = String::new();
            let _ = reader.read_line(&mut request);
            // Flood unsolicited notifications and never send the response.
            for index in 0..(MAX_INBOX_MESSAGES + 16) {
                let notification = json!({
                    "id": Value::Null,
                    "method": "mining.set_difficulty",
                    "params": [index],
                });
                let mut line = serde_json::to_vec(&notification).expect("serialize notification");
                line.push(b'\n');
                if writer.write_all(&line).is_err() {
                    return;
                }
            }
            let _ = writer.flush();
        });

        let mut client =
            StratumClient::connect(addr, Duration::from_secs(10)).expect("connect hostile stratum");
        let error = client
            .call("mining.subscribe", json!([]), Duration::from_secs(10))
            .expect_err("unsolicited flood must not be accepted");
        match error {
            MinerError::Protocol(message) => {
                assert!(
                    message.contains("inbox"),
                    "unexpected protocol message: {message}"
                );
                assert!(message.contains(&MAX_INBOX_MESSAGES.to_string()));
            }
            other => panic!("expected Protocol inbox bound error, got {other:?}"),
        }
        // Exactly MAX_INBOX_MESSAGES messages were queued and the next one
        // overflowed; draining that bounded inbox yields only those messages.
        assert_eq!(client.inbox.len(), MAX_INBOX_MESSAGES);
        for _ in 0..MAX_INBOX_MESSAGES {
            assert!(client.read_message(Duration::ZERO).unwrap().is_some());
        }
        assert!(client.inbox.is_empty());
        server.join().expect("flood server thread");
    }

    #[test]
    fn pending_share_table_is_bounded_and_pruned_on_job_change() {
        let mut pending: BTreeMap<u64, PendingShare> = BTreeMap::new();
        for id in 1..=(MAX_PENDING_SHARES as u64) {
            track_pending_share(
                &mut pending,
                id,
                PendingShare {
                    job_id: "job-a".to_string(),
                    nonce: id,
                },
            );
        }
        assert_eq!(pending.len(), MAX_PENDING_SHARES);

        // One more in-flight share evicts the oldest (lowest id) entry; the
        // table never exceeds MAX_PENDING_SHARES.
        track_pending_share(
            &mut pending,
            10_000,
            PendingShare {
                job_id: "job-a".to_string(),
                nonce: 1,
            },
        );
        assert_eq!(pending.len(), MAX_PENDING_SHARES);
        assert!(!pending.contains_key(&1), "oldest request id must be evicted");
        assert!(pending.contains_key(&10_000));

        // Switching to a new job prunes every entry from the old job, even
        // when the table is full; only the new job's in-flight shares remain.
        for id in 20_000..20_010u64 {
            track_pending_share(
                &mut pending,
                id,
                PendingShare {
                    job_id: "job-b".to_string(),
                    nonce: id,
                },
            );
        }
        prune_pending_shares(&mut pending, "job-b");
        assert!(pending.values().all(|share| share.job_id == "job-b"));
        assert_eq!(pending.len(), 10);
        assert!(pending.contains_key(&20_000));
        assert!(!pending.contains_key(&10_000));
    }

    #[test]
    fn subscribe_result_shape_is_checked() {
        let good = json!([
            [["mining.notify", "abcd1234"], ["mining.set_difficulty", "abcd1234"]],
            "abcd1234",
            0
        ]);
        assert_eq!(validate_subscribe_result(&good).unwrap(), "abcd1234");
        assert!(validate_subscribe_result(&json!([[], "abcd", 0])).is_err());
        assert!(validate_subscribe_result(&json!([[["mining.notify", "x"]]])).is_err());
        let mut bad = good.clone();
        bad[2] = json!("zero");
        assert!(validate_subscribe_result(&bad).is_err());
    }
}

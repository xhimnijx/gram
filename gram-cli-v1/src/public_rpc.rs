#![forbid(unsafe_code)]
//! Phase V1-7a read-only public wallet RPC gateway.
//!
//! A small blocking HTTP/1.1 edge in front of the node's loopback-only
//! operator RPC. It serves only the wallet light-client surface needed by
//! `gram-cli-v1 wallet sync` / `wallet send`, and it never discloses the
//! internal admin bearer token used to talk to the node.
//!
//! Security properties:
//! * a hard-coded, exact method allowlist; everything else is rejected with
//!   HTTP 403 and JSON-RPC `-32601` *before* the backend is contacted;
//! * `POST` only, on `/` or `/rpc`, one JSON-RPC 2.0 request object only
//!   (batch arrays are rejected with HTTP 400);
//! * request bodies are capped at 512 KiB (`413`) for every method except
//!   `sendrawtransaction`, whose real proof-carrying raw transactions exceed
//!   that size once hex-encoded in JSON; that one method may use up to the
//!   bounded [`PUBLIC_MAX_SENDRAWTRANSACTION_BODY_BYTES`] hard ceiling. Above
//!   the regular cap the gateway reads at most a bounded JSON prefix to
//!   identify the method and rejects every other or undetermined method
//!   promptly with `413`, all within the same total read deadline. Headers
//!   and request lines are bounded (`431`), and accepted sockets get a 10
//!   second total header+body read deadline plus a 10 second write timeout;
//! * a bounded pool of workers (default 32) with a bounded accept queue;
//! * per-IP token buckets: reads burst 60 / refill 20 per second and
//!   `sendrawtransaction` burst 5 / refill 1 per second, tracked separately.
//!   At most 4096 IP entries are kept; the oldest last-seen entry is evicted;
//! * optional, independent public bearer-token authentication using
//!   [`subtle::ConstantTimeEq`]; the stored credential is held in a
//!   `Zeroizing` buffer and redacted from `Debug` (the transient per-request
//!   `Authorization` header copy is not separately zeroized). Only a file or
//!   stdin is accepted from the CLI;
//! * the public token must be distinct from the internal admin token, checked
//!   in constant time during configuration validation and CLI startup;
//! * an optional `trust_forwarded_for` switch that rate-limits by the
//!   leftmost valid `X-Forwarded-For` entry. Enable it only behind a trusted
//!   proxy that overwrites the header;
//! * the gateway's own RPC to the node uses the internal admin token. Backend
//!   JSON-RPC errors are returned as JSON-RPC errors; transport failures and
//!   an oversized (> 8 MiB) backend response become HTTP 502;
//! * every response carries `Connection: close`; bearer tokens and
//!   authorization headers are never logged, echoed, or placed in errors.
//!
//! Binding a non-loopback address is allowed for deployments behind a TLS
//! reverse proxy or private tunnel, see [`non_loopback_warning`]. This gateway
//! itself speaks plain HTTP only and does not terminate TLS.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use gram_rpc::client::{ClientError, RpcClient};
use gram_rpc::config::BearerToken;
use gram_rpc::error::{
    ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, ERR_PARSE_ERROR,
    ERR_RATE_LIMITED, ERR_UNAUTHORIZED, ERR_UNAVAILABLE,
};
use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// The exact wallet RPC methods this gateway may forward. Order is part of the
/// documented surface and is asserted by unit tests.
pub const PUBLIC_WALLET_METHODS: &[&str] = &[
    "getblockchaininfo",
    "getmempoolinfo",
    "getblockheader",
    "getblock",
    "getstrippedblock",
    "getstrippedblockrange",
    "getcommitmentpath",
    "getanchorroots",
    "sendrawtransaction",
];

/// Public auth token minimum length (same floor as the node RPC bearer token).
pub const PUBLIC_TOKEN_MIN_BYTES: usize = 32;
/// Public auth token maximum length.
pub const PUBLIC_TOKEN_MAX_BYTES: usize = 1024;
/// Default number of concurrent request workers.
pub const PUBLIC_DEFAULT_WORKERS: usize = 32;
/// Hard upper bound on configured workers.
pub const PUBLIC_MAX_WORKERS: usize = 256;
/// Default accepted-connection queue bound.
pub const PUBLIC_DEFAULT_QUEUE: usize = 256;
/// Hard upper bound on the accepted-connection queue.
pub const PUBLIC_MAX_QUEUE: usize = 4096;
/// Maximum request body accepted by the gateway for regular methods (512 KiB).
pub const PUBLIC_MAX_BODY_BYTES: usize = 512 * 1024;
/// Bounded hard ceiling for `sendrawtransaction` request bodies: 2 MiB plus a
/// 64 KiB margin for JSON-RPC framing. The node's maximum raw transaction
/// record is about 1 MiB, so its hex encoding plus the JSON envelope is about
/// 2 MiB; a real Plonky3 proof is ~322 KiB, and still needs ~650 KiB of JSON.
/// This ceiling covers the full wire maximum without allowing unbounded
/// uploads.
pub const PUBLIC_MAX_SENDRAWTRANSACTION_BODY_BYTES: usize = 2 * 1024 * 1024 + 64 * 1024;
/// Maximum number of initial body bytes inspected to identify an oversized
/// request's JSON-RPC `method` (the method normally precedes `params`).
pub const PUBLIC_BODY_SNIFF_PREFIX_BYTES: usize = 8 * 1024;
/// Maximum time an oversized request gets to deliver the identifying prefix
/// before the gateway rejects it as undetermined with `413`. The total request
/// read deadline still applies if it is earlier.
pub const PUBLIC_BODY_SNIFF_GRACE: Duration = Duration::from_millis(500);
/// Default maximum header block size.
pub const PUBLIC_MAX_HEADER_BYTES: usize = 16 * 1024;
/// Maximum header fields accepted in one request.
pub const PUBLIC_MAX_HEADER_COUNT: usize = 100;
/// Maximum tracked client IP entries in the rate limiter.
pub const PUBLIC_MAX_TRACKED_IPS: usize = 4096;
/// Maximum `count` accepted by `getstrippedblockrange` / `getanchorroots`.
pub const PUBLIC_MAX_SCAN_COUNT: u64 = 500;
/// Backend (admin RPC) response cap (8 MiB).
pub const PUBLIC_BACKEND_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Default total header+body read deadline and write timeout for accepted connections.
pub const PUBLIC_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Read request bucket burst.
pub const PUBLIC_READ_BURST: u32 = 60;
/// Read request bucket refill per second.
pub const PUBLIC_READ_REFILL_PER_SEC: u32 = 20;
/// `sendrawtransaction` bucket burst.
pub const PUBLIC_SEND_BURST: u32 = 5;
/// `sendrawtransaction` bucket refill per second.
pub const PUBLIC_SEND_REFILL_PER_SEC: u32 = 1;
/// JSON-RPC server-side transport error used for backend transport failures.
const ERR_BACKEND_UNAVAILABLE: i64 = -32000;

/// Gateway configuration/startup error. No variant contains a token value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicRpcError {
    /// The public auth token length is outside `PUBLIC_TOKEN_MIN_BYTES..=PUBLIC_TOKEN_MAX_BYTES`.
    InvalidTokenLength {
        actual: usize,
        minimum: usize,
        maximum: usize,
    },
    /// A configuration field is invalid.
    InvalidConfig(String),
    /// Listening/accepting failed.
    Io(String),
    /// A worker/accept thread could not be spawned.
    Thread(String),
}

impl fmt::Display for PublicRpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTokenLength {
                actual,
                minimum,
                maximum,
            } => write!(
                f,
                "public wallet RPC token must be {minimum}..={maximum} bytes, got {actual}"
            ),
            Self::InvalidConfig(message) => {
                write!(f, "invalid public wallet RPC configuration: {message}")
            }
            Self::Io(message) => write!(f, "public wallet RPC I/O error: {message}"),
            Self::Thread(message) => write!(f, "public wallet RPC thread error: {message}"),
        }
    }
}

impl std::error::Error for PublicRpcError {}

/// Optional independent public bearer token.
///
/// The bytes are held in a [`Zeroizing`] buffer and `Debug` prints only the
/// length. Verification uses [`subtle::ConstantTimeEq`].
#[derive(Clone)]
pub struct PublicWalletRpcToken {
    bytes: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for PublicWalletRpcToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PublicWalletRpcToken([REDACTED; {} bytes])",
            self.bytes.len()
        )
    }
}

impl PublicWalletRpcToken {
    /// Wrap operator-provided token bytes. The length must be in
    /// `PUBLIC_TOKEN_MIN_BYTES..=PUBLIC_TOKEN_MAX_BYTES`.
    pub fn from_bytes(bytes: impl AsRef<[u8]>) -> Result<Self, PublicRpcError> {
        let bytes = bytes.as_ref();
        if bytes.len() < PUBLIC_TOKEN_MIN_BYTES || bytes.len() > PUBLIC_TOKEN_MAX_BYTES {
            return Err(PublicRpcError::InvalidTokenLength {
                actual: bytes.len(),
                minimum: PUBLIC_TOKEN_MIN_BYTES,
                maximum: PUBLIC_TOKEN_MAX_BYTES,
            });
        }
        Ok(Self {
            bytes: Zeroizing::new(bytes.to_vec()),
        })
    }

    /// Constant-time verification of a presented token.
    pub fn verify(&self, candidate: &[u8]) -> bool {
        bool::from(self.bytes.as_slice().ct_eq(candidate))
    }

    /// Constant-time check that this public token is byte-identical to an
    /// internal admin bearer token. Used to reject configurations in which
    /// the public credential would also be the admin credential.
    pub fn matches_bearer(&self, token: &BearerToken) -> bool {
        token.verify(self.bytes.as_slice())
    }

    /// Token byte length (never the token itself).
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// A valid token is never empty (kept for API symmetry).
    pub fn is_empty(&self) -> bool {
        false
    }
}

/// Public wallet RPC gateway configuration.
///
/// `Debug` never prints token bytes: both the internal admin token and the
/// optional public token have redacted `Debug` implementations.
#[derive(Clone)]
pub struct PublicWalletRpcConfig {
    /// Address to listen on. Loopback by default at the call site; any address
    /// is allowed for a deliberately public deployment (see
    /// [`non_loopback_warning`]).
    pub bind_addr: SocketAddr,
    /// Loopback address of the node's operator RPC server.
    pub backend_rpc: SocketAddr,
    /// Internal admin bearer token for the node's operator RPC. Never exposed.
    pub admin_token: Arc<BearerToken>,
    /// Optional independent public auth token.
    pub public_token: Option<Arc<PublicWalletRpcToken>>,
    /// Rate-limit by the leftmost valid `X-Forwarded-For` when `true`.
    pub trust_forwarded_for: bool,
    /// Number of concurrent request workers.
    pub max_workers: usize,
    /// Bound on accepted connections waiting for a worker.
    pub max_queue: usize,
    /// Maximum request body bytes for regular methods (cannot exceed
    /// [`PUBLIC_MAX_BODY_BYTES`]). `sendrawtransaction` may use up to the
    /// fixed [`PUBLIC_MAX_SENDRAWTRANSACTION_BODY_BYTES`] ceiling.
    pub max_body_bytes: usize,
    /// Maximum header block bytes (cannot exceed [`PUBLIC_MAX_HEADER_BYTES`]).
    pub max_header_bytes: usize,
    /// Total deadline for reading one request's headers and body.
    pub read_timeout: Duration,
    /// Per-write socket timeout.
    pub write_timeout: Duration,
}

impl fmt::Debug for PublicWalletRpcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicWalletRpcConfig")
            .field("bind_addr", &self.bind_addr)
            .field("backend_rpc", &self.backend_rpc)
            .field("admin_token", &self.admin_token)
            .field("public_token", &self.public_token)
            .field("trust_forwarded_for", &self.trust_forwarded_for)
            .field("max_workers", &self.max_workers)
            .field("max_queue", &self.max_queue)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_header_bytes", &self.max_header_bytes)
            .field("read_timeout", &self.read_timeout)
            .field("write_timeout", &self.write_timeout)
            .finish()
    }
}

impl PublicWalletRpcConfig {
    /// Construct a gateway config with documented defaults for the worker
    /// pool, limits and timeouts. No public token is configured.
    pub fn new(
        bind_addr: SocketAddr,
        backend_rpc: SocketAddr,
        admin_token: Arc<BearerToken>,
    ) -> Self {
        Self {
            bind_addr,
            backend_rpc,
            admin_token,
            public_token: None,
            trust_forwarded_for: false,
            max_workers: PUBLIC_DEFAULT_WORKERS,
            max_queue: PUBLIC_DEFAULT_QUEUE,
            max_body_bytes: PUBLIC_MAX_BODY_BYTES,
            max_header_bytes: PUBLIC_MAX_HEADER_BYTES,
            read_timeout: PUBLIC_IO_TIMEOUT,
            write_timeout: PUBLIC_IO_TIMEOUT,
        }
    }

    /// Set (or clear) the independent public auth token.
    pub fn with_public_token(mut self, token: Option<Arc<PublicWalletRpcToken>>) -> Self {
        self.public_token = token;
        self
    }

    /// Enable rate-limiting by the leftmost valid `X-Forwarded-For` entry.
    pub fn with_trust_forwarded_for(mut self, trust: bool) -> Self {
        self.trust_forwarded_for = trust;
        self
    }

    /// Validate limits and the loopback-only backend policy.
    pub fn validate(&self) -> Result<(), PublicRpcError> {
        if !self.backend_rpc.ip().is_loopback() {
            return Err(PublicRpcError::InvalidConfig(
                "backend_rpc must be a loopback node RPC address".into(),
            ));
        }
        if let Some(public) = &self.public_token {
            if public.matches_bearer(self.admin_token.as_ref()) {
                return Err(PublicRpcError::InvalidConfig(
                    "public_token must be distinct from the internal admin_token".into(),
                ));
            }
        }
        if self.max_workers == 0 || self.max_workers > PUBLIC_MAX_WORKERS {
            return Err(PublicRpcError::InvalidConfig(format!(
                "max_workers must be in 1..={PUBLIC_MAX_WORKERS}"
            )));
        }
        if self.max_queue == 0 || self.max_queue > PUBLIC_MAX_QUEUE {
            return Err(PublicRpcError::InvalidConfig(format!(
                "max_queue must be in 1..={PUBLIC_MAX_QUEUE}"
            )));
        }
        if self.max_body_bytes == 0 || self.max_body_bytes > PUBLIC_MAX_BODY_BYTES {
            return Err(PublicRpcError::InvalidConfig(format!(
                "max_body_bytes must be in 1..={PUBLIC_MAX_BODY_BYTES}"
            )));
        }
        if self.max_header_bytes < 1024 || self.max_header_bytes > PUBLIC_MAX_HEADER_BYTES {
            return Err(PublicRpcError::InvalidConfig(format!(
                "max_header_bytes must be in 1024..={PUBLIC_MAX_HEADER_BYTES}"
            )));
        }
        for (name, timeout) in [
            ("read_timeout", self.read_timeout),
            ("write_timeout", self.write_timeout),
        ] {
            if timeout.is_zero() || timeout > Duration::from_secs(600) {
                return Err(PublicRpcError::InvalidConfig(format!(
                    "{name} must be non-zero and at most 600 seconds"
                )));
            }
        }
        Ok(())
    }
}

/// Plain-HTTP warning for a non-loopback bind address.
///
/// Returns `None` for loopback. The CLI prints this warning (to stderr) when a
/// public bind address is configured.
pub fn non_loopback_warning(bind_addr: SocketAddr) -> Option<String> {
    if bind_addr.ip().is_loopback() {
        return None;
    }
    Some(format!(
        "warning: public wallet RPC is bound to non-loopback address {bind_addr} over plain HTTP. \
         Do not expose this port directly to the Internet. Put it behind a TLS-terminating reverse \
         proxy or private tunnel (for example Caddy, Nginx, Cloudflare Tunnel, or Tailscale) and \
         enable a public RPC bearer token."
    ))
}

/// A running public wallet RPC gateway. Dropping the handle shuts it down.
pub struct PublicWalletRpcHandle {
    local_addr: SocketAddr,
    state: Arc<GatewayState>,
    accept_thread: Option<JoinHandle<()>>,
    workers: Vec<JoinHandle<()>>,
    stopped: bool,
}

impl fmt::Debug for PublicWalletRpcHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicWalletRpcHandle")
            .field("local_addr", &self.local_addr)
            .field("workers", &self.workers.len())
            .finish()
    }
}

impl PublicWalletRpcHandle {
    /// Bind the listener, start the bounded worker pool and the accept loop.
    ///
    /// A bind or thread failure returns an error and leaves no threads running.
    pub fn start(config: PublicWalletRpcConfig) -> Result<Self, PublicRpcError> {
        config.validate()?;
        let bind_addr = config.bind_addr;
        let max_workers = config.max_workers;
        let listener = TcpListener::bind(bind_addr)
            .map_err(|error| PublicRpcError::Io(format!("bind {bind_addr}: {error}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|error| PublicRpcError::Io(format!("local address: {error}")))?;
        listener
            .set_nonblocking(true)
            .map_err(|error| PublicRpcError::Io(format!("nonblocking listener: {error}")))?;

        let state = Arc::new(GatewayState {
            config,
            stop: AtomicBool::new(false),
            queue: Mutex::new(VecDeque::new()),
            queue_ready: Condvar::new(),
            active: Mutex::new(HashMap::new()),
            next_connection_id: AtomicU64::new(1),
            rate: Mutex::new(RateLimiter::new()),
        });

        let mut workers = Vec::with_capacity(max_workers);
        for index in 0..max_workers {
            let worker_state = state.clone();
            let spawned = thread::Builder::new()
                .name(format!("gram-public-wallet-rpc-{index}"))
                .spawn(move || worker_loop(worker_state));
            match spawned {
                Ok(handle) => workers.push(handle),
                Err(error) => {
                    state.stop.store(true, Ordering::SeqCst);
                    state.queue_ready.notify_all();
                    for handle in workers.drain(..) {
                        let _ = handle.join();
                    }
                    return Err(PublicRpcError::Thread(format!(
                        "cannot spawn worker thread: {error}"
                    )));
                }
            }
        }

        let accept_state = state.clone();
        let accept_thread = match thread::Builder::new()
            .name("gram-public-wallet-rpc-accept".into())
            .spawn(move || accept_loop(accept_state, listener))
        {
            Ok(handle) => handle,
            Err(error) => {
                state.stop.store(true, Ordering::SeqCst);
                state.queue_ready.notify_all();
                for handle in workers {
                    let _ = handle.join();
                }
                return Err(PublicRpcError::Thread(format!(
                    "cannot spawn accept thread: {error}"
                )));
            }
        };

        Ok(Self {
            local_addr,
            state,
            accept_thread: Some(accept_thread),
            workers,
            stopped: false,
        })
    }

    /// Actual bound address (including the assigned port when port 0 was used).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stop accepting, close queued and in-flight sockets, and join all threads.
    /// Idempotent; also called by `Drop`.
    pub fn shutdown(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.state.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        {
            let mut queue = lock(&self.state.queue);
            while let Some(job) = queue.pop_front() {
                let _ = job.stream.shutdown(Shutdown::Both);
            }
        }
        {
            let active = lock(&self.state.active);
            for stream in active.values() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
        self.state.queue_ready.notify_all();
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for PublicWalletRpcHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct GatewayState {
    config: PublicWalletRpcConfig,
    stop: AtomicBool,
    queue: Mutex<VecDeque<QueuedConnection>>,
    queue_ready: Condvar,
    active: Mutex<HashMap<u64, TcpStream>>,
    next_connection_id: AtomicU64,
    rate: Mutex<RateLimiter>,
}

struct QueuedConnection {
    id: u64,
    stream: TcpStream,
    peer_ip: IpAddr,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn accept_loop(state: Arc<GatewayState>, listener: TcpListener) {
    while !state.stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                // Some platforms inherit O_NONBLOCK from the listener; the
                // per-request reader relies on blocking reads with timeouts.
                let _ = stream.set_nonblocking(false);
                if state.stop.load(Ordering::SeqCst) {
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                let peer_ip = match stream.peer_addr() {
                    Ok(addr) => addr.ip(),
                    Err(_) => IpAddr::from([0u8; 4]),
                };
                let id = state.next_connection_id.fetch_add(1, Ordering::Relaxed);
                let mut queue = lock(&state.queue);
                if queue.len() >= state.config.max_queue {
                    drop(queue);
                    let mut stream = stream;
                    let _ = stream.set_write_timeout(Some(state.config.write_timeout));
                    let body = error_body(
                        Value::Null,
                        ERR_UNAVAILABLE,
                        "public wallet RPC is busy",
                        None,
                    );
                    let _ = write_response(
                        &mut stream,
                        503,
                        &body,
                        &[("Retry-After", "1")],
                    );
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                queue.push_back(QueuedConnection {
                    id,
                    stream,
                    peer_ip,
                });
                drop(queue);
                state.queue_ready.notify_one();
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                if state.stop.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn worker_loop(state: Arc<GatewayState>) {
    loop {
        let job = {
            let mut queue = lock(&state.queue);
            loop {
                if let Some(job) = queue.pop_front() {
                    break Some(job);
                }
                if state.stop.load(Ordering::SeqCst) {
                    break None;
                }
                queue = state
                    .queue_ready
                    .wait(queue)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        };
        let Some(mut job) = job else {
            break;
        };
        if state.stop.load(Ordering::SeqCst) {
            let _ = job.stream.shutdown(Shutdown::Both);
            continue;
        }
        let active_clone = match job.stream.try_clone() {
            Ok(stream) => stream,
            Err(_) => {
                let _ = job.stream.shutdown(Shutdown::Both);
                continue;
            }
        };
        {
            let mut active = lock(&state.active);
            if state.stop.load(Ordering::SeqCst) {
                drop(active);
                let _ = job.stream.shutdown(Shutdown::Both);
                continue;
            }
            active.insert(job.id, active_clone);
        }
        serve_connection(&state, &mut job.stream, job.peer_ip);
        lock(&state.active).remove(&job.id);
        let _ = job.stream.shutdown(Shutdown::Both);
    }
}

// ---------------------------------------------------------------------------
// Rate limiting
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BucketKind {
    Read,
    Send,
}

struct TokenBucket {
    tokens: f64,
    burst: f64,
    refill_per_sec: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(burst: u32, refill_per_sec: u32, now: Instant) -> Self {
        Self {
            tokens: burst as f64,
            burst: burst as f64,
            refill_per_sec: refill_per_sec as f64,
            last: now,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.burst);
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

struct RateEntry {
    read: TokenBucket,
    send: TokenBucket,
    last_seen: u64,
}

struct RateLimiter {
    entries: HashMap<IpAddr, RateEntry>,
    clock: u64,
}

impl RateLimiter {
    fn new() -> Self {
        Self {
            entries: HashMap::with_capacity(256),
            clock: 0,
        }
    }

    /// Record a request from `ip` at `now`. Returns `true` when a token was
    /// available. Two independent buckets are kept per IP. When a new IP would
    /// exceed [`PUBLIC_MAX_TRACKED_IPS`], the entry with the oldest last-seen
    /// counter is evicted first.
    fn allow(&mut self, ip: IpAddr, kind: BucketKind, now: Instant) -> bool {
        self.clock = self.clock.wrapping_add(1);
        let tick = self.clock;
        if !self.entries.contains_key(&ip) {
            if self.entries.len() >= PUBLIC_MAX_TRACKED_IPS {
                let oldest = self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_seen)
                    .map(|(candidate, _)| *candidate);
                if let Some(oldest) = oldest {
                    self.entries.remove(&oldest);
                }
            }
            self.entries.insert(
                ip,
                RateEntry {
                    read: TokenBucket::new(PUBLIC_READ_BURST, PUBLIC_READ_REFILL_PER_SEC, now),
                    send: TokenBucket::new(PUBLIC_SEND_BURST, PUBLIC_SEND_REFILL_PER_SEC, now),
                    last_seen: tick,
                },
            );
        }
        let Some(entry) = self.entries.get_mut(&ip) else {
            return false;
        };
        entry.last_seen = tick;
        match kind {
            BucketKind::Read => entry.read.take(now),
            BucketKind::Send => entry.send.take(now),
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    fn contains(&self, ip: &IpAddr) -> bool {
        self.entries.contains_key(ip)
    }
}

fn take_rate(state: &GatewayState, ip: IpAddr, kind: BucketKind) -> bool {
    let mut rate = lock(&state.rate);
    rate.allow(ip, kind, Instant::now())
}

/// Parse one `X-Forwarded-For` candidate. Bare IPv4/IPv6, IPv4:port, bare
/// bracketed IPv6 and bracketed IPv6 with a valid numeric port are accepted.
/// Anything after the closing bracket of a bracketed entry other than nothing
/// or `:<valid u16 port>` is rejected.
fn parse_forwarded_candidate(candidate: &str) -> Option<IpAddr> {
    if let Ok(ip) = candidate.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Some(rest) = candidate.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']')?;
        let ip = host.parse::<Ipv6Addr>().ok()?;
        if suffix.is_empty() {
            return Some(IpAddr::V6(ip));
        }
        let port_text = suffix.strip_prefix(':')?;
        if port_text.is_empty()
            || port_text.len() > 5
            || !port_text.bytes().all(|byte| byte.is_ascii_digit())
            || port_text.parse::<u16>().is_err()
        {
            return None;
        }
        return Some(IpAddr::V6(ip));
    }
    if let Ok(addr) = candidate.parse::<SocketAddr>() {
        return Some(addr.ip());
    }
    None
}

/// Leftmost valid `X-Forwarded-For` entry, if any. Returns `None` when no
/// entry is a valid IP address so the caller falls back to the socket peer
/// address.
fn forwarded_ip(value: &str) -> Option<IpAddr> {
    for part in value.split(',') {
        let candidate = part.trim();
        if candidate.is_empty() {
            continue;
        }
        if let Some(ip) = parse_forwarded_candidate(candidate) {
            return Some(ip);
        }
    }
    None
}

/// Extract the credential bytes from an `Authorization: Bearer <token>`
/// header value. The scheme is case-insensitive.
fn bearer_credential(value: &str) -> Option<&[u8]> {
    let trimmed = value.trim();
    let (scheme, rest) = trimmed.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let credential = rest.trim_start_matches(' ');
    if credential.is_empty() {
        None
    } else {
        Some(credential.as_bytes())
    }
}

// ---------------------------------------------------------------------------
// HTTP/1.1 framing
// ---------------------------------------------------------------------------

struct RequestHead {
    method: String,
    target: String,
    version: String,
    content_length: Option<u64>,
    content_type: Option<String>,
    authorization: Option<String>,
    forwarded_for: Option<String>,
    host_present: bool,
    transfer_encoding: bool,
    expect_continue: bool,
}

struct HttpReject {
    status: u16,
    code: i64,
    message: String,
}

fn bad_request(message: impl Into<String>) -> HttpReject {
    HttpReject {
        status: 400,
        code: ERR_INVALID_REQUEST,
        message: message.into(),
    }
}

fn header_too_large() -> HttpReject {
    HttpReject {
        status: 431,
        code: ERR_UNAVAILABLE,
        message: "request headers exceed limit".into(),
    }
}

fn is_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_request_head(head: &[u8], max_headers: usize) -> Result<RequestHead, HttpReject> {
    let text = std::str::from_utf8(head).map_err(|_| bad_request("request headers are not UTF-8"))?;
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| bad_request("missing request line"))?;
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if method.is_empty()
        || target.is_empty()
        || version.is_empty()
        || parts.next().is_some()
        || !method.bytes().all(is_token_char)
    {
        return Err(bad_request("malformed request line"));
    }

    let mut result = RequestHead {
        method: method.to_string(),
        target: target.to_string(),
        version: version.to_string(),
        content_length: None,
        content_type: None,
        authorization: None,
        forwarded_for: None,
        host_present: false,
        transfer_encoding: false,
        expect_continue: false,
    };
    let mut count = 0usize;
    for line in lines {
        count += 1;
        if count > max_headers {
            return Err(header_too_large());
        }
        if line.is_empty() {
            return Err(bad_request("empty header line"));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(bad_request("obsolete header folding is not supported"));
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(bad_request("malformed header"));
        };
        if name.is_empty() || !name.bytes().all(is_token_char) {
            return Err(bad_request("invalid header name"));
        }
        let value = value.trim_matches(|character| character == ' ' || character == '\t');
        if value
            .bytes()
            .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
        {
            return Err(bad_request("invalid header value"));
        }
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                if result.content_length.is_some() {
                    return Err(bad_request("duplicate Content-Length"));
                }
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(bad_request("invalid Content-Length"));
                }
                let length = value
                    .parse::<u64>()
                    .map_err(|_| bad_request("Content-Length is out of range"))?;
                result.content_length = Some(length);
            }
            "content-type" => {
                if result.content_type.is_some() {
                    return Err(bad_request("duplicate Content-Type"));
                }
                result.content_type = Some(value.to_string());
            }
            "authorization" => {
                if result.authorization.is_some() {
                    return Err(bad_request("duplicate Authorization"));
                }
                result.authorization = Some(value.to_string());
            }
            "x-forwarded-for" => {
                result.forwarded_for = Some(match result.forwarded_for.take() {
                    Some(previous) => format!("{previous}, {value}"),
                    None => value.to_string(),
                });
            }
            "host" => result.host_present = true,
            "transfer-encoding" => result.transfer_encoding = true,
            "expect" => {
                if value.eq_ignore_ascii_case("100-continue") {
                    result.expect_continue = true;
                } else {
                    return Err(HttpReject {
                        status: 417,
                        code: ERR_INVALID_REQUEST,
                        message: "unsupported Expect header".into(),
                    });
                }
            }
            "connection" => {}
            _ => {}
        }
    }
    Ok(result)
}

fn content_type_is_json(value: &str) -> bool {
    value
        .split(';')
        .next()
        .map(|media| media.trim().eq_ignore_ascii_case("application/json"))
        .unwrap_or(false)
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        411 => "Length Required",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        417 => "Expectation Failed",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nServer: gram-public-wallet-rpc\r\n",
        status_reason(status),
        body.len()
    );
    for (name, value) in extra_headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn error_body(id: Value, code: i64, message: &str, data: Option<Value>) -> Vec<u8> {
    let mut error = serde_json::Map::new();
    error.insert("code".into(), Value::from(code));
    error.insert("message".into(), Value::from(message));
    if let Some(data) = data {
        error.insert("data".into(), data);
    }
    let value = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": Value::Object(error),
    });
    serde_json::to_vec(&value).unwrap_or_else(|_| {
        b"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"internal error\"}}"
            .to_vec()
    })
}

#[allow(clippy::too_many_arguments)]
fn send_error(
    stream: &mut TcpStream,
    status: u16,
    id: Value,
    code: i64,
    message: &str,
    data: Option<Value>,
    extra_headers: &[(&str, &str)],
) -> std::io::Result<()> {
    let body = error_body(id, code, message, data);
    write_response(stream, status, &body, extra_headers)
}

fn send_reject(stream: &mut TcpStream, reject: HttpReject) -> std::io::Result<()> {
    send_error(
        stream,
        reject.status,
        Value::Null,
        reject.code,
        &reject.message,
        None,
        &[],
    )
}

enum DeadlineRead {
    Data(usize),
    Eof,
    Timeout,
    Failed,
    TimeoutSetupFailed,
}

/// Read at most `buf.len()` bytes from `stream` before `deadline`. Every
/// underlying read is armed with the time remaining until the one shared
/// header+body deadline, so a slow client cannot extend the request by
/// trickling bytes across many individual per-read timeouts. Interrupted reads
/// are retried while time remains.
fn read_with_deadline(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
) -> DeadlineRead {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return DeadlineRead::Timeout;
        }
        let remaining = deadline.saturating_duration_since(now);
        if remaining < Duration::from_millis(1) {
            return DeadlineRead::Timeout;
        }
        if stream.set_read_timeout(Some(remaining)).is_err() {
            return DeadlineRead::TimeoutSetupFailed;
        }
        match stream.read(buf) {
            Ok(0) => return DeadlineRead::Eof,
            Ok(read) => return DeadlineRead::Data(read),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut =>
            {
                return DeadlineRead::Timeout;
            }
            Err(_) => return DeadlineRead::Failed,
        }
    }
}

fn send_read_timeout(stream: &mut TcpStream) {
    let _ = send_error(
        stream,
        408,
        Value::Null,
        ERR_UNAVAILABLE,
        "request read timeout",
        None,
        &[],
    );
}

fn send_timeout_setup_failure(stream: &mut TcpStream) {
    let _ = send_error(
        stream,
        500,
        Value::Null,
        -32603,
        "cannot configure request read timeout",
        None,
        &[],
    );
}

/// Inspect a bounded initial JSON-RPC body prefix for a top-level string
/// `method`. The normal client serializes `method` before `params`, so this
/// succeeds long before an oversized `sendrawtransaction` body is complete.
/// Returns `None` unless the prefix contains a complete top-level string
/// `method` value; the rest of the object need not be present. The caller
/// treats an undetermined method as oversized and rejects it. A successfully
/// sniffed method never replaces the full parsed body check in
/// `handle_json_request`.
fn sniff_method_prefix(prefix: &[u8]) -> Option<String> {
    struct MethodSniffer<'a> {
        found: &'a std::cell::RefCell<Option<String>>,
    }

    impl<'de> Visitor<'de> for MethodSniffer<'_> {
        type Value = ();

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON-RPC request object")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            while let Some(key) = map.next_key::<String>()? {
                if key == "method" {
                    let method = map.next_value::<String>()?;
                    *self.found.borrow_mut() = Some(method);
                    // Stop here instead of requiring the closing brace: the
                    // body prefix is deliberately truncated. Return an error
                    // so serde_json does not perform its trailing-input
                    // check; the captured value is all this hint needs. The
                    // full request is parsed and validated again later.
                    return Err(serde::de::Error::custom("method prefix identified"));
                }
                map.next_value::<IgnoredAny>()?;
            }
            Ok(())
        }
    }

    let found = std::cell::RefCell::new(None);
    let mut deserializer = serde_json::Deserializer::from_slice(prefix);
    let _ = serde::Deserializer::deserialize_map(&mut deserializer, MethodSniffer { found: &found });
    found.into_inner()
}

fn serve_connection(state: &GatewayState, stream: &mut TcpStream, peer_ip: IpAddr) {
    if stream
        .set_write_timeout(Some(state.config.write_timeout))
        .is_err()
    {
        // Without a write timeout a stuck client could pin a worker forever.
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }
    // One deadline bounds the entire header+body read phase for this request.
    let read_deadline = Instant::now() + state.config.read_timeout;

    let max_header_bytes = state.config.max_header_bytes;
    let mut buffer: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(position) = find_header_end(&buffer) {
            break position;
        }
        if buffer.len() > max_header_bytes.saturating_add(4) {
            let _ = send_reject(stream, header_too_large());
            return;
        }
        match read_with_deadline(stream, &mut chunk, read_deadline) {
            DeadlineRead::Data(read) => buffer.extend_from_slice(&chunk[..read]),
            DeadlineRead::Eof => return,
            DeadlineRead::Timeout => {
                send_read_timeout(stream);
                return;
            }
            DeadlineRead::TimeoutSetupFailed => {
                send_timeout_setup_failure(stream);
                return;
            }
            DeadlineRead::Failed => return,
        }
    };
    if header_end > max_header_bytes {
        let _ = send_reject(stream, header_too_large());
        return;
    }

    let request = match parse_request_head(&buffer[..header_end], PUBLIC_MAX_HEADER_COUNT) {
        Ok(request) => request,
        Err(reject) => {
            let _ = send_reject(stream, reject);
            return;
        }
    };

    if request.version != "HTTP/1.1" {
        let _ = send_error(
            stream,
            400,
            Value::Null,
            ERR_INVALID_REQUEST,
            "only HTTP/1.1 is supported",
            None,
            &[],
        );
        return;
    }
    if request.method != "POST" {
        let _ = send_error(
            stream,
            405,
            Value::Null,
            ERR_INVALID_REQUEST,
            "only POST is supported",
            None,
            &[("Allow", "POST")],
        );
        return;
    }
    if request.target != "/" && request.target != "/rpc" {
        let _ = send_error(
            stream,
            404,
            Value::Null,
            ERR_INVALID_REQUEST,
            "unknown RPC path",
            None,
            &[],
        );
        return;
    }
    if !request.host_present {
        let _ = send_error(
            stream,
            400,
            Value::Null,
            ERR_INVALID_REQUEST,
            "missing Host header",
            None,
            &[],
        );
        return;
    }
    if request.transfer_encoding {
        let _ = send_error(
            stream,
            400,
            Value::Null,
            ERR_INVALID_REQUEST,
            "Transfer-Encoding is not supported",
            None,
            &[],
        );
        return;
    }
    let Some(content_length) = request.content_length else {
        let _ = send_error(
            stream,
            411,
            Value::Null,
            ERR_INVALID_REQUEST,
            "Content-Length is required",
            None,
            &[],
        );
        return;
    };
    // Only the bounded hard ceiling applies at header time. A body above the
    // regular cap is inspected by method below; everything above the hard
    // ceiling is rejected here, before any body byte is consumed.
    if content_length > PUBLIC_MAX_SENDRAWTRANSACTION_BODY_BYTES as u64 {
        let _ = send_error(
            stream,
            413,
            Value::Null,
            ERR_UNAVAILABLE,
            "request body exceeds the gateway limit",
            None,
            &[],
        );
        return;
    }
    if !request
        .content_type
        .as_deref()
        .map(content_type_is_json)
        .unwrap_or(false)
    {
        let _ = send_error(
            stream,
            415,
            Value::Null,
            ERR_INVALID_REQUEST,
            "Content-Type must be application/json",
            None,
            &[],
        );
        return;
    }
    if request.expect_continue {
        if stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .and_then(|_| stream.flush())
            .is_err()
        {
            return;
        }
    }

    // The header read may already contain body bytes; consume those first.
    let mut body = Vec::with_capacity(content_length.min(64 * 1024) as usize);
    let body_start = header_end.saturating_add(4);
    if body_start <= buffer.len() {
        let leftover = &buffer[body_start..];
        let take = leftover.len().min(content_length as usize);
        body.extend_from_slice(&leftover[..take]);
    }
    let body_len = content_length as usize;
    if body_len > state.config.max_body_bytes {
        // A body above the regular cap is allowed only for
        // `sendrawtransaction`. Identify the method from a bounded prefix
        // before downloading the rest: non-send and undetermined requests are
        // rejected with 413 promptly. The prefix grace is min'd with the total
        // read deadline, and an accepted large body is read under that same
        // original deadline.
        let prefix_cap = PUBLIC_BODY_SNIFF_PREFIX_BYTES.min(body_len);
        let sniff_deadline = read_deadline.min(Instant::now() + PUBLIC_BODY_SNIFF_GRACE);
        let sniffed = loop {
            if body.len() >= prefix_cap {
                break sniff_method_prefix(&body[..prefix_cap]);
            }
            if let Some(method) = sniff_method_prefix(&body) {
                break Some(method);
            }
            let want = (prefix_cap - body.len()).min(chunk.len());
            match read_with_deadline(stream, &mut chunk[..want], sniff_deadline) {
                DeadlineRead::Data(read) => body.extend_from_slice(&chunk[..read]),
                DeadlineRead::Eof => {
                    let _ = send_error(
                        stream,
                        400,
                        Value::Null,
                        ERR_INVALID_REQUEST,
                        "incomplete request body",
                        None,
                        &[],
                    );
                    return;
                }
                DeadlineRead::Timeout => break sniff_method_prefix(&body),
                DeadlineRead::TimeoutSetupFailed => {
                    send_timeout_setup_failure(stream);
                    return;
                }
                DeadlineRead::Failed => return,
            }
        };
        if sniffed.as_deref() != Some("sendrawtransaction") {
            let _ = send_error(
                stream,
                413,
                Value::Null,
                ERR_UNAVAILABLE,
                "request body exceeds the gateway limit",
                None,
                &[],
            );
            return;
        }
    }
    while body.len() < body_len {
        let remaining = body_len - body.len();
        let want = remaining.min(chunk.len());
        match read_with_deadline(stream, &mut chunk[..want], read_deadline) {
            DeadlineRead::Data(read) => body.extend_from_slice(&chunk[..read]),
            DeadlineRead::Eof => {
                let _ = send_error(
                    stream,
                    400,
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    "incomplete request body",
                    None,
                    &[],
                );
                return;
            }
            DeadlineRead::Timeout => {
                send_read_timeout(stream);
                return;
            }
            DeadlineRead::TimeoutSetupFailed => {
                send_timeout_setup_failure(stream);
                return;
            }
            DeadlineRead::Failed => return,
        }
    }
    handle_json_request(state, stream, peer_ip, &request, &body);
}

// ---------------------------------------------------------------------------
// JSON-RPC request handling
// ---------------------------------------------------------------------------

fn valid_id(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.len() <= 128,
        Value::Number(number) => number.is_i64() || number.is_u64(),
        _ => false,
    }
}

fn parse_scan_count(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number.as_u64(),
        Value::String(text) if !text.is_empty() && text.len() <= 20 => text.parse::<u64>().ok(),
        _ => None,
    }
}

/// Validate the gateway's scan-count ceiling for the two range methods, in
/// both array and object parameter forms. `count > 500` (and malformed count
/// values) are rejected; the backend keeps its own tighter per-method limits.
fn validate_scan_count(method: &str, params: Option<&Value>) -> Result<(), String> {
    let count = match (method, params) {
        ("getstrippedblockrange", Some(Value::Array(array))) => {
            if array.is_empty() || array.len() > 2 {
                return Ok(());
            }
            array.get(1)
        }
        ("getstrippedblockrange", Some(Value::Object(map))) => map.get("count"),
        ("getanchorroots", Some(Value::Array(array))) => {
            if array.len() > 2 {
                return Ok(());
            }
            array.get(1).filter(|value| !value.is_null())
        }
        ("getanchorroots", Some(Value::Object(map))) => {
            map.get("count").filter(|value| !value.is_null())
        }
        _ => return Ok(()),
    };
    let Some(value) = count else {
        return Ok(());
    };
    let parsed = parse_scan_count(value)
        .ok_or_else(|| "count must be an unsigned integer".to_string())?;
    if parsed > PUBLIC_MAX_SCAN_COUNT {
        return Err(format!("count must be at most {PUBLIC_MAX_SCAN_COUNT}"));
    }
    Ok(())
}

/// Parameters forwarded to the backend for an allowlisted method. The
/// `getanchorroots` backend default is a 2,000-root window, which would
/// silently bypass the gateway's 500-entry scan ceiling when `count` is
/// omitted or null. In that case the gateway injects an explicit
/// `count = PUBLIC_MAX_SCAN_COUNT`; explicit counts were already validated by
/// [`validate_scan_count`]. All other method parameters are forwarded
/// unchanged (with omitted params becoming an empty array).
fn bounded_forward_params(method: &str, original: Option<&Value>) -> Value {
    if method != "getanchorroots" {
        return original
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
    }
    let cap = Value::from(PUBLIC_MAX_SCAN_COUNT);
    match original {
        None => json!({ "count": cap }),
        Some(Value::Array(array)) => {
            if array.is_empty() {
                Value::Array(vec![Value::Null, cap])
            } else if array.len() == 1 {
                let mut out = array.clone();
                out.push(cap);
                Value::Array(out)
            } else if array.len() == 2 {
                let mut out = array.clone();
                if out[1].is_null() {
                    out[1] = cap;
                }
                Value::Array(out)
            } else {
                // Malformed arity: leave it for the backend's -32602.
                Value::Array(array.clone())
            }
        }
        Some(Value::Object(map)) => {
            let mut out = map.clone();
            if matches!(out.get("count"), None | Some(Value::Null)) {
                out.insert("count".into(), cap);
            }
            Value::Object(out)
        }
        Some(other) => other.clone(),
    }
}

fn handle_json_request(
    state: &GatewayState,
    stream: &mut TcpStream,
    peer_ip: IpAddr,
    request: &RequestHead,
    body: &[u8],
) {
    let limiter_ip = if state.config.trust_forwarded_for {
        request
            .forwarded_for
            .as_deref()
            .and_then(forwarded_ip)
            .unwrap_or(peer_ip)
    } else {
        peer_ip
    };

    let value: Value = if gram_rpc::jsonrpc::json_depth_exceeds(body, 64) {
        if !take_rate(state, limiter_ip, BucketKind::Read) {
            let _ = send_error(
                stream,
                429,
                Value::Null,
                ERR_RATE_LIMITED,
                "rate limit exceeded",
                None,
                &[("Retry-After", "1")],
            );
            return;
        }
        let _ = send_error(
            stream,
            400,
            Value::Null,
            ERR_INVALID_REQUEST,
            "JSON nesting limit exceeded",
            None,
            &[],
        );
        return;
    } else {
        match serde_json::from_slice::<Value>(body) {
            Ok(value) => value,
            Err(_) => {
                if !take_rate(state, limiter_ip, BucketKind::Read) {
                    let _ = send_error(
                        stream,
                        429,
                        Value::Null,
                        ERR_RATE_LIMITED,
                        "rate limit exceeded",
                        None,
                        &[("Retry-After", "1")],
                    );
                    return;
                }
                let _ = send_error(
                    stream,
                    400,
                    Value::Null,
                    ERR_PARSE_ERROR,
                    "invalid JSON",
                    None,
                    &[],
                );
                return;
            }
        }
    };

    let Some(object) = value.as_object() else {
        if !take_rate(state, limiter_ip, BucketKind::Read) {
            let _ = send_error(
                stream,
                429,
                Value::Null,
                ERR_RATE_LIMITED,
                "rate limit exceeded",
                None,
                &[("Retry-After", "1")],
            );
            return;
        }
        let message = if value.is_array() {
            "batch requests are not supported"
        } else {
            "request must be a JSON-RPC object"
        };
        let _ = send_error(
            stream,
            400,
            Value::Null,
            ERR_INVALID_REQUEST,
            message,
            None,
            &[],
        );
        return;
    };

    let id = object.get("id").cloned().unwrap_or(Value::Null);
    let response_id = if valid_id(&id) {
        id.clone()
    } else {
        Value::Null
    };
    let candidate_method = object.get("method").and_then(Value::as_str).unwrap_or("");
    let bucket = if candidate_method == "sendrawtransaction" {
        BucketKind::Send
    } else {
        BucketKind::Read
    };
    if !take_rate(state, limiter_ip, bucket) {
        let _ = send_error(
            stream,
            429,
            response_id,
            ERR_RATE_LIMITED,
            "rate limit exceeded",
            None,
            &[("Retry-After", "1")],
        );
        return;
    }
    if !valid_id(&id) {
        let _ = send_error(
            stream,
            400,
            Value::Null,
            ERR_INVALID_REQUEST,
            "id must be a string, integer or null",
            None,
            &[],
        );
        return;
    }
    for key in object.keys() {
        if !matches!(key.as_str(), "jsonrpc" | "id" | "method" | "params") {
            let _ = send_error(
                stream,
                400,
                id,
                ERR_INVALID_REQUEST,
                "unknown top-level JSON-RPC member",
                None,
                &[],
            );
            return;
        }
    }
    if !matches!(object.get("jsonrpc"), Some(Value::String(version)) if version == "2.0") {
        let _ = send_error(
            stream,
            400,
            id,
            ERR_INVALID_REQUEST,
            "jsonrpc must be \"2.0\"",
            None,
            &[],
        );
        return;
    }
    let method = match object.get("method") {
        Some(Value::String(method)) if !method.is_empty() && method.len() <= 64 => method.as_str(),
        _ => {
            let _ = send_error(
                stream,
                400,
                id,
                ERR_INVALID_REQUEST,
                "method must be a non-empty string of at most 64 bytes",
                None,
                &[],
            );
            return;
        }
    };

    // Defense in depth for the method-aware body cap: the prefix sniff is
    // only an early-rejection optimization. Re-check the fully parsed body
    // and its final (last-wins for duplicate keys) method before the allowlist
    // or backend. This catches duplicate `method` keys that hid a non-send
    // method after a sniffed `sendrawtransaction`.
    if body.len() > state.config.max_body_bytes && method != "sendrawtransaction" {
        let _ = send_error(
            stream,
            413,
            id,
            ERR_UNAVAILABLE,
            "request body exceeds the gateway limit",
            None,
            &[],
        );
        return;
    }

    // The hard allowlist is checked before authentication and before any
    // parameter handling or backend access.
    if !PUBLIC_WALLET_METHODS.contains(&method) {
        let _ = send_error(
            stream,
            403,
            id,
            ERR_METHOD_NOT_FOUND,
            &format!("method not found: {method}"),
            None,
            &[],
        );
        return;
    }

    if let Some(token) = &state.config.public_token {
        let authorized = request
            .authorization
            .as_deref()
            .and_then(bearer_credential)
            .map(|candidate| token.verify(candidate))
            .unwrap_or(false);
        if !authorized {
            let _ = send_error(
                stream,
                401,
                id,
                ERR_UNAUTHORIZED,
                "authentication required",
                None,
                &[("WWW-Authenticate", "Bearer")],
            );
            return;
        }
    }

    let raw_params = object.get("params");
    match raw_params {
        None | Some(Value::Array(_)) | Some(Value::Object(_)) => {}
        Some(_) => {
            let _ = send_error(
                stream,
                400,
                id,
                ERR_INVALID_PARAMS,
                "params must be an array or object when present",
                None,
                &[],
            );
            return;
        }
    }
    if let Some(original_params) = raw_params {
        if let Err(message) = validate_scan_count(method, Some(original_params)) {
            let _ = send_error(stream, 400, id, ERR_INVALID_PARAMS, &message, None, &[]);
            return;
        }
    }
    let params = bounded_forward_params(method, raw_params);

    let mut client = RpcClient::new(state.config.backend_rpc)
        .with_token(state.config.admin_token.clone())
        .with_timeout(state.config.read_timeout)
        .with_max_response_bytes(PUBLIC_BACKEND_RESPONSE_BYTES);
    match client.call(method, params) {
        Ok(result) => {
            let body = match serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result,
            })) {
                Ok(body) => body,
                Err(_) => {
                    let _ = send_error(
                        stream,
                        500,
                        id,
                        -32603,
                        "internal error",
                        None,
                        &[],
                    );
                    return;
                }
            };
            let _ = write_response(stream, 200, &body, &[]);
        }
        Err(ClientError::Rpc(error)) => {
            let body = match serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": error.to_json(),
            })) {
                Ok(body) => body,
                Err(_) => {
                    let _ = send_error(
                        stream,
                        500,
                        id,
                        -32603,
                        "internal error",
                        None,
                        &[],
                    );
                    return;
                }
            };
            let _ = write_response(stream, 200, &body, &[]);
        }
        Err(_) => {
            let _ = send_error(
                stream,
                502,
                id,
                ERR_BACKEND_UNAVAILABLE,
                "public wallet RPC backend unavailable",
                None,
                &[],
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn allowlist_is_exact() {
        assert_eq!(
            PUBLIC_WALLET_METHODS,
            &[
                "getblockchaininfo",
                "getmempoolinfo",
                "getblockheader",
                "getblock",
                "getstrippedblock",
                "getstrippedblockrange",
                "getcommitmentpath",
                "getanchorroots",
                "sendrawtransaction",
            ]
        );
        for forbidden in [
            "getpeerinfo",
            "getblocktemplate",
            "submitblock",
            "getblockchaininfo_extra",
            "",
        ] {
            assert!(!PUBLIC_WALLET_METHODS.contains(&forbidden));
        }
    }

    #[test]
    fn public_token_length_verification_and_debug_redaction() {
        assert!(matches!(
            PublicWalletRpcToken::from_bytes(b"too-short"),
            Err(PublicRpcError::InvalidTokenLength { .. })
        ));
        let secret = vec![b'A'; 40];
        let token = PublicWalletRpcToken::from_bytes(&secret).expect("valid token");
        assert!(token.verify(&secret));
        assert!(!token.verify(&[b'A'; 39]));
        assert!(!token.verify(&[b'B'; 40]));
        let rendered = format!("{token:?}");
        assert!(rendered.contains("REDACTED"));
        assert!(!rendered.contains("AAAA"), "token bytes leaked: {rendered}");
        assert_eq!(token.len(), 40);
        assert!(PublicWalletRpcToken::from_bytes(vec![b'B'; 1025]).is_err());
        let admin = Arc::new(BearerToken::generate().expect("admin token"));
        let config = PublicWalletRpcConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:1".parse().unwrap(),
            admin,
        )
        .with_public_token(Some(Arc::new(token)));
        let rendered = format!("{config:?}");
        assert!(rendered.contains("REDACTED"));
        assert!(!rendered.contains("AAAA"), "public token leaked: {rendered}");
    }

    #[test]
    fn public_and_admin_tokens_must_be_distinct() {
        let secret = vec![b'D'; 40];
        let admin = Arc::new(BearerToken::from_bytes(&secret).expect("admin bearer token"));
        let public = PublicWalletRpcToken::from_bytes(&secret).expect("public token");
        assert!(public.matches_bearer(admin.as_ref()));
        let same = PublicWalletRpcConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:1".parse().unwrap(),
            admin.clone(),
        )
        .with_public_token(Some(Arc::new(public)));
        let error = same
            .validate()
            .expect_err("equal public/admin tokens must be rejected");
        assert!(
            matches!(&error, PublicRpcError::InvalidConfig(_)),
            "unexpected error: {error:?}"
        );
        assert!(error.to_string().contains("distinct"), "error: {error}");

        let other = vec![b'E'; 40];
        let different = PublicWalletRpcToken::from_bytes(&other).expect("different token");
        assert!(!different.matches_bearer(admin.as_ref()));
        let ok = same.with_public_token(Some(Arc::new(different)));
        assert!(ok.validate().is_ok(), "distinct tokens must validate");
        let no_public = PublicWalletRpcConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:1".parse().unwrap(),
            admin,
        );
        assert!(no_public.validate().is_ok());
    }

    #[test]
    fn token_buckets_match_documented_bursts_refill_and_separation() {
        let base = Instant::now();
        let mut limiter = RateLimiter::new();
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        for _ in 0..PUBLIC_READ_BURST {
            assert!(limiter.allow(ip, BucketKind::Read, base));
        }
        assert!(!limiter.allow(ip, BucketKind::Read, base));
        for _ in 0..PUBLIC_SEND_BURST {
            assert!(limiter.allow(ip, BucketKind::Send, base));
        }
        assert!(!limiter.allow(ip, BucketKind::Send, base));

        let later = base + Duration::from_secs(1);
        assert!(limiter.allow(ip, BucketKind::Send, later));
        assert!(!limiter.allow(ip, BucketKind::Send, later));
        for _ in 0..PUBLIC_READ_REFILL_PER_SEC {
            assert!(limiter.allow(ip, BucketKind::Read, later));
        }
        assert!(!limiter.allow(ip, BucketKind::Read, later));
    }

    #[test]
    fn rate_limiter_caps_entries_and_evicts_oldest_last_seen() {
        let base = Instant::now();
        let mut limiter = RateLimiter::new();
        for index in 0..PUBLIC_MAX_TRACKED_IPS {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0A00_0000u32 + index as u32));
            assert!(limiter.allow(ip, BucketKind::Read, base));
        }
        assert_eq!(limiter.len(), PUBLIC_MAX_TRACKED_IPS);
        let first = IpAddr::V4(Ipv4Addr::from(0x0A00_0000u32));
        let second = IpAddr::V4(Ipv4Addr::from(0x0A00_0001u32));
        assert!(limiter.allow(first, BucketKind::Read, base));
        let newcomer = IpAddr::V4(Ipv4Addr::from(0x0B00_0000u32));
        assert!(limiter.allow(newcomer, BucketKind::Read, base));
        assert_eq!(limiter.len(), PUBLIC_MAX_TRACKED_IPS);
        assert!(limiter.contains(&first), "recently seen entry was evicted");
        assert!(!limiter.contains(&second), "oldest entry was not evicted");
        assert!(limiter.contains(&newcomer));
    }

    #[test]
    fn forwarded_for_uses_leftmost_valid_entry_and_bearer_parsing() {
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            forwarded_ip("203.0.113.9, 10.0.0.1").unwrap_or(peer),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            forwarded_ip("garbage, 198.51.100.7").unwrap_or(peer),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            forwarded_ip("garbage").unwrap_or(peer),
            peer
        );
        assert_eq!(
            forwarded_ip("2001:db8::1").unwrap_or(peer),
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            forwarded_ip("[2001:db8::2]:443").unwrap_or(peer),
            "2001:db8::2".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            forwarded_ip("2001:db8::1").unwrap_or(peer),
            IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap())
        );
        assert_eq!(bearer_credential("Bearer abc"), Some(&b"abc"[..]));
        assert_eq!(bearer_credential("bearer  abc"), Some(&b"abc"[..]));
        assert_eq!(bearer_credential("Basic abc"), None);
        assert_eq!(bearer_credential("Bearer "), None);
        assert_eq!(bearer_credential("Bearer"), None);
    }

    #[test]
    fn bracketed_xff_accepts_only_clean_ipv6_or_valid_numeric_port() {
        let expected: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(forwarded_ip("[2001:db8::1]"), Some(expected));
        assert_eq!(forwarded_ip("[2001:db8::1]:443"), Some(expected));
        assert_eq!(forwarded_ip("[2001:db8::1]:00080"), Some(expected));
        assert_eq!(forwarded_ip("[2001:db8::1]junk"), None);
        assert_eq!(forwarded_ip("[2001:db8::1]:443junk"), None);
        assert_eq!(forwarded_ip("[2001:db8::1]:99999"), None);
        assert_eq!(forwarded_ip("[2001:db8::1]:"), None);
        assert_eq!(forwarded_ip("[127.0.0.1]:80"), None);
        assert_eq!(
            forwarded_ip("[2001:db8::1]junk, 198.51.100.7"),
            Some("198.51.100.7".parse().unwrap())
        );
    }

    #[test]
    fn scan_count_validation_covers_array_and_object_forms() {
        assert!(validate_scan_count(
            "getstrippedblockrange",
            Some(&json!([0, 500]))
        )
        .is_ok());
        assert!(validate_scan_count(
            "getstrippedblockrange",
            Some(&json!([0, 501]))
        )
        .is_err());
        assert!(validate_scan_count(
            "getstrippedblockrange",
            Some(&json!({"start_height": 0, "count": 501}))
        )
        .is_err());
        assert!(validate_scan_count(
            "getstrippedblockrange",
            Some(&json!({"start_height": 0, "count": 10}))
        )
        .is_ok());
        assert!(validate_scan_count(
            "getstrippedblockrange",
            Some(&json!([0]))
        )
        .is_ok());
        assert!(validate_scan_count("getanchorroots", Some(&json!([0, 501]))).is_err());
        assert!(validate_scan_count(
            "getanchorroots",
            Some(&json!({"from_height": 0, "count": 501}))
        )
        .is_err());
        assert!(validate_scan_count(
            "getanchorroots",
            Some(&json!({"from_height": 0, "count": 500}))
        )
        .is_ok());
        assert!(validate_scan_count("getanchorroots", Some(&json!([null, null]))).is_ok());
        assert!(validate_scan_count(
            "getanchorroots",
            Some(&json!({"from_height": 0, "count": null}))
        )
        .is_ok());
        assert!(validate_scan_count(
            "getstrippedblockrange",
            Some(&json!([0, "501"]))
        )
        .is_err());
        assert!(validate_scan_count(
            "getstrippedblockrange",
            Some(&json!([0, "not-a-number"]))
        )
        .is_err());
        assert!(validate_scan_count("getblockchaininfo", Some(&json!([0, 501]))).is_ok());
    }

    #[test]
    fn non_loopback_warning_names_required_tls_termination_options() {
        assert!(non_loopback_warning("127.0.0.1:1".parse().unwrap()).is_none());
        assert!(non_loopback_warning("[::1]:1".parse().unwrap()).is_none());
        let warning = non_loopback_warning("0.0.0.0:8546".parse().unwrap())
            .expect("non-loopback bind must warn");
        for needle in ["plain HTTP", "TLS", "Caddy", "Nginx", "Cloudflare", "Tailscale"] {
            assert!(warning.contains(needle), "warning missing {needle}: {warning}");
        }
    }

    #[test]
    fn anchor_roots_default_and_null_counts_are_bounded_to_500() {
        assert_eq!(
            bounded_forward_params("getblockchaininfo", None),
            json!([])
        );
        assert_eq!(
            bounded_forward_params("getanchorroots", None),
            json!({"count": PUBLIC_MAX_SCAN_COUNT})
        );
        assert_eq!(
            bounded_forward_params("getanchorroots", Some(&json!([]))),
            json!([null, PUBLIC_MAX_SCAN_COUNT])
        );
        assert_eq!(
            bounded_forward_params("getanchorroots", Some(&json!([7]))),
            json!([7, PUBLIC_MAX_SCAN_COUNT])
        );
        assert_eq!(
            bounded_forward_params("getanchorroots", Some(&json!([7, null]))),
            json!([7, PUBLIC_MAX_SCAN_COUNT])
        );
        assert_eq!(
            bounded_forward_params("getanchorroots", Some(&json!([7, 10]))),
            json!([7, 10])
        );
        assert_eq!(
            bounded_forward_params("getanchorroots", Some(&json!({"from_height": 7}))),
            json!({"from_height": 7, "count": PUBLIC_MAX_SCAN_COUNT})
        );
        assert_eq!(
            bounded_forward_params(
                "getanchorroots",
                Some(&json!({"from_height": 7, "count": null}))
            ),
            json!({"from_height": 7, "count": PUBLIC_MAX_SCAN_COUNT})
        );
        assert_eq!(
            bounded_forward_params(
                "getanchorroots",
                Some(&json!({"from_height": 7, "count": 10}))
            ),
            json!({"from_height": 7, "count": 10})
        );
        assert_eq!(
            bounded_forward_params(
                "getstrippedblockrange",
                Some(&json!([0, 64]))
            ),
            json!([0, 64])
        );
    }
}

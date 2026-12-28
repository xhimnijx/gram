//! Configuration and bind-policy validation.
//!
//! The bind policy is deliberately fail-closed: a loopback socket needs no
//! token, while any non-loopback socket needs *both* the explicit
//! `allow_non_loopback` opt-in and a bearer token of at least
//! [`MIN_BEARER_TOKEN_BYTES`] bytes.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use gram_pow::CoinbaseOutputV1;

use crate::util::{constant_time_eq, encode_hex};

/// Minimum bearer-token length accepted from any source.
pub const MIN_BEARER_TOKEN_BYTES: usize = 32;
/// Upper bound to keep credential comparisons bounded.
pub const MAX_BEARER_TOKEN_BYTES: usize = 1024;

/// Default hard request-body limit for ordinary JSON-RPC methods.
pub const DEFAULT_HTTP_BODY_BYTES: usize = 64 * 1024;
/// Default and *hard ceiling* for a `submitblock` request body.
pub const DEFAULT_MAX_SUBMIT_BLOCK_BYTES: usize = 16 * 1024 * 1024;
/// Hard ceiling for `submitblock`; configuration cannot raise this.
pub const HARD_MAX_SUBMIT_BLOCK_BYTES: usize = 16 * 1024 * 1024;
/// `sendrawtransaction` carries a canonical transaction with a proof. The
/// default 64 KiB limit intentionally does not apply; this separate, bounded
/// limit (and hard ceiling) does.
pub const DEFAULT_MAX_SEND_RAW_TRANSACTION_BYTES: usize = 1024 * 1024;
/// Hard ceiling for `sendrawtransaction`; configuration cannot raise this.
pub const HARD_MAX_SEND_RAW_TRANSACTION_BYTES: usize = 1024 * 1024;
/// Default header block (request line + headers) limit.
pub const DEFAULT_MAX_HEADER_BYTES: usize = 16 * 1024;
/// Default request-line limit.
pub const DEFAULT_MAX_REQUEST_LINE_BYTES: usize = 8 * 1024;
/// Default maximum number of header fields.
pub const DEFAULT_MAX_HEADERS: usize = 100;
/// Default maximum simultaneously served HTTP connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 32;
/// Default HTTP requests served on one keep-alive connection.
pub const DEFAULT_MAX_REQUESTS_PER_CONNECTION: usize = 100;
/// Default per-read socket timeout.
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Default per-write socket timeout.
pub const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Default whole-request deadline.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// Default idle time to keep an idle keep-alive connection.
pub const DEFAULT_KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(2);
/// Default maximum JSON-RPC batch length.
pub const DEFAULT_MAX_BATCH: usize = 16;
/// Default maximum JSON nesting depth accepted before parsing.
pub const DEFAULT_MAX_JSON_DEPTH: usize = 64;

/// An opaque bearer credential. `Debug` never prints the bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct BearerToken {
    bytes: Vec<u8>,
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BearerToken([REDACTED; {} bytes])", self.bytes.len())
    }
}

impl BearerToken {
    /// Generate a token from the operating system CSPRNG: 32 random bytes,
    /// hex-encoded to 64 ASCII characters so it is valid in an HTTP
    /// `Authorization: Bearer <token>` header. Entropy remains 256 bits.
    pub fn generate() -> Result<Self, ConfigError> {
        let mut random = [0u8; MIN_BEARER_TOKEN_BYTES];
        getrandom::fill(&mut random).map_err(|_| ConfigError::EntropyUnavailable)?;
        Self::from_bytes(encode_hex(&random).into_bytes())
    }

    /// Wrap operator-supplied secret bytes. The length must be in
    /// `MIN_BEARER_TOKEN_BYTES..=MAX_BEARER_TOKEN_BYTES`.
    ///
    /// This constructor cannot and does not measure entropy. Production callers
    /// should use [`BearerToken::generate`] or load >= 32 uniformly random bytes
    /// from an owner-controlled secret file.
    pub fn from_bytes(bytes: impl AsRef<[u8]>) -> Result<Self, ConfigError> {
        let bytes = bytes.as_ref();
        if bytes.len() < MIN_BEARER_TOKEN_BYTES || bytes.len() > MAX_BEARER_TOKEN_BYTES {
            return Err(ConfigError::TokenLength {
                actual: bytes.len(),
                minimum: MIN_BEARER_TOKEN_BYTES,
                maximum: MAX_BEARER_TOKEN_BYTES,
            });
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    /// Constant-time verification of a presented token.
    pub fn verify(&self, candidate: &[u8]) -> bool {
        constant_time_eq(&self.bytes, candidate)
    }

    /// Crate-internal accessor used only by the typed client to build the
    /// `Authorization` header. Never logged or formatted.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        false
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    NonLoopbackWithoutOptIn(SocketAddr),
    NonLoopbackWithoutToken(SocketAddr),
    TokenLength {
        actual: usize,
        minimum: usize,
        maximum: usize,
    },
    EntropyUnavailable,
    InvalidLimit(&'static str),
    InvalidTimeout(&'static str),
    InvalidPayouts(String),
    InvalidAllowedHost(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonLoopbackWithoutOptIn(addr) => write!(
                f,
                "refusing non-loopback bind {addr}: set allow_non_loopback and configure a bearer token"
            ),
            Self::NonLoopbackWithoutToken(addr) => write!(
                f,
                "refusing non-loopback bind {addr}: a bearer token of >= {MIN_BEARER_TOKEN_BYTES} bytes is required"
            ),
            Self::TokenLength {
                actual,
                minimum,
                maximum,
            } => write!(
                f,
                "bearer token must be {minimum}..={maximum} bytes, got {actual}"
            ),
            Self::EntropyUnavailable => write!(f, "operating system CSPRNG is unavailable"),
            Self::InvalidLimit(name) => write!(f, "invalid limit: {name}"),
            Self::InvalidTimeout(name) => write!(f, "invalid timeout: {name}"),
            Self::InvalidPayouts(reason) => write!(f, "invalid payout configuration: {reason}"),
            Self::InvalidAllowedHost(entry) => write!(
                f,
                "invalid allowed_hosts entry (expected host or host:port): {entry}"
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

fn validate_bind_policy(
    bind_addr: SocketAddr,
    allow_non_loopback: bool,
    token: Option<&Arc<BearerToken>>,
) -> Result<(), ConfigError> {
    if let Some(token) = token {
        if token.len() < MIN_BEARER_TOKEN_BYTES || token.len() > MAX_BEARER_TOKEN_BYTES {
            return Err(ConfigError::TokenLength {
                actual: token.len(),
                minimum: MIN_BEARER_TOKEN_BYTES,
                maximum: MAX_BEARER_TOKEN_BYTES,
            });
        }
    }
    if !bind_addr.ip().is_loopback() {
        if !allow_non_loopback {
            return Err(ConfigError::NonLoopbackWithoutOptIn(bind_addr));
        }
        if token.is_none() {
            return Err(ConfigError::NonLoopbackWithoutToken(bind_addr));
        }
    }
    Ok(())
}

/// HTTP JSON-RPC server configuration. `Default` is loopback-only.
#[derive(Clone, Debug)]
pub struct RpcConfig {
    pub bind_addr: SocketAddr,
    pub allow_non_loopback: bool,
    pub bearer_token: Option<Arc<BearerToken>>,
    /// Extra hostnames (optionally `host:port`) accepted in the HTTP `Host`
    /// header. Loopback binds always also allow `localhost`, `127.0.0.1` and
    /// `[::1]`; non-loopback binds allow only the bind IP and this list.
    pub allowed_hosts: Vec<String>,
    /// Hard limit for ordinary methods (getblock, getblocktemplate, ...).
    pub max_body_bytes: usize,
    /// Limit/cap for `submitblock`; cannot exceed `HARD_MAX_SUBMIT_BLOCK_BYTES`.
    pub max_submit_block_bytes: usize,
    /// Limit for `sendrawtransaction` (a transaction contains a proof).
    pub max_send_raw_transaction_bytes: usize,
    pub max_header_bytes: usize,
    pub max_request_line_bytes: usize,
    pub max_headers: usize,
    pub max_connections: usize,
    pub max_requests_per_connection: usize,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub request_timeout: Duration,
    pub keep_alive_timeout: Duration,
    pub max_batch: usize,
    pub max_json_depth: usize,
}

impl Default for RpcConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 8545)),
            allow_non_loopback: false,
            bearer_token: None,
            allowed_hosts: Vec::new(),
            max_body_bytes: DEFAULT_HTTP_BODY_BYTES,
            max_submit_block_bytes: DEFAULT_MAX_SUBMIT_BLOCK_BYTES,
            max_send_raw_transaction_bytes: DEFAULT_MAX_SEND_RAW_TRANSACTION_BYTES,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_request_line_bytes: DEFAULT_MAX_REQUEST_LINE_BYTES,
            max_headers: DEFAULT_MAX_HEADERS,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_requests_per_connection: DEFAULT_MAX_REQUESTS_PER_CONNECTION,
            read_timeout: DEFAULT_READ_TIMEOUT,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            keep_alive_timeout: DEFAULT_KEEP_ALIVE_TIMEOUT,
            max_batch: DEFAULT_MAX_BATCH,
            max_json_depth: DEFAULT_MAX_JSON_DEPTH,
        }
    }
}

impl RpcConfig {
    /// A loopback config bound to `127.0.0.1:<port>`.
    pub fn loopback(port: u16) -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], port)),
            ..Self::default()
        }
    }

    /// Validate limits and bind policy. Called by [`crate::http::RpcServer::bind`].
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_bind_policy(self.bind_addr, self.allow_non_loopback, self.bearer_token.as_ref())?;
        for entry in &self.allowed_hosts {
            if entry.trim() != entry || parse_host_port(entry).is_none() {
                return Err(ConfigError::InvalidAllowedHost(entry.chars().take(80).collect()));
            }
        }
        if self.max_body_bytes == 0 || self.max_body_bytes > HARD_MAX_SUBMIT_BLOCK_BYTES {
            return Err(ConfigError::InvalidLimit("max_body_bytes"));
        }
        if self.max_submit_block_bytes == 0
            || self.max_submit_block_bytes > HARD_MAX_SUBMIT_BLOCK_BYTES
        {
            return Err(ConfigError::InvalidLimit("max_submit_block_bytes"));
        }
        if self.max_send_raw_transaction_bytes == 0
            || self.max_send_raw_transaction_bytes > HARD_MAX_SEND_RAW_TRANSACTION_BYTES
        {
            return Err(ConfigError::InvalidLimit("max_send_raw_transaction_bytes"));
        }
        if self.max_header_bytes == 0 || self.max_header_bytes > 1024 * 1024 {
            return Err(ConfigError::InvalidLimit("max_header_bytes"));
        }
        if self.max_request_line_bytes == 0 || self.max_request_line_bytes > self.max_header_bytes {
            return Err(ConfigError::InvalidLimit("max_request_line_bytes"));
        }
        if self.max_headers == 0 || self.max_headers > 1024 {
            return Err(ConfigError::InvalidLimit("max_headers"));
        }
        if self.max_connections == 0 || self.max_connections > 1024 {
            return Err(ConfigError::InvalidLimit("max_connections"));
        }
        if self.max_requests_per_connection == 0 || self.max_requests_per_connection > 1_000_000 {
            return Err(ConfigError::InvalidLimit("max_requests_per_connection"));
        }
        for (name, timeout) in [
            ("read_timeout", self.read_timeout),
            ("write_timeout", self.write_timeout),
            ("request_timeout", self.request_timeout),
            ("keep_alive_timeout", self.keep_alive_timeout),
        ] {
            if timeout.is_zero() || timeout > Duration::from_secs(600) {
                return Err(ConfigError::InvalidTimeout(name));
            }
        }
        if self.max_batch == 0 || self.max_batch > 64 {
            return Err(ConfigError::InvalidLimit("max_batch"));
        }
        if self.max_json_depth == 0 || self.max_json_depth > 128 {
            return Err(ConfigError::InvalidLimit("max_json_depth"));
        }
        Ok(())
    }
}

/// Stratum/P2Pool JSON-lines server configuration.
#[derive(Clone, Debug)]
pub struct StratumConfig {
    pub bind_addr: SocketAddr,
    pub allow_non_loopback: bool,
    pub bearer_token: Option<Arc<BearerToken>>,
    /// 1..=128 public-only coinbase payout outputs. Required.
    pub payouts: Vec<CoinbaseOutputV1>,
    /// Multiple of the network target used as the easier share target (clamped
    /// to `gram_pow::MAX_TARGET`). Must be >= 1.
    pub share_target_multiplier: u64,
    /// Jobs expire after this many seconds.
    pub job_max_age_secs: u64,
    pub max_line_bytes: usize,
    pub max_connections: usize,
    pub request_rate_burst: u32,
    pub request_rate_refill_per_sec: u32,
    pub share_rate_burst: u32,
    pub share_rate_refill_per_sec: u32,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    /// Hard cap on requests served by one connection before it is closed.
    pub max_requests_per_connection: u64,
}

impl Default for StratumConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 3333)),
            allow_non_loopback: false,
            bearer_token: None,
            payouts: Vec::new(),
            share_target_multiplier: 256,
            job_max_age_secs: 60,
            max_line_bytes: 16 * 1024,
            max_connections: 64,
            request_rate_burst: 64,
            request_rate_refill_per_sec: 32,
            share_rate_burst: 8,
            share_rate_refill_per_sec: 2,
            read_timeout: DEFAULT_READ_TIMEOUT,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            max_requests_per_connection: 100_000,
        }
    }
}

impl StratumConfig {
    pub fn loopback(port: u16, payouts: Vec<CoinbaseOutputV1>) -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], port)),
            payouts,
            ..Self::default()
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_bind_policy(self.bind_addr, self.allow_non_loopback, self.bearer_token.as_ref())?;
        validate_payouts(&self.payouts).map_err(ConfigError::InvalidPayouts)?;
        if self.share_target_multiplier == 0 {
            return Err(ConfigError::InvalidLimit("share_target_multiplier"));
        }
        if self.job_max_age_secs == 0 || self.job_max_age_secs > 3600 {
            return Err(ConfigError::InvalidLimit("job_max_age_secs"));
        }
        if self.max_line_bytes < 128 || self.max_line_bytes > 1024 * 1024 {
            return Err(ConfigError::InvalidLimit("max_line_bytes"));
        }
        if self.max_connections == 0 || self.max_connections > 1024 {
            return Err(ConfigError::InvalidLimit("max_connections"));
        }
        if self.request_rate_burst == 0
            || self.request_rate_refill_per_sec == 0
            || self.share_rate_burst == 0
            || self.share_rate_refill_per_sec == 0
        {
            return Err(ConfigError::InvalidLimit("stratum rate bucket"));
        }
        if self.request_rate_burst > 1_000_000
            || self.share_rate_burst > 1_000_000
            || self.request_rate_refill_per_sec > 1_000_000
            || self.share_rate_refill_per_sec > 1_000_000
        {
            return Err(ConfigError::InvalidLimit("stratum rate bucket"));
        }
        for (name, timeout) in [
            ("read_timeout", self.read_timeout),
            ("write_timeout", self.write_timeout),
        ] {
            if timeout.is_zero() || timeout > Duration::from_secs(600) {
                return Err(ConfigError::InvalidTimeout(name));
            }
        }
        if self.max_requests_per_connection == 0 {
            return Err(ConfigError::InvalidLimit("max_requests_per_connection"));
        }
        Ok(())
    }
}

/// Validate a 1..=128 public-only payout vector without deriving commitments.
pub fn validate_payouts(payouts: &[CoinbaseOutputV1]) -> Result<(), String> {
    if payouts.is_empty() || payouts.len() > gram_pow::COINBASE_V1_MAX_OUTPUTS {
        return Err(format!(
            "payout count must be 1..={}, got {}",
            gram_pow::COINBASE_V1_MAX_OUTPUTS,
            payouts.len()
        ));
    }
    for (index, output) in payouts.iter().enumerate() {
        if output.value == 0 {
            return Err(format!("payout[{index}].value must be >= 1"));
        }
        if !output.pk.iter().all(|word| gram_pow::is_canonical_word_v1(*word)) {
            return Err(format!("payout[{index}].pk has a non-canonical word"));
        }
        if !output.rho.iter().all(|word| gram_pow::is_canonical_word_v1(*word)) {
            return Err(format!("payout[{index}].rho has a non-canonical word"));
        }
        if !output.rcm.iter().all(|word| gram_pow::is_canonical_word_v1(*word)) {
            return Err(format!("payout[{index}].rcm has a non-canonical word"));
        }
    }
    Ok(())
}

/// Parse an HTTP host authority (`host`, `host:port`, `[v6]` or `[v6]:port`)
/// into (lower-case host, optional port). Rejects userinfo, paths, whitespace
/// and malformed brackets/ports so a hostile `Host`/`Referer` cannot smuggle a
/// different hostname.
pub(crate) fn parse_host_port(value: &str) -> Option<(String, Option<u16>)> {
    let value = value.trim();
    if value.is_empty() || value.len() > 255 {
        return None;
    }
    if value.bytes().any(|byte| {
        byte.is_ascii_whitespace()
            || matches!(byte, b'/' | b'\\' | b'@' | b',' | b'?' | b'#' | b';')
    }) {
        return None;
    }
    if let Some(rest) = value.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        if host.is_empty() || host.contains('[') || host.contains(']') {
            return None;
        }
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            None
        } else {
            let text = after.strip_prefix(':')?;
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            Some(text.parse::<u16>().ok()?)
        };
        return Some((format!("[{}]", host.to_ascii_lowercase()), port));
    }
    if value.contains('[') || value.contains(']') {
        return None;
    }
    if let Some((host, port)) = value.rsplit_once(':') {
        // Unbracketed IPv6 is not a valid authority and ambiguous with a port.
        if host.contains(':') || host.is_empty() {
            return None;
        }
        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        return Some((host.to_ascii_lowercase(), Some(port.parse::<u16>().ok()?)));
    }
    if value.contains(':') {
        return None;
    }
    Some((value.to_ascii_lowercase(), None))
}

fn host_entry_allows(
    entry: &(String, Option<u16>),
    host: &(String, Option<u16>),
    bound_port: u16,
) -> bool {
    if entry.0 != host.0 {
        return false;
    }
    match (entry.1, host.1) {
        (Some(expected), Some(actual)) => expected == actual,
        (Some(_), None) => false,
        (None, Some(actual)) => actual == bound_port,
        (None, None) => true,
    }
}

fn host_entries(config: &RpcConfig) -> Vec<(String, Option<u16>)> {
    let mut entries = Vec::new();
    for entry in &config.allowed_hosts {
        if let Some(parsed) = parse_host_port(entry) {
            entries.push(parsed);
        }
    }
    let bind_ip = config.bind_addr.ip();
    if bind_ip.is_loopback() {
        entries.push(("localhost".into(), None));
        entries.push(("127.0.0.1".into(), None));
        entries.push(("[::1]".into(), None));
    }
    let bind_host = match bind_ip {
        std::net::IpAddr::V4(ip) => ip.to_string(),
        std::net::IpAddr::V6(ip) => format!("[{ip}]"),
    };
    entries.push((bind_host.to_ascii_lowercase(), None));
    entries
}

/// Strict `Host` header allowlist check. The socket's actual bound port is
/// stored in `config.bind_addr` by `RpcServer::bind` (including for port 0).
pub fn host_header_allowed(config: &RpcConfig, value: &str) -> bool {
    let Some(host) = parse_host_port(value) else {
        return false;
    };
    let bound_port = config.bind_addr.port();
    host_entries(config)
        .iter()
        .any(|entry| host_entry_allows(entry, &host, bound_port))
}

/// A `Referer` is accepted only when it is an absolute http(s) URL whose
/// authority host is in the exact same allowlist as `Host` (no userinfo).
pub fn referer_allowed(config: &RpcConfig, value: &str) -> bool {
    let value = value.trim();
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return false;
    }
    host_header_allowed(config, authority)
}

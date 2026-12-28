//! Pure-std HTTP/1.1 JSON-RPC server.
//!
//! One thread per accepted connection, bounded by `max_connections`; a
//! non-blocking accept loop with a stop flag; per-socket and per-request
//! deadlines; bounded request lines, headers, header count and bodies. Nothing
//! in this module logs tokens, IP addresses or request bodies.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::backend::RpcBackend;
use crate::config::{host_header_allowed, referer_allowed, BearerToken, RpcConfig};
use crate::error::{
    RpcError, ServerError, ERR_INVALID_REQUEST, ERR_UNAUTHORIZED, ERR_UNAVAILABLE,
};
use crate::jsonrpc;

const READ_CHUNK: usize = 8192;
/// Global RAII budget for concurrent bodies above the ordinary 64 KiB limit.
const LARGE_BODY_GLOBAL_BUDGET: usize = 32 * 1024 * 1024;
/// The streaming lexer may skip at most this much leading JSON whitespace.
const LEXER_LEADING_WS_LIMIT: usize = 64 * 1024;
/// Before a top-level method is confirmed, at most 1 MiB is buffered.
const PRE_METHOD_BODY_LIMIT: usize = 1024 * 1024;

struct Shared {
    stop: AtomicBool,
    active: AtomicUsize,
    /// Sum of declared body sizes of in-flight requests above 64 KiB.
    large_body_used: AtomicUsize,
}

impl Shared {
    fn new() -> Self {
        Self {
            stop: AtomicBool::new(false),
            active: AtomicUsize::new(0),
            large_body_used: AtomicUsize::new(0),
        }
    }

    /// Try to reserve one connection slot without exceeding `max`.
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
}

struct LargeBodyPermit {
    shared: Arc<Shared>,
    bytes: usize,
}

impl Drop for LargeBodyPermit {
    fn drop(&mut self) {
        self.shared
            .large_body_used
            .fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

fn reserve_large_body(shared: &Arc<Shared>, bytes: usize) -> Option<LargeBodyPermit> {
    let mut used = shared.large_body_used.load(Ordering::Acquire);
    loop {
        let next = used.checked_add(bytes)?;
        if next > LARGE_BODY_GLOBAL_BUDGET {
            return None;
        }
        match shared.large_body_used.compare_exchange_weak(
            used,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                return Some(LargeBodyPermit {
                    shared: shared.clone(),
                    bytes,
                })
            }
            Err(actual) => used = actual,
        }
    }
}

struct ConnGuard {
    shared: Arc<Shared>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.shared.release();
    }
}

/// A bound HTTP JSON-RPC server, not yet accepting. Call [`RpcServer::run`] to
/// start its accept thread.
pub struct RpcServer {
    listener: TcpListener,
    config: RpcConfig,
    backend: Arc<dyn RpcBackend>,
}

impl RpcServer {
    /// Validate `config`, then bind the listener synchronously. Port 0 is
    /// allowed and [`RpcServer::local_addr`] exposes the assigned port.
    pub fn bind(
        mut config: RpcConfig,
        backend: Arc<dyn RpcBackend>,
    ) -> Result<Self, ServerError> {
        config.validate()?;
        let listener = TcpListener::bind(config.bind_addr)?;
        // Host-port allowlist checks need the actual port even when port 0 was
        // requested. Keep the resolved bind port in the cloned connection config.
        let local = listener.local_addr()?;
        config.bind_addr.set_port(local.port());
        Ok(Self {
            listener,
            config,
            backend,
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Spawn the accept loop and return a shutdown/join handle.
    pub fn run(self) -> Result<RpcServerHandle, ServerError> {
        let RpcServer {
            listener,
            config,
            backend,
        } = self;
        listener.set_nonblocking(true)?;
        let local_addr = listener.local_addr()?;
        let shared = Arc::new(Shared::new());
        let shared_accept = shared.clone();
        let join = thread::Builder::new()
            .name("gram-rpc-accept".into())
            .spawn(move || accept_loop(listener, config, backend, shared_accept))
            .map_err(|error| ServerError::Thread(error.to_string()))?;
        Ok(RpcServerHandle {
            shared,
            join: Some(join),
            local_addr,
        })
    }

    /// Blocking convenience: run until [`RpcServerHandle::stop`] is called by
    /// another thread holding a cloned stop flag (or until shutdown).
    pub fn serve(self) -> Result<(), ServerError> {
        let handle = self.run()?;
        handle.wait().map_err(|_| ServerError::Thread("server thread panicked".into()))
    }
}

/// Running server handle. Dropping it signals stop and joins the accept and
/// connection threads (bounded by the configured read timeout).
pub struct RpcServerHandle {
    shared: Arc<Shared>,
    join: Option<JoinHandle<()>>,
    local_addr: SocketAddr,
}

impl RpcServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stop(&self) {
        self.shared.stop.store(true, Ordering::SeqCst);
    }

    pub fn is_stopped(&self) -> bool {
        self.shared.stop.load(Ordering::SeqCst)
    }

    pub fn active_connections(&self) -> usize {
        self.shared.active.load(Ordering::SeqCst)
    }

    /// Signal stop and wait for the accept loop and all connection threads.
    pub fn wait(mut self) -> std::thread::Result<()> {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            join.join()
        } else {
            Ok(())
        }
    }

    /// Alias for [`RpcServerHandle::wait`] with a more intent-revealing name.
    pub fn shutdown(self) -> std::thread::Result<()> {
        self.wait()
    }
}

impl Drop for RpcServerHandle {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn reject_overloaded(stream: &mut TcpStream) {
    let _ = stream.set_nonblocking(true);
    let _ = stream.write_all(
        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\nRetry-After: 1\r\n\r\n",
    );
}

fn accept_loop(
    listener: TcpListener,
    config: RpcConfig,
    backend: Arc<dyn RpcBackend>,
    shared: Arc<Shared>,
) {
    let mut handles: Vec<JoinHandle<()>> = Vec::new();
    while !shared.stop.load(Ordering::SeqCst) {
        // Reap completed connection threads so the handle vector stays bounded
        // by max_connections.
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
                // The peer address is intentionally never logged or stored.
                if !shared.acquire(config.max_connections) {
                    reject_overloaded(&mut stream);
                    continue;
                }
                let guard = ConnGuard {
                    shared: shared.clone(),
                };
                let configured = stream.set_nonblocking(false).is_ok()
                    && stream.set_nodelay(true).is_ok()
                    && stream.set_read_timeout(Some(config.read_timeout)).is_ok()
                    && stream.set_write_timeout(Some(config.write_timeout)).is_ok();
                if !configured {
                    // Dropping `guard` releases the connection slot.
                    drop(guard);
                    continue;
                }
                let backend_conn = backend.clone();
                let config_conn = config.clone();
                let shared_conn = shared.clone();
                let spawned = thread::Builder::new()
                    .name("gram-rpc-conn".into())
                    .spawn(move || {
                        let _guard = guard;
                        let _ = serve_connection(stream, &*backend_conn, &config_conn, &shared_conn);
                    });
                match spawned {
                    Ok(handle) => handles.push(handle),
                    Err(_) => {
                        // The closure (and its ConnGuard) was dropped by the
                        // failed spawn, so the slot is already released.
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                // Transient accept errors (e.g. descriptor pressure) must not
                // spin; back off briefly and continue until shutdown.
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
    for handle in handles {
        let _ = handle.join();
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|window| window == needle)
}

struct HttpReject {
    status: u16,
    reason: &'static str,
    code: i64,
    message: String,
}

impl HttpReject {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: 400,
            reason: "Bad Request",
            code: ERR_INVALID_REQUEST,
            message: message.into(),
        }
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: 403,
            reason: "Forbidden",
            code: ERR_INVALID_REQUEST,
            message: message.into(),
        }
    }
}

struct RequestHead {
    method: String,
    target: String,
    version_minor: u8,
    content_length: Option<usize>,
    content_type: Option<String>,
    authorization: Option<String>,
    connection_close: bool,
    connection_keep_alive: bool,
    transfer_encoding: bool,
    expect_continue: bool,
}

fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
                | b'`' | b'|' | b'~'
        )
}

fn parse_head(head: &[u8], config: &RpcConfig) -> Result<RequestHead, HttpReject> {
    let text = std::str::from_utf8(head)
        .map_err(|_| HttpReject::bad_request("request head is not ASCII/UTF-8"))?;
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| HttpReject::bad_request("missing request line"))?;
    if request_line.len() > config.max_request_line_bytes {
        return Err(HttpReject {
            status: 414,
            reason: "URI Too Long",
            code: ERR_INVALID_REQUEST,
            message: "request line exceeds limit".into(),
        });
    }
    let parts: Vec<&str> = request_line.split(' ').collect();
    if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
        return Err(HttpReject::bad_request("malformed request line"));
    }
    let method = parts[0];
    if !method.bytes().all(is_tchar) {
        return Err(HttpReject::bad_request("invalid method token"));
    }
    let target = parts[1];
    if !target.starts_with('/') || !target.is_ascii() {
        return Err(HttpReject::bad_request("invalid request target"));
    }
    let version_minor = match parts[2] {
        "HTTP/1.1" => 1u8,
        "HTTP/1.0" => 0u8,
        _ => {
            return Err(HttpReject {
                status: 505,
                reason: "HTTP Version Not Supported",
                code: ERR_INVALID_REQUEST,
                message: "only HTTP/1.0 and HTTP/1.1 are supported".into(),
            })
        }
    };

    let mut header_count = 0usize;
    let mut content_length: Option<usize> = None;
    let mut content_type: Option<String> = None;
    let mut authorization: Option<String> = None;
    let mut host_value: Option<String> = None;
    let mut origin_present = false;
    let mut referer_value: Option<String> = None;
    let mut referer_bad = false;
    let mut connection_close = false;
    let mut connection_keep_alive = false;
    let mut transfer_encoding = false;
    let mut expect_continue = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(HttpReject::bad_request("obsolete header folding is not accepted"));
        }
        header_count += 1;
        if header_count > config.max_headers {
            return Err(HttpReject {
                status: 431,
                reason: "Request Header Fields Too Large",
                code: ERR_INVALID_REQUEST,
                message: "too many header fields".into(),
            });
        }
        let Some(colon) = line.find(':') else {
            return Err(HttpReject::bad_request("header field has no colon"));
        };
        let name = &line[..colon];
        if name.is_empty() || !name.bytes().all(|byte| is_tchar(byte) && byte.is_ascii()) {
            return Err(HttpReject::bad_request("invalid header field name"));
        }
        let value = line[colon + 1..].trim_matches(|character| character == ' ' || character == '\t');
        if value
            .bytes()
            .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f || byte >= 0x80)
        {
            return Err(HttpReject::bad_request("invalid header field value"));
        }
        let name_lower = name.to_ascii_lowercase();
        match name_lower.as_str() {
            "content-length" => {
                if content_length.is_some() {
                    return Err(HttpReject::bad_request("duplicate Content-Length"));
                }
                if value.is_empty()
                    || value.len() > 20
                    || !value.bytes().all(|byte| byte.is_ascii_digit())
                {
                    return Err(HttpReject::bad_request("invalid Content-Length"));
                }
                let parsed = value
                    .parse::<usize>()
                    .map_err(|_| HttpReject::bad_request("Content-Length is out of range"))?;
                content_length = Some(parsed);
            }
            "content-type" => {
                if content_type.is_some() {
                    return Err(HttpReject::bad_request("duplicate Content-Type"));
                }
                content_type = Some(value.to_string());
            }
            "authorization" => {
                if authorization.is_some() {
                    return Err(HttpReject::bad_request("duplicate Authorization"));
                }
                authorization = Some(value.to_string());
            }
            "host" => {
                if host_value.is_some() {
                    return Err(HttpReject::bad_request("duplicate Host"));
                }
                if value.is_empty() || value.len() > 255 {
                    return Err(HttpReject::forbidden("invalid Host"));
                }
                host_value = Some(value.to_string());
            }
            "origin" => {
                // Any Origin header is rejected: this is a loopback/operator
                // JSON-RPC endpoint, never a browser cross-origin API.
                origin_present = true;
            }
            "referer" => {
                if referer_value.is_some() {
                    referer_bad = true;
                } else {
                    referer_value = Some(value.to_string());
                }
            }
            "connection" => {
                for token in value.split(',').map(|token| token.trim().to_ascii_lowercase()) {
                    if token == "close" {
                        connection_close = true;
                    } else if token == "keep-alive" {
                        connection_keep_alive = true;
                    }
                }
            }
            "transfer-encoding" => {
                transfer_encoding = true;
            }
            "expect" => {
                if value.eq_ignore_ascii_case("100-continue") {
                    expect_continue = true;
                } else {
                    return Err(HttpReject {
                        status: 417,
                        reason: "Expectation Failed",
                        code: ERR_INVALID_REQUEST,
                        message: "unsupported Expect value".into(),
                    });
                }
            }
            _ => {}
        }
    }
    if version_minor == 1 && host_value.is_none() {
        return Err(HttpReject::bad_request("HTTP/1.1 requires a Host header"));
    }
    if origin_present {
        return Err(HttpReject::forbidden("Origin header is not allowed"));
    }
    if referer_bad
        || referer_value
            .as_deref()
            .map(|value| !referer_allowed(config, value))
            .unwrap_or(false)
    {
        return Err(HttpReject::forbidden("Referer host is not allowed"));
    }
    if let Some(host) = &host_value {
        if !host_header_allowed(config, host) {
            return Err(HttpReject::forbidden("Host is not in the allowlist"));
        }
    }
    Ok(RequestHead {
        method: method.to_string(),
        target: target.to_string(),
        version_minor,
        content_length,
        content_type,
        authorization,
        connection_close,
        connection_keep_alive,
        transfer_encoding,
        expect_continue,
    })
}

fn bearer_matches(value: &str, token: &BearerToken) -> bool {
    let mut parts = value.splitn(2, ' ');
    let Some(scheme) = parts.next() else {
        return false;
    };
    let Some(candidate) = parts.next() else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return false;
    }
    // Compare exactly, in constant time. Do not trim the token itself; an
    // Authorization header must match byte-for-byte after "Bearer ".
    token.verify(candidate.as_bytes())
}

fn error_envelope(id: Value, error: &RpcError) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": error.to_json(),
    })
}

fn error_envelope_bytes(id: Value, error: &RpcError) -> Vec<u8> {
    match serde_json::to_vec(&error_envelope(id, error)) {
        Ok(bytes) => bytes,
        Err(_) => b"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"internal error\"}}".to_vec(),
    }
}

fn send_json_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &[u8],
    close: bool,
    extra_headers: &[(&str, &str)],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {}\r\nServer: gram-rpc\r\n",
        body.len(),
        if close { "close" } else { "keep-alive" }
    );
    for (name, value) in extra_headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}

fn send_empty_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    close: bool,
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: {}\r\nServer: gram-rpc\r\n\r\n",
        if close { "close" } else { "keep-alive" }
    );
    stream.write_all(head.as_bytes())?;
    stream.flush()
}

fn send_http_error(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    code: i64,
    message: &str,
    close: bool,
    extra_headers: &[(&str, &str)],
) -> std::io::Result<()> {
    let error = RpcError::new(code, message);
    let body = error_envelope_bytes(Value::Null, &error);
    let result = send_json_response(stream, status, reason, &body, close, extra_headers)?;
    if close {
        // R2-LOW-1: half-close the write side, then briefly drain unread request
        // bytes so Windows/Linux clients receive the 431/413 response instead
        // of a connection reset. Bounded to 64 KiB and a 50 ms read timeout.
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
        let mut remaining = 64 * 1024usize;
        let mut sink = [0u8; 8192];
        while remaining > 0 {
            let want = remaining.min(sink.len());
            match stream.read(&mut sink[..want]) {
                Ok(0) => break,
                Ok(read) => remaining -= read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }
    Ok(result)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TopKey {
    Jsonrpc,
    Id,
    Method,
    Params,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StringRole {
    Key,
    MethodValue,
    Other,
}

enum LexDecision {
    NeedMore,
    /// The top-level `"method"` string value is complete; this is the hard
    /// body cap for that method (16 MiB / 1 MiB / ordinary 64 KiB).
    Method { cap: usize },
    Reject { message: &'static str },
}

/// Panic-free incremental JSON lexer for request bodies above the ordinary
/// 64 KiB limit. It tracks string escapes and container nesting, and inspects
/// ONLY depth-1 member keys/values:
///   * leading JSON whitespace is skipped up to 64 KiB before the root `{`;
///   * depth-1 keys are limited to jsonrpc/id/method/params (anything else is
///     rejected immediately, stopping pad abuse);
///   * `"method"` inside nested params/objects is ignored (depth >= 2);
///   * the top-level method value is returned as soon as its closing quote is
///     seen so the caller can enforce the method cap before reading further.
struct LargeBodyLexer {
    max_body: usize,
    submit_limit: usize,
    sendraw_limit: usize,
    started: bool,
    depth: usize,
    in_string: bool,
    escaped: bool,
    role: Option<StringRole>,
    key_buf: Vec<u8>,
    method_buf: Vec<u8>,
    method_overflow: bool,
    pending_key: Option<TopKey>,
    top_expect_key: bool,
    value_key: Option<TopKey>,
    primitive: bool,
    leading_whitespace: usize,
    decided: Option<usize>,
}

impl LargeBodyLexer {
    fn new(config: &RpcConfig) -> Self {
        Self {
            max_body: config.max_body_bytes,
            submit_limit: config.max_submit_block_bytes,
            sendraw_limit: config.max_send_raw_transaction_bytes,
            started: false,
            depth: 0,
            in_string: false,
            escaped: false,
            role: None,
            key_buf: Vec::new(),
            method_buf: Vec::new(),
            method_overflow: false,
            pending_key: None,
            top_expect_key: false,
            value_key: None,
            primitive: false,
            leading_whitespace: 0,
            decided: None,
        }
    }

    fn method_cap(&self, method: &[u8], overflow: bool) -> usize {
        if overflow {
            return self.max_body;
        }
        match method {
            b"submitblock" => self.submit_limit,
            b"sendrawtransaction" => self.sendraw_limit,
            _ => self.max_body,
        }
    }

    fn feed(&mut self, bytes: &[u8]) -> LexDecision {
        if let Some(cap) = self.decided {
            return LexDecision::Method { cap };
        }
        for &byte in bytes {
            if !self.started {
                if byte.is_ascii_whitespace() {
                    self.leading_whitespace += 1;
                    if self.leading_whitespace > LEXER_LEADING_WS_LIMIT {
                        return LexDecision::Reject {
                            message: "leading JSON whitespace exceeds 64 KiB",
                        };
                    }
                    continue;
                }
                if byte == b'{' {
                    self.started = true;
                    self.depth = 1;
                    self.top_expect_key = true;
                    continue;
                }
                return LexDecision::Reject {
                    message: "large JSON-RPC body must start with an object",
                };
            }
            if self.in_string {
                if self.escaped {
                    self.escaped = false;
                    self.push_string_byte(byte);
                    continue;
                }
                if byte == b'\\' {
                    self.escaped = true;
                    continue;
                }
                if byte == b'"' {
                    self.in_string = false;
                    match self.role.take() {
                        Some(StringRole::Key) if self.depth == 1 => {
                            let key = match std::str::from_utf8(&self.key_buf) {
                                Ok(text) => text.to_string(),
                                Err(_) => String::new(),
                            };
                            let parsed = match key.as_str() {
                                "jsonrpc" => TopKey::Jsonrpc,
                                "id" => TopKey::Id,
                                "method" => TopKey::Method,
                                "params" => TopKey::Params,
                                _ => {
                                    return LexDecision::Reject {
                                        message: "unknown top-level JSON-RPC member",
                                    }
                                }
                            };
                            self.pending_key = Some(parsed);
                            self.top_expect_key = false;
                        }
                        Some(StringRole::MethodValue) if self.depth == 1 => {
                            let cap = self.method_cap(&self.method_buf, self.method_overflow);
                            self.decided = Some(cap);
                            return LexDecision::Method { cap };
                        }
                        Some(StringRole::Other) if self.depth == 1 => {
                            self.value_key = None;
                        }
                        _ => {}
                    }
                    self.key_buf.clear();
                    self.method_buf.clear();
                    self.method_overflow = false;
                    continue;
                }
                self.push_string_byte(byte);
                continue;
            }

            if self.depth == 0 {
                if byte.is_ascii_whitespace() {
                    continue;
                }
                return LexDecision::Reject {
                    message: "unexpected trailing data after JSON-RPC object",
                };
            }
            if self.depth == 1 {
                if self.primitive {
                    if byte == b',' {
                        self.primitive = false;
                        self.value_key = None;
                        self.top_expect_key = true;
                        continue;
                    }
                    if byte == b'}' {
                        return LexDecision::Reject {
                            message: "JSON-RPC request is missing a top-level method",
                        };
                    }
                    continue;
                }
                if let Some(kind) = self.value_key {
                    if byte.is_ascii_whitespace() {
                        continue;
                    }
                    if byte == b'"' {
                        self.in_string = true;
                        self.escaped = false;
                        self.role = Some(if kind == TopKey::Method {
                            StringRole::MethodValue
                        } else {
                            StringRole::Other
                        });
                        self.method_buf.clear();
                        self.method_overflow = false;
                        continue;
                    }
                    if kind == TopKey::Method {
                        return LexDecision::Reject {
                            message: "top-level method must be a JSON string",
                        };
                    }
                    if byte == b'{' || byte == b'[' {
                        self.depth += 1;
                        continue;
                    }
                    // number / true / false / null at depth 1
                    self.primitive = true;
                    continue;
                }
                // R3-INFO-1: JSON whitespace is allowed between a depth-1 key
                // string and its colon. Skip it BEFORE consuming pending_key.
                if byte.is_ascii_whitespace() {
                    continue;
                }
                if let Some(kind) = self.pending_key.take() {
                    if byte == b':' {
                        self.value_key = Some(kind);
                        continue;
                    }
                    return LexDecision::Reject {
                        message: "malformed top-level JSON-RPC member",
                    };
                }
                if self.top_expect_key {
                    if byte == b'"' {
                        self.in_string = true;
                        self.escaped = false;
                        self.role = Some(StringRole::Key);
                        self.key_buf.clear();
                        continue;
                    }
                    return LexDecision::Reject {
                        message: "malformed top-level JSON-RPC object",
                    };
                }
                if byte == b',' {
                    self.top_expect_key = true;
                    continue;
                }
                if byte == b'}' {
                    return LexDecision::Reject {
                        message: "JSON-RPC request is missing a top-level method",
                    };
                }
                return LexDecision::Reject {
                    message: "malformed top-level JSON-RPC object",
                };
            }
            // depth >= 2: only string-escape and container nesting tracking.
            if byte == b'"' {
                self.in_string = true;
                self.escaped = false;
                self.role = Some(StringRole::Other);
                continue;
            }
            if byte == b'{' || byte == b'[' {
                self.depth += 1;
                continue;
            }
            if byte == b'}' || byte == b']' {
                self.depth = self.depth.saturating_sub(1);
                if self.depth == 1 {
                    self.value_key = None;
                    self.primitive = false;
                }
                continue;
            }
            // commas, colons, primitives, whitespace at nested depth: ignored.
        }
        LexDecision::NeedMore
    }

    fn push_string_byte(&mut self, byte: u8) {
        if self.depth != 1 {
            return;
        }
        match self.role {
            Some(StringRole::Key) => {
                if self.key_buf.len() < 64 {
                    self.key_buf.push(byte);
                } else {
                    // An over-long key can never be an allowed top-level key.
                    self.key_buf.clear();
                    self.key_buf.push(0);
                }
            }
            Some(StringRole::MethodValue) => {
                if self.method_buf.len() < 64 {
                    self.method_buf.push(byte);
                } else {
                    self.method_overflow = true;
                }
            }
            _ => {}
        }
    }
}

fn serve_connection(
    mut stream: TcpStream,
    backend: &dyn RpcBackend,
    config: &RpcConfig,
    shared: &Arc<Shared>,
) -> std::io::Result<()> {
    let absolute_max = config
        .max_body_bytes
        .max(config.max_submit_block_bytes)
        .max(config.max_send_raw_transaction_bytes);
    let mut buffer: Vec<u8> = Vec::with_capacity(READ_CHUNK);
    let mut served = 0usize;

    loop {
        if shared.stop.load(Ordering::SeqCst) {
            return Ok(());
        }
        let idle_since = Instant::now();
        let mut request_start: Option<Instant> = if buffer.is_empty() {
            None
        } else {
            Some(idle_since)
        };

        // Bound the header read allocation BEFORE reading: at most
        // max_header_bytes of header fields plus the 4-byte terminator.
        let header_limit = config.max_header_bytes.saturating_add(4);
        let header_end = loop {
            if let Some(position) = find_bytes(&buffer, b"\r\n\r\n") {
                // LOW-1: a terminator found beyond the limit must be rejected
                // immediately, never parsed from an over-limit allocation.
                if position > config.max_header_bytes {
                    send_http_error(
                        &mut stream,
                        431,
                        "Request Header Fields Too Large",
                        ERR_INVALID_REQUEST,
                        "request headers exceed limit",
                        true,
                        &[],
                    )?;
                    return Ok(());
                }
                break position;
            }
            if buffer.len() >= header_limit {
                send_http_error(
                    &mut stream,
                    431,
                    "Request Header Fields Too Large",
                    ERR_INVALID_REQUEST,
                    "request headers exceed limit",
                    true,
                    &[],
                )?;
                return Ok(());
            }
            if shared.stop.load(Ordering::SeqCst) {
                return Ok(());
            }
            let now = Instant::now();
            match request_start {
                Some(start) => {
                    if now.duration_since(start) > config.request_timeout {
                        send_http_error(
                            &mut stream,
                            408,
                            "Request Timeout",
                            ERR_INVALID_REQUEST,
                            "request deadline exceeded",
                            true,
                            &[],
                        )?;
                        return Ok(());
                    }
                }
                None => {
                    if now.duration_since(idle_since) > config.keep_alive_timeout {
                        return Ok(());
                    }
                }
            }
            let want = header_limit
                .saturating_sub(buffer.len())
                .min(READ_CHUNK);
            let mut chunk = [0u8; READ_CHUNK];
            match stream.read(&mut chunk[..want]) {
                Ok(0) => return Ok(()),
                Ok(read) => {
                    buffer.extend_from_slice(&chunk[..read]);
                    if request_start.is_none() {
                        request_start = Some(Instant::now());
                    }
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

        let head = match parse_head(&buffer[..header_end], config) {
            Ok(head) => head,
            Err(reject) => {
                send_http_error(
                    &mut stream,
                    reject.status,
                    reject.reason,
                    reject.code,
                    &reject.message,
                    true,
                    &[],
                )?;
                return Ok(());
            }
        };

        // Authentication is checked before any body is read or parsed.
        if let Some(token) = &config.bearer_token {
            let authorized = head
                .authorization
                .as_deref()
                .map(|value| bearer_matches(value, token))
                .unwrap_or(false);
            if !authorized {
                send_http_error(
                    &mut stream,
                    401,
                    "Unauthorized",
                    ERR_UNAUTHORIZED,
                    "invalid or missing bearer token",
                    true,
                    &[("WWW-Authenticate", "Bearer realm=\"gram-rpc\"")],
                )?;
                return Ok(());
            }
        }

        if head.method != "POST" {
            send_http_error(
                &mut stream,
                405,
                "Method Not Allowed",
                ERR_INVALID_REQUEST,
                "only POST is supported",
                true,
                &[("Allow", "POST")],
            )?;
            return Ok(());
        }
        if head.target != "/" && head.target != "/rpc" {
            send_http_error(
                &mut stream,
                404,
                "Not Found",
                ERR_INVALID_REQUEST,
                "unknown RPC path",
                true,
                &[],
            )?;
            return Ok(());
        }
        if head.transfer_encoding {
            send_http_error(
                &mut stream,
                501,
                "Not Implemented",
                ERR_INVALID_REQUEST,
                "Transfer-Encoding is not supported",
                true,
                &[],
            )?;
            return Ok(());
        }
        let Some(declared_len) = head.content_length else {
            send_http_error(
                &mut stream,
                411,
                "Length Required",
                ERR_INVALID_REQUEST,
                "Content-Length is required",
                true,
                &[],
            )?;
            return Ok(());
        };
        let content_type_ok = head
            .content_type
            .as_deref()
            .map(|value| {
                value
                    .split(';')
                    .next()
                    .map(|media| media.trim().eq_ignore_ascii_case("application/json"))
                    .unwrap_or(false)
            })
            .unwrap_or(false);
        if !content_type_ok {
            send_http_error(
                &mut stream,
                415,
                "Unsupported Media Type",
                ERR_INVALID_REQUEST,
                "Content-Type must be application/json",
                true,
                &[],
            )?;
            return Ok(());
        }
        if declared_len > absolute_max {
            send_http_error(
                &mut stream,
                413,
                "Payload Too Large",
                ERR_UNAVAILABLE,
                "request body exceeds the configured limit",
                true,
                &[],
            )?;
            return Ok(());
        }
        let body_start = header_end + 4;
        if head.expect_continue {
            stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        }
        // Move only the already-buffered prefix (bounded by the header read
        // chunk) into the body vector. The body is never copied a second time.
        let available = buffer
            .len()
            .saturating_sub(body_start)
            .min(declared_len);
        let mut body: Vec<u8> = Vec::with_capacity(available.min(64 * 1024));
        body.extend_from_slice(&buffer[body_start..body_start + available]);
        buffer.drain(..body_start + available);
        let mut remaining = declared_len - available;

        // R2-MEDIUM-1: bodies above the ordinary 64 KiB limit are admitted by
        // an incremental, depth-aware JSON lexer. It never trusts a nested
        // "method" string and never reads pad bytes past an already-known cap.
        // The RAII permit keeps the global 32 MiB large-body budget truthful
        // across concurrent connections and is released on every exit path.
        let mut _large_body_permit: Option<LargeBodyPermit> = None;
        if declared_len > config.max_body_bytes {
            let Some(permit) = reserve_large_body(shared, declared_len) else {
                send_http_error(
                    &mut stream,
                    503,
                    "Service Unavailable",
                    ERR_UNAVAILABLE,
                    "global large-body budget exhausted",
                    true,
                    &[],
                )?;
                return Ok(());
            };
            _large_body_permit = Some(permit);
            let mut lexer = LargeBodyLexer::new(config);
            let mut fed = 0usize;
            loop {
                if fed < body.len() {
                    match lexer.feed(&body[fed..]) {
                        LexDecision::NeedMore => fed = body.len(),
                        LexDecision::Method { cap } => {
                            if declared_len > cap || body.len() > cap {
                                send_http_error(
                                    &mut stream,
                                    413,
                                    "Payload Too Large",
                                    ERR_UNAVAILABLE,
                                    "request body exceeds the limit for this method",
                                    true,
                                    &[],
                                )?;
                                return Ok(());
                            }
                            break;
                        }
                        LexDecision::Reject { message } => {
                            send_http_error(
                                &mut stream,
                                400,
                                "Bad Request",
                                ERR_INVALID_REQUEST,
                                message,
                                true,
                                &[],
                            )?;
                            return Ok(());
                        }
                    }
                }
                if body.len() >= declared_len {
                    send_http_error(
                        &mut stream,
                        400,
                        "Bad Request",
                        ERR_INVALID_REQUEST,
                        "large JSON-RPC body has no top-level method",
                        true,
                        &[],
                    )?;
                    return Ok(());
                }
                if body.len() >= PRE_METHOD_BODY_LIMIT {
                    send_http_error(
                        &mut stream,
                        413,
                        "Payload Too Large",
                        ERR_UNAVAILABLE,
                        "request exceeds the default method limit before a method was confirmed",
                        true,
                        &[],
                    )?;
                    return Ok(());
                }
                if shared.stop.load(Ordering::SeqCst) {
                    return Ok(());
                }
                if let Some(start) = request_start {
                    if Instant::now().duration_since(start) > config.request_timeout {
                        send_http_error(
                            &mut stream,
                            408,
                            "Request Timeout",
                            ERR_INVALID_REQUEST,
                            "request deadline exceeded while reading body",
                            true,
                            &[],
                        )?;
                        return Ok(());
                    }
                }
                let want = (declared_len - body.len())
                    .min(READ_CHUNK)
                    .min(PRE_METHOD_BODY_LIMIT - body.len());
                let mut chunk = [0u8; READ_CHUNK];
                match stream.read(&mut chunk[..want]) {
                    Ok(0) => return Ok(()),
                    Ok(read) => {
                        body.extend_from_slice(&chunk[..read]);
                        remaining -= read;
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
            }
        }
        if remaining > 0 {
            // Safe to reserve now: declared_len is bounded by the hard method
            // limit validated by the lexer / the ordinary 64 KiB cap.
            body.reserve(remaining);
        }
        while remaining > 0 {
            if shared.stop.load(Ordering::SeqCst) {
                return Ok(());
            }
            if let Some(start) = request_start {
                if Instant::now().duration_since(start) > config.request_timeout {
                    send_http_error(
                        &mut stream,
                        408,
                        "Request Timeout",
                        ERR_INVALID_REQUEST,
                        "request deadline exceeded while reading body",
                        true,
                        &[],
                    )?;
                    return Ok(());
                }
            }
            let want = remaining.min(READ_CHUNK);
            let mut chunk = [0u8; READ_CHUNK];
            match stream.read(&mut chunk[..want]) {
                Ok(0) => return Ok(()),
                Ok(read) => {
                    body.extend_from_slice(&chunk[..read]);
                    remaining -= read;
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
        }

        let mut close = head.connection_close
            || (head.version_minor == 0 && !head.connection_keep_alive)
            || served + 1 >= config.max_requests_per_connection;

        let value = match jsonrpc::parse_body(&body, config.max_json_depth) {
            Ok(value) => value,
            Err(error) => {
                if body.len() > config.max_body_bytes {
                    send_http_error(
                        &mut stream,
                        413,
                        "Payload Too Large",
                        ERR_UNAVAILABLE,
                        "request body exceeds the default method limit",
                        true,
                        &[],
                    )?;
                    return Ok(());
                }
                served += 1;
                if served >= config.max_requests_per_connection {
                    close = true;
                }
                let payload = error_envelope_bytes(Value::Null, &error);
                send_json_response(&mut stream, 200, "OK", &payload, close, &[])?;
                if close {
                    return Ok(());
                }
                continue;
            }
        };
        if body.len() > jsonrpc::allowed_body_bytes(&value, config) {
            send_http_error(
                &mut stream,
                413,
                "Payload Too Large",
                ERR_UNAVAILABLE,
                "request body exceeds the limit for this method",
                true,
                &[],
            )?;
            return Ok(());
        }

        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            jsonrpc::handle_value(backend, value, config)
        }));
        let response = match outcome {
            Ok(response) => response,
            Err(_) => Some(error_envelope(
                Value::Null,
                &RpcError::internal("internal error while handling request"),
            )),
        };
        served += 1;
        if served >= config.max_requests_per_connection || shared.stop.load(Ordering::SeqCst) {
            close = true;
        }
        match response {
            Some(response) => {
                let payload = serde_json::to_vec(&response)
                    .unwrap_or_else(|_| error_envelope_bytes(Value::Null, &RpcError::internal("response serialization failed")));
                send_json_response(&mut stream, 200, "OK", &payload, close, &[])?;
            }
            None => {
                // Valid JSON-RPC notification: no response body.
                send_empty_response(&mut stream, 204, "No Content", close)?;
            }
        }
        if close {
            return Ok(());
        }
    }
}

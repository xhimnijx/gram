//! Minimal blocking HTTP/1.1 JSON-RPC client built on `std::net`.
//!
//! Intended for loopback operator tooling, tests and local light clients. It
//! never follows redirects, never logs request bodies or tokens, and bounds
//! the response size.

use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use crate::config::{BearerToken, RpcConfig};
use crate::error::RpcError;
use crate::util::{constant_time_eq, encode_hex};

/// Transport/client error.
#[derive(Clone, Debug, PartialEq)]
pub enum ClientError {
    Io(String),
    Protocol(String),
    Rpc(RpcError),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(message) => write!(f, "client I/O error: {message}"),
            Self::Protocol(message) => write!(f, "client protocol error: {message}"),
            Self::Rpc(error) => write!(f, "client RPC error: {error}"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<RpcError> for ClientError {
    fn from(error: RpcError) -> Self {
        Self::Rpc(error)
    }
}

/// Blocking JSON-RPC client.
#[derive(Clone, Debug)]
pub struct RpcClient {
    addr: SocketAddr,
    token: Option<Arc<BearerToken>>,
    connect_timeout: Duration,
    io_timeout: Duration,
    max_response_bytes: usize,
    next_id: u64,
}

impl RpcClient {
    pub fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            token: None,
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(60),
            max_response_bytes: 64 * 1024 * 1024,
            next_id: 1,
        }
    }

    pub fn with_token(mut self, token: Arc<BearerToken>) -> Self {
        self.token = Some(token);
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self.io_timeout = timeout;
        self
    }

    pub fn with_max_response_bytes(mut self, bytes: usize) -> Self {
        self.max_response_bytes = bytes;
        self
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// One JSON-RPC call. Returns the `result` member or an [`RpcError`].
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, ClientError> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let body = serde_json::to_vec(&request)
            .map_err(|error| ClientError::Protocol(format!("request serialization: {error}")))?;
        let response = self.request(&body)?;
        let value: Value = serde_json::from_slice(&response)
            .map_err(|error| ClientError::Protocol(format!("invalid JSON response: {error}")))?;
        let object = value
            .as_object()
            .ok_or_else(|| ClientError::Protocol("JSON-RPC response is not an object".into()))?;
        if let Some(error) = object.get("error") {
            if !error.is_null() {
                let code = error.get("code").and_then(Value::as_i64).unwrap_or(-32603);
                let message = error
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("RPC error")
                    .to_string();
                let data = error.get("data").cloned();
                let mut rpc = RpcError::new(code, message);
                rpc.data = data;
                return Err(ClientError::Rpc(rpc));
            }
        }
        object
            .get("result")
            .cloned()
            .ok_or_else(|| ClientError::Protocol("JSON-RPC response has no result".into()))
    }

    /// Send `POST /rpc` with a pre-serialized body and return the response body
    /// for any HTTP 200. Non-200 statuses become protocol/RPC errors.
    pub fn request(&mut self, body: &[u8]) -> Result<Vec<u8>, ClientError> {
        let mut stream = TcpStream::connect_timeout(&self.addr, self.connect_timeout)
            .map_err(|error| ClientError::Io(format!("connect: {error}")))?;
        stream
            .set_read_timeout(Some(self.io_timeout))
            .map_err(|error| ClientError::Io(format!("read timeout: {error}")))?;
        stream
            .set_write_timeout(Some(self.io_timeout))
            .map_err(|error| ClientError::Io(format!("write timeout: {error}")))?;
        let mut request = Vec::with_capacity(256 + body.len());
        request.extend_from_slice(
            format!(
                "POST /rpc HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                self.addr,
                body.len()
            )
            .as_bytes(),
        );
        if let Some(token) = &self.token {
            request.extend_from_slice(b"Authorization: Bearer ");
            request.extend_from_slice(token.as_bytes());
            request.extend_from_slice(b"\r\n");
        }
        request.extend_from_slice(b"\r\n");
        request.extend_from_slice(body);
        stream
            .write_all(&request)
            .map_err(|error| ClientError::Io(format!("write: {error}")))?;
        let mut response = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if response.len().saturating_add(n) > self.max_response_bytes {
                        return Err(ClientError::Protocol("response exceeds client limit".into()));
                    }
                    response.extend_from_slice(&chunk[..n]);
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(ClientError::Io(format!("read: {error}"))),
            }
        }
        let Some(header_end) = find_header_end(&response) else {
            return Err(ClientError::Protocol("response has no header terminator".into()));
        };
        let head = std::str::from_utf8(&response[..header_end])
            .map_err(|_| ClientError::Protocol("response headers are not UTF-8".into()))?;
        let mut lines = head.split("\r\n");
        let status_line = lines
            .next()
            .ok_or_else(|| ClientError::Protocol("missing status line".into()))?;
        let mut parts = status_line.split_whitespace();
        let version = parts.next().unwrap_or("");
        if !version.starts_with("HTTP/1.") {
            return Err(ClientError::Protocol("unsupported response protocol".into()));
        }
        let status: u16 = parts
            .next()
            .and_then(|text| text.parse().ok())
            .ok_or_else(|| ClientError::Protocol("invalid HTTP status".into()))?;
        let payload = response[header_end + 4..].to_vec();
        if status != 200 {
            if let Ok(value) = serde_json::from_slice::<Value>(&payload) {
                if let Some(error) = value.get("error") {
                    let code = error.get("code").and_then(Value::as_i64).unwrap_or(-32603);
                    let message = error
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("HTTP error")
                        .to_string();
                    let mut rpc = RpcError::new(code, message);
                    rpc.data = error.get("data").cloned();
                    return Err(ClientError::Rpc(rpc));
                }
            }
            return Err(ClientError::Rpc(RpcError::new(
                -32000,
                format!("HTTP status {status}"),
            )));
        }
        Ok(payload)
    }
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Hex helper re-exported for convenience when consuming `getblock` raw data.
pub fn hex_bytes(bytes: &[u8]) -> String {
    encode_hex(bytes)
}

/// Constant-time comparison helper re-exported for tests/tooling.
pub fn constant_time_token_eq(left: &[u8], right: &[u8]) -> bool {
    constant_time_eq(left, right)
}

/// Build a loopback client matching a server config's bearer token.
pub fn client_for_config(addr: SocketAddr, config: &RpcConfig) -> RpcClient {
    match &config.bearer_token {
        Some(token) => RpcClient::new(addr).with_token(token.clone()),
        None => RpcClient::new(addr),
    }
}

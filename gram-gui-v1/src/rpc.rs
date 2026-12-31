//! Stdlib HTTP/1.1 JSON-RPC clients for both Wallet-Only Remote Mode (strictly
//! restricted to the V1-7a 9-method public wallet schema) and Embedded Local
//! Node status polling.
//!
//! Security guarantees:
//! * Wallet-Only Remote Mode NEVER invokes admin or mining RPCs (`getblocktemplate`,
//!   `submitblock`, `getpeerinfo`, etc.): any method outside
//!   `gram_cli_v1::public_rpc::PUBLIC_WALLET_METHODS` is refused before any
//!   socket is opened.
//! * Optional bearer tokens are held in `Zeroizing<Vec<u8>>` and redacted from
//!   `Debug` and error messages.
//! * All error strings returned from remote endpoints are sanitized against C0,
//!   DEL, C1, and Unicode bidi overrides.

use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use gram_cli_v1::public_rpc::PUBLIC_WALLET_METHODS;
use gram_rpc::client::RpcClient;
use gram_rpc::config::BearerToken;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::sanitize::sanitize_bounded;

/// Maximum JSON-RPC response size accepted from a remote node (16 MiB).
pub const MAX_REMOTE_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Default connect timeout for remote endpoints.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default read/write timeout for remote endpoints.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(15);

/// Parsed plain-HTTP remote JSON-RPC endpoint (`http://host:port[/path]` or `host:port`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRpcEndpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl ParsedRpcEndpoint {
    pub fn parse(input: &str) -> Result<Self, String> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err("remote RPC endpoint is empty".to_string());
        }
        if trimmed.starts_with("https://") {
            return Err(
                "https:// endpoints are not supported by the stdlib HTTP client; use http:// over LAN, Tailscale, or a local TLS tunnel"
                    .to_string(),
            );
        }
        let without_scheme = trimmed.strip_prefix("http://").unwrap_or(trimmed);
        if without_scheme.contains("://") {
            return Err("unsupported URL scheme (expected http://host:port)".to_string());
        }
        let (authority, raw_path) = match without_scheme.find('/') {
            Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
            None => (without_scheme, "/rpc"),
        };
        if authority.is_empty() {
            return Err("remote RPC host is missing".to_string());
        }
        if authority.contains('@') || authority.contains(' ') || authority.contains('\r') || authority.contains('\n') {
            return Err("invalid characters in remote RPC authority".to_string());
        }
        let path = if raw_path.is_empty() || raw_path == "/" {
            "/rpc".to_string()
        } else if raw_path == "/rpc" {
            "/rpc".to_string()
        } else {
            if raw_path.contains('\r') || raw_path.contains('\n') || raw_path.contains(' ') {
                return Err("invalid characters in remote RPC path".to_string());
            }
            raw_path.to_string()
        };

        let (host, port) = if authority.starts_with('[') {
            let end = authority
                .find(']')
                .ok_or_else(|| "unclosed IPv6 bracket in RPC endpoint".to_string())?;
            let host = authority[1..end].to_string();
            let rest = &authority[end + 1..];
            let port_str = rest
                .strip_prefix(':')
                .ok_or_else(|| "IPv6 RPC endpoint requires :port".to_string())?;
            let port = port_str
                .parse::<u16>()
                .map_err(|_| "invalid port number in RPC endpoint".to_string())?;
            (host, port)
        } else {
            let (host, port_str) = authority
                .rsplit_once(':')
                .ok_or_else(|| "RPC endpoint must include :port (for example 127.0.0.1:8546)".to_string())?;
            if host.is_empty() {
                return Err("remote RPC host is empty".to_string());
            }
            let port = port_str
                .parse::<u16>()
                .map_err(|_| "invalid port number in RPC endpoint".to_string())?;
            (host.to_string(), port)
        };

        if port == 0 {
            return Err("RPC endpoint port must be non-zero".to_string());
        }

        Ok(Self { host, port, path })
    }

    pub fn host_header(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn resolve(&self) -> Result<SocketAddr, String> {
        let mut addrs = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|error| format!("cannot resolve '{}': {error}", sanitize_bounded(&self.host, 128)))?;
        addrs
            .next()
            .ok_or_else(|| format!("host '{}' did not resolve", sanitize_bounded(&self.host, 128)))
    }
}

/// Strictly 9-method stdlib HTTP/1.1 JSON-RPC client for Wallet-Only Remote Mode.
#[derive(Clone)]
pub struct PublicWalletRpcClient {
    endpoint: ParsedRpcEndpoint,
    bearer_token: Option<Zeroizing<Vec<u8>>>,
    connect_timeout: Duration,
    io_timeout: Duration,
    max_response_bytes: usize,
    next_id: u64,
}

impl fmt::Debug for PublicWalletRpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicWalletRpcClient")
            .field("endpoint", &self.endpoint)
            .field("has_token", &self.bearer_token.is_some())
            .finish()
    }
}

impl PublicWalletRpcClient {
    pub fn new(url: &str, token: Option<&str>) -> Result<Self, String> {
        let endpoint = ParsedRpcEndpoint::parse(url)?;
        let bearer_token = match token.map(str::trim).filter(|t| !t.is_empty()) {
            Some(text) => {
                let bytes = text.as_bytes();
                if bytes.contains(&b'\r') || bytes.contains(&b'\n') {
                    return Err("bearer token contains invalid control characters".to_string());
                }
                Some(Zeroizing::new(bytes.to_vec()))
            }
            None => None,
        };
        Ok(Self {
            endpoint,
            bearer_token,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_IO_TIMEOUT,
            max_response_bytes: MAX_REMOTE_RESPONSE_BYTES,
            next_id: 1,
        })
    }

    pub fn from_socket_addr(addr: SocketAddr, token: Option<&str>) -> Result<Self, String> {
        Self::new(&format!("http://{addr}/rpc"), token)
    }

    pub fn is_method_allowed(method: &str) -> bool {
        PUBLIC_WALLET_METHODS.contains(&method)
    }

    /// Execute one allowlisted V1-7a JSON-RPC 2.0 call. Any method outside the
    /// 9-method `PUBLIC_WALLET_METHODS` allowlist is rejected locally before
    /// touching the network.
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        if !Self::is_method_allowed(method) {
            return Err(format!(
                "method '{}' is forbidden in Wallet-Only remote mode (only the 9 V1-7a public wallet RPC methods are permitted)",
                sanitize_bounded(method, 64)
            ));
        }

        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let body = serde_json::to_vec(&request)
            .map_err(|error| format!("RPC request serialization failed: {error}"))?;
        let payload = self.post_raw(&body)?;
        let value: Value = serde_json::from_slice(&payload)
            .map_err(|error| format!("invalid JSON response from remote node: {error}"))?;
        let object = value
            .as_object()
            .ok_or_else(|| "remote JSON-RPC response is not a JSON object".to_string())?;
        if let Some(error) = object.get("error") {
            if !error.is_null() {
                let code = error.get("code").and_then(Value::as_i64).unwrap_or(-32603);
                let message = error
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("RPC error");
                return Err(format!(
                    "remote RPC {method} error ({code}): {}",
                    sanitize_bounded(message, 256)
                ));
            }
        }
        object
            .get("result")
            .cloned()
            .ok_or_else(|| format!("remote RPC {method} response is missing 'result'"))
    }

    pub fn get_blockchain_info(&mut self) -> Result<Value, String> {
        self.call("getblockchaininfo", json!([]))
    }

    pub fn get_mempool_info(&mut self) -> Result<Value, String> {
        self.call("getmempoolinfo", json!([]))
    }

    pub fn get_stripped_block_range(&mut self, start_height: u64, count: u32) -> Result<Value, String> {
        self.call("getstrippedblockrange", json!([start_height, count]))
    }

    pub fn get_anchor_roots(&mut self, count: u32) -> Result<Value, String> {
        self.call("getanchorroots", json!([count]))
    }

    pub fn get_commitment_path(&mut self, index: u64) -> Result<Value, String> {
        self.call("getcommitmentpath", json!([index]))
    }

    pub fn get_block(&mut self, height: u64, verbosity: u8) -> Result<Value, String> {
        self.call("getblock", json!([height, verbosity]))
    }

    pub fn send_raw_transaction(&mut self, raw_tx_hex: &str) -> Result<Value, String> {
        self.call("sendrawtransaction", json!([raw_tx_hex]))
    }

    fn post_raw(&self, body: &[u8]) -> Result<Vec<u8>, String> {
        let addr = self.endpoint.resolve()?;
        let mut stream = TcpStream::connect_timeout(&addr, self.connect_timeout)
            .map_err(|error| format!("cannot connect to remote node: {error}"))?;
        stream
            .set_read_timeout(Some(self.io_timeout))
            .map_err(|error| format!("cannot configure read timeout: {error}"))?;
        stream
            .set_write_timeout(Some(self.io_timeout))
            .map_err(|error| format!("cannot configure write timeout: {error}"))?;

        let mut request = Vec::with_capacity(256 + body.len());
        request.extend_from_slice(
            format!(
                "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                self.endpoint.path,
                self.endpoint.host_header(),
                body.len()
            )
            .as_bytes(),
        );
        if let Some(token) = &self.bearer_token {
            request.extend_from_slice(b"Authorization: Bearer ");
            request.extend_from_slice(token.as_slice());
            request.extend_from_slice(b"\r\n");
        }
        request.extend_from_slice(b"\r\n");
        request.extend_from_slice(body);

        stream
            .write_all(&request)
            .map_err(|error| format!("remote RPC write failed: {error}"))?;

        let mut response = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if response.len().saturating_add(n) > self.max_response_bytes {
                        return Err("remote RPC response exceeds 16 MiB client cap".to_string());
                    }
                    response.extend_from_slice(&chunk[..n]);
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(format!("remote RPC read failed: {error}")),
            }
        }

        let Some(header_end) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
            return Err("remote node returned an incomplete HTTP response".to_string());
        };
        let head = std::str::from_utf8(&response[..header_end])
            .map_err(|_| "remote HTTP response headers are not valid UTF-8".to_string())?;
        let status_line = head
            .split("\r\n")
            .next()
            .ok_or_else(|| "remote HTTP response missing status line".to_string())?;
        let mut parts = status_line.split_whitespace();
        let version = parts.next().unwrap_or("");
        if !version.starts_with("HTTP/1.") {
            return Err("remote node returned unsupported HTTP protocol".to_string());
        }
        let status: u16 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| "remote node returned invalid HTTP status".to_string())?;
        let payload = response[header_end + 4..].to_vec();

        if status != 200 {
            if let Ok(value) = serde_json::from_slice::<Value>(&payload) {
                if let Some(error) = value.get("error") {
                    let code = error.get("code").and_then(Value::as_i64).unwrap_or(-32000);
                    let message = error
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("HTTP error");
                    return Err(format!(
                        "remote node HTTP {status} (code {code}): {}",
                        sanitize_bounded(message, 256)
                    ));
                }
            }
            return Err(format!("remote node returned HTTP status {status}"));
        }

        Ok(payload)
    }
}

/// Unified wallet RPC transport: either the in-process local node loopback RPC
/// (authenticated with the never-displayed internal `BearerToken`) or the
/// strictly 9-method remote `PublicWalletRpcClient`.
pub enum WalletRpcTransport {
    Local(RpcClient),
    Remote(PublicWalletRpcClient),
}

impl WalletRpcTransport {
    pub fn local(addr: SocketAddr, admin_token: Arc<BearerToken>) -> Self {
        Self::Local(
            RpcClient::new(addr)
                .with_token(admin_token)
                .with_timeout(DEFAULT_IO_TIMEOUT),
        )
    }

    pub fn remote(url: &str, token: Option<&str>) -> Result<Self, String> {
        Ok(Self::Remote(PublicWalletRpcClient::new(url, token)?))
    }

    pub fn is_remote(&self) -> bool {
        matches!(self, Self::Remote(_))
    }

    pub fn call_wallet_method(&mut self, method: &str, params: Value) -> Result<Value, String> {
        match self {
            Self::Local(client) => client
                .call(method, params)
                .map_err(|error| format!("local RPC {method} failed: {}", sanitize_bounded(&error.to_string(), 256))),
            Self::Remote(client) => client.call(method, params),
        }
    }

    /// Only permitted on Embedded Local Node transport (`getpeerinfo`).
    pub fn get_peer_info_local_only(&mut self) -> Result<Value, String> {
        match self {
            Self::Local(client) => client
                .call("getpeerinfo", json!([]))
                .map_err(|error| format!("local RPC getpeerinfo failed: {}", sanitize_bounded(&error.to_string(), 256))),
            Self::Remote(_) => Err("getpeerinfo is unavailable in Wallet-Only remote mode".to_string()),
        }
    }
}

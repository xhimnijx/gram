//! Bounded JSON-RPC error objects. No error variant contains a bearer token.

use std::fmt;

use serde_json::{json, Value};

/// JSON-RPC 2.0 parse error.
pub const ERR_PARSE_ERROR: i64 = -32700;
/// JSON-RPC 2.0 invalid request.
pub const ERR_INVALID_REQUEST: i64 = -32600;
/// JSON-RPC 2.0 method not found.
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC 2.0 invalid params.
pub const ERR_INVALID_PARAMS: i64 = -32602;
/// JSON-RPC 2.0 internal error.
pub const ERR_INTERNAL_ERROR: i64 = -32603;

/// Authentication required or bearer token mismatch (HTTP status 401).
pub const ERR_UNAUTHORIZED: i64 = -32001;
/// A bounded resource (connection, response, policy) is unavailable.
pub const ERR_UNAVAILABLE: i64 = -32013;
/// The node does not have the requested data in its current prune mode.
pub const ERR_PRUNED: i64 = -32010;
/// Requested object does not exist on the canonical chain.
pub const ERR_NOT_FOUND: i64 = -32011;
/// A block/transaction failed validation or was rejected by the node.
pub const ERR_REJECTED: i64 = -32012;
/// Decode error for a supplied transaction/block/hex field.
pub const ERR_DECODE: i64 = -32014;
/// Request token bucket exhausted.
pub const ERR_RATE_LIMITED: i64 = -32029;
/// Metric-only: an unexpected backend failure.
pub const ERR_BACKEND: i64 = -32000;

/// A JSON-RPC error with an optional structured `data` payload.
#[derive(Clone, Debug, PartialEq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    pub data: Option<Value>,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }

    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(ERR_INVALID_REQUEST, message)
    }

    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(ERR_INVALID_PARAMS, message)
    }

    pub fn method_not_found(method: &str) -> Self {
        Self::new(
            ERR_METHOD_NOT_FOUND,
            format!("method not found: {}", truncate_for_message(method)),
        )
    }

    pub fn parse_error(message: impl Into<String>) -> Self {
        Self::new(ERR_PARSE_ERROR, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ERR_INTERNAL_ERROR, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ERR_NOT_FOUND, message)
    }

    pub fn rejected(message: impl Into<String>) -> Self {
        Self::new(ERR_REJECTED, message)
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(ERR_UNAVAILABLE, message)
    }

    pub fn decode(message: impl Into<String>) -> Self {
        Self::new(ERR_DECODE, message)
    }

    pub fn rate_limited(message: impl Into<String>) -> Self {
        Self::new(ERR_RATE_LIMITED, message)
    }

    pub fn unauthorized() -> Self {
        Self::new(ERR_UNAUTHORIZED, "authentication required")
    }

    /// Explicit prune-mode rejection. Always carries structured reason/mode/floor
    /// information so a light client can distinguish "not found" from "pruned".
    pub fn pruned(mode: &str, pruned_below: u64, detail: impl Into<String>) -> Self {
        Self::new(ERR_PRUNED, "requested data is pruned").with_data(json!({
            "reason": "pruned",
            "mode": mode,
            "pruned_below": pruned_below,
            "detail": detail.into(),
        }))
    }

    pub fn with_backend_data(mut self, data: Value) -> Self {
        if self.data.is_none() {
            self.data = Some(data);
        }
        self
    }

    /// JSON-RPC `error` member value.
    pub fn to_json(&self) -> Value {
        let mut object = serde_json::Map::new();
        object.insert("code".into(), Value::from(self.code));
        object.insert("message".into(), Value::from(self.message.clone()));
        if let Some(data) = &self.data {
            object.insert("data".into(), data.clone());
        }
        Value::Object(object)
    }
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RPC error {}: {}", self.code, self.message)
    }
}

impl std::error::Error for RpcError {}

/// Server construction/runtime failure.
#[derive(Debug)]
pub enum ServerError {
    Config(crate::config::ConfigError),
    Io(std::io::Error),
    Thread(String),
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => write!(f, "configuration error: {error}"),
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Thread(message) => write!(f, "thread error: {message}"),
        }
    }
}

impl std::error::Error for ServerError {}

impl From<crate::config::ConfigError> for ServerError {
    fn from(error: crate::config::ConfigError) -> Self {
        Self::Config(error)
    }
}

impl From<std::io::Error> for ServerError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

fn truncate_for_message(value: &str) -> String {
    const MAX: usize = 64;
    if value.len() <= MAX {
        return value.to_string();
    }
    let mut end = MAX;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &value[..end])
}

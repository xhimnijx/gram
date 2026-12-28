//! Error type shared by the library and the `gram-miner` binary.

use std::fmt;

/// Errors returned by `gram-miner`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MinerError {
    /// Invalid miner configuration.
    Config(String),
    /// Invalid payout address, payout amount or payout plan.
    Payout(String),
    /// A transport (socket) or worker-thread failure.
    Io(String),
    /// Malformed JSON or a malformed protocol field.
    Protocol(String),
    /// A JSON-RPC / Stratum error response.
    Rpc {
        /// Numeric error code returned by the server.
        code: i64,
        /// Human-readable error message returned by the server.
        message: String,
    },
    /// The hash backend failed or its output was rejected by the host-side
    /// frozen `gram-pow` cross-check.
    Backend(String),
    /// The frozen Argon2d profile rejected a header.
    Pow(String),
    /// Credentials were not accepted by the node / pool.
    Auth(String),
    /// The requested operation was cancelled through the stop flag.
    Stopped,
}

impl MinerError {
    /// Build a configuration error.
    pub fn config(message: impl Into<String>) -> Self {
        Self::Config(message.into())
    }
    /// Build a payout error.
    pub fn payout(message: impl Into<String>) -> Self {
        Self::Payout(message.into())
    }
    /// Build a protocol error.
    pub fn protocol(message: impl Into<String>) -> Self {
        Self::Protocol(message.into())
    }
    /// Build a backend error.
    pub fn backend(message: impl Into<String>) -> Self {
        Self::Backend(message.into())
    }
    /// True for errors that can reasonably clear up when the node or pool
    /// comes back (used by the CLI / library service loops for bounded
    /// reconnect backoff).
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::Io(_) | Self::Protocol(_) | Self::Rpc { .. } | Self::Pow(_)
        )
    }
}

impl fmt::Display for MinerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "configuration error: {message}"),
            Self::Payout(message) => write!(f, "payout error: {message}"),
            Self::Io(message) => write!(f, "i/o error: {message}"),
            Self::Protocol(message) => write!(f, "protocol error: {message}"),
            Self::Rpc { code, message } => write!(f, "rpc error {code}: {message}"),
            Self::Backend(message) => write!(f, "mining backend error: {message}"),
            Self::Pow(message) => write!(f, "proof-of-work error: {message}"),
            Self::Auth(message) => write!(f, "authentication error: {message}"),
            Self::Stopped => write!(f, "stopped"),
        }
    }
}

impl std::error::Error for MinerError {}

impl From<std::io::Error> for MinerError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<serde_json::Error> for MinerError {
    fn from(error: serde_json::Error) -> Self {
        Self::Protocol(format!("invalid JSON: {error}"))
    }
}

impl From<gram_pow::PowError> for MinerError {
    fn from(error: gram_pow::PowError) -> Self {
        Self::Pow(error.to_string())
    }
}

impl From<gram_rpc::client::ClientError> for MinerError {
    fn from(error: gram_rpc::client::ClientError) -> Self {
        match error {
            gram_rpc::client::ClientError::Rpc(rpc) => Self::Rpc {
                code: rpc.code,
                message: rpc.message,
            },
            gram_rpc::client::ClientError::Io(message) => Self::Io(message),
            gram_rpc::client::ClientError::Protocol(message) => Self::Protocol(message),
        }
    }
}

impl From<std::thread::AccessError> for MinerError {
    fn from(error: std::thread::AccessError) -> Self {
        Self::Io(format!("thread access: {error}"))
    }
}

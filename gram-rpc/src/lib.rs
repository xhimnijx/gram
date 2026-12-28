#![forbid(unsafe_code)]

//! `gram-rpc` — Phase V1-5 local operator/miner RPC.
//!
//! This crate is deliberately transport-minimal: the HTTP/1.1 JSON-RPC server,
//! the Stratum/P2Pool JSON-lines TCP server and the small typed client are all
//! built on `std::net` only. There is no TLS, no async runtime, no HTTP client
//! library and no FFI in this crate.
//!
//! The server is a *policy edge*, never a consensus authority. Every response
//! is derived from an [`backend::RpcBackend`] implementation (the node owns
//! storage, mempool and P2P); malformed input is rejected with bounded errors
//! and no panics. The default bind address is loopback. Binding a non-loopback
//! address requires both an explicit opt-in and a bearer token of at least 32
//! bytes; the built-in constructor for such a token is [`config::BearerToken::generate`].
//!
//! See `README.md` in this crate for the wire schemas, limits and privacy
//! properties.

pub mod backend;
pub mod client;
pub mod clock;
pub mod config;
pub mod error;
pub mod format;
pub mod http;
pub mod jsonrpc;
pub mod mock;
pub mod stratum;
pub mod target;
pub mod util;
pub mod wire;

pub use backend::{
    AnchorRootEntry, AnchorRootsData, BlockData, BlockSelector, BlockchainInfo, BlockTemplateData,
    CommitmentPathData, MempoolStats, PeerDirection, PeerView, PruneInfo, PruneKind,
    RpcBackend, SendRawTxResult, StrippedRangeData, SubmitBlockResult, SubmitBlockStatus,
    SupplyData, TipData, TxRelayPath, TxStatus,
};
pub use clock::{ManualClock, RpcClock, SystemClock};
pub use config::{
    BearerToken, ConfigError, RpcConfig, StratumConfig, DEFAULT_HTTP_BODY_BYTES,
    DEFAULT_MAX_SEND_RAW_TRANSACTION_BYTES, DEFAULT_MAX_SUBMIT_BLOCK_BYTES,
    HARD_MAX_SUBMIT_BLOCK_BYTES, MIN_BEARER_TOKEN_BYTES,
};
pub use error::{
    RpcError, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, ERR_PARSE_ERROR,
    ERR_PRUNED, ERR_REJECTED, ERR_RATE_LIMITED, ERR_UNAUTHORIZED, ERR_UNAVAILABLE,
};
pub use http::{RpcServer, RpcServerHandle};
pub use stratum::{StratumServer, StratumServerHandle};

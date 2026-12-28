#![forbid(unsafe_code)]

//! Gram `pool_v1` peer-to-peer networking (Phase V1-5).
//!
//! This crate deliberately has no Tokio, libp2p, TLS, DNS or HTTP dependency.
//! Transport is blocking `std::net::TcpStream`, one reader and one writer thread
//! per established peer. The pinned `gram-crypto` wallet feature supplies the
//! FIPS-203 ML-KEM-1024 KEM, AES-256-GCM and SHA-512 primitives. The frozen
//! `gram-pow` crate supplies the exact V1 header, ASERT/MTP/PoW and public
//! coinbase grammar used by headers-first IBD and compact-block relay.
//!
//! Security scope: each connection performs a fresh, mutually ephemeral
//! ML-KEM-1024 exchange. This hides traffic from a passive observer and
//! authenticates every encrypted frame under the derived directional keys. It
//! is *not* a signature or a PKI: an active man-in-the-middle can replace both
//! ephemeral KEM keys. An optional peer-ID pin is a checked self-asserted tag,
//! not a cryptographic identity proof. Block and transaction validity never
//! depends on the channel.
//!
//! STARK proof verification and state transition are host responsibilities
//! injected through [`NetHost::accept_block`]; the crate performs canonical
//! block/coinbase/Merkle/transaction-record reconstruction and requires the
//! host to validate the reassembled block in strict mode before accepting it.

use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub mod block;
pub mod chain;
pub mod compact;
pub mod dandelion;
pub mod frame;
pub mod handshake;
pub mod message;
pub mod node;
pub mod peer;
pub mod socks;

pub use block::{
    compact_block_for, compute_short_id, decode_block_v1, encode_block_v1, BlockParts,
    getblocktxn_indices, siphash24, txid_from_record, CompactBlock, CompactBlockWire,
    HighSipHasher, ShortIdHasher, SipHash24ShortId, StrictBlockValidator, MAX_PROOF_V1_BYTES,
    STATEMENT_V1_BYTES,
};
pub use chain::{HeaderChain, HeaderChainError, ValidatedHeader};
pub use compact::{CompactBlockManager, CompactDecision, CompactFallback, TxLookup};
pub use dandelion::{
    Dandelion, DandelionAction, DandelionConfig, DandelionError, FluffReason, StemAction,
    StemEmbargo, DANDELION_EPOCH_SECONDS, DEFAULT_EMBARGO_SECONDS,
    DEFAULT_STEM_TABLE_CAPACITY, MAX_STEM_PEERS,
};
pub use frame::{
    decode_frame_prefix, encode_frame, FrameReceiver, FrameSender, SecureSession, FRAME_TAG_BYTES,
};
pub use handshake::{
    initiator_handshake, responder_handshake, HandshakeConfig, HandshakeResult, HandshakeRole,
    PeerCredentials, DEFAULT_SERVICE_BITS,
};
pub use message::{
    decode_message, encode_message, GetHeaders, HeaderList, InvItem, InventoryKind, Message,
    NetAddr, NotFoundKind, DEFAULT_MAX_LOCATOR_HASHES,
};
pub use node::{
    BlockAcceptance, NetEvent, NetHost, P2pConfig, P2pHandle, P2pNode, PeerInfo, SubmitAction,
    DEFAULT_MAX_INFLIGHT_BLOCKS, DEFAULT_MAX_INFLIGHT_PER_PEER, DEFAULT_MAX_INBOUND,
    DEFAULT_MAX_OUTBOUND, DEFAULT_MAX_PEERS, DEFAULT_MAX_QUEUED_PER_PEER,
    MAX_GETTX_PER_INV, MAX_INFLIGHT_TXS_GLOBAL, MAX_INFLIGHT_TXS_PER_PEER, SERVICE_ARCHIVE,
};
pub use peer::{
    AddrCache, AddrCache as AddrBook, AddrEntry, Admission, BanOutcome, Misbehavior, NetGroup,
    PeerBook, PeerDirection, PeerPolicy, PruneMode, MAX_ADDR_CACHE,
    MAX_BANS,
    PEER_BAN_SECONDS, PEER_DECAY_MS, PEER_MAX_SCORE,
};
pub use socks::{
    socks5h_connect, Socks5Proxy, Socks5Target, DEFAULT_SOCKS_TIMEOUT_MS, SOCKS_REPLY_MAX_BYTES,
};

/// 64-byte chain/block/transaction identifier used throughout Gram.
pub type Hash = [u8; 64];
/// Exact canonical 316-byte V1 header wire representation.
pub type HeaderBytes = [u8; 316];
/// Monotonic, non-reused local connection identifier. It is not an identity.
pub type PeerId = u64;

pub const PROTOCOL_MAGIC: &[u8; 8] = b"GRAMNET1";
pub const PROTOCOL_VERSION: u16 = 1;
pub const DOMAIN_TRANSCRIPT: &[u8] = b"gram/v1/p2p-session/transcript";
pub const DOMAIN_SESSION: &[u8] = b"gram/v1/p2p-session";
pub const DOMAIN_NONCE: &[u8] = b"gram/v1/p2p-session/nonce";
pub const DOMAIN_CONFIRM_RESPONDER: &[u8] = b"gram/v1/p2p-session/confirm-r";
pub const DOMAIN_CONFIRM_INITIATOR: &[u8] = b"gram/v1/p2p-session/confirm-i";
pub const DOMAIN_FRAME: &[u8] = b"gram/v1/p2p-frame";
pub const DOMAIN_COMPACT_SHORT_ID: &[u8] = b"gram/v1/compact-short-id";
pub const DOMAIN_TXID_V1: &[u8] = b"gram/v1/txid";

/// Hard plaintext frame cap. A 32-bit length is checked against this value
/// before any body allocation.
pub const MAX_P2P_FRAME_BYTES: usize = 8 * 1024 * 1024 + 65_536;
/// The largest canonical V1 block body (including its header).
pub const MAX_BLOCK_BYTES: usize = 8 * 1024 * 1024;
/// The frozen V1 regular-transaction-count cap.
pub const MAX_REGULAR_TXS: usize = gram_pow::MAX_REGULAR_TXS;
pub const MAX_HANDSHAKE_FRAME_BYTES: usize = 4 * 1024;
pub const MIN_HANDSHAKE_TIMEOUT_MS: u32 = 1_000;
pub const MAX_HANDSHAKE_TIMEOUT_MS: u32 = 30_000;
pub const DEFAULT_HANDSHAKE_TIMEOUT_MS: u32 = 5_000;
pub const MAX_HEADERS_PER_MESSAGE: usize = 2_000;
pub const MAX_LOCATOR_HASHES: usize = 32;
pub const MAX_ADDR_PER_MESSAGE: usize = 64;
/// Decoder cap; the canonical V1 block has at most 16 regular transactions.
pub const MAX_SHORT_IDS: usize = 64;
pub const MAX_GETBLOCKTXN_INDICES: usize = 64;
pub const MAX_TX_BYTES: usize = 1024 * 1024;
pub const MAX_COINBASE_BYTES: usize = 26 + 128 * 88;

/// Checked error type. It never contains secret handshake or key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetError {
    Io { kind: io::ErrorKind, message: String },
    Crypto(String),
    RandomFailed,
    InvalidMagic,
    UnsupportedVersion(u16),
    NetworkMismatch,
    InvalidTimeout(u32),
    InvalidPeerIdField,
    PeerPinMismatch,
    InvalidPublicKey,
    InvalidCiphertext,
    DroppedHandshake,
    HandshakeConfirmationFailed,
    Timeout,
    Authentication,
    SessionClosed,
    EmptyFrame,
    FrameTooLarge { actual: usize, max: usize },
    DeclaredFrameTooLarge { declared: usize, max: usize },
    FrameLengthMismatch { declared: usize, actual: usize },
    TruncatedFrame,
    CounterOverflow,
    UnknownMessage(u8),
    MalformedMessage(String),
    MessageLimitExceeded { field: &'static str, actual: usize, max: usize },
    Header(HeaderChainError),
    InvalidBlock(String),
    Compact(String),
    Prune(String),
    Socks(String),
    Dandelion(DandelionError),
    Host(String),
    TooManyPeers,
    Banned,
    QueueFull,
    Shutdown,
    Unsupported(String),
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { kind, message } => write!(f, "I/O {kind:?}: {message}"),
            Self::Crypto(message) => write!(f, "crypto: {message}"),
            Self::MalformedMessage(message) => write!(f, "malformed message: {message}"),
            Self::Header(error) => write!(f, "header: {error}"),
            Self::InvalidBlock(message) => write!(f, "invalid block: {message}"),
            Self::Compact(message) => write!(f, "compact block: {message}"),
            Self::Socks(message) => write!(f, "SOCKS5h: {message}"),
            Self::Dandelion(error) => write!(f, "Dandelion++: {error}"),
            Self::Host(message) => write!(f, "host: {message}"),
            other => write!(f, "{other:?}"),
        }
    }
}

impl std::error::Error for NetError {}

impl From<io::Error> for NetError {
    fn from(value: io::Error) -> Self {
        Self::Io {
            kind: value.kind(),
            message: value.to_string(),
        }
    }
}

impl From<HeaderChainError> for NetError {
    fn from(value: HeaderChainError) -> Self {
        Self::Header(value)
    }
}

/// Injected wall clock. All peer-score decay, ban expiry, Dandelion epochs and
/// embargoes consult this trait, so tests are deterministic and independent of
/// wall-clock sleeps. `now_ms` is Unix epoch milliseconds.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }
}

/// Deterministic test/embedded clock.
#[derive(Debug, Default)]
pub struct ManualClock {
    now: AtomicU64,
}

impl ManualClock {
    pub const fn new(now_ms: u64) -> Self {
        Self {
            now: AtomicU64::new(now_ms),
        }
    }

    pub fn set(&self, now_ms: u64) {
        self.now.store(now_ms, Ordering::SeqCst);
    }

    pub fn advance(&self, delta_ms: u64) -> u64 {
        self.now.fetch_add(delta_ms, Ordering::SeqCst).saturating_add(delta_ms)
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
}

/// Length-prefixed transcript encoding used by the handshake confirmations and
/// traffic-key derivation. The prefix is `u32` little-endian.
pub(crate) fn length_prefixed<'a>(parts: &mut Vec<u8>, value: &'a [u8]) -> &'a [u8] {
    let len = u32::try_from(value.len()).expect("handshake transcript part fits u32");
    parts.extend_from_slice(&len.to_le_bytes());
    parts.extend_from_slice(value);
    value
}

/// AES-GCM / ML-KEM are supplied by the pinned wrapper; map its errors without
/// echoing key bytes.
pub(crate) fn crypto_error(error: gram_crypto::CryptoError) -> NetError {
    NetError::Crypto(format!("{error:?}"))
}

#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Phase V1-5 `NodeV1`: durable `pool_v1` storage + mempool + P2P + RPC + Stratum.
//!
//! This crate is the standalone V1 node composition package. Legacy
//! `gram-node/src/lib.rs` (Phase 4 BFT) is intentionally untouched and is not a
//! dependency here: this crate's normal dependency closure is pure V1
//! (`gram-storage`, `gram-mempool`, `gram-net`, `gram-rpc`, `gram-pow`,
//! `gram-circuit-v1`, `gram-types`). Nothing here is a consensus authority of its own:
//! blocks are connected by `gram-storage` in its strict mode (PoW + STARK +
//! state/coinbase/supply rules), transactions are verified by
//! `gram_mempool::pool_v1::RealMempoolVerifierV1` (which calls the frozen
//! `gram_circuit_v1::verify_spend_v1`), and RPC is only a bounded typed view.
//!
//! Integration honesty:
//! * `sendrawtransaction` proof verification is split into three sections: a
//!   brief storage+mempool admission/prefilter, lock-free
//!   `RealMempoolVerifierV1` verification under a bounded 4-permit gate, then
//!   mempool finalisation. A slow proof never holds the storage/mempool locks
//!   and never bypasses verification.
//! * `getpeerinfo` never reads or emits Dandelion stem ownership: the net crate
//!   does not expose it and `PeerView::stem_owner` is always `false`.
//! * Header-only IBD headers are validated by gram-net's `HeaderChain`. P2pNode
//!   startup hydrates that chain from all canonical storage headers
//!   (`NetHost::canonical_headers` / `header_by_id`). Storage still has no
//!   header-only persistence API, so `accept_header` only checks the
//!   header/id/chain binding; validated full blocks (and compact reassemblies)
//!   are persisted atomically through connect/store paths.
//! * The mempool trait exposes no iterator over accepted txids/fees; NodeV1
//!   keeps a bounded local `seen_txids` advertisement cache (rebuilt by
//!   admissions) and reports zero aggregate fee statistics.
//! * Non-tip blocks with a known parent are stored and, if strictly better work,
//!   attached through a journaled storage reorg with mempool disconnect /
//!   orphan / resurrect / reconcile. Unknown-parent blocks are stored as
//!   orphans; neither is treated as an InvalidBlock ban. Only actual
//!   consensus/PoW/STARK failures return Err to gram-net.
//! * A bounded parent->stored-child map (<=256 IDs) cascades stored orphan
//!   descendants in height order after X connects, reorgs or is stored with a
//!   full chain to genesis; resolved entries are removed. The net crate's
//!   forward header scan skips already-stored orphan bodies, so ancestors are
//!   requested before the known orphan and the cascade completes automatically.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use gram_mempool::pool_v1::{
    Admission as V1Admission, Clock as MempoolClock, Mempool as PoolMempool,
    MempoolConfig as PoolMempoolConfig, MempoolError as PoolMempoolError,
    RealMempoolVerifierV1, VerifyJob,
};
use gram_mempool::RateKey;
use gram_net::{
    BlockAcceptance, HeaderBytes, NetError, NetEvent, NetHost, P2pConfig, P2pHandle, P2pNode,
    SubmitAction, MAX_HEADERS_PER_MESSAGE, MAX_LOCATOR_HASHES,
};
use gram_pow::{
    median_time_past, subsidy_atoms, validate_coinbase, CoinbaseOutputV1, CoinbaseV1, Header,
    ANCHOR_WINDOW, HEADER_LEN, MAX_BLOCK_BYTES, MAX_REGULAR_TXS,
};
use gram_rpc::backend::{
    AnchorRootEntry, AnchorRootsData, BlockData, BlockSelector, BlockchainInfo, BlockTemplateData,
    CommitmentPathData, MempoolStats, PeerDirection, PeerView, PruneInfo, PruneKind, RpcBackend,
    SendRawTxResult, StrippedRangeData, SubmitBlockResult, SubmitBlockStatus, SupplyData, TipData,
    TxRelayPath, TxStatus,
};
use gram_rpc::{
    RpcClock, RpcConfig, RpcError, RpcServer, RpcServerHandle, StratumConfig, StratumServer,
    StratumServerHandle,
};
use gram_storage::{
    BlockBody, BlockTemplate, BlockTransaction, PruneMode, Storage, StorageError, TxKind,
    ValidationMode,
};

/// The node server's RPC address defaults to loopback; Stratum is optional.
#[derive(Clone, Debug)]
pub struct NodeV1Config {
    pub chain_name: String,
    pub chain_id: [u8; 64],
    pub db_path: PathBuf,
    pub prune_mode: PruneMode,
    pub expected_empty_state_root: Option<[u8; 64]>,
    pub expected_genesis_id: Option<[u8; 64]>,
    /// If the database is uninitialized and this is `Some(t)`, the node mines
    /// and stores the genesis block once using time `t` (real PoW in `open`).
    pub genesis_time: Option<u64>,
    pub rpc: RpcConfig,
    pub stratum: Option<StratumConfig>,
    pub mempool: PoolMempoolConfig,
    pub p2p: Option<P2pConfig>,
    /// Only for integration tests that open storage with `ValidationMode::SkipPow`.
    /// Production `NodeV1::open` always opens strict storage.
    pub allow_test_storage: bool,
}

impl NodeV1Config {
    /// Baseline loopback configuration. Callers set `rpc.bind_addr` (often port
    /// 0 in tests) and optional Stratum/P2P settings.
    pub fn new(chain_name: impl Into<String>, chain_id: [u8; 64], db_path: impl Into<PathBuf>) -> Self {
        Self {
            chain_name: chain_name.into(),
            chain_id,
            db_path: db_path.into(),
            prune_mode: PruneMode::Archive,
            expected_empty_state_root: None,
            expected_genesis_id: None,
            genesis_time: None,
            rpc: RpcConfig::default(),
            stratum: None,
            mempool: PoolMempoolConfig::default(),
            p2p: None,
            allow_test_storage: false,
        }
    }

    /// Validate all component configurations and cross-field invariants.
    pub fn validate(&self) -> Result<(), NodeV1Error> {
        if self.chain_name.is_empty() || self.chain_name.len() > 64 {
            return Err(NodeV1Error::InvalidConfig(
                "chain_name must be 1..=64 bytes".into(),
            ));
        }
        if self.db_path.as_os_str().is_empty() {
            return Err(NodeV1Error::InvalidConfig("db_path must not be empty".into()));
        }
        if let Some(keep) = self.prune_mode.keep_blocks() {
            if keep < PruneMode::MIN_KEEP_BLOCKS {
                return Err(NodeV1Error::InvalidConfig(format!(
                    "prune_mode keep_blocks {keep} is below the floor {}",
                    PruneMode::MIN_KEEP_BLOCKS
                )));
            }
        }
        self.rpc.validate().map_err(NodeV1Error::Config)?;
        if let Some(stratum) = &self.stratum {
            stratum.validate().map_err(NodeV1Error::Config)?;
        }
        validate_mempool_config(&self.mempool)?;
        if let Some(p2p) = &self.p2p {
            p2p.validate().map_err(NodeV1Error::Net)?;
            if p2p.network != self.chain_id {
                return Err(NodeV1Error::InvalidConfig(
                    "p2p.network must equal chain_id".into(),
                ));
            }
            let header = Header::decode(&p2p.genesis_header).map_err(|error| {
                NodeV1Error::InvalidConfig(format!("p2p genesis_header decode: {error}"))
            })?;
            if header.g != self.chain_id || header.height != 0 {
                return Err(NodeV1Error::InvalidConfig(
                    "p2p genesis_header must be height 0 for chain_id".into(),
                ));
            }
            if let Some(expected) = self.expected_genesis_id {
                if header.block_id() != expected {
                    return Err(NodeV1Error::InvalidConfig(
                        "p2p genesis_header id does not match expected_genesis_id".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

fn validate_mempool_config(config: &PoolMempoolConfig) -> Result<(), NodeV1Error> {
    let invalid = |message: &str| Err(NodeV1Error::InvalidConfig(format!("mempool: {message}")));
    if config.max_accepted_transactions == 0 || config.max_accepted_transactions > 65_536 {
        return invalid("max_accepted_transactions out of range");
    }
    if config.max_accepted_bytes == 0 || config.max_accepted_bytes > 1024 * 1024 * 1024 {
        return invalid("max_accepted_bytes out of range");
    }
    if config.max_receipts == 0 || config.max_receipts > 524_288 {
        return invalid("max_receipts out of range");
    }
    if config.max_orphans > 65_536 || config.orphan_budget_per_block > 1_024 {
        return invalid("orphan limits out of range");
    }
    if config.peer_proof_limit == 0 || config.peer_proof_limit > 1_024 {
        return invalid("peer_proof_limit out of range");
    }
    if config.peer_token_burst == 0
        || config.peer_refill_tokens == 0
        || config.global_token_burst == 0
        || config.global_refill_tokens == 0
        || config.peer_token_burst > 1_000_000
        || config.global_token_burst > 1_000_000
    {
        return invalid("token bucket parameters out of range");
    }
    if config.token_period_secs == 0 || config.token_period_secs > 86_400 {
        return invalid("token_period_secs out of range");
    }
    if config.reproof_cooldown_blocks > 1_000_000 {
        return invalid("reproof_cooldown_blocks out of range");
    }
    if config.max_tracked_peers == 0 || config.max_tracked_peers > 65_536 {
        return invalid("max_tracked_peers out of range");
    }
    if config.max_seen == 0 || config.max_seen > 4_194_304 {
        return invalid("max_seen out of range");
    }
    Ok(())
}

/// Typed construction/startup/shutdown failures.
#[derive(Debug)]
pub enum NodeV1Error {
    Config(gram_rpc::ConfigError),
    Storage(StorageError),
    Net(NetError),
    RpcServer(gram_rpc::error::ServerError),
    StratumServer(gram_rpc::error::ServerError),
    InvalidConfig(String),
    NotInitialized,
    RecoveryRequired,
    ChainMismatch,
    PruneModeMismatch,
    NonStrictStorage,
    AlreadyStarted,
}

impl std::fmt::Display for NodeV1Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(error) => write!(f, "config: {error}"),
            Self::Storage(error) => write!(f, "storage: {error}"),
            Self::Net(error) => write!(f, "net: {error}"),
            Self::RpcServer(error) => write!(f, "rpc server: {error}"),
            Self::StratumServer(error) => write!(f, "stratum server: {error}"),
            Self::InvalidConfig(message) => write!(f, "invalid node config: {message}"),
            Self::NotInitialized => write!(f, "storage is not initialized; set genesis_time to mine genesis"),
            Self::RecoveryRequired => write!(f, "storage recovery is required before serving"),
            Self::ChainMismatch => write!(f, "storage chain id does not match chain_id"),
            Self::PruneModeMismatch => write!(f, "storage prune mode does not match prune_mode"),
            Self::NonStrictStorage => write!(
                f,
                "NodeV1 requires strict storage; SkipPow is only allowed with allow_test_storage"
            ),
            Self::AlreadyStarted => write!(f, "NodeV1 is already started"),
        }
    }
}

impl std::error::Error for NodeV1Error {}

impl From<gram_rpc::ConfigError> for NodeV1Error {
    fn from(error: gram_rpc::ConfigError) -> Self {
        Self::Config(error)
    }
}

impl From<StorageError> for NodeV1Error {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl From<NetError> for NodeV1Error {
    fn from(error: NetError) -> Self {
        Self::Net(error)
    }
}

impl From<gram_rpc::error::ServerError> for NodeV1Error {
    fn from(error: gram_rpc::error::ServerError) -> Self {
        Self::RpcServer(error)
    }
}

struct MempoolClockAdapter {
    inner: Arc<dyn RpcClock>,
}

impl MempoolClock for MempoolClockAdapter {
    fn now_secs(&self) -> u64 {
        self.inner.now_secs()
    }
}

/// gram-net uses milliseconds; RPC/mempool clocks use seconds. This bridge
/// preserves the one injected clock rather than creating hidden wall-clock reads.
struct NetClockBridge {
    inner: Arc<dyn RpcClock>,
}

impl gram_net::Clock for NetClockBridge {
    fn now_ms(&self) -> u64 {
        self.inner.now_secs().saturating_mul(1000)
    }
}

const SEEN_TXID_CAP: usize = 4096;
/// Maximum stored orphan child IDs tracked for automatic parent->descendant
/// cascade (R2-HIGH-2). The map is pruned whenever a child resolves.
const MAX_ORPHAN_CHILDREN: usize = 256;
/// Bounded proof-verification concurrency (2..=4). Verification runs without
/// holding the storage, mempool or admission-queue locks.
const MAX_CONCURRENT_PROOF_VERIFICATIONS: usize = 4;

/// Small condvar semaphore (std only) for proof verification permits.
struct ProofGate {
    permits: Mutex<usize>,
    ready: Condvar,
}

impl ProofGate {
    fn new() -> Self {
        Self {
            permits: Mutex::new(MAX_CONCURRENT_PROOF_VERIFICATIONS),
            ready: Condvar::new(),
        }
    }

    fn acquire(&self) -> ProofPermit<'_> {
        let mut permits = lock(&self.permits);
        while *permits == 0 {
            permits = self
                .ready
                .wait(permits)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        *permits -= 1;
        ProofPermit { gate: self }
    }
}

struct ProofPermit<'a> {
    gate: &'a ProofGate,
}

impl Drop for ProofPermit<'_> {
    fn drop(&mut self) {
        let mut permits = lock(&self.gate.permits);
        *permits = (*permits + 1).min(MAX_CONCURRENT_PROOF_VERIFICATIONS);
        self.gate.ready.notify_one();
    }
}

struct RelayJob {
    block_id: [u8; 64],
    exclude_peer: Option<u64>,
}

struct NodeInner {
    clock: Arc<dyn RpcClock>,
    storage: Mutex<Storage>,
    mempool: Mutex<PoolMempool>,
    p2p: Mutex<Option<P2pHandle>>,
    seen_txids: Mutex<VecDeque<[u8; 64]>>,
    /// Bounded FIFO of block IDs already claimed for compact relay. Claimed
    /// once per block across RPC submission, full-block acceptance and compact
    /// reassembly, so cyclic peer graphs cannot echo/relay the same block twice.
    relayed_blocks: Mutex<VecDeque<[u8; 64]>>,
    relay_tx: Mutex<Option<std::sync::mpsc::SyncSender<RelayJob>>>,
    /// Diagnostics (test/ops): synchronous relay_compact calls and relay jobs
    /// accepted into the bounded async relay worker. Cascade descendants must
    /// always go through the worker, never a synchronous compact relay from
    /// inside NetHost::accept_block.
    sync_relay_calls: AtomicU64,
    async_relay_enqueues: AtomicU64,
    /// Bounded parent -> stored child IDs for unknown-parent blocks. When a
    /// parent becomes connected (or a side block is stored with a full chain
    /// to genesis), stored descendants are re-evaluated in height order.
    orphan_children: Mutex<HashMap<[u8; 64], Vec<[u8; 64]>>>,
    chain_name: String,
    /// Serializes the brief `submit` + `next_job` critical section only; it is
    /// released before expensive Plonky3 verification so other admissions and
    /// all read RPCs progress concurrently.
    admission_queue: Mutex<()>,
    proof_gate: ProofGate,
}

impl NodeInner {
    /// Claim the one compact-relay announcement allowed for `block_id`.
    fn claim_relay(&self, block_id: [u8; 64]) -> bool {
        const MAX_RELAYED_BLOCKS: usize = 512;
        let mut relayed = lock(&self.relayed_blocks);
        if relayed.iter().any(|id| id == &block_id) {
            return false;
        }
        if relayed.len() >= MAX_RELAYED_BLOCKS {
            relayed.pop_front();
        }
        relayed.push_back(block_id);
        true
    }

    fn remember_txid(&self, txid: [u8; 64]) {
        let mut seen = lock(&self.seen_txids);
        if !seen.iter().any(|existing| existing == &txid) {
            if seen.len() >= SEEN_TXID_CAP {
                seen.pop_front();
            }
            seen.push_back(txid);
        }
    }

    fn known_txids(&self) -> Vec<[u8; 64]> {
        lock(&self.seen_txids).iter().copied().collect()
    }

    /// Remember that `child` (already stored by ID) waits for `parent`.
    /// The total number of tracked child IDs is hard-bounded by
    /// `MAX_ORPHAN_CHILDREN`; the oldest arbitrary parent entry is evicted.
    fn remember_orphan_child(&self, parent: [u8; 64], child: [u8; 64]) {
        let mut map = lock(&self.orphan_children);
        let total: usize = map.values().map(Vec::len).sum();
        if total >= MAX_ORPHAN_CHILDREN {
            if let Some(key) = map.keys().next().copied() {
                map.remove(&key);
            }
        }
        let list = map.entry(parent).or_default();
        if !list.contains(&child) {
            list.push(child);
        }
    }

    fn forget_orphan_child(&self, parent: [u8; 64], child: [u8; 64]) {
        let mut map = lock(&self.orphan_children);
        if let Some(list) = map.get_mut(&parent) {
            list.retain(|candidate| candidate != &child);
            if list.is_empty() {
                map.remove(&parent);
            }
        }
    }

    fn forget_orphan_id(&self, child: [u8; 64]) {
        let mut map = lock(&self.orphan_children);
        let parents: Vec<[u8; 64]> = map
            .iter()
            .filter(|(_, children)| children.contains(&child))
            .map(|(parent, _)| *parent)
            .collect();
        for parent in parents {
            if let Some(list) = map.get_mut(&parent) {
                list.retain(|candidate| candidate != &child);
                if list.is_empty() {
                    map.remove(&parent);
                }
            }
        }
    }

    /// All tracked stored descendants reachable from `root` (excluding root),
    /// bounded by `MAX_ORPHAN_CHILDREN`.
    fn orphan_descendants(&self, root: [u8; 64]) -> Vec<[u8; 64]> {
        let map = lock(&self.orphan_children);
        let mut queue: VecDeque<[u8; 64]> = VecDeque::new();
        if let Some(children) = map.get(&root) {
            queue.extend(children.iter().copied());
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        while let Some(id) = queue.pop_front() {
            if !seen.insert(id) {
                continue;
            }
            out.push(id);
            if out.len() >= MAX_ORPHAN_CHILDREN {
                break;
            }
            if let Some(children) = map.get(&id) {
                queue.extend(children.iter().copied());
            }
        }
        out
    }

    fn stop_p2p(&self) {
        let handle = lock(&self.p2p).take();
        if let Some(handle) = handle {
            handle.stop();
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn prune_kind(mode: PruneMode) -> PruneKind {
    match mode {
        PruneMode::Archive => PruneKind::Archive,
        PruneMode::Proofs { .. } => PruneKind::Proofs,
        PruneMode::Consensus { .. } => PruneKind::Consensus,
    }
}

fn prune_info(mode: PruneMode, pruned_below: u64) -> PruneInfo {
    match mode {
        PruneMode::Archive => PruneInfo::archive(),
        PruneMode::Proofs { keep_blocks } => PruneInfo::proofs(keep_blocks, pruned_below),
        PruneMode::Consensus { keep_blocks } => PruneInfo::consensus(keep_blocks, pruned_below),
    }
}

fn net_prune(mode: PruneMode) -> gram_net::PruneMode {
    match mode {
        PruneMode::Archive => gram_net::PruneMode::Archive,
        PruneMode::Proofs { .. } => gram_net::PruneMode::Proofs,
        PruneMode::Consensus { .. } => gram_net::PruneMode::Pruned,
    }
}

fn storage_internal(error: StorageError) -> RpcError {
    RpcError::internal(format!("storage error: {error}"))
}

fn pruned_error(storage: &Storage, detail: &str) -> RpcError {
    let mode = storage.prune_mode();
    let floor = storage.pruned_below().unwrap_or(0);
    RpcError::pruned(prune_kind(mode).as_str(), floor, detail)
}

fn read_error(storage: &Storage, error: StorageError, not_found: &str) -> RpcError {
    match error {
        StorageError::MissingBlock(_) => RpcError::not_found(not_found),
        StorageError::Pruned => pruned_error(storage, "block body/proof was pruned"),
        StorageError::InvalidBlock(message) => RpcError::new(-8, message),
        other => storage_internal(other),
    }
}

fn connect_error(error: StorageError) -> RpcError {
    match error {
        StorageError::ProofRejected(message)
        | StorageError::InvalidBlock(message)
        | StorageError::InvalidInput(message)
        | StorageError::Codec(message) => RpcError::rejected(format!("block rejected: {message}")),
        StorageError::RecoveryRequired | StorageError::ReorgInProgress => {
            RpcError::unavailable("storage recovery/reorg is in progress")
        }
        other => RpcError::rejected(format!("block rejected: {other}")),
    }
}

fn mempool_error(error: PoolMempoolError) -> RpcError {
    match error {
        PoolMempoolError::PeerRateLimited
        | PoolMempoolError::GlobalRateLimited
        | PoolMempoolError::PeerProofLimit { .. } => {
            RpcError::rate_limited(format!("mempool rate limit: {error:?}"))
        }
        other => RpcError::rejected(format!("transaction rejected: {other:?}")),
    }
}

/// Walk two persisted header chains (canonical tip and a stored candidate tip)
/// back to their common ancestor. Unknown/pruned ancestors yield `None`.
fn find_common_ancestor(storage: &Storage, left: [u8; 64], right: [u8; 64]) -> Option<[u8; 64]> {
    let mut left_header = storage.header_by_id(&left).ok().flatten()?;
    let mut right_header = storage.header_by_id(&right).ok().flatten()?;
    loop {
        let left_id = left_header.block_id();
        let right_id = right_header.block_id();
        if left_id == right_id {
            return Some(left_id);
        }
        if left_header.height > right_header.height {
            left_header = storage
                .header_by_id(&left_header.parent_block_id)
                .ok()
                .flatten()?;
        } else if right_header.height > left_header.height {
            right_header = storage
                .header_by_id(&right_header.parent_block_id)
                .ok()
                .flatten()?;
        } else {
            if left_header.height == 0 {
                return None;
            }
            left_header = storage
                .header_by_id(&left_header.parent_block_id)
                .ok()
                .flatten()?;
            right_header = storage
                .header_by_id(&right_header.parent_block_id)
                .ok()
                .flatten()?;
        }
    }
}

fn push_height(heights: &mut Vec<u64>, height: u64) {
    if !heights.contains(&height) {
        heights.push(height);
    }
}

fn block_selector_not_found(selector: BlockSelector) -> RpcError {
    match selector {
        BlockSelector::Hash(_) => RpcError::not_found("block not found"),
        BlockSelector::Height(height) => {
            RpcError::not_found(format!("no canonical block at height {height}"))
        }
    }
}

/// RPC backend + P2P host implementation over one shared node.
///
/// It is public only so `NodeV1::backend()` can hand out an `Arc<dyn RpcBackend>`;
/// all mutating operations are internally synchronized.
pub struct NodeV1Backend {
    inner: Arc<NodeInner>,
}

impl NodeV1Backend {
    fn resolve_block_id(&self, storage: &Storage, selector: BlockSelector) -> Result<[u8; 64], RpcError> {
        match selector {
            BlockSelector::Hash(hash) => {
                if storage
                    .header_by_id(&hash)
                    .map_err(storage_internal)?
                    .is_some()
                {
                    Ok(hash)
                } else {
                    Err(RpcError::not_found("block not found"))
                }
            }
            BlockSelector::Height(height) => storage
                .block_id_at_height(height)
                .map_err(storage_internal)?
                .ok_or_else(|| block_selector_not_found(selector)),
        }
    }

    fn block_data_from_body(
        storage: &Storage,
        body: BlockBody,
        proofs_present: bool,
        raw: Option<Vec<u8>>,
    ) -> BlockData {
        BlockData {
            header: body.header,
            coinbase: body.coinbase,
            transactions: body.transactions,
            proofs_present,
            raw,
            g_pool1: storage.g_pool1(),
        }
    }

    /// Decode one canonical transaction record and process it through the
    /// mempool's real Plonky3 verifier. Idempotent for an already accepted
    /// exact txid so `P2pHandle::submit_transaction` can safely call the host.
    fn admit_transaction_record(
        &self,
        txid: [u8; 64],
        record: &[u8],
    ) -> Result<V1Admission, RpcError> {
        let tx = gram_rpc::wire::decode_raw_transaction_record(record)
            .map_err(|error| RpcError::decode(error.message))?;
        let actual = tx
            .txid()
            .map_err(|error| RpcError::internal(format!("txid computation: {error}")))?;
        if actual != txid {
            return Err(RpcError::decode(
                "transaction id does not match the supplied canonical record",
            ));
        }
        // Section 1 (brief): lock storage + mempool, run admission/prefilter and
        // pull this txid's proof job. All three locks are dropped before the
        // expensive verifier runs.
        let (admission, job): (V1Admission, Option<VerifyJob>) = {
            let _queue_guard = lock(&self.inner.admission_queue);
            let storage = lock(&self.inner.storage);
            let mut mempool = lock(&self.inner.mempool);
            if mempool.get_accepted(&txid).is_some() {
                drop(mempool);
                drop(storage);
                drop(_queue_guard);
                self.inner.remember_txid(txid);
                return Ok(V1Admission::Duplicate { txid });
            }
            let clock = MempoolClockAdapter {
                inner: self.inner.clock.clone(),
            };
            let admission = mempool
                .submit(tx, &*storage, RateKey::anonymous(), &clock)
                .map_err(mempool_error)?;
            let job = match &admission {
                V1Admission::Queued { .. } => {
                    // NodeV1 serializes submit+next_job with admission_queue, so
                    // this job is ours; every other admission is either already
                    // InFlight (not queued) or blocked on admission_queue.
                    mempool.next_job().filter(|candidate| candidate.txid == txid)
                }
                _ => None,
            };
            (admission, job)
        };

        // Section 2 (no storage/mempool guards): run the real frozen-circuit
        // verifier under a bounded permit.
        if let V1Admission::Queued { .. } = &admission {
            let Some(job) = job else {
                return Err(RpcError::internal(
                    "proof job disappeared between admission and verification",
                ));
            };
            let verified = {
                let _permit = self.inner.proof_gate.acquire();
                RealMempoolVerifierV1.verify(&job.statement, &job.proof)
            };
            // Section 3: reacquire storage + mempool only to commit the result.
            let storage = lock(&self.inner.storage);
            let mut mempool = lock(&self.inner.mempool);
            let outcome = mempool.finish_job(&txid, verified, &*storage);
            drop(mempool);
            drop(storage);
            return match outcome {
                Ok(admission) => {
                    self.inner.remember_txid(txid);
                    Ok(admission)
                }
                Err(error) => Err(mempool_error(error)),
            };
        }

        // Cached exact receipt (Accepted) or duplicate: already fully admitted.
        self.inner.remember_txid(txid);
        Ok(admission)
    }

    fn relay_transaction(&self, txid: [u8; 64], record: Vec<u8>) -> TxRelayPath {
        let handle = lock(&self.inner.p2p);
        let Some(handle) = handle.as_ref() else {
            return TxRelayPath::None;
        };
        match handle.submit_transaction(txid, record) {
            Ok(SubmitAction::Stem { .. }) => TxRelayPath::Stem,
            Ok(SubmitAction::Fluff { .. }) => TxRelayPath::Fluff,
            Ok(SubmitAction::AlreadySeen) | Err(_) => TxRelayPath::None,
        }
    }

    fn relay_compact(&self, raw: &[u8], nonce: u64) -> bool {
        let Ok(header) = Header::decode(&raw[..HEADER_LEN]) else { return false };
        if !self.inner.claim_relay(header.block_id()) {
            return false;
        }
        self.inner.sync_relay_calls.fetch_add(1, Ordering::Relaxed);
        self.relay_compact_unclaimed(raw, nonce, None)
    }

    fn relay_compact_unclaimed(&self, raw: &[u8], nonce: u64, exclude: Option<u64>) -> bool {
        let handle = lock(&self.inner.p2p);
        match handle.as_ref() {
            Some(handle) => handle
                .relay_compact_block_excluding(raw, nonce, exclude)
                .map(|sent| sent > 0)
                .unwrap_or(false),
            None => false,
        }
    }

    /// Strict connect + mempool reconciliation. `relay` must be false when
    /// called from a gram-net host callback: calling `P2pHandle` synchronously
    /// from inside `NetHost::accept_block` can deadlock on net's internal
    /// locks. Net-originated blocks are relayed from `on_event` on a fresh
    /// thread instead.
    fn note_p2p_header(&self, header: &Header) {
        if let Some(handle) = lock(&self.inner.p2p).as_ref() {
            let _ = handle.note_local_header(header);
        }
    }

    /// Attach an already-stored block body. Handles both tip extension and a
    /// non-tip known-parent candidate (journaled reorg when strictly better).
    /// Never stores the block itself and never recurses into orphan cascade.
    fn attach_stored_block_inner(
        &self,
        body: &BlockBody,
        raw: &[u8],
        relay: bool,
    ) -> Result<SubmitBlockResult, RpcError> {
        let block_id = body.header.block_id();
        let mut storage = lock(&self.inner.storage);
        let tip = storage.tip().map_err(storage_internal)?;
        let parent_known = storage
            .header_by_id(&body.header.parent_block_id)
            .map_err(storage_internal)?
            .is_some();
        if !parent_known {
            return Ok(SubmitBlockResult {
                block_id,
                height: body.header.height,
                state_root: body.header.state_root,
                cumulative_work: [0u8; 32],
                compact_relay: false,
                status: SubmitBlockStatus::Orphan,
            });
        }
        // Tip extension.
        if body.header.parent_block_id == tip.block_id
            && body.header.height == tip.height.saturating_add(1)
        {
            let outcome = storage.connect_block(body).map_err(connect_error)?;
            {
                let mut mempool = lock(&self.inner.mempool);
                let _ = mempool.reconcile(&*storage);
            }
            drop(storage);
            self.note_p2p_header(&body.header);
            let compact_relay = if relay {
                self.relay_compact(raw, body.header.nonce)
            } else {
                false
            };
            return Ok(SubmitBlockResult {
                block_id: outcome.block_id,
                height: outcome.height,
                state_root: outcome.state_root,
                cumulative_work: outcome.cumulative_work,
                compact_relay,
                status: SubmitBlockStatus::Connected,
            });
        }
        // Non-tip with a known parent: reorg only when strictly better work.
        let Some(common) = find_common_ancestor(&storage, tip.block_id, block_id) else {
            drop(storage);
            self.note_p2p_header(&body.header);
            return Ok(SubmitBlockResult {
                block_id,
                height: body.header.height,
                state_root: body.header.state_root,
                cumulative_work: [0u8; 32],
                compact_relay: false,
                status: SubmitBlockStatus::Orphan,
            });
        };
        // Capture old canonical transactions for orphan/resurrection before
        // the journal is created (bodies remain available by ID).
        let mut disconnected: Vec<([u8; 64], Vec<BlockTransaction>)> = Vec::new();
        let mut cursor = tip.block_id;
        while cursor != common {
            let Some(header) = storage.header_by_id(&cursor).map_err(storage_internal)? else {
                break;
            };
            if let Ok(Some(old_body)) = storage.block_by_id(&cursor) {
                disconnected.push((cursor, old_body.transactions));
            }
            if header.height == 0 {
                break;
            }
            cursor = header.parent_block_id;
        }
        match storage.begin_reorg(common, block_id) {
            Ok(_journal) => match storage.resume_reorg() {
                Ok(_outcome) => {
                    {
                        let mut mempool = lock(&self.inner.mempool);
                        for (old_id, transactions) in &disconnected {
                            let _ = mempool.on_block_disconnect(*old_id, transactions);
                        }
                        for (old_id, _) in &disconnected {
                            let _ = mempool.resurrect_block(old_id, &*storage);
                        }
                        let _ = mempool.reconcile(&*storage);
                    }
                    let new_tip = storage.tip().map_err(storage_internal)?;
                    drop(storage);
                    self.note_p2p_header(&body.header);
                    let compact_relay = if relay {
                        self.relay_compact(raw, body.header.nonce)
                    } else {
                        false
                    };
                    return Ok(SubmitBlockResult {
                        block_id: new_tip.block_id,
                        height: new_tip.height,
                        state_root: new_tip.state_root,
                        cumulative_work: new_tip.cumulative_work,
                        compact_relay,
                        status: SubmitBlockStatus::Reorged,
                    });
                }
                // resume_reorg re-validates every attached block's contextual
                // rules and restores the honest original branch on failure.
                Err(error) => return Err(connect_error(error)),
            },
            // A valid side-chain block that is not strictly better, or one whose
            // branch cannot cross the prune floor, is stored and left queued for
            // a future heavier fork. This is NOT a consensus/PoW/STARK failure.
            Err(StorageError::InvalidInput(_))
            | Err(StorageError::PrunedHistory)
            | Err(StorageError::MissingBlock(_)) => {
                drop(storage);
                self.note_p2p_header(&body.header);
                let compact_relay = if relay {
                    self.relay_compact(raw, body.header.nonce)
                } else {
                    false
                };
                Ok(SubmitBlockResult {
                    block_id,
                    height: body.header.height,
                    state_root: body.header.state_root,
                    cumulative_work: [0u8; 32],
                    compact_relay,
                    status: SubmitBlockStatus::SideChain,
                })
            }
            Err(error) => Err(connect_error(error)),
        }
    }

    fn connect_block_local(&self, raw: &[u8], relay: bool) -> Result<SubmitBlockResult, RpcError> {
        let body = BlockBody::decode(raw)
            .map_err(|error| RpcError::rejected(format!("invalid block encoding: {error}")))?;
        if body.header.height == 0 {
            return Err(RpcError::rejected("genesis block cannot be submitted"));
        }
        let block_id = body.header.block_id();
        let mut storage = lock(&self.inner.storage);
        let tip = storage.tip().map_err(storage_internal)?;
        // Canonical duplicates are benign on the P2P host (handled there) but
        // RPC submitblock reports them as rejected, never as a side chain.
        if body.header.height <= tip.height {
            if let Some(canonical) = storage
                .block_id_at_height(body.header.height)
                .map_err(storage_internal)?
            {
                if canonical == block_id {
                    return Err(RpcError::rejected("block is already canonical"));
                }
            }
        }
        let parent_known = storage
            .header_by_id(&body.header.parent_block_id)
            .map_err(storage_internal)?
            .is_some();

        // Unknown parent: static/PoW/proof validation and persistence only.
        // Track parent -> stored child for automatic forward cascade.
        if !parent_known {
            let stored = storage.store_block(&body).map_err(connect_error)?;
            self.inner
                .remember_orphan_child(body.header.parent_block_id, stored);
            drop(storage);
            self.note_p2p_header(&body.header);
            return Ok(SubmitBlockResult {
                block_id: stored,
                height: body.header.height,
                state_root: body.header.state_root,
                cumulative_work: [0u8; 32],
                compact_relay: false,
                status: SubmitBlockStatus::Orphan,
            });
        }

        // A block with a known parent is stored (tip extensions are persisted
        // by connect_block itself) and then attached/reorged by the helper.
        let is_tip_extension = body.header.parent_block_id == tip.block_id
            && body.header.height == tip.height.saturating_add(1);
        let stored = if is_tip_extension {
            block_id
        } else {
            let stored = storage.store_block(&body).map_err(connect_error)?;
            self.inner
                .remember_orphan_child(body.header.parent_block_id, stored);
            stored
        };
        drop(storage);

        let result = self.attach_stored_block_inner(&body, raw, relay)?;
        if !is_tip_extension {
            match result.status {
                // Parent still unknown after all: keep the pending link.
                SubmitBlockStatus::Orphan => {}
                _ => self
                    .inner
                    .forget_orphan_child(body.header.parent_block_id, stored),
            }
        }
        if matches!(
            result.status,
            SubmitBlockStatus::Connected | SubmitBlockStatus::Reorged | SubmitBlockStatus::SideChain
        ) {
            self.cascade_stored_descendants(stored, relay);
        }
        Ok(result)
    }

    /// After X has connected, reorged or been stored as a full-chain side block,
    /// re-evaluate every tracked stored descendant of X in ascending height
    /// order. Each descendant is attached through the same strict/reorg helper;
    /// resolved entries are removed from the bounded orphan map immediately.
    /// Connected/reorged cascaded tips are queued through the bounded
    /// asynchronous relay worker (`spawn_block_relay`), never relayed
    /// synchronously from inside NetHost::accept_block while gram-net holds its
    /// compact lock.
    fn cascade_stored_descendants(&self, root: [u8; 64], _relay: bool) {
        let descendants = self.inner.orphan_descendants(root);
        if descendants.is_empty() {
            return;
        }
        let mut ordered: Vec<(u64, [u8; 64])> = Vec::new();
        {
            let storage = lock(&self.inner.storage);
            for id in descendants {
                match storage.header_by_id(&id) {
                    Ok(Some(header)) => ordered.push((header.height, id)),
                    _ => self.inner.forget_orphan_id(id),
                }
            }
        }
        ordered.sort_by_key(|(height, _)| *height);
        for (height, child_id) in ordered {
            let body = {
                let storage = lock(&self.inner.storage);
                if let Ok(Some(canonical)) = storage.block_id_at_height(height) {
                    if canonical == child_id {
                        drop(storage);
                        self.inner.forget_orphan_id(child_id);
                        continue;
                    }
                }
                match storage.block_by_id(&child_id) {
                    Ok(Some(body)) => body,
                    _ => {
                        drop(storage);
                        self.inner.forget_orphan_id(child_id);
                        continue;
                    }
                }
            };
            let raw = match body.encode() {
                Ok(raw) => raw,
                Err(_) => {
                    self.inner.forget_orphan_id(child_id);
                    continue;
                }
            };
            match self.attach_stored_block_inner(&body, &raw, false) {
                Ok(result) => match result.status {
                    SubmitBlockStatus::Connected | SubmitBlockStatus::Reorged => {
                        self.inner.forget_orphan_child(body.header.parent_block_id, child_id);
                        self.spawn_block_relay(child_id, None);
                    }
                    // Parent still unknown: keep the link for a later connect.
                    SubmitBlockStatus::Orphan => {}
                    _ => self
                        .inner
                        .forget_orphan_child(body.header.parent_block_id, child_id),
                },
                Err(_) => {
                    // Invalid contextual descendant: drop it from cascade
                    // tracking so it cannot poison or unboundedly retry later.
                    self.inner.forget_orphan_id(child_id);
                }
            }
        }
    }

    /// Spawn a short-lived thread that relays an already-connected block. Used
    /// only from `NetHost::on_event`, never synchronously inside a host callback.
    fn spawn_block_relay(&self, block_id: [u8; 64], exclude_peer: Option<u64>) {
        // Claim only for an accepted block, then enqueue to one bounded worker.
        if !self.inner.claim_relay(block_id) {
            return;
        }
        self.inner.async_relay_enqueues.fetch_add(1, Ordering::Relaxed);
        let sender = lock(&self.inner.relay_tx).clone();
        if let Some(sender) = sender {
            if sender.try_send(RelayJob { block_id, exclude_peer }).is_err() {
                eprintln!("gram-node-v1: relay queue full; dropped compact announcement");
            }
        }
    }

    fn locator(&self) -> Vec<[u8; 64]> {
        let storage = lock(&self.inner.storage);
        let Ok(tip) = storage.tip() else {
            return Vec::new();
        };
        let mut heights: Vec<u64> = Vec::new();
        for back in 0..10u64 {
            if let Some(height) = tip.height.checked_sub(back) {
                push_height(&mut heights, height);
            }
        }
        let mut span = 10u64;
        while heights.len() < 31 {
            if span >= tip.height {
                break;
            }
            push_height(&mut heights, tip.height - span);
            span = span.saturating_mul(2);
        }
        push_height(&mut heights, 0);
        heights.truncate(32);
        let mut ids = Vec::with_capacity(heights.len());
        for height in heights {
            if let Ok(Some(id)) = storage.block_id_at_height(height) {
                ids.push(id);
            }
        }
        ids
    }
}

impl RpcBackend for NodeV1Backend {
    fn get_blockchain_info(&self) -> Result<BlockchainInfo, RpcError> {
        let storage = lock(&self.inner.storage);
        let tip = storage.tip().map_err(storage_internal)?;
        let state = storage.state().map_err(storage_internal)?;
        let header = storage
            .header_by_id(&tip.block_id)
            .map_err(storage_internal)?
            .ok_or_else(|| RpcError::internal("tip header is missing"))?;
        let target = storage.next_target().map_err(storage_internal)?;
        let mode = storage.prune_mode();
        let pruned_below = storage.pruned_below().map_err(storage_internal)?;
        let supply = &state.supply;
        Ok(BlockchainInfo {
            chain: self.inner.chain_name.clone(),
            pool: "pool_v1".into(),
            blocks: tip.height,
            headers: tip.height,
            best_block_hash: tip.block_id,
            tip: TipData {
                height: tip.height,
                block_id: tip.block_id,
                state_root: tip.state_root,
                timestamp: header.timestamp,
                cumulative_work: tip.cumulative_work,
            },
            target,
            tip_target: header.target,
            g: storage.g(),
            g_pool1: storage.g_pool1(),
            state_root: state.state_root,
            commitment_root: state.commitment_root,
            commitment_count: state.commitment_leaf_count,
            nullifier_count: state.nullifier_count,
            anchor_ring_root: state.anchor_ring_root,
            exit_claim_count: state.exit_claim_count,
            pool_version: state.pool_version,
            supply: SupplyData {
                subsidy_issued: supply.subsidy_issued,
                coinbase_value: supply.coinbase_value,
                fees_charged: supply.fees_charged,
                fees_reminted: supply.fees_reminted,
                exit_claims: supply.exit_claims,
                burned: supply.burned,
                active_and_immature_pool_value: state.active_and_immature_pool_value,
                total_supply: state.total_supply,
            },
            prune: prune_info(mode, pruned_below),
        })
    }

    fn get_peer_info(&self) -> Result<Vec<PeerView>, RpcError> {
        let handle = lock(&self.inner.p2p);
        let Some(handle) = handle.as_ref() else {
            return Ok(Vec::new());
        };
        let now = self.inner.clock.now_secs();
        let peers = handle
            .peers()
            .into_iter()
            .map(|peer| PeerView {
                id: peer.peer_id,
                addr: peer.addr.to_string(),
                direction: match peer.direction {
                    gram_net::PeerDirection::Inbound => PeerDirection::Inbound,
                    gram_net::PeerDirection::Outbound => PeerDirection::Outbound,
                },
                transport: "ml-kem-1024".into(),
                subver: None,
                height: None,
                last_seen: now.saturating_sub(peer.connected_ms / 1000),
                connected: true,
                bytes_sent: 0,
                bytes_received: 0,
                // gram-net's public PeerInfo deliberately has no stem owner;
                // this is always false and never serialized.
                stem_owner: false,
            })
            .collect();
        Ok(peers)
    }

    fn get_mempool_info(&self) -> Result<MempoolStats, RpcError> {
        let mempool = lock(&self.inner.mempool);
        Ok(MempoolStats {
            accepted: mempool.accepted_count(),
            pending: mempool.pending_count(),
            queued: mempool.queued_count(),
            in_flight: mempool.in_flight_count(),
            orphans: mempool.orphan_count(),
            receipts: mempool.receipt_count(),
            tracked_peers: mempool.tracked_peers(),
            accepted_bytes: mempool.accepted_bytes(),
            pending_bytes: mempool.pending_bytes(),
            max_transactions: mempool.config().max_accepted_transactions,
            max_bytes: mempool.config().max_accepted_bytes,
            // No public iterator over accepted transactions/fees exists in the
            // V1 mempool surface; aggregate fee statistics stay zero.
            total_fees: 0,
            min_fee: 0,
        })
    }

    fn get_header(&self, selector: BlockSelector) -> Result<Header, RpcError> {
        let storage = lock(&self.inner.storage);
        let block_id = self.resolve_block_id(&storage, selector)?;
        storage
            .header_by_id(&block_id)
            .map_err(storage_internal)?
            .ok_or_else(|| RpcError::not_found("header not found"))
    }

    fn get_block_data(&self, selector: BlockSelector) -> Result<BlockData, RpcError> {
        let storage = lock(&self.inner.storage);
        let block_id = self.resolve_block_id(&storage, selector)?;
        let body = storage
            .load_stripped_block(&block_id)
            .map_err(|error| read_error(&storage, error, "block not found"))?;
        // Pruning status is authoritative even for zero-transaction blocks.
        let proofs_present = !storage.is_pruned(&block_id).map_err(storage_internal)?;
        let raw = if proofs_present { body.encode().ok() } else { None };
        Ok(Self::block_data_from_body(&storage, body, proofs_present, raw))
    }

    fn get_block_raw(&self, selector: BlockSelector) -> Result<Vec<u8>, RpcError> {
        let storage = lock(&self.inner.storage);
        let block_id = self.resolve_block_id(&storage, selector)?;
        let body = storage
            .load_full_block(&block_id)
            .map_err(|error| read_error(&storage, error, "block not found"))?;
        body.encode().map_err(|error| {
            RpcError::internal(format!("stored block could not be re-encoded: {error}"))
        })
    }

    fn send_raw_transaction(&self, raw: &[u8]) -> Result<SendRawTxResult, RpcError> {
        let tx = gram_rpc::wire::decode_raw_transaction(raw)
            .map_err(|error| RpcError::decode(error.message))?;
        let txid = tx
            .txid()
            .map_err(|error| RpcError::internal(format!("txid computation: {error}")))?;
        let record = gram_rpc::wire::encode_raw_transaction(&tx)
            .map_err(|error| RpcError::decode(error.message))?;
        let admission = self.admit_transaction_record(txid, &record)?;
        let status = match admission {
            V1Admission::Accepted { .. } => TxStatus::Accepted,
            V1Admission::Queued { .. } => TxStatus::Queued,
            V1Admission::Duplicate { .. } => TxStatus::Duplicate,
        };
        let relay = self.relay_transaction(txid, record);
        Ok(SendRawTxResult {
            txid,
            status,
            relay,
        })
    }

    fn get_stripped_block(&self, selector: BlockSelector) -> Result<BlockData, RpcError> {
        let storage = lock(&self.inner.storage);
        if matches!(storage.prune_mode(), PruneMode::Consensus { .. }) {
            return Err(pruned_error(
                &storage,
                "privacy-sync stripped blocks are not served in consensus prune mode",
            ));
        }
        let block_id = self.resolve_block_id(&storage, selector)?;
        let mut body = storage
            .load_stripped_block(&block_id)
            .map_err(|error| read_error(&storage, error, "block not found"))?;
        for tx in &mut body.transactions {
            tx.proof.clear();
        }
        Ok(Self::block_data_from_body(&storage, body, false, None))
    }

    fn get_stripped_block_range(
        &self,
        start_height: u64,
        count: u32,
    ) -> Result<StrippedRangeData, RpcError> {
        let storage = lock(&self.inner.storage);
        let mode = storage.prune_mode();
        if matches!(mode, PruneMode::Consensus { .. }) {
            return Err(pruned_error(
                &storage,
                "privacy-sync stripped block ranges are not served in consensus prune mode",
            ));
        }
        let tip = storage.tip().map_err(storage_internal)?;
        let floor = storage.pruned_below().map_err(storage_internal)?;
        let wanted = u64::from(count.min(64));
        let mut blocks = Vec::new();
        let mut next_height = None;
        if start_height <= tip.height {
            for offset in 0..wanted {
                let Some(height) = start_height.checked_add(offset) else {
                    break;
                };
                if height > tip.height {
                    break;
                }
                let Some(block_id) = storage
                    .block_id_at_height(height)
                    .map_err(storage_internal)?
                else {
                    next_height = Some(height);
                    break;
                };
                let mut body = match storage.load_stripped_block(&block_id) {
                    Ok(body) => body,
                    Err(StorageError::Pruned) => {
                        next_height = Some(height);
                        break;
                    }
                    Err(error) => return Err(read_error(&storage, error, "block not found")),
                };
                for tx in &mut body.transactions {
                    tx.proof.clear();
                }
                blocks.push(Self::block_data_from_body(&storage, body, false, None));
            }
            let after = start_height.saturating_add(blocks.len() as u64);
            if next_height.is_none() && after <= tip.height {
                next_height = Some(after);
            }
        }
        Ok(StrippedRangeData {
            tip_height: tip.height,
            pruned_below: floor,
            mode: prune_kind(mode),
            blocks,
            next_height,
        })
    }

    fn get_commitment_path(&self, index: u64) -> Result<CommitmentPathData, RpcError> {
        let storage = lock(&self.inner.storage);
        let leaf = storage
            .commitment_leaf(index)
            .map_err(storage_internal)?
            .ok_or_else(|| {
                RpcError::new(
                    -8,
                    format!("commitment index {index} is outside the populated leaf range"),
                )
            })?;
        let path = storage
            .commitment_path(index)
            .map_err(storage_internal)?
            .ok_or_else(|| RpcError::new(-8, "commitment path is unavailable for this index"))?;
        let state = storage.state().map_err(storage_internal)?;
        Ok(CommitmentPathData {
            index,
            leaf,
            path: path.to_vec(),
            root: state.commitment_root,
            leaf_count: state.commitment_leaf_count,
        })
    }

    fn get_anchor_roots(
        &self,
        from_height: Option<u64>,
        count: Option<u32>,
    ) -> Result<AnchorRootsData, RpcError> {
        let storage = lock(&self.inner.storage);
        let tip = storage.tip().map_err(storage_internal)?;
        let window = ANCHOR_WINDOW as u64;
        let lower = tip.height.saturating_add(1).saturating_sub(window);
        let start = from_height.unwrap_or(lower).max(lower);
        let wanted = u64::from(count.unwrap_or(ANCHOR_WINDOW as u32).min(ANCHOR_WINDOW as u32));
        if start > tip.height {
            return Ok(AnchorRootsData {
                tip_height: tip.height,
                anchor_window: window,
                from_height: start,
                to_height: tip.height,
                roots: Vec::new(),
                complete: true,
            });
        }
        let last = tip.height.min(start.saturating_add(wanted.saturating_sub(1)));
        let mut roots = Vec::new();
        let mut complete = true;
        for height in start..=last {
            match storage
                .anchor_root_at_height(height)
                .map_err(storage_internal)?
            {
                Some(root) => roots.push(AnchorRootEntry { height, root }),
                None => complete = false,
            }
        }
        complete = complete && last == tip.height;
        Ok(AnchorRootsData {
            tip_height: tip.height,
            anchor_window: window,
            from_height: start,
            to_height: last,
            roots,
            complete,
        })
    }

    fn get_block_template(
        &self,
        payouts: &[CoinbaseOutputV1],
    ) -> Result<BlockTemplateData, RpcError> {
        gram_rpc::config::validate_payouts(payouts).map_err(RpcError::invalid_params)?;
        let storage = lock(&self.inner.storage);
        let tip = storage.tip().map_err(storage_internal)?;
        let height = tip
            .height
            .checked_add(1)
            .ok_or_else(|| RpcError::internal("block height overflow"))?;
        // Median-time-past of the parent chain, exactly as storage will check.
        let mut previous = Vec::with_capacity(11);
        let mut cursor = tip.block_id;
        for _ in 0..11 {
            let header = storage
                .header_by_id(&cursor)
                .map_err(storage_internal)?
                .ok_or_else(|| RpcError::internal("ancestor header is missing"))?;
            previous.push(header.timestamp);
            if header.height == 0 {
                break;
            }
            cursor = header.parent_block_id;
        }
        let mtp = median_time_past(&previous).unwrap_or(0);
        let timestamp = self.inner.clock.now_secs().max(mtp.saturating_add(1));

        let selected = {
            let mut mempool = lock(&self.inner.mempool);
            let _ = mempool.reconcile(&*storage);
            mempool.template()
        };
        let fees_total = selected.iter().try_fold(0u64, |total, tx| {
            total
                .checked_add(tx.statement.fee)
                .ok_or_else(|| RpcError::invalid_params("selected transaction fees overflow u64"))
        })?;
        let subsidy = subsidy_atoms(height);
        let mut paid = 0u64;
        for payout in payouts {
            paid = paid
                .checked_add(payout.value)
                .ok_or_else(|| RpcError::invalid_params("payout values overflow u64"))?;
        }
        let reward_cap = subsidy
            .checked_add(fees_total)
            .ok_or_else(|| RpcError::internal("subsidy + fees overflow"))?;
        if paid > reward_cap {
            return Err(RpcError::invalid_params(format!(
                "payout total {paid} exceeds subsidy+fees {reward_cap}"
            )));
        }
        let coinbase = CoinbaseV1 {
            version: 1,
            height,
            subsidy,
            fees_total,
            outputs: payouts.to_vec(),
        };
        let g_pool1 = storage.g_pool1();
        // User-facing payout errors (duplicate commitments, non-canonical
        // words, sum > cap) are invalid params, not consensus failures.
        validate_coinbase(&coinbase, &g_pool1, height, fees_total)
            .map_err(|error| RpcError::invalid_params(format!("invalid payout outputs: {error}")))?;
        let body = storage
            .seal_next_block(BlockTemplate {
                timestamp,
                nonce: 0,
                coinbase: coinbase.clone(),
                transactions: selected,
            })
            .map_err(|error| match error {
                StorageError::InvalidBlock(message) => {
                    RpcError::rejected(format!("template state check failed: {message}"))
                }
                other => storage_internal(other),
            })?;
        let raw = body
            .encode()
            .map_err(|error| RpcError::internal(format!("template encode failed: {error}")))?;
        let header = body.header.clone();
        let body_coinbase = body.coinbase.clone().unwrap_or(coinbase);
        let txids = body
            .transactions
            .iter()
            .map(|tx| {
                tx.txid()
                    .map_err(|error| RpcError::internal(format!("template txid: {error}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let regular_count = body.transactions.len();
        drop(storage);
        Ok(BlockTemplateData {
            header,
            coinbase: body_coinbase,
            block_skeleton: raw.clone(),
            txids,
            g_pool1,
            fees_total,
            subsidy,
            regular_count,
            selected_bytes: raw.len(),
            max_regular_txs: MAX_REGULAR_TXS,
            max_block_bytes: MAX_BLOCK_BYTES,
        })
    }

    fn submit_block(&self, raw: &[u8]) -> Result<SubmitBlockResult, RpcError> {
        // RPC is not a gram-net callback: synchronous compact relay is safe.
        self.connect_block_local(raw, true)
    }
}

impl NetHost for NodeV1Backend {
    fn accept_header(&self, id: &[u8; 64], header: &HeaderBytes) -> Result<(), String> {
        // gram-net has already validated parent/timestamp/ASERT/PoW. We bind
        // the bytes to the advertised id and configured chain. Header-only
        // persistence is a documented storage API gap.
        let decoded = Header::decode(header).map_err(|error| format!("header decode: {error}"))?;
        if &decoded.block_id() != id {
            return Err("header id does not match header bytes".into());
        }
        let storage = lock(&self.inner.storage);
        if decoded.g != storage.g() {
            return Err("header chain id does not match node chain".into());
        }
        Ok(())
    }

    fn accept_block(&self, block: &[u8]) -> Result<BlockAcceptance, String> {
        // Duplicate canonical blocks are benign (AlreadyKnown), not an error.
        if let Ok(body) = BlockBody::decode(block) {
            let block_id = body.header.block_id();
            let storage = lock(&self.inner.storage);
            if let Ok(tip) = storage.tip() {
                if body.header.height <= tip.height {
                    if let Ok(Some(canonical)) = storage.block_id_at_height(body.header.height) {
                        if canonical == block_id {
                            return Ok(BlockAcceptance::AlreadyKnown);
                        }
                    }
                }
            }
        }
        match self.connect_block_local(block, false) {
            Ok(result) => Ok(match result.status {
                SubmitBlockStatus::Connected | SubmitBlockStatus::Reorged => {
                    BlockAcceptance::Accepted
                }
                // Valid side-chain and unknown-parent orphan blocks are never
                // InvalidBlock/ban candidates; keep them for a future heavier
                // fork and let the header chain fetch the missing ancestry.
                SubmitBlockStatus::SideChain | SubmitBlockStatus::Orphan => {
                    BlockAcceptance::Queued
                }
            }),
            Err(error) => Err(format!("{}: {}", error.code, error.message)),
        }
    }

    fn block_by_id(&self, id: &[u8; 64]) -> Option<Vec<u8>> {
        let storage = lock(&self.inner.storage);
        let body = storage.load_full_block(id).ok()?;
        body.encode().ok()
    }

    fn known_txids(&self) -> Vec<[u8; 64]> {
        self.inner.known_txids()
    }

    fn transaction_by_id(&self, txid: &[u8; 64]) -> Option<Vec<u8>> {
        let mempool = lock(&self.inner.mempool);
        let tx = mempool
            .get_accepted(txid)
            .or_else(|| mempool.get_pending(txid))?
            .clone();
        gram_rpc::wire::encode_raw_transaction(&tx).ok()
    }

    fn accept_transaction(&self, txid: &[u8; 64], transaction: &[u8]) -> Result<(), String> {
        match self.admit_transaction_record(*txid, transaction) {
            Ok(_) => Ok(()),
            Err(error) => Err(format!("{}: {}", error.code, error.message)),
        }
    }

    fn canonical_headers(&self) -> Vec<HeaderBytes> {
        let storage = lock(&self.inner.storage);
        let Ok(tip) = storage.tip() else {
            return Vec::new();
        };
        let mut headers = Vec::new();
        for height in 0..=tip.height {
            let Ok(Some(id)) = storage.block_id_at_height(height) else {
                break;
            };
            let Ok(Some(header)) = storage.header_by_id(&id) else {
                break;
            };
            headers.push(header.encode());
        }
        headers
    }

    /// Bounded `GetHeaders` fallback: serve contiguous canonical headers after
    /// the first locator entry that is on the persisted canonical chain. Reads
    /// only `limit` height->id rows and their header rows from disk (never the
    /// whole chain); canonical headers are retained even in Consensus prune
    /// mode. Returns empty when no locator entry matches.
    fn canonical_headers_after_locator(
        &self,
        locator: &[[u8; 64]],
        limit: usize,
    ) -> Vec<HeaderBytes> {
        let limit = limit.min(MAX_HEADERS_PER_MESSAGE);
        if limit == 0 || locator.is_empty() {
            return Vec::new();
        }
        let storage = lock(&self.inner.storage);
        let Ok(tip) = storage.tip() else {
            return Vec::new();
        };
        let mut start = None;
        for id in locator.iter().take(MAX_LOCATOR_HASHES) {
            let Ok(Some(header)) = storage.header_by_id(id) else {
                continue;
            };
            if header.height > tip.height {
                continue;
            }
            let Ok(Some(canonical)) = storage.block_id_at_height(header.height) else {
                continue;
            };
            if canonical == *id {
                start = Some(header.height);
                break;
            }
        }
        let Some(start) = start else {
            return Vec::new();
        };
        let Some(mut height) = start.checked_add(1) else {
            return Vec::new();
        };
        let mut headers = Vec::new();
        while height <= tip.height && headers.len() < limit {
            let Ok(Some(id)) = storage.block_id_at_height(height) else {
                break;
            };
            let Ok(Some(header)) = storage.header_by_id(&id) else {
                break;
            };
            headers.push(header.encode());
            let Some(next) = height.checked_add(1) else {
                break;
            };
            height = next;
        }
        headers
    }

    fn header_by_id(&self, id: &[u8; 64]) -> Option<HeaderBytes> {
        let storage = lock(&self.inner.storage);
        storage
            .header_by_id(id)
            .ok()
            .flatten()
            .map(|header| header.encode())
    }

    fn locator(&self) -> Vec<[u8; 64]> {
        self.locator()
    }

    fn active_tip(&self) -> Option<[u8; 64]> {
        let storage = lock(&self.inner.storage);
        storage.tip().ok().map(|tip| tip.block_id)
    }

    fn on_event(&self, event: &NetEvent) {
        // Intentionally silent: peer identities and P2P event details are not
        // persisted, logged or exposed through RPC beyond the redacted peer list.
        // Relaying on a separate thread (never synchronously from this host
        // callback) keeps gram-net's locks out of the call stack.
        // Relay a newly accepted block once as a compact announcement to every
        // peer except its sender. A compact that fully reassembled and passed
        // the strict host validator is already Accepted; forwarding it is what
        // makes A -> B -> C two-hop propagation work. Bounded block-id dedup
        // prevents ping-pong/broadcast storms on cyclic peer graphs. Orphans,
        // side branches and duplicates (BlockAccepted non-Accepted or
        // AlreadyKnown) are never relayed.
        match event {
            NetEvent::BlockAccepted { peer, block_id, acceptance: BlockAcceptance::Accepted } => {
                self.spawn_block_relay(*block_id, Some(*peer));
            }
            NetEvent::CompactBlockReassembled { peer, block_id, acceptance: BlockAcceptance::Accepted } => {
                self.spawn_block_relay(*block_id, Some(*peer));
            }
            _ => {}
        }
    }
}

/// A started (or startable) V1 node.
pub struct NodeV1 {
    backend: Arc<NodeV1Backend>,
    config: NodeV1Config,
    rpc_handle: Option<RpcServerHandle>,
    stratum_handle: Option<StratumServerHandle>,
    relay_worker: Option<std::thread::JoinHandle<()>>,
    started: bool,
}

impl NodeV1 {
    /// Strict production open: storage is opened with `ValidationMode::Strict`
    /// and the configured persisted prune mode. If the database is empty and
    /// `genesis_time` is set, genesis is mined once with real PoW.
    pub fn open(config: NodeV1Config, clock: Arc<dyn RpcClock>) -> Result<Self, NodeV1Error> {
        config.validate()?;
        let storage = match config.expected_genesis_id {
            Some(expected_genesis_id) => Storage::open_pinned_with_prune(
                &config.db_path,
                config.chain_id,
                config.expected_empty_state_root,
                config.prune_mode,
                expected_genesis_id,
            )?,
            None => Storage::open_with_prune(
                &config.db_path,
                config.chain_id,
                config.expected_empty_state_root,
                config.prune_mode,
            )?,
        };
        Self::from_storage_inner(config, storage, clock)
    }

    /// Use an already-opened storage instance. This is the injection point for
    /// tests (which may use `gram-storage/test-utils` SkipPow storage); the
    /// production `open` path never permits non-strict storage.
    pub fn from_storage(
        config: NodeV1Config,
        storage: Storage,
        clock: Arc<dyn RpcClock>,
    ) -> Result<Self, NodeV1Error> {
        config.validate()?;
        Self::from_storage_inner(config, storage, clock)
    }

    fn from_storage_inner(
        config: NodeV1Config,
        mut storage: Storage,
        clock: Arc<dyn RpcClock>,
    ) -> Result<Self, NodeV1Error> {
        if storage.g() != config.chain_id {
            return Err(NodeV1Error::ChainMismatch);
        }
        if storage.prune_mode() != config.prune_mode {
            return Err(NodeV1Error::PruneModeMismatch);
        }
        if let Some(expected) = config.expected_empty_state_root {
            if expected != storage.empty_state_root() {
                return Err(NodeV1Error::InvalidConfig(
                    "expected_empty_state_root does not equal the canonical empty state root".into(),
                ));
            }
        }
        if !config.allow_test_storage && storage.validation_mode() != ValidationMode::Strict {
            return Err(NodeV1Error::NonStrictStorage);
        }
        if !storage.initialized()? {
            match config.genesis_time {
                Some(genesis_time) => {
                    storage.mine_genesis_once(genesis_time)?;
                }
                None => return Err(NodeV1Error::NotInitialized),
            }
        }
        let stored_genesis = storage.genesis_header()?;
        if let Some(expected) = config.expected_genesis_id {
            if stored_genesis.block_id() != expected {
                return Err(NodeV1Error::InvalidConfig(
                    "stored genesis id does not match expected_genesis_id".into(),
                ));
            }
        }
        if let Some(p2p) = &config.p2p {
            if p2p.genesis_header != stored_genesis.encode() {
                return Err(NodeV1Error::InvalidConfig(
                    "p2p.genesis_header does not equal the stored genesis header".into(),
                ));
            }
        }
        if storage.recovery_required()? {
            return Err(NodeV1Error::RecoveryRequired);
        }
        let inner = Arc::new(NodeInner {
            clock,
            storage: Mutex::new(storage),
            mempool: Mutex::new(PoolMempool::new(config.mempool.clone())),
            p2p: Mutex::new(None),
            seen_txids: Mutex::new(VecDeque::new()),
            relayed_blocks: Mutex::new(VecDeque::new()),
            relay_tx: Mutex::new(None),
            sync_relay_calls: AtomicU64::new(0),
            async_relay_enqueues: AtomicU64::new(0),
            orphan_children: Mutex::new(HashMap::new()),
            chain_name: config.chain_name.clone(),
            admission_queue: Mutex::new(()),
            proof_gate: ProofGate::new(),
        });
        let (relay_tx, relay_rx) = std::sync::mpsc::sync_channel::<RelayJob>(64);
        *lock(&inner.relay_tx) = Some(relay_tx);
        let worker_inner = inner.clone();
        let relay_worker = std::thread::Builder::new()
            .name("gram-v1-relay".into())
            .spawn(move || {
                while let Ok(job) = relay_rx.recv() {
                    let raw = {
                        let storage = lock(&worker_inner.storage);
                        storage.load_full_block(&job.block_id).ok().and_then(|body| body.encode().ok())
                    };
                    let Some(raw) = raw else { continue; };
                    if raw.len() < 316 { continue; }
                    let mut nonce_bytes = [0u8; 8];
                    nonce_bytes.copy_from_slice(&raw[180..188]);
                    let nonce = u64::from_le_bytes(nonce_bytes);
                    let handle = lock(&worker_inner.p2p);
                    if let Some(handle) = handle.as_ref() {
                        let _ = handle.relay_compact_block_excluding(&raw, nonce, job.exclude_peer);
                    }
                }
            })
            .ok();
        Ok(Self {
            backend: Arc::new(NodeV1Backend { inner }),
            config,
            rpc_handle: None,
            stratum_handle: None,
            relay_worker,
            started: false,
        })
    }

    /// Start P2P (if configured), then the HTTP JSON-RPC server, then optional
    /// Stratum. The method is idempotent only in the sense that a second call
    /// returns `AlreadyStarted`; a failed start rolls back everything started
    /// by that call.
    pub fn start(&mut self) -> Result<(), NodeV1Error> {
        if self.started {
            return Err(NodeV1Error::AlreadyStarted);
        }
        if let Some(p2p_config) = self.config.p2p.clone() {
            let net_clock: Arc<dyn gram_net::Clock> = Arc::new(NetClockBridge {
                inner: self.backend.inner.clock.clone(),
            });
            let host: Arc<dyn NetHost> = self.backend.clone();
            let handle = match P2pNode::start(p2p_config, net_clock, host) {
                Ok(handle) => handle,
                Err(error) => return Err(NodeV1Error::Net(error)),
            };
            // P2pNode::start already hydrates from canonical_headers(); call the
            // public API explicitly so startup remains correct even if the
            // automatic hook changes. It is idempotent for known headers.
            if let Err(error) = handle.hydrate_from_host() {
                return Err(NodeV1Error::Net(error));
            }
            *lock(&self.backend.inner.p2p) = Some(handle);
        }
        let rpc_backend: Arc<dyn RpcBackend> = self.backend.clone();
        let rpc_server = match RpcServer::bind(self.config.rpc.clone(), rpc_backend) {
            Ok(server) => server,
            Err(error) => {
                self.backend.inner.stop_p2p();
                return Err(NodeV1Error::RpcServer(error));
            }
        };
        let rpc_handle = match rpc_server.run() {
            Ok(handle) => handle,
            Err(error) => {
                self.backend.inner.stop_p2p();
                return Err(NodeV1Error::RpcServer(error));
            }
        };
        self.rpc_handle = Some(rpc_handle);
        if let Some(stratum_config) = self.config.stratum.clone() {
            let backend: Arc<dyn RpcBackend> = self.backend.clone();
            let stratum_server = match StratumServer::bind(
                stratum_config,
                backend,
                self.backend.inner.clock.clone(),
            ) {
                Ok(server) => server,
                Err(error) => {
                    if let Some(handle) = self.rpc_handle.take() {
                        let _ = handle.shutdown();
                    }
                    self.backend.inner.stop_p2p();
                    return Err(NodeV1Error::StratumServer(error));
                }
            };
            let stratum_handle = match stratum_server.run() {
                Ok(handle) => handle,
                Err(error) => {
                    if let Some(handle) = self.rpc_handle.take() {
                        let _ = handle.shutdown();
                    }
                    self.backend.inner.stop_p2p();
                    return Err(NodeV1Error::StratumServer(error));
                }
            };
            self.stratum_handle = Some(stratum_handle);
        }
        self.started = true;
        Ok(())
    }

    pub fn backend(&self) -> Arc<dyn RpcBackend> {
        self.backend.clone()
    }

    /// Test/operator diagnostic: `(synchronous relay_compact calls, relay jobs
    /// accepted by the bounded async worker)` since node creation or the last
    /// [`Self::reset_relay_path_counts`]. Cascade descendants must only ever
    /// increment the async counter.
    #[doc(hidden)]
    pub fn relay_path_counts(&self) -> (u64, u64) {
        (
            self.backend.inner.sync_relay_calls.load(Ordering::Relaxed),
            self.backend.inner.async_relay_enqueues.load(Ordering::Relaxed),
        )
    }

    /// Test/operator diagnostic: zero the relay path counters.
    #[doc(hidden)]
    pub fn reset_relay_path_counts(&self) {
        self.backend.inner.sync_relay_calls.store(0, Ordering::Relaxed);
        self.backend.inner.async_relay_enqueues.store(0, Ordering::Relaxed);
    }

    pub fn local_rpc_addr(&self) -> Option<SocketAddr> {
        self.rpc_handle.as_ref().map(RpcServerHandle::local_addr)
    }

    pub fn local_stratum_addr(&self) -> Option<SocketAddr> {
        self.stratum_handle
            .as_ref()
            .map(StratumServerHandle::local_addr)
    }

    pub fn local_p2p_addr(&self) -> Option<SocketAddr> {
        lock(&self.backend.inner.p2p)
            .as_ref()
            .and_then(P2pHandle::local_addr)
    }

    pub fn is_started(&self) -> bool {
        self.started
    }

    /// Signal all servers to stop accepting without blocking. A later
    /// `shutdown` joins every thread. The P2P handle is removed from the mutex
    /// before `stop()` is called (outside the lock), as gram-net requires.
    pub fn stop(&self) {
        if let Some(handle) = &self.rpc_handle {
            handle.stop();
        }
        if let Some(handle) = &self.stratum_handle {
            handle.stop();
        }
        self.backend.inner.stop_p2p();
    }

    fn stop_relay_worker(&mut self) {
        lock(&self.backend.inner.relay_tx).take();
        if let Some(handle) = self.relay_worker.take() {
            let _ = handle.join();
        }
    }

    /// Graceful shutdown: stop Stratum, RPC and P2P (joining threads), then
    /// apply the configured prune policy idempotently and return any error.
    pub fn shutdown(mut self) -> Result<(), NodeV1Error> {
        if let Some(handle) = self.stratum_handle.take() {
            let _ = handle.shutdown();
        }
        if let Some(handle) = self.rpc_handle.take() {
            let _ = handle.shutdown();
        }
        self.stop_relay_worker();
        self.backend.inner.stop_p2p();
        self.started = false;
        let result = {
            let mut storage = lock(&self.backend.inner.storage);
            storage.prune().map_err(NodeV1Error::Storage)
        };
        result.map(|_| ())
    }
}

impl Drop for NodeV1 {
    fn drop(&mut self) {
        if let Some(handle) = self.stratum_handle.take() {
            let _ = handle.shutdown();
        }
        if let Some(handle) = self.rpc_handle.take() {
            let _ = handle.shutdown();
        }
        self.stop_relay_worker();
        self.backend.inner.stop_p2p();
    }
}

/// Return the storage prune mapping expected by the RPC layer (used by tests).
pub fn net_prune_mode(mode: PruneMode) -> gram_net::PruneMode {
    net_prune(mode)
}

/// Convenience for tests/tools: a 64-byte id from lowercase/uppercase hex.
pub fn decode_hash_hex(text: &str) -> Result<[u8; 64], String> {
    if text.len() != 128 {
        return Err("expected 128 hexadecimal characters".into());
    }
    let mut out = [0u8; 64];
    for (index, chunk) in text.as_bytes().chunks_exact(2).enumerate() {
        let high = hex_nibble(chunk[0]).ok_or_else(|| "invalid hex".to_string())?;
        let low = hex_nibble(chunk[1]).ok_or_else(|| "invalid hex".to_string())?;
        out[index] = (high << 4) | low;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// `TxKind` is referenced in documentation/tests of the RPC codec; keep the
/// import purposeful without changing consensus behaviour.
#[allow(dead_code)]
fn _txkind_marker(kind: Option<TxKind>) -> bool {
    kind.is_some()
}

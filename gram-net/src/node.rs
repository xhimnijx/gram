//! Blocking, pure-`std` P2P node runtime with a real loopback-testable API.
//!
//! Each established peer has one reader and one writer thread; the encrypted
//! session is split into independent directional halves with separate counters.
//! Queues are bounded per peer, headers are validated by the crate's real
//! `HeaderChain` before bodies are requested, and body acceptance/proof/state
//! validation is delegated to [`NetHost::accept_block`].
//!
//! The node owns an in-memory best-header chain starting at the configured
//! genesis and a Dandelion++ routing state. The host remains authoritative for
//! the validated active tip (`locator`/`active_tip`), persisted headers/blocks,
//! mempool/orphan/cache and full strict block transition. During IBD the node
//! requests bodies only along the validated best-work path and advertises only
//! `NetHost::locator` (the host's validated active tip), never the header tip.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::block::{
    decode_block_v1, compact_block_for, txid_from_record, StrictBlockValidator, SipHash24ShortId,
};
use crate::compact::{CompactBlockManager, CompactDecision, TxLookup};
use crate::dandelion::{Dandelion, DandelionAction, DandelionConfig};
use crate::handshake::{
    initiator_handshake, responder_handshake, HandshakeConfig, HandshakeResult,
};
use crate::message::{
    encode_message, decode_message, GetHeaders, HeaderList, InvItem, Message, NotFoundKind,
};
use crate::peer::{
    AddrCache, Admission, Misbehavior, PeerBook, PeerDirection, PeerPolicy, PruneMode,
};
use crate::{
    Clock, Hash, HeaderBytes, NetError, PeerId, MAX_ADDR_PER_MESSAGE, MAX_BLOCK_BYTES,
    MAX_GETBLOCKTXN_INDICES, MAX_HEADERS_PER_MESSAGE, MAX_P2P_FRAME_BYTES,
};

pub const DEFAULT_MAX_PEERS: usize = 128;
pub const DEFAULT_MAX_OUTBOUND: usize = 11;
pub const DEFAULT_MAX_INBOUND: usize = 117;
pub const DEFAULT_MAX_QUEUED_PER_PEER: usize = 16;
pub const DEFAULT_MAX_INFLIGHT_PER_PEER: usize = 16;
pub const DEFAULT_MAX_INFLIGHT_BLOCKS: usize = 16;
pub const MAX_INFLIGHT_TXS_GLOBAL: usize = 256;
pub const MAX_INFLIGHT_TXS_PER_PEER: usize = 32;
pub const MAX_GETTX_PER_INV: usize = 32;
/// Service bit a peer may advertise when it retains/serves old full blocks.
pub const SERVICE_ARCHIVE: u16 = 0x0008;

const MAX_HALF_OPEN: usize = 128;
const READ_POLL_MS: u64 = 100;
const INBOUND_READ_TIMEOUT_MS: u64 = 100;
const MAX_UNAVAILABLE_PER_PEER: usize = 256;
const INFLIGHT_REAP_MS: u64 = 30_000;
const TICK_MS: u64 = 300;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    pub peer_id: PeerId,
    pub addr: SocketAddr,
    pub direction: PeerDirection,
    pub services: u16,
    pub connected_ms: u64,
    pub score: i64,
}

/// Result of strict host acceptance of a full/reassembled block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockAcceptance {
    Accepted,
    Queued,
    AlreadyKnown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetEvent {
    PeerConnected(PeerInfo),
    PeerDisconnected { peer_id: PeerId },
    HeadersAccepted { peer: PeerId, count: usize },
    BlockAccepted {
        peer: PeerId,
        block_id: Hash,
        acceptance: BlockAcceptance,
    },
    CompactBlockReassembled { peer: PeerId, block_id: Hash, acceptance: BlockAcceptance },
    TransactionAccepted { peer: PeerId, txid: Hash },
}

/// Result of local Dandelion routing for a submitted transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmitAction {
    Stem { peer: PeerId },
    Fluff { peers: usize },
    AlreadySeen,
}

/// Host integration point implemented by gram-node over storage/mempool.
///
/// `accept_block` MUST run the node's `ValidationMode::Strict` transition
/// (including STARK verification, transaction/state/coinbase rules) before
/// returning Ok. Compact reassembly invokes this same method through an
/// internal strict-validator adapter, so a reassembled block is never accepted
/// twice. `accept_header` is called only after gram-net has validated the
/// header's parent, timestamps, ASERT target and PoW.
pub trait NetHost: Send + Sync + 'static {
    fn accept_header(&self, id: &Hash, header: &HeaderBytes) -> Result<(), String>;
    fn accept_block(&self, block: &[u8]) -> Result<BlockAcceptance, String>;
    /// Canonical full block by ID. Return None when pruned or unavailable.
    fn block_by_id(&self, id: &Hash) -> Option<Vec<u8>>;
    /// Mempool accepted + orphan + cache known txids (bounded by host).
    fn known_txids(&self) -> Vec<Hash>;
    /// Canonical regular transaction record bytes (without outer length).
    fn transaction_by_id(&self, txid: &Hash) -> Option<Vec<u8>>;
    /// Admit/validate a transaction record into mempool/orphan/cache.
    fn accept_transaction(&self, txid: &Hash, transaction: &[u8]) -> Result<(), String>;
    /// Validated active-tip locator; never return an unvalidated header chain.
    fn locator(&self) -> Vec<Hash> {
        Vec::new()
    }
    /// All validated canonical header bytes in height order (genesis optional).
    /// Returning them lets P2pNode startup hydrate its HeaderChain without
    /// re-mining local PoW. Default is empty; P2pNode then falls back to
    /// walking active_tip via `header_by_id` / `block_by_id`.
    fn canonical_headers(&self) -> Vec<HeaderBytes> {
        Vec::new()
    }
    /// Bounded contiguous canonical header bytes following the first locator
    /// entry that is present on the persisted canonical chain. Implementations
    /// must read at most `limit` headers directly from storage (never load the
    /// entire chain into RAM) and return an empty vector when no locator entry
    /// matches. The default is empty so existing mock hosts keep compiling.
    fn canonical_headers_after_locator(&self, _locator: &[Hash], _limit: usize) -> Vec<HeaderBytes> {
        Vec::new()
    }
    /// Header lookup for hydration/walk-back. Default None.
    fn header_by_id(&self, _id: &Hash) -> Option<HeaderBytes> {
        None
    }
    /// Validated active tip block ID (None before genesis connection).
    fn active_tip(&self) -> Option<Hash> {
        None
    }
    fn on_event(&self, _event: &NetEvent) {}
}

/// Configuration for [`P2pNode::start`]. Defaults are the hard V1-5 limits.
#[derive(Clone, Debug)]
pub struct P2pConfig {
    pub network: Hash,
    pub genesis_header: HeaderBytes,
    pub service_bits: u16,
    pub listen: Option<SocketAddr>,
    pub seeds: Vec<SocketAddr>,
    pub timeout_ms: u32,
    pub peer_id: Option<[u8; 32]>,
    pub expected_peer_id: Option<[u8; 32]>,
    pub prune: PruneMode,
    pub max_peers: usize,
    pub max_outbound: usize,
    pub max_inbound: usize,
    pub max_queued_per_peer: usize,
    pub max_inflight_per_peer: usize,
    pub max_inflight_blocks: usize,
}

impl P2pConfig {
    pub fn new(network: Hash, genesis_header: HeaderBytes) -> Self {
        Self {
            network,
            genesis_header,
            service_bits: crate::handshake::DEFAULT_SERVICE_BITS,
            listen: None,
            seeds: Vec::new(),
            timeout_ms: crate::DEFAULT_HANDSHAKE_TIMEOUT_MS,
            peer_id: None,
            expected_peer_id: None,
            prune: PruneMode::Archive,
            max_peers: DEFAULT_MAX_PEERS,
            max_outbound: DEFAULT_MAX_OUTBOUND,
            max_inbound: DEFAULT_MAX_INBOUND,
            max_queued_per_peer: DEFAULT_MAX_QUEUED_PER_PEER,
            max_inflight_per_peer: DEFAULT_MAX_INFLIGHT_PER_PEER,
            max_inflight_blocks: DEFAULT_MAX_INFLIGHT_BLOCKS,
        }
    }

    pub fn validate(&self) -> Result<(), NetError> {
        let handshake = self.handshake_config();
        handshake.validate()?;
        if self.max_peers == 0
            || self.max_peers > DEFAULT_MAX_PEERS
            || self.max_outbound > DEFAULT_MAX_OUTBOUND
            || self.max_inbound > DEFAULT_MAX_INBOUND
            || self.max_outbound == 0
            || self.max_inbound == 0
            || self.max_queued_per_peer == 0
            || self.max_queued_per_peer > 64
            || self.max_inflight_per_peer == 0
            || self.max_inflight_per_peer > DEFAULT_MAX_INFLIGHT_PER_PEER
            || self.max_inflight_blocks == 0
            || self.max_inflight_blocks > DEFAULT_MAX_INFLIGHT_BLOCKS
        {
            return Err(NetError::Unsupported(
                "P2pConfig limits outside hard bounds".into(),
            ));
        }
        Ok(())
    }

    fn handshake_config(&self) -> HandshakeConfig {
        let mut service_bits = self.service_bits;
        if self.prune == PruneMode::Archive {
            service_bits |= SERVICE_ARCHIVE;
        } else {
            service_bits &= !SERVICE_ARCHIVE;
        }
        HandshakeConfig {
            network: self.network,
            service_bits,
            timeout_ms: self.timeout_ms,
            peer_id: self.peer_id,
            expected_peer_id: self.expected_peer_id,
        }
    }
}

struct PeerHandle {
    info: PeerInfo,
    tx: SyncSender<Message>,
    stream: TcpStream,
}

struct InflightBlock {
    peer: PeerId,
    sent_ms: u64,
}

#[derive(Default)]
struct UnavailableBlocks {
    per_peer: HashMap<PeerId, VecDeque<Hash>>,
}

impl UnavailableBlocks {
    fn mark(&mut self, peer: PeerId, id: Hash) {
        let queue = self.per_peer.entry(peer).or_default();
        if let Some(position) = queue.iter().position(|item| *item == id) {
            queue.remove(position);
        }
        queue.push_back(id);
        const CAP: usize = MAX_UNAVAILABLE_PER_PEER;
        while queue.len() > CAP {
            queue.pop_front();
        }
    }

    fn contains(&self, peer: PeerId, id: &Hash) -> bool {
        self.per_peer
            .get(&peer)
            .is_some_and(|queue| queue.contains(id))
    }

    fn remove_id(&mut self, peer: PeerId, id: &Hash) {
        if let Some(queue) = self.per_peer.get_mut(&peer) {
            queue.retain(|item| item != id);
        }
    }

    fn remove_peer(&mut self, peer: PeerId) {
        self.per_peer.remove(&peer);
    }
}

struct Shared {
    cfg: P2pConfig,
    clock: Arc<dyn Clock>,
    host: Arc<dyn NetHost>,
    stop: AtomicBool,
    next_peer_id: AtomicU64,
    half_open: AtomicUsize,
    peers: Mutex<HashMap<PeerId, PeerHandle>>,
    book: Mutex<PeerBook>,
    policy: Mutex<PeerPolicy>,
    addrs: Mutex<AddrCache>,
    chain: Mutex<crate::chain::HeaderChain>,
    dandelion: Mutex<Dandelion>,
    compact: Mutex<CompactBlockManager>,
    inflight_blocks: Mutex<HashMap<Hash, InflightBlock>>,
    inflight_txs: Mutex<HashMap<Hash, InflightBlock>>,
    unavailable: Mutex<UnavailableBlocks>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    local_addr: Option<SocketAddr>,
}

impl Shared {
    fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    fn has_peer(&self, peer_id: PeerId) -> bool {
        self.peers
            .lock()
            .map(|peers| peers.contains_key(&peer_id))
            .unwrap_or(false)
    }

    fn peer_addr(&self, peer_id: PeerId) -> Option<SocketAddr> {
        self.peers
            .lock()
            .ok()
            .and_then(|peers| peers.get(&peer_id).map(|peer| peer.info.addr))
    }

    fn update_dandelion_outbound(&self) {
        let outbound: Vec<PeerId> = self
            .peers
            .lock()
            .map(|peers| {
                peers
                    .values()
                    .filter(|peer| peer.info.direction == PeerDirection::Outbound)
                    .map(|peer| peer.info.peer_id)
                    .collect()
            })
            .unwrap_or_default();
        if let Ok(mut dandelion) = self.dandelion.lock() {
            dandelion.set_outbound_peers(outbound, self.now_ms());
        }
    }
}

/// A started node. Dropping the handle stops its accept/peer threads.
pub struct P2pHandle {
    shared: Arc<Shared>,
    stopped: AtomicBool,
}

impl P2pHandle {
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.shared.local_addr
    }

    pub fn peers(&self) -> Vec<PeerInfo> {
        self.shared
            .peers
            .lock()
            .map(|peers| peers.values().map(|peer| peer.info.clone()).collect())
            .unwrap_or_default()
    }

    /// Connect one explicitly configured endpoint. All connection attempts
    /// (including seed/Addr-driven ones) go through the same admission limits.
    pub fn connect(&self, addr: SocketAddr) -> Result<(), NetError> {
        start_outbound(self.shared.clone(), addr)
    }

    /// Ingest a header that this node has already validated locally (for
    /// example after connecting a block submitted over RPC). Already-known is
    /// Ok. The header is not re-mined; continuity/ASERT/MTP are still checked.
    pub fn note_local_header(&self, header: &gram_pow::Header) -> Result<(), NetError> {
        self.note_local_header_bytes(&header.encode())
    }

    pub fn note_local_header_bytes(&self, header: &HeaderBytes) -> Result<(), NetError> {
        ingest_trusted_header_bytes(&self.shared, header)?;
        maybe_request_blocks(&self.shared, None);
        Ok(())
    }

    /// Re-run startup-style canonical header hydration from the host. Returns
    /// the number of newly inserted headers.
    pub fn hydrate_from_host(&self) -> Result<usize, NetError> {
        let inserted = hydrate_chain_from_host(&self.shared)?;
        maybe_request_blocks(&self.shared, None);
        Ok(inserted)
    }

    pub fn header_by_id(&self, id: &Hash) -> Option<HeaderBytes> {
        self.shared
            .chain
            .lock()
            .ok()
            .and_then(|chain| chain.header_bytes(id))
    }

    pub fn best_header_tip(&self) -> Option<(Hash, u64)> {
        let chain = self.shared.chain.lock().ok()?;
        Some((chain.best_tip().0, chain.best_height()))
    }

    /// Send a validated-locator GetHeaders request to one peer or to every
    /// connected peer. Returns how many messages were queued.
    pub fn request_headers(&self, peer_id: Option<PeerId>) -> Result<usize, NetError> {
        request_headers_from(&self.shared, peer_id)
    }

    /// Manually run one Dandelion++ embargo/overflow poll and inflight reap.
    /// A background tick also does this every `TICK_MS` while running.
    pub fn poll_dandelion(&self) -> Vec<DandelionAction> {
        poll_dandelion_once(&self.shared)
    }

    pub fn request_block(&self, block_id: Hash) -> Result<(), NetError> {
        let peer = {
            let peers = self.shared.peers.lock().unwrap();
            peers
                .values()
                .find(|peer| peer.info.direction == PeerDirection::Outbound)
                .or_else(|| peers.values().next())
                .map(|peer| peer.info.peer_id)
        }
        .ok_or_else(|| NetError::Unsupported("no connected peer".into()))?;
        {
            let mut inflight = self.shared.inflight_blocks.lock().unwrap();
            if inflight.len() >= self.shared.cfg.max_inflight_blocks {
                return Err(NetError::Unsupported("block inflight limit".into()));
            }
            inflight.insert(
                block_id,
                InflightBlock {
                    peer,
                    sent_ms: self.shared.now_ms(),
                },
            );
        }
        if send_message(&self.shared, peer, Message::GetBlock { block_id }) {
            Ok(())
        } else {
            Err(NetError::Unsupported("peer disconnected".into()))
        }
    }

    /// Submit a locally accepted transaction through Dandelion++. The host
    /// first validates/admits it; a stem action sends the full record to one
    /// stem peer, while fluff announces an `inv` to all connected peers.
    pub fn submit_transaction(&self, txid: Hash, transaction: Vec<u8>) -> Result<SubmitAction, NetError> {
        if txid_from_record(&transaction).map_err(|e| NetError::InvalidBlock(e.to_string()))? != txid {
            return Err(NetError::InvalidBlock(
                "transaction record txid does not match supplied txid".into(),
            ));
        }
        self.shared
            .host
            .accept_transaction(&txid, &transaction)
            .map_err(NetError::Host)?;
        let now = self.shared.now_ms();
        let action = self
            .shared
            .dandelion
            .lock()
            .map_err(|_| NetError::Unsupported("dandelion lock poisoned".into()))?
            .on_local_transaction(txid, now);
        match action {
            DandelionAction::Stem { peer, txid } => {
                if send_message(
                    &self.shared,
                    peer,
                    Message::StemTx {
                        txid,
                        transaction,
                    },
                ) {
                    Ok(SubmitAction::Stem { peer })
                } else {
                    if let Ok(mut dandelion) = self.shared.dandelion.lock() {
                        dandelion.mark_fluffed(txid);
                    }
                    let count = broadcast_inv(&self.shared, txid, None);
                    Ok(SubmitAction::Fluff { peers: count })
                }
            }
            DandelionAction::Fluff { txid, .. } => {
                if let Ok(mut dandelion) = self.shared.dandelion.lock() {
                    dandelion.mark_fluffed(txid);
                }
                let count = broadcast_inv(&self.shared, txid, None);
                Ok(SubmitAction::Fluff { peers: count })
            }
            DandelionAction::Ignore { .. } => Ok(SubmitAction::AlreadySeen),
        }
    }

    /// Relay one already-validated block as a compact announcement to every
    /// current peer. Returns the number of peers to which it was queued.
    pub fn relay_compact_block(&self, block: &[u8], nonce: u64) -> Result<usize, NetError> {
        self.relay_compact_block_excluding(block, nonce, None)
    }

    /// Compact-relay to all current peers except `exclude` (the peer that just
    /// delivered this block). Used for multi-hop propagation without echo.
    pub fn relay_compact_block_excluding(
        &self,
        block: &[u8],
        nonce: u64,
        exclude: Option<PeerId>,
    ) -> Result<usize, NetError> {
        let compact = compact_block_for(block, nonce)?;
        if let Ok(parts) = decode_block_v1(block) {
            let _ = ingest_trusted_header_bytes(&self.shared, &parts.header);
        }
        let peers: Vec<(PeerId, SyncSender<Message>)> = self
            .shared
            .peers
            .lock()
            .unwrap()
            .values()
            .map(|peer| (peer.info.peer_id, peer.tx.clone()))
            .collect();
        let mut sent = 0;
        for (peer_id, tx) in peers {
            if Some(peer_id) == exclude {
                continue;
            }
            if tx.try_send(Message::CompactBlock(compact.clone())).is_ok() {
                sent += 1;
            } else {
                remove_peer(&self.shared, peer_id);
            }
        }
        Ok(sent)
    }

    pub fn stop(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        self.shared.stop.store(true, Ordering::SeqCst);
        let ids: Vec<PeerId> = self
            .shared
            .peers
            .lock()
            .map(|peers| peers.keys().copied().collect())
            .unwrap_or_default();
        for id in ids {
            remove_peer(&self.shared, id);
        }
        let threads = {
            let mut guard = self.shared.threads.lock().unwrap();
            std::mem::take(&mut *guard)
        };
        for handle in threads {
            let _ = handle.join();
        }
    }
}

impl Drop for P2pHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct P2pNode;

impl P2pNode {
    /// Start a node. If `config.listen` is Some, bind the listener and start
    /// the accept loop; each seed is dialed through the same bounded admission
    /// path as [`P2pHandle::connect`].
    pub fn start(
        config: P2pConfig,
        clock: Arc<dyn Clock>,
        host: Arc<dyn NetHost>,
    ) -> Result<P2pHandle, NetError> {
        Self::start_inner(config, clock, host, true)
    }

    #[cfg(test)]
    fn start_for_test(
        config: P2pConfig,
        clock: Arc<dyn Clock>,
        host: Arc<dyn NetHost>,
    ) -> Result<P2pHandle, NetError> {
        Self::start_inner(config, clock, host, false)
    }

    fn start_inner(
        config: P2pConfig,
        clock: Arc<dyn Clock>,
        host: Arc<dyn NetHost>,
        _require_pow: bool,
    ) -> Result<P2pHandle, NetError> {
        config.validate()?;
        let _ = _require_pow;
        // The genesis is local configuration/storage, not peer data. The host
        // has already validated it; P2pNode only trusts the exact configured
        // bytes for the starting header and validates every subsequent header
        // (including Argon2d PoW) through HeaderChain::insert_headers.
        let chain = crate::chain::HeaderChain::from_trusted_genesis(
            config.network,
            &config.genesis_header,
        )?;
        let dandelion = Dandelion::with_os_random(DandelionConfig::default())?;
        let listener = match config.listen {
            Some(addr) => {
                let listener = TcpListener::bind(addr).map_err(NetError::from)?;
                listener.set_nonblocking(true)?;
                Some(listener)
            }
            None => None,
        };
        let local_addr = listener.as_ref().and_then(|listener| listener.local_addr().ok());
        let shared = Arc::new(Shared {
            book: Mutex::new(PeerBook::new(
                config.max_peers,
                config.max_outbound,
                config.max_inbound,
            )),
            policy: Mutex::new(PeerPolicy::new()),
            addrs: Mutex::new(AddrCache::new(crate::peer::MAX_ADDR_CACHE)),
            chain: Mutex::new(chain),
            dandelion: Mutex::new(dandelion),
            compact: Mutex::new(CompactBlockManager::new()),
            inflight_blocks: Mutex::new(HashMap::new()),
            inflight_txs: Mutex::new(HashMap::new()),
            unavailable: Mutex::new(UnavailableBlocks::default()),
            peers: Mutex::new(HashMap::new()),
            stop: AtomicBool::new(false),
            next_peer_id: AtomicU64::new(1),
            half_open: AtomicUsize::new(0),
            threads: Mutex::new(Vec::new()),
            local_addr,
            clock,
            host,
            cfg: config.clone(),
        });
        hydrate_chain_from_host(&shared)?;
        if let Some(listener) = listener {
            let accept_shared = shared.clone();
            let handle = thread::Builder::new()
                .name("gram-net-accept".into())
                .spawn(move || accept_loop(accept_shared, listener))
                .map_err(NetError::from)?;
            shared.threads.lock().unwrap().push(handle);
        }
        {
            let tick_shared = shared.clone();
            let handle = thread::Builder::new()
                .name("gram-net-tick".into())
                .spawn(move || tick_loop(tick_shared))
                .map_err(NetError::from)?;
            shared.threads.lock().unwrap().push(handle);
        }
        for seed in &config.seeds {
            let _ = start_outbound(shared.clone(), *seed);
        }
        Ok(P2pHandle {
            shared,
            stopped: AtomicBool::new(false),
        })
    }
}

fn accept_loop(shared: Arc<Shared>, listener: TcpListener) {
    loop {
        if shared.stop.load(Ordering::SeqCst) {
            break;
        }
        match listener.accept() {
            Ok((stream, addr)) => {
                if shared.half_open.fetch_add(1, Ordering::SeqCst) >= MAX_HALF_OPEN {
                    shared.half_open.fetch_sub(1, Ordering::SeqCst);
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                let thread_shared = shared.clone();
                let _ = thread::Builder::new()
                    .name("gram-net-inbound".into())
                    .spawn(move || {
                        let _ = handle_inbound(thread_shared.clone(), stream, addr);
                        thread_shared.half_open.fetch_sub(1, Ordering::SeqCst);
                    });
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                if shared.stop.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn set_handshake_timeouts(stream: &TcpStream, timeout_ms: u32) -> Result<(), NetError> {
    let timeout = Duration::from_millis(u64::from(timeout_ms));
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    Ok(())
}

fn handle_inbound(shared: Arc<Shared>, mut stream: TcpStream, addr: SocketAddr) -> Result<(), NetError> {
    if shared.stop.load(Ordering::SeqCst) {
        return Err(NetError::Shutdown);
    }
    if shared
        .policy
        .lock()
        .map(|policy| policy.is_banned(addr.ip(), shared.now_ms()))
        .unwrap_or(false)
    {
        return Err(NetError::Banned);
    }
    // An accepted socket may inherit O_NONBLOCK from the nonblocking listener
    // on Windows/macOS. The handshake and per-peer reader rely on blocking
    // sockets with explicit read/write timeouts.
    stream.set_nonblocking(false)?;
    set_handshake_timeouts(&stream, shared.cfg.timeout_ms)?;
    let handshake = responder_handshake(&mut stream, &shared.cfg.handshake_config())?;
    register_connection(shared, stream, addr, PeerDirection::Inbound, handshake, None).map(|_| ())
}

fn start_outbound(shared: Arc<Shared>, addr: SocketAddr) -> Result<(), NetError> {
    if shared.stop.load(Ordering::SeqCst) {
        return Err(NetError::Shutdown);
    }
    let now = shared.now_ms();
    if shared
        .policy
        .lock()
        .map(|policy| policy.is_banned(addr.ip(), now))
        .unwrap_or(false)
    {
        return Err(NetError::Banned);
    }
    if shared
        .peers
        .lock()
        .map(|peers| peers.values().any(|peer| peer.info.addr == addr))
        .unwrap_or(false)
    {
        return Err(NetError::Unsupported("endpoint already connected".into()));
    }
    let peer_id = reserve_outbound(&shared, addr)?;
    let thread_shared = shared.clone();
    let result = thread::Builder::new()
        .name("gram-net-outbound".into())
        .spawn(move || dial_outbound(thread_shared.clone(), addr, peer_id));
    if result.is_err() {
        release_reserved(&shared, peer_id);
        return Err(NetError::Unsupported("failed to spawn outbound thread".into()));
    }
    Ok(())
}

fn reserve_outbound(shared: &Arc<Shared>, addr: SocketAddr) -> Result<PeerId, NetError> {
    let peer_id = shared.next_peer_id.fetch_add(1, Ordering::SeqCst);
    let now = shared.now_ms();
    let mut book = shared
        .book
        .lock()
        .map_err(|_| NetError::Unsupported("peer book lock poisoned".into()))?;
    match book.try_admit(peer_id, addr, PeerDirection::Outbound, 0, now) {
        Admission::Accepted => Ok(peer_id),
        Admission::Evict(_) | Admission::Reject(_) => Err(NetError::TooManyPeers),
    }
}

fn release_reserved(shared: &Arc<Shared>, peer_id: PeerId) {
    if let Ok(mut book) = shared.book.lock() {
        book.remove(peer_id);
    }
}

fn dial_outbound(shared: Arc<Shared>, addr: SocketAddr, peer_id: PeerId) {
    let timeout = Duration::from_millis(u64::from(shared.cfg.timeout_ms));
    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(stream) => stream,
        Err(_) => {
            release_reserved(&shared, peer_id);
            if let Ok(mut addrs) = shared.addrs.lock() {
                addrs.mark_failure(addr, shared.now_ms());
            }
            return;
        }
    };
    if set_handshake_timeouts(&stream, shared.cfg.timeout_ms).is_err() {
        release_reserved(&shared, peer_id);
        return;
    }
    let handshake = match initiator_handshake(&mut stream, &shared.cfg.handshake_config()) {
        Ok(handshake) => handshake,
        Err(_) => {
            release_reserved(&shared, peer_id);
            if let Ok(mut addrs) = shared.addrs.lock() {
                addrs.mark_failure(addr, shared.now_ms());
            }
            return;
        }
    };
    if register_connection(
        shared.clone(),
        stream,
        addr,
        PeerDirection::Outbound,
        handshake,
        Some(peer_id),
    )
    .is_err()
    {
        release_reserved(&shared, peer_id);
    }
}

fn register_connection(
    shared: Arc<Shared>,
    stream: TcpStream,
    addr: SocketAddr,
    direction: PeerDirection,
    handshake: HandshakeResult,
    reserved_id: Option<PeerId>,
) -> Result<PeerId, NetError> {
    if shared.stop.load(Ordering::SeqCst) {
        return Err(NetError::Shutdown);
    }
    stream.set_nonblocking(false)?;
    let now = shared.now_ms();
    if shared
        .policy
        .lock()
        .map(|policy| policy.is_banned(addr.ip(), now))
        .unwrap_or(false)
    {
        return Err(NetError::Banned);
    }
    let peer_id = match reserved_id {
        Some(id) => {
            let admitted = shared
                .book
                .lock()
                .map(|book| book.contains(id))
                .unwrap_or(false);
            if !admitted {
                return Err(NetError::TooManyPeers);
            }
            id
        }
        None => {
            let id = shared.next_peer_id.fetch_add(1, Ordering::SeqCst);
            let mut book = shared
                .book
                .lock()
                .map_err(|_| NetError::Unsupported("peer book lock poisoned".into()))?;
            loop {
                match book.try_admit(id, addr, direction, 0, now) {
                    Admission::Accepted => break,
                    Admission::Evict(victim) => {
                        drop(book);
                        remove_peer(&shared, victim);
                        book = shared.book.lock().unwrap();
                    }
                    Admission::Reject(_) => return Err(NetError::TooManyPeers),
                }
            }
            id
        }
    };
    let info = PeerInfo {
        peer_id,
        addr,
        direction,
        services: handshake.remote.service_bits,
        connected_ms: now,
        score: 0,
    };
    let mut writer_stream = stream;
    writer_stream.set_read_timeout(Some(Duration::from_millis(INBOUND_READ_TIMEOUT_MS)))?;
    writer_stream.set_write_timeout(Some(Duration::from_millis(
        u64::from(shared.cfg.timeout_ms).max(1_000),
    )))?;
    let mut reader_stream = writer_stream.try_clone()?;
    let shutdown_stream = writer_stream.try_clone()?;
    let (sender, receiver) = handshake.session.split();
    let (tx, rx) = sync_channel::<Message>(shared.cfg.max_queued_per_peer);
    {
        let mut peers = shared
            .peers
            .lock()
            .map_err(|_| NetError::Unsupported("peer map lock poisoned".into()))?;
        if peers.len() >= shared.cfg.max_peers {
            return Err(NetError::TooManyPeers);
        }
        peers.insert(
            peer_id,
            PeerHandle {
                info: info.clone(),
                tx,
                stream: shutdown_stream,
            },
        );
    }
    shared.update_dandelion_outbound();
    let _ = shared.host.on_event(&NetEvent::PeerConnected(info));

    let reader_shared = shared.clone();
    let _ = thread::Builder::new()
        .name("gram-net-reader".into())
        .spawn(move || {
            reader_loop(reader_shared.clone(), peer_id, &mut reader_stream, receiver);
            remove_peer(&reader_shared, peer_id);
        });
    let writer_shared = shared.clone();
    let _ = thread::Builder::new()
        .name("gram-net-writer".into())
        .spawn(move || {
            writer_loop(writer_shared.clone(), peer_id, &mut writer_stream, sender, rx);
            remove_peer(&writer_shared, peer_id);
        });

    // Request headers immediately from an outbound peer using the host's
    // validated active-tip locator (falling back to our validated header path).
    if direction == PeerDirection::Outbound {
        let locator = {
            let host_locator = shared.host.locator();
            if host_locator.is_empty() {
                shared.chain.lock().unwrap().locator()
            } else {
                host_locator
            }
        };
        if !locator.is_empty() {
            let _ = send_message(
                &shared,
                peer_id,
                Message::GetHeaders(GetHeaders {
                    locator,
                    stop_hash: [0u8; 64],
                    max_headers: crate::MAX_HEADERS_PER_MESSAGE as u16,
                }),
            );
        }
    }
    Ok(peer_id)
}

fn remove_peer(shared: &Arc<Shared>, peer_id: PeerId) {
    let removed = shared.peers.lock().ok().and_then(|mut peers| peers.remove(&peer_id));
    if let Some(handle) = removed {
        let _ = handle.stream.shutdown(Shutdown::Both);
        if let Ok(mut book) = shared.book.lock() {
            book.remove(peer_id);
        }
        if let Ok(mut inflight) = shared.inflight_blocks.lock() {
            inflight.retain(|_, entry| entry.peer != peer_id);
        }
        if let Ok(mut inflight) = shared.inflight_txs.lock() {
            inflight.retain(|_, entry| entry.peer != peer_id);
        }
        if let Ok(mut unavailable) = shared.unavailable.lock() {
            unavailable.remove_peer(peer_id);
        }
        shared.update_dandelion_outbound();
        let _ = shared.host.on_event(&NetEvent::PeerDisconnected { peer_id });
    }
}

fn send_message(shared: &Arc<Shared>, peer_id: PeerId, message: Message) -> bool {
    let sender = shared
        .peers
        .lock()
        .ok()
        .and_then(|peers| peers.get(&peer_id).map(|peer| peer.tx.clone()));
    let Some(sender) = sender else {
        return false;
    };
    if sender.try_send(message).is_ok() {
        true
    } else {
        remove_peer(shared, peer_id);
        false
    }
}

fn broadcast(shared: &Arc<Shared>, message: Message, exclude: Option<PeerId>) -> usize {
    let targets: Vec<(PeerId, SyncSender<Message>)> = shared
        .peers
        .lock()
        .unwrap()
        .values()
        .filter(|peer| Some(peer.info.peer_id) != exclude)
        .map(|peer| (peer.info.peer_id, peer.tx.clone()))
        .collect();
    let mut sent = 0;
    for (peer_id, tx) in targets {
        match tx.try_send(message.clone()) {
            Ok(()) => sent += 1,
            Err(_) => remove_peer(shared, peer_id),
        }
    }
    sent
}

fn broadcast_inv(shared: &Arc<Shared>, txid: Hash, exclude: Option<PeerId>) -> usize {
    broadcast(
        shared,
        Message::Inv {
            items: vec![InvItem::transaction(txid)],
        },
        exclude,
    )
}

fn tick_loop(shared: Arc<Shared>) {
    while !shared.stop.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(TICK_MS));
        if shared.stop.load(Ordering::SeqCst) {
            break;
        }
        let _ = poll_dandelion_once(&shared);
    }
}

fn poll_dandelion_once(shared: &Arc<Shared>) -> Vec<DandelionAction> {
    let now = shared.now_ms();
    let actions = shared
        .dandelion
        .lock()
        .map(|mut dandelion| dandelion.poll(now))
        .unwrap_or_default();
    for action in &actions {
        if let DandelionAction::Fluff { txid, .. } = action {
            let _ = broadcast_inv(shared, *txid, None);
        }
    }
    reap_inflight(shared, now);
    actions
}

fn reap_inflight(shared: &Arc<Shared>, now_ms: u64) {
    let mut removed_block = false;
    if let Ok(mut inflight) = shared.inflight_blocks.lock() {
        let before = inflight.len();
        inflight.retain(|_, entry| now_ms.saturating_sub(entry.sent_ms) <= INFLIGHT_REAP_MS);
        removed_block = inflight.len() != before;
    }
    if let Ok(mut inflight) = shared.inflight_txs.lock() {
        inflight.retain(|_, entry| now_ms.saturating_sub(entry.sent_ms) <= INFLIGHT_REAP_MS);
    }
    if removed_block {
        maybe_request_blocks(shared, None);
    }
}

fn header_locator(shared: &Arc<Shared>) -> Vec<Hash> {
    let host_locator = shared.host.locator();
    if !host_locator.is_empty() {
        return host_locator;
    }
    shared
        .chain
        .lock()
        .map(|chain| chain.locator())
        .unwrap_or_default()
}

fn request_headers_from(
    shared: &Arc<Shared>,
    peer_id: Option<PeerId>,
) -> Result<usize, NetError> {
    let locator = header_locator(shared);
    if locator.is_empty() {
        return Err(NetError::Unsupported("empty header locator".into()));
    }
    let targets: Vec<PeerId> = match peer_id {
        Some(id) => {
            if shared.has_peer(id) {
                vec![id]
            } else {
                return Err(NetError::Unsupported("peer is not connected".into()));
            }
        }
        None => shared
            .peers
            .lock()
            .map(|peers| peers.keys().copied().collect())
            .unwrap_or_default(),
    };
    if targets.is_empty() {
        return Err(NetError::Unsupported("no connected peer".into()));
    }
    let mut sent = 0usize;
    for target in targets {
        if send_message(
            shared,
            target,
            Message::GetHeaders(GetHeaders {
                locator: locator.clone(),
                stop_hash: [0u8; 64],
                max_headers: crate::MAX_HEADERS_PER_MESSAGE as u16,
            }),
        ) {
            sent += 1;
        }
    }
    Ok(sent)
}

/// Insert a locally validated (or host-accepted) header into the in-memory
/// header chain without re-mining its PoW. If the parent is missing, first
/// attempt canonical host hydration and retry.
fn ingest_trusted_header_bytes(
    shared: &Arc<Shared>,
    header: &HeaderBytes,
) -> Result<(), crate::chain::HeaderChainError> {
    use crate::chain::HeaderChainError;
    let parsed = gram_pow::Header::decode(header)
        .map_err(|error| HeaderChainError::Decode(error.to_string()))?;
    let id = parsed.block_id();
    if shared
        .chain
        .lock()
        .map(|chain| chain.contains(&id))
        .unwrap_or(false)
    {
        return Ok(());
    }
    {
        let mut chain = shared.chain.lock().unwrap();
        match chain.hydrate_trusted_headers(&[*header]) {
            Ok(_) | Err(HeaderChainError::DuplicateHeader(_)) => return Ok(()),
            Err(HeaderChainError::UnknownParent(_)) => {}
            Err(error) => return Err(error),
        }
    }
    if hydrate_chain_from_host(shared).is_err() {
        return Err(HeaderChainError::UnknownParent(parsed.parent_block_id));
    }
    let mut chain = shared.chain.lock().unwrap();
    match chain.hydrate_trusted_headers(&[*header]) {
        Ok(_) | Err(HeaderChainError::DuplicateHeader(_)) => Ok(()),
        Err(error) => Err(error),
    }
}

/// Hydrate the P2P HeaderChain from the host's validated canonical storage.
/// Prefer bounded streaming with `canonical_headers_after_locator`; fall back
/// to `canonical_headers`/active-tip walking for simpler hosts. Hydration never
/// re-mines PoW and is idempotent once the in-memory window is at the host tip.
fn hydrate_chain_from_host(shared: &Arc<Shared>) -> Result<usize, NetError> {
    let host = &shared.host;
    let (genesis_id, best_id, best_height, initial_locator) = {
        let chain = shared
            .chain
            .lock()
            .map_err(|_| NetError::Unsupported("header chain lock poisoned".into()))?;
        (
            chain.genesis_id(),
            chain.best_tip().0,
            chain.best_height(),
            chain.locator(),
        )
    };
    // P2pNode::start hydrates once and NodeV1::start calls hydrate_from_host
    // again. Once a large chain has filled the window, replaying the evicted
    // prefix would be a losing batch on a full store and fail with StoreFull.
    if host.active_tip() == Some(best_id) {
        return Ok(0);
    }

    // Stream from the in-memory best (or genesis for a fresh chain) through the
    // bounded host helper. This avoids materialising/walking an entire long
    // chain and lets a saturated window advance by ordinary canonical batches.
    let mut cursor = best_id;
    let mut streamed_batches = 0usize;
    let mut inserted_total = 0usize;
    loop {
        let batch = if streamed_batches == 0 {
            host.canonical_headers_after_locator(&initial_locator, MAX_HEADERS_PER_MESSAGE)
        } else {
            host.canonical_headers_after_locator(&[cursor], MAX_HEADERS_PER_MESSAGE)
        };
        if batch.is_empty() {
            break;
        }
        let last = batch.last().expect("non-empty canonical batch");
        let last_header = gram_pow::Header::decode(last)
            .map_err(|error| NetError::Host(format!("canonical header decode: {error}")))?;
        let last_id = last_header.block_id();
        if last_id == cursor {
            return Err(NetError::Host(
                "canonical header stream did not advance".into(),
            ));
        }
        {
            let mut chain = shared
                .chain
                .lock()
                .map_err(|_| NetError::Unsupported("header chain lock poisoned".into()))?;
            inserted_total += chain.hydrate_trusted_headers(&batch)?.len();
        }
        streamed_batches += 1;
        cursor = last_id;
    }
    if streamed_batches > 0 {
        return Ok(inserted_total);
    }

    // Compatibility fallback for hosts that only implement canonical_headers
    // (or active-tip walking). If that list's tip is already our best, do not
    // try to reinsert the intentionally evicted prefix.
    let mut headers = host.canonical_headers();
    if let Some(last) = headers.last() {
        if gram_pow::Header::decode(last)
            .map(|header| header.block_id() == best_id)
            .unwrap_or(false)
            && best_height > 0
        {
            return Ok(0);
        }
    }
    if headers.is_empty() {
        if let Some(mut id) = host.active_tip() {
            let mut reversed = Vec::new();
            let mut steps = 0usize;
            const MAX_WALK: usize = 500_000;
            while id != genesis_id && steps < MAX_WALK {
                let candidate = host.header_by_id(&id).or_else(|| {
                    host.block_by_id(&id)
                        .and_then(|block| decode_block_v1(&block).ok())
                        .map(|parts| parts.header)
                });
                let Some(bytes) = candidate else {
                    reversed.clear();
                    break;
                };
                let Ok(parsed) = gram_pow::Header::decode(&bytes) else {
                    reversed.clear();
                    break;
                };
                if parsed.block_id() != id {
                    reversed.clear();
                    break;
                }
                reversed.push(bytes);
                id = parsed.parent_block_id;
                steps += 1;
            }
            if id == genesis_id {
                reversed.reverse();
                headers = reversed;
            }
        }
    }
    if headers.is_empty() {
        return Ok(0);
    }
    let mut chain = shared
        .chain
        .lock()
        .map_err(|_| NetError::Unsupported("header chain lock poisoned".into()))?;
    let mut filtered = Vec::with_capacity(headers.len());
    for header in headers {
        let parsed = gram_pow::Header::decode(&header)
            .map_err(|error| NetError::Host(format!("canonical header decode: {error}")))?;
        if parsed.height == 0 {
            continue;
        }
        let id = parsed.block_id();
        if chain.contains(&id) {
            continue;
        }
        filtered.push(header);
    }
    if filtered.is_empty() {
        return Ok(0);
    }
    // A restarted node can have far more canonical headers than one P2P
    // `Headers` message may carry. Hydrate in bounded chunks instead of
    // passing the whole persisted chain to one `hydrate_trusted_headers` call
    // (which would fail BatchTooLarge above MAX_HEADERS_PER_MESSAGE).
    let mut inserted_total = 0usize;
    for chunk in filtered.chunks(MAX_HEADERS_PER_MESSAGE) {
        inserted_total += chain.hydrate_trusted_headers(chunk)?.len();
    }
    Ok(inserted_total)
}

/// Confirm via the host's persisted canonical index that `raw` is the direct
/// canonical child of its claimed parent. Used only when a full in-memory
/// window rejects an old canonical prefix that predates its eviction floor.
fn header_is_canonical_child(shared: &Arc<Shared>, raw: &HeaderBytes) -> bool {
    let Ok(first) = gram_pow::Header::decode(raw) else {
        return false;
    };
    let Some(next) = shared
        .host
        .canonical_headers_after_locator(&[first.parent_block_id], 1)
        .into_iter()
        .next()
    else {
        return false;
    };
    gram_pow::Header::decode(&next)
        .map(|header| header.block_id() == first.block_id())
        .unwrap_or(false)
}

fn penalize(shared: &Arc<Shared>, peer_id: PeerId, kind: Misbehavior) {
    let Some(addr) = shared.peer_addr(peer_id) else {
        return;
    };
    let now = shared.now_ms();
    let outcome = shared
        .policy
        .lock()
        .map(|mut policy| policy.misbehavior(addr.ip(), kind, now));
    if let Ok(outcome) = outcome {
        if let Ok(mut book) = shared.book.lock() {
            book.set_score(peer_id, outcome.score);
        }
        if let Ok(mut peers) = shared.peers.lock() {
            if let Some(peer) = peers.get_mut(&peer_id) {
                peer.info.score = outcome.score;
            }
        }
        if outcome.banned {
            remove_peer(shared, peer_id);
        }
    }
}

fn read_exact_active(
    shared: &Arc<Shared>,
    peer_id: PeerId,
    stream: &mut TcpStream,
    buffer: &mut [u8],
) -> Result<(), NetError> {
    let mut at = 0usize;
    while at < buffer.len() {
        if shared.stop.load(Ordering::SeqCst) || !shared.has_peer(peer_id) {
            return Err(NetError::SessionClosed);
        }
        match stream.read(&mut buffer[at..]) {
            Ok(0) => {
                return Err(NetError::Io {
                    kind: std::io::ErrorKind::UnexpectedEof,
                    message: "peer closed".into(),
                })
            }
            Ok(read) => at += read,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn read_encrypted_frame(
    shared: &Arc<Shared>,
    peer_id: PeerId,
    stream: &mut TcpStream,
) -> Result<Vec<u8>, NetError> {
    let mut prefix = [0u8; 4];
    read_exact_active(shared, peer_id, stream, &mut prefix)?;
    let declared = u32::from_le_bytes(prefix) as usize;
    if declared == 0 {
        return Err(NetError::EmptyFrame);
    }
    if declared > MAX_P2P_FRAME_BYTES + crate::FRAME_TAG_BYTES {
        return Err(NetError::DeclaredFrameTooLarge {
            declared,
            max: MAX_P2P_FRAME_BYTES + crate::FRAME_TAG_BYTES,
        });
    }
    let mut wire = Vec::with_capacity(4 + declared);
    wire.extend_from_slice(&prefix);
    wire.resize(4 + declared, 0);
    read_exact_active(shared, peer_id, stream, &mut wire[4..])?;
    Ok(wire)
}

fn reader_loop(
    shared: Arc<Shared>,
    peer_id: PeerId,
    stream: &mut TcpStream,
    mut receiver: crate::FrameReceiver,
) {
    loop {
        if shared.stop.load(Ordering::SeqCst) || !shared.has_peer(peer_id) {
            break;
        }
        let wire = match read_encrypted_frame(&shared, peer_id, stream) {
            Ok(wire) => wire,
            Err(_) => break,
        };
        let plaintext = match receiver.open(&wire) {
            Ok(plaintext) => plaintext,
            Err(_) => {
                penalize(&shared, peer_id, Misbehavior::MalformedMessage);
                break;
            }
        };
        let message = match decode_message(&plaintext) {
            Ok(message) => message,
            Err(NetError::UnknownMessage(_)) => {
                penalize(&shared, peer_id, Misbehavior::UnknownData);
                // Unknown well-formed data can be ignored (score 5) without
                // tearing down the connection; a malformed decode is different.
                continue;
            }
            Err(_) => {
                penalize(&shared, peer_id, Misbehavior::MalformedMessage);
                break;
            }
        };
        handle_message(&shared, peer_id, message);
    }
}

fn writer_loop(
    shared: Arc<Shared>,
    peer_id: PeerId,
    stream: &mut TcpStream,
    mut sender: crate::FrameSender,
    rx: std::sync::mpsc::Receiver<Message>,
) {
    loop {
        if shared.stop.load(Ordering::SeqCst) || !shared.has_peer(peer_id) {
            break;
        }
        let message = match rx.recv_timeout(Duration::from_millis(READ_POLL_MS)) {
            Ok(message) => message,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        let plaintext = match encode_message(&message) {
            Ok(plaintext) => plaintext,
            Err(_) => break,
        };
        let wire = match sender.seal(&plaintext) {
            Ok(wire) => wire,
            Err(_) => break,
        };
        if stream.write_all(&wire).is_err() || stream.flush().is_err() {
            break;
        }
    }
}

fn maybe_request_blocks(shared: &Arc<Shared>, preferred: Option<PeerId>) {
    let (path, best_height) = {
        let chain = shared.chain.lock().unwrap();
        (chain.active_path().to_vec(), chain.best_height())
    };
    if path.len() <= 1 {
        return;
    }
    let peers: Vec<PeerInfo> = shared
        .peers
        .lock()
        .map(|peers| peers.values().map(|peer| peer.info.clone()).collect())
        .unwrap_or_default();
    if peers.is_empty() {
        return;
    }
    let now = shared.now_ms();
    let unavailable = shared
        .unavailable
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut inflight = shared.inflight_blocks.lock().unwrap();
    let mut per_peer: HashMap<PeerId, usize> = HashMap::new();
    for entry in inflight.values() {
        *per_peer.entry(entry.peer).or_insert(0) += 1;
    }
    let mut to_request = Vec::new();
    // Always walk the best path forward from height 1, skipping only blocks
    // already inflight or addressable via the host (`block_by_id`). A stored
    // orphan higher on the path must not hide missing lower ancestors.
    for (height, id) in path.iter().enumerate().skip(1) {
        if to_request.len() >= 4
            || inflight.len() >= shared.cfg.max_inflight_blocks
        {
            break;
        }
        if inflight.contains_key(id) || shared.host.block_by_id(id).is_some() {
            continue;
        }
        let older_than_window =
            (best_height as usize).saturating_sub(height) > 2_000;
        let mut candidates: Vec<&PeerInfo> = peers
            .iter()
            .filter(|peer| !unavailable.contains(peer.peer_id, id))
            .filter(|peer| {
                per_peer.get(&peer.peer_id).copied().unwrap_or(0)
                    < shared.cfg.max_inflight_per_peer
            })
            .collect();
        candidates.sort_by_key(|peer| {
            let archive_rank = if older_than_window
                && (peer.services & SERVICE_ARCHIVE) == 0
            {
                1
            } else {
                0
            };
            let preferred_rank = if Some(peer.peer_id) == preferred { 0 } else { 1 };
            (archive_rank, preferred_rank, peer.peer_id)
        });
        let Some(peer) = candidates.first().map(|peer| peer.peer_id) else {
            continue;
        };
        inflight.insert(
            *id,
            InflightBlock {
                peer,
                sent_ms: now,
            },
        );
        *per_peer.entry(peer).or_insert(0) += 1;
        to_request.push((peer, *id));
    }
    drop(unavailable);
    drop(inflight);
    for (peer, block_id) in to_request {
        let _ = send_message(shared, peer, Message::GetBlock { block_id });
    }
}

fn handle_get_block(shared: &Arc<Shared>, peer_id: PeerId, block_id: Hash) {
    if !shared.cfg.prune.serves_full_blocks() {
        let _ = send_message(
            shared,
            peer_id,
            Message::NotFound {
                kind: NotFoundKind::Block,
                hash: block_id,
            },
        );
        return;
    }
    match shared.host.block_by_id(&block_id) {
        Some(block) if block.len() <= MAX_BLOCK_BYTES => {
            let _ = send_message(shared, peer_id, Message::Block { block });
        }
        _ => {
            let _ = send_message(
                shared,
                peer_id,
                Message::NotFound {
                    kind: NotFoundKind::Block,
                    hash: block_id,
                },
            );
        }
    }
}

struct HostLookup {
    host: Arc<dyn NetHost>,
}

impl TxLookup for HostLookup {
    fn known_txids(&self) -> Vec<Hash> {
        self.host.known_txids()
    }

    fn transaction_by_id(&self, txid: &Hash) -> Option<Vec<u8>> {
        self.host.transaction_by_id(txid)
    }
}

struct HostStrictValidator {
    host: Arc<dyn NetHost>,
}

impl StrictBlockValidator for HostStrictValidator {
    fn validate_strict(&self, block: &[u8]) -> Result<BlockAcceptance, String> {
        self.host.accept_block(block)
    }
}

fn accept_inbound_transaction(
    shared: &Arc<Shared>,
    peer_id: PeerId,
    txid: Hash,
    transaction: &[u8],
) -> bool {
    let actual = match txid_from_record(transaction) {
        Ok(actual) => actual,
        Err(_) => {
            penalize(shared, peer_id, Misbehavior::InvalidTransaction);
            return false;
        }
    };
    if actual != txid {
        penalize(shared, peer_id, Misbehavior::InvalidTransaction);
        return false;
    }
    if let Ok(mut inflight) = shared.inflight_txs.lock() {
        inflight.remove(&txid);
    }
    if let Ok(mut unavailable) = shared.unavailable.lock() {
        unavailable.remove_id(peer_id, &txid);
    }
    match shared.host.accept_transaction(&txid, transaction) {
        Ok(()) => {
            let _ = shared.host.on_event(&NetEvent::TransactionAccepted {
                peer: peer_id,
                txid,
            });
            true
        }
        Err(_) => {
            penalize(shared, peer_id, Misbehavior::InvalidTransaction);
            false
        }
    }
}

fn handle_compact_decision(
    shared: &Arc<Shared>,
    peer_id: PeerId,
    decision: CompactDecision,
) {
    match decision {
        CompactDecision::Reassembled { block_id, block, acceptance } => {
            if let Ok(mut inflight) = shared.inflight_blocks.lock() {
                inflight.remove(&block_id);
            }
            if let Ok(parts) = decode_block_v1(&block) {
                let _ = ingest_trusted_header_bytes(shared, &parts.header);
                if let Ok(mut unavailable) = shared.unavailable.lock() {
                    unavailable.remove_id(peer_id, &block_id);
                }
            }
            let _ = shared.host.on_event(&NetEvent::CompactBlockReassembled {
                peer: peer_id,
                block_id,
                acceptance,
            });
        }
        CompactDecision::NeedTransactions { block_id, indices } => {
            let _ = send_message(
                shared,
                peer_id,
                Message::GetBlockTxn { block_id, indices },
            );
        }
        CompactDecision::FallbackGetBlock { block_id, reason } => {
            if matches!(
                reason,
                crate::compact::CompactFallback::Malformed(_)
                    | crate::compact::CompactFallback::StrictValidationFailed(_)
            ) {
                penalize(shared, peer_id, Misbehavior::InvalidCompactBlock);
            }
            let _ = send_message(shared, peer_id, Message::GetBlock { block_id });
        }
        CompactDecision::Ignored { .. } => {}
    }
}

fn handle_message(shared: &Arc<Shared>, peer_id: PeerId, message: Message) {
    match message {
        Message::Ping { nonce } => {
            let _ = send_message(shared, peer_id, Message::Pong { nonce });
        }
        Message::Pong { .. } => {}
        Message::GetHeaders(request) => {
            let checked = {
                let chain = shared.chain.lock().unwrap();
                chain.headers_for_checked(&request.locator, &request.stop_hash, request.max_headers as usize)
            };
            let headers = match checked {
                crate::chain::HeadersForResult::Headers(headers) => headers,
                crate::chain::HeadersForResult::FallbackToHost => {
                    // The locator predates the in-memory window floor. Serve the
                    // contiguous canonical suffix from the host's persisted
                    // headers (bounded by the requested message size), never
                    // disconnected in-memory headers.
                    let mut headers = shared.host.canonical_headers_after_locator(
                        &request.locator,
                        request.max_headers as usize,
                    );
                    if request.stop_hash != [0u8; 64] {
                        if let Some(index) = headers.iter().position(|bytes| {
                            gram_pow::Header::decode(bytes)
                                .map(|header| header.block_id() == request.stop_hash)
                                .unwrap_or(false)
                        }) {
                            headers.truncate(index + 1);
                        }
                    }
                    headers
                }
            };
            if let Ok(list) = HeaderList::new(headers) {
                let _ = send_message(shared, peer_id, Message::Headers(list));
            }
        }
        Message::Headers(list) => {
            if list.headers.is_empty() {
                return;
            }
            let now = shared.now_ms();
            let result = {
                let mut chain = shared.chain.lock().unwrap();
                chain.insert_headers(&list.headers, now)
            };
            match result {
                Ok(validated) => {
                    let count = validated.len();
                    for header in &validated {
                        // Header persistence is a host concern; the PoW/ASERT/
                        // parent/timestamp checks have already passed.
                        let _ = shared.host.accept_header(&header.id, &header.header);
                    }
                    let _ = shared.host.on_event(&NetEvent::HeadersAccepted {
                        peer: peer_id,
                        count,
                    });
                    maybe_request_blocks(shared, Some(peer_id));
                }
                Err(crate::chain::HeaderChainError::DuplicateHeader(_)) => {}
                Err(crate::chain::HeaderChainError::StoreFull { .. }) => {
                    // A full in-memory window can reject an old canonical
                    // prefix that the peer is legitimately replaying below our
                    // window floor. The host's persisted canonical index can
                    // confirm that the batch starts with the canonical child of
                    // its claimed parent; that is not invalid-header behavior.
                    let already_canonical = list
                        .headers
                        .first()
                        .is_some_and(|raw| header_is_canonical_child(shared, raw));
                    if !already_canonical {
                        penalize(shared, peer_id, Misbehavior::InvalidHeader);
                    }
                }
                Err(_) => {
                    penalize(shared, peer_id, Misbehavior::InvalidHeader);
                }
            }
        }
        Message::GetBlock { block_id } => handle_get_block(shared, peer_id, block_id),
        Message::Block { block } => {
            let parts = match decode_block_v1(&block) {
                Ok(parts) => parts,
                Err(_) => {
                    penalize(shared, peer_id, Misbehavior::InvalidBlock);
                    return;
                }
            };
            let block_id = parts.block_id;
            let parent_known = match gram_pow::Header::decode(&parts.header) {
                Ok(header) => {
                    header.parent_block_id == [0u8; 64]
                        || shared
                            .chain
                            .lock()
                            .map(|chain| chain.contains(&header.parent_block_id))
                            .unwrap_or(false)
                }
                Err(_) => false,
            };
            if let Ok(mut inflight) = shared.inflight_blocks.lock() {
                inflight.remove(&block_id);
            }
            match shared.host.accept_block(&block) {
                Ok(acceptance) => {
                    let _ = ingest_trusted_header_bytes(shared, &parts.header);
                    if let Ok(mut unavailable) = shared.unavailable.lock() {
                        unavailable.remove_id(peer_id, &block_id);
                    }
                    let _ = shared.host.on_event(&NetEvent::BlockAccepted {
                        peer: peer_id,
                        block_id,
                        acceptance,
                    });
                    if !parent_known && matches!(acceptance, BlockAcceptance::Queued) {
                        let _ = request_headers_from(shared, Some(peer_id));
                    }
                    maybe_request_blocks(shared, Some(peer_id));
                }
                Err(_) => penalize(shared, peer_id, Misbehavior::InvalidBlock),
            }
        }
        Message::CompactBlock(compact) => {
            let lookup = HostLookup {
                host: shared.host.clone(),
            };
            let strict = HostStrictValidator {
                host: shared.host.clone(),
            };
            let decision = shared
                .compact
                .lock()
                .unwrap()
                .on_compact_block(compact, &lookup, &strict, &SipHash24ShortId);
            match decision {
                Ok(decision) => handle_compact_decision(shared, peer_id, decision),
                Err(_) => penalize(shared, peer_id, Misbehavior::InvalidCompactBlock),
            }
        }
        Message::GetBlockTxn { block_id, indices } => {
            if !shared.cfg.prune.serves_full_blocks() {
                let _ = send_message(
                    shared,
                    peer_id,
                    Message::NotFound {
                        kind: NotFoundKind::Block,
                        hash: block_id,
                    },
                );
                return;
            }
            let Some(block) = shared.host.block_by_id(&block_id) else {
                let _ = send_message(
                    shared,
                    peer_id,
                    Message::NotFound {
                        kind: NotFoundKind::Block,
                        hash: block_id,
                    },
                );
                return;
            };
            let parts = match decode_block_v1(&block) {
                Ok(parts) => parts,
                Err(_) => return,
            };
            if indices.is_empty() || indices.len() > MAX_GETBLOCKTXN_INDICES {
                return;
            }
            let mut transactions = Vec::with_capacity(indices.len());
            for index in indices {
                if index == 0 || index as usize > parts.transactions.len() {
                    return;
                }
                transactions.push(parts.transactions[index as usize - 1].clone());
            }
            let _ = send_message(
                shared,
                peer_id,
                Message::BlockTxn {
                    block_id,
                    transactions,
                },
            );
        }
        Message::BlockTxn {
            block_id,
            transactions,
        } => {
            let lookup = HostLookup {
                host: shared.host.clone(),
            };
            let strict = HostStrictValidator {
                host: shared.host.clone(),
            };
            let decision = shared
                .compact
                .lock()
                .unwrap()
                .on_block_txn(block_id, transactions, &lookup, &strict, &SipHash24ShortId);
            match decision {
                Ok(decision) => {
                    let unsolicited = matches!(&decision, CompactDecision::Ignored { .. });
                    handle_compact_decision(shared, peer_id, decision);
                    if unsolicited {
                        penalize(shared, peer_id, Misbehavior::InvalidCompactBlock);
                    }
                }
                Err(_) => penalize(shared, peer_id, Misbehavior::InvalidCompactBlock),
            }
        }
        Message::GetAddr => {
            let exclude = shared.peer_addr(peer_id).into_iter().collect::<Vec<_>>();
            let addresses = shared
                .addrs
                .lock()
                .map(|cache| cache.sample_addrs(MAX_ADDR_PER_MESSAGE, shared.now_ms(), &exclude))
                .unwrap_or_default();
            let _ = send_message(shared, peer_id, Message::Addr { addresses });
        }
        Message::Addr { addresses } => {
            if let Ok(mut cache) = shared.addrs.lock() {
                let _ = cache.ingest(&addresses, shared.now_ms());
            }
            // Announcement-driven dialing is bounded by the regular admission
            // path; no immediate redial of a just-failed address (cache marks
            // failure cooldown only on actual dial failure).
            let candidates = shared
                .addrs
                .lock()
                .map(|cache| cache.seeds(2, shared.now_ms()))
                .unwrap_or_default();
            for addr in candidates {
                if shared
                    .book
                    .lock()
                    .map(|book| book.outbound_count() >= shared.cfg.max_outbound)
                    .unwrap_or(true)
                {
                    break;
                }
                let _ = start_outbound(shared.clone(), addr);
            }
        }
        Message::Inv { items } => {
            let mut tx_requests_this_inv = 0usize;
            for item in items {
                match item.kind {
                    crate::message::InventoryKind::Block => {
                        if shared.host.block_by_id(&item.hash).is_none() {
                            if shared
                                .unavailable
                                .lock()
                                .map(|unavailable| unavailable.contains(peer_id, &item.hash))
                                .unwrap_or(true)
                            {
                                continue;
                            }
                            let mut inflight = shared.inflight_blocks.lock().unwrap();
                            if inflight.len() < shared.cfg.max_inflight_blocks
                                && !inflight.contains_key(&item.hash)
                            {
                                inflight.insert(
                                    item.hash,
                                    InflightBlock {
                                        peer: peer_id,
                                        sent_ms: shared.now_ms(),
                                    },
                                );
                                drop(inflight);
                                let _ = send_message(
                                    shared,
                                    peer_id,
                                    Message::GetBlock { block_id: item.hash },
                                );
                            }
                        }
                    }
                    crate::message::InventoryKind::Transaction => {
                        if tx_requests_this_inv >= MAX_GETTX_PER_INV {
                            continue;
                        }
                        if shared.host.transaction_by_id(&item.hash).is_none() {
                            let mut inflight = shared.inflight_txs.lock().unwrap();
                            let per_peer = inflight
                                .values()
                                .filter(|entry| entry.peer == peer_id)
                                .count();
                            if inflight.len() < MAX_INFLIGHT_TXS_GLOBAL
                                && per_peer < MAX_INFLIGHT_TXS_PER_PEER
                                && !inflight.contains_key(&item.hash)
                            {
                                inflight.insert(
                                    item.hash,
                                    InflightBlock {
                                        peer: peer_id,
                                        sent_ms: shared.now_ms(),
                                    },
                                );
                                drop(inflight);
                                tx_requests_this_inv += 1;
                                let _ = send_message(
                                    shared,
                                    peer_id,
                                    Message::GetTx { txid: item.hash },
                                );
                            }
                        }
                    }
                }
            }
        }
        Message::GetData { items } => {
            for item in items {
                match item.kind {
                    crate::message::InventoryKind::Block => {
                        handle_get_block(shared, peer_id, item.hash)
                    }
                    crate::message::InventoryKind::Transaction => {
                        match shared.host.transaction_by_id(&item.hash) {
                            Some(transaction) => {
                                let _ = send_message(
                                    shared,
                                    peer_id,
                                    Message::Tx {
                                        txid: item.hash,
                                        transaction,
                                    },
                                );
                            }
                            None => {
                                let _ = send_message(
                                    shared,
                                    peer_id,
                                    Message::NotFound {
                                        kind: NotFoundKind::Transaction,
                                        hash: item.hash,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }
        Message::GetTx { txid } => match shared.host.transaction_by_id(&txid) {
            Some(transaction) => {
                let _ = send_message(
                    shared,
                    peer_id,
                    Message::Tx {
                        txid,
                        transaction,
                    },
                );
            }
            None => {
                let _ = send_message(
                    shared,
                    peer_id,
                    Message::NotFound {
                        kind: NotFoundKind::Transaction,
                        hash: txid,
                    },
                );
            }
        },
        Message::Tx { txid, transaction } => {
            // `Tx` is only a fluff announcement response / solicited GetTx
            // payload. It must never enter Dandelion's incoming-stem state
            // machine. If this is the first time we see it, fluff it once.
            if accept_inbound_transaction(shared, peer_id, txid, &transaction) {
                let first_sighting = shared
                    .dandelion
                    .lock()
                    .map(|dandelion| !dandelion.is_seen(&txid))
                    .unwrap_or(false);
                if first_sighting {
                    if let Ok(mut dandelion) = shared.dandelion.lock() {
                        dandelion.mark_fluffed(txid);
                    }
                    let _ = broadcast_inv(shared, txid, Some(peer_id));
                }
            }
        }
        Message::StemTx { txid, transaction } => {
            if accept_inbound_transaction(shared, peer_id, txid, &transaction) {
                let now = shared.now_ms();
                let action = shared
                    .dandelion
                    .lock()
                    .unwrap()
                    .on_incoming_stem(txid, peer_id, now);
                match action {
                    DandelionAction::Stem { peer, .. } => {
                        let _ = send_message(
                            shared,
                            peer,
                            Message::StemTx {
                                txid,
                                transaction,
                            },
                        );
                    }
                    DandelionAction::Fluff { .. } => {
                        let _ = broadcast_inv(shared, txid, Some(peer_id));
                    }
                    DandelionAction::Ignore { .. } => {}
                }
            }
        }
        Message::NotFound { kind, hash } => {
            match kind {
                NotFoundKind::Block | NotFoundKind::CompactBlock => {
                    if let Ok(mut unavailable) = shared.unavailable.lock() {
                        unavailable.mark(peer_id, hash);
                    }
                    if let Ok(mut inflight) = shared.inflight_blocks.lock() {
                        inflight.remove(&hash);
                    }
                    // Never prefer the peer that just reported NotFound; the
                    // unavailable set filters it for this block ID.
                    maybe_request_blocks(shared, None);
                }
                NotFoundKind::Transaction => {
                    if let Ok(mut inflight) = shared.inflight_txs.lock() {
                        inflight.remove(&hash);
                    }
                }
            }
        }
    }
}

// Keep these public constants linked so downstream adapters can size their
// queues without importing private runtime fields.
const _: () = assert!(DEFAULT_MAX_QUEUED_PER_PEER <= 64);
const _: () = assert!(MAX_BLOCK_BYTES < MAX_P2P_FRAME_BYTES);
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<P2pHandle>();
};

#[cfg(test)]
mod loopback_tests {
    use super::*;
    use crate::block::{encode_block_v1, BlockParts};
    use gram_pow::{
        asert_target, tx_merkle_root, CoinbaseOutputV1, CoinbaseV1, Header, MAX_TARGET,
    };
    use std::collections::HashMap as StdHashMap;
    use std::time::Instant;

    #[derive(Default)]
    struct TestHost {
        accepted_blocks: Mutex<Vec<Hash>>,
        accepted_txs: Mutex<StdHashMap<Hash, Vec<u8>>>,
        events: Mutex<Vec<NetEvent>>,
        canonical_headers: Mutex<Vec<HeaderBytes>>,
    }

    impl NetHost for TestHost {
        fn accept_header(&self, _id: &Hash, _header: &HeaderBytes) -> Result<(), String> {
            Ok(())
        }

        fn accept_block(&self, block: &[u8]) -> Result<BlockAcceptance, String> {
            let parts = decode_block_v1(block).map_err(|error| error.to_string())?;
            self.accepted_blocks.lock().unwrap().push(parts.block_id);
            Ok(BlockAcceptance::Accepted)
        }

        fn block_by_id(&self, _id: &Hash) -> Option<Vec<u8>> {
            None
        }

        fn known_txids(&self) -> Vec<Hash> {
            self.accepted_txs.lock().unwrap().keys().copied().collect()
        }

        fn transaction_by_id(&self, txid: &Hash) -> Option<Vec<u8>> {
            self.accepted_txs.lock().unwrap().get(txid).cloned()
        }

        fn accept_transaction(&self, txid: &Hash, transaction: &[u8]) -> Result<(), String> {
            if txid_from_record(transaction).map_err(|error| error.to_string())? != *txid {
                return Err("txid mismatch".into());
            }
            self.accepted_txs
                .lock()
                .unwrap()
                .insert(*txid, transaction.to_vec());
            Ok(())
        }

        fn on_event(&self, event: &NetEvent) {
            self.events.lock().unwrap().push(event.clone());
        }

        fn canonical_headers(&self) -> Vec<HeaderBytes> {
            self.canonical_headers.lock().unwrap().clone()
        }

        fn canonical_headers_after_locator(
            &self,
            locator: &[Hash],
            limit: usize,
        ) -> Vec<HeaderBytes> {
            let headers = self.canonical_headers.lock().unwrap();
            let mut start = None;
            for id in locator {
                if let Some(position) = headers.iter().position(|bytes| {
                    Header::decode(bytes)
                        .map(|header| header.block_id() == *id)
                        .unwrap_or(false)
                }) {
                    start = Some(position + 1);
                    break;
                }
            }
            let Some(start) = start else {
                return Vec::new();
            };
            headers.iter().skip(start).take(limit).copied().collect()
        }
    }

    fn wait_for(mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !condition() {
            assert!(Instant::now() < deadline, "loopback condition timed out");
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn tx_record(tag: u8) -> Vec<u8> {
        let mut record = vec![0u8; 345 + 2 * 1852];
        record[0] = tag;
        record[345] = 1;
        record[345 + 1852] = 1;
        record.push(0);
        let proof = [0x55u8; 9];
        record.extend_from_slice(&(proof.len() as u32).to_le_bytes());
        record.extend_from_slice(&proof);
        record
    }

    fn block_with_tx(
        network: Hash,
        genesis_id: Hash,
        record: &[u8],
    ) -> (Vec<u8>, Hash) {
        let coinbase = CoinbaseV1 {
            version: 1,
            height: 1,
            subsidy: 5_000_000_000,
            fees_total: 0,
            outputs: vec![CoinbaseOutputV1 {
                value: 1,
                pk: [1; 12],
                rho: [2; 4],
                rcm: [3; 4],
            }],
        };
        let cb_bytes = coinbase.encode().unwrap();
        let txid = txid_from_record(record).unwrap();
        let header = Header::new(
            network,
            1,
            genesis_id,
            1_700_000_120,
            MAX_TARGET,
            [0x44u8; 64],
            tx_merkle_root(&[coinbase.coinbase_id().unwrap(), txid]),
        );
        let parts = BlockParts {
            header: header.encode(),
            block_id: header.block_id(),
            coinbase: Some(cb_bytes),
            transactions: vec![record.to_vec()],
            txids: Vec::new(),
        };
        (encode_block_v1(&parts).unwrap(), parts.block_id)
    }

    #[test]
    fn real_loopback_nodes_exchange_encrypted_tx_and_compact_block() {
        let network = [0x77u8; 64];
        let genesis = Header::new(
            network,
            0,
            [0u8; 64],
            1_700_000_000,
            MAX_TARGET,
            [0x22u8; 64],
            tx_merkle_root(&[]),
        );
        let genesis_id = genesis.block_id();
        let genesis_bytes = genesis.encode();

        let host_a = Arc::new(TestHost::default());
        let host_b = Arc::new(TestHost::default());
        let clock: Arc<dyn Clock> = Arc::new(crate::SystemClock);
        let mut config_a = P2pConfig::new(network, genesis_bytes);
        config_a.listen = Some("127.0.0.1:0".parse().unwrap());
        let config_b = P2pConfig::new(network, genesis_bytes);
        // Test-only start bypasses the 4096-try Argon2d genesis grind; all
        // handshake/frame/message/compact logic is the real production path.
        let a = P2pNode::start_for_test(config_a, clock.clone(), host_a.clone()).unwrap();
        let addr = a.local_addr().expect("listening node has an address");
        let b = P2pNode::start_for_test(config_b, clock, host_b.clone()).unwrap();
        b.connect(addr).unwrap();
        wait_for(|| a.peers().len() == 1 && b.peers().len() == 1);
        assert_eq!(a.peers()[0].direction, PeerDirection::Inbound);
        assert_eq!(b.peers()[0].direction, PeerDirection::Outbound);
        // PeerInfo never carries Dandelion stem ownership.
        assert!(!format!("{:?}", b.peers()).contains("stem"));

        let record = tx_record(9);
        let txid = txid_from_record(&record).unwrap();
        let action = b.submit_transaction(txid, record.clone()).unwrap();
        assert_eq!(action, SubmitAction::Fluff { peers: 1 });
        wait_for(|| host_a.accepted_txs.lock().unwrap().contains_key(&txid));
        assert_eq!(host_a.accepted_txs.lock().unwrap()[&txid], record);

        let (block, block_id) = block_with_tx(network, genesis_id, &record);
        let parts = decode_block_v1(&block).unwrap();
        let local_header = gram_pow::Header::decode(&parts.header).unwrap();
        b.note_local_header(&local_header).unwrap();
        assert_eq!(b.best_header_tip(), Some((block_id, 1)));
        assert_eq!(b.relay_compact_block(&block, 42).unwrap(), 1);
        wait_for(|| {
            host_a.accepted_blocks.lock().unwrap().contains(&block_id)
                && host_a
                    .events
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|event| matches!(event, NetEvent::CompactBlockReassembled { .. }))
        });
        assert!(host_a
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|event| matches!(event, NetEvent::CompactBlockReassembled { .. })));

        b.stop();
        a.stop();
    }

    #[test]
    fn startup_hydrates_host_canonical_headers_without_remining() {
        let network = [0x66u8; 64];
        let genesis = Header::new(
            network,
            0,
            [0u8; 64],
            1_700_000_000,
            MAX_TARGET,
            [0x23u8; 64],
            tx_merkle_root(&[]),
        );
        let genesis_id = genesis.block_id();
        let block1 = Header::new(
            network,
            1,
            genesis_id,
            1_700_000_120,
            MAX_TARGET,
            [0x24u8; 64],
            tx_merkle_root(&[]),
        );
        let host = Arc::new(TestHost::default());
        host.canonical_headers.lock().unwrap().push(block1.encode());
        let config = P2pConfig::new(network, genesis.encode());
        let clock: Arc<dyn Clock> = Arc::new(crate::ManualClock::new(1_700_000_120_000));
        let node = P2pNode::start_for_test(config, clock, host).unwrap();
        assert_eq!(node.best_header_tip(), Some((block1.block_id(), 1)));
        assert_eq!(node.header_by_id(&block1.block_id()), Some(block1.encode()));
        node.stop();
    }

    #[test]
    fn unavailable_block_lru_is_per_peer_and_capped_at_256() {
        let mut unavailable = UnavailableBlocks::default();
        let id = |index: u32| {
            let mut hash = [0u8; 64];
            hash[..4].copy_from_slice(&index.to_le_bytes());
            hash
        };
        for index in 0..300u32 {
            unavailable.mark(1, id(index));
        }
        assert!(!unavailable.contains(1, &id(0)));
        assert!(unavailable.contains(1, &id(299)));
        assert_eq!(unavailable.per_peer.get(&1).map(VecDeque::len), Some(256));
        assert!(!unavailable.contains(2, &id(299)));
        unavailable.remove_peer(1);
        assert!(!unavailable.contains(1, &id(299)));
    }

    #[derive(Clone, Copy)]
    enum BlockDecision {
        Error,
        Queued,
    }

    struct DecisionHost {
        decision: BlockDecision,
    }

    impl NetHost for DecisionHost {
        fn accept_header(&self, _id: &Hash, _header: &HeaderBytes) -> Result<(), String> {
            Ok(())
        }

        fn accept_block(&self, block: &[u8]) -> Result<BlockAcceptance, String> {
            decode_block_v1(block).map_err(|error| error.to_string())?;
            match self.decision {
                BlockDecision::Error => Err("strict host rejected block".into()),
                BlockDecision::Queued => Ok(BlockAcceptance::Queued),
            }
        }

        fn block_by_id(&self, _id: &Hash) -> Option<Vec<u8>> {
            None
        }

        fn known_txids(&self) -> Vec<Hash> {
            Vec::new()
        }

        fn transaction_by_id(&self, _txid: &Hash) -> Option<Vec<u8>> {
            None
        }

        fn accept_transaction(&self, _txid: &Hash, _transaction: &[u8]) -> Result<(), String> {
            Ok(())
        }
    }

    fn decision_shared(host: Arc<dyn NetHost>, network: Hash, genesis: &Header) -> Arc<Shared> {
        let cfg = P2pConfig::new(network, genesis.encode());
        let chain =
            crate::chain::HeaderChain::from_trusted_genesis(network, &genesis.encode()).unwrap();
        Arc::new(Shared {
            book: Mutex::new(PeerBook::new(
                cfg.max_peers,
                cfg.max_outbound,
                cfg.max_inbound,
            )),
            policy: Mutex::new(PeerPolicy::new()),
            addrs: Mutex::new(AddrCache::new(crate::peer::MAX_ADDR_CACHE)),
            chain: Mutex::new(chain),
            dandelion: Mutex::new(
                Dandelion::new(DandelionConfig::default(), [7u8; 32]).unwrap(),
            ),
            compact: Mutex::new(CompactBlockManager::new()),
            inflight_blocks: Mutex::new(HashMap::new()),
            inflight_txs: Mutex::new(HashMap::new()),
            unavailable: Mutex::new(UnavailableBlocks::default()),
            peers: Mutex::new(HashMap::new()),
            stop: AtomicBool::new(false),
            next_peer_id: AtomicU64::new(10),
            half_open: AtomicUsize::new(0),
            threads: Mutex::new(Vec::new()),
            local_addr: None,
            clock: Arc::new(crate::ManualClock::new(1_700_000_200_000)),
            host,
            cfg,
        })
    }

    fn add_test_peer(
        shared: &Arc<Shared>,
    ) -> (std::sync::mpsc::Receiver<Message>, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        let (tx, rx) = sync_channel(64);
        shared.peers.lock().unwrap().insert(
            1,
            PeerHandle {
                info: PeerInfo {
                    peer_id: 1,
                    addr,
                    direction: PeerDirection::Inbound,
                    services: 0,
                    connected_ms: 0,
                    score: 0,
                },
                tx,
                stream: server,
            },
        );
        // Keep the opposite end alive for the duration of the returned sender
        // queue; no writer thread is attached in this focused unit test.
        Box::leak(Box::new(client));
        (rx, addr)
    }

    #[test]
    fn unknown_parent_host_error_is_penalized_and_queued_requests_headers() {
        let network = [0x55u8; 64];
        let genesis = Header::new(
            network,
            0,
            [0u8; 64],
            1_700_000_000,
            MAX_TARGET,
            [0x25u8; 64],
            tx_merkle_root(&[]),
        );
        let (block, _) = block_with_tx(network, [0x99u8; 64], &tx_record(12));

        let error_host: Arc<dyn NetHost> = Arc::new(DecisionHost {
            decision: BlockDecision::Error,
        });
        let shared = decision_shared(error_host, network, &genesis);
        let (_rx, addr) = add_test_peer(&shared);
        handle_message(&shared, 1, Message::Block { block: block.clone() });
        let policy = shared.policy.lock().unwrap();
        assert_eq!(policy.score(addr.ip(), shared.now_ms()), 100);
        assert!(policy.is_banned(addr.ip(), shared.now_ms()));
        drop(policy);
        assert!(shared.peers.lock().unwrap().is_empty());

        let queued_host: Arc<dyn NetHost> = Arc::new(DecisionHost {
            decision: BlockDecision::Queued,
        });
        let shared = decision_shared(queued_host, network, &genesis);
        let (rx, addr) = add_test_peer(&shared);
        handle_message(&shared, 1, Message::Block { block });
        assert_eq!(shared.policy.lock().unwrap().score(addr.ip(), shared.now_ms()), 0);
        assert!(shared.peers.lock().unwrap().contains_key(&1));
        match rx.try_recv().unwrap() {
            Message::GetHeaders(_) => {}
            other => panic!("expected GetHeaders after queued unknown parent, got {other:?}"),
        }
    }

    /// Deterministic canonical headers (including genesis at index 0) without
    /// mining Argon2d; hydration trusts local canonical headers, so only
    /// continuity/ASERT/MTP are exercised.
    fn hydration_chain_headers(g: Hash, genesis: &Header, count: u64) -> Vec<HeaderBytes> {
        let mut out = Vec::with_capacity(count as usize + 1);
        out.push(genesis.encode());
        let mut parent = genesis.clone();
        let mut timestamp = genesis.timestamp;
        let mut block1_time = 0u64;
        for height in 1..=count {
            timestamp += 120;
            let target = if height == 1 {
                block1_time = timestamp;
                MAX_TARGET
            } else {
                asert_target(height, parent.timestamp, block1_time).expect("ASERT target")
            };
            let header = Header::new(
                g,
                height,
                parent.block_id(),
                timestamp,
                target,
                [0x5au8; 64],
                tx_merkle_root(&[]),
            );
            out.push(header.encode());
            parent = header;
        }
        out
    }

    #[test]
    fn startup_hydration_chunks_more_than_one_headers_message() {
        let g = [0x7bu8; 64];
        let genesis = Header::new(
            g,
            0,
            [0u8; 64],
            1_700_000_000,
            MAX_TARGET,
            [0x22u8; 64],
            tx_merkle_root(&[]),
        );
        let host = Arc::new(TestHost::default());
        *host.canonical_headers.lock().unwrap() =
            hydration_chain_headers(g, &genesis, 2_001);
        let clock: Arc<dyn Clock> = Arc::new(crate::SystemClock);
        // P2pNode::start uses the real startup hydration path; full Argon2d is
        // not mined because `hydrate_trusted_headers` only skips local PoW.
        let node = P2pNode::start(P2pConfig::new(g, genesis.encode()), clock, host)
            .expect("2,001-header startup hydration must chunk, not BatchTooLarge");
        let (_, height) = node.best_header_tip().expect("hydrated best tip");
        assert_eq!(height, 2_001);
        node.stop();
    }

    #[test]
    fn windowed_getheaders_genesis_fallback_serves_contiguous_chain_without_invalid_header_penalty() {
        let g = [0x7cu8; 64];
        let genesis = Header::new(
            g,
            0,
            [0u8; 64],
            1_700_000_000,
            MAX_TARGET,
            [0x22u8; 64],
            tx_merkle_root(&[]),
        );
        let genesis_id = genesis.block_id();
        let genesis_bytes = genesis.encode();
        let all_headers = hydration_chain_headers(g, &genesis, 64);
        let non_genesis: Vec<HeaderBytes> = all_headers.iter().skip(1).copied().collect();

        // Windowed server: its in-memory chain retains only genesis + B_50..B_64
        // (max_headers=16), but the host retains the full canonical headers.
        let server_host = Arc::new(TestHost::default());
        *server_host.canonical_headers.lock().unwrap() = all_headers.clone();
        let host_dyn: Arc<dyn NetHost> = server_host;
        let shared = decision_shared(host_dyn, g, &genesis);
        {
            let mut chain = crate::chain::HeaderChain::from_trusted_genesis(g, &genesis_bytes)
                .expect("trusted genesis")
                .with_max_headers(16);
            for bytes in &non_genesis {
                chain
                    .hydrate_trusted_headers(std::slice::from_ref(bytes))
                    .expect("single canonical header fits the 16-entry window");
            }
            assert_eq!(chain.best_height(), 64);
            assert_eq!(chain.len(), 16);
            assert!(chain.headers_for(&[genesis_id], &[0u8; 64], 2000).is_empty());
            *shared.chain.lock().unwrap() = chain;
        }
        let (rx, peer_addr) = add_test_peer(&shared);
        handle_message(
            &shared,
            1,
            Message::GetHeaders(GetHeaders {
                locator: vec![genesis_id],
                stop_hash: [0u8; 64],
                max_headers: 2000,
            }),
        );
        let served = match rx.try_recv().expect("windowed server Headers response") {
            Message::Headers(list) => list.headers,
            other => panic!("expected HeaderList response, got {other:?}"),
        };
        assert_eq!(served.len(), 64);
        let b1 = Header::decode(&served[0]).expect("decode B1");
        assert_eq!(b1.height, 1);
        assert_eq!(b1.parent_block_id, genesis_id);
        let last = Header::decode(&served[63]).expect("decode B64");
        assert_eq!(last.height, 64);
        // A fresh peer can hydrate this contiguous sequence from genesis to tip
        // (simulating validated IBD) and the honest server receives no
        // InvalidHeader penalty: the request produced Headers, not an error.
        let mut fresh = crate::chain::HeaderChain::from_trusted_genesis(g, &genesis_bytes)
            .expect("fresh trusted genesis");
        fresh
            .hydrate_trusted_headers(&served)
            .expect("fresh genesis peer accepts contiguous fallback headers");
        assert_eq!(fresh.best_height(), 64);
        assert_eq!(fresh.active_path()[0], genesis_id);
        assert_eq!(shared.policy.lock().unwrap().score(peer_addr.ip(), shared.now_ms()), 0);
    }

    fn saturated_window_shared(
        g: Hash,
        genesis: &Header,
        all_headers: &[HeaderBytes],
        canonical_keep: usize,
    ) -> Arc<Shared> {
        let host = Arc::new(TestHost::default());
        *host.canonical_headers.lock().unwrap() = all_headers.to_vec();
        let host_dyn: Arc<dyn NetHost> = host;
        let shared = decision_shared(host_dyn, g, genesis);
        let mut chain =
            crate::chain::HeaderChain::from_trusted_genesis(g, &genesis.encode())
                .expect("trusted genesis")
                .with_max_headers(16);
        for bytes in all_headers.iter().skip(1).take(canonical_keep) {
            chain
                .hydrate_trusted_headers(std::slice::from_ref(bytes))
                .expect("single canonical header fits the 16-entry window");
        }
        assert_eq!(chain.best_height(), canonical_keep as u64);
        assert_eq!(chain.len(), 16);
        *shared.chain.lock().unwrap() = chain;
        shared
    }

    #[test]
    fn rehydration_at_host_tip_is_idempotent_after_window_eviction() {
        let g = [0x7du8; 64];
        let genesis = Header::new(
            g,
            0,
            [0u8; 64],
            1_700_000_000,
            MAX_TARGET,
            [0x22u8; 64],
            tx_merkle_root(&[]),
        );
        let all = hydration_chain_headers(g, &genesis, 64);
        let shared = saturated_window_shared(g, &genesis, &all, 64);
        let inserted =
            hydrate_chain_from_host(&shared).expect("already-at-tip rehydration must not replay evicted prefix");
        assert_eq!(inserted, 0);
        let chain = shared.chain.lock().unwrap();
        assert_eq!(chain.best_height(), 64);
        assert_eq!(chain.len(), 16);
        assert_eq!(chain.best_tip().0, Header::decode(&all[64]).unwrap().block_id());
    }

    #[test]
    fn hydration_extends_a_saturated_window_from_its_best_without_replaying_prefix() {
        let g = [0x7eu8; 64];
        let genesis = Header::new(
            g,
            0,
            [0u8; 64],
            1_700_000_000,
            MAX_TARGET,
            [0x22u8; 64],
            tx_merkle_root(&[]),
        );
        let all = hydration_chain_headers(g, &genesis, 64);
        let shared = saturated_window_shared(g, &genesis, &all, 50);
        let inserted = hydrate_chain_from_host(&shared)
            .expect("bounded streaming must advance a saturated window");
        assert_eq!(inserted, 14);
        let chain = shared.chain.lock().unwrap();
        assert_eq!(chain.best_height(), 64);
        assert_eq!(chain.len(), 16);
        assert_eq!(chain.best_tip().0, Header::decode(&all[64]).unwrap().block_id());
    }

    #[test]
    fn storefull_canonical_child_check_distinguishes_old_prefix_from_fork_spam() {
        let g = [0x7fu8; 64];
        let genesis = Header::new(
            g,
            0,
            [0u8; 64],
            1_700_000_000,
            MAX_TARGET,
            [0x22u8; 64],
            tx_merkle_root(&[]),
        );
        let all = hydration_chain_headers(g, &genesis, 64);
        let host = Arc::new(TestHost::default());
        *host.canonical_headers.lock().unwrap() = all;
        let shared = decision_shared(host, g, &genesis);
        assert!(header_is_canonical_child(&shared, &shared.host.canonical_headers()[1]));
        let fork = Header::new(
            g,
            1,
            genesis.block_id(),
            genesis.timestamp + 5_000,
            MAX_TARGET,
            [0x77u8; 64],
            tx_merkle_root(&[]),
        )
        .encode();
        assert!(!header_is_canonical_child(&shared, &fork));
    }
}

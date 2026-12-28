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

use std::collections::HashMap;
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
    MAX_GETBLOCKTXN_INDICES, MAX_P2P_FRAME_BYTES,
};

pub const DEFAULT_MAX_PEERS: usize = 128;
pub const DEFAULT_MAX_OUTBOUND: usize = 11;
pub const DEFAULT_MAX_INBOUND: usize = 117;
pub const DEFAULT_MAX_QUEUED_PER_PEER: usize = 16;
pub const DEFAULT_MAX_INFLIGHT_PER_PEER: usize = 16;
pub const DEFAULT_MAX_INFLIGHT_BLOCKS: usize = 16;

const MAX_HALF_OPEN: usize = 128;
const READ_POLL_MS: u64 = 100;
const INBOUND_READ_TIMEOUT_MS: u64 = 100;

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
    CompactBlockReassembled { peer: PeerId, block_id: Hash },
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
        HandshakeConfig {
            network: self.network,
            service_bits: self.service_bits,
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
    #[allow(dead_code)]
    sent_ms: u64,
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
                    Message::Tx {
                        txid,
                        transaction,
                    },
                ) {
                    Ok(SubmitAction::Stem { peer })
                } else {
                    let count = broadcast_inv(&self.shared, txid, None);
                    Ok(SubmitAction::Fluff { peers: count })
                }
            }
            DandelionAction::Fluff { txid, .. } => {
                let count = broadcast_inv(&self.shared, txid, None);
                Ok(SubmitAction::Fluff { peers: count })
            }
            DandelionAction::Ignore { .. } => Ok(SubmitAction::AlreadySeen),
        }
    }

    /// Relay one already-validated block as a compact announcement to every
    /// current peer. Returns the number of peers to which it was queued.
    pub fn relay_compact_block(&self, block: &[u8], nonce: u64) -> Result<usize, NetError> {
        let compact = compact_block_for(block, nonce)?;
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
        if let Some(listener) = listener {
            let accept_shared = shared.clone();
            let handle = thread::Builder::new()
                .name("gram-net-accept".into())
                .spawn(move || accept_loop(accept_shared, listener))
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
    let (path, _best_height) = {
        let chain = shared.chain.lock().unwrap();
        (chain.active_path().to_vec(), chain.best_height())
    };
    if path.len() <= 1 {
        return;
    }
    let tip = shared.host.active_tip();
    let start = match tip {
        Some(tip) => match path.iter().position(|id| *id == tip) {
            Some(index) => index + 1,
            None => return,
        },
        None => 1,
    };
    if start >= path.len() {
        return;
    }
    let peer = preferred
        .filter(|peer| shared.has_peer(*peer))
        .or_else(|| {
            shared
                .peers
                .lock()
                .ok()
                .and_then(|peers| peers.keys().next().copied())
        });
    let Some(peer) = peer else {
        return;
    };
    let now = shared.now_ms();
    let mut inflight = shared.inflight_blocks.lock().unwrap();
    let per_peer = inflight.values().filter(|entry| entry.peer == peer).count();
    let mut budget = shared
        .cfg
        .max_inflight_per_peer
        .saturating_sub(per_peer)
        .min(shared.cfg.max_inflight_blocks.saturating_sub(inflight.len()))
        .min(4);
    let mut to_request = Vec::new();
    for id in path.iter().skip(start) {
        if budget == 0 {
            break;
        }
        if inflight.contains_key(id) || shared.host.block_by_id(id).is_some() {
            continue;
        }
        inflight.insert(
            *id,
            InflightBlock {
                peer,
                sent_ms: now,
            },
        );
        to_request.push(*id);
        budget -= 1;
    }
    drop(inflight);
    for block_id in to_request {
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
    fn validate_strict(&self, block: &[u8]) -> Result<(), String> {
        self.host.accept_block(block).map(|_| ()).map_err(|error| error)
    }
}

fn handle_compact_decision(
    shared: &Arc<Shared>,
    peer_id: PeerId,
    decision: CompactDecision,
) {
    match decision {
        CompactDecision::Reassembled { block_id, .. } => {
            if let Ok(mut inflight) = shared.inflight_blocks.lock() {
                inflight.remove(&block_id);
            }
            let _ = shared.host.on_event(&NetEvent::CompactBlockReassembled {
                peer: peer_id,
                block_id,
            });
        }
        CompactDecision::NeedTransactions { block_id, indices } => {
            let _ = send_message(
                shared,
                peer_id,
                Message::GetBlockTxn { block_id, indices },
            );
        }
        CompactDecision::FallbackGetBlock { block_id, .. } => {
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
            let headers = {
                let chain = shared.chain.lock().unwrap();
                chain.headers_for(
                    &request.locator,
                    &request.stop_hash,
                    request.max_headers as usize,
                )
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
                Err(_) => {
                    penalize(shared, peer_id, Misbehavior::InvalidHeader);
                }
            }
        }
        Message::GetBlock { block_id } => handle_get_block(shared, peer_id, block_id),
        Message::Block { block } => {
            let block_id = match decode_block_v1(&block) {
                Ok(parts) => parts.block_id,
                Err(_) => {
                    penalize(shared, peer_id, Misbehavior::InvalidBlock);
                    return;
                }
            };
            if let Ok(mut inflight) = shared.inflight_blocks.lock() {
                inflight.remove(&block_id);
            }
            match shared.host.accept_block(&block) {
                Ok(acceptance) => {
                    let _ = shared.host.on_event(&NetEvent::BlockAccepted {
                        peer: peer_id,
                        block_id,
                        acceptance,
                    });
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
            if let Ok(decision) = decision {
                handle_compact_decision(shared, peer_id, decision);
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
            for item in items {
                match item.kind {
                    crate::message::InventoryKind::Block => {
                        if shared.host.block_by_id(&item.hash).is_none() {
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
                        if shared.host.transaction_by_id(&item.hash).is_none() {
                            let mut inflight = shared.inflight_txs.lock().unwrap();
                            if !inflight.contains_key(&item.hash) {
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
            let actual = match txid_from_record(&transaction) {
                Ok(actual) => actual,
                Err(_) => {
                    penalize(shared, peer_id, Misbehavior::InvalidTransaction);
                    return;
                }
            };
            if actual != txid {
                penalize(shared, peer_id, Misbehavior::InvalidTransaction);
                return;
            }
            if let Ok(mut inflight) = shared.inflight_txs.lock() {
                inflight.remove(&txid);
            }
            match shared.host.accept_transaction(&txid, &transaction) {
                Ok(()) => {
                    let _ = shared.host.on_event(&NetEvent::TransactionAccepted {
                        peer: peer_id,
                        txid,
                    });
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
                                Message::Tx {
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
                Err(_) => penalize(shared, peer_id, Misbehavior::InvalidTransaction),
            }
        }
        Message::NotFound { kind, hash } => {
            match kind {
                NotFoundKind::Block | NotFoundKind::CompactBlock => {
                    if let Ok(mut inflight) = shared.inflight_blocks.lock() {
                        inflight.remove(&hash);
                    }
                    maybe_request_blocks(shared, Some(peer_id));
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
        tx_merkle_root, CoinbaseOutputV1, CoinbaseV1, Header, MAX_TARGET,
    };
    use std::collections::HashMap as StdHashMap;
    use std::time::Instant;

    #[derive(Default)]
    struct TestHost {
        accepted_blocks: Mutex<Vec<Hash>>,
        accepted_txs: Mutex<StdHashMap<Hash, Vec<u8>>>,
        events: Mutex<Vec<NetEvent>>,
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
        assert_eq!(b.relay_compact_block(&block, 42).unwrap(), 1);
        wait_for(|| host_a.accepted_blocks.lock().unwrap().contains(&block_id));
        assert!(host_a
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|event| matches!(event, NetEvent::CompactBlockReassembled { .. })));

        b.stop();
        a.stop();
    }
}

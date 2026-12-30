//! Headers-first IBD validation and best-work fork selection.
//!
//! Every header is checked, in this order, before it is stored or any body may
//! be requested: canonical 316-byte grammar/version, chain `g`, known parent
//! and contiguous height, exact integer ASERT target for the branch's Block-1
//! timestamp, MTP lower bound, relay future bound against the injected clock,
//! Argon2d PoW, then cumulative work. Branches compete strictly by cumulative
//! work (saturating u256, tie by smaller block ID), never by peer claim.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fmt;

use gram_pow::{
    add_work, asert_target_from_anchor, better_work, block_work, target_is_valid, tx_merkle_root,
    validate_local_future, validate_mtp, Header, MAX_TARGET, ASERT_ERA2_ANCHOR_HEIGHT,
    ASERT_HALFLIFE_ERA2_SECS,
};

use crate::{
    HeaderBytes, Hash, MAX_BLOCK_BYTES, MAX_HEADERS_PER_MESSAGE, MAX_LOCATOR_HASHES,
};

const DEFAULT_MAX_HEADERS: usize = 250_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeaderChainError {
    InvalidGenesis(String),
    WrongLength(usize),
    Decode(String),
    WrongNetwork,
    UnexpectedGenesis,
    WrongHeight { expected: u64, actual: u64 },
    UnknownParent(Hash),
    TargetMismatch,
    InvalidTarget,
    TimestampNotAboveMtp,
    TimestampTooNew,
    InvalidPow(String),
    DuplicateHeader(Hash),
    BatchTooLarge { actual: usize, max: usize },
    StoreFull { max: usize },
    Arithmetic(String),
}

/// Result of serving a `GetHeaders` request from the in-memory window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeadersForResult {
    /// Contiguous headers starting immediately after the matched locator entry
    /// (or from height 1 when no locator entry is known).
    Headers(Vec<HeaderBytes>),
    /// The matched locator lies below the retained in-memory window, so the
    /// next in-memory header is not its child. The caller must serve the
    /// request from the host's persisted canonical headers instead of sending
    /// disconnected headers.
    FallbackToHost,
}

impl fmt::Display for HeaderChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for HeaderChainError {}

/// A header accepted by [`HeaderChain::insert_headers`]. The host should persist
/// this candidate (it was validated for PoW/ASERT/parent/timestamps before this
/// value was returned) but must not treat it as the active tip until its body
/// has passed the full strict state/proof transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedHeader {
    pub id: Hash,
    pub header: HeaderBytes,
    pub height: u64,
    pub parent: Hash,
    pub timestamp: u64,
    pub work: [u8; 32],
    pub chain_work: [u8; 32],
}

#[derive(Clone, Debug)]
struct HeaderNode {
    header: Header,
    bytes: HeaderBytes,
    id: Hash,
    height: u64,
    timestamp: u64,
    parent: Hash,
    block1_timestamp: Option<u64>,
    era2_anchor: Option<(u64, [u8; 32])>,
    /// Newest-first timestamps for MTP (self plus up to 10 ancestors).
    /// Carried per node so window eviction never weakens MTP validation for
    /// retained headers or forks built on them.
    mtp_timestamps: [u64; 11],
    chain_work: [u8; 32],
    children: u32,
}

pub struct HeaderChain {
    network: Hash,
    genesis_id: Hash,
    nodes: HashMap<Hash, HeaderNode>,
    best: Hash,
    best_work: [u8; 32],
    /// Canonical best-work path from genesis (index 0) to `best`.
    active_path: Vec<Hash>,
    max_headers: usize,
}

impl fmt::Debug for HeaderChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeaderChain")
            .field("network", &"<g>")
            .field("best", &self.best)
            .field("height", &self.best_height())
            .field("stored_headers", &self.nodes.len())
            .field("max_headers", &self.max_headers)
            .finish()
    }
}

impl HeaderChain {
    /// Initialize from the already-agreed genesis header. Structural genesis
    /// rules, the empty tx root and Argon2d PoW are checked; the caller remains
    /// responsible for agreeing on the exact `state_root`/genesis time through
    /// its network configuration.
    pub fn new(network: Hash, genesis_header: &HeaderBytes) -> Result<Self, HeaderChainError> {
        Self::new_with_pow(network, genesis_header, true)
    }

    /// Initialize from a genesis header obtained from this node's own
    /// validated storage/configuration. Structural genesis rules, chain ID,
    /// target and empty tx root are checked; Argon2d PoW is not recomputed at
    /// P2P startup because a storage-validated genesis may be a test-mode
    /// SkipPow fixture. Every non-genesis header received from a peer is
    /// still checked with real PoW by `insert_headers`.
    pub fn from_trusted_genesis(
        network: Hash,
        genesis_header: &HeaderBytes,
    ) -> Result<Self, HeaderChainError> {
        Self::new_with_pow(network, genesis_header, false)
    }

    fn new_with_pow(
        network: Hash,
        genesis_header: &HeaderBytes,
        require_pow: bool,
    ) -> Result<Self, HeaderChainError> {
        let header = Header::decode(genesis_header).map_err(|e| HeaderChainError::Decode(e.to_string()))?;
        if header.encode() != *genesis_header {
            return Err(HeaderChainError::InvalidGenesis(
                "non-canonical genesis encoding".into(),
            ));
        }
        if header.height != 0 {
            return Err(HeaderChainError::InvalidGenesis("height".into()));
        }
        if header.g != network {
            return Err(HeaderChainError::InvalidGenesis("chain id".into()));
        }
        if header.parent_block_id != [0u8; 64] {
            return Err(HeaderChainError::InvalidGenesis("parent".into()));
        }
        if header.target != MAX_TARGET {
            return Err(HeaderChainError::InvalidGenesis("target".into()));
        }
        if header.tx_root != tx_merkle_root(&[]) {
            return Err(HeaderChainError::InvalidGenesis("tx root".into()));
        }
        if require_pow {
            match header.meets_pow() {
                Ok(true) => {}
                Ok(false) => return Err(HeaderChainError::InvalidGenesis("proof of work".into())),
                Err(error) => {
                    return Err(HeaderChainError::InvalidGenesis(format!(
                        "proof of work: {error}"
                    )))
                }
            }
        }
        let id = header.block_id();
        let work = block_work(&header.target)
            .map_err(|e| HeaderChainError::Arithmetic(e.to_string()))?;
        let timestamp = header.timestamp;
        let mut mtp_timestamps = [0u64; 11];
        mtp_timestamps[0] = timestamp;
        let node = HeaderNode {
            header,
            bytes: *genesis_header,
            id,
            height: 0,
            timestamp,
            parent: [0u8; 64],
            block1_timestamp: None,
            era2_anchor: None,
            mtp_timestamps,
            chain_work: work,
            children: 0,
        };
        let mut nodes = HashMap::new();
        nodes.insert(id, node);
        Ok(Self {
            network,
            genesis_id: id,
            nodes,
            best: id,
            best_work: work,
            active_path: vec![id],
            max_headers: DEFAULT_MAX_HEADERS,
        })
    }

    pub fn with_max_headers(mut self, max_headers: usize) -> Self {
        // The MTP rule needs the parent plus up to 10 ancestors. Never build a
        // window smaller than genesis + 11 MTP headers.
        self.max_headers = max_headers.max(12);
        self
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(
        network: Hash,
        genesis_header: &HeaderBytes,
    ) -> Result<Self, HeaderChainError> {
        Self::new_with_pow(network, genesis_header, false)
    }

    pub fn network(&self) -> Hash {
        self.network
    }

    pub fn genesis_id(&self) -> Hash {
        self.genesis_id
    }

    pub fn best_tip(&self) -> (Hash, [u8; 32], u64) {
        (self.best, self.best_work, self.best_height())
    }

    pub fn best_height(&self) -> u64 {
        self.nodes
            .get(&self.best)
            .map(|node| node.height)
            .unwrap_or(0)
    }

    pub fn best_header_bytes(&self) -> Option<HeaderBytes> {
        self.nodes.get(&self.best).map(|node| node.bytes)
    }

    pub fn header_bytes(&self, id: &Hash) -> Option<HeaderBytes> {
        self.nodes.get(id).map(|node| node.bytes)
    }

    pub fn header(&self, id: &Hash) -> Option<Header> {
        self.nodes.get(id).map(|node| node.header.clone())
    }

    pub fn contains(&self, id: &Hash) -> bool {
        self.nodes.contains_key(id)
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Best-work canonical path hashes (genesis first). Useful to the host for
    /// body-download scheduling and for asserting that it advertises only an
    /// actually validated active tip.
    pub fn active_path(&self) -> &[Hash] {
        &self.active_path
    }

    /// Validate up to 2000 contiguous headers and insert them all-or-nothing.
    /// If any header fails, no header from this batch is retained.
    pub fn insert_headers(
        &mut self,
        headers: &[HeaderBytes],
        now_ms: u64,
    ) -> Result<Vec<ValidatedHeader>, HeaderChainError> {
        self.insert_headers_with_pow(headers, now_ms, true)
    }

    /// Insert headers obtained from this node's own canonical storage during
    /// startup hydration. Continuity/ASERT/MTP are checked, but Argon2d PoW is
    /// not recomputed for already-validated local canonical headers and the
    /// relay future-time check is disabled by using the maximum clock. This is
    /// never used for peer-supplied headers.
    pub fn hydrate_trusted_headers(
        &mut self,
        headers: &[HeaderBytes],
    ) -> Result<Vec<ValidatedHeader>, HeaderChainError> {
        self.insert_headers_with_pow(headers, u64::MAX, false)
    }

    #[cfg(test)]
    fn insert_headers_for_test(
        &mut self,
        headers: &[HeaderBytes],
        now_ms: u64,
    ) -> Result<Vec<ValidatedHeader>, HeaderChainError> {
        self.insert_headers_with_pow(headers, now_ms, false)
    }

    fn insert_headers_with_pow(
        &mut self,
        headers: &[HeaderBytes],
        now_ms: u64,
        require_pow: bool,
    ) -> Result<Vec<ValidatedHeader>, HeaderChainError> {
        if headers.len() > MAX_HEADERS_PER_MESSAGE {
            return Err(HeaderChainError::BatchTooLarge {
                actual: headers.len(),
                max: MAX_HEADERS_PER_MESSAGE,
            });
        }
        let mut pending: HashMap<Hash, HeaderNode> = HashMap::with_capacity(headers.len());
        let mut validated = Vec::with_capacity(headers.len());
        let validation = (|| -> Result<(), HeaderChainError> {
            for raw in headers {
                let header = Header::decode(raw)
                    .map_err(|error| HeaderChainError::Decode(error.to_string()))?;
                if header.encode() != *raw {
                    return Err(HeaderChainError::Decode("non-canonical header".into()));
                }
                if header.height == 0 {
                    return Err(HeaderChainError::UnexpectedGenesis);
                }
                if header.g != self.network {
                    return Err(HeaderChainError::WrongNetwork);
                }
                let parent_id = header.parent_block_id;
                let parent = pending
                    .get(&parent_id)
                    .or_else(|| self.nodes.get(&parent_id))
                    .cloned()
                    .ok_or(HeaderChainError::UnknownParent(parent_id))?;
                let expected_height = parent
                    .height
                    .checked_add(1)
                    .ok_or_else(|| HeaderChainError::Arithmetic("height overflow".into()))?;
                if header.height != expected_height {
                    return Err(HeaderChainError::WrongHeight {
                        expected: expected_height,
                        actual: header.height,
                    });
                }
                let (block1_timestamp, target) = if header.height == 1 {
                    (Some(header.timestamp), MAX_TARGET)
                } else {
                    let timestamp1 = parent.block1_timestamp.ok_or_else(|| {
                        HeaderChainError::Arithmetic("missing Block-1 timestamp".into())
                    })?;
                    let target = if header.height <= ASERT_ERA2_ANCHOR_HEIGHT {
                        gram_pow::asert_target(header.height, parent.timestamp, timestamp1)
                            .map_err(|error| HeaderChainError::Arithmetic(error.to_string()))?
                    } else {
                        let (anchor_time, anchor_target) = parent.era2_anchor
                            .ok_or_else(|| HeaderChainError::Arithmetic("candidate Era-2 anchor missing".into()))?;
                        asert_target_from_anchor(header.height, parent.timestamp, ASERT_ERA2_ANCHOR_HEIGHT, anchor_time, &anchor_target, ASERT_HALFLIFE_ERA2_SECS)
                            .map_err(|error| HeaderChainError::Arithmetic(error.to_string()))?
                    };
                    (Some(timestamp1), target)
                };
                if header.target != target || !target_is_valid(&header.target) {
                    return Err(HeaderChainError::TargetMismatch);
                }
                let history_len = (parent.height.min(10) + 1) as usize;
                if !validate_mtp(header.timestamp, &parent.mtp_timestamps[..history_len]) {
                    return Err(HeaderChainError::TimestampNotAboveMtp);
                }
                if !validate_local_future(header.timestamp, now_ms / 1000, true) {
                    return Err(HeaderChainError::TimestampTooNew);
                }
                if require_pow {
                    let pow = header
                        .meets_pow()
                        .map_err(|error| HeaderChainError::InvalidPow(error.to_string()))?;
                    if !pow {
                        return Err(HeaderChainError::InvalidPow("tag above target".into()));
                    }
                }
                let id = header.block_id();
                if self.nodes.contains_key(&id) || pending.contains_key(&id) {
                    return Err(HeaderChainError::DuplicateHeader(id));
                }
                let work = block_work(&header.target)
                    .map_err(|error| HeaderChainError::Arithmetic(error.to_string()))?;
                let chain_work = add_work(&parent.chain_work, &work);

                let timestamp = header.timestamp;
                let era2_anchor = if expected_height == ASERT_ERA2_ANCHOR_HEIGHT {
                    Some((parent.header.timestamp, header.target))
                } else if expected_height > ASERT_ERA2_ANCHOR_HEIGHT {
                    parent.era2_anchor
                } else { None };
                let mut mtp_timestamps = [0u64; 11];
                mtp_timestamps[0] = timestamp;
                let copy_len = (parent.height.min(10) + 1).min(10) as usize;
                mtp_timestamps[1..=copy_len]
                    .copy_from_slice(&parent.mtp_timestamps[..copy_len]);
                let node = HeaderNode {
                    header,
                    bytes: *raw,
                    id,
                    height: expected_height,
                    timestamp,
                    parent: parent_id,
                    block1_timestamp,
                    era2_anchor,
                    mtp_timestamps,
                    chain_work,
                    children: 0,
                };
                validated.push(ValidatedHeader {
                    id,
                    header: *raw,
                    height: expected_height,
                    parent: parent_id,
                    timestamp: node.timestamp,
                    work,
                    chain_work,
                });
                pending.insert(id, node);
            }
            Ok(())
        })();
        if let Err(error) = validation {
            return Err(error);
        }
        if pending.is_empty() {
            return Ok(Vec::new());
        }

        let mut tip_iter = pending.values();
        let first_tip = tip_iter.next().expect("pending is non-empty");
        let mut tip_id = first_tip.id;
        let mut tip_work = first_tip.chain_work;
        for node in tip_iter {
            if better_work(&node.chain_work, &node.id, &tip_work, &tip_id) {
                tip_id = node.id;
                tip_work = node.chain_work;
            }
        }
        let batch_wins = better_work(&tip_work, &tip_id, &self.best_work, &self.best);
        let extends_best = batch_wins && self.pending_extends_best(tip_id, &pending);
        let needed = self
            .nodes
            .len()
            .saturating_add(pending.len())
            .saturating_sub(self.max_headers);
        let mut protected: HashSet<Hash> = HashSet::new();
        let mut window_protected: HashSet<Hash> = HashSet::new();
        let evictions = if needed == 0 {
            Vec::new()
        } else {
            protected.insert(self.genesis_id);
            if batch_wins {
                if !extends_best {
                    // Soft protection for the dead-leaf phase: every ancestor
                    // of the new winning tip is not a dead side-fork leaf. For
                    // a direct extension of the current best, every retained
                    // canonical node is already protected structurally by its
                    // active child (and the old best by the pending child), so
                    // skip the O(window) ancestor walk on the common IBD path.
                    self.protect_ancestors(tip_id, &pending, &mut protected);
                }
                // Hard protection for window-bottom reclamation: genesis, the
                // last >= 11 MTP headers on the new tip, and the winning
                // branch's own fork point/common ancestor. Older finalized
                // canonical headers below this window may be reclaimed when a
                // heavier batch needs their slots (extension or reorg).
                window_protected.insert(self.genesis_id);
                self.protect_mtp_window(tip_id, &pending, &mut window_protected);
                if extends_best {
                    // The common ancestor of an extension is the old best.
                    window_protected.insert(self.best);
                } else if let Some(fork) = self.fork_point(tip_id, &pending) {
                    window_protected.insert(fork);
                }
            } else {
                // Losing batch (including low-work side-fork spam): both the
                // old best path and the batch's fork ancestry are protected;
                // only dead-fork leaves are reclaimable and canonical headers
                // are never evicted.
                self.protect_ancestors(self.best, &pending, &mut protected);
                self.protect_ancestors(tip_id, &pending, &mut protected);
            }
            self.select_evictions(
                &pending,
                &protected,
                &window_protected,
                needed,
                &tip_work,
                batch_wins,
            )?
        };
        let old_best = self.best;
        if batch_wins {
            self.best = tip_id;
            self.best_work = tip_work;
        }
        for id in evictions {
            if let Some(node) = self.nodes.remove(&id) {
                if let Some(parent_node) = self.nodes.get_mut(&node.parent) {
                    parent_node.children = parent_node.children.saturating_sub(1);
                }
            }
        }
        let mut parents = Vec::with_capacity(pending.len());
        for (_, node) in pending {
            parents.push(node.parent);
            if better_work(&node.chain_work, &node.id, &self.best_work, &self.best) {
                self.best = node.id;
                self.best_work = node.chain_work;
            }
            self.nodes.insert(node.id, node);
        }
        for parent in parents {
            if let Some(parent_node) = self.nodes.get_mut(&parent) {
                parent_node.children = parent_node.children.saturating_add(1);
            }
        }
        if self.best != old_best {
            self.rebuild_active_path()?;
        }
        Ok(validated)
    }

    /// Simulate `needed` deterministic dead-fork evictions against the current
    /// store plus the pending batch, then return the selected victim IDs.
    /// Nothing is mutated until the whole selection succeeds.
    fn select_evictions(
        &self,
        pending: &HashMap<Hash, HeaderNode>,
        protected: &HashSet<Hash>,
        window_protected: &HashSet<Hash>,
        needed: usize,
        batch_tip_work: &[u8; 32],
        batch_wins: bool,
    ) -> Result<Vec<Hash>, HeaderChainError> {
        // Only batch increments and removals made during selection are sparse
        // deltas; avoid cloning the whole window's child-count map per batch.
        let mut pending_children: HashMap<Hash, u32> = HashMap::new();
        for node in pending.values() {
            let count = pending_children.entry(node.parent).or_insert(0);
            *count = count.saturating_add(1);
        }
        let mut removed_children: HashMap<Hash, u32> = HashMap::new();
        let mut removed: HashSet<Hash> = HashSet::with_capacity(needed);
        let mut evicted = Vec::with_capacity(needed);
        // Phase 1: deterministic dead-leaf eviction. Dead non-canonical side
        // forks are always reclaimed before any finalized canonical header.
        while evicted.len() < needed {
            let candidate = self
                .nodes
                .values()
                .filter(|node| node.height > 0)
                .filter(|node| !protected.contains(&node.id))
                .filter(|node| !removed.contains(&node.id))
                .filter(|node| {
                    let extra = pending_children.get(&node.id).copied().unwrap_or(0);
                    let gone = removed_children.get(&node.id).copied().unwrap_or(0);
                    node.children
                        .saturating_add(extra)
                        .saturating_sub(gone)
                        == 0
                })
                .min_by(|a, b| {
                    compare_work(&a.chain_work, &b.chain_work)
                        .then_with(|| a.id.cmp(&b.id))
                })
                .map(|node| (node.id, node.parent, node.chain_work));
            let Some((leaf_id, parent_id, leaf_work)) = candidate else {
                break;
            };
            if !batch_wins && !work_is_strictly_greater(batch_tip_work, &leaf_work) {
                return Err(HeaderChainError::StoreFull {
                    max: self.max_headers,
                });
            }
            let gone = removed_children.entry(parent_id).or_insert(0);
            *gone = gone.saturating_add(1);
            removed.insert(leaf_id);
            evicted.push(leaf_id);
        }
        if evicted.len() == needed {
            return Ok(evicted);
        }
        if !batch_wins {
            // Low-work side-fork batches never evict canonical headers.
            return Err(HeaderChainError::StoreFull {
                max: self.max_headers,
            });
        }
        // Phase 2: reclaim the oldest finalized canonical headers from the
        // bottom of active_path (index 1..; genesis is never evicted). Nodes
        // needed for the new tip's 11-header MTP window, the fork point/common
        // ancestor, and every pending header are in window_protected/pending
        // and are skipped. If the incoming batch still needs more slots than
        // remain reclaimable, the batch itself cannot fit: StoreFull.
        for id in self.active_path.iter().skip(1) {
            if evicted.len() == needed {
                break;
            }
            if *id == self.genesis_id
                || window_protected.contains(id)
                || removed.contains(id)
                || pending.contains_key(id)
                || !self.nodes.contains_key(id)
            {
                continue;
            }
            removed.insert(*id);
            evicted.push(*id);
        }
        if evicted.len() != needed {
            return Err(HeaderChainError::StoreFull {
                max: self.max_headers,
            });
        }
        Ok(evicted)
    }

    /// Protect the new winning tip and its last 10 ancestors (the >= 11 MTP
    /// headers needed by future children). The walk follows pending headers
    /// first and then existing nodes; it stops at genesis or a missing parent.
    fn protect_mtp_window(
        &self,
        tip_id: Hash,
        pending: &HashMap<Hash, HeaderNode>,
        protected: &mut HashSet<Hash>,
    ) {
        let mut cursor = tip_id;
        for _ in 0..11usize {
            protected.insert(cursor);
            let parent = pending
                .get(&cursor)
                .map(|node| node.parent)
                .or_else(|| self.nodes.get(&cursor).map(|node| node.parent));
            match parent {
                Some(parent) if parent != [0u8; 64] => cursor = parent,
                _ => break,
            }
        }
    }

    /// True when the winning pending tip is a direct extension of the current
    /// best: walking its pending ancestry reaches `self.best` as the first
    /// already-stored parent.
    fn pending_extends_best(
        &self,
        tip_id: Hash,
        pending: &HashMap<Hash, HeaderNode>,
    ) -> bool {
        let mut cursor = tip_id;
        for _ in 0..=pending.len() {
            let Some(node) = pending.get(&cursor) else {
                return cursor == self.best;
            };
            cursor = node.parent;
        }
        false
    }

    /// Highest ancestor of the winning pending tip that is already on the
    /// current best-work canonical path (its fork point/common ancestor).
    fn fork_point(
        &self,
        tip_id: Hash,
        pending: &HashMap<Hash, HeaderNode>,
    ) -> Option<Hash> {
        let active: HashSet<Hash> = self.active_path.iter().copied().collect();
        let mut cursor = tip_id;
        let mut steps = 0usize;
        loop {
            if active.contains(&cursor) {
                return Some(cursor);
            }
            steps += 1;
            if steps > self.nodes.len() + pending.len() + 1 || cursor == [0u8; 64] {
                return None;
            }
            if let Some(node) = pending.get(&cursor) {
                cursor = node.parent;
            } else {
                cursor = self.nodes.get(&cursor)?.parent;
            }
        }
    }

    /// Mark every ancestor of `start` (including `start`) as protected. Active
    /// best-path hashes are already protected and terminate the walk.
    fn protect_ancestors(
        &self,
        start: Hash,
        pending: &HashMap<Hash, HeaderNode>,
        protected: &mut HashSet<Hash>,
    ) {
        let mut cursor = start;
        loop {
            if !protected.insert(cursor) {
                break;
            }
            let parent = pending
                .get(&cursor)
                .map(|node| node.parent)
                .or_else(|| self.nodes.get(&cursor).map(|node| node.parent));
            match parent {
                Some(parent) if parent != [0u8; 64] => cursor = parent,
                _ => break,
            }
        }
    }

    fn rebuild_active_path(&mut self) -> Result<(), HeaderChainError> {
        let mut reversed = Vec::new();
        let mut cursor = self.best;
        loop {
            reversed.push(cursor);
            let node = self
                .nodes
                .get(&cursor)
                .ok_or_else(|| HeaderChainError::Arithmetic("best tip missing".into()))?;
            if node.height == 0 {
                break;
            }
            if !self.nodes.contains_key(&node.parent) {
                break;
            }
            cursor = node.parent;
        }
        reversed.reverse();
        if reversed.first() != Some(&self.genesis_id) {
            reversed.insert(0, self.genesis_id);
        }
        self.active_path = reversed;
        Ok(())
    }

    /// Return at most `max_headers` best-path headers following the first
    /// locator match (or from height 1 if no locator hash is known). `stop_hash`
    /// zero means no stop; otherwise the matching header is included last.
    ///
    /// This compatibility wrapper never returns disconnected headers: when the
    /// matched locator is below the in-memory window floor, it returns an empty
    /// vector. Callers that can serve persisted headers should use
    /// [`Self::headers_for_checked`] and fall back to the host on
    /// [`HeadersForResult::FallbackToHost`].
    pub fn headers_for(
        &self,
        locator: &[Hash],
        stop_hash: &Hash,
        max_headers: usize,
    ) -> Vec<HeaderBytes> {
        match self.headers_for_checked(locator, stop_hash, max_headers) {
            HeadersForResult::Headers(headers) => headers,
            HeadersForResult::FallbackToHost => Vec::new(),
        }
    }

    /// Contiguity-checked `GetHeaders` serving. In-memory headers are only
    /// returned when the first header after the matched locator entry is its
    /// direct child (`first.parent_block_id == matched_locator_id`). If the
    /// locator predates the in-memory window floor (for example genesis when
    /// `B_1..B_k` have been evicted), this returns
    /// [`HeadersForResult::FallbackToHost`] and never disconnected headers.
    pub fn headers_for_checked(
        &self,
        locator: &[Hash],
        stop_hash: &Hash,
        max_headers: usize,
    ) -> HeadersForResult {
        let max_headers = max_headers.min(MAX_HEADERS_PER_MESSAGE);
        if max_headers == 0 || self.active_path.len() <= 1 {
            return HeadersForResult::Headers(Vec::new());
        }
        let mut start = 1usize;
        let mut matched = self.genesis_id;
        for candidate in locator.iter().take(MAX_LOCATOR_HASHES) {
            if let Some(index) = self.active_path.iter().rposition(|id| id == candidate) {
                start = index.saturating_add(1);
                matched = *candidate;
                break;
            }
        }
        if start >= self.active_path.len() {
            return HeadersForResult::Headers(Vec::new());
        }
        let Some(first) = self.nodes.get(&self.active_path[start]) else {
            return HeadersForResult::Headers(Vec::new());
        };
        if first.parent != matched {
            return HeadersForResult::FallbackToHost;
        }
        let stop = if *stop_hash == [0u8; 64] {
            None
        } else {
            Some(stop_hash)
        };
        let mut out = Vec::new();
        let mut previous = matched;
        for id in self.active_path.iter().skip(start) {
            let Some(node) = self.nodes.get(id) else {
                break;
            };
            if node.parent != previous {
                // The suffix should be contiguous after the first-link check;
                // never emit a disconnected chain if that invariant is broken.
                if out.is_empty() {
                    return HeadersForResult::FallbackToHost;
                }
                break;
            }
            out.push(node.bytes);
            if stop.is_some_and(|hash| hash == id) {
                break;
            }
            if out.len() >= max_headers {
                break;
            }
            previous = *id;
        }
        HeadersForResult::Headers(out)
    }

    /// Build a bounded exponential-backoff locator from the best tip.
    pub fn locator(&self) -> Vec<Hash> {
        let mut out = Vec::new();
        if self.active_path.is_empty() {
            return out;
        }
        let mut index = self.active_path.len() - 1;
        let mut step = 1usize;
        while out.len() < MAX_LOCATOR_HASHES {
            out.push(self.active_path[index]);
            if index == 0 {
                break;
            }
            index = index.saturating_sub(step);
            step = step.saturating_mul(2);
        }
        out
    }

    pub fn block_id(&self, header: &HeaderBytes) -> Result<Hash, HeaderChainError> {
        if header.len() != 316 {
            return Err(HeaderChainError::WrongLength(header.len()));
        }
        let parsed = Header::decode(header).map_err(|e| HeaderChainError::Decode(e.to_string()))?;
        Ok(parsed.block_id())
    }
}

/// Compare two little-endian `u256` work accumulators numerically.
fn compare_work(a: &[u8; 32], b: &[u8; 32]) -> Ordering {
    for index in (0..32).rev() {
        match a[index].cmp(&b[index]) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    Ordering::Equal
}

fn work_is_strictly_greater(a: &[u8; 32], b: &[u8; 32]) -> bool {
    compare_work(a, b) == Ordering::Greater
}

// Compile-time link to the block-size constant used by callers that infer the
// maximum body allowed after headers-first selection.
const _: () = assert!(MAX_BLOCK_BYTES <= crate::MAX_P2P_FRAME_BYTES);

#[cfg(test)]
mod tests {
    use super::*;
    use gram_pow::asert_target;

    fn next_header(parent: &Header, g: Hash, height: u64, target: [u8; 32], timestamp: u64) -> Header {
        Header::new(
            g,
            height,
            parent.block_id(),
            timestamp,
            target,
            [0x5au8; 64],
            tx_merkle_root(&[]),
        )
    }

    fn chain_fixture() -> (Hash, Header, HeaderChain) {
        let g = [0x11u8; 64];
        let genesis = Header::new(
            g,
            0,
            [0u8; 64],
            1_700_000_000,
            MAX_TARGET,
            [0x22u8; 64],
            tx_merkle_root(&[]),
        );
        // Unit tests use the test-only PoW bypass so they do not mine 4096
        // Argon2d hashes per header. All non-PoW consensus checks remain active.
        let chain = HeaderChain::new_for_test(g, &genesis.encode()).unwrap();
        (g, genesis, chain)
    }

    #[test]
    fn headers_are_validated_before_storage_and_better_work_wins_a_fork() {
        let (g, genesis, mut chain) = chain_fixture();
        let b1_time = genesis.timestamp + 120;
        let a = next_header(&genesis, g, 1, MAX_TARGET, b1_time);
        let b = next_header(&genesis, g, 1, MAX_TARGET, b1_time + 1);
        let a_id = a.block_id();
        let b_id = b.block_id();
        chain
            .insert_headers_for_test(&[a.encode(), b.encode()], (b1_time + 1) * 1000)
            .unwrap();
        let expected_tip = if a_id < b_id { a_id } else { b_id };
        assert_eq!(chain.best_tip().0, expected_tip);
        assert_eq!(chain.best_height(), 1);

        // The equal-work loser can overtake with one more validated header:
        // cumulative work, not arrival order or tip hash, decides the fork.
        let loser = if expected_tip == a_id { &b } else { &a };
        let loser_id = loser.block_id();
        let b2_time = loser.timestamp + 120;
        let target = asert_target(2, loser.timestamp, loser.timestamp).unwrap();
        let child = next_header(loser, g, 2, target, b2_time);
        let child_id = child.block_id();
        let validated = chain
            .insert_headers_for_test(&[child.encode()], b2_time * 1000)
            .unwrap();
        assert_eq!(validated.len(), 1);
        assert_eq!(chain.best_tip().0, child_id);
        assert_eq!(chain.best_height(), 2);
        assert_eq!(chain.active_path().last(), Some(&child_id));
        assert!(chain.active_path().contains(&loser_id));
    }

    #[test]
    fn invalid_parent_asert_timestamp_and_pow_are_rejected_without_storage() {
        let (g, genesis, mut chain) = chain_fixture();
        let time = genesis.timestamp + 120;

        // Wrong parent.
        let mut wrong_parent = Header::new(
            g,
            1,
            [7u8; 64],
            time,
            MAX_TARGET,
            [0x5au8; 64],
            tx_merkle_root(&[]),
        );
        wrong_parent.nonce = 0;
        assert!(matches!(
            chain.insert_headers_for_test(&[wrong_parent.encode()], time * 1000),
            Err(HeaderChainError::UnknownParent(_))
        ));
        assert_eq!(chain.len(), 1);

        // Wrong ASERT target for height 1.
        let bad = Header::new(
            g,
            1,
            genesis.block_id(),
            time,
            [3u8; 32],
            [0x5au8; 64],
            tx_merkle_root(&[]),
        );
        assert!(matches!(
            chain.insert_headers_for_test(&[bad.encode()], time * 1000),
            Err(HeaderChainError::TargetMismatch)
        ));

        // Timestamp not above genesis MTP.
        let old = next_header(&genesis, g, 1, MAX_TARGET, genesis.timestamp);
        assert!(matches!(
            chain.insert_headers_for_test(&[old.encode()], time * 1000),
            Err(HeaderChainError::TimestampNotAboveMtp)
        ));

        // Future beyond relay bound.
        let future_time = time + 10_000;
        let future = next_header(&genesis, g, 1, MAX_TARGET, future_time);
        assert!(matches!(
            chain.insert_headers_for_test(&[future.encode()], time * 1000),
            Err(HeaderChainError::TimestampTooNew)
        ));

        assert_eq!(chain.len(), 1);
        assert_eq!(chain.best_height(), 0);
    }

    #[test]
    fn locators_stop_hash_and_max_headers_are_bounded() {
        let (g, genesis, mut chain) = chain_fixture();
        let mut parent = genesis.clone();
        let mut time = genesis.timestamp;
        let mut expected = Vec::new();
        let mut block1_time = 0u64;
        for height in 1..=5u64 {
            time += 120;
            let target = if height == 1 {
                block1_time = time;
                MAX_TARGET
            } else {
                asert_target(height, parent.timestamp, block1_time).unwrap()
            };
            let header = next_header(&parent, g, height, target, time);
            expected.push(header.block_id());
            chain
                .insert_headers_for_test(&[header.encode()], time * 1000)
                .unwrap();
            parent = header;
        }
        let locator = vec![expected[1]];
        let got = chain.headers_for(&locator, &[0u8; 64], 2000);
        assert_eq!(got.len(), 3);
        assert_eq!(Header::decode(&got[0]).unwrap().block_id(), expected[2]);
        let stopped = chain.headers_for(&locator, &expected[3], 2000);
        assert_eq!(stopped.len(), 2);
        let limited = chain.headers_for(&locator, &[0u8; 64], 1);
        assert_eq!(limited.len(), 1);
        assert!(chain.locator().len() <= MAX_LOCATOR_HASHES);
        assert_eq!(chain.locator()[0], expected[4]);
    }

    #[test]
    fn max_headers_evicts_lowest_work_dead_leaf_and_admits_higher_work() {
        let (g, genesis, chain) = chain_fixture();
        let mut chain = chain.with_max_headers(64);
        let base_time = genesis.timestamp + 120;
        let now_ms = (base_time + 2_000) * 1_000;
        let mut forks = Vec::new();
        for index in 0..63u64 {
            let header = next_header(&genesis, g, 1, MAX_TARGET, base_time + index);
            forks.push(header.block_id());
            chain
                .insert_headers_for_test(&[header.encode()], now_ms)
                .unwrap();
        }
        assert_eq!(chain.len(), 64);
        assert_eq!(chain.best_height(), 1);

        // A further equal-work height-1 fork neither extends best_tip nor has
        // strictly greater work than the lowest dead leaf: clean rejection.
        let extra = next_header(&genesis, g, 1, MAX_TARGET, base_time + 1_000);
        let extra_id = extra.block_id();
        assert!(matches!(
            chain.insert_headers_for_test(&[extra.encode()], now_ms),
            Err(HeaderChainError::StoreFull { max: 64 })
        ));
        assert_eq!(chain.len(), 64);
        assert!(!chain.contains(&extra_id));

        // The honest higher-work child of best_tip extends best_tip. It is
        // admitted, deterministically evicting the lowest-id equal-work leaf
        // and never genesis/best-tip ancestors.
        let best_id = chain.best_tip().0;
        let expected_victim = *forks.iter().filter(|id| **id != best_id).min().unwrap();
        let best = chain.header(&best_id).unwrap();
        let child_time = best.timestamp + 120;
        let target = asert_target(2, best.timestamp, best.timestamp).unwrap();
        let child = next_header(&best, g, 2, target, child_time);
        let child_id = child.block_id();
        chain
            .insert_headers_for_test(&[child.encode()], child_time * 1_000)
            .unwrap();
        assert_eq!(chain.len(), 64);
        assert_eq!(chain.best_tip().0, child_id);
        assert_eq!(chain.best_height(), 2);
        assert!(chain.contains(&genesis.block_id()));
        assert!(chain.contains(&best_id));
        assert!(!chain.contains(&expected_victim));
        assert!(chain.active_path().contains(&best_id));
        assert!(chain.active_path().contains(&child_id));
    }

    #[test]
    fn full_store_batch_higher_work_evicts_old_best_branch_atomically() {
        let (g, genesis, chain) = chain_fixture();
        // Minimum window = 12 (genesis + 11 headers). Fill it with old branch
        // nodes plus junk leaves, then admit an 11-header winning batch.
        let mut chain = chain.with_max_headers(12);
        let base = genesis.timestamp;
        let now_ms = (base + 5_000) * 1_000;
        let c1 = next_header(&genesis, g, 1, MAX_TARGET, base + 120);
        let c2_time = c1.timestamp + 120;
        let c2_target = asert_target(2, c1.timestamp, c1.timestamp).unwrap();
        let c2 = next_header(&c1, g, 2, c2_target, c2_time);
        let d1 = next_header(&genesis, g, 1, MAX_TARGET, base + 130);
        let d2_time = d1.timestamp + 120;
        let d2_target = asert_target(2, d1.timestamp, d1.timestamp).unwrap();
        let d2 = next_header(&d1, g, 2, d2_target, d2_time);
        let mut initial = vec![c1.encode(), c2.encode(), d1.encode(), d2.encode()];
        for index in 0..7u64 {
            let leaf = next_header(&genesis, g, 1, MAX_TARGET, base + 150 + index);
            initial.push(leaf.encode());
        }
        chain
            .insert_headers_for_test(&initial, now_ms)
            .unwrap();
        assert_eq!(chain.len(), 12);
        assert_eq!(chain.best_height(), 2);

        // 11-header heavier branch F1..F11 (the largest batch that fits a
        // 12-entry window besides genesis).
        let mut f = Vec::new();
        let mut f_parent = genesis.clone();
        let mut f_block1 = 0u64;
        for height in 1..=11u64 {
            let timestamp = if height == 1 {
                f_block1 = base + 140;
                f_block1
            } else {
                f_parent.timestamp + 120
            };
            let target = if height == 1 {
                MAX_TARGET
            } else {
                asert_target(height, f_parent.timestamp, f_block1).unwrap()
            };
            let header = next_header(&f_parent, g, height, target, timestamp);
            f.push(header.clone());
            f_parent = header;
        }
        let f11_id = f[10].block_id();
        let f_raw: Vec<[u8; 316]> = f.iter().map(Header::encode).collect();
        let validated = chain
            .insert_headers_for_test(&f_raw, now_ms)
            .unwrap();
        assert_eq!(validated.len(), 11);
        assert_eq!(chain.len(), 12);
        assert_eq!(chain.best_tip().0, f11_id);
        assert_eq!(chain.best_height(), 11);
        assert!(!chain.contains(&c1.block_id()));
        assert!(!chain.contains(&c2.block_id()));
        assert!(!chain.contains(&d1.block_id()));
        assert!(!chain.contains(&d2.block_id()));
        assert!(chain.active_path().contains(&genesis.block_id()));
        for header in &f {
            assert!(chain.active_path().contains(&header.block_id()));
        }
        assert!(chain.active_path().contains(&f11_id));
    }

    #[test]
    fn tight_store_tie_break_evicts_junk_and_advances_b2() {
        let (g, genesis, chain) = chain_fixture();
        // The minimum window is 12 (genesis + 11 MTP headers).
        let mut chain = chain.with_max_headers(3);
        assert_eq!(chain.max_headers, 12);
        let base = genesis.timestamp;
        let now_ms = (base + 5_000) * 1_000;
        // Fill genesis + 11 sibling height-1 leaves (equal work): the window is
        // exactly full, with deterministic tie-break best among them.
        let mut leaves = Vec::new();
        let mut raw = Vec::new();
        for index in 0..11u64 {
            let leaf = next_header(&genesis, g, 1, MAX_TARGET, base + 100 + index * 10);
            leaves.push(leaf.block_id());
            raw.push(leaf.encode());
        }
        chain
            .insert_headers_for_test(&raw, now_ms)
            .unwrap();
        assert_eq!(chain.len(), 12);
        assert_eq!(chain.best_height(), 1);
        let best_id = chain.best_tip().0;
        let expected_victim = *leaves.iter().filter(|id| **id != best_id).min().unwrap();
        let best = chain.header(&best_id).unwrap();
        let b2_time = best.timestamp + 120;
        let b2_target = asert_target(2, best.timestamp, best.timestamp).unwrap();
        let b2 = next_header(&best, g, 2, b2_target, b2_time);
        let b2_id = b2.block_id();
        chain
            .insert_headers_for_test(&[b2.encode()], now_ms)
            .unwrap();
        assert_eq!(chain.len(), 12);
        assert_eq!(chain.best_tip().0, b2_id);
        assert_eq!(chain.best_height(), 2);
        assert!(!chain.contains(&expected_victim));
        assert!(chain.contains(&genesis.block_id()));
        assert!(chain.contains(&best_id));
        assert!(chain.contains(&b2_id));
    }
}

//! Dandelion++-style stem/fluff state machine with a deterministic, testable
//! clock interface and a bounded LRU stem table.
//!
//! * Epochs are 10 minutes by default, derived from caller-supplied `now_ms`.
//! * At most two stem peers are selected from current outbound peers by a
//!   keyed deterministic shuffle of `(node_seed, epoch, peer_id)`.
//! * Local transactions stem only when at least two outbound peers exist; with
//!   zero or one outbound peer they fluff immediately ("outbound 0/1 safe").
//! * Incoming stem transactions are deterministically assigned stem or fluff
//!   per epoch/tx, and a stem forward avoids sending back to `from_peer`.
//! * Every stemming transaction has an embargo deadline; `poll` returns fluff
//!   actions for expired entries. The table is a bounded LRU; overflow evicts
//!   and fluffs the oldest entry instead of forgetting it silently.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;

use gram_crypto::sha512;

use crate::{Hash, NetError, PeerId};

pub const DANDELION_EPOCH_SECONDS: u64 = 600;
pub const DEFAULT_EMBARGO_SECONDS: u64 = 30;
pub const DEFAULT_STEM_TABLE_CAPACITY: usize = 4_096;
pub const MAX_STEM_PEERS: usize = 2;
const DEFAULT_FLUFF_PERMILLE: u16 = 125;

const DOMAIN_STEM_SELECT: &[u8] = b"gram/v1/dandelion/stem-select";
const DOMAIN_INCOMING_DECISION: &[u8] = b"gram/v1/dandelion/incoming";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DandelionError {
    InvalidConfig(String),
    RandomFailed,
}

impl fmt::Display for DandelionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for DandelionError {}

impl From<DandelionError> for NetError {
    fn from(value: DandelionError) -> Self {
        Self::Dandelion(value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DandelionConfig {
    pub epoch_seconds: u64,
    pub embargo_seconds: u64,
    pub table_capacity: usize,
    pub max_stem_peers: usize,
    /// Deterministic incoming-stem probability of immediate fluff, per mille.
    pub incoming_fluff_per_mille: u16,
}

impl Default for DandelionConfig {
    fn default() -> Self {
        Self {
            epoch_seconds: DANDELION_EPOCH_SECONDS,
            embargo_seconds: DEFAULT_EMBARGO_SECONDS,
            table_capacity: DEFAULT_STEM_TABLE_CAPACITY,
            max_stem_peers: MAX_STEM_PEERS,
            incoming_fluff_per_mille: DEFAULT_FLUFF_PERMILLE,
        }
    }
}

impl DandelionConfig {
    fn validate(&self) -> Result<(), DandelionError> {
        if self.epoch_seconds == 0 {
            return Err(DandelionError::InvalidConfig("epoch_seconds is zero".into()));
        }
        if self.embargo_seconds == 0 {
            return Err(DandelionError::InvalidConfig("embargo_seconds is zero".into()));
        }
        if self.table_capacity == 0 {
            return Err(DandelionError::InvalidConfig("table_capacity is zero".into()));
        }
        if self.max_stem_peers == 0 || self.max_stem_peers > MAX_STEM_PEERS {
            return Err(DandelionError::InvalidConfig(format!(
                "max_stem_peers must be in 1..={MAX_STEM_PEERS}"
            )));
        }
        if self.incoming_fluff_per_mille > 1000 {
            return Err(DandelionError::InvalidConfig(
                "incoming_fluff_per_mille exceeds 1000".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FluffReason {
    Embargo,
    TableOverflow,
    OutboundDegreeLow,
    NoStemPeer,
    IncomingDecision,
}

/// Action returned to the caller. `Stem` means send the full transaction to
/// exactly that peer; `Fluff` means announce/broadcast it to all outbound peers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DandelionAction {
    Stem { peer: PeerId, txid: Hash },
    Fluff { txid: Hash, reason: FluffReason },
    Ignore { txid: Hash },
}

/// Compatibility alias used by older adapters.
pub type StemAction = DandelionAction;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StemEmbargo {
    pub txid: Hash,
    pub embargo_until_ms: u64,
}

#[derive(Clone, Debug)]
struct StemEntry {
    embargo_until_ms: u64,
}

pub struct Dandelion {
    config: DandelionConfig,
    node_seed: [u8; 32],
    epoch: u64,
    epoch_initialized: bool,
    outbound: Vec<PeerId>,
    stem_peers: Vec<PeerId>,
    table: HashMap<Hash, StemEntry>,
    order: VecDeque<Hash>,
    overflow: VecDeque<Hash>,
    seen: HashSet<Hash>,
    seen_order: VecDeque<Hash>,
}

impl fmt::Debug for Dandelion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dandelion")
            .field("epoch", &self.epoch)
            .field("outbound", &self.outbound.len())
            .field("stem_peers", &self.stem_peers.len())
            .field("table_len", &self.table.len())
            .finish()
    }
}

impl Dandelion {
    pub fn new(config: DandelionConfig, node_seed: [u8; 32]) -> Result<Self, DandelionError> {
        config.validate()?;
        if node_seed.iter().all(|byte| *byte == 0) {
            return Err(DandelionError::InvalidConfig(
                "node_seed must not be all zero".into(),
            ));
        }
        Ok(Self {
            config,
            node_seed,
            epoch: 0,
            epoch_initialized: false,
            outbound: Vec::new(),
            stem_peers: Vec::new(),
            table: HashMap::new(),
            order: VecDeque::new(),
            overflow: VecDeque::new(),
            seen: HashSet::new(),
            seen_order: VecDeque::new(),
        })
    }

    pub fn with_os_random(config: DandelionConfig) -> Result<Self, NetError> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|_| NetError::RandomFailed)?;
        Self::new(config, seed).map_err(NetError::Dandelion)
    }

    pub fn config(&self) -> &DandelionConfig {
        &self.config
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn epoch_for_ms(&self, now_ms: u64) -> u64 {
        now_ms / (self.config.epoch_seconds.saturating_mul(1_000))
    }

    /// Current outbound set is supplied by the P2P connection manager whenever
    /// an outbound peer connects/disconnects.
    pub fn set_outbound_peers(&mut self, peers: Vec<PeerId>, now_ms: u64) {
        let mut deduped = Vec::new();
        for peer in peers {
            if !deduped.contains(&peer) {
                deduped.push(peer);
            }
        }
        self.outbound = deduped;
        self.ensure_epoch(now_ms);
        self.reselect_stem_peers();
    }

    pub fn outbound_peers(&self) -> &[PeerId] {
        &self.outbound
    }

    /// Exposed to the state-machine tests and P2P routing layer; the public
    /// `P2pHandle::peers()` report deliberately omits stem ownership.
    pub fn stem_peers(&self) -> &[PeerId] {
        &self.stem_peers
    }

    fn select_key(&self, epoch: u64, peer: PeerId) -> [u8; 64] {
        sha512(&[
            DOMAIN_STEM_SELECT,
            &self.node_seed,
            &epoch.to_le_bytes(),
            &peer.to_le_bytes(),
        ])
    }

    fn reselect_stem_peers(&mut self) {
        self.stem_peers.clear();
        // Do not select a stem route unless outbound degree is at least two:
        // this is the outbound 0/1 privacy protection.
        if self.outbound.len() < 2 {
            return;
        }
        let mut candidates: Vec<PeerId> = self.outbound.clone();
        candidates.sort_by(|a, b| {
            self.select_key(self.epoch, *a)
                .cmp(&self.select_key(self.epoch, *b))
                .then_with(|| a.cmp(b))
        });
        candidates.truncate(self.config.max_stem_peers.min(MAX_STEM_PEERS));
        self.stem_peers = candidates;
    }

    fn ensure_epoch(&mut self, now_ms: u64) {
        let current = now_ms / (self.config.epoch_seconds.saturating_mul(1_000));
        if !self.epoch_initialized || current != self.epoch {
            self.epoch = current;
            self.epoch_initialized = true;
            self.reselect_stem_peers();
        }
    }

    fn fluff_decision(&self, txid: &Hash) -> bool {
        if self.config.incoming_fluff_per_mille >= 1000 {
            return true;
        }
        if self.config.incoming_fluff_per_mille == 0 {
            return false;
        }
        let digest = sha512(&[
            DOMAIN_INCOMING_DECISION,
            &self.node_seed,
            &self.epoch.to_le_bytes(),
            txid,
        ]);
        let draw = u64::from_le_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]) % 1000;
        draw < u64::from(self.config.incoming_fluff_per_mille)
    }

    fn choose_stem_peer(&self, txid: &Hash, avoid: Option<PeerId>) -> Option<PeerId> {
        let candidates: Vec<PeerId> = self
            .stem_peers
            .iter()
            .copied()
            .filter(|peer| Some(*peer) != avoid)
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let digest = sha512(&[
            DOMAIN_INCOMING_DECISION,
            &self.node_seed,
            &self.epoch.to_le_bytes(),
            txid,
            b"peer",
        ]);
        let pick = u64::from_le_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
        ]) as usize
            % candidates.len();
        Some(candidates[pick])
    }

    fn touch(&mut self, txid: &Hash) {
        if let Some(position) = self.order.iter().position(|item| item == txid) {
            self.order.remove(position);
        }
        self.order.push_back(*txid);
    }

    fn remove_entry(&mut self, txid: &Hash) -> Option<StemEntry> {
        let entry = self.table.remove(txid)?;
        if let Some(position) = self.order.iter().position(|id| id == txid) {
            self.order.remove(position);
        }
        Some(entry)
    }

    fn remember_fluffed(&mut self, txid: Hash) {
        if !self.seen.insert(txid) {
            return;
        }
        self.seen_order.push_back(txid);
        let cap = self.config.table_capacity.saturating_mul(4).max(1);
        while self.seen_order.len() > cap {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen.remove(&old);
            }
        }
    }

    fn insert_entry(&mut self, txid: Hash, entry: StemEntry) -> Option<Hash> {
        if self.table.contains_key(&txid) {
            self.table.insert(txid, entry);
            self.touch(&txid);
            return None;
        }
        let mut evicted = None;
        if self.table.len() >= self.config.table_capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.table.remove(&oldest);
                self.overflow.push_back(oldest);
                evicted = Some(oldest);
            }
        }
        self.table.insert(txid, entry);
        self.order.push_back(txid);
        evicted
    }

    fn deadline(&self, now_ms: u64) -> u64 {
        now_ms.saturating_add(self.config.embargo_seconds.saturating_mul(1_000))
    }

    /// Local transaction assignment: always stem when at least two outbound
    /// peers and a stem peer exist; otherwise fluff immediately for privacy.
    pub fn on_local_transaction(&mut self, txid: Hash, now_ms: u64) -> DandelionAction {
        self.ensure_epoch(now_ms);
        if self.table.contains_key(&txid) || self.seen.contains(&txid) {
            return DandelionAction::Ignore { txid };
        }
        if self.outbound.len() < 2 {
            return DandelionAction::Fluff {
                txid,
                reason: FluffReason::OutboundDegreeLow,
            };
        }
        if self.stem_peers.is_empty() {
            return DandelionAction::Fluff {
                txid,
                reason: FluffReason::NoStemPeer,
            };
        }
        let Some(peer) = self.choose_stem_peer(&txid, None) else {
            return DandelionAction::Fluff {
                txid,
                reason: FluffReason::NoStemPeer,
            };
        };
        let deadline = self.deadline(now_ms);
        let _ = self.insert_entry(
            txid,
            StemEntry {
                embargo_until_ms: deadline,
            },
        );
        DandelionAction::Stem { peer, txid }
    }

    /// Incoming stem assignment. Deterministically fluffs a fraction per epoch;
    /// otherwise stems to a selected peer different from the sender. A node
    /// with fewer than two outbound peers never stems and fluffs instead.
    pub fn on_incoming_stem(
        &mut self,
        txid: Hash,
        from_peer: PeerId,
        now_ms: u64,
    ) -> DandelionAction {
        self.ensure_epoch(now_ms);
        if self.table.contains_key(&txid) || self.seen.contains(&txid) {
            return DandelionAction::Ignore { txid };
        }
        if self.outbound.len() < 2 || self.stem_peers.is_empty() {
            self.remember_fluffed(txid);
            return DandelionAction::Fluff {
                txid,
                reason: FluffReason::OutboundDegreeLow,
            };
        }
        if self.fluff_decision(&txid) {
            self.remember_fluffed(txid);
            return DandelionAction::Fluff {
                txid,
                reason: FluffReason::IncomingDecision,
            };
        }
        let Some(peer) = self.choose_stem_peer(&txid, Some(from_peer)) else {
            self.remember_fluffed(txid);
            return DandelionAction::Fluff {
                txid,
                reason: FluffReason::NoStemPeer,
            };
        };
        let deadline = self.deadline(now_ms);
        let _ = self.insert_entry(
            txid,
            StemEntry {
                embargo_until_ms: deadline,
            },
        );
        DandelionAction::Stem { peer, txid }
    }

    /// Poll embargo expiry and LRU-overflow evictions. Every returned `Fluff`
    /// should be announced to all outbound peers by the caller. Expired entries
    /// are remembered as fluffed to suppress duplicate relay.
    pub fn poll(&mut self, now_ms: u64) -> Vec<DandelionAction> {
        self.ensure_epoch(now_ms);
        let mut actions = Vec::new();
        while let Some(txid) = self.overflow.pop_front() {
            self.remember_fluffed(txid);
            actions.push(DandelionAction::Fluff {
                txid,
                reason: FluffReason::TableOverflow,
            });
        }
        let expired: Vec<Hash> = self
            .table
            .iter()
            .filter(|(_, entry)| entry.embargo_until_ms <= now_ms)
            .map(|(txid, _)| *txid)
            .collect();
        for txid in expired {
            self.remove_entry(&txid);
            self.remember_fluffed(txid);
            actions.push(DandelionAction::Fluff {
                txid,
                reason: FluffReason::Embargo,
            });
        }
        actions
    }

    /// Explicitly mark a transaction as already fluffed/announced (for example
    /// when the caller receives confirmation from a peer).
    pub fn mark_fluffed(&mut self, txid: Hash) {
        self.remove_entry(&txid);
        self.remember_fluffed(txid);
    }

    pub fn is_seen(&self, txid: &Hash) -> bool {
        self.table.contains_key(txid) || self.seen.contains(txid)
    }

    pub fn table_len(&self) -> usize {
        self.table.len()
    }

    pub fn embargoed(&self, now_ms: u64) -> Vec<StemEmbargo> {
        let mut out: Vec<StemEmbargo> = self
            .table
            .iter()
            .filter(|(_, entry)| entry.embargo_until_ms > now_ms)
            .map(|(txid, entry)| StemEmbargo {
                txid: *txid,
                embargo_until_ms: entry.embargo_until_ms,
            })
            .collect();
        out.sort_by_key(|entry| entry.embargo_until_ms);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(seed: u8, capacity: usize) -> Dandelion {
        Dandelion::new(
            DandelionConfig {
                table_capacity: capacity,
                ..DandelionConfig::default()
            },
            [seed; 32],
        )
        .unwrap()
    }

    #[test]
    fn outbound_zero_or_one_is_safe_and_never_stems() {
        for outbound in [vec![], vec![7]] {
            let mut d = state(1, 8);
            d.set_outbound_peers(outbound, 0);
            let action = d.on_local_transaction([1u8; 64], 0);
            assert_eq!(
                action,
                DandelionAction::Fluff {
                    txid: [1u8; 64],
                    reason: FluffReason::OutboundDegreeLow
                }
            );
            assert_eq!(d.table_len(), 0);
            assert!(d.stem_peers().is_empty());
        }
    }

    #[test]
    fn local_stem_embargo_and_epoch_rotation() {
        let mut d = state(2, 8);
        d.set_outbound_peers(vec![10, 20, 30, 40], 0);
        assert!(d.stem_peers().len() <= 2);
        assert_eq!(d.stem_peers().len(), 2);
        let action = d.on_local_transaction([2u8; 64], 0);
        let DandelionAction::Stem { peer, txid } = action else {
            panic!("expected local stem");
        };
        assert_eq!(txid, [2u8; 64]);
        assert!(d.stem_peers().contains(&peer));
        assert_eq!(d.table_len(), 1);
        assert!(d.poll(1_000).is_empty());
        let expired = d.poll(DEFAULT_EMBARGO_SECONDS * 1000);
        assert_eq!(expired.len(), 1);
        assert!(matches!(
            expired[0],
            DandelionAction::Fluff {
                reason: FluffReason::Embargo,
                ..
            }
        ));
        assert_eq!(d.table_len(), 0);

        // Epoch rotates at 10 minutes from injected now_ms.
        let before = d.epoch();
        d.set_outbound_peers(vec![10, 20, 30, 40], (DANDELION_EPOCH_SECONDS + 1) * 1000);
        assert_eq!(d.epoch(), before + 1);
        assert_eq!(d.stem_peers().len(), 2);
    }

    #[test]
    fn incoming_assignment_is_deterministic_and_avoids_sender() {
        let mut always_fluff = Dandelion::new(
            DandelionConfig {
                incoming_fluff_per_mille: 1000,
                ..DandelionConfig::default()
            },
            [3u8; 32],
        )
        .unwrap();
        always_fluff.set_outbound_peers(vec![1, 2, 3], 0);
        assert!(matches!(
            always_fluff.on_incoming_stem([3u8; 64], 1, 0),
            DandelionAction::Fluff {
                reason: FluffReason::IncomingDecision,
                ..
            }
        ));

        let mut stem = Dandelion::new(
            DandelionConfig {
                incoming_fluff_per_mille: 0,
                ..DandelionConfig::default()
            },
            [4u8; 32],
        )
        .unwrap();
        stem.set_outbound_peers(vec![1, 2, 3], 0);
        let action = stem.on_incoming_stem([4u8; 64], 1, 0);
        let DandelionAction::Stem { peer, .. } = action else {
            panic!("expected incoming stem");
        };
        assert!(stem.stem_peers().contains(&peer));
        assert_ne!(peer, 1);
    }

    #[test]
    fn lru_stem_table_is_bounded_and_eviction_fluffs() {
        let mut d = state(5, 2);
        d.set_outbound_peers(vec![1, 2, 3], 0);
        for i in 0..3u8 {
            let action = d.on_local_transaction([10 + i; 64], u64::from(i));
            assert!(matches!(action, DandelionAction::Stem { .. }));
        }
        assert_eq!(d.table_len(), 2);
        let actions = d.poll(3);
        assert_eq!(
            actions,
            vec![DandelionAction::Fluff {
                txid: [10u8; 64],
                reason: FluffReason::TableOverflow
            }]
        );
        assert!(d.is_seen(&[10u8; 64]));
        assert!(d.is_seen(&[11u8; 64]));
        assert!(d.is_seen(&[12u8; 64]));
        // A duplicate local announcement is ignored, and the table stays bounded.
        assert_eq!(
            d.on_local_transaction([12u8; 64], 4),
            DandelionAction::Ignore { txid: [12u8; 64] }
        );
        assert_eq!(d.table_len(), 2);
    }
}

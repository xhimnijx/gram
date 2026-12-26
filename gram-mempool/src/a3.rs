#![forbid(unsafe_code)]

//! Deterministic Phase A3 mempool policy.
//!
//! This module is intentionally independent of storage and of any proof
//! backend. `gram-pow` supplies the frozen transaction-kind checks and
//! `gram-tx` supplies the canonical statement/txid encodings. A caller
//! implements [`ChainView`] from the active canonical store; time is supplied
//! only through [`Clock`]. There is no wall-clock read, randomness, or
//! background task in this module.
//!
//! Proof receipts are keyed by the exact tuple
//! `(txid, SHA-512(statement), SHA-512(proof))`. The cache contains no proof
//! bytes and never makes a different statement/proof valid. A cache hit may
//! skip `ProofVerifier`, but it never skips static, canonical-state, fee,
//! expiry, anchor, conflict, or capacity checks.
//!
//! Disconnected-block transactions go only to [`Mempool::on_block_disconnect`]'s
//! bounded orphan LRU. They are never inserted into the proof queue there.
//! [`Mempool::resurrect_block`] re-admits only still-valid, conflict-free
//! transactions whose exact proof receipt is cached, ordered by fee rate and
//! txid, and capped per disconnected block.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

use gram_pow::{
    validate_normal_ciphertext, validate_turnstile_exit, ExitOpening, PowError,
    CANONICAL_PROOF_BYTES, MAX_BLOCK_BYTES, MAX_REGULAR_TXS,
};
use gram_tx::{ProofVerifier, ProofVerifyError, Transaction, TxError};
use gram_types::{Hash, MAX_FEE, MIN_FEE};
use sha2::{Digest as _, Sha512};

use crate::RateKey;

/// Exact cap on proof-verification receipts. Kept as a named constant so the
/// default cannot drift silently.
pub const RECEIPT_CACHE_CAP: usize = 8_192;
/// Exact cap on disconnected-block transactions awaiting resurrection.
pub const ORPHAN_POOL_CAP: usize = 512;
/// Maximum resurrected transactions per disconnected block.
pub const ORPHAN_BUDGET_PER_BLOCK: usize = 32;
/// Maximum queued plus in-flight proofs for one peer.
pub const PEER_PROOF_LIMIT: usize = 8;
/// Per-peer token-bucket burst.
pub const PEER_TOKEN_BURST: u32 = 8;
/// Per-peer tokens refilled per token period.
pub const PEER_REFILL_TOKENS: u32 = 1;
/// Node-global token-bucket burst (proof starts per period).
pub const GLOBAL_TOKEN_BURST: u32 = 32;
/// Node-global tokens refilled per token period.
pub const GLOBAL_REFILL_TOKENS: u32 = 32;
/// Token refill period in logical seconds.
pub const TOKEN_PERIOD_SECS: u64 = 10;
/// Minimum canonical blocks between two re-proofs of one txid.
pub const REPROOF_COOLDOWN_BLOCKS: u64 = 6;
/// Hard bound on the bounded "already seen" history.
pub const SEEN_HISTORY_CAP: usize = 16_384;
/// Hard bound on tracked peer buckets.
pub const MAX_TRACKED_PEERS: usize = 256;

/// Maximum canonical proof wire bytes. Same frozen value as `gram-pow`.
pub const CANONICAL_PROOF_LEN: usize = CANONICAL_PROOF_BYTES;
/// Maximum encoded regular transaction size accepted by the mempool.
pub const MAX_MEMPOOL_TX_BYTES: usize = gram_tx::TX_FIXED_OVERHEAD + 4 + CANONICAL_PROOF_BYTES;

/// Caller-supplied deterministic time source. Implementations must be
/// monotonic; a backwards step simply yields no refill.
pub trait Clock {
    /// Logical seconds. The mempool never reads the host clock.
    fn now_secs(&self) -> u64;
}

/// Explicit deterministic clock for tests and replay.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManualClock {
    now_secs: u64,
}

impl ManualClock {
    pub const fn new(now_secs: u64) -> Self {
        Self { now_secs }
    }

    pub fn advance_secs(&mut self, delta: u64) {
        self.now_secs = self.now_secs.saturating_add(delta);
    }

    pub fn set(&mut self, now_secs: u64) {
        self.now_secs = now_secs;
    }
}

impl Clock for ManualClock {
    fn now_secs(&self) -> u64 {
        self.now_secs
    }
}

/// The canonical-chain questions the mempool needs answered. A production
/// adapter should read a single committed snapshot so all answers in one call
/// refer to the same new tip.
pub trait ChainView {
    /// Canonical chain identity (`g_pool0`), compared with `tx.chain_id`.
    fn g_pool0(&self) -> Hash;
    /// Height of the current canonical tip.
    fn tip_height(&self) -> u64;
    /// True iff the nullifier is spent on the active canonical chain.
    fn is_nullifier_spent(&self, nullifier: &Hash) -> bool;
    /// True iff a canonical note/effect already owns this commitment.
    fn is_known_commitment(&self, commitment: &Hash) -> bool;
    /// True iff the anchor is in the parent's last 2,000 commitment roots.
    fn anchor_allowed(&self, anchor: &Hash) -> bool;
    /// True iff a regular transaction with this txid is canonical/confirmed.
    fn is_confirmed_txid(&self, txid: &Hash) -> bool;
}

/// Protocol-selected regular transaction kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxKind {
    Normal,
    TurnstileExit,
}

/// A canonical regular transaction plus the protocol-selected kind and, for
/// TurnstileExit only, its two public openings. These are the same three pieces
/// stored by `gram-storage::BlockTransaction`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MempoolTx {
    pub tx: Transaction,
    pub kind: TxKind,
    pub exit_openings: Option<[ExitOpening; 2]>,
}

impl MempoolTx {
    pub fn normal(tx: Transaction) -> Self {
        Self {
            tx,
            kind: TxKind::Normal,
            exit_openings: None,
        }
    }

    pub fn turnstile_exit(tx: Transaction, openings: [ExitOpening; 2]) -> Self {
        Self {
            tx,
            kind: TxKind::TurnstileExit,
            exit_openings: Some(openings),
        }
    }

    pub fn txid(&self) -> Hash {
        self.tx.txid()
    }

    pub fn encoded_len(&self) -> usize {
        gram_tx::TX_FIXED_OVERHEAD
            .saturating_add(4)
            .saturating_add(self.tx.proof.len())
    }
}

/// Exact proof receipt key: `(txid, SHA-512(statement), SHA-512(proof))`.
/// No other data participates in cache identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReceiptKey {
    pub txid: Hash,
    pub statement_sha512: [u8; 64],
    pub proof_sha512: [u8; 64],
}

impl ReceiptKey {
    pub fn from_hashes(txid: Hash, statement_sha512: [u8; 64], proof_sha512: [u8; 64]) -> Self {
        Self {
            txid,
            statement_sha512,
            proof_sha512,
        }
    }

    pub fn new(txid: Hash, statement: &[u8], proof: &[u8]) -> Self {
        let statement_sha512 = sha512_64(statement);
        let proof_sha512 = sha512_64(proof);
        Self {
            txid,
            statement_sha512,
            proof_sha512,
        }
    }

    pub fn for_transaction(txid: Hash, tx: &Transaction) -> Self {
        Self::new(txid, &tx.statement(), &tx.proof)
    }
}

fn sha512_64(bytes: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(&Sha512::digest(bytes));
    out
}

/// Phase A3 mempool configuration. Defaults are the exact spec/assignment
/// caps; tests and embedding policy may tune the limits explicitly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MempoolConfig {
    pub max_accepted_transactions: usize,
    pub max_accepted_bytes: usize,
    pub max_receipts: usize,
    pub max_orphans: usize,
    pub orphan_budget_per_block: usize,
    pub peer_proof_limit: usize,
    pub peer_token_burst: u32,
    pub peer_refill_tokens: u32,
    pub global_token_burst: u32,
    pub global_refill_tokens: u32,
    pub token_period_secs: u64,
    pub reproof_cooldown_blocks: u64,
    pub max_tracked_peers: usize,
    pub max_seen: usize,
}

impl Default for MempoolConfig {
    fn default() -> Self {
        Self {
            max_accepted_transactions: 64,
            max_accepted_bytes: 16 * 1024 * 1024,
            max_receipts: RECEIPT_CACHE_CAP,
            max_orphans: ORPHAN_POOL_CAP,
            orphan_budget_per_block: ORPHAN_BUDGET_PER_BLOCK,
            peer_proof_limit: PEER_PROOF_LIMIT,
            peer_token_burst: PEER_TOKEN_BURST,
            peer_refill_tokens: PEER_REFILL_TOKENS,
            global_token_burst: GLOBAL_TOKEN_BURST,
            global_refill_tokens: GLOBAL_REFILL_TOKENS,
            token_period_secs: TOKEN_PERIOD_SECS,
            reproof_cooldown_blocks: REPROOF_COOLDOWN_BLOCKS,
            max_tracked_peers: MAX_TRACKED_PEERS,
            max_seen: SEEN_HISTORY_CAP,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MempoolError {
    Transaction(TxError),
    Pow(PowError),
    WrongChain,
    FeeOutOfRange(u64),
    ProofWireLength { expected: usize, actual: usize },
    TransactionTooLarge { actual: usize, maximum: usize },
    HeightOverflow,
    Expired { next_height: u64, valid_until: u64 },
    BadAnchor,
    NullifierSpent(Hash),
    CommitmentKnown(Hash),
    AlreadyConfirmed(Hash),
    NullifierConflict(Hash),
    CommitmentConflict(Hash),
    InvalidTxKind,
    PeerProofLimit { maximum: usize },
    PeerRateLimited,
    GlobalRateLimited,
    PeerTableFull,
    ReproofCooldown { next_height: u64 },
    ProofJobPending(Hash),
    MempoolFull,
    ProofRejected(ProofVerifyError),
    UnknownJob(Hash),
    InvalidJobState(Hash),
}

impl fmt::Display for MempoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for MempoolError {}

impl From<TxError> for MempoolError {
    fn from(value: TxError) -> Self {
        Self::Transaction(value)
    }
}

impl From<PowError> for MempoolError {
    fn from(value: PowError) -> Self {
        Self::Pow(value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admission {
    Queued { txid: Hash },
    Accepted { txid: Hash },
    Duplicate { txid: Hash },
}

impl Admission {
    pub fn txid(&self) -> &Hash {
        match self {
            Self::Queued { txid } | Self::Accepted { txid } | Self::Duplicate { txid } => txid,
        }
    }
}

/// Exactly the data handed to a bounded proof worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyJob {
    pub txid: Hash,
    pub statement: [u8; gram_types::STATEMENT_LEN],
    pub proof: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryStatus {
    Queued,
    InFlight,
}

#[derive(Clone, Debug)]
struct PendingEntry {
    item: MempoolTx,
    txid: Hash,
    encoded_len: usize,
    status: EntryStatus,
    peer: RateKey,
    receipt_key: ReceiptKey,
}

#[derive(Clone, Debug)]
struct AcceptedEntry {
    item: MempoolTx,
    txid: Hash,
    encoded_len: usize,
}

#[derive(Clone, Debug)]
struct OrphanEntry {
    item: MempoolTx,
    txid: Hash,
    encoded_len: usize,
    block_id: Hash,
    last_used_seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SeenRecord {
    /// Height of the most recent admitted proof job, if that history is still
    /// in the bounded `seen` table.
    last_job_height: Option<u64>,
    /// SHA-512 of the last proof seen for this txid.
    last_proof_sha512: [u8; 64],
    last_seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TokenBucket {
    capacity: u32,
    refill_tokens: u32,
    period_secs: u64,
    tokens: u32,
    last_refill: Option<u64>,
}

impl TokenBucket {
    fn new(capacity: u32, refill_tokens: u32, period_secs: u64, now: Option<u64>) -> Self {
        Self {
            capacity,
            refill_tokens,
            period_secs,
            tokens: capacity,
            last_refill: now,
        }
    }

    fn refill(&mut self, now: u64) {
        if self.period_secs == 0 {
            if self.last_refill.is_none() {
                self.last_refill = Some(now);
            }
            return;
        }
        let Some(last) = self.last_refill else {
            self.last_refill = Some(now);
            return;
        };
        if now <= last {
            return;
        }
        let periods = (now - last) / self.period_secs;
        if periods == 0 {
            return;
        }
        let added = periods.saturating_mul(self.refill_tokens as u64);
        self.tokens = (self.tokens as u64)
            .saturating_add(added)
            .min(self.capacity as u64) as u32;
        let advance = periods.saturating_mul(self.period_secs);
        self.last_refill = Some(last.saturating_add(advance));
    }

    fn available(&mut self, now: u64) -> u32 {
        self.refill(now);
        self.tokens
    }

    fn consume(&mut self) -> bool {
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

#[derive(Clone, Debug)]
struct PeerBudget {
    tokens: TokenBucket,
    outstanding: usize,
    last_seq: u64,
}

/// Bounded deterministic orphan accounting for one disconnected block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisconnectOutcome {
    pub stored: Vec<Hash>,
    pub evicted: Vec<Hash>,
    pub removed_from_mempool: Vec<Hash>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrphanDropReason {
    InvalidStatic,
    Expired,
    AnchorNotAllowed,
    NullifierSpent,
    CommitmentKnown,
    AlreadyConfirmed,
    AlreadyAccepted,
    NullifierConflict,
    CommitmentConflict,
    NoCachedReceipt,
    PoolFull,
    OverBudget,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrphanDrop {
    pub txid: Hash,
    pub reason: OrphanDropReason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResurrectOutcome {
    pub block_id: Hash,
    pub resurrected: Vec<Hash>,
    pub dropped: Vec<OrphanDrop>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconcileOutcome {
    pub removed_accepted: Vec<Hash>,
    pub removed_pending: Vec<Hash>,
    pub removed_orphans: Vec<Hash>,
}

/// Deterministic bounded Phase A3 mempool.
#[derive(Clone)]
pub struct Mempool {
    config: MempoolConfig,
    seq: u64,
    accepted: BTreeMap<Hash, AcceptedEntry>,
    accepted_bytes: usize,
    pending: BTreeMap<Hash, PendingEntry>,
    pending_bytes: usize,
    queue: VecDeque<Hash>,
    orphan_pool: BTreeMap<Hash, OrphanEntry>,
    receipts: BTreeMap<ReceiptKey, u64>,
    seen: BTreeMap<Hash, SeenRecord>,
    nullifier_owner: BTreeMap<Hash, Hash>,
    commitment_owner: BTreeMap<Hash, Hash>,
    peer_budgets: BTreeMap<RateKey, PeerBudget>,
    global_tokens: TokenBucket,
}

impl fmt::Debug for Mempool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("a3::Mempool")
            .field("accepted", &self.accepted.len())
            .field("pending", &self.pending.len())
            .field("orphan_pool", &self.orphan_pool.len())
            .field("receipts", &self.receipts.len())
            .field("tracked_peers", &self.peer_budgets.len())
            .finish()
    }
}

impl Mempool {
    pub fn new(config: MempoolConfig) -> Self {
        let global_tokens = TokenBucket::new(
            config.global_token_burst,
            config.global_refill_tokens,
            config.token_period_secs,
            None,
        );
        Self {
            config,
            seq: 0,
            accepted: BTreeMap::new(),
            accepted_bytes: 0,
            pending: BTreeMap::new(),
            pending_bytes: 0,
            queue: VecDeque::new(),
            orphan_pool: BTreeMap::new(),
            receipts: BTreeMap::new(),
            seen: BTreeMap::new(),
            nullifier_owner: BTreeMap::new(),
            commitment_owner: BTreeMap::new(),
            peer_budgets: BTreeMap::new(),
            global_tokens,
        }
    }

    pub fn config(&self) -> &MempoolConfig {
        &self.config
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    pub fn accepted_count(&self) -> usize {
        self.accepted.len()
    }

    pub fn accepted_bytes(&self) -> usize {
        self.accepted_bytes
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    pub fn queued_count(&self) -> usize {
        self.pending
            .values()
            .filter(|entry| entry.status == EntryStatus::Queued)
            .count()
    }

    pub fn in_flight_count(&self) -> usize {
        self.pending
            .values()
            .filter(|entry| entry.status == EntryStatus::InFlight)
            .count()
    }

    pub fn len(&self) -> usize {
        self.accepted.len()
    }

    pub fn is_empty(&self) -> bool {
        self.accepted.is_empty() && self.pending.is_empty()
    }

    pub fn is_accepted(&self, txid: &Hash) -> bool {
        self.accepted.contains_key(txid)
    }

    pub fn is_pending(&self, txid: &Hash) -> bool {
        self.pending.contains_key(txid)
    }

    pub fn get_accepted(&self, txid: &Hash) -> Option<&MempoolTx> {
        self.accepted.get(txid).map(|entry| &entry.item)
    }

    pub fn get_pending(&self, txid: &Hash) -> Option<&MempoolTx> {
        self.pending.get(txid).map(|entry| &entry.item)
    }

    pub fn orphan_count(&self) -> usize {
        self.orphan_pool.len()
    }

    pub fn orphan_contains(&self, txid: &Hash) -> bool {
        self.orphan_pool.contains_key(txid)
    }

    pub fn receipt_count(&self) -> usize {
        self.receipts.len()
    }

    pub fn receipt_contains(&self, key: &ReceiptKey) -> bool {
        self.receipts.contains_key(key)
    }

    pub fn seen_count(&self) -> usize {
        self.seen.len()
    }

    pub fn tracked_peers(&self) -> usize {
        self.peer_budgets.len()
    }

    pub fn peer_outstanding(&self, peer: RateKey) -> usize {
        self.peer_budgets
            .get(&peer)
            .map(|budget| budget.outstanding)
            .unwrap_or(0)
    }

    pub fn global_tokens_available<C: Clock + ?Sized>(&mut self, clock: &C) -> u32 {
        self.global_tokens.available(clock.now_secs())
    }

    pub fn peer_tokens_available<C: Clock + ?Sized>(
        &mut self,
        peer: RateKey,
        clock: &C,
    ) -> Option<u32> {
        let now = clock.now_secs();
        self.peer_budgets
            .get_mut(&peer)
            .map(|budget| budget.tokens.available(now))
    }

    fn can_fit(&self, encoded_len: usize) -> bool {
        let Some(count) = self.accepted.len().checked_add(1) else {
            return false;
        };
        let Some(bytes) = self.accepted_bytes.checked_add(encoded_len) else {
            return false;
        };
        count <= self.config.max_accepted_transactions && bytes <= self.config.max_accepted_bytes
    }

    fn validate_static(
        &self,
        item: &MempoolTx,
        view: &impl ChainView,
    ) -> Result<(Hash, usize), MempoolError> {
        let tx = &item.tx;
        if tx.fee < MIN_FEE || tx.fee > MAX_FEE {
            return Err(MempoolError::FeeOutOfRange(tx.fee));
        }
        tx.validate_shape()?;
        let g_pool0 = view.g_pool0();
        if tx.chain_id != g_pool0 {
            return Err(MempoolError::WrongChain);
        }
        if tx.proof.len() != CANONICAL_PROOF_BYTES {
            return Err(MempoolError::ProofWireLength {
                expected: CANONICAL_PROOF_BYTES,
                actual: tx.proof.len(),
            });
        }
        let encoded_len = item.encoded_len();
        if encoded_len > MAX_MEMPOOL_TX_BYTES {
            return Err(MempoolError::TransactionTooLarge {
                actual: encoded_len,
                maximum: MAX_MEMPOOL_TX_BYTES,
            });
        }
        match (item.kind, &item.exit_openings) {
            (TxKind::Normal, None) => {
                validate_normal_ciphertext(&tx.outputs[0].ciphertext.0)?;
                validate_normal_ciphertext(&tx.outputs[1].ciphertext.0)?;
            }
            (TxKind::TurnstileExit, Some(openings)) => {
                validate_turnstile_exit(
                    &g_pool0,
                    &[
                        tx.outputs[0].commitment,
                        tx.outputs[1].commitment,
                    ],
                    openings,
                    &tx.outputs[0].ciphertext.0,
                    &tx.outputs[1].ciphertext.0,
                )?;
            }
            _ => return Err(MempoolError::InvalidTxKind),
        }
        let txid = tx.txid();
        if view.is_confirmed_txid(&txid) {
            return Err(MempoolError::AlreadyConfirmed(txid));
        }
        let next_height = view
            .tip_height()
            .checked_add(1)
            .ok_or(MempoolError::HeightOverflow)?;
        if next_height > tx.valid_until {
            return Err(MempoolError::Expired {
                next_height,
                valid_until: tx.valid_until,
            });
        }
        if !view.anchor_allowed(&tx.anchor_root) {
            return Err(MempoolError::BadAnchor);
        }
        for nullifier in &tx.nullifiers {
            if view.is_nullifier_spent(nullifier) {
                return Err(MempoolError::NullifierSpent(*nullifier));
            }
        }
        for output in &tx.outputs {
            if view.is_known_commitment(&output.commitment) {
                return Err(MempoolError::CommitmentKnown(output.commitment));
            }
        }
        Ok((txid, encoded_len))
    }

    fn check_owner_conflicts(
        &self,
        txid: &Hash,
        tx: &Transaction,
        allow_self: bool,
    ) -> Result<(), MempoolError> {
        for nullifier in &tx.nullifiers {
            if let Some(owner) = self.nullifier_owner.get(nullifier) {
                if !(allow_self && owner == txid) {
                    return Err(MempoolError::NullifierConflict(*nullifier));
                }
            }
        }
        for output in &tx.outputs {
            if let Some(owner) = self.commitment_owner.get(&output.commitment) {
                if !(allow_self && owner == txid) {
                    return Err(MempoolError::CommitmentConflict(output.commitment));
                }
            }
        }
        Ok(())
    }

    fn known_proof_sha512(&self, txid: &Hash) -> Option<[u8; 64]> {
        if let Some(record) = self.seen.get(txid) {
            return Some(record.last_proof_sha512);
        }
        if let Some(entry) = self.accepted.get(txid) {
            return Some(sha512_64(&entry.item.tx.proof));
        }
        if let Some(entry) = self.pending.get(txid) {
            return Some(entry.receipt_key.proof_sha512);
        }
        if let Some(entry) = self.orphan_pool.get(txid) {
            return Some(sha512_64(&entry.item.tx.proof));
        }
        self.receipts
            .keys()
            .find(|key| &key.txid == txid)
            .map(|key| key.proof_sha512)
    }

    fn record_seen(
        &mut self,
        txid: Hash,
        last_job_height: Option<u64>,
        proof_sha512: [u8; 64],
    ) {
        if self.config.max_seen == 0 {
            return;
        }
        let seq = self.next_seq();
        let record = SeenRecord {
            last_job_height,
            last_proof_sha512: proof_sha512,
            last_seq: seq,
        };
        self.seen.insert(txid, record);
        while self.seen.len() > self.config.max_seen {
            let victim = self
                .seen
                .iter()
                .min_by_key(|(id, record)| (record.last_seq, **id))
                .map(|(id, _)| *id);
            let Some(victim) = victim else {
                break;
            };
            self.seen.remove(&victim);
        }
    }

    fn touch_seen(&mut self, txid: &Hash, proof_sha512: [u8; 64], tip_height: u64) {
        if self.config.max_seen == 0 {
            return;
        }
        let seq = self.next_seq();
        if let Some(record) = self.seen.get_mut(txid) {
            record.last_proof_sha512 = proof_sha512;
            record.last_seq = seq;
            if record.last_job_height.is_none() {
                record.last_job_height = Some(tip_height);
            }
        } else {
            self.seen.insert(
                *txid,
                SeenRecord {
                    last_job_height: Some(tip_height),
                    last_proof_sha512: proof_sha512,
                    last_seq: seq,
                },
            );
            while self.seen.len() > self.config.max_seen {
                let victim = self
                    .seen
                    .iter()
                    .min_by_key(|(id, record)| (record.last_seq, **id))
                    .map(|(id, _)| *id);
                let Some(victim) = victim else {
                    break;
                };
                self.seen.remove(&victim);
            }
        }
    }

    fn touch_receipt(&mut self, key: &ReceiptKey) -> bool {
        if !self.receipts.contains_key(key) {
            return false;
        }
        let seq = self.next_seq();
        if let Some(last_used) = self.receipts.get_mut(key) {
            *last_used = seq;
            true
        } else {
            false
        }
    }

    fn insert_receipt(&mut self, key: ReceiptKey) {
        if self.config.max_receipts == 0 {
            return;
        }
        let seq = self.next_seq();
        self.receipts.insert(key, seq);
        while self.receipts.len() > self.config.max_receipts {
            let victim = self
                .receipts
                .iter()
                .min_by_key(|(candidate, last_used)| (**last_used, **candidate))
                .map(|(candidate, _)| *candidate);
            let Some(victim) = victim else {
                break;
            };
            self.receipts.remove(&victim);
        }
    }

    fn evict_receipts_for_txid(&mut self, txid: &Hash) {
        self.receipts.retain(|key, _| &key.txid != txid);
    }

    fn charge_proof_start(&mut self, peer: RateKey, now: u64) -> Result<(), MempoolError> {
        if let Some(budget) = self.peer_budgets.get_mut(&peer) {
            if budget.outstanding >= self.config.peer_proof_limit {
                return Err(MempoolError::PeerProofLimit {
                    maximum: self.config.peer_proof_limit,
                });
            }
            if budget.tokens.available(now) == 0 {
                return Err(MempoolError::PeerRateLimited);
            }
        } else {
            // Do not create a peer bucket (or evict an idle one) until the
            // node-global budget has also admitted this proof start.
            if self.config.peer_proof_limit == 0 {
                return Err(MempoolError::PeerProofLimit { maximum: 0 });
            }
            if self.config.peer_token_burst == 0 {
                return Err(MempoolError::PeerRateLimited);
            }
            if self.config.max_tracked_peers == 0 {
                return Err(MempoolError::PeerTableFull);
            }
            if self.peer_budgets.len() >= self.config.max_tracked_peers
                && !self
                    .peer_budgets
                    .values()
                    .any(|budget| budget.outstanding == 0)
            {
                return Err(MempoolError::PeerTableFull);
            }
        }
        if self.global_tokens.available(now) == 0 {
            return Err(MempoolError::GlobalRateLimited);
        }
        if !self.peer_budgets.contains_key(&peer) {
            if self.peer_budgets.len() >= self.config.max_tracked_peers {
                let victim = self
                    .peer_budgets
                    .iter()
                    .filter(|(_, budget)| budget.outstanding == 0)
                    .min_by_key(|(key, budget)| (budget.last_seq, **key))
                    .map(|(key, _)| *key);
                if let Some(victim) = victim {
                    self.peer_budgets.remove(&victim);
                }
            }
            let bucket_seq = self.next_seq();
            self.peer_budgets.insert(
                peer,
                PeerBudget {
                    tokens: TokenBucket::new(
                        self.config.peer_token_burst,
                        self.config.peer_refill_tokens,
                        self.config.token_period_secs,
                        Some(now),
                    ),
                    outstanding: 0,
                    last_seq: bucket_seq,
                },
            );
        }
        let seq = self.next_seq();
        {
            let budget = self
                .peer_budgets
                .get_mut(&peer)
                .expect("peer bucket ensured immediately above");
            let peer_token = budget.tokens.consume();
            let global_token = self.global_tokens.consume();
            debug_assert!(peer_token && global_token);
            budget.outstanding += 1;
            budget.last_seq = seq;
        }
        Ok(())
    }

    fn remove_pending_entry(&mut self, txid: &Hash) -> Option<PendingEntry> {
        let entry = self.pending.remove(txid)?;
        self.pending_bytes = self.pending_bytes.saturating_sub(entry.encoded_len);
        self.queue.retain(|queued| queued != txid);
        let seq = self.next_seq();
        if let Some(budget) = self.peer_budgets.get_mut(&entry.peer) {
            budget.outstanding = budget.outstanding.saturating_sub(1);
            budget.last_seq = seq;
        }
        Some(entry)
    }

    fn remove_from_queue(&mut self, txid: &Hash) {
        self.queue.retain(|queued| queued != txid);
    }

    fn release_effects(&mut self, txid: &Hash, tx: &Transaction) {
        for nullifier in &tx.nullifiers {
            if self.nullifier_owner.get(nullifier) == Some(txid) {
                self.nullifier_owner.remove(nullifier);
            }
        }
        for output in &tx.outputs {
            if self.commitment_owner.get(&output.commitment) == Some(txid) {
                self.commitment_owner.remove(&output.commitment);
            }
        }
    }

    fn remove_accepted_entry(&mut self, txid: &Hash) -> Option<AcceptedEntry> {
        let entry = self.accepted.remove(txid)?;
        self.accepted_bytes = self.accepted_bytes.saturating_sub(entry.encoded_len);
        self.release_effects(txid, &entry.item.tx);
        Some(entry)
    }

    fn insert_accepted_unchecked(&mut self, entry: AcceptedEntry) {
        let txid = entry.txid;
        for nullifier in &entry.item.tx.nullifiers {
            let previous = self.nullifier_owner.insert(*nullifier, txid);
            debug_assert!(previous.is_none());
        }
        for output in &entry.item.tx.outputs {
            let previous = self
                .commitment_owner
                .insert(output.commitment, txid);
            debug_assert!(previous.is_none());
        }
        self.accepted_bytes = self.accepted_bytes.saturating_add(entry.encoded_len);
        self.accepted.insert(txid, entry);
    }

    /// Admit a regular transaction for structural/static/conflict checks and
    /// either accept it from an exact cached receipt or queue one proof job.
    /// No proof-budget token is charged until all deterministic checks pass.
    pub fn submit<C: Clock + ?Sized>(
        &mut self,
        item: MempoolTx,
        view: &impl ChainView,
        peer: RateKey,
        clock: &C,
    ) -> Result<Admission, MempoolError> {
        let now = clock.now_secs();
        let (txid, encoded_len) = self.validate_static(&item, view)?;

        if let Some(pending) = self.pending.get(&txid) {
            if pending.item.tx.proof == item.tx.proof {
                return Ok(Admission::Duplicate { txid });
            }
            return Err(MempoolError::ProofJobPending(txid));
        }
        let replaces_accepted = self.accepted.contains_key(&txid);
        if let Some(accepted) = self.accepted.get(&txid) {
            if accepted.item.tx.proof == item.tx.proof {
                return Ok(Admission::Duplicate { txid });
            }
        }
        self.check_owner_conflicts(&txid, &item.tx, replaces_accepted)?;

        let receipt_key = ReceiptKey::for_transaction(txid, &item.tx);
        let proof_sha512 = receipt_key.proof_sha512;
        let known_proof = self.known_proof_sha512(&txid);
        let is_reproof = known_proof.map_or(false, |known| known != proof_sha512);
        let tip_height = view.tip_height();

        // An exact receipt is sufficient only for the same proof bytes and a
        // txid that is not being replaced with a new proof. In particular, a
        // re-proof always takes the charged, cooldown-checked job path.
        if !is_reproof && self.receipts.contains_key(&receipt_key) {
            if !self.can_fit(encoded_len) {
                return Err(MempoolError::MempoolFull);
            }
            self.touch_receipt(&receipt_key);
            self.orphan_pool.remove(&txid);
            self.touch_seen(&txid, proof_sha512, tip_height);
            self.insert_accepted_unchecked(AcceptedEntry {
                item,
                txid,
                encoded_len,
            });
            return Ok(Admission::Accepted { txid });
        }

        // A non-cached proof job for an already-seen txid is a re-proof
        // attempt for cooldown purposes, even if the submitted proof bytes are
        // unchanged (for example a retry after a failed verification). Exact
        // cached bytes returned above, and resurrection through
        // `resurrect_block`, do not consume this budget.
        if known_proof.is_some() {
            let last_height = self
                .seen
                .get(&txid)
                .and_then(|record| record.last_job_height)
                .or_else(|| {
                    if self.accepted.contains_key(&txid)
                        || self.orphan_pool.contains_key(&txid)
                    {
                        Some(tip_height)
                    } else {
                        None
                    }
                });
            if let Some(last_height) = last_height {
                let next_height = last_height.saturating_add(self.config.reproof_cooldown_blocks);
                if tip_height < next_height {
                    return Err(MempoolError::ReproofCooldown { next_height });
                }
            }
        }

        self.charge_proof_start(peer, now)?;

        // All fallible checks and both token charges are complete. Everything
        // below is an atomic in-memory replacement: old accepted proof and all
        // old receipts for this txid disappear as the new job enters.
        if replaces_accepted {
            let _ = self.remove_accepted_entry(&txid);
        }
        self.orphan_pool.remove(&txid);
        self.evict_receipts_for_txid(&txid);
        self.record_seen(txid, Some(tip_height), proof_sha512);
        self.pending_bytes = self.pending_bytes.saturating_add(encoded_len);
        self.pending.insert(
            txid,
            PendingEntry {
                item,
                txid,
                encoded_len,
                status: EntryStatus::Queued,
                peer,
                receipt_key,
            },
        );
        self.queue.push_back(txid);
        Ok(Admission::Queued { txid })
    }

    /// Synchronous convenience for callers that own a proof verifier directly.
    /// A cached acceptance never invokes `verifier`.
    pub fn submit_and_verify<
        V: ProofVerifier + ?Sized,
        C: Clock + ?Sized,
    >(
        &mut self,
        item: MempoolTx,
        view: &impl ChainView,
        peer: RateKey,
        clock: &C,
        verifier: &V,
    ) -> Result<Admission, MempoolError> {
        let admission = self.submit(item, view, peer, clock)?;
        let txid = match admission {
            Admission::Queued { txid } => txid,
            other => return Ok(other),
        };
        let job = self
            .begin_job(&txid)
            .ok_or(MempoolError::UnknownJob(txid))?;
        let result = verifier.verify(&job.statement, &job.proof);
        self.finish_job(&txid, result, view)
    }

    /// Dequeue the next queued proof job. Tokens were already charged when the
    /// job was admitted; starting it does not free its per-peer outstanding
    /// slot. The caller must finish it with [`Self::finish_job`].
    pub fn next_job(&mut self) -> Option<VerifyJob> {
        while let Some(txid) = self.queue.pop_front() {
            if let Some(job) = self.begin_job(&txid) {
                return Some(job);
            }
        }
        None
    }

    fn begin_job(&mut self, txid: &Hash) -> Option<VerifyJob> {
        let entry = self.pending.get_mut(txid)?;
        if entry.status != EntryStatus::Queued {
            return None;
        }
        entry.status = EntryStatus::InFlight;
        let job = VerifyJob {
            txid: *txid,
            statement: entry.item.tx.statement(),
            proof: entry.item.tx.proof.clone(),
        };
        self.remove_from_queue(txid);
        Some(job)
    }

    /// Complete one in-flight proof job. `Ok(())` is the trusted worker's
    /// result for the exact job bytes; a receipt is recorded for those bytes
    /// even if canonical state/conflict/capacity checks reject promotion now.
    pub fn finish_job(
        &mut self,
        txid: &Hash,
        result: Result<(), ProofVerifyError>,
        view: &impl ChainView,
    ) -> Result<Admission, MempoolError> {
        if self.accepted.contains_key(txid) && !self.pending.contains_key(txid) {
            self.remove_from_queue(txid);
            return Ok(Admission::Accepted { txid: *txid });
        }
        let status = match self.pending.get(txid) {
            Some(entry) => entry.status,
            None => {
                self.remove_from_queue(txid);
                return Err(MempoolError::UnknownJob(*txid));
            }
        };
        if status == EntryStatus::Queued {
            return Err(MempoolError::InvalidJobState(*txid));
        }
        self.remove_from_queue(txid);
        match result {
            Err(error) => {
                let _ = self.remove_pending_entry(txid);
                Err(MempoolError::ProofRejected(error))
            }
            Ok(()) => {
                let entry = self
                    .remove_pending_entry(txid)
                    .ok_or(MempoolError::UnknownJob(*txid))?;
                // The proof verifier accepted these exact bytes. The receipt
                // records proof validity only; state/conflict/capacity checks
                // still run below and still gate acceptance. Keeping the
                // receipt on a state-invalid finish lets a later exact retry
                // (after a reorg or eviction) reuse the verification without a
                // second STARK call.
                self.insert_receipt(entry.receipt_key);
                let (valid_txid, _) = self.validate_static(&entry.item, view)?;
                if valid_txid != *txid {
                    return Err(MempoolError::UnknownJob(*txid));
                }
                self.check_owner_conflicts(txid, &entry.item.tx, false)?;
                if !self.can_fit(entry.encoded_len) {
                    return Err(MempoolError::MempoolFull);
                }
                let tip_height = view.tip_height();
                self.touch_seen(txid, entry.receipt_key.proof_sha512, tip_height);
                self.insert_accepted_unchecked(AcceptedEntry {
                    item: entry.item,
                    txid: entry.txid,
                    encoded_len: entry.encoded_len,
                });
                Ok(Admission::Accepted { txid: *txid })
            }
        }
    }

    /// Move non-coinbase transactions from one disconnected block into the
    /// bounded orphan LRU. This method never inserts into the proof queue.
    pub fn on_block_disconnect(
        &mut self,
        block_id: Hash,
        transactions: &[MempoolTx],
    ) -> DisconnectOutcome {
        let mut stored = Vec::new();
        let mut evicted = Vec::new();
        let mut removed_from_mempool = Vec::new();
        for item in transactions {
            let txid = item.tx.txid();
            if self.remove_pending_entry(&txid).is_some() {
                removed_from_mempool.push(txid);
            }
            if self.remove_accepted_entry(&txid).is_some() {
                removed_from_mempool.push(txid);
            }
            self.orphan_pool.remove(&txid);
            let proof_sha512 = sha512_64(&item.tx.proof);
            if !self.seen.contains_key(&txid) {
                self.record_seen(txid, None, proof_sha512);
            }
            let encoded_len = item.encoded_len();
            if self.config.max_orphans == 0 {
                continue;
            }
            while self.orphan_pool.len() >= self.config.max_orphans {
                let victim = self
                    .orphan_pool
                    .iter()
                    .min_by_key(|(candidate, entry)| (entry.last_used_seq, **candidate))
                    .map(|(candidate, _)| *candidate);
                let Some(victim) = victim else {
                    break;
                };
                self.orphan_pool.remove(&victim);
                evicted.push(victim);
            }
            let seq = self.next_seq();
            self.orphan_pool.insert(
                txid,
                OrphanEntry {
                    item: item.clone(),
                    txid,
                    encoded_len,
                    block_id,
                    last_used_seq: seq,
                },
            );
            stored.push(txid);
        }
        dedup_preserve_order(&mut stored);
        dedup_preserve_order(&mut evicted);
        dedup_preserve_order(&mut removed_from_mempool);
        DisconnectOutcome {
            stored,
            evicted,
            removed_from_mempool,
        }
    }

    fn classify_orphan_error(&self, error: &MempoolError) -> OrphanDropReason {
        match error {
            MempoolError::Expired { .. } => OrphanDropReason::Expired,
            MempoolError::BadAnchor => OrphanDropReason::AnchorNotAllowed,
            MempoolError::NullifierSpent(_) => OrphanDropReason::NullifierSpent,
            MempoolError::CommitmentKnown(_) => OrphanDropReason::CommitmentKnown,
            MempoolError::AlreadyConfirmed(_) => OrphanDropReason::AlreadyConfirmed,
            MempoolError::NullifierConflict(_) => OrphanDropReason::NullifierConflict,
            MempoolError::CommitmentConflict(_) => OrphanDropReason::CommitmentConflict,
            _ => OrphanDropReason::InvalidStatic,
        }
    }

    /// Attempt cached resurrection of one disconnected block's orphan entries
    /// against the new canonical `view`. All entries carrying `block_id` are
    /// consumed by this call; no more than `orphan_budget_per_block`
    /// transactions can be resurrected for that block. No verifier or token
    /// bucket is involved.
    pub fn resurrect_block(
        &mut self,
        block_id: &Hash,
        view: &impl ChainView,
    ) -> ResurrectOutcome {
        let mut dropped = Vec::new();
        let old_pool = std::mem::take(&mut self.orphan_pool);
        let mut candidates: Vec<(OrphanEntry, ReceiptKey)> = Vec::new();
        for (txid, entry) in old_pool {
            if &entry.block_id != block_id {
                self.orphan_pool.insert(txid, entry);
                continue;
            }
            match self.validate_static(&entry.item, view) {
                Err(error) => {
                    dropped.push(OrphanDrop {
                        txid,
                        reason: self.classify_orphan_error(&error),
                    });
                    continue;
                }
                Ok((valid_txid, _)) if valid_txid != txid => {
                    dropped.push(OrphanDrop {
                        txid,
                        reason: OrphanDropReason::InvalidStatic,
                    });
                    continue;
                }
                Ok(_) => {}
            }
            if self.accepted.contains_key(&txid) {
                dropped.push(OrphanDrop {
                    txid,
                    reason: OrphanDropReason::AlreadyAccepted,
                });
                continue;
            }
            if let Err(error) = self.check_owner_conflicts(&txid, &entry.item.tx, false) {
                dropped.push(OrphanDrop {
                    txid,
                    reason: self.classify_orphan_error(&error),
                });
                continue;
            }
            let receipt_key = ReceiptKey::for_transaction(txid, &entry.item.tx);
            if !self.receipts.contains_key(&receipt_key) {
                dropped.push(OrphanDrop {
                    txid,
                    reason: OrphanDropReason::NoCachedReceipt,
                });
                continue;
            }
            candidates.push((entry, receipt_key));
        }

        candidates.sort_by(|(left, _), (right, _)| {
            fee_rate_cmp(
                left.item.tx.fee,
                left.encoded_len,
                right.item.tx.fee,
                right.encoded_len,
                &left.txid,
                &right.txid,
            )
        });

        let budget = self.config.orphan_budget_per_block;
        let mut resurrected = Vec::new();
        for (index, (entry, receipt_key)) in candidates.into_iter().enumerate() {
            if index >= budget {
                dropped.push(OrphanDrop {
                    txid: entry.txid,
                    reason: OrphanDropReason::OverBudget,
                });
                continue;
            }
            if let Err(error) = self.check_owner_conflicts(&entry.txid, &entry.item.tx, false) {
                dropped.push(OrphanDrop {
                    txid: entry.txid,
                    reason: self.classify_orphan_error(&error),
                });
                continue;
            }
            if !self.can_fit(entry.encoded_len) {
                dropped.push(OrphanDrop {
                    txid: entry.txid,
                    reason: OrphanDropReason::PoolFull,
                });
                continue;
            }
            if !self.touch_receipt(&receipt_key) {
                dropped.push(OrphanDrop {
                    txid: entry.txid,
                    reason: OrphanDropReason::NoCachedReceipt,
                });
                continue;
            }
            self.touch_seen(
                &entry.txid,
                receipt_key.proof_sha512,
                view.tip_height(),
            );
            let txid = entry.txid;
            resurrected.push(txid);
            self.insert_accepted_unchecked(AcceptedEntry {
                item: entry.item,
                txid,
                encoded_len: entry.encoded_len,
            });
        }
        dropped.sort_by_key(|drop| drop.txid);
        ResurrectOutcome {
            block_id: *block_id,
            resurrected,
            dropped,
        }
    }

    /// Remove entries invalidated by the current canonical view. Receipts are
    /// retained: proof validity is independent of a later canonical state.
    pub fn reconcile(&mut self, view: &impl ChainView) -> ReconcileOutcome {
        let mut removed_accepted = Vec::new();
        let mut removed_pending = Vec::new();
        let mut removed_orphans = Vec::new();
        let accepted_ids: Vec<Hash> = self.accepted.keys().copied().collect();
        for txid in accepted_ids {
            let valid = match self.accepted.get(&txid) {
                Some(entry) => self.validate_static(&entry.item, view).is_ok(),
                None => true,
            };
            if !valid {
                let _ = self.remove_accepted_entry(&txid);
                removed_accepted.push(txid);
            }
        }
        let pending_ids: Vec<Hash> = self.pending.keys().copied().collect();
        for txid in pending_ids {
            let valid = match self.pending.get(&txid) {
                Some(entry) => {
                    self.validate_static(&entry.item, view).is_ok()
                        && self
                            .check_owner_conflicts(&txid, &entry.item.tx, false)
                            .is_ok()
                }
                None => true,
            };
            if !valid {
                let _ = self.remove_pending_entry(&txid);
                removed_pending.push(txid);
            }
        }
        let orphan_ids: Vec<Hash> = self.orphan_pool.keys().copied().collect();
        for txid in orphan_ids {
            let valid = match self.orphan_pool.get(&txid) {
                Some(entry) => self.validate_static(&entry.item, view).is_ok(),
                None => true,
            };
            if !valid {
                self.orphan_pool.remove(&txid);
                removed_orphans.push(txid);
            }
        }
        ReconcileOutcome {
            removed_accepted,
            removed_pending,
            removed_orphans,
        }
    }

    /// Deterministic block template: up to 8 conflict-free verified regular
    /// transactions, fee-rate descending then txid ascending, fitting
    /// `MAX_BLOCK_BYTES` of encoded regular transaction bytes.
    pub fn template(&self) -> Vec<MempoolTx> {
        self.select_for_block_with_limits(MAX_REGULAR_TXS, MAX_BLOCK_BYTES)
    }

    pub fn select_for_block(&self) -> Vec<MempoolTx> {
        self.template()
    }

    /// Same deterministic selection with explicit bounds, for tests or a
    /// future RPC limit that is never looser than the consensus constants.
    pub fn select_for_block_with_limits(
        &self,
        max_txs: usize,
        max_bytes: usize,
    ) -> Vec<MempoolTx> {
        let mut candidates: Vec<&AcceptedEntry> = self.accepted.values().collect();
        candidates.sort_by(|left, right| {
            fee_rate_cmp(
                left.item.tx.fee,
                left.encoded_len,
                right.item.tx.fee,
                right.encoded_len,
                &left.txid,
                &right.txid,
            )
        });
        let mut selected = Vec::new();
        let mut used = 0usize;
        let mut selected_nullifiers = BTreeSet::new();
        let mut selected_commitments = BTreeSet::new();
        for entry in candidates {
            if selected.len() >= max_txs {
                break;
            }
            if entry
                .item
                .tx
                .nullifiers
                .iter()
                .any(|nullifier| selected_nullifiers.contains(nullifier))
            {
                continue;
            }
            if entry
                .item
                .tx
                .outputs
                .iter()
                .any(|output| selected_commitments.contains(&output.commitment))
            {
                continue;
            }
            let Some(next_used) = used.checked_add(entry.encoded_len) else {
                continue;
            };
            if next_used > max_bytes {
                continue;
            }
            used = next_used;
            for nullifier in &entry.item.tx.nullifiers {
                selected_nullifiers.insert(*nullifier);
            }
            for output in &entry.item.tx.outputs {
                selected_commitments.insert(output.commitment);
            }
            selected.push(entry.item.clone());
        }
        selected
    }
}

fn fee_rate_cmp(
    left_fee: u64,
    left_len: usize,
    right_fee: u64,
    right_len: usize,
    left_txid: &Hash,
    right_txid: &Hash,
) -> Ordering {
    let left = (left_fee as u128).saturating_mul(right_len as u128);
    let right = (right_fee as u128).saturating_mul(left_len as u128);
    right
        .cmp(&left)
        .then_with(|| left_txid.cmp(right_txid))
}

fn dedup_preserve_order(values: &mut Vec<Hash>) {
    let mut seen = BTreeSet::new();
    values.retain(|value| seen.insert(*value));
}

/// Thread-safe transparent wrapper that counts verifier calls. It delegates
/// every decision to the wrapped verifier and never accepts on its own.
pub struct CountingProofVerifier<V> {
    inner: V,
    calls: AtomicUsize,
    successes: AtomicUsize,
    failures: AtomicUsize,
}

impl<V> CountingProofVerifier<V> {
    pub fn new(inner: V) -> Self {
        Self {
            inner,
            calls: AtomicUsize::new(0),
            successes: AtomicUsize::new(0),
            failures: AtomicUsize::new(0),
        }
    }

    pub fn calls(&self) -> usize {
        self.calls.load(AtomicOrdering::SeqCst)
    }

    pub fn successes(&self) -> usize {
        self.successes.load(AtomicOrdering::SeqCst)
    }

    pub fn failures(&self) -> usize {
        self.failures.load(AtomicOrdering::SeqCst)
    }

    pub fn reset(&self) {
        self.calls.store(0, AtomicOrdering::SeqCst);
        self.successes.store(0, AtomicOrdering::SeqCst);
        self.failures.store(0, AtomicOrdering::SeqCst);
    }

    pub fn inner(&self) -> &V {
        &self.inner
    }

    pub fn into_inner(self) -> V {
        self.inner
    }
}

impl<V: ProofVerifier> ProofVerifier for CountingProofVerifier<V> {
    fn verify(&self, statement: &[u8], proof: &[u8]) -> Result<(), ProofVerifyError> {
        self.calls.fetch_add(1, AtomicOrdering::SeqCst);
        let result = self.inner.verify(statement, proof);
        match &result {
            Ok(()) => {
                self.successes.fetch_add(1, AtomicOrdering::SeqCst);
            }
            Err(_) => {
                self.failures.fetch_add(1, AtomicOrdering::SeqCst);
            }
        }
        result
    }
}

#[cfg(test)]
#[path = "a3_tests.rs"]
mod tests;

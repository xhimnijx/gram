#![forbid(unsafe_code)]

//! Deterministic `pool_v1` mempool policy (Phase V1-3).
//!
//! This module is independent of any prover or mock verifier. Production code
//! uses [`RealMempoolVerifierV1`], which calls
//! `gram_circuit_v1::verify_spend_v1` directly. The only counting/test wrapper
//! is compiled under `cfg(test)` or the default-off `test-utils` feature.
//!
//! Transactions are [`gram_storage::BlockTransaction`] values: canonical
//! `StatementV1`, both 1,852-byte ciphertexts, canonical `ProofV1` wire bytes
//! (at most 524,288 bytes), and optional TurnstileExit openings. The exact proof
//! receipt key is `(txid, SHA-512(statement), SHA-512(proof))`; cached receipts
//! never bypass static, canonical-state, conflict, cooldown, or capacity checks.
//!
//! Disconnected-block transactions go only to the bounded orphan pool through
//! [`Mempool::on_block_disconnect`]. Resurrection re-admits only still-valid,
//! conflict-free cached proofs, up to 32 per disconnected block, and never
//! invokes a verifier.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
#[cfg(any(test, feature = "test-utils"))]
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

use gram_circuit_v1::types::Val;
use gram_circuit_v1::{
    verify_spend_v1, ProofError, ProofV1, StatementError, StatementV1, MAX_PROOF_V1_BYTES,
    STATEMENT_V1_BYTES,
};
use gram_pow::{
    classify_tx_kind_v1, ct_binding_digest_v1, validate_normal_ciphertext_v1,
    validate_turnstile_exit_v1, CiphertextV1, DigestV1, PowError, TxKindV1, COINBASE_V1_MAX_LEN,
    CT_V1_LEN, EXIT_OPENINGS_V1_LEN, HEADER_LEN, MAX_BLOCK_BYTES, MAX_REGULAR_TXS,
};
use gram_storage::{coinbase_output_commitment_v1, Storage, StorageError};
use gram_types::{hash_tagged, Hash};
use p3_field::PrimeField32;
use sha2::{Digest as _, Sha512};

use crate::RateKey;

/// Storage block transaction is also the canonical mempool transaction shape.
pub use gram_storage::BlockTransaction as MempoolTx;

/// Exact cap on proof-verification receipts.
pub const RECEIPT_CACHE_CAP: usize = 8_192;
/// Exact cap on disconnected-block transactions awaiting resurrection.
pub const ORPHAN_POOL_CAP: usize = 512;
/// Maximum resurrected transactions per disconnected block.
pub const ORPHAN_BUDGET_PER_BLOCK: usize = 32;
/// Maximum queued plus in-flight proofs for one peer.
pub const PEER_PROOF_LIMIT: usize = 8;
pub const PEER_TOKEN_BURST: u32 = 8;
pub const PEER_REFILL_TOKENS: u32 = 1;
pub const GLOBAL_TOKEN_BURST: u32 = 32;
pub const GLOBAL_REFILL_TOKENS: u32 = 32;
pub const TOKEN_PERIOD_SECS: u64 = 10;
/// Minimum canonical blocks between non-cached proof attempts for one txid.
pub const REPROOF_COOLDOWN_BLOCKS: u64 = 6;
pub const SEEN_HISTORY_CAP: usize = 16_384;
pub const MAX_TRACKED_PEERS: usize = 256;
/// Canonical coinbase maturity (100 blocks). At tip T, coinbase outputs from
/// heights `T.saturating_sub(COINBASE_MATURITY - 1).max(1)..=T` are still in
/// the immature ring and absent from the active commitment leaves.
pub const COINBASE_MATURITY: u64 = gram_pow::MATURITY_BLOCKS;

/// Maximum canonical ProofV1 wire size (512 KiB).
pub const MAX_PROOF_BYTES: usize = MAX_PROOF_V1_BYTES;
/// Maximum regular transactions in one block (16).
pub const MAX_TXS_PER_BLOCK: usize = MAX_REGULAR_TXS;
/// Header + worst-case coinbase + regular-tx count byte. The worst-case
/// coinbase is 26-byte header + 128 * 88-byte outputs = 11,290 bytes.
pub const TEMPLATE_FIXED_OVERHEAD: usize = HEADER_LEN + COINBASE_V1_MAX_LEN + 1;
/// Fixed storage record bytes before the optional 176-byte exit openings and
/// before proof bytes: statement + ct0 + ct1 + kind byte + proof-length u32.
pub const TX_RECORD_FIXED_BYTES: usize = STATEMENT_V1_BYTES + 2 * CT_V1_LEN + 1 + 4;

/// Caller-supplied deterministic time. Implementations must be monotonic;
/// backwards time simply yields no refill.
pub trait Clock {
    fn now_secs(&self) -> u64;
}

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

/// Read-only canonical state questions needed by the mempool. A caller should
/// answer all of them from one committed canonical tip. Implementations that
/// cannot answer safely must fail closed (spent/known/confirmed true, anchor
/// false, or an unusable tip height).
pub trait ChainStateView {
    fn g_pool1(&self) -> DigestV1;
    fn tip_height(&self) -> u64;
    fn is_nullifier_spent(&self, nullifier: &DigestV1) -> bool;
    fn is_known_commitment(&self, commitment: &DigestV1) -> bool;
    fn anchor_allowed(&self, anchor: &DigestV1) -> bool;
    fn is_confirmed_txid(&self, txid: &Hash) -> bool;
}

/// Read-only `gram_storage::Storage` adapter. Storage has no public
/// commitment-membership or canonical-txid index, so these two queries scan the
/// committed tables. Any storage error is treated conservatively as rejection.
impl ChainStateView for Storage {
    fn g_pool1(&self) -> DigestV1 {
        Storage::g_pool1(self)
    }

    fn tip_height(&self) -> u64 {
        match Storage::tip(self) {
            Ok(tip) => tip.height,
            Err(_) => u64::MAX,
        }
    }

    fn is_nullifier_spent(&self, nullifier: &DigestV1) -> bool {
        Storage::is_nullifier_spent(self, nullifier).unwrap_or(true)
    }

    fn is_known_commitment(&self, commitment: &DigestV1) -> bool {
        let Ok(state) = Storage::state(self) else {
            return true;
        };
        for index in 0..state.commitment_leaf_count {
            match Storage::commitment_leaf(self, index) {
                Ok(Some(leaf)) if &leaf == commitment => return true,
                Ok(Some(_)) => {}
                _ => return true,
            }
        }
        let Ok(tip) = Storage::tip(self) else {
            return true;
        };
        if tip.height >= 1 {
            let window_start = tip
                .height
                .saturating_sub(COINBASE_MATURITY.saturating_sub(1))
                .max(1);
            let g_pool1 = Storage::g_pool1(self);
            let mut block_id = tip.block_id;
            let mut height = tip.height;
            while height >= window_start {
                let Ok(Some(header)) = Storage::header_by_id(self, &block_id) else {
                    return true;
                };
                if header.height != height {
                    return true;
                }
                let Ok(Some(body)) = Storage::block_by_id(self, &block_id) else {
                    return true;
                };
                if let Some(coinbase) = &body.coinbase {
                    for output in &coinbase.outputs {
                        match coinbase_output_commitment_v1(&g_pool1, output) {
                            Ok(candidate) if &candidate == commitment => return true,
                            Ok(_) => {}
                            Err(_) => return true,
                        }
                    }
                }
                if height == window_start {
                    break;
                }
                block_id = header.parent_block_id;
                height -= 1;
            }
        }
        false
    }

    fn anchor_allowed(&self, anchor: &DigestV1) -> bool {
        Storage::anchor_allowed(self, anchor).unwrap_or(false)
    }

    fn is_confirmed_txid(&self, txid: &Hash) -> bool {
        let Ok(tip) = Storage::tip(self) else {
            return true;
        };
        let mut block_id = tip.block_id;
        for _ in 0..=tip.height {
            let Ok(Some(header)) = Storage::header_by_id(self, &block_id) else {
                return true;
            };
            // The genesis block is header-only and storage does not persist a
            // separate body row for it; it can never confirm a regular txid.
            if header.height == 0 {
                return false;
            }
            let Ok(Some(body)) = Storage::block_by_id(self, &block_id) else {
                return true;
            };
            for tx in &body.transactions {
                match tx.txid() {
                    Ok(confirmed) if &confirmed == txid => return true,
                    Ok(_) => {}
                    Err(_) => return true,
                }
            }
            block_id = header.parent_block_id;
        }
        true
    }
}

/// Exact proof receipt key: `(txid, SHA-512(statement), SHA-512(proof))`.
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
        Self {
            txid,
            statement_sha512: sha512_64(statement),
            proof_sha512: sha512_64(proof),
        }
    }

    pub fn for_valid_statement(
        txid: Hash,
        statement: &StatementV1,
        proof: &[u8],
    ) -> Result<Self, StatementError> {
        let bytes = statement.to_bytes()?;
        Ok(Self::new(txid, &bytes, proof))
    }
}

fn sha512_64(bytes: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(&Sha512::digest(bytes));
    out
}

fn digest_field(values: &[Val; 12]) -> DigestV1 {
    let mut out = [0u32; 12];
    for (slot, value) in out.iter_mut().zip(values.iter()) {
        *slot = value.as_canonical_u32();
    }
    out
}

fn effects_from_statement(
    statement: &StatementV1,
) -> ([DigestV1; 2], [DigestV1; 2]) {
    (
        [
            digest_field(&statement.nf[0]),
            digest_field(&statement.nf[1]),
        ],
        [
            digest_field(&statement.cm_out[0]),
            digest_field(&statement.cm_out[1]),
        ],
    )
}

fn txid_from_parts(
    statement_bytes: &[u8; STATEMENT_V1_BYTES],
    ct0: &CiphertextV1,
    ct1: &CiphertextV1,
) -> Hash {
    let mut preimage = Vec::with_capacity(STATEMENT_V1_BYTES + 2 * CT_V1_LEN);
    preimage.extend_from_slice(statement_bytes);
    preimage.extend_from_slice(ct0);
    preimage.extend_from_slice(ct1);
    hash_tagged("gram/v1/txid", &[&preimage])
}

fn txid_v1(item: &MempoolTx) -> Result<Hash, StatementError> {
    let statement_bytes = item.statement.to_bytes()?;
    Ok(txid_from_parts(&statement_bytes, &item.ct0, &item.ct1))
}

fn tx_encoded_len(item: &MempoolTx) -> usize {
    TX_RECORD_FIXED_BYTES
        .saturating_add(if item.exit_openings.is_some() {
            EXIT_OPENINGS_V1_LEN
        } else {
            0
        })
        .saturating_add(item.proof.len())
}

/// Upper bound for a block containing `transactions` plus the header, a
/// worst-case 128-output coinbase, and per-transaction length prefixes.
pub fn template_block_size_upper_bound(transactions: &[MempoolTx]) -> usize {
    transactions.iter().fold(TEMPLATE_FIXED_OVERHEAD, |total, item| {
        total.saturating_add(4).saturating_add(tx_encoded_len(item))
    })
}

/// Phase V1-3 configuration. Defaults are the exact policy bounds.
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
            max_accepted_bytes: 64 * 1024 * 1024,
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
    Statement(StatementError),
    FeeOutOfRange(u64),
    Pow(PowError),
    ProofCodec(ProofError),
    ProofTooLarge { actual: usize, maximum: usize },
    Storage(StorageError),
    WrongPool,
    CtDigestMismatch,
    InvalidTxKind,
    HeightOverflow,
    BadAnchor,
    NullifierSpent(DigestV1),
    CommitmentKnown(DigestV1),
    AlreadyConfirmed(Hash),
    NullifierConflict(DigestV1),
    CommitmentConflict(DigestV1),
    PeerProofLimit { maximum: usize },
    PeerRateLimited,
    GlobalRateLimited,
    PeerTableFull,
    ReproofCooldown { next_height: u64 },
    ProofJobPending(Hash),
    MempoolFull,
    ProofRejected(ProofReject),
    UnknownJob(Hash),
    InvalidJobState(Hash),
}

impl fmt::Display for MempoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for MempoolError {}

impl From<StatementError> for MempoolError {
    fn from(value: StatementError) -> Self {
        match value {
            StatementError::FeeOutOfRange(fee) => Self::FeeOutOfRange(fee),
            other => Self::Statement(other),
        }
    }
}

impl From<PowError> for MempoolError {
    fn from(value: PowError) -> Self {
        Self::Pow(value)
    }
}

impl From<ProofError> for MempoolError {
    fn from(value: ProofError) -> Self {
        Self::ProofCodec(value)
    }
}

impl From<StorageError> for MempoolError {
    fn from(value: StorageError) -> Self {
        Self::Storage(value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofReject {
    Rejected,
}

/// Backend boundary for proof workers. There is deliberately no default mock
/// implementation and production `Mempool` never installs a default verifier.
pub trait MempoolProofVerifier {
    fn verify(&self, statement: &StatementV1, proof: &ProofV1) -> Result<(), ProofReject>;
}

/// Production verifier: direct `verify_spend_v1`, with no mock fallback.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RealMempoolVerifierV1;

impl RealMempoolVerifierV1 {
    pub fn verify(&self, statement: &StatementV1, proof: &ProofV1) -> Result<(), ProofReject> {
        verify_spend_v1(statement, proof).map_err(|_| ProofReject::Rejected)
    }
}

impl MempoolProofVerifier for RealMempoolVerifierV1 {
    fn verify(&self, statement: &StatementV1, proof: &ProofV1) -> Result<(), ProofReject> {
        RealMempoolVerifierV1::verify(self, statement, proof)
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

/// Exact data handed to a bounded proof worker. The proof was already
/// canonically decoded at admission.
pub struct VerifyJob {
    pub txid: Hash,
    pub statement: StatementV1,
    pub proof: ProofV1,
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
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SeenRecord {
    last_job_height: Option<u64>,
    /// SHA-512 of the most recently accepted/existing proof for this txid.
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisconnectOutcome {
    pub stored: Vec<Hash>,
    pub evicted: Vec<Hash>,
    pub rejected: Vec<Hash>,
    pub removed_from_mempool: Vec<Hash>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrphanDropReason {
    InvalidStatic,
    AnchorNotAllowed,
    NullifierSpent,
    CommitmentKnown,
    AlreadyConfirmed,
    AlreadyAccepted,
    PendingJob,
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

#[derive(Clone, Debug)]
struct StaticInfo {
    txid: Hash,
    encoded_len: usize,
    receipt_key: ReceiptKey,
    effects: ([DigestV1; 2], [DigestV1; 2]),
    tip_height: u64,
}

/// Deterministic bounded pool_v1 mempool.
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
    nullifier_owner: BTreeMap<DigestV1, Hash>,
    commitment_owner: BTreeMap<DigestV1, Hash>,
    peer_budgets: BTreeMap<RateKey, PeerBudget>,
    global_tokens: TokenBucket,
}

impl fmt::Debug for Mempool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("pool_v1::Mempool")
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

    /// Deterministic accepted-pool eviction plan. Accepted entries are ordered
    /// worst-first: exact fee rate ascending, then txid descending. The plan is
    /// the minimal prefix needed to free transaction-count and byte budgets.
    /// A candidate is eligible only when its fee rate is strictly higher than
    /// every victim; equal-rate churn is rejected. An empty plan is a direct
    /// fit. `None` means `MempoolFull` (no mutation has occurred).
    fn eviction_plan(
        &self,
        txid: &Hash,
        fee: u64,
        encoded_len: usize,
        replaces: bool,
    ) -> Option<Vec<Hash>> {
        let replaces = replaces && self.accepted.contains_key(txid);
        let (mut projected_count, mut projected_bytes) = if replaces {
            let old = self.accepted.get(txid)?;
            (
                self.accepted.len().checked_sub(1)?,
                self.accepted_bytes.checked_sub(old.encoded_len)?,
            )
        } else {
            (self.accepted.len(), self.accepted_bytes)
        };
        let mut victims: Vec<&AcceptedEntry> = self
            .accepted
            .values()
            .filter(|entry| !(replaces && &entry.txid == txid))
            .collect();
        victims.sort_by(|left, right| {
            fee_rate_cmp(
                left.item.statement.fee,
                left.encoded_len,
                right.item.statement.fee,
                right.encoded_len,
                &left.txid,
                &right.txid,
            )
            .reverse()
        });
        let mut plan = Vec::new();
        let mut index = 0usize;
        while projected_count
            .checked_add(1)
            .map_or(true, |count| count > self.config.max_accepted_transactions)
            || projected_bytes
                .checked_add(encoded_len)
                .map_or(true, |bytes| bytes > self.config.max_accepted_bytes)
        {
            let victim = victims.get(index)?;
            let candidate_scaled = (fee as u128) * (victim.encoded_len as u128);
            let victim_scaled = (victim.item.statement.fee as u128) * (encoded_len as u128);
            if candidate_scaled <= victim_scaled {
                return None;
            }
            plan.push(victim.txid);
            projected_count = projected_count.checked_sub(1)?;
            projected_bytes = projected_bytes.checked_sub(victim.encoded_len)?;
            index += 1;
        }
        Some(plan)
    }

    fn validate_static(
        &self,
        item: &MempoolTx,
        view: &impl ChainStateView,
    ) -> Result<StaticInfo, MempoolError> {
        let statement = &item.statement;
        statement.validate()?;
        let g_pool1 = view.g_pool1();
        if digest_field(&statement.g_pool1) != g_pool1 {
            return Err(MempoolError::WrongPool);
        }
        let effects = effects_from_statement(statement);
        match classify_tx_kind_v1(&item.ct0, &item.ct1) {
            TxKindV1::Normal => {
                if item.exit_openings.is_some() {
                    return Err(MempoolError::InvalidTxKind);
                }
                validate_normal_ciphertext_v1(&item.ct0)?;
                validate_normal_ciphertext_v1(&item.ct1)?;
            }
            TxKindV1::TurnstileExit => {
                let Some(openings) = &item.exit_openings else {
                    return Err(MempoolError::InvalidTxKind);
                };
                validate_turnstile_exit_v1(
                    &g_pool1,
                    &effects.1,
                    openings,
                    &item.ct0,
                    &item.ct1,
                )?;
            }
            TxKindV1::Invalid => return Err(MempoolError::InvalidTxKind),
        }
        let expected_ct_digest = ct_binding_digest_v1(&g_pool1, &item.ct0, &item.ct1)?;
        if digest_field(&statement.ct_binding_digest) != expected_ct_digest {
            return Err(MempoolError::CtDigestMismatch);
        }
        if item.proof.len() > MAX_PROOF_V1_BYTES {
            return Err(MempoolError::ProofTooLarge {
                actual: item.proof.len(),
                maximum: MAX_PROOF_V1_BYTES,
            });
        }
        let _decoded = ProofV1::decode(&item.proof).map_err(MempoolError::ProofCodec)?;
        let statement_bytes = statement.to_bytes()?;
        let txid = txid_from_parts(&statement_bytes, &item.ct0, &item.ct1);
        let receipt_key = ReceiptKey::new(txid, &statement_bytes, &item.proof);
        let tip_height = view.tip_height();
        if tip_height == u64::MAX {
            return Err(MempoolError::HeightOverflow);
        }
        if view.is_confirmed_txid(&txid) {
            return Err(MempoolError::AlreadyConfirmed(txid));
        }
        if !view.anchor_allowed(&digest_field(&statement.anchor_root)) {
            return Err(MempoolError::BadAnchor);
        }
        for nullifier in &effects.0 {
            if view.is_nullifier_spent(nullifier) {
                return Err(MempoolError::NullifierSpent(*nullifier));
            }
        }
        for commitment in &effects.1 {
            if view.is_known_commitment(commitment) {
                return Err(MempoolError::CommitmentKnown(*commitment));
            }
        }
        Ok(StaticInfo {
            txid,
            encoded_len: tx_encoded_len(item),
            receipt_key,
            effects,
            tip_height,
        })
    }

    fn check_mempool_conflicts(
        &self,
        txid: &Hash,
        effects: &([DigestV1; 2], [DigestV1; 2]),
        allow_self: bool,
    ) -> Result<(), MempoolError> {
        for nullifier in &effects.0 {
            if let Some(owner) = self.nullifier_owner.get(nullifier) {
                if !(allow_self && owner == txid) {
                    return Err(MempoolError::NullifierConflict(*nullifier));
                }
            }
        }
        for commitment in &effects.1 {
            if let Some(owner) = self.commitment_owner.get(commitment) {
                if !(allow_self && owner == txid) {
                    return Err(MempoolError::CommitmentConflict(*commitment));
                }
            }
        }
        for (pending_txid, pending) in &self.pending {
            if pending_txid == txid {
                continue;
            }
            let (pending_nfs, pending_cms) = effects_from_statement(&pending.item.statement);
            for nullifier in &effects.0 {
                if pending_nfs.contains(nullifier) {
                    return Err(MempoolError::NullifierConflict(*nullifier));
                }
            }
            for commitment in &effects.1 {
                if pending_cms.contains(commitment) {
                    return Err(MempoolError::CommitmentConflict(*commitment));
                }
            }
        }
        Ok(())
    }

    fn known_accepted_proof_sha512(&self, txid: &Hash) -> Option<[u8; 64]> {
        if let Some(entry) = self.accepted.get(txid) {
            return Some(sha512_64(&entry.item.proof));
        }
        if let Some(record) = self.seen.get(txid) {
            return Some(record.last_proof_sha512);
        }
        if let Some(entry) = self.orphan_pool.get(txid) {
            return Some(sha512_64(&entry.item.proof));
        }
        self.receipts
            .keys()
            .find(|key| &key.txid == txid)
            .map(|key| key.proof_sha512)
    }

    fn trim_seen(&mut self) {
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

    fn clamp_seen_to_tip(&mut self, tip_height: u64) {
        for record in self.seen.values_mut() {
            if let Some(last) = record.last_job_height {
                if last > tip_height {
                    record.last_job_height = Some(tip_height);
                }
            }
        }
    }

    fn clamp_seen_for_txid(&mut self, txid: &Hash, tip_height: u64) {
        if let Some(record) = self.seen.get_mut(txid) {
            if let Some(last) = record.last_job_height {
                if last > tip_height {
                    record.last_job_height = Some(tip_height);
                }
            }
        }
    }

    fn mark_accepted_proof(
        &mut self,
        txid: Hash,
        proof_sha512: [u8; 64],
        tip_height: u64,
    ) {
        if self.config.max_seen == 0 {
            return;
        }
        let seq = self.next_seq();
        if let Some(record) = self.seen.get_mut(&txid) {
            record.last_proof_sha512 = proof_sha512;
            record.last_job_height = Some(tip_height);
            record.last_seq = seq;
        } else {
            self.seen.insert(
                txid,
                SeenRecord {
                    last_job_height: Some(tip_height),
                    last_proof_sha512: proof_sha512,
                    last_seq: seq,
                },
            );
            self.trim_seen();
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

    fn release_effects(
        &mut self,
        txid: &Hash,
        effects: &([DigestV1; 2], [DigestV1; 2]),
    ) {
        for nullifier in &effects.0 {
            if self.nullifier_owner.get(nullifier) == Some(txid) {
                self.nullifier_owner.remove(nullifier);
            }
        }
        for commitment in &effects.1 {
            if self.commitment_owner.get(commitment) == Some(txid) {
                self.commitment_owner.remove(commitment);
            }
        }
    }

    fn remove_accepted_entry(&mut self, txid: &Hash) -> Option<AcceptedEntry> {
        let entry = self.accepted.remove(txid)?;
        self.accepted_bytes = self.accepted_bytes.saturating_sub(entry.encoded_len);
        let effects = effects_from_statement(&entry.item.statement);
        self.release_effects(txid, &effects);
        Some(entry)
    }

    fn insert_accepted_unchecked(&mut self, entry: AcceptedEntry) {
        let txid = entry.txid;
        let effects = effects_from_statement(&entry.item.statement);
        for nullifier in &effects.0 {
            let previous = self.nullifier_owner.insert(*nullifier, txid);
            debug_assert!(previous.is_none());
        }
        for commitment in &effects.1 {
            let previous = self.commitment_owner.insert(*commitment, txid);
            debug_assert!(previous.is_none());
        }
        self.accepted_bytes = self.accepted_bytes.saturating_add(entry.encoded_len);
        self.accepted.insert(txid, entry);
    }

    /// Zero-token validation and admission. A cached exact receipt accepts
    /// immediately; otherwise a bounded proof job is queued and tokens are
    /// charged only after every deterministic/state/conflict check passes.
    pub fn submit<C: Clock + ?Sized>(
        &mut self,
        item: MempoolTx,
        view: &impl ChainStateView,
        peer: RateKey,
        clock: &C,
    ) -> Result<Admission, MempoolError> {
        let now = clock.now_secs();
        let info = self.validate_static(&item, view)?;
        let txid = info.txid;

        if let Some(pending) = self.pending.get(&txid) {
            if pending.item.proof == item.proof {
                return Ok(Admission::Duplicate { txid });
            }
            return Err(MempoolError::ProofJobPending(txid));
        }
        let replaces_accepted = self.accepted.contains_key(&txid);
        if let Some(accepted) = self.accepted.get(&txid) {
            if accepted.item.proof == item.proof {
                return Ok(Admission::Duplicate { txid });
            }
        }
        self.check_mempool_conflicts(&txid, &info.effects, replaces_accepted)?;

        let proof_sha512 = info.receipt_key.proof_sha512;
        let known_proof = self.known_accepted_proof_sha512(&txid);
        let is_reproof = known_proof.map_or(false, |known| known != proof_sha512);
        let tip_height = info.tip_height;
        self.clamp_seen_for_txid(&txid, tip_height);

        // Exact receipt bytes may re-enter without a verifier or proof token,
        // but only when this is not a replacement with different proof bytes.
        if !is_reproof && self.receipts.contains_key(&info.receipt_key) {
            let victims = self
                .eviction_plan(&txid, item.statement.fee, info.encoded_len, false)
                .ok_or(MempoolError::MempoolFull)?;
            for victim in victims {
                let _ = self.remove_accepted_entry(&victim);
            }
            self.touch_receipt(&info.receipt_key);
            self.orphan_pool.remove(&txid);
            self.mark_accepted_proof(txid, proof_sha512, tip_height);
            self.insert_accepted_unchecked(AcceptedEntry {
                item,
                txid,
                encoded_len: info.encoded_len,
            });
            return Ok(Admission::Accepted { txid });
        }

        if known_proof.is_some() {
            let last_height = self
                .seen
                .get(&txid)
                .and_then(|record| record.last_job_height)
                .or_else(|| {
                    if replaces_accepted {
                        Some(tip_height)
                    } else {
                        None
                    }
                });
            if let Some(last_height) = last_height {
                let next_height =
                    last_height.saturating_add(self.config.reproof_cooldown_blocks);
                if tip_height < next_height {
                    return Err(MempoolError::ReproofCooldown { next_height });
                }
            }
        }

        // Zero-token capacity/eviction precheck before peer/global charges and
        // before any queue mutation. The plan is re-evaluated at finish time.
        let _queued_plan = self
            .eviction_plan(
                &txid,
                item.statement.fee,
                info.encoded_len,
                replaces_accepted,
            )
            .ok_or(MempoolError::MempoolFull)?;

        self.charge_proof_start(peer, now)?;

        // Old accepted proof and its receipts are deliberately NOT touched
        // here: the replacement swaps only after the new proof succeeds.
        self.pending_bytes = self.pending_bytes.saturating_add(info.encoded_len);
        self.pending.insert(
            txid,
            PendingEntry {
                item,
                txid,
                encoded_len: info.encoded_len,
                status: EntryStatus::Queued,
                peer,
                receipt_key: info.receipt_key,
            },
        );
        self.queue.push_back(txid);
        Ok(Admission::Queued { txid })
    }

    /// Synchronous convenience for callers with a verifier. A cached acceptance
    /// never invokes it. Production callers should pass
    /// [`RealMempoolVerifierV1`]; tests may pass a counting wrapper.
    pub fn submit_and_verify<
        V: MempoolProofVerifier + ?Sized,
        C: Clock + ?Sized,
    >(
        &mut self,
        item: MempoolTx,
        view: &impl ChainStateView,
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

    /// Synchronous production convenience using the real verifier directly.
    pub fn submit_and_verify_real<C: Clock + ?Sized>(
        &mut self,
        item: MempoolTx,
        view: &impl ChainStateView,
        peer: RateKey,
        clock: &C,
    ) -> Result<Admission, MempoolError> {
        self.submit_and_verify(item, view, peer, clock, &RealMempoolVerifierV1)
    }

    /// Dequeue the next queued proof job. Tokens were charged at admission;
    /// starting does not free the per-peer outstanding slot.
    pub fn next_job(&mut self) -> Option<VerifyJob> {
        while let Some(txid) = self.queue.pop_front() {
            if let Some(job) = self.begin_job(&txid) {
                return Some(job);
            }
        }
        None
    }

    fn begin_job(&mut self, txid: &Hash) -> Option<VerifyJob> {
        let statement = self.pending.get(txid)?.item.statement.clone();
        let proof = ProofV1::decode(&self.pending.get(txid)?.item.proof)
            .expect("pending proof was canonically decoded at admission");
        let entry = self.pending.get_mut(txid)?;
        if entry.status != EntryStatus::Queued {
            return None;
        }
        entry.status = EntryStatus::InFlight;
        let job = VerifyJob {
            txid: *txid,
            statement,
            proof,
        };
        self.remove_from_queue(txid);
        Some(job)
    }

    /// Complete one in-flight proof. A re-proof replaces the old accepted
    /// proof and receipts only after verification, static/state/conflict, and
    /// capacity checks all succeed. Failure leaves the old accepted proof and
    /// its receipt untouched.
    pub fn finish_job(
        &mut self,
        txid: &Hash,
        result: Result<(), ProofReject>,
        view: &impl ChainStateView,
    ) -> Result<Admission, MempoolError> {
        let pending_status = self.pending.get(txid).map(|entry| entry.status);
        if let Some(status) = pending_status {
            if status == EntryStatus::Queued {
                return Err(MempoolError::InvalidJobState(*txid));
            }
        } else if self.accepted.contains_key(txid) {
            self.remove_from_queue(txid);
            return Ok(Admission::Accepted { txid: *txid });
        } else {
            self.remove_from_queue(txid);
            return Err(MempoolError::UnknownJob(*txid));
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
                let info = self.validate_static(&entry.item, view)?;
                if info.txid != *txid {
                    return Err(MempoolError::UnknownJob(*txid));
                }
                let replaces_accepted = self.accepted.contains_key(txid);
                self.check_mempool_conflicts(txid, &info.effects, replaces_accepted)?;
                let victims = self
                    .eviction_plan(
                        txid,
                        entry.item.statement.fee,
                        entry.encoded_len,
                        replaces_accepted,
                    )
                    .ok_or(MempoolError::MempoolFull)?;

                // All fallible checks passed. Commit the accepted swap and
                // receipt swap together with no further fallible operations.
                if replaces_accepted {
                    let _ = self.remove_accepted_entry(txid);
                }
                for victim in victims {
                    let _ = self.remove_accepted_entry(&victim);
                }
                self.evict_receipts_for_txid(txid);
                self.insert_receipt(entry.receipt_key);
                self.mark_accepted_proof(*txid, info.receipt_key.proof_sha512, info.tip_height);
                self.orphan_pool.remove(txid);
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
    /// bounded orphan pool. Eviction retains the best 512 by exact fee rate
    /// descending, then txid ascending; the victim is therefore the lowest fee
    /// rate and, on a tie, the highest txid. This never queues proof work.
    pub fn on_block_disconnect(
        &mut self,
        block_id: Hash,
        transactions: &[MempoolTx],
    ) -> DisconnectOutcome {
        let mut stored = Vec::new();
        let mut evicted = Vec::new();
        let mut rejected = Vec::new();
        let mut removed_from_mempool = Vec::new();
        for item in transactions {
            let Ok(txid) = txid_v1(item) else {
                continue;
            };
            if self.remove_pending_entry(&txid).is_some() {
                removed_from_mempool.push(txid);
            }
            if self.remove_accepted_entry(&txid).is_some() {
                removed_from_mempool.push(txid);
            }
            self.orphan_pool.remove(&txid);
            if self.config.max_orphans == 0 {
                rejected.push(txid);
                continue;
            }
            let candidate = OrphanEntry {
                item: item.clone(),
                txid,
                encoded_len: tx_encoded_len(item),
                block_id,
            };
            if self.orphan_pool.len() < self.config.max_orphans {
                self.orphan_pool.insert(txid, candidate);
                stored.push(txid);
                continue;
            }
            let worst = self
                .orphan_pool
                .iter()
                .max_by(|(left_id, left), (right_id, right)| {
                    fee_rate_cmp(
                        left.item.statement.fee,
                        left.encoded_len,
                        right.item.statement.fee,
                        right.encoded_len,
                        left_id,
                        right_id,
                    )
                })
                .map(|(id, _)| *id);
            let Some(worst) = worst else {
                rejected.push(txid);
                continue;
            };
            let Some(worst_entry) = self.orphan_pool.get(&worst) else {
                rejected.push(txid);
                continue;
            };
            let candidate_is_better = fee_rate_cmp(
                candidate.item.statement.fee,
                candidate.encoded_len,
                worst_entry.item.statement.fee,
                worst_entry.encoded_len,
                &txid,
                &worst,
            ) == Ordering::Less;
            if candidate_is_better {
                self.orphan_pool.remove(&worst);
                evicted.push(worst);
                self.orphan_pool.insert(txid, candidate);
                stored.push(txid);
            } else {
                rejected.push(txid);
            }
        }
        dedup_preserve_order(&mut stored);
        dedup_preserve_order(&mut evicted);
        dedup_preserve_order(&mut rejected);
        dedup_preserve_order(&mut removed_from_mempool);
        DisconnectOutcome {
            stored,
            evicted,
            rejected,
            removed_from_mempool,
        }
    }

    /// Variant of [`Self::on_block_disconnect`] for callers that already know
    /// the post-disconnect canonical tip height. It clamps stored proof
    /// cooldown anchors before moving transactions to the orphan pool.
    pub fn on_block_disconnect_at(
        &mut self,
        block_id: Hash,
        transactions: &[MempoolTx],
        tip_height: u64,
    ) -> DisconnectOutcome {
        self.clamp_seen_to_tip(tip_height);
        self.on_block_disconnect(block_id, transactions)
    }

    fn classify_orphan_error(&self, error: &MempoolError) -> OrphanDropReason {
        match error {
            MempoolError::BadAnchor => OrphanDropReason::AnchorNotAllowed,
            MempoolError::NullifierSpent(_) => OrphanDropReason::NullifierSpent,
            MempoolError::CommitmentKnown(_) => OrphanDropReason::CommitmentKnown,
            MempoolError::AlreadyConfirmed(_) => OrphanDropReason::AlreadyConfirmed,
            MempoolError::NullifierConflict(_) => OrphanDropReason::NullifierConflict,
            MempoolError::CommitmentConflict(_) => OrphanDropReason::CommitmentConflict,
            _ => OrphanDropReason::InvalidStatic,
        }
    }

    /// Attempt cached resurrection of one disconnected block's orphans against
    /// the new canonical view. All entries carrying `block_id` are consumed by
    /// this call. Only exact cached proofs re-enter; no verifier/token is used.
    pub fn resurrect_block(
        &mut self,
        block_id: &Hash,
        view: &impl ChainStateView,
    ) -> ResurrectOutcome {
        self.clamp_seen_to_tip(view.tip_height());
        let mut dropped = Vec::new();
        let old_pool = std::mem::take(&mut self.orphan_pool);
        let mut candidates: Vec<(OrphanEntry, StaticInfo)> = Vec::new();
        for (txid, entry) in old_pool {
            if &entry.block_id != block_id {
                self.orphan_pool.insert(txid, entry);
                continue;
            }
            let info = match self.validate_static(&entry.item, view) {
                Err(error) => {
                    dropped.push(OrphanDrop {
                        txid,
                        reason: self.classify_orphan_error(&error),
                    });
                    continue;
                }
                Ok(info) if info.txid != txid => {
                    dropped.push(OrphanDrop {
                        txid,
                        reason: OrphanDropReason::InvalidStatic,
                    });
                    continue;
                }
                Ok(info) => info,
            };
            if self.accepted.contains_key(&txid) {
                dropped.push(OrphanDrop {
                    txid,
                    reason: OrphanDropReason::AlreadyAccepted,
                });
                continue;
            }
            if self.pending.contains_key(&txid) {
                dropped.push(OrphanDrop {
                    txid,
                    reason: OrphanDropReason::PendingJob,
                });
                continue;
            }
            if let Err(error) =
                self.check_mempool_conflicts(&txid, &info.effects, false)
            {
                dropped.push(OrphanDrop {
                    txid,
                    reason: self.classify_orphan_error(&error),
                });
                continue;
            }
            if !self.receipts.contains_key(&info.receipt_key) {
                dropped.push(OrphanDrop {
                    txid,
                    reason: OrphanDropReason::NoCachedReceipt,
                });
                continue;
            }
            candidates.push((entry, info));
        }

        candidates.sort_by(|(left, left_info), (right, right_info)| {
            fee_rate_cmp(
                left.item.statement.fee,
                left.encoded_len,
                right.item.statement.fee,
                right.encoded_len,
                &left_info.txid,
                &right_info.txid,
            )
        });

        let budget = self.config.orphan_budget_per_block;
        let mut resurrected = Vec::new();
        for (index, (entry, info)) in candidates.into_iter().enumerate() {
            if index >= budget {
                dropped.push(OrphanDrop {
                    txid: entry.txid,
                    reason: OrphanDropReason::OverBudget,
                });
                continue;
            }
            if let Err(error) = self.check_mempool_conflicts(&entry.txid, &info.effects, false) {
                dropped.push(OrphanDrop {
                    txid: entry.txid,
                    reason: self.classify_orphan_error(&error),
                });
                continue;
            }
            let victims = match self.eviction_plan(
                &entry.txid,
                entry.item.statement.fee,
                entry.encoded_len,
                false,
            ) {
                Some(victims) => victims,
                None => {
                    dropped.push(OrphanDrop {
                        txid: entry.txid,
                        reason: OrphanDropReason::PoolFull,
                    });
                    continue;
                }
            };
            if !self.touch_receipt(&info.receipt_key) {
                dropped.push(OrphanDrop {
                    txid: entry.txid,
                    reason: OrphanDropReason::NoCachedReceipt,
                });
                continue;
            }
            for victim in victims {
                let _ = self.remove_accepted_entry(&victim);
            }
            self.mark_accepted_proof(
                entry.txid,
                info.receipt_key.proof_sha512,
                info.tip_height,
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
    /// retained: proof validity is independent of later canonical state.
    pub fn reconcile(&mut self, view: &impl ChainStateView) -> ReconcileOutcome {
        self.clamp_seen_to_tip(view.tip_height());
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
                    let info = self.validate_static(&entry.item, view);
                    match info {
                        Err(_) => false,
                        Ok(info) => {
                            let replaces = self.accepted.contains_key(&txid);
                            self.check_mempool_conflicts(&txid, &info.effects, replaces)
                                .is_ok()
                        }
                    }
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

    /// Deterministic block template: up to 16 conflict-free accepted txs,
    /// exact fee-rate descending then txid ascending, whose records plus
    /// per-tx length prefixes, header, worst-case 128-output coinbase and
    /// tx-count byte fit within `MAX_BLOCK_BYTES`.
    pub fn template(&self) -> Vec<MempoolTx> {
        self.select_for_block_with_limits(MAX_TXS_PER_BLOCK, MAX_BLOCK_BYTES)
    }

    pub fn select_for_block(&self) -> Vec<MempoolTx> {
        self.template()
    }

    /// Same deterministic selection with an explicit whole-block byte bound.
    pub fn select_for_block_with_limits(
        &self,
        max_txs: usize,
        max_block_bytes: usize,
    ) -> Vec<MempoolTx> {
        if TEMPLATE_FIXED_OVERHEAD > max_block_bytes {
            return Vec::new();
        }
        let mut candidates: Vec<&AcceptedEntry> = self.accepted.values().collect();
        candidates.sort_by(|left, right| {
            fee_rate_cmp(
                left.item.statement.fee,
                left.encoded_len,
                right.item.statement.fee,
                right.encoded_len,
                &left.txid,
                &right.txid,
            )
        });
        let mut selected = Vec::new();
        let mut used = TEMPLATE_FIXED_OVERHEAD;
        let mut selected_nullifiers = BTreeSet::new();
        let mut selected_commitments = BTreeSet::new();
        for entry in candidates {
            if selected.len() >= max_txs {
                break;
            }
            let effects = effects_from_statement(&entry.item.statement);
            if effects
                .0
                .iter()
                .any(|nullifier| selected_nullifiers.contains(nullifier))
            {
                continue;
            }
            if effects
                .1
                .iter()
                .any(|commitment| selected_commitments.contains(commitment))
            {
                continue;
            }
            let Some(cost) = entry.encoded_len.checked_add(4) else {
                continue;
            };
            let Some(next_used) = used.checked_add(cost) else {
                continue;
            };
            if next_used > max_block_bytes {
                continue;
            }
            used = next_used;
            for nullifier in effects.0 {
                selected_nullifiers.insert(nullifier);
            }
            for commitment in effects.1 {
                selected_commitments.insert(commitment);
            }
            selected.push(entry.item.clone());
        }
        selected
    }
}

/// Exact fee-rate comparator: higher `fee / encoded_len` first (cross-multiplied
/// in u128, no floating point), then lexicographically smaller txid first.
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

/// Transparent counting wrapper for tests. It delegates every decision to the
/// wrapped verifier and is absent from production builds unless `test-utils` is
/// explicitly enabled.
#[cfg(any(test, feature = "test-utils"))]
pub struct CountingProofVerifier<V> {
    inner: V,
    calls: AtomicUsize,
    successes: AtomicUsize,
    failures: AtomicUsize,
}

#[cfg(any(test, feature = "test-utils"))]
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

#[cfg(any(test, feature = "test-utils"))]
impl<V: MempoolProofVerifier> MempoolProofVerifier for CountingProofVerifier<V> {
    fn verify(&self, statement: &StatementV1, proof: &ProofV1) -> Result<(), ProofReject> {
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

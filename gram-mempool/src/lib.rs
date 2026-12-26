#![forbid(unsafe_code)]

//! Bounded Phase 4 mempool admission and proof-verification boundary.
//!
//! Structural checks, effect-ID deduplication, and the bounded proof-work queue
//! are kept separate from the verified `Accepted` pool. An unverified entry
//! never reserves a nullifier/commitment and can never displace an accepted
//! transaction. Proof verification is delegated to a caller-supplied
//! `gram-tx::ProofVerifier` (in production, the node's verifier wrapping
//! `gram-zk-verifier`). Only after full verification may an entry compete for
//! accepted-pool capacity, reserve effects, become a block candidate, or be
//! eligible for gossip. This crate does not link any proving/verification
//! backend itself.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use gram_state::{State, StateError};
use gram_tx::{ProofVerifier, ProofVerifyError, Transaction, TxDecodeError, TxError};
use gram_types::{Hash, STATEMENT_LEN};

mod rate;

pub use rate::{RateKey, RateLimitConfig, RateLimiter};

/// Deterministic Phase V1-3 `pool_v1` mempool: direct `RealMempoolVerifierV1`
/// verification, exact proof-receipt cache, bounded orphan resurrection,
/// deterministic clocks, per-peer/global proof token buckets, re-proof
/// cooldowns, and conflict-free 16-transaction templates.
///
/// The pre-A3 `Mempool` surface above remains in place for the archived
/// Phase 4 callers still present in the workspace. New `pool_v1` code should
/// use `gram_mempool::pool_v1::Mempool` (also re-exported as [`PoolV1Mempool`]).
/// The old `a3` path is kept as a module alias for source compatibility.
#[path = "a3.rs"]
pub mod pool_v1;
pub use pool_v1 as a3;

pub use pool_v1::Mempool as PoolV1Mempool;
pub use pool_v1::MempoolConfig as PoolV1MempoolConfig;
pub use pool_v1::MempoolError as PoolV1MempoolError;
pub use pool_v1::Mempool as PowMempool;
pub use pool_v1::MempoolConfig as PowMempoolConfig;
pub use pool_v1::MempoolError as PowMempoolError;

/// Exact canonical v1 proof wire size. This is intentionally defined locally
/// until the shared core constant is finalized; the production node verifier
/// enforces the same value.
pub const CANONICAL_PROOF_BYTES: usize = 223_007;
/// A structurally admitted transaction is at most fixed overhead + proof.
pub const MAX_MEMPOOL_TX_BYTES: usize = gram_tx::TX_FIXED_OVERHEAD + 4 + CANONICAL_PROOF_BYTES;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MempoolError {
    Transaction(TxError),
    Decode(TxDecodeError),
    State(StateError),
    WrongChain,
    MinFee { got: u64, minimum: u64 },
    ProofWireLength { expected: usize, actual: usize },
    TransactionTooLarge { actual: usize, maximum: usize },
    HeightOverflow,
    Expired { next_height: u64, valid_until: u64 },
    BadAnchor,
    NullifierSpent(Hash),
    CommitmentKnown(Hash),
    NullifierConflict(Hash),
    CommitmentConflict(Hash),
    RateLimited,
    VerifyQueueFull,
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

impl From<TxDecodeError> for MempoolError {
    fn from(value: TxDecodeError) -> Self {
        Self::Decode(value)
    }
}

impl From<StateError> for MempoolError {
    fn from(value: StateError) -> Self {
        Self::State(value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Structurally admitted and waiting for proof verification.
    Queued { txid: Hash },
    /// Fully verified; eligible for forwarding and block selection.
    Accepted { txid: Hash },
    /// Effect ID already present in the mempool. No identity is implied.
    Duplicate { txid: Hash },
}

impl Admission {
    pub fn txid(&self) -> &Hash {
        match self {
            Self::Queued { txid } | Self::Accepted { txid } | Self::Duplicate { txid } => txid,
        }
    }
}

/// The only data handed across the worker boundary: the exact statement bytes
/// and canonical proof bytes required by `ProofVerifier::verify`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyJob {
    pub txid: Hash,
    pub statement: [u8; STATEMENT_LEN],
    pub proof: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MempoolConfig {
    /// Maximum verified transactions in the accepted pool.
    pub max_transactions: usize,
    /// Maximum encoded bytes in the verified accepted pool.
    pub max_bytes: usize,
    /// Independent bound on queued + in-flight proof jobs. Unverified work is
    /// not counted against the accepted pool's count or byte limits.
    pub max_verify_queue: usize,
    pub max_tracked_sources: usize,
    pub rate_capacity: u32,
    pub rate_refill_per_tick: u32,
    pub min_fee: u64,
}

impl Default for MempoolConfig {
    fn default() -> Self {
        Self {
            max_transactions: 64,
            max_bytes: 16 * 1024 * 1024,
            max_verify_queue: 16,
            max_tracked_sources: 256,
            rate_capacity: 32,
            rate_refill_per_tick: 1,
            min_fee: 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryStatus {
    Queued,
    InFlight,
    Accepted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    tx: Transaction,
    txid: Hash,
    encoded_len: usize,
    status: EntryStatus,
}

/// Deterministic, bounded mempool. There are no timestamps, random eviction or
/// identity fields. Time advances only through caller-supplied rate ticks.
///
/// The unverified verification queue (`pending` plus `queue`) and the verified
/// accepted pool (`accepted` plus its effect-owner maps) are disjoint. Effects
/// are reserved only when an in-flight job is promoted into `accepted`.
#[derive(Clone)]
pub struct Mempool {
    config: MempoolConfig,
    rate: RateLimiter,
    /// Structurally admitted entries whose proof is queued or in flight.
    pending: BTreeMap<Hash, Entry>,
    /// Fully verified entries eligible for gossip/block selection. This is the
    /// only pool from which capacity eviction may remove entries.
    accepted: BTreeMap<Hash, Entry>,
    /// Exact FIFO of `Queued` entries. No accepted, rejected or removed txid
    /// may remain here.
    queue: VecDeque<Hash>,
    /// Accepted-pool effect ownership only. Pending work never appears here.
    nullifier_owner: BTreeMap<Hash, Hash>,
    commitment_owner: BTreeMap<Hash, Hash>,
    pending_bytes: usize,
    accepted_bytes: usize,
}

impl fmt::Debug for Mempool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mempool")
            .field("len", &self.len())
            .field("total_bytes", &self.total_bytes())
            .field("queued", &self.queued_count())
            .field("pending", &self.pending_count())
            .field("accepted", &self.accepted_count())
            .finish()
    }
}

impl Mempool {
    pub fn new(config: MempoolConfig) -> Self {
        let rate = RateLimiter::new(RateLimitConfig {
            capacity: config.rate_capacity,
            refill_per_tick: config.rate_refill_per_tick,
            max_buckets: config.max_tracked_sources,
        });
        Self {
            config,
            rate,
            pending: BTreeMap::new(),
            accepted: BTreeMap::new(),
            queue: VecDeque::new(),
            nullifier_owner: BTreeMap::new(),
            commitment_owner: BTreeMap::new(),
            pending_bytes: 0,
            accepted_bytes: 0,
        }
    }

    pub fn config(&self) -> &MempoolConfig {
        &self.config
    }

    pub fn len(&self) -> usize {
        self.pending.len().saturating_add(self.accepted.len())
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty() && self.accepted.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.pending_bytes.saturating_add(self.accepted_bytes)
    }

    /// Encoded bytes currently held in the unverified verification queue.
    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    /// Encoded bytes currently held in the verified accepted pool.
    pub fn accepted_bytes(&self) -> usize {
        self.accepted_bytes
    }

    pub fn tracked_sources(&self) -> usize {
        self.rate.tracked_sources()
    }

    pub fn accepted_count(&self) -> usize {
        self.accepted.len()
    }

    pub fn queued_count(&self) -> usize {
        self.pending
            .values()
            .filter(|entry| entry.status == EntryStatus::Queued)
            .count()
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn is_accepted(&self, txid: &Hash) -> bool {
        self.accepted.contains_key(txid)
    }

    pub fn get(&self, txid: &Hash) -> Option<&Transaction> {
        self.accepted
            .get(txid)
            .or_else(|| self.pending.get(txid))
            .map(|entry| &entry.tx)
    }

    /// Cheap structural admission; consumes one rate token before any decoding
    /// or allocation proportional to the proof. A queued transaction has not
    /// been proof-verified and is never forwarded or selected.
    pub fn admit_structural(
        &mut self,
        tx: Transaction,
        state: &State,
        key: RateKey,
        now: u64,
    ) -> Result<Admission, MempoolError> {
        self.rate.consume(key, now)?;
        self.admit_decoded(tx, state)
    }

    /// Rate-limited raw admission. The byte bound is checked before decoding;
    /// the canonical decoder then enforces exact framing and no trailing bytes.
    pub fn admit_raw(
        &mut self,
        bytes: &[u8],
        state: &State,
        key: RateKey,
        now: u64,
    ) -> Result<Admission, MempoolError> {
        self.rate.consume(key, now)?;
        if bytes.len() > MAX_MEMPOOL_TX_BYTES {
            return Err(MempoolError::TransactionTooLarge {
                actual: bytes.len(),
                maximum: MAX_MEMPOOL_TX_BYTES,
            });
        }
        let tx = Transaction::decode(bytes)?;
        self.admit_decoded(tx, state)
    }

    fn admit_decoded(&mut self, tx: Transaction, state: &State) -> Result<Admission, MempoolError> {
        let txid = tx.txid();
        if self.accepted.contains_key(&txid) || self.pending.contains_key(&txid) {
            return Ok(Admission::Duplicate { txid });
        }
        self.validate_fields(&tx, state)?;
        self.validate_owner_conflicts(&tx)?;

        let encoded_len = tx.encode().len();
        if encoded_len > MAX_MEMPOOL_TX_BYTES {
            return Err(MempoolError::TransactionTooLarge {
                actual: encoded_len,
                maximum: MAX_MEMPOOL_TX_BYTES,
            });
        }
        if self.pending.len() >= self.config.max_verify_queue {
            return Err(MempoolError::VerifyQueueFull);
        }

        // Queue admission is effect-free: no nullifier/commitment reservation,
        // no accepted-pool capacity check and no eviction happens here.
        self.pending.insert(
            txid,
            Entry {
                tx,
                txid,
                encoded_len,
                status: EntryStatus::Queued,
            },
        );
        self.queue.push_back(txid);
        self.pending_bytes = self.pending_bytes.saturating_add(encoded_len);
        Ok(Admission::Queued { txid })
    }

    fn validate_fields(&self, tx: &Transaction, state: &State) -> Result<(), MempoolError> {
        tx.validate_shape()?;
        if tx.chain_id != state.chain_id() {
            return Err(MempoolError::WrongChain);
        }
        if tx.fee < self.config.min_fee {
            return Err(MempoolError::MinFee {
                got: tx.fee,
                minimum: self.config.min_fee,
            });
        }
        if tx.proof.len() != CANONICAL_PROOF_BYTES {
            return Err(MempoolError::ProofWireLength {
                expected: CANONICAL_PROOF_BYTES,
                actual: tx.proof.len(),
            });
        }
        if tx.encode().len() > MAX_MEMPOOL_TX_BYTES {
            return Err(MempoolError::TransactionTooLarge {
                actual: tx.encode().len(),
                maximum: MAX_MEMPOOL_TX_BYTES,
            });
        }
        let next_height = state
            .height()
            .checked_add(1)
            .ok_or(MempoolError::HeightOverflow)?;
        if next_height > tx.valid_until {
            return Err(MempoolError::Expired {
                next_height,
                valid_until: tx.valid_until,
            });
        }
        if !state.anchor_allowed(&tx.anchor_root, next_height) {
            return Err(MempoolError::BadAnchor);
        }
        for nf in &tx.nullifiers {
            if state.is_spent(nf) {
                return Err(MempoolError::NullifierSpent(*nf));
            }
        }
        for output in &tx.outputs {
            if state.is_known_commitment(&output.commitment) {
                return Err(MempoolError::CommitmentKnown(output.commitment));
            }
        }
        Ok(())
    }

    fn validate_owner_conflicts(&self, tx: &Transaction) -> Result<(), MempoolError> {
        // These maps are maintained for the verified Accepted pool only.
        for nf in &tx.nullifiers {
            if self.nullifier_owner.contains_key(nf) {
                return Err(MempoolError::NullifierConflict(*nf));
            }
        }
        for output in &tx.outputs {
            if self.commitment_owner.contains_key(&output.commitment) {
                return Err(MempoolError::CommitmentConflict(output.commitment));
            }
        }
        Ok(())
    }

    /// Computes the accepted-pool victims needed for a *verified* candidate
    /// without mutating any state. Victims are deterministic (lowest fee, then
    /// largest txid) and every victim must have a strictly lower fee than the
    /// candidate. Equal-fee replacements are therefore never allowed.
    fn eviction_plan(
        &self,
        tx: &Transaction,
        encoded_len: usize,
    ) -> Result<Vec<Hash>, MempoolError> {
        let mut projected_count = self.accepted.len();
        let mut projected_bytes = self.accepted_bytes;
        let mut victims = Vec::new();
        let mut candidates: Vec<&Entry> = self.accepted.values().collect();
        candidates.sort_by(|a, b| a.tx.fee.cmp(&b.tx.fee).then_with(|| b.txid.cmp(&a.txid)));
        let mut index = 0usize;
        while projected_count.saturating_add(1) > self.config.max_transactions
            || projected_bytes
                .checked_add(encoded_len)
                .map(|total| total > self.config.max_bytes)
                .unwrap_or(true)
        {
            let Some(victim) = candidates.get(index) else {
                return Err(MempoolError::MempoolFull);
            };
            if tx.fee <= victim.tx.fee {
                return Err(MempoolError::MempoolFull);
            }
            victims.push(victim.txid);
            projected_count = projected_count.saturating_sub(1);
            projected_bytes = projected_bytes.saturating_sub(victim.encoded_len);
            index += 1;
        }
        Ok(victims)
    }

    fn remove_from_queue(&mut self, txid: &Hash) {
        self.queue.retain(|queued| queued != txid);
    }

    fn remove_entry(&mut self, txid: &Hash) -> Option<Entry> {
        self.remove_from_queue(txid);
        if let Some(entry) = self.pending.remove(txid) {
            self.pending_bytes = self.pending_bytes.saturating_sub(entry.encoded_len);
            return Some(entry);
        }
        let entry = self.accepted.remove(txid)?;
        self.accepted_bytes = self.accepted_bytes.saturating_sub(entry.encoded_len);
        self.release_effects(&entry);
        Some(entry)
    }

    fn release_effects(&mut self, entry: &Entry) {
        for nf in &entry.tx.nullifiers {
            if self.nullifier_owner.get(nf) == Some(&entry.txid) {
                self.nullifier_owner.remove(nf);
            }
        }
        for output in &entry.tx.outputs {
            if self.commitment_owner.get(&output.commitment) == Some(&entry.txid) {
                self.commitment_owner.remove(&output.commitment);
            }
        }
    }

    /// Dequeues the next structurally admitted, not yet started proof job.
    /// The returned job is marked in-flight and removed from the pending FIFO;
    /// the caller MUST eventually pass a result to `finish_job` or the job
    /// remains bounded in memory.
    pub fn next_job(&mut self) -> Option<VerifyJob> {
        while let Some(txid) = self.queue.pop_front() {
            if let Some(job) = self.begin_job(&txid) {
                return Some(job);
            }
        }
        None
    }

    /// Transitions one queued entry to in-flight and scrubs it from the FIFO.
    /// Both the worker path and synchronous convenience paths use this so a
    /// started job can never be dispatched twice or left as a queue orphan.
    fn begin_job(&mut self, txid: &Hash) -> Option<VerifyJob> {
        let entry = self.pending.get_mut(txid)?;
        if entry.status != EntryStatus::Queued {
            return None;
        }
        entry.status = EntryStatus::InFlight;
        let job = VerifyJob {
            txid: *txid,
            statement: entry.tx.statement(),
            proof: entry.tx.proof.clone(),
        };
        self.remove_from_queue(txid);
        Some(job)
    }

    /// Completes one worker job. `Ok(())` means the supplied verifier accepted
    /// the exact statement/proof; only then is the transaction forwardable.
    pub fn finish_job(
        &mut self,
        txid: &Hash,
        result: Result<(), ProofVerifyError>,
        state: &State,
    ) -> Result<Admission, MempoolError> {
        if self.accepted.contains_key(txid) {
            self.remove_from_queue(txid);
            return Ok(Admission::Accepted { txid: *txid });
        }
        let status = match self.pending.get(txid) {
            None => {
                // Unknown ids cannot legitimately be queued; scrub any stale
                // occurrence so completion never leaves queue debris.
                self.remove_from_queue(txid);
                return Err(MempoolError::UnknownJob(*txid));
            }
            Some(entry) => entry.status,
        };
        if status == EntryStatus::Queued {
            return Err(MempoolError::InvalidJobState(*txid));
        }
        // A started/finished job must never linger in the pending FIFO.
        self.remove_from_queue(txid);
        match result {
            Err(error) => {
                self.remove_entry(txid);
                Err(MempoolError::ProofRejected(error))
            }
            Ok(()) => {
                let tx = self
                    .pending
                    .get(txid)
                    .map(|entry| entry.tx.clone())
                    .ok_or(MempoolError::UnknownJob(*txid))?;
                let encoded_len = self
                    .pending
                    .get(txid)
                    .map(|entry| entry.encoded_len)
                    .ok_or(MempoolError::UnknownJob(*txid))?;
                if let Err(error) = self.validate_fields(&tx, state) {
                    self.remove_entry(txid);
                    return Err(error);
                }
                // A different verified transaction may have won the same
                // nullifier/commitment race while this proof was in flight.
                if let Err(error) = self.validate_owner_conflicts(&tx) {
                    self.remove_entry(txid);
                    return Err(error);
                }
                let victims = match self.eviction_plan(&tx, encoded_len) {
                    Ok(victims) => victims,
                    Err(error) => {
                        self.remove_entry(txid);
                        return Err(error);
                    }
                };

                // All checks passed. Commit victims, effect reservation and
                // acceptance together; there are no fallible steps below.
                self.remove_from_queue(txid);
                let Some(mut entry) = self.pending.remove(txid) else {
                    return Err(MempoolError::UnknownJob(*txid));
                };
                self.pending_bytes = self.pending_bytes.saturating_sub(entry.encoded_len);
                for victim in victims {
                    let _ = self.remove_entry(&victim);
                }
                entry.status = EntryStatus::Accepted;
                self.accepted_bytes = self.accepted_bytes.saturating_add(entry.encoded_len);
                for nf in &entry.tx.nullifiers {
                    let previous = self.nullifier_owner.insert(*nf, *txid);
                    debug_assert!(previous.is_none());
                }
                for output in &entry.tx.outputs {
                    let previous = self.commitment_owner.insert(output.commitment, *txid);
                    debug_assert!(previous.is_none());
                }
                self.accepted.insert(*txid, entry);
                Ok(Admission::Accepted { txid: *txid })
            }
        }
    }

    /// Synchronous convenience for one transaction. Production may instead use
    /// `admit_structural` + bounded worker `next_job`/`finish_job` loops.
    pub fn admit_and_verify<V: ProofVerifier + ?Sized>(
        &mut self,
        tx: Transaction,
        state: &State,
        key: RateKey,
        now: u64,
        verifier: &V,
    ) -> Result<Admission, MempoolError> {
        let admission = self.admit_structural(tx, state, key, now)?;
        let txid = match admission {
            Admission::Queued { txid } => txid,
            other => return Ok(other),
        };
        let job = self
            .begin_job(&txid)
            .ok_or(MempoolError::UnknownJob(txid))?;
        let result = verifier.verify(&job.statement, &job.proof);
        self.finish_job(&txid, result, state)
    }

    /// Raw-byte convenience combining bounded decoding, structural admission
    /// and proof verification. Used by the anonymous submission edge.
    pub fn admit_raw_and_verify<V: ProofVerifier + ?Sized>(
        &mut self,
        bytes: &[u8],
        state: &State,
        key: RateKey,
        now: u64,
        verifier: &V,
    ) -> Result<Admission, MempoolError> {
        let admission = self.admit_raw(bytes, state, key, now)?;
        let txid = match admission {
            Admission::Queued { txid } => txid,
            other => return Ok(other),
        };
        let job = self
            .begin_job(&txid)
            .ok_or(MempoolError::UnknownJob(txid))?;
        let result = verifier.verify(&job.statement, &job.proof);
        self.finish_job(&txid, result, state)
    }

    /// Deterministic block-candidate ordering: higher fee first, then smaller
    /// effect ID. Only fully verified entries are returned.
    pub fn select_for_block(&self, max_txs: usize, max_bytes: usize) -> Vec<Transaction> {
        let mut candidates: Vec<&Entry> = self.accepted.values().collect();
        candidates.sort_by(|a, b| b.tx.fee.cmp(&a.tx.fee).then_with(|| a.txid.cmp(&b.txid)));
        let mut selected = Vec::new();
        let mut used = 0usize;
        for entry in candidates {
            if selected.len() >= max_txs {
                break;
            }
            if used.saturating_add(entry.encoded_len) > max_bytes {
                continue;
            }
            used = used.saturating_add(entry.encoded_len);
            selected.push(entry.tx.clone());
        }
        selected
    }

    /// Removes effects committed in a block and prunes entries invalidated by
    /// the new canonical state (expired, spent, known commitment, stale anchor).
    pub fn prune_after_block(&mut self, state: &State, committed: &[Transaction]) {
        let committed_ids: BTreeSet<Hash> = committed.iter().map(Transaction::txid).collect();
        let mut remove: Vec<Hash> = self
            .pending
            .keys()
            .chain(self.accepted.keys())
            .filter(|txid| committed_ids.contains(*txid))
            .copied()
            .collect();
        for entry in self.pending.values().chain(self.accepted.values()) {
            if self.validate_fields(&entry.tx, state).is_err() {
                remove.push(entry.txid);
            }
        }
        remove.sort();
        remove.dedup();
        for txid in remove {
            self.remove_entry(&txid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gram_state::{GenesisAllocation, GenesisConfig};
    use gram_tx::{Ciphertext, TxOutput};
    use gram_types::{CIPHERTEXT_LEN, ML_DSA_87_PUBLIC_KEY_LEN, TRANSACTION_VERSION};

    struct AcceptAll;
    impl ProofVerifier for AcceptAll {
        fn verify(&self, statement: &[u8], proof: &[u8]) -> Result<(), ProofVerifyError> {
            if statement.len() != STATEMENT_LEN {
                return Err(ProofVerifyError::InvalidStatementLength {
                    actual: statement.len(),
                });
            }
            if proof.len() != CANONICAL_PROOF_BYTES {
                return Err(ProofVerifyError::InvalidProofEncoding);
            }
            Ok(())
        }
    }

    struct RejectAll;
    impl ProofVerifier for RejectAll {
        fn verify(&self, _: &[u8], _: &[u8]) -> Result<(), ProofVerifyError> {
            Err(ProofVerifyError::Rejected)
        }
    }

    fn genesis() -> GenesisConfig {
        GenesisConfig {
            protocol_version: 0,
            network_label: b"gram-mempool-unit".to_vec(),
            genesis_validator_pubkeys: (1u8..=4).map(|b| [b; ML_DSA_87_PUBLIC_KEY_LEN]).collect(),
            genesis_nonce: 9,
        }
    }

    fn state() -> State {
        State::genesis(
            &genesis(),
            &[GenesisAllocation {
                commitment: [0x91u8; 64],
                value: 5_000_000,
            }],
        )
        .unwrap()
    }

    fn tx(state: &State, tag: u64, fee: u64) -> Transaction {
        let mut nf1 = [0u8; 64];
        nf1[..8].copy_from_slice(&tag.to_le_bytes());
        nf1[63] = 1;
        let mut nf2 = [0u8; 64];
        nf2[..8].copy_from_slice(&tag.to_le_bytes());
        nf2[63] = 2;
        let mut c1 = [0u8; 64];
        c1[..8].copy_from_slice(&tag.to_le_bytes());
        c1[63] = 3;
        let mut c2 = [0u8; 64];
        c2[..8].copy_from_slice(&tag.to_le_bytes());
        c2[63] = 4;
        Transaction {
            version: TRANSACTION_VERSION,
            chain_id: state.chain_id(),
            anchor_root: state.note_root(),
            valid_until: state.height() + 20,
            fee,
            nullifiers: [nf1, nf2],
            outputs: [
                TxOutput {
                    commitment: c1,
                    ciphertext: Ciphertext([1u8; CIPHERTEXT_LEN]),
                },
                TxOutput {
                    commitment: c2,
                    ciphertext: Ciphertext([2u8; CIPHERTEXT_LEN]),
                },
            ],
            proof: vec![0xAB; CANONICAL_PROOF_BYTES],
        }
    }

    fn cfg() -> MempoolConfig {
        MempoolConfig::default()
    }

    #[test]
    fn structural_admission_dedup_and_worker_acceptance() {
        let state = state();
        let mut mempool = Mempool::new(cfg());
        let tx = tx(&state, 1, 10);
        let txid = tx.txid();
        assert_eq!(
            mempool
                .admit_structural(tx.clone(), &state, RateKey::anonymous(), 0)
                .unwrap(),
            Admission::Queued { txid }
        );
        assert_eq!(mempool.queue.len(), 1);
        assert!(mempool.queue.contains(&txid));
        assert_eq!(mempool.pending_bytes(), mempool.total_bytes());
        assert!(!mempool.nullifier_owner.contains_key(&tx.nullifiers[0]));
        assert!(!mempool
            .commitment_owner
            .contains_key(&tx.outputs[0].commitment));
        assert_eq!(
            mempool
                .admit_structural(tx.clone(), &state, RateKey::anonymous(), 0)
                .unwrap(),
            Admission::Duplicate { txid }
        );
        assert_eq!(mempool.accepted_count(), 0);
        assert!(mempool.select_for_block(8, usize::MAX).is_empty());
        let job = mempool.next_job().unwrap();
        assert_eq!(job.statement.len(), STATEMENT_LEN);
        assert_eq!(job.proof.len(), CANONICAL_PROOF_BYTES);
        assert_eq!(job.txid, txid);
        assert_eq!(
            mempool.finish_job(&txid, Ok(()), &state).unwrap(),
            Admission::Accepted { txid }
        );
        assert!(mempool.queue.is_empty());
        assert_eq!(mempool.pending_count(), 0);
        assert_eq!(mempool.accepted_count(), 1);
        assert_eq!(mempool.select_for_block(8, usize::MAX), vec![tx]);
        // Finishing an already accepted job is idempotent.
        assert_eq!(
            mempool.finish_job(&txid, Ok(()), &state).unwrap(),
            Admission::Accepted { txid }
        );
    }

    #[test]
    fn rejected_proof_is_removed_without_reservations_or_queue_orphans() {
        let state = state();
        let mut mempool = Mempool::new(cfg());
        let tx = tx(&state, 2, 10);
        let txid = tx.txid();
        mempool
            .admit_structural(tx.clone(), &state, RateKey::anonymous(), 0)
            .unwrap();
        let _job = mempool.next_job().unwrap();
        assert_eq!(
            mempool.finish_job(&txid, Err(ProofVerifyError::Rejected), &state),
            Err(MempoolError::ProofRejected(ProofVerifyError::Rejected))
        );
        assert!(mempool.is_empty());
        assert!(mempool.queue.is_empty());
        assert!(mempool.nullifier_owner.is_empty());
        assert!(mempool.commitment_owner.is_empty());
        assert_eq!(mempool.total_bytes(), 0);
        // Nothing was reserved for the unverified entry, so the same
        // structurally valid effect can be retried after a transient failure.
        assert!(matches!(
            mempool
                .admit_structural(tx, &state, RateKey::anonymous(), 0)
                .unwrap(),
            Admission::Queued { .. }
        ));
    }

    #[test]
    fn unverified_conflicts_are_not_reserved_until_atomic_verified_promotion() {
        let state = state();
        let mut mempool = Mempool::new(cfg());
        let a = tx(&state, 3, 10);
        let mut b = tx_with_tag(&state, 4, 10);
        b.nullifiers[0] = a.nullifiers[0];
        let mut c = tx_with_tag(&state, 5, 10);
        c.outputs[0].commitment = a.outputs[0].commitment;
        let (aid, bid, cid) = (a.txid(), b.txid(), c.txid());

        // B and C conflict with A, but A is still unverified. No effect is
        // reserved and the bounded verification queue accepts all three.
        for item in [&a, &b, &c] {
            assert_eq!(
                mempool
                    .admit_structural(item.clone(), &state, RateKey::anonymous(), 0)
                    .unwrap(),
                Admission::Queued { txid: item.txid() }
            );
        }
        assert_eq!(mempool.pending_count(), 3);
        assert_eq!(mempool.queued_count(), 3);
        assert_eq!(mempool.accepted_count(), 0);
        assert!(mempool.nullifier_owner.is_empty());
        assert!(mempool.commitment_owner.is_empty());

        // A wins verification and atomically reserves both nullifiers and both
        // commitments on promotion.
        assert_eq!(mempool.next_job().unwrap().txid, aid);
        assert_eq!(
            mempool.finish_job(&aid, Ok(()), &state).unwrap(),
            Admission::Accepted { txid: aid }
        );
        for nf in &a.nullifiers {
            assert_eq!(mempool.nullifier_owner.get(nf), Some(&aid));
        }
        for output in &a.outputs {
            assert_eq!(mempool.commitment_owner.get(&output.commitment), Some(&aid));
        }

        // B and C each pass proof verification, then lose the accepted-effect
        // race. They are removed without partial reservations or queue debris.
        assert_eq!(mempool.next_job().unwrap().txid, bid);
        assert_eq!(
            mempool.finish_job(&bid, Ok(()), &state),
            Err(MempoolError::NullifierConflict(a.nullifiers[0]))
        );
        assert_eq!(mempool.next_job().unwrap().txid, cid);
        assert_eq!(
            mempool.finish_job(&cid, Ok(()), &state),
            Err(MempoolError::CommitmentConflict(a.outputs[0].commitment))
        );
        assert_eq!(mempool.accepted_count(), 1);
        assert_eq!(mempool.pending_count(), 0);
        assert!(mempool.queue.is_empty());

        // B's second nullifier and first commitment were never reserved, even
        // though B failed only on its first nullifier. A fresh transaction can
        // claim those effects and be accepted.
        let mut reuse = tx_with_tag(&state, 6, 10);
        reuse.nullifiers[0] = b.nullifiers[1];
        reuse.outputs[0].commitment = b.outputs[0].commitment;
        let rid = reuse.txid();
        assert_eq!(
            mempool
                .admit_and_verify(reuse, &state, RateKey::anonymous(), 0, &AcceptAll)
                .unwrap(),
            Admission::Accepted { txid: rid }
        );
        assert_eq!(mempool.nullifier_owner.get(&b.nullifiers[1]), Some(&rid));
        assert_eq!(
            mempool.commitment_owner.get(&b.outputs[0].commitment),
            Some(&rid)
        );
        assert_eq!(mempool.nullifier_owner.get(&a.nullifiers[0]), Some(&aid));
    }

    #[test]
    fn accepted_effect_conflicts_are_rejected_before_queueing() {
        let state = state();
        let mut mempool = Mempool::new(cfg());
        let accepted = tx(&state, 7, 10);
        mempool
            .admit_and_verify(
                accepted.clone(),
                &state,
                RateKey::anonymous(),
                0,
                &AcceptAll,
            )
            .unwrap();

        let mut same_nf = tx_with_tag(&state, 8, 10);
        same_nf.nullifiers[0] = accepted.nullifiers[0];
        assert_eq!(
            mempool.admit_structural(same_nf, &state, RateKey::anonymous(), 0),
            Err(MempoolError::NullifierConflict(accepted.nullifiers[0]))
        );
        let mut same_commit = tx_with_tag(&state, 9, 10);
        same_commit.outputs[1].commitment = accepted.outputs[0].commitment;
        assert_eq!(
            mempool.admit_structural(same_commit, &state, RateKey::anonymous(), 0),
            Err(MempoolError::CommitmentConflict(
                accepted.outputs[0].commitment
            ))
        );
        assert_eq!(mempool.accepted_count(), 1);
        assert_eq!(mempool.pending_count(), 0);
        assert!(mempool.queue.is_empty());
    }

    // Distinct tags outside the conflicting field keep both nullifiers and
    // commitments pairwise distinct.
    fn tx_with_tag(state: &State, tag: u64, fee: u64) -> Transaction {
        tx(state, tag, fee)
    }

    #[test]
    fn cheap_checks_reject_wrong_chain_fee_proof_expiry_anchor_and_spent() {
        let mut state = state();
        let mut mempool = Mempool::new(cfg());
        let base = tx(&state, 10, 10);
        let mut wrong_chain = base.clone();
        wrong_chain.chain_id[0] ^= 1;
        assert_eq!(
            mempool.admit_structural(wrong_chain, &state, RateKey::anonymous(), 0),
            Err(MempoolError::WrongChain)
        );
        let mut low_fee = base.clone();
        low_fee.fee = 0;
        assert_eq!(
            mempool.admit_structural(low_fee, &state, RateKey::anonymous(), 0),
            Err(MempoolError::Transaction(TxError::InvalidFee))
        );
        let mut short_proof = base.clone();
        short_proof.proof.pop();
        assert_eq!(
            mempool.admit_structural(short_proof, &state, RateKey::anonymous(), 0),
            Err(MempoolError::ProofWireLength {
                expected: CANONICAL_PROOF_BYTES,
                actual: CANONICAL_PROOF_BYTES - 1
            })
        );
        let mut expired = base.clone();
        expired.valid_until = state.height();
        assert!(matches!(
            mempool.admit_structural(expired, &state, RateKey::anonymous(), 0),
            Err(MempoolError::Expired { .. })
        ));
        let mut anchor = base.clone();
        anchor.anchor_root[0] ^= 1;
        assert_eq!(
            mempool.admit_structural(anchor, &state, RateKey::anonymous(), 0),
            Err(MempoolError::BadAnchor)
        );
        // Advance real state with a different transaction, then reject a
        // transaction that reuses one of its nullifiers.
        let included = tx(&state, 11, 1);
        let mut next = state.clone();
        next.apply_block(1, &[included.clone()], &AcceptAll)
            .unwrap();
        state = next;
        assert_eq!(
            mempool.admit_structural(included, &state, RateKey::anonymous(), 0),
            Err(MempoolError::NullifierSpent(included_nullifier(&state, 11)))
        );
    }

    fn included_nullifier(_state: &State, tag: u64) -> Hash {
        let mut nf = [0u8; 64];
        nf[..8].copy_from_slice(&tag.to_le_bytes());
        nf[63] = 1;
        nf
    }

    #[test]
    fn rate_limit_is_charged_before_new_work_and_refills_by_logical_tick() {
        let state = state();
        let mut config = cfg();
        config.rate_capacity = 1;
        config.rate_refill_per_tick = 1;
        let mut mempool = Mempool::new(config);
        assert!(mempool
            .admit_structural(tx(&state, 20, 10), &state, RateKey::anonymous(), 0)
            .is_ok());
        assert_eq!(
            mempool.admit_structural(tx(&state, 21, 10), &state, RateKey::anonymous(), 0),
            Err(MempoolError::RateLimited)
        );
        assert!(mempool
            .admit_structural(tx(&state, 21, 10), &state, RateKey::anonymous(), 1)
            .is_ok());
        assert!(mempool
            .admit_structural(tx(&state, 22, 10), &state, RateKey::new(99), 0)
            .is_ok());
        assert_eq!(mempool.tracked_sources(), 2);
    }

    #[test]
    fn queue_bound_is_enforced_before_verification() {
        let state = state();
        let mut config = cfg();
        config.max_transactions = 4;
        config.max_verify_queue = 1;
        config.max_bytes = 10 * 1024 * 1024;
        config.rate_capacity = 100;
        let mut mempool = Mempool::new(config);
        mempool
            .admit_structural(tx(&state, 30, 2), &state, RateKey::anonymous(), 0)
            .unwrap();
        assert_eq!(
            mempool.admit_structural(tx(&state, 31, 10), &state, RateKey::anonymous(), 0),
            Err(MempoolError::VerifyQueueFull)
        );
    }

    #[test]
    fn unverified_queue_never_evicts_or_reserves_the_accepted_pool() {
        let state = state();
        let low = tx(&state, 30, 2);
        let high = tx(&state, 32, 100);
        let mut config = cfg();
        config.max_transactions = 1;
        config.max_verify_queue = 4;
        // The accepted pool can hold exactly one transaction. The independent
        // verification queue may temporarily hold more bytes than this.
        config.max_bytes = low.encode().len();
        config.rate_capacity = 100;
        let mut mempool = Mempool::new(config);
        mempool
            .admit_and_verify(low.clone(), &state, RateKey::anonymous(), 0, &AcceptAll)
            .unwrap();
        assert_eq!(mempool.accepted_count(), 1);
        assert_eq!(mempool.accepted_bytes(), low.encode().len());

        // A much higher-fee but unverified transaction is only queued. It does
        // not evict low, consume accepted bytes, or reserve its effects.
        assert_eq!(
            mempool
                .admit_structural(high.clone(), &state, RateKey::anonymous(), 0)
                .unwrap(),
            Admission::Queued { txid: high.txid() }
        );
        assert!(mempool.is_accepted(&low.txid()));
        assert!(!mempool.is_accepted(&high.txid()));
        assert_eq!(mempool.accepted_count(), 1);
        assert_eq!(mempool.pending_count(), 1);
        assert_eq!(mempool.select_for_block(8, usize::MAX), vec![low.clone()]);
        assert_eq!(mempool.accepted_bytes(), low.encode().len());
        assert_eq!(mempool.pending_bytes(), high.encode().len());
        assert!(mempool.total_bytes() > mempool.config().max_bytes);
        assert!(!mempool.nullifier_owner.contains_key(&high.nullifiers[0]));
        assert!(!mempool
            .commitment_owner
            .contains_key(&high.outputs[0].commitment));

        // Rejecting the high-fee proof leaves the accepted pool untouched.
        let job = mempool.next_job().unwrap();
        assert_eq!(job.txid, high.txid());
        assert_eq!(
            mempool.finish_job(&high.txid(), Err(ProofVerifyError::Rejected), &state),
            Err(MempoolError::ProofRejected(ProofVerifyError::Rejected))
        );
        assert!(mempool.is_accepted(&low.txid()));
        assert_eq!(mempool.accepted_count(), 1);
        assert_eq!(mempool.pending_count(), 0);
        assert!(mempool.queue.is_empty());
        assert_eq!(mempool.nullifier_owner.len(), 2);
        assert_eq!(mempool.commitment_owner.len(), 2);

        // Once (and only once) verification succeeds, the strictly higher-fee
        // candidate may replace low inside the verified accepted pool.
        assert_eq!(
            mempool
                .admit_structural(high.clone(), &state, RateKey::anonymous(), 0)
                .unwrap(),
            Admission::Queued { txid: high.txid() }
        );
        assert!(mempool.is_accepted(&low.txid()));
        let job = mempool.next_job().unwrap();
        assert_eq!(job.txid, high.txid());
        assert_eq!(
            mempool.finish_job(&high.txid(), Ok(()), &state).unwrap(),
            Admission::Accepted { txid: high.txid() }
        );
        assert!(!mempool.is_accepted(&low.txid()));
        assert!(mempool.is_accepted(&high.txid()));
        assert_eq!(mempool.len(), 1);
        assert_eq!(mempool.accepted_count(), 1);
        assert_eq!(mempool.pending_count(), 0);
        assert!(mempool.queue.is_empty());
        assert_eq!(mempool.accepted_bytes(), high.encode().len());
        assert_eq!(
            mempool.nullifier_owner.get(&high.nullifiers[0]),
            Some(&high.txid())
        );
        assert_eq!(
            mempool.commitment_owner.get(&high.outputs[0].commitment),
            Some(&high.txid())
        );
        assert!(!mempool.nullifier_owner.contains_key(&low.nullifiers[0]));
    }

    #[test]
    fn verified_eviction_requires_a_strictly_higher_fee() {
        let state = state();
        let mut config = cfg();
        config.max_transactions = 1;
        config.max_verify_queue = 4;
        config.max_bytes = 10 * 1024 * 1024;
        config.rate_capacity = 100;
        let mut mempool = Mempool::new(config);
        let original = tx(&state, 70, 10);
        // Choose an equal-fee candidate with the smaller txid. The old
        // (fee, txid) tie-break would have replaced original before proof
        // verification; strict fee priority must not.
        let equal_fee = (71u64..10_000)
            .map(|tag| tx(&state, tag, 10))
            .find(|candidate| candidate.txid() < original.txid())
            .expect("a smaller equal-fee txid exists in the search range");
        mempool
            .admit_and_verify(
                original.clone(),
                &state,
                RateKey::anonymous(),
                0,
                &AcceptAll,
            )
            .unwrap();
        assert_eq!(
            mempool.admit_and_verify(
                equal_fee.clone(),
                &state,
                RateKey::anonymous(),
                0,
                &AcceptAll,
            ),
            Err(MempoolError::MempoolFull)
        );
        assert!(mempool.is_accepted(&original.txid()));
        assert!(!mempool.is_accepted(&equal_fee.txid()));
        assert!(mempool.get(&equal_fee.txid()).is_none());
        assert_eq!(mempool.pending_count(), 0);
        assert!(mempool.queue.is_empty());
        assert_eq!(
            mempool.nullifier_owner.get(&original.nullifiers[0]),
            Some(&original.txid())
        );

        let higher = tx(&state, 72, 11);
        assert_eq!(
            mempool
                .admit_and_verify(higher.clone(), &state, RateKey::anonymous(), 0, &AcceptAll,)
                .unwrap(),
            Admission::Accepted {
                txid: higher.txid()
            }
        );
        assert!(!mempool.is_accepted(&original.txid()));
        assert!(mempool.is_accepted(&higher.txid()));
        assert_eq!(mempool.len(), 1);
        assert_eq!(mempool.accepted_bytes(), higher.encode().len());
        assert_eq!(mempool.pending_count(), 0);
        assert!(mempool.queue.is_empty());
        assert!(!mempool
            .nullifier_owner
            .contains_key(&original.nullifiers[0]));
        assert_eq!(
            mempool.nullifier_owner.get(&higher.nullifiers[0]),
            Some(&higher.txid())
        );
    }

    #[test]
    fn synchronous_and_raw_verify_paths_leave_no_queue_orphans() {
        let state = state();
        let mut mempool = Mempool::new(cfg());
        let accepted = tx(&state, 80, 10);
        assert_eq!(
            mempool
                .admit_and_verify(
                    accepted.clone(),
                    &state,
                    RateKey::anonymous(),
                    0,
                    &AcceptAll,
                )
                .unwrap(),
            Admission::Accepted {
                txid: accepted.txid()
            }
        );
        assert!(mempool.queue.is_empty());
        assert_eq!(mempool.pending_count(), 0);
        assert_eq!(mempool.next_job(), None);

        assert_eq!(
            mempool
                .admit_and_verify(
                    accepted.clone(),
                    &state,
                    RateKey::anonymous(),
                    0,
                    &AcceptAll,
                )
                .unwrap(),
            Admission::Duplicate {
                txid: accepted.txid()
            }
        );
        assert!(mempool.queue.is_empty());

        let raw_accepted = tx(&state, 81, 10).encode();
        assert!(matches!(
            mempool
                .admit_raw_and_verify(&raw_accepted, &state, RateKey::anonymous(), 0, &AcceptAll,)
                .unwrap(),
            Admission::Accepted { .. }
        ));
        assert!(mempool.queue.is_empty());
        assert_eq!(mempool.pending_count(), 0);
        assert_eq!(mempool.next_job(), None);

        let rejected = tx(&state, 82, 10);
        assert_eq!(
            mempool.admit_and_verify(
                rejected.clone(),
                &state,
                RateKey::anonymous(),
                0,
                &RejectAll,
            ),
            Err(MempoolError::ProofRejected(ProofVerifyError::Rejected))
        );
        assert!(mempool.queue.is_empty());
        assert_eq!(mempool.pending_count(), 0);
        assert!(mempool.get(&rejected.txid()).is_none());

        let raw_rejected = tx(&state, 83, 10).encode();
        assert_eq!(
            mempool.admit_raw_and_verify(
                &raw_rejected,
                &state,
                RateKey::anonymous(),
                0,
                &RejectAll,
            ),
            Err(MempoolError::ProofRejected(ProofVerifyError::Rejected))
        );
        assert!(mempool.queue.is_empty());
        assert_eq!(mempool.pending_count(), 0);
        assert_eq!(mempool.next_job(), None);
    }

    #[test]
    fn remove_entry_and_finish_job_scrub_every_queue_occurrence() {
        let state = state();
        let mut mempool = Mempool::new(cfg());
        let first = tx(&state, 90, 10);
        let removed = tx(&state, 91, 10);
        let last = tx(&state, 92, 10);
        for item in [&first, &removed, &last] {
            mempool
                .admit_structural(item.clone(), &state, RateKey::anonymous(), 0)
                .unwrap();
        }
        let queue_ids =
            |mempool: &Mempool| -> Vec<Hash> { mempool.queue.iter().copied().collect() };
        assert_eq!(
            queue_ids(&mempool),
            vec![first.txid(), removed.txid(), last.txid()]
        );
        assert!(mempool.remove_entry(&removed.txid()).is_some());
        assert_eq!(queue_ids(&mempool), vec![first.txid(), last.txid()]);
        assert_eq!(mempool.pending_count(), 2);

        // Even if an in-flight transition left its id behind, finish_job
        // scrubs it on completion.
        mempool.pending.get_mut(&first.txid()).unwrap().status = EntryStatus::InFlight;
        assert_eq!(
            mempool.finish_job(&first.txid(), Ok(()), &state).unwrap(),
            Admission::Accepted { txid: first.txid() }
        );
        assert_eq!(queue_ids(&mempool), vec![last.txid()]);
        assert!(mempool.is_accepted(&first.txid()));

        // An invalid-state finish must leave a still-queued job dispatchable.
        assert_eq!(
            mempool.finish_job(&last.txid(), Ok(()), &state),
            Err(MempoolError::InvalidJobState(last.txid()))
        );
        assert_eq!(mempool.next_job().unwrap().txid, last.txid());
        assert_eq!(
            mempool.finish_job(&last.txid(), Ok(()), &state).unwrap(),
            Admission::Accepted { txid: last.txid() }
        );
        assert!(mempool.queue.is_empty());
        assert_eq!(mempool.pending_count(), 0);
    }

    #[test]
    fn prune_after_block_removes_committed_and_expired_entries_and_scrubs_queue() {
        let state = state();
        let mut mempool = Mempool::new(cfg());
        let included = tx(&state, 40, 10);
        let mut expiring = tx(&state, 41, 10);
        expiring.valid_until = 1;
        let survivor = tx(&state, 42, 10);
        mempool
            .admit_and_verify(
                included.clone(),
                &state,
                RateKey::anonymous(),
                0,
                &AcceptAll,
            )
            .unwrap();
        for item in [&expiring, &survivor] {
            assert!(matches!(
                mempool
                    .admit_structural(item.clone(), &state, RateKey::anonymous(), 0)
                    .unwrap(),
                Admission::Queued { .. }
            ));
        }
        assert_eq!(
            mempool.queue.iter().copied().collect::<Vec<_>>(),
            vec![expiring.txid(), survivor.txid()]
        );
        let mut next = state.clone();
        next.apply_block(1, &[included.clone()], &AcceptAll)
            .unwrap();
        mempool.prune_after_block(&next, &[included.clone()]);
        assert_eq!(mempool.accepted_count(), 0);
        assert_eq!(mempool.pending_count(), 1);
        assert!(mempool.get(&included.txid()).is_none());
        assert!(mempool.get(&expiring.txid()).is_none());
        assert_eq!(
            mempool.queue.iter().copied().collect::<Vec<_>>(),
            vec![survivor.txid()]
        );
        assert_eq!(mempool.accepted_bytes(), 0);
        assert_eq!(mempool.pending_bytes(), survivor.encode().len());
        assert_eq!(mempool.next_job().unwrap().txid, survivor.txid());
        assert_eq!(
            mempool.finish_job(&survivor.txid(), Ok(()), &next).unwrap(),
            Admission::Accepted {
                txid: survivor.txid()
            }
        );
        assert!(mempool.queue.is_empty());
        assert_eq!(mempool.pending_count(), 0);
        assert!(mempool.remove_entry(&survivor.txid()).is_some());
        assert!(mempool.is_empty());
        assert_eq!(mempool.total_bytes(), 0);
    }

    #[test]
    fn raw_path_enforces_bound_and_canonical_decode_before_queueing() {
        let state = state();
        let mut mempool = Mempool::new(cfg());
        let tx = tx(&state, 50, 10);
        let mut bytes = tx.encode();
        assert!(matches!(
            mempool
                .admit_raw_and_verify(&bytes, &state, RateKey::anonymous(), 0, &AcceptAll)
                .unwrap(),
            Admission::Accepted { .. }
        ));
        assert!(mempool.queue.is_empty());
        assert_eq!(mempool.pending_count(), 0);
        assert_eq!(mempool.accepted_count(), 1);
        let mut other = Mempool::new(cfg());
        bytes.pop();
        assert!(matches!(
            other.admit_raw(&bytes, &state, RateKey::anonymous(), 0),
            Err(MempoolError::Decode(_))
        ));
        let huge = vec![0u8; MAX_MEMPOOL_TX_BYTES + 1];
        assert!(matches!(
            other.admit_raw(&huge, &state, RateKey::anonymous(), 0),
            Err(MempoolError::TransactionTooLarge { .. })
        ));
    }
}

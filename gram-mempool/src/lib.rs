#![forbid(unsafe_code)]

//! Bounded Phase 4 mempool admission and proof-verification boundary.
//!
//! Structural checks, effect-ID deduplication, nullifier/commitment conflicts,
//! quotas and memory caps are enforced before any proof work is queued. Proof
//! verification is delegated to a caller-supplied `gram-tx::ProofVerifier`
//! (in production, the node's verifier wrapping `gram-zk-verifier`). Only a
//! fully verified transaction becomes a block candidate or is eligible for
//! gossip. This crate does not link any proving/verification backend itself.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use gram_state::{State, StateError};
use gram_tx::{ProofVerifyError, ProofVerifier, Transaction, TxDecodeError, TxError};
use gram_types::{Hash, STATEMENT_LEN};

mod rate;

pub use rate::{RateKey, RateLimitConfig, RateLimiter};

/// Exact canonical v1 proof wire size. This is intentionally defined locally
/// until the shared core constant is finalized; the production node verifier
/// enforces the same value.
pub const CANONICAL_PROOF_BYTES: usize = 223_007;
/// A structurally admitted transaction is at most fixed overhead + proof.
pub const MAX_MEMPOOL_TX_BYTES: usize =
    gram_tx::TX_FIXED_OVERHEAD + 4 + CANONICAL_PROOF_BYTES;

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
    pub max_transactions: usize,
    pub max_bytes: usize,
    /// Bound on queued + in-flight proof jobs, not on verified transactions.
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
#[derive(Clone)]
pub struct Mempool {
    config: MempoolConfig,
    rate: RateLimiter,
    entries: BTreeMap<Hash, Entry>,
    queue: VecDeque<Hash>,
    nullifier_owner: BTreeMap<Hash, Hash>,
    commitment_owner: BTreeMap<Hash, Hash>,
    total_bytes: usize,
}

impl fmt::Debug for Mempool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mempool")
            .field("len", &self.entries.len())
            .field("total_bytes", &self.total_bytes)
            .field("queued", &self.queued_count())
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
            entries: BTreeMap::new(),
            queue: VecDeque::new(),
            nullifier_owner: BTreeMap::new(),
            commitment_owner: BTreeMap::new(),
            total_bytes: 0,
        }
    }

    pub fn config(&self) -> &MempoolConfig {
        &self.config
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn tracked_sources(&self) -> usize {
        self.rate.tracked_sources()
    }

    pub fn accepted_count(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.status == EntryStatus::Accepted)
            .count()
    }

    pub fn queued_count(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.status == EntryStatus::Queued)
            .count()
    }

    pub fn pending_count(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.status != EntryStatus::Accepted)
            .count()
    }

    pub fn is_accepted(&self, txid: &Hash) -> bool {
        self.entries
            .get(txid)
            .map(|entry| entry.status == EntryStatus::Accepted)
            .unwrap_or(false)
    }

    pub fn get(&self, txid: &Hash) -> Option<&Transaction> {
        self.entries.get(txid).map(|entry| &entry.tx)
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

    fn admit_decoded(
        &mut self,
        tx: Transaction,
        state: &State,
    ) -> Result<Admission, MempoolError> {
        let txid = tx.txid();
        if self.entries.contains_key(&txid) {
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
        if self.pending_count() >= self.config.max_verify_queue {
            return Err(MempoolError::VerifyQueueFull);
        }
        self.ensure_capacity(&tx, &txid, encoded_len)?;

        self.nullifier_owner.insert(tx.nullifiers[0], txid);
        self.nullifier_owner.insert(tx.nullifiers[1], txid);
        for output in &tx.outputs {
            self.commitment_owner.insert(output.commitment, txid);
        }
        self.entries.insert(
            txid,
            Entry {
                tx,
                txid,
                encoded_len,
                status: EntryStatus::Queued,
            },
        );
        self.queue.push_back(txid);
        self.total_bytes = self.total_bytes.saturating_add(encoded_len);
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

    fn is_better_than(&self, tx: &Transaction, txid: &Hash, candidate: &Entry) -> bool {
        tx.fee > candidate.tx.fee || (tx.fee == candidate.tx.fee && txid < &candidate.txid)
    }

    /// Evicts only a strictly lower-priority *verified* transaction. Pending
    /// proof work is never silently discarded by a newcomer. Eviction order is
    /// deterministic by (fee, txid), not arrival time or wall clock.
    fn ensure_capacity(
        &mut self,
        tx: &Transaction,
        txid: &Hash,
        encoded_len: usize,
    ) -> Result<(), MempoolError> {
        loop {
            let fits_count = self.entries.len().saturating_add(1) <= self.config.max_transactions;
            let fits_bytes = self
                .total_bytes
                .checked_add(encoded_len)
                .map(|total| total <= self.config.max_bytes)
                .unwrap_or(false);
            if fits_count && fits_bytes {
                return Ok(());
            }
            let candidate = self
                .entries
                .values()
                .filter(|entry| entry.status == EntryStatus::Accepted)
                .fold(None::<&Entry>, |worst, entry| match worst {
                    None => Some(entry),
                    Some(current) => {
                        let is_worse = entry.tx.fee < current.tx.fee
                            || (entry.tx.fee == current.tx.fee && entry.txid > current.txid);
                        if is_worse {
                            Some(entry)
                        } else {
                            Some(current)
                        }
                    }
                });
            match candidate {
                Some(candidate) if self.is_better_than(tx, txid, candidate) => {
                    let evicted = candidate.txid;
                    self.remove_entry(&evicted);
                }
                _ => return Err(MempoolError::MempoolFull),
            }
        }
    }

    fn remove_entry(&mut self, txid: &Hash) -> Option<Entry> {
        let entry = self.entries.remove(txid)?;
        self.total_bytes = self.total_bytes.saturating_sub(entry.encoded_len);
        for nf in &entry.tx.nullifiers {
            if self.nullifier_owner.get(nf) == Some(txid) {
                self.nullifier_owner.remove(nf);
            }
        }
        for output in &entry.tx.outputs {
            if self.commitment_owner.get(&output.commitment) == Some(txid) {
                self.commitment_owner.remove(&output.commitment);
            }
        }
        Some(entry)
    }

    /// Dequeues the next structurally admitted, not yet started proof job.
    /// The returned job is marked in-flight; the caller MUST eventually pass a
    /// result to `finish_job` or the reservation remains bounded in memory.
    pub fn next_job(&mut self) -> Option<VerifyJob> {
        while let Some(txid) = self.queue.pop_front() {
            let status = self.entries.get(&txid).map(|entry| entry.status);
            if status != Some(EntryStatus::Queued) {
                continue;
            }
            if let Some(entry) = self.entries.get_mut(&txid) {
                entry.status = EntryStatus::InFlight;
            }
            return self.job_for(&txid).ok();
        }
        None
    }

    fn job_for(&self, txid: &Hash) -> Result<VerifyJob, MempoolError> {
        let entry = self
            .entries
            .get(txid)
            .ok_or(MempoolError::UnknownJob(*txid))?;
        Ok(VerifyJob {
            txid: *txid,
            statement: entry.tx.statement(),
            proof: entry.tx.proof.clone(),
        })
    }

    /// Completes one worker job. `Ok(())` means the supplied verifier accepted
    /// the exact statement/proof; only then is the transaction forwardable.
    pub fn finish_job(
        &mut self,
        txid: &Hash,
        result: Result<(), ProofVerifyError>,
        state: &State,
    ) -> Result<Admission, MempoolError> {
        let status = match self.entries.get(txid) {
            None => return Err(MempoolError::UnknownJob(*txid)),
            Some(entry) => entry.status,
        };
        match status {
            EntryStatus::Accepted => return Ok(Admission::Accepted { txid: *txid }),
            EntryStatus::Queued => return Err(MempoolError::InvalidJobState(*txid)),
            EntryStatus::InFlight => {}
        }
        match result {
            Err(error) => {
                self.remove_entry(txid);
                Err(MempoolError::ProofRejected(error))
            }
            Ok(()) => {
                let tx = self
                    .entries
                    .get(txid)
                    .map(|entry| entry.tx.clone())
                    .ok_or(MempoolError::UnknownJob(*txid))?;
                if let Err(error) = self.validate_fields(&tx, state) {
                    self.remove_entry(txid);
                    return Err(error);
                }
                if let Some(entry) = self.entries.get_mut(txid) {
                    entry.status = EntryStatus::Accepted;
                }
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
        if let Some(entry) = self.entries.get_mut(&txid) {
            entry.status = EntryStatus::InFlight;
        }
        let job = self.job_for(&txid)?;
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
        if let Some(entry) = self.entries.get_mut(&txid) {
            entry.status = EntryStatus::InFlight;
        }
        let job = self.job_for(&txid)?;
        let result = verifier.verify(&job.statement, &job.proof);
        self.finish_job(&txid, result, state)
    }

    /// Deterministic block-candidate ordering: higher fee first, then smaller
    /// effect ID. Only fully verified entries are returned.
    pub fn select_for_block(&self, max_txs: usize, max_bytes: usize) -> Vec<Transaction> {
        let mut candidates: Vec<&Entry> = self
            .entries
            .values()
            .filter(|entry| entry.status == EntryStatus::Accepted)
            .collect();
        candidates.sort_by(|a, b| {
            b.tx.fee
                .cmp(&a.tx.fee)
                .then_with(|| a.txid.cmp(&b.txid))
        });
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
            .entries
            .keys()
            .filter(|txid| committed_ids.contains(*txid))
            .copied()
            .collect();
        for entry in self.entries.values() {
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
    use gram_types::{
        CIPHERTEXT_LEN, ML_DSA_87_PUBLIC_KEY_LEN, TRANSACTION_VERSION,
    };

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

    fn genesis() -> GenesisConfig {
        GenesisConfig {
            protocol_version: 0,
            network_label: b"gram-mempool-unit".to_vec(),
            genesis_validator_pubkeys: (1u8..=4)
                .map(|b| [b; ML_DSA_87_PUBLIC_KEY_LEN])
                .collect(),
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
        assert_eq!(mempool.accepted_count(), 1);
        assert_eq!(mempool.select_for_block(8, usize::MAX), vec![tx]);
        // Finishing an already accepted job is idempotent.
        assert_eq!(
            mempool.finish_job(&txid, Ok(()), &state).unwrap(),
            Admission::Accepted { txid }
        );
    }

    #[test]
    fn rejected_proof_is_removed_and_releases_reservations() {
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
        assert_eq!(mempool.total_bytes(), 0);
        // The nullifier/commitment reservations were released, so the same
        // structurally valid effect can be retried after a transient failure.
        assert!(matches!(
            mempool
                .admit_structural(tx, &state, RateKey::anonymous(), 0)
                .unwrap(),
            Admission::Queued { .. }
        ));
    }

    #[test]
    fn effect_id_duplicate_and_nullifier_and_commitment_conflicts_reject() {
        let state = state();
        let mut mempool = Mempool::new(cfg());
        let tx = tx(&state, 3, 10);
        mempool
            .admit_structural(tx.clone(), &state, RateKey::anonymous(), 0)
            .unwrap();
        let mut same_nf = tx_with_tag(&state, 4, 10);
        same_nf.nullifiers[0] = tx.nullifiers[0];
        assert_eq!(
            mempool.admit_structural(same_nf, &state, RateKey::anonymous(), 0),
            Err(MempoolError::NullifierConflict(tx.nullifiers[0]))
        );
        let mut same_commit = tx_with_tag(&state, 5, 10);
        same_commit.outputs[1].commitment = tx.outputs[0].commitment;
        assert_eq!(
            mempool.admit_structural(same_commit, &state, RateKey::anonymous(), 0),
            Err(MempoolError::CommitmentConflict(tx.outputs[0].commitment))
        );
        // A structurally valid non-conflicting effect is still accepted.
        assert!(matches!(
            mempool
                .admit_structural(tx_with_tag(&state, 6, 10), &state, RateKey::anonymous(), 0)
                .unwrap(),
            Admission::Queued { .. }
        ));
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
            Err(MempoolError::ProofWireLength { expected: CANONICAL_PROOF_BYTES, actual: CANONICAL_PROOF_BYTES - 1 })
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
        next.apply_block(1, &[included.clone()], &AcceptAll).unwrap();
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
    fn deterministic_eviction_replaces_only_lower_priority_verified_entries() {
        let state = state();
        let mut config = cfg();
        config.max_transactions = 1;
        config.max_verify_queue = 4;
        config.max_bytes = 10 * 1024 * 1024;
        config.rate_capacity = 100;
        let mut mempool = Mempool::new(config);
        let low = tx(&state, 30, 2);
        mempool
            .admit_and_verify(low.clone(), &state, RateKey::anonymous(), 0, &AcceptAll)
            .unwrap();
        let high = tx(&state, 32, 20);
        mempool
            .admit_and_verify(high.clone(), &state, RateKey::anonymous(), 0, &AcceptAll)
            .unwrap();
        assert!(!mempool.is_accepted(&low.txid()));
        assert!(mempool.is_accepted(&high.txid()));
        assert_eq!(mempool.len(), 1);
        // A lower-priority newcomer cannot evict the verified high-fee entry.
        let lower = tx(&state, 33, 1);
        assert_eq!(
            mempool.admit_structural(lower, &state, RateKey::anonymous(), 0),
            Err(MempoolError::MempoolFull)
        );
        assert!(mempool.is_accepted(&high.txid()));
        assert!(mempool.total_bytes() <= mempool.config().max_bytes);
    }

    #[test]
    fn prune_after_block_removes_committed_and_expired_entries() {
        let state = state();
        let mut mempool = Mempool::new(cfg());
        let included = tx(&state, 40, 10);
        let mut expiring = tx(&state, 41, 10);
        expiring.valid_until = 1;
        for item in [&included, &expiring] {
            mempool
                .admit_and_verify(item.clone(), &state, RateKey::anonymous(), 0, &AcceptAll)
                .unwrap();
        }
        let mut next = state.clone();
        next.apply_block(1, &[included.clone()], &AcceptAll).unwrap();
        mempool.prune_after_block(&next, &[included.clone()]);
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

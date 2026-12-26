//! Phase A3: reorg-safe PoW wallet state.
//!
//! This module is deliberately independent of any proving backend.  It scans
//! canonical `gram-storage::BlockBody` values, keeps the complete pool_v0
//! commitment log (so witnesses can be rebuilt after a reorg), tracks coinbase
//! maturity plus wallet confirmation policy, and keeps outgoing transactions as
//! reservations whose anchor can be refreshed through a pluggable `TxProver`.
//!
//! The wallet never verifies STARK proofs or PoW itself: it consumes blocks
//! already accepted by `gram-storage`, and verifies the parts needed for its
//! own accounting (coinbase openings, exit ciphertext magic/digest, Normal
//! ciphertext prefix, commitment values and duplicate nullifiers).

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::Path;

use gram_crypto::{os_random, CryptoError};
use gram_note::{note_commitment, nullifier, path_root, NoteTree};
use gram_pow::{
    add_work, block_work, exit_openings_digest, pool_context, turnstile_exit_ciphertext,
    validate_coinbase, validate_normal_ciphertext, validate_turnstile_exit, ExitOpening,
    ANCHOR_WINDOW, EXIT_CT_MAGIC, MATURITY_BLOCKS,
};
use gram_storage::{BlockBody, TxKind};
use gram_tx::{h_ct, Transaction};
use gram_types::Hash;
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};

use crate::{encrypt_note, AddressBundle, WalletError, WalletKeys, CIPHERTEXT_LEN};

/// Default wallet confirmation threshold for ordinary notes (Spec §6.1).
pub const DEFAULT_NORMAL_CONFIRMATIONS: u64 = 6;
/// The wallet MUST additionally wait six canonical confirmations after the
/// protocol coinbase activation block before offering a coinbase note.
pub const COINBASE_WALLET_CONFIRMATIONS: u64 = 6;

const WALLET_STATE_TABLE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("gram-wallet/v1/pow_state");
const WALLET_STATE_KEY: &[u8] = b"state";
const STATE_MAGIC: &[u8] = b"GRAMWALLETPOW1";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PowWalletError {
    Wallet(WalletError),
    NoTip,
    InvalidConfiguration(String),
    InvalidContext,
    UnknownParent(Hash),
    MissingAncestor { have: Option<u64>, need: u64 },
    InvalidBlock(String),
    NoteNotFound(Hash),
    NoteNotSpendable(Hash),
    DuplicateInput,
    InvalidSpend(String),
    Prover(String),
    InvalidProverTransaction(String),
    ReusedProof,
    Persistence(String),
    CorruptState(String),
    PendingNotFound(Hash),
}

impl fmt::Display for PowWalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wallet(error) => write!(f, "wallet: {error}"),
            Self::NoTip => write!(f, "wallet has not scanned a block"),
            Self::InvalidConfiguration(message) => write!(f, "invalid configuration: {message}"),
            Self::InvalidContext => write!(f, "keys are not bound to this chain's g_pool0"),
            Self::UnknownParent(parent) => write!(f, "unknown parent block {parent:02x?}"),
            Self::MissingAncestor { have, need } => write!(
                f,
                "missing ancestor: wallet at height {have:?}, block requires parent height {need}"
            ),
            Self::InvalidBlock(message) => write!(f, "invalid block: {message}"),
            Self::NoteNotFound(note) => write!(f, "note {note:02x?} is not canonical"),
            Self::NoteNotSpendable(note) => write!(f, "note {note:02x?} is not spendable"),
            Self::DuplicateInput => write!(f, "the two inputs must be distinct notes"),
            Self::InvalidSpend(message) => write!(f, "invalid spend: {message}"),
            Self::Prover(message) => write!(f, "prover: {message}"),
            Self::InvalidProverTransaction(message) => {
                write!(f, "prover returned an invalid transaction: {message}")
            }
            Self::ReusedProof => write!(f, "replacement transaction reused the old proof"),
            Self::Persistence(message) => write!(f, "wallet persistence: {message}"),
            Self::CorruptState(message) => write!(f, "corrupt wallet state: {message}"),
            Self::PendingNotFound(txid) => write!(f, "pending transaction {txid:02x?} not found"),
        }
    }
}

impl std::error::Error for PowWalletError {}

impl From<WalletError> for PowWalletError {
    fn from(value: WalletError) -> Self {
        Self::Wallet(value)
    }
}

impl From<CryptoError> for PowWalletError {
    fn from(value: CryptoError) -> Self {
        Self::Wallet(WalletError::Crypto(value))
    }
}

fn corrupt(message: impl Into<String>) -> PowWalletError {
    PowWalletError::CorruptState(message.into())
}

// ---------------------------------------------------------------------------
// Public data model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoteOrigin {
    Normal,
    Coinbase,
}

impl NoteOrigin {
    fn to_u8(self) -> u8 {
        match self {
            Self::Normal => 0,
            Self::Coinbase => 1,
        }
    }

    fn from_u8(value: u8) -> Result<Self, PowWalletError> {
        match value {
            0 => Ok(Self::Normal),
            1 => Ok(Self::Coinbase),
            _ => Err(corrupt("unknown note origin")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletNote {
    pub commitment: Hash,
    pub nullifier: Hash,
    pub value: u64,
    pub address: Hash,
    pub address_index: u32,
    pub rho: [u8; 32],
    pub rcm: [u8; 32],
    pub created_height: u64,
    pub output_index: u8,
    pub origin: NoteOrigin,
    /// Normal transaction id, or CoinbaseV1 id for a coinbase output.
    pub created_by_txid: Hash,
}

pub const COINBASE_ACTIVATION_DELAY: u64 = MATURITY_BLOCKS;

impl WalletNote {
    pub fn activation_height(&self) -> Option<u64> {
        match self.origin {
            NoteOrigin::Normal => None,
            NoteOrigin::Coinbase => Some(self.created_height + COINBASE_ACTIVATION_DELAY),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoteStatus {
    /// A canonical Normal note that has not reached the configured threshold.
    Unconfirmed { confirmations: u64, required: u64 },
    /// A canonical coinbase note that is not yet wallet-spendable. Before its
    /// activation height `activation_confirmations` is zero.
    ImmatureCoinbase {
        confirmations: u64,
        activation_height: u64,
        activation_confirmations: u64,
        required_activation_confirmations: u64,
    },
    /// Time/confirmation-mature, unspent and not reserved by a pending tx.
    Spendable,
    /// Time/confirmation-mature, unspent, but locked by a pending outgoing tx.
    Reserved { txid: Hash },
    Spent { spend_height: u64, nullifier: Hash },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WalletBalances {
    /// All canonical unspent notes, including immature/unconfirmed/reserved.
    pub total: u128,
    /// Strictly spendable and unreserved notes.
    pub spendable: u128,
    /// Time/confirmation-mature unspent notes, including pending reservations.
    pub mature: u128,
    /// Canonical unspent Normal notes below the confirmation threshold.
    pub unconfirmed: u128,
    /// Canonical unspent coinbase notes that are not yet wallet-spendable.
    pub immature: u128,
    /// Time/confirmation-mature notes locked by pending outgoing transactions.
    pub reserved: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub height: u64,
    pub block_id: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReorgInfo {
    pub from_height: u64,
    pub from_block_id: Hash,
    pub common_ancestor_height: u64,
    pub common_ancestor_id: Hash,
    pub disconnected_blocks: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoinbasePublicOutput {
    pub value: u64,
    pub address: Hash,
    pub rho: [u8; 32],
    pub rcm: [u8; 32],
    pub commitment: Hash,
    pub address_index: Option<u32>,
    pub ciphertext_hash: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivationEvent {
    pub created_height: u64,
    pub at_height: u64,
    pub commitments: [Hash; 2],
    pub leaf_indices: [u64; 2],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitRecord {
    pub txid: Hash,
    pub height: u64,
    pub exit_value: u64,
    pub openings_digest: Hash,
    pub nullifiers: [Hash; 2],
    pub commitments: [Hash; 2],
    pub openings: [ExitOpening; 2],
}

/// Everything the wallet retains for one scanned canonical height.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedHeight {
    pub height: u64,
    pub block_id: Hash,
    pub parent_id: Hash,
    /// `block_work(target)` of this header (zero for the genesis record).
    pub block_work: [u8; 32],
    pub cumulative_work: [u8; 32],
    /// Number of leaves in the pool_v0 commitment tree after this block.
    pub commitment_count: u64,
    /// Root of the pool_v0 commitment tree after this block.
    pub commitment_root: Hash,
    /// Leaves appended by this block in consensus order: activated coinbase
    /// outputs first, then Normal outputs in transaction/output order.
    pub commitments: Vec<Hash>,
    /// Wallet-owned notes created in this block (Normal and CoinbaseV1).
    pub created_notes: Vec<Hash>,
    /// All CoinbaseV1 public outputs created at this height (genesis: empty).
    pub coinbase_outputs: Vec<CoinbasePublicOutput>,
    pub activations: Vec<ActivationEvent>,
    /// All regular-transaction nullifiers spent in this block.
    pub nullifiers: Vec<Hash>,
    pub txids: Vec<Hash>,
    pub exits: Vec<ExitRecord>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoteOpening {
    pub value: u64,
    pub address: Hash,
    pub rho: [u8; 32],
    pub rcm: [u8; 32],
}

impl NoteOpening {
    fn from_exit(opening: &ExitOpening) -> Self {
        Self {
            value: opening.value,
            address: opening.address,
            rho: opening.rho,
            rcm: opening.rcm,
        }
    }

    fn to_exit(self) -> ExitOpening {
        ExitOpening {
            value: self.value,
            address: self.address,
            rho: self.rho,
            rcm: self.rcm,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DropReason {
    pub kind: DropReasonKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReasonKind {
    InputSpentCanonical {
        nullifier: Hash,
        spent_height: u64,
    },
    InputNoteGone {
        note: Hash,
    },
    InputNotActivated {
        note: Hash,
    },
    CancelledByWallet,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingStatus {
    /// In flight; proof is bound to `anchor_root` at `anchor_height`.
    Pending,
    /// A reorg or expiry invalidated the anchor/proof and no valid replacement
    /// could be produced yet. The old proof is retained only as history and
    /// must never be broadcast.
    NeedsReproof { at_height: u64 },
    Confirmed { height: u64, block_id: Hash },
    Dropped { at_height: u64, reason: DropReasonKind },
}

impl PendingStatus {
    pub fn reserves(self) -> bool {
        matches!(self, Self::Pending | Self::NeedsReproof { .. })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservedInput {
    pub note: Hash,
    pub nullifier: Hash,
    pub value: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingOutgoing {
    pub txid: Hash,
    pub kind: TxKind,
    /// The exact current transaction (including the proof). When status is
    /// `NeedsReproof` this is the stale transaction and must not be broadcast.
    pub tx: Transaction,
    pub anchor_root: Hash,
    pub anchor_height: u64,
    pub inputs: [ReservedInput; 2],
    pub output_openings: [NoteOpening; 2],
    pub fee: u64,
    pub valid_until: u64,
    pub status: PendingStatus,
    pub created_at_height: u64,
    /// Previous txids replaced by reproof, oldest first.
    pub lineage: Vec<Hash>,
    pub reproof_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletEvent {
    BlockConnected {
        height: u64,
        block_id: Hash,
    },
    Reorg {
        info: ReorgInfo,
    },
    NoteCreated {
        commitment: Hash,
        origin: NoteOrigin,
        height: u64,
        value: u64,
    },
    NoteOrphaned {
        commitment: Hash,
        created_height: u64,
    },
    NoteActivated {
        created_height: u64,
        at_height: u64,
        commitments: [Hash; 2],
    },
    NullifierSpent {
        nullifier: Hash,
        height: u64,
    },
    NoteSpent {
        commitment: Hash,
        nullifier: Hash,
        height: u64,
    },
    NoteRestored {
        commitment: Hash,
        nullifier: Hash,
        orphaned_spend_height: u64,
    },
    ExitClaimed {
        txid: Hash,
        height: u64,
        exit_value: u64,
    },
    PendingConfirmed {
        txid: Hash,
        height: u64,
    },
    PendingDropped {
        txid: Hash,
        at_height: u64,
        reason: DropReasonKind,
    },
    PendingRequeued {
        txid: Hash,
        orphaned_at_height: u64,
    },
    PendingReproved {
        old_txid: Hash,
        new_txid: Hash,
        anchor_root: Hash,
        anchor_height: u64,
    },
    PendingNeedsReproof {
        txid: Hash,
        at_height: u64,
        reason: String,
    },
    PendingCancelled {
        txid: Hash,
        at_height: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanOutcome {
    pub block_id: Hash,
    pub height: u64,
    pub reorg: Option<ReorgInfo>,
    pub events: Vec<WalletEvent>,
    /// True when this exact block was already canonical in the wallet.
    pub already_known: bool,
}

// ---------------------------------------------------------------------------
// Prover boundary and witness requests
// ---------------------------------------------------------------------------

/// A fresh depth-32 membership witness against the wallet's current canonical
/// commitment root. `root == path_root(g_pool0, note, leaf_index, path)`.
pub type SpendWitness = TxWitnessInput;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxWitnessInput {
    pub note: Hash,
    pub value: u64,
    pub address: Hash,
    pub address_index: u32,
    pub rho: [u8; 32],
    pub rcm: [u8; 32],
    pub nullifier: Hash,
    pub leaf_index: u64,
    pub path: [Hash; 32],
    pub root: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOutputSpec {
    pub value: u64,
    pub address: Hash,
    pub rho: [u8; 32],
    pub rcm: [u8; 32],
    pub commitment: Hash,
    pub ciphertext: [u8; CIPHERTEXT_LEN],
}

/// Complete local witness request. `TxProver` is a boundary: production builds
/// call the real shielded prover, while tests may evaluate the same witness
/// relation natively without r0vm. The wallet never uses a proving backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxProveRequest {
    pub g_pool0: Hash,
    pub kind: TxKind,
    pub anchor_root: Hash,
    pub anchor_height: u64,
    pub valid_until: u64,
    pub fee: u64,
    pub inputs: [TxWitnessInput; 2],
    pub outputs: [TxOutputSpec; 2],
}

pub trait TxProver {
    /// Produce a transaction whose proof is bound to the exact anchor and
    /// witness in `request`. Implementations MUST NOT return a proof for an
    /// older statement when `anchor_root` was refreshed.
    fn prove(&self, request: &TxProveRequest) -> Result<Transaction, PowWalletError>;
}

/// Caller-supplied recipient and value for a Normal output. Fresh rho/rcm and
/// ML-KEM ciphertext encryption are generated by the wallet.
#[derive(Clone, Debug)]
pub struct NormalOutput {
    pub recipient: AddressBundle,
    pub value: u64,
}

// ---------------------------------------------------------------------------
// Persisted state (private)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct WalletState {
    chain_id: Hash,
    g_pool0: Hash,
    normal_confirmations: u64,
    scanned: BTreeMap<u64, ScannedHeight>,
    notes: BTreeMap<Hash, WalletNote>,
    nullifier_spends: BTreeMap<Hash, u64>,
    commitment_log: Vec<Hash>,
    outgoing: BTreeMap<Hash, PendingOutgoing>,
    last_common_ancestor: Option<Checkpoint>,
}

impl WalletState {
    fn new(chain_id: Hash, g_pool0: Hash, normal_confirmations: u64) -> Self {
        Self {
            chain_id,
            g_pool0,
            normal_confirmations,
            scanned: BTreeMap::new(),
            notes: BTreeMap::new(),
            nullifier_spends: BTreeMap::new(),
            commitment_log: Vec::new(),
            outgoing: BTreeMap::new(),
            last_common_ancestor: None,
        }
    }

    fn tip_height(&self) -> Option<u64> {
        self.scanned.keys().next_back().copied()
    }

    fn tip_record(&self) -> Option<&ScannedHeight> {
        self.tip_height().and_then(|h| self.scanned.get(&h))
    }
}

// ---------------------------------------------------------------------------
// Small canonical binary codec for the durable snapshot
// ---------------------------------------------------------------------------

struct Writer {
    bytes: Vec<u8>,
}

impl Writer {
    fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    fn u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn raw(&mut self, value: &[u8]) {
        self.bytes.extend_from_slice(value);
    }

    fn fixed<const N: usize>(&mut self, value: &[u8; N]) {
        self.raw(value);
    }

    fn hash(&mut self, value: &Hash) {
        self.fixed(value);
    }

    fn bytes(&mut self, value: &[u8]) {
        self.u32(value.len() as u32);
        self.raw(value);
    }

    fn opt<T: Encode>(&mut self, value: &Option<T>) {
        match value {
            None => self.u8(0),
            Some(value) => {
                self.u8(1);
                value.encode(self);
            }
        }
    }

    fn vec<T: Encode>(&mut self, values: &[T]) {
        self.u32(values.len() as u32);
        for value in values {
            value.encode(self);
        }
    }

    fn map<K: Encode, V: Encode>(&mut self, values: &BTreeMap<K, V>) {
        self.u32(values.len() as u32);
        for (key, value) in values {
            key.encode(self);
            value.encode(self);
        }
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.at)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], PowWalletError> {
        let end = self
            .at
            .checked_add(len)
            .ok_or_else(|| corrupt("length overflow"))?;
        if end > self.bytes.len() {
            return Err(corrupt("truncated snapshot"));
        }
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, PowWalletError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, PowWalletError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, PowWalletError> {
        let bytes = self.take(8)?;
        Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], PowWalletError> {
        let bytes = self.take(N)?;
        Ok(bytes.try_into().unwrap())
    }

    fn hash(&mut self) -> Result<Hash, PowWalletError> {
        self.fixed::<64>()
    }

    fn bytes(&mut self) -> Result<Vec<u8>, PowWalletError> {
        let len = self.u32()? as usize;
        if len > self.remaining() {
            return Err(corrupt("byte string length exceeds snapshot"));
        }
        Ok(self.take(len)?.to_vec())
    }

    fn count(&mut self) -> Result<usize, PowWalletError> {
        let count = self.u32()? as usize;
        if count > 10_000_000 {
            return Err(corrupt("collection count too large"));
        }
        Ok(count)
    }

    fn opt<T: Decode>(&mut self) -> Result<Option<T>, PowWalletError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(T::decode(self)?)),
            _ => Err(corrupt("invalid option tag")),
        }
    }

    fn vec<T: Decode>(&mut self) -> Result<Vec<T>, PowWalletError> {
        let count = self.count()?;
        let mut out = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            out.push(T::decode(self)?);
        }
        Ok(out)
    }

    fn map<K: Decode + Ord, V: Decode>(&mut self) -> Result<BTreeMap<K, V>, PowWalletError> {
        let count = self.count()?;
        let mut out = BTreeMap::new();
        for _ in 0..count {
            let key = K::decode(self)?;
            let value = V::decode(self)?;
            if out.insert(key, value).is_some() {
                return Err(corrupt("duplicate map key in snapshot"));
            }
        }
        Ok(out)
    }

    fn finish(&self) -> Result<(), PowWalletError> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(corrupt("trailing bytes in snapshot"))
        }
    }
}

trait Encode {
    fn encode(&self, w: &mut Writer);
}

trait Decode: Sized {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError>;
}

macro_rules! impl_codec_u8 {
    ($($ty:ty),* $(,)?) => { $(
        impl Encode for $ty {
            fn encode(&self, w: &mut Writer) { w.u8(*self); }
        }
        impl Decode for $ty {
            fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> { r.u8() }
        }
    )* };
}
impl_codec_u8!(u8);

impl Encode for u32 {
    fn encode(&self, w: &mut Writer) {
        w.u32(*self);
    }
}
impl Decode for u32 {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        r.u32()
    }
}
impl Encode for u64 {
    fn encode(&self, w: &mut Writer) {
        w.u64(*self);
    }
}
impl Decode for u64 {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        r.u64()
    }
}
impl<T: Encode> Encode for Vec<T> {
    fn encode(&self, w: &mut Writer) {
        w.vec(self);
    }
}
impl<T: Decode> Decode for Vec<T> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        r.vec()
    }
}
impl<T: Encode> Encode for Option<T> {
    fn encode(&self, w: &mut Writer) {
        w.opt(self);
    }
}
impl<T: Decode> Decode for Option<T> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        r.opt()
    }
}
impl<T: Encode, const N: usize> Encode for [T; N] {
    fn encode(&self, w: &mut Writer) {
        for value in self {
            value.encode(w);
        }
    }
}
impl<T: Decode, const N: usize> Decode for [T; N] {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        let mut values = Vec::with_capacity(N);
        for _ in 0..N {
            values.push(T::decode(r)?);
        }
        values
            .try_into()
            .map_err(|_| corrupt("fixed array length mismatch"))
    }
}

impl Encode for WalletNote {
    fn encode(&self, w: &mut Writer) {
        w.hash(&self.commitment);
        w.hash(&self.nullifier);
        w.u64(self.value);
        w.hash(&self.address);
        w.u32(self.address_index);
        w.fixed(&self.rho);
        w.fixed(&self.rcm);
        w.u64(self.created_height);
        w.u8(self.output_index);
        w.u8(self.origin.to_u8());
        w.hash(&self.created_by_txid);
    }
}
impl Decode for WalletNote {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        Ok(Self {
            commitment: r.hash()?,
            nullifier: r.hash()?,
            value: r.u64()?,
            address: r.hash()?,
            address_index: r.u32()?,
            rho: r.fixed::<32>()?,
            rcm: r.fixed::<32>()?,
            created_height: r.u64()?,
            output_index: r.u8()?,
            origin: NoteOrigin::from_u8(r.u8()?)?,
            created_by_txid: r.hash()?,
        })
    }
}

impl Encode for CoinbasePublicOutput {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.value);
        w.hash(&self.address);
        w.fixed(&self.rho);
        w.fixed(&self.rcm);
        w.hash(&self.commitment);
        w.opt(&self.address_index);
        w.hash(&self.ciphertext_hash);
    }
}
impl Decode for CoinbasePublicOutput {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        Ok(Self {
            value: r.u64()?,
            address: r.hash()?,
            rho: r.fixed::<32>()?,
            rcm: r.fixed::<32>()?,
            commitment: r.hash()?,
            address_index: r.opt()?,
            ciphertext_hash: r.hash()?,
        })
    }
}

impl Encode for ActivationEvent {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.created_height);
        w.u64(self.at_height);
        self.commitments.encode(w);
        self.leaf_indices.encode(w);
    }
}
impl Decode for ActivationEvent {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        Ok(Self {
            created_height: r.u64()?,
            at_height: r.u64()?,
            commitments: <[Hash; 2] as Decode>::decode(r)?,
            leaf_indices: <[u64; 2] as Decode>::decode(r)?,
        })
    }
}

impl Encode for ExitOpening {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.value);
        w.hash(&self.address);
        w.fixed(&self.rho);
        w.fixed(&self.rcm);
    }
}
impl Decode for ExitOpening {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        Ok(Self {
            value: r.u64()?,
            address: r.hash()?,
            rho: r.fixed::<32>()?,
            rcm: r.fixed::<32>()?,
        })
    }
}

impl Encode for ExitRecord {
    fn encode(&self, w: &mut Writer) {
        w.hash(&self.txid);
        w.u64(self.height);
        w.u64(self.exit_value);
        w.hash(&self.openings_digest);
        self.nullifiers.encode(w);
        self.commitments.encode(w);
        self.openings.encode(w);
    }
}
impl Decode for ExitRecord {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        Ok(Self {
            txid: r.hash()?,
            height: r.u64()?,
            exit_value: r.u64()?,
            openings_digest: r.hash()?,
            nullifiers: <[Hash; 2] as Decode>::decode(r)?,
            commitments: <[Hash; 2] as Decode>::decode(r)?,
            openings: <[ExitOpening; 2] as Decode>::decode(r)?,
        })
    }
}

impl Encode for ScannedHeight {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.height);
        w.hash(&self.block_id);
        w.hash(&self.parent_id);
        w.fixed(&self.block_work);
        w.fixed(&self.cumulative_work);
        w.u64(self.commitment_count);
        w.hash(&self.commitment_root);
        w.vec(&self.commitments);
        w.vec(&self.created_notes);
        w.vec(&self.coinbase_outputs);
        w.vec(&self.activations);
        w.vec(&self.nullifiers);
        w.vec(&self.txids);
        w.vec(&self.exits);
    }
}
impl Decode for ScannedHeight {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        Ok(Self {
            height: r.u64()?,
            block_id: r.hash()?,
            parent_id: r.hash()?,
            block_work: r.fixed()?,
            cumulative_work: r.fixed()?,
            commitment_count: r.u64()?,
            commitment_root: r.hash()?,
            commitments: r.vec()?,
            created_notes: r.vec()?,
            coinbase_outputs: r.vec()?,
            activations: r.vec()?,
            nullifiers: r.vec()?,
            txids: r.vec()?,
            exits: r.vec()?,
        })
    }
}

impl Encode for NoteOpening {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.value);
        w.hash(&self.address);
        w.fixed(&self.rho);
        w.fixed(&self.rcm);
    }
}
impl Decode for NoteOpening {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        Ok(Self {
            value: r.u64()?,
            address: r.hash()?,
            rho: r.fixed::<32>()?,
            rcm: r.fixed::<32>()?,
        })
    }
}

impl Encode for ReservedInput {
    fn encode(&self, w: &mut Writer) {
        w.hash(&self.note);
        w.hash(&self.nullifier);
        w.u64(self.value);
    }
}
impl Decode for ReservedInput {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        Ok(Self {
            note: r.hash()?,
            nullifier: r.hash()?,
            value: r.u64()?,
        })
    }
}

fn encode_drop_reason(reason: &DropReasonKind, w: &mut Writer) {
    match reason {
        DropReasonKind::InputSpentCanonical {
            nullifier,
            spent_height,
        } => {
            w.u8(0);
            w.hash(nullifier);
            w.u64(*spent_height);
        }
        DropReasonKind::InputNoteGone { note } => {
            w.u8(1);
            w.hash(note);
        }
        DropReasonKind::InputNotActivated { note } => {
            w.u8(2);
            w.hash(note);
        }
        DropReasonKind::CancelledByWallet => w.u8(3),
    }
}

fn decode_drop_reason(r: &mut Reader<'_>) -> Result<DropReasonKind, PowWalletError> {
    match r.u8()? {
        0 => Ok(DropReasonKind::InputSpentCanonical {
            nullifier: r.hash()?,
            spent_height: r.u64()?,
        }),
        1 => Ok(DropReasonKind::InputNoteGone { note: r.hash()? }),
        2 => Ok(DropReasonKind::InputNotActivated { note: r.hash()? }),
        3 => Ok(DropReasonKind::CancelledByWallet),
        _ => Err(corrupt("unknown drop reason")),
    }
}

impl Encode for PendingStatus {
    fn encode(&self, w: &mut Writer) {
        match self {
            Self::Pending => w.u8(0),
            Self::NeedsReproof { at_height } => {
                w.u8(1);
                w.u64(*at_height);
            }
            Self::Confirmed { height, block_id } => {
                w.u8(2);
                w.u64(*height);
                w.hash(block_id);
            }
            Self::Dropped { at_height, reason } => {
                w.u8(3);
                w.u64(*at_height);
                encode_drop_reason(reason, w);
            }
        }
    }
}
impl Decode for PendingStatus {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        match r.u8()? {
            0 => Ok(Self::Pending),
            1 => Ok(Self::NeedsReproof {
                at_height: r.u64()?,
            }),
            2 => Ok(Self::Confirmed {
                height: r.u64()?,
                block_id: r.hash()?,
            }),
            3 => Ok(Self::Dropped {
                at_height: r.u64()?,
                reason: decode_drop_reason(r)?,
            }),
            _ => Err(corrupt("unknown pending status")),
        }
    }
}

impl Encode for Transaction {
    fn encode(&self, w: &mut Writer) {
        w.bytes(&self.encode());
    }
}
impl Decode for Transaction {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        let bytes = r.bytes()?;
        Transaction::decode(&bytes).map_err(|error| corrupt(format!("transaction: {error}")))
    }
}

impl Encode for PendingOutgoing {
    fn encode(&self, w: &mut Writer) {
        w.hash(&self.txid);
        w.u8(match self.kind {
            TxKind::Normal => 0,
            TxKind::TurnstileExit => 1,
        });
        <Transaction as Encode>::encode(&self.tx, w);
        w.hash(&self.anchor_root);
        w.u64(self.anchor_height);
        self.inputs.encode(w);
        self.output_openings.encode(w);
        w.u64(self.fee);
        w.u64(self.valid_until);
        self.status.encode(w);
        w.u64(self.created_at_height);
        w.vec(&self.lineage);
        w.u32(self.reproof_count);
    }
}
impl Decode for PendingOutgoing {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        let txid = r.hash()?;
        let kind = match r.u8()? {
            0 => TxKind::Normal,
            1 => TxKind::TurnstileExit,
            _ => return Err(corrupt("unknown outgoing transaction kind")),
        };
        let tx = <Transaction as Decode>::decode(r)?;
        Ok(Self {
            txid,
            kind,
            tx,
            anchor_root: r.hash()?,
            anchor_height: r.u64()?,
            inputs: <[ReservedInput; 2] as Decode>::decode(r)?,
            output_openings: <[NoteOpening; 2] as Decode>::decode(r)?,
            fee: r.u64()?,
            valid_until: r.u64()?,
            status: PendingStatus::decode(r)?,
            created_at_height: r.u64()?,
            lineage: r.vec()?,
            reproof_count: r.u32()?,
        })
    }
}

impl Encode for Checkpoint {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.height);
        w.hash(&self.block_id);
    }
}
impl Decode for Checkpoint {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        Ok(Self {
            height: r.u64()?,
            block_id: r.hash()?,
        })
    }
}

impl Encode for WalletState {
    fn encode(&self, w: &mut Writer) {
        w.hash(&self.chain_id);
        w.hash(&self.g_pool0);
        w.u64(self.normal_confirmations);
        w.map(&self.scanned);
        w.map(&self.notes);
        w.map(&self.nullifier_spends);
        w.vec(&self.commitment_log);
        w.map(&self.outgoing);
        w.opt(&self.last_common_ancestor);
    }
}

impl WalletState {
    fn decode_snapshot(bytes: &[u8]) -> Result<Self, PowWalletError> {
        if !bytes.starts_with(STATE_MAGIC) {
            return Err(corrupt("wallet snapshot magic mismatch"));
        }
        let mut r = Reader::new(&bytes[STATE_MAGIC.len()..]);
        let state = Self {
            chain_id: r.hash()?,
            g_pool0: r.hash()?,
            normal_confirmations: r.u64()?,
            scanned: r.map()?,
            notes: r.map()?,
            nullifier_spends: r.map()?,
            commitment_log: r.vec()?,
            outgoing: r.map()?,
            last_common_ancestor: r.opt()?,
        };
        r.finish()?;
        Ok(state)
    }

    fn encode_snapshot(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(STATE_MAGIC);
        self.encode(&mut w);
        w.bytes
    }
}

// ---------------------------------------------------------------------------
// PowWallet
// ---------------------------------------------------------------------------

/// Reorg-safe PoW wallet.  Constructors taking a path persist a full,
/// checksum-free canonical snapshot in redb with `Durability::Immediate` after
/// every accepted block/pending mutation.  In-memory constructors are useful
/// for long property tests and callers that persist elsewhere.
pub struct PowWallet {
    keys: WalletKeys,
    state: WalletState,
    tree: NoteTree,
    db: Option<Database>,
}

impl fmt::Debug for PowWallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PowWallet")
            .field("chain_id", &self.state.chain_id)
            .field("g_pool0", &self.state.g_pool0)
            .field("tip_height", &self.state.tip_height())
            .field("normal_confirmations", &self.state.normal_confirmations)
            .field("notes", &self.state.notes.len())
            .field("outgoing", &self.state.outgoing.len())
            .field("persistent", &self.db.is_some())
            .finish()
    }
}

impl PowWallet {
    /// In-memory wallet with the default six-confirmation threshold.
    pub fn new(chain_id: Hash, keys: WalletKeys) -> Result<Self, PowWalletError> {
        Self::with_confirmations(chain_id, keys, DEFAULT_NORMAL_CONFIRMATIONS)
    }

    /// In-memory wallet with a configurable Normal spend threshold (>= 1).
    /// Coinbase notes always require at least six confirmations on activation
    /// and therefore use `max(6, normal_confirmations)`.
    pub fn with_confirmations(
        chain_id: Hash,
        keys: WalletKeys,
        normal_confirmations: u64,
    ) -> Result<Self, PowWalletError> {
        let g_pool0 = pool_context(&chain_id, 0);
        if keys.g != g_pool0 {
            return Err(PowWalletError::InvalidContext);
        }
        validate_threshold(normal_confirmations)?;
        let state = WalletState::new(chain_id, g_pool0, normal_confirmations);
        let tree = NoteTree::new(g_pool0);
        Ok(Self {
            keys,
            state,
            tree,
            db: None,
        })
    }

    /// Open or create a durable wallet at `path` (default threshold six).
    pub fn open(
        path: impl AsRef<Path>,
        chain_id: Hash,
        keys: WalletKeys,
    ) -> Result<Self, PowWalletError> {
        Self::open_with_confirmations(path, chain_id, keys, DEFAULT_NORMAL_CONFIRMATIONS)
    }

    /// Open or create a durable wallet. An existing snapshot keeps its stored
    /// state; `normal_confirmations` becomes the active threshold.
    pub fn open_with_confirmations(
        path: impl AsRef<Path>,
        chain_id: Hash,
        keys: WalletKeys,
        normal_confirmations: u64,
    ) -> Result<Self, PowWalletError> {
        let g_pool0 = pool_context(&chain_id, 0);
        if keys.g != g_pool0 {
            return Err(PowWalletError::InvalidContext);
        }
        validate_threshold(normal_confirmations)?;
        let db = Database::create(path).map_err(persist)?;
        let existing = read_db_snapshot(&db)?;
        let (mut state, fresh) = match existing {
            Some(bytes) => (WalletState::decode_snapshot(&bytes)?, false),
            None => (
                WalletState::new(chain_id, g_pool0, normal_confirmations),
                true,
            ),
        };
        if state.chain_id != chain_id || state.g_pool0 != g_pool0 {
            return Err(corrupt("wallet snapshot is bound to a different chain"));
        }
        if !fresh {
            state.normal_confirmations = normal_confirmations;
        }
        let tree = rebuild_tree(&state)?;
        let wallet = Self {
            keys,
            state,
            tree,
            db: Some(db),
        };
        let _ = fresh;
        wallet.persist()?;
        Ok(wallet)
    }

    fn persist(&self) -> Result<(), PowWalletError> {
        let Some(db) = &self.db else {
            return Ok(());
        };
        let bytes = self.state.encode_snapshot();
        let mut txn = db.begin_write().map_err(persist)?;
        txn.set_durability(Durability::Immediate).map_err(persist)?;
        {
            let mut table = txn.open_table(WALLET_STATE_TABLE).map_err(persist)?;
            table
                .insert(WALLET_STATE_KEY, bytes.as_slice())
                .map_err(persist)?;
        }
        txn.commit().map_err(persist)?;
        Ok(())
    }

    pub fn chain_id(&self) -> Hash {
        self.state.chain_id
    }

    pub fn g_pool0(&self) -> Hash {
        self.state.g_pool0
    }

    pub fn keys(&self) -> &WalletKeys {
        &self.keys
    }

    pub fn normal_confirmations(&self) -> u64 {
        self.state.normal_confirmations
    }

    /// Adjust the Normal confirmation threshold (>= 1) and persist it.
    pub fn set_normal_confirmations(&mut self, value: u64) -> Result<(), PowWalletError> {
        validate_threshold(value)?;
        self.state.normal_confirmations = value;
        self.persist()
    }

    pub fn tip_height(&self) -> Option<u64> {
        self.state.tip_height()
    }

    pub fn tip_block_id(&self) -> Option<Hash> {
        self.state.tip_record().map(|record| record.block_id)
    }

    pub fn last_common_ancestor(&self) -> Option<Checkpoint> {
        self.state.last_common_ancestor
    }

    pub fn scanned_height(&self, height: u64) -> Option<&ScannedHeight> {
        self.state.scanned.get(&height)
    }

    pub fn scanned_heights(&self) -> impl Iterator<Item = (u64, &ScannedHeight)> {
        self.state.scanned.iter().map(|(height, record)| (*height, record))
    }

    pub fn note(&self, commitment: &Hash) -> Option<&WalletNote> {
        self.state.notes.get(commitment)
    }

    pub fn notes(&self) -> impl Iterator<Item = &WalletNote> {
        self.state.notes.values()
    }

    pub fn exit_record(&self, txid: &Hash) -> Option<&ExitRecord> {
        self.state
            .scanned
            .values()
            .flat_map(|record| record.exits.iter())
            .find(|record| record.txid == *txid)
    }

    pub fn exit_records(&self) -> impl Iterator<Item = &ExitRecord> {
        self.state
            .scanned
            .values()
            .flat_map(|record| record.exits.iter())
    }

    /// Complete canonical pool_v0 commitment log (all leaves, not just ours).
    pub fn commitment_log(&self) -> &[Hash] {
        &self.state.commitment_log
    }

    pub fn commitment_root(&self) -> Hash {
        self.tree.root()
    }

    pub fn commitment_path(&self, index: u64) -> Option<[Hash; 32]> {
        if index >= self.tree.len() {
            return None;
        }
        self.tree.path(index).ok()
    }

    pub fn commitment_root_at(&self, height: u64) -> Option<Hash> {
        self.state.scanned.get(&height).map(|r| r.commitment_root)
    }

    /// `tip_h - block_h + 1`; zero for a future or orphan height.
    pub fn confirmations(&self, block_height: u64) -> u64 {
        match self.state.tip_height() {
            Some(tip) if block_height <= tip => tip - block_height + 1,
            _ => 0,
        }
    }

    fn find_leaf(&self, commitment: &Hash) -> Option<u64> {
        self.state
            .commitment_log
            .iter()
            .position(|leaf| leaf == commitment)
            .map(|index| index as u64)
    }

    fn reservation_for(&self, commitment: &Hash) -> Option<Hash> {
        for (txid, outgoing) in &self.state.outgoing {
            if outgoing.status.reserves()
                && outgoing.inputs.iter().any(|input| input.note == *commitment)
            {
                return Some(*txid);
            }
        }
        None
    }

    /// Strict wallet status. Notes exist only while their creation block is on
    /// the canonical chain, so there is no "orphan" status remaining here.
    pub fn note_status(&self, commitment: &Hash) -> Option<NoteStatus> {
        let note = self.state.notes.get(commitment)?;
        if let Some(&spend_height) = self.state.nullifier_spends.get(&note.nullifier) {
            return Some(NoteStatus::Spent {
                spend_height,
                nullifier: note.nullifier,
            });
        }
        let tip = self.state.tip_height()?;
        match note.origin {
            NoteOrigin::Coinbase => {
                let activation_height = note.created_height + COINBASE_ACTIVATION_DELAY;
                let activation_confirmations = if tip >= activation_height {
                    tip - activation_height + 1
                } else {
                    0
                };
                let required = COINBASE_WALLET_CONFIRMATIONS.max(self.state.normal_confirmations);
                if activation_confirmations < required {
                    return Some(NoteStatus::ImmatureCoinbase {
                        confirmations: tip - note.created_height + 1,
                        activation_height,
                        activation_confirmations,
                        required_activation_confirmations: required,
                    });
                }
            }
            NoteOrigin::Normal => {
                let confirmations = self.confirmations(note.created_height);
                if confirmations < self.state.normal_confirmations {
                    return Some(NoteStatus::Unconfirmed {
                        confirmations,
                        required: self.state.normal_confirmations,
                    });
                }
            }
        }
        if let Some(txid) = self.reservation_for(commitment) {
            return Some(NoteStatus::Reserved { txid });
        }
        Some(NoteStatus::Spendable)
    }

    pub fn balances(&self) -> WalletBalances {
        let mut balances = WalletBalances::default();
        for (commitment, note) in &self.state.notes {
            let Some(status) = self.note_status(commitment) else {
                continue;
            };
            let value = note.value as u128;
            match status {
                NoteStatus::Spent { .. } => {}
                NoteStatus::Spendable => {
                    balances.total += value;
                    balances.mature += value;
                    balances.spendable += value;
                }
                NoteStatus::Reserved { .. } => {
                    balances.total += value;
                    balances.mature += value;
                    balances.reserved += value;
                }
                NoteStatus::Unconfirmed { .. } => {
                    balances.total += value;
                    balances.unconfirmed += value;
                }
                NoteStatus::ImmatureCoinbase { .. } => {
                    balances.total += value;
                    balances.immature += value;
                }
            }
        }
        balances
    }

    pub fn total_balance(&self) -> u128 {
        self.balances().total
    }

    /// Strictly spendable and unreserved balance.
    pub fn spendable_balance(&self) -> u128 {
        self.balances().spendable
    }

    pub fn mature_balance(&self) -> u128 {
        self.balances().mature
    }

    pub fn immature_balance(&self) -> u128 {
        self.balances().immature
    }

    pub fn unconfirmed_balance(&self) -> u128 {
        self.balances().unconfirmed
    }

    pub fn reserved_balance(&self) -> u128 {
        self.balances().reserved
    }

    pub fn spendable_notes(&self) -> Vec<Hash> {
        self.state
            .notes
            .keys()
            .filter(|commitment| {
                matches!(self.note_status(commitment), Some(NoteStatus::Spendable))
            })
            .copied()
            .collect()
    }

    pub fn pending(&self, txid: &Hash) -> Option<&PendingOutgoing> {
        self.state.outgoing.get(txid)
    }

    pub fn pending_outgoings(&self) -> impl Iterator<Item = &PendingOutgoing> {
        self.state.outgoing.values()
    }

    pub fn pending_for_note(&self, commitment: &Hash) -> Option<Hash> {
        self.reservation_for(commitment)
    }

    /// Build a depth-32 witness from the wallet's complete canonical log. This
    /// does not impose confirmation policy, but does require that the note is
    /// canonical and (for coinbase notes) has activated into the leaf set.
    pub fn witness_for_note(&self, commitment: &Hash) -> Result<SpendWitness, PowWalletError> {
        let note = self
            .state
            .notes
            .get(commitment)
            .ok_or(PowWalletError::NoteNotFound(*commitment))?;
        let leaf_index = self
            .find_leaf(commitment)
            .ok_or(PowWalletError::NoteNotSpendable(*commitment))?;
        if leaf_index > u32::MAX as u64 {
            return Err(corrupt("commitment leaf index exceeds the depth-32 path API"));
        }
        let path = self
            .tree
            .path(leaf_index)
            .map_err(|_| PowWalletError::NoteNotSpendable(*commitment))?;
        let root = self.tree.root();
        if path_root(&self.state.g_pool0, commitment, leaf_index as u32, &path) != root {
            return Err(corrupt("commitment log witness does not reproduce its root"));
        }
        if let Some(record) = self.state.tip_record() {
            if record.commitment_root != root || record.commitment_count != self.tree.len() {
                return Err(corrupt("commitment log and scanned tip summary diverged"));
            }
        }
        let _anchor_height = self.state.tip_height().ok_or(PowWalletError::NoTip)?;
        Ok(TxWitnessInput {
            note: note.commitment,
            value: note.value,
            address: note.address,
            address_index: note.address_index,
            rho: note.rho,
            rcm: note.rcm,
            nullifier: note.nullifier,
            leaf_index,
            path,
            root,
        })
    }

    /// A strictly spendable, unreserved witness for immediate transaction
    /// construction.
    pub fn spendable_witness(&self, commitment: &Hash) -> Result<SpendWitness, PowWalletError> {
        match self.note_status(commitment) {
            Some(NoteStatus::Spendable) => self.witness_for_note(commitment),
            Some(NoteStatus::Reserved { .. }) => {
                Err(PowWalletError::NoteNotSpendable(*commitment))
            }
            Some(_) => Err(PowWalletError::NoteNotSpendable(*commitment)),
            None => Err(PowWalletError::NoteNotFound(*commitment)),
        }
    }

    // -- scanning / rollback ------------------------------------------------

    /// Scan a canonical block. If its parent is an earlier scanned height the
    /// wallet automatically rolls back to the common ancestor, removes orphan
    /// state, revalidates pending spends and (if required) asks `prover` for a
    /// replacement transaction before appending this block.
    pub fn scan_block(
        &mut self,
        block: &BlockBody,
        prover: &dyn TxProver,
    ) -> Result<ScanOutcome, PowWalletError> {
        let height = block.header.height;
        let block_id = block.header.block_id();
        if let Some(existing) = self.state.scanned.get(&height) {
            if existing.block_id == block_id {
                return Ok(ScanOutcome {
                    block_id,
                    height,
                    reorg: None,
                    events: Vec::new(),
                    already_known: true,
                });
            }
        }
        if block.header.g != self.state.chain_id {
            return Err(PowWalletError::InvalidBlock(
                "header chain id is not this wallet's chain".into(),
            ));
        }
        let mut events = Vec::new();
        let mut reorg = None;

        if height == 0 {
            if block.header.parent_block_id != [0u8; 64] {
                return Err(PowWalletError::InvalidBlock(
                    "genesis parent must be all zero".into(),
                ));
            }
            if self.state.tip_height().is_some() {
                return Err(PowWalletError::InvalidBlock(
                    "a different genesis block was already scanned".into(),
                ));
            }
        } else {
            let tip = self.state.tip_height().ok_or(PowWalletError::NoTip)?;
            let parent_height = height - 1;
            if parent_height > tip {
                return Err(PowWalletError::MissingAncestor {
                    have: Some(tip),
                    need: parent_height,
                });
            }
            let parent_matches = self
                .state
                .scanned
                .get(&parent_height)
                .map(|record| record.block_id == block.header.parent_block_id)
                .unwrap_or(false);
            let must_rollback = if parent_matches {
                parent_height < tip
            } else {
                // Walk the scanned canonical chain backwards to the common
                // ancestor named by this block's parent id.
                let common = (0..=parent_height)
                    .rev()
                    .find(|candidate| {
                        self.state
                            .scanned
                            .get(candidate)
                            .map(|record| record.block_id == block.header.parent_block_id)
                            .unwrap_or(false)
                    })
                    .ok_or(PowWalletError::UnknownParent(block.header.parent_block_id))?;
                if common != parent_height {
                    return Err(PowWalletError::UnknownParent(
                        block.header.parent_block_id,
                    ));
                }
                self.rollback_to_internal(common, &mut events)?;
                reorg = self.state.last_common_ancestor.map(|checkpoint| ReorgInfo {
                    from_height: events_reorg_from(&events),
                    from_block_id: events_reorg_from_id(&events),
                    common_ancestor_height: checkpoint.height,
                    common_ancestor_id: checkpoint.block_id,
                    disconnected_blocks: events_reorg_disconnected(&events),
                });
                // Rollback has already been recorded; revalidate below.
                true
            };
            if parent_matches && must_rollback {
                self.rollback_to_internal(parent_height, &mut events)?;
                reorg = Some(ReorgInfo {
                    from_height: events_reorg_from(&events),
                    from_block_id: events_reorg_from_id(&events),
                    common_ancestor_height: parent_height,
                    common_ancestor_id: block.header.parent_block_id,
                    disconnected_blocks: events_reorg_disconnected(&events),
                });
            }
            // A rollback (if any) was performed above. Revalidate pending
            // spends against the new tip before attaching this block.
            if reorg.is_some() {
                self.revalidate_pending(prover, &mut events);
            }
        }

        let prepared = self.prepare_block(block)?;
        self.apply_prepared(prepared, &mut events)?;
        self.revalidate_pending(prover, &mut events);
        self.persist()?;
        Ok(ScanOutcome {
            block_id,
            height,
            reorg,
            events,
            already_known: false,
        })
    }

    fn rollback_to_internal(
        &mut self,
        ancestor_height: u64,
        events: &mut Vec<WalletEvent>,
    ) -> Result<u64, PowWalletError> {
        let old_tip_height = self
            .state
            .tip_height()
            .ok_or(PowWalletError::NoTip)?;
        if ancestor_height > old_tip_height {
            return Err(PowWalletError::InvalidBlock(
                "rollback target is above the tip".into(),
            ));
        }
        let from = self
            .state
            .scanned
            .get(&old_tip_height)
            .ok_or_else(|| corrupt("tip record missing"))?
            .clone();
        let ancestor = self
            .state
            .scanned
            .get(&ancestor_height)
            .ok_or_else(|| corrupt("ancestor record missing"))?
            .clone();
        let disconnected = old_tip_height - ancestor_height;
        if ancestor_height < old_tip_height {
            for height in ((ancestor_height + 1)..=old_tip_height).rev() {
                let Some(record) = self.state.scanned.remove(&height) else {
                    return Err(corrupt("scanned height missing during rollback"));
                };
                for commitment in &record.nullifiers {
                    if self.state.nullifier_spends.remove(commitment) == Some(height) {
                        if let Some(note) = self
                            .state
                            .notes
                            .values()
                            .find(|note| note.nullifier == *commitment)
                        {
                            events.push(WalletEvent::NoteRestored {
                                commitment: note.commitment,
                                nullifier: note.nullifier,
                                orphaned_spend_height: height,
                            });
                        }
                    }
                }
                for commitment in &record.created_notes {
                    self.state.notes.remove(commitment);
                    events.push(WalletEvent::NoteOrphaned {
                        commitment: *commitment,
                        created_height: height,
                    });
                }
                for txid in &record.txids {
                    if let Some(outgoing) = self.state.outgoing.get_mut(txid) {
                        if let PendingStatus::Confirmed {
                            height: confirmed_height,
                            ..
                        } = outgoing.status
                        {
                            if confirmed_height > ancestor_height {
                                outgoing.status = PendingStatus::Pending;
                                events.push(WalletEvent::PendingRequeued {
                                    txid: *txid,
                                    orphaned_at_height: confirmed_height,
                                });
                            }
                        }
                    }
                    // The txid in the record identifies the transaction; a
                    // later reproof may have changed our map key, so scan for
                    // any confirmed above the ancestor below as well.
                }
            }
            self.state.commitment_log.truncate(ancestor.commitment_count as usize);
            self.tree = rebuild_tree(&self.state)?;
            for outgoing in self.state.outgoing.values_mut() {
                if let PendingStatus::Confirmed { height, .. } = outgoing.status {
                    if height > ancestor_height {
                        outgoing.status = PendingStatus::Pending;
                        events.push(WalletEvent::PendingRequeued {
                            txid: outgoing.txid,
                            orphaned_at_height: height,
                        });
                    }
                }
            }
            self.state.last_common_ancestor = Some(Checkpoint {
                height: ancestor_height,
                block_id: ancestor.block_id,
            });
            events.push(WalletEvent::Reorg {
                info: ReorgInfo {
                    from_height: old_tip_height,
                    from_block_id: from.block_id,
                    common_ancestor_height: ancestor_height,
                    common_ancestor_id: ancestor.block_id,
                    disconnected_blocks: disconnected,
                },
            });
        }
        Ok(disconnected)
    }

    fn anchor_valid_at_tip(&self, anchor_root: &Hash, anchor_height: u64) -> bool {
        let Some(tip) = self.state.tip_height() else {
            return false;
        };
        if anchor_height > tip {
            return false;
        }
        let lower = (tip + 1).saturating_sub(ANCHOR_WINDOW as u64);
        if anchor_height < lower {
            return false;
        }
        self.state
            .scanned
            .get(&anchor_height)
            .map(|record| record.commitment_root == *anchor_root)
            .unwrap_or(false)
    }

    fn revalidate_pending(&mut self, prover: &dyn TxProver, events: &mut Vec<WalletEvent>) {
        let Some(tip) = self.state.tip_height() else {
            return;
        };
        let keys: Vec<Hash> = self
            .state
            .outgoing
            .iter()
            .filter(|(_, outgoing)| outgoing.status.reserves())
            .map(|(txid, _)| *txid)
            .collect();
        for txid in keys {
            let Some(outgoing) = self.state.outgoing.get(&txid).cloned() else {
                continue;
            };
            if !outgoing.status.reserves() {
                continue;
            }
            // A canonically spent input always wins over a still-valid anchor.
            if let Some(input) = outgoing.inputs.iter().find(|input| {
                self.state.nullifier_spends.contains_key(&input.nullifier)
            }) {
                let spent_height = self
                    .state
                    .nullifier_spends
                    .get(&input.nullifier)
                    .copied()
                    .unwrap_or(tip);
                let reason = DropReasonKind::InputSpentCanonical {
                    nullifier: input.nullifier,
                    spent_height,
                };
                if let Some(entry) = self.state.outgoing.get_mut(&txid) {
                    entry.status = PendingStatus::Dropped {
                        at_height: tip,
                        reason,
                    };
                }
                events.push(WalletEvent::PendingDropped {
                    txid,
                    at_height: tip,
                    reason,
                });
                continue;
            }
            if let Some(note) = outgoing
                .inputs
                .iter()
                .find(|input| !self.state.notes.contains_key(&input.note))
            {
                let reason = DropReasonKind::InputNoteGone { note: note.note };
                if let Some(entry) = self.state.outgoing.get_mut(&txid) {
                    entry.status = PendingStatus::Dropped {
                        at_height: tip,
                        reason,
                    };
                }
                events.push(WalletEvent::PendingDropped {
                    txid,
                    at_height: tip,
                    reason,
                });
                continue;
            }
            if let Some(input) = outgoing
                .inputs
                .iter()
                .find(|input| self.find_leaf(&input.note).is_none())
            {
                let reason = DropReasonKind::InputNotActivated { note: input.note };
                if let Some(entry) = self.state.outgoing.get_mut(&txid) {
                    entry.status = PendingStatus::Dropped {
                        at_height: tip,
                        reason,
                    };
                }
                events.push(WalletEvent::PendingDropped {
                    txid,
                    at_height: tip,
                    reason,
                });
                continue;
            }
            let needs_reproof = match outgoing.status {
                PendingStatus::NeedsReproof { .. } => true,
                PendingStatus::Pending => {
                    !self.anchor_valid_at_tip(&outgoing.anchor_root, outgoing.anchor_height)
                }
                _ => false,
            };
            if !needs_reproof {
                continue;
            }
            match self.reprove_one(&outgoing, prover, tip) {
                Ok(new_outgoing) => {
                    self.state.outgoing.remove(&txid);
                    let new_txid = new_outgoing.txid;
                    events.push(WalletEvent::PendingReproved {
                        old_txid: txid,
                        new_txid,
                        anchor_root: new_outgoing.anchor_root,
                        anchor_height: new_outgoing.anchor_height,
                    });
                    self.state.outgoing.insert(new_txid, new_outgoing);
                }
                Err(error) => {
                    if let Some(entry) = self.state.outgoing.get_mut(&txid) {
                        entry.status = PendingStatus::NeedsReproof { at_height: tip };
                    }
                    events.push(WalletEvent::PendingNeedsReproof {
                        txid,
                        at_height: tip,
                        reason: error.to_string(),
                    });
                }
            }
        }
    }

    fn reprove_one(
        &self,
        outgoing: &PendingOutgoing,
        prover: &dyn TxProver,
        tip: u64,
    ) -> Result<PendingOutgoing, PowWalletError> {
        let mut inputs = Vec::with_capacity(2);
        for input in &outgoing.inputs {
            inputs.push(self.witness_for_note(&input.note)?);
        }
        let inputs: [TxWitnessInput; 2] = inputs
            .try_into()
            .map_err(|_| corrupt("pending transaction does not have two inputs"))?;
        let anchor_root = self.tree.root();
        let valid_until = if outgoing.valid_until <= tip {
            u64::MAX
        } else {
            outgoing.valid_until
        };
        let outputs: [TxOutputSpec; 2] = std::array::from_fn(|index| {
            let opening = outgoing.output_openings[index];
            TxOutputSpec {
                value: opening.value,
                address: opening.address,
                rho: opening.rho,
                rcm: opening.rcm,
                commitment: outgoing.tx.outputs[index].commitment,
                ciphertext: outgoing.tx.outputs[index].ciphertext.0,
            }
        });
        let request = TxProveRequest {
            g_pool0: self.state.g_pool0,
            kind: outgoing.kind,
            anchor_root,
            anchor_height: tip,
            valid_until,
            fee: outgoing.fee,
            inputs,
            outputs,
        };
        let tx = prover
            .prove(&request)
            .map_err(|error| PowWalletError::Prover(error.to_string()))?;
        validate_prover_transaction(&request, &tx)?;
        let txid = tx.txid();
        let anchor_changed = anchor_root != outgoing.anchor_root;
        if anchor_changed && txid == outgoing.txid {
            return Err(PowWalletError::InvalidProverTransaction(
                "replacement txid did not change".into(),
            ));
        }
        // A fresh witness/proof was still requested even when an orphaned
        // anchor height happens to carry the same root hash as the new tip
        // (no leaves changed on the branch). In that case the statement is
        // identical and a deterministic prover may legitimately return the
        // same bytes; the wallet did not reuse its stored proof. If the root
        // actually changed, identical proof bytes are forbidden.
        if anchor_changed && tx.proof == outgoing.tx.proof {
            return Err(PowWalletError::ReusedProof);
        }
        let mut lineage = outgoing.lineage.clone();
        lineage.push(outgoing.txid);
        Ok(PendingOutgoing {
            txid,
            kind: outgoing.kind,
            tx,
            anchor_root,
            anchor_height: tip,
            inputs: outgoing.inputs,
            output_openings: outgoing.output_openings,
            fee: outgoing.fee,
            valid_until,
            status: PendingStatus::Pending,
            created_at_height: outgoing.created_at_height,
            lineage,
            reproof_count: outgoing.reproof_count.saturating_add(1),
        })
    }

    fn prepare_block(&self, block: &BlockBody) -> Result<PreparedBlock, PowWalletError> {
        let header = &block.header;
        let height = header.height;
        let g_pool0 = self.state.g_pool0;
        let mut commitments: Vec<Hash> = Vec::new();
        let mut created_notes: Vec<WalletNote> = Vec::new();
        let mut created_note_ids: Vec<Hash> = Vec::new();
        let mut nullifiers: Vec<Hash> = Vec::new();
        let mut seen_nullifiers: HashSet<Hash> = HashSet::new();
        let mut txids: Vec<Hash> = Vec::new();
        let mut exits: Vec<ExitRecord> = Vec::new();
        let mut coinbase_outputs: Vec<CoinbasePublicOutput> = Vec::new();
        let mut activations: Vec<ActivationEvent> = Vec::new();
        let mut seen_created: HashSet<Hash> = HashSet::new();
        let (block_work_value, cumulative_work) = if height == 0 {
            ([0u8; 32], [0u8; 32])
        } else {
            let work = block_work(&header.target)
                .map_err(|error| PowWalletError::InvalidBlock(format!("block work: {error}")))?;
            let parent = self
                .state
                .scanned
                .get(&(height - 1))
                .ok_or_else(|| corrupt("parent record missing during prepare"))?;
            (work, add_work(&parent.cumulative_work, &work))
        };

        if height == 0 {
            if block.coinbase.is_some() || !block.transactions.is_empty() {
                return Err(PowWalletError::InvalidBlock(
                    "genesis must not contain a coinbase or transactions".into(),
                ));
            }
        } else {
            let coinbase = block.coinbase.as_ref().ok_or_else(|| {
                PowWalletError::InvalidBlock("non-genesis block has no coinbase".into())
            })?;
            let mut fees: u64 = 0;
            for entry in &block.transactions {
                fees = fees
                    .checked_add(entry.tx.fee)
                    .ok_or_else(|| PowWalletError::InvalidBlock("fee total overflow".into()))?;
            }
            validate_coinbase(coinbase, &g_pool0, height, fees).map_err(|error| {
                PowWalletError::InvalidBlock(format!("coinbase: {error}"))
            })?;
            let coinbase_id = coinbase.coinbase_id();
            for (index, output) in coinbase.outputs.iter().enumerate() {
                let index = index as u8;
                let address_index = self
                    .keys
                    .addresses
                    .iter()
                    .position(|address| address.address == output.address)
                    .map(|index| index as u32);
                coinbase_outputs.push(CoinbasePublicOutput {
                    value: output.value,
                    address: output.address,
                    rho: output.rho,
                    rcm: output.rcm,
                    commitment: output.commitment,
                    address_index,
                    ciphertext_hash: h_ct(&g_pool0, index, &output.ciphertext),
                });
                if let Some(address_index) = address_index {
                    let commitment = output.commitment;
                    if self.state.notes.contains_key(&commitment)
                        || !seen_created.insert(commitment)
                    {
                        return Err(PowWalletError::InvalidBlock(
                            "duplicate wallet note commitment in block".into(),
                        ));
                    }
                    let note = WalletNote {
                        commitment,
                        nullifier: nullifier(
                            &g_pool0,
                            &self.keys.addresses[address_index as usize].nk,
                            &commitment,
                        ),
                        value: output.value,
                        address: output.address,
                        address_index,
                        rho: output.rho,
                        rcm: output.rcm,
                        created_height: height,
                        output_index: index,
                        origin: NoteOrigin::Coinbase,
                        created_by_txid: coinbase_id,
                    };
                    created_note_ids.push(commitment);
                    created_notes.push(note);
                }
            }
        }

        if height > MATURITY_BLOCKS {
            let created_height = height - MATURITY_BLOCKS;
            let created = self.state.scanned.get(&created_height).ok_or_else(|| {
                corrupt("coinbase creation record missing at activation height")
            })?;
            if created.coinbase_outputs.len() != 2 {
                return Err(PowWalletError::InvalidBlock(
                    "coinbase creation does not have two public outputs".into(),
                ));
            }
            let activated: [Hash; 2] = [
                created.coinbase_outputs[0].commitment,
                created.coinbase_outputs[1].commitment,
            ];
            let start = self.state.commitment_log.len() as u64 + commitments.len() as u64;
            if start > u32::MAX as u64 {
                return Err(PowWalletError::InvalidBlock(
                    "commitment tree capacity exceeded".into(),
                ));
            }
            commitments.push(activated[0]);
            commitments.push(activated[1]);
            activations.push(ActivationEvent {
                created_height,
                at_height: height,
                commitments: activated,
                leaf_indices: [start, start + 1],
            });
        }

        for entry in &block.transactions {
            let tx = &entry.tx;
            if tx.version != 0 {
                return Err(PowWalletError::InvalidBlock(
                    "unsupported transaction version".into(),
                ));
            }
            if tx.chain_id != g_pool0 {
                return Err(PowWalletError::InvalidBlock(
                    "transaction chain id is not g_pool0".into(),
                ));
            }
            if tx.valid_until < height {
                return Err(PowWalletError::InvalidBlock(
                    "transaction expired for this block".into(),
                ));
            }
            tx.validate_shape().map_err(|error| {
                PowWalletError::InvalidBlock(format!("transaction shape: {error}"))
            })?;
            if !self.anchor_allowed_for_block(height, &tx.anchor_root) {
                return Err(PowWalletError::InvalidBlock(
                    "transaction anchor is not a post-block root of the parent window".into(),
                ));
            }
            let txid = tx.txid();
            txids.push(txid);
            for nf in &tx.nullifiers {
                if self.state.nullifier_spends.contains_key(nf) || !seen_nullifiers.insert(*nf) {
                    return Err(PowWalletError::InvalidBlock(
                        "duplicate nullifier in block".into(),
                    ));
                }
                nullifiers.push(*nf);
            }
            match entry.kind {
                TxKind::Normal => {
                    if entry.exit_openings.is_some() {
                        return Err(PowWalletError::InvalidBlock(
                            "Normal transaction carries exit openings".into(),
                        ));
                    }
                    for output in &tx.outputs {
                        validate_normal_ciphertext(&output.ciphertext.0).map_err(|error| {
                            PowWalletError::InvalidBlock(format!("Normal ciphertext: {error}"))
                        })?;
                    }
                    for (index, output) in tx.outputs.iter().enumerate() {
                        let index = index as u8;
                        commitments.push(output.commitment);
                        if let Ok(scanned) =
                            self.keys
                                .scan(index, &output.commitment, &output.ciphertext.0)
                        {
                            let commitment = output.commitment;
                            if self.state.notes.contains_key(&commitment)
                                || !seen_created.insert(commitment)
                            {
                                return Err(PowWalletError::InvalidBlock(
                                    "duplicate wallet note commitment in block".into(),
                                ));
                            }
                            let note = WalletNote {
                                commitment,
                                nullifier: scanned.nullifier,
                                value: scanned.note.value,
                                address: scanned.note.address,
                                address_index: scanned.address_index,
                                rho: scanned.note.rho,
                                rcm: scanned.note.rcm,
                                created_height: height,
                                output_index: index,
                                origin: NoteOrigin::Normal,
                                created_by_txid: txid,
                            };
                            created_note_ids.push(commitment);
                            created_notes.push(note);
                        }
                    }
                }
                TxKind::TurnstileExit => {
                    let openings = entry.exit_openings.as_ref().ok_or_else(|| {
                        PowWalletError::InvalidBlock(
                            "TurnstileExit is missing public exit openings".into(),
                        )
                    })?;
                    let exit_value = validate_turnstile_exit(
                        &g_pool0,
                        &[tx.outputs[0].commitment, tx.outputs[1].commitment],
                        openings,
                        &tx.outputs[0].ciphertext.0,
                        &tx.outputs[1].ciphertext.0,
                    )
                    .map_err(|error| {
                        PowWalletError::InvalidBlock(format!("TurnstileExit: {error}"))
                    })?;
                    exits.push(ExitRecord {
                        txid,
                        height,
                        exit_value,
                        openings_digest: exit_openings_digest(openings),
                        nullifiers: tx.nullifiers,
                        commitments: [tx.outputs[0].commitment, tx.outputs[1].commitment],
                        openings: openings.clone(),
                    });
                }
            }
        }

        Ok(PreparedBlock {
            height,
            block_id: header.block_id(),
            parent_id: header.parent_block_id,
            block_work: block_work_value,
            cumulative_work,
            commitments,
            created_notes,
            created_note_ids,
            coinbase_outputs,
            activations,
            nullifiers,
            txids,
            exits,
        })
    }

    fn anchor_allowed_for_block(&self, height: u64, anchor: &Hash) -> bool {
        let lower = height.saturating_sub(ANCHOR_WINDOW as u64);
        (lower..height).any(|candidate| {
            self.state
                .scanned
                .get(&candidate)
                .map(|record| record.commitment_root == *anchor)
                .unwrap_or(false)
        })
    }

    fn apply_prepared(
        &mut self,
        prepared: PreparedBlock,
        events: &mut Vec<WalletEvent>,
    ) -> Result<(), PowWalletError> {
        let height = prepared.height;
        let block_id = prepared.block_id;
        for leaf in &prepared.commitments {
            self.tree
                .append(leaf)
                .map_err(|_| PowWalletError::InvalidBlock("commitment tree full".into()))?;
            self.state.commitment_log.push(*leaf);
        }
        for note in &prepared.created_notes {
            let commitment = note.commitment;
            if self.state.notes.insert(commitment, note.clone()).is_some() {
                return Err(corrupt("duplicate wallet note during append"));
            }
            events.push(WalletEvent::NoteCreated {
                commitment,
                origin: note.origin,
                height,
                value: note.value,
            });
        }
        for activation in &prepared.activations {
            events.push(WalletEvent::NoteActivated {
                created_height: activation.created_height,
                at_height: height,
                commitments: activation.commitments,
            });
        }
        for nullifier in &prepared.nullifiers {
            self.state.nullifier_spends.insert(*nullifier, height);
            events.push(WalletEvent::NullifierSpent {
                nullifier: *nullifier,
                height,
            });
            if let Some(note) = self
                .state
                .notes
                .values()
                .find(|note| note.nullifier == *nullifier)
            {
                events.push(WalletEvent::NoteSpent {
                    commitment: note.commitment,
                    nullifier: *nullifier,
                    height,
                });
            }
        }
        for exit in &prepared.exits {
            events.push(WalletEvent::ExitClaimed {
                txid: exit.txid,
                height,
                exit_value: exit.exit_value,
            });
        }
        let record = ScannedHeight {
            height,
            block_id,
            parent_id: prepared.parent_id,
            block_work: prepared.block_work,
            cumulative_work: prepared.cumulative_work,
            commitment_count: self.state.commitment_log.len() as u64,
            commitment_root: self.tree.root(),
            commitments: prepared.commitments,
            created_notes: prepared.created_note_ids,
            coinbase_outputs: prepared.coinbase_outputs,
            activations: prepared.activations,
            nullifiers: prepared.nullifiers,
            txids: prepared.txids,
            exits: prepared.exits,
        };
        self.state.scanned.insert(height, record);
        if height == 0 && self.state.last_common_ancestor.is_none() {
            self.state.last_common_ancestor = Some(Checkpoint { height: 0, block_id });
        }

        // Confirmations and conflicts caused by this block.
        let included: HashSet<Hash> = self
            .state
            .scanned
            .get(&height)
            .map(|record| record.txids.iter().copied().collect())
            .unwrap_or_default();
        let keys: Vec<Hash> = self
            .state
            .outgoing
            .iter()
            .filter(|(_, outgoing)| outgoing.status.reserves())
            .map(|(txid, _)| *txid)
            .collect();
        for txid in keys {
            let Some(outgoing) = self.state.outgoing.get(&txid).cloned() else {
                continue;
            };
            if included.contains(&txid) {
                if let Some(entry) = self.state.outgoing.get_mut(&txid) {
                    entry.status = PendingStatus::Confirmed { height, block_id };
                }
                events.push(WalletEvent::PendingConfirmed { txid, height });
            } else if let Some(input) = outgoing
                .inputs
                .iter()
                .find(|input| self.state.nullifier_spends.contains_key(&input.nullifier))
            {
                let spent_height = self
                    .state
                    .nullifier_spends
                    .get(&input.nullifier)
                    .copied()
                    .unwrap_or(height);
                let reason = DropReasonKind::InputSpentCanonical {
                    nullifier: input.nullifier,
                    spent_height,
                };
                if let Some(entry) = self.state.outgoing.get_mut(&txid) {
                    entry.status = PendingStatus::Dropped {
                        at_height: height,
                        reason,
                    };
                }
                events.push(WalletEvent::PendingDropped {
                    txid,
                    at_height: height,
                    reason,
                });
            }
        }
        events.push(WalletEvent::BlockConnected { height, block_id });
        Ok(())
    }

    // -- outgoing transaction construction ----------------------------------

    fn input_for_spend(&self, commitment: &Hash) -> Result<(ReservedInput, SpendWitness), PowWalletError> {
        let note = self
            .state
            .notes
            .get(commitment)
            .ok_or(PowWalletError::NoteNotFound(*commitment))?;
        match self.note_status(commitment) {
            Some(NoteStatus::Spendable) => {}
            Some(NoteStatus::Reserved { .. }) => {
                return Err(PowWalletError::NoteNotSpendable(*commitment))
            }
            Some(_) => return Err(PowWalletError::NoteNotSpendable(*commitment)),
            None => return Err(PowWalletError::NoteNotFound(*commitment)),
        }
        let witness = self.witness_for_note(commitment)?;
        Ok((
            ReservedInput {
                note: note.commitment,
                nullifier: note.nullifier,
                value: note.value,
            },
            witness,
        ))
    }

    fn prepare_inputs(
        &self,
        inputs: [Hash; 2],
    ) -> Result<([ReservedInput; 2], [TxWitnessInput; 2]), PowWalletError> {
        if inputs[0] == inputs[1] {
            return Err(PowWalletError::DuplicateInput);
        }
        let first = self.input_for_spend(&inputs[0])?;
        let second = self.input_for_spend(&inputs[1])?;
        if first.0.nullifier == second.0.nullifier {
            return Err(PowWalletError::DuplicateInput);
        }
        Ok(([first.0, second.0], [first.1, second.1]))
    }

    /// Build, prove and reserve a Normal 2-in/2-out transaction. Both input
    /// notes must be strictly spendable and unreserved; value is conserved
    /// exactly (`sum(inputs) == sum(outputs) + fee`). Returns the pending
    /// record keyed by its proof-independent txid.
    pub fn create_normal_spend(
        &mut self,
        prover: &dyn TxProver,
        inputs: [Hash; 2],
        outputs: [NormalOutput; 2],
        fee: u64,
        valid_until: u64,
    ) -> Result<PendingOutgoing, PowWalletError> {
        let tip = self.state.tip_height().ok_or(PowWalletError::NoTip)?;
        let ([reserved, reserved2], witnesses) = self.prepare_inputs(inputs)?;
        let input_total = reserved
            .value
            .checked_add(reserved2.value)
            .ok_or_else(|| PowWalletError::InvalidSpend("input value overflow".into()))?;
        let output_total = outputs[0]
            .value
            .checked_add(outputs[1].value)
            .ok_or_else(|| PowWalletError::InvalidSpend("output value overflow".into()))?;
        let needed = output_total
            .checked_add(fee)
            .ok_or_else(|| PowWalletError::InvalidSpend("output plus fee overflow".into()))?;
        if input_total != needed {
            return Err(PowWalletError::InvalidSpend(format!(
                "inputs {input_total} do not equal outputs+fee {needed}"
            )));
        }
        let g_pool0 = self.state.g_pool0;
        let mut output_specs: Vec<TxOutputSpec> = Vec::with_capacity(2);
        let mut output_openings: Vec<NoteOpening> = Vec::with_capacity(2);
        for (index, output) in outputs.iter().enumerate() {
            let rho = os_random::<32>()?;
            let rcm = os_random::<32>()?;
            let encrypted = encrypt_note(
                &g_pool0,
                index as u8,
                &output.recipient,
                output.value,
                rho,
                rcm,
            )?;
            validate_normal_ciphertext(&encrypted.ciphertext.0).map_err(|error| {
                PowWalletError::InvalidSpend(format!("Normal ciphertext: {error}"))
            })?;
            let opening = NoteOpening {
                value: output.value,
                address: output.recipient.address,
                rho,
                rcm,
            };
            output_openings.push(opening);
            output_specs.push(TxOutputSpec {
                value: output.value,
                address: output.recipient.address,
                rho,
                rcm,
                commitment: encrypted.commitment,
                ciphertext: encrypted.ciphertext.0,
            });
        }
        let output_specs: [TxOutputSpec; 2] = output_specs
            .try_into()
            .map_err(|_| corrupt("normal output count"))?;
        let output_openings: [NoteOpening; 2] = output_openings
            .try_into()
            .map_err(|_| corrupt("normal opening count"))?;
        let anchor_root = self.tree.root();
        let request = TxProveRequest {
            g_pool0,
            kind: TxKind::Normal,
            anchor_root,
            anchor_height: tip,
            valid_until,
            fee,
            inputs: witnesses,
            outputs: output_specs,
        };
        let tx = prover
            .prove(&request)
            .map_err(|error| PowWalletError::Prover(error.to_string()))?;
        validate_prover_transaction(&request, &tx)?;
        let txid = tx.txid();
        if self.state.outgoing.contains_key(&txid) {
            return Err(PowWalletError::InvalidSpend(
                "a pending transaction with this txid already exists".into(),
            ));
        }
        let pending = PendingOutgoing {
            txid,
            kind: TxKind::Normal,
            tx,
            anchor_root,
            anchor_height: tip,
            inputs: [reserved, reserved2],
            output_openings,
            fee,
            valid_until,
            status: PendingStatus::Pending,
            created_at_height: tip,
            lineage: Vec::new(),
            reproof_count: 0,
        };
        self.state.outgoing.insert(txid, pending.clone());
        self.persist()?;
        Ok(pending)
    }

    /// Build, prove and reserve a TurnstileExit. Outputs are the two public
    /// `ExitOpening`s; `outputs[0].ct` is the exact gram-pow magic/digest
    /// pattern and `outputs[1].ct` is all zero. No exit output is added to the
    /// wallet commitment log or counted as wallet balance.
    pub fn create_turnstile_exit(
        &mut self,
        prover: &dyn TxProver,
        inputs: [Hash; 2],
        openings: [ExitOpening; 2],
        fee: u64,
        valid_until: u64,
    ) -> Result<PendingOutgoing, PowWalletError> {
        let tip = self.state.tip_height().ok_or(PowWalletError::NoTip)?;
        let g_pool0 = self.state.g_pool0;
        let ([reserved, reserved2], witnesses) = self.prepare_inputs(inputs)?;
        let input_total = reserved
            .value
            .checked_add(reserved2.value)
            .ok_or_else(|| PowWalletError::InvalidSpend("input value overflow".into()))?;
        let exit_total = openings[0]
            .value
            .checked_add(openings[1].value)
            .ok_or_else(|| PowWalletError::InvalidSpend("exit value overflow".into()))?;
        let needed = exit_total
            .checked_add(fee)
            .ok_or_else(|| PowWalletError::InvalidSpend("exit plus fee overflow".into()))?;
        if input_total != needed {
            return Err(PowWalletError::InvalidSpend(format!(
                "inputs {input_total} do not equal exit+fee {needed}"
            )));
        }
        let mut commitments = [ [0u8; 64]; 2 ];
        let mut output_openings: Vec<NoteOpening> = Vec::with_capacity(2);
        for (index, opening) in openings.iter().enumerate() {
            commitments[index] = note_commitment(
                &g_pool0,
                0,
                0,
                opening.value,
                &opening.address,
                &opening.rho,
                &opening.rcm,
            );
            output_openings.push(NoteOpening::from_exit(opening));
        }
        let output_openings: [NoteOpening; 2] = output_openings
            .try_into()
            .map_err(|_| corrupt("exit opening count"))?;
        let ciphertext0 = turnstile_exit_ciphertext(&openings);
        let ciphertext1 = [0u8; CIPHERTEXT_LEN];
        validate_turnstile_exit(
            &g_pool0,
            &commitments,
            &openings,
            &ciphertext0,
            &ciphertext1,
        )
        .map_err(|error| PowWalletError::InvalidSpend(format!("TurnstileExit: {error}")))?;
        if ciphertext0[..16] != EXIT_CT_MAGIC || ciphertext1.iter().any(|byte| *byte != 0) {
            return Err(PowWalletError::InvalidSpend(
                "TurnstileExit ciphertext pattern mismatch".into(),
            ));
        }
        let output_specs: [TxOutputSpec; 2] = std::array::from_fn(|index| TxOutputSpec {
            value: openings[index].value,
            address: openings[index].address,
            rho: openings[index].rho,
            rcm: openings[index].rcm,
            commitment: commitments[index],
            ciphertext: if index == 0 {
                ciphertext0
            } else {
                ciphertext1
            },
        });
        let anchor_root = self.tree.root();
        let request = TxProveRequest {
            g_pool0,
            kind: TxKind::TurnstileExit,
            anchor_root,
            anchor_height: tip,
            valid_until,
            fee,
            inputs: witnesses,
            outputs: output_specs,
        };
        let tx = prover
            .prove(&request)
            .map_err(|error| PowWalletError::Prover(error.to_string()))?;
        validate_prover_transaction(&request, &tx)?;
        let txid = tx.txid();
        if self.state.outgoing.contains_key(&txid) {
            return Err(PowWalletError::InvalidSpend(
                "a pending transaction with this txid already exists".into(),
            ));
        }
        let pending = PendingOutgoing {
            txid,
            kind: TxKind::TurnstileExit,
            tx,
            anchor_root,
            anchor_height: tip,
            inputs: [reserved, reserved2],
            output_openings,
            fee,
            valid_until,
            status: PendingStatus::Pending,
            created_at_height: tip,
            lineage: Vec::new(),
            reproof_count: 0,
        };
        self.state.outgoing.insert(txid, pending.clone());
        self.persist()?;
        Ok(pending)
    }

    /// Cancel a still-unconfirmed pending spend, release its reservations and
    /// keep an explicit terminal status/event.
    pub fn cancel_pending(&mut self, txid: &Hash) -> Result<WalletEvent, PowWalletError> {
        let tip = self.state.tip_height().ok_or(PowWalletError::NoTip)?;
        let outgoing = self
            .state
            .outgoing
            .get_mut(txid)
            .ok_or(PowWalletError::PendingNotFound(*txid))?;
        if !outgoing.status.reserves() {
            return Err(PowWalletError::InvalidSpend(
                "only pending transactions can be cancelled".into(),
            ));
        }
        outgoing.status = PendingStatus::Dropped {
            at_height: tip,
            reason: DropReasonKind::CancelledByWallet,
        };
        let event = WalletEvent::PendingCancelled {
            txid: *txid,
            at_height: tip,
        };
        self.persist()?;
        Ok(event)
    }

    /// Attempt to replace a `NeedsReproof` pending transaction immediately.
    pub fn reprove_pending(
        &mut self,
        txid: &Hash,
        prover: &dyn TxProver,
    ) -> Result<Vec<WalletEvent>, PowWalletError> {
        let tip = self.state.tip_height().ok_or(PowWalletError::NoTip)?;
        let outgoing = self
            .state
            .outgoing
            .get(txid)
            .cloned()
            .ok_or(PowWalletError::PendingNotFound(*txid))?;
        if !outgoing.status.reserves() {
            return Err(PowWalletError::InvalidSpend(
                "only pending transactions can be reproved".into(),
            ));
        }
        let mut events = Vec::new();
        for input in &outgoing.inputs {
            if let Some(spent_height) = self.state.nullifier_spends.get(&input.nullifier) {
                let reason = DropReasonKind::InputSpentCanonical {
                    nullifier: input.nullifier,
                    spent_height: *spent_height,
                };
                if let Some(entry) = self.state.outgoing.get_mut(txid) {
                    entry.status = PendingStatus::Dropped {
                        at_height: tip,
                        reason,
                    };
                }
                events.push(WalletEvent::PendingDropped {
                    txid: *txid,
                    at_height: tip,
                    reason,
                });
                self.persist()?;
                return Ok(events);
            }
            if !self.state.notes.contains_key(&input.note) {
                let reason = DropReasonKind::InputNoteGone { note: input.note };
                if let Some(entry) = self.state.outgoing.get_mut(txid) {
                    entry.status = PendingStatus::Dropped {
                        at_height: tip,
                        reason,
                    };
                }
                events.push(WalletEvent::PendingDropped {
                    txid: *txid,
                    at_height: tip,
                    reason,
                });
                self.persist()?;
                return Ok(events);
            }
        }
        let replacement = self.reprove_one(&outgoing, prover, tip)?;
        self.state.outgoing.remove(txid);
        let new_txid = replacement.txid;
        events.push(WalletEvent::PendingReproved {
            old_txid: *txid,
            new_txid,
            anchor_root: replacement.anchor_root,
            anchor_height: replacement.anchor_height,
        });
        self.state.outgoing.insert(new_txid, replacement);
        self.persist()?;
        Ok(events)
    }
}

fn validate_threshold(value: u64) -> Result<(), PowWalletError> {
    if value == 0 {
        Err(PowWalletError::InvalidConfiguration(
            "normal confirmation threshold must be at least one".into(),
        ))
    } else {
        Ok(())
    }
}

fn persist<E: fmt::Display>(error: E) -> PowWalletError {
    PowWalletError::Persistence(error.to_string())
}

fn read_db_snapshot(db: &Database) -> Result<Option<Vec<u8>>, PowWalletError> {
    let read = db.begin_read().map_err(persist)?;
    match read.open_table(WALLET_STATE_TABLE) {
        Ok(table) => {
            let value = table
                .get(WALLET_STATE_KEY)
                .map_err(persist)?
                .map(|guard| guard.value().to_vec());
            Ok(value)
        }
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
        Err(error) => Err(persist(error)),
    }
}

fn rebuild_tree(state: &WalletState) -> Result<NoteTree, PowWalletError> {
    let mut tree = NoteTree::new(state.g_pool0);
    for commitment in &state.commitment_log {
        tree.append(commitment)
            .map_err(|_| corrupt("commitment log exceeds the depth-32 tree capacity"))?;
    }
    if let Some(tip) = state.tip_height() {
        let record = state
            .scanned
            .get(&tip)
            .ok_or_else(|| corrupt("tip record missing"))?;
        if record.commitment_count != state.commitment_log.len() as u64
            || record.commitment_root != tree.root()
        {
            return Err(corrupt(
                "commitment log does not match the scanned tip root/count",
            ));
        }
        for (index, (height, record)) in state.scanned.iter().enumerate() {
            if *height != index as u64 {
                return Err(corrupt("scanned heights are not a contiguous genesis-based prefix"));
            }
            if *height > 0 {
                let parent = state
                    .scanned
                    .get(&(*height - 1))
                    .ok_or_else(|| corrupt("scanned parent link missing"))?;
                if parent.block_id != record.parent_id {
                    return Err(corrupt("scanned parent link mismatch"));
                }
            }
        }
    }
    Ok(tree)
}

fn validate_prover_transaction(
    request: &TxProveRequest,
    tx: &Transaction,
) -> Result<(), PowWalletError> {
    let rejects = |message: &str| PowWalletError::InvalidProverTransaction(message.into());
    if tx.version != 0 {
        return Err(rejects("unsupported version"));
    }
    if tx.chain_id != request.g_pool0 {
        return Err(rejects("chain id is not g_pool0"));
    }
    if tx.anchor_root != request.anchor_root {
        return Err(rejects("anchor root differs from the fresh witness root"));
    }
    if tx.valid_until != request.valid_until || tx.fee != request.fee {
        return Err(rejects("fee or valid_until differs from the request"));
    }
    if tx.nullifiers[0] != request.inputs[0].nullifier
        || tx.nullifiers[1] != request.inputs[1].nullifier
    {
        return Err(rejects("nullifiers differ from the input witnesses"));
    }
    for index in 0..2 {
        if tx.outputs[index].commitment != request.outputs[index].commitment
            || tx.outputs[index].ciphertext.0 != request.outputs[index].ciphertext
        {
            return Err(rejects("outputs differ from the request"));
        }
    }
    tx.validate_shape()
        .map_err(|error| PowWalletError::InvalidProverTransaction(error.to_string()))?;
    match request.kind {
        TxKind::Normal => {
            if tx.outputs[0].ciphertext.0[..16] == EXIT_CT_MAGIC
                || tx.outputs[1].ciphertext.0[..16] == EXIT_CT_MAGIC
            {
                return Err(rejects("Normal ciphertext has the exit magic"));
            }
        }
        TxKind::TurnstileExit => {
            let openings: [ExitOpening; 2] =
                std::array::from_fn(|index| request.outputs[index].opening().to_exit());
            validate_turnstile_exit(
                &request.g_pool0,
                &[
                    tx.outputs[0].commitment,
                    tx.outputs[1].commitment,
                ],
                &openings,
                &tx.outputs[0].ciphertext.0,
                &tx.outputs[1].ciphertext.0,
            )
            .map_err(|error| PowWalletError::InvalidProverTransaction(error.to_string()))?;
        }
    }
    Ok(())
}

impl TxOutputSpec {
    fn opening(&self) -> NoteOpening {
        NoteOpening {
            value: self.value,
            address: self.address,
            rho: self.rho,
            rcm: self.rcm,
        }
    }
}

struct PreparedBlock {
    height: u64,
    block_id: Hash,
    parent_id: Hash,
    block_work: [u8; 32],
    cumulative_work: [u8; 32],
    commitments: Vec<Hash>,
    created_notes: Vec<WalletNote>,
    created_note_ids: Vec<Hash>,
    coinbase_outputs: Vec<CoinbasePublicOutput>,
    activations: Vec<ActivationEvent>,
    nullifiers: Vec<Hash>,
    txids: Vec<Hash>,
    exits: Vec<ExitRecord>,
}

// The small helper functions below extract reorg data from events emitted by
// `rollback_to_internal`. Keeping it in one place avoids storing a second copy
// of the reorg summary in the durable state.
fn events_reorg_from(events: &[WalletEvent]) -> u64 {
    events
        .iter()
        .rev()
        .find_map(|event| match event {
            WalletEvent::Reorg { info } => Some(info.from_height),
            _ => None,
        })
        .unwrap_or(0)
}

fn events_reorg_from_id(events: &[WalletEvent]) -> Hash {
    events
        .iter()
        .rev()
        .find_map(|event| match event {
            WalletEvent::Reorg { info } => Some(info.from_block_id),
            _ => None,
        })
        .unwrap_or([0u8; 64])
}

fn events_reorg_disconnected(events: &[WalletEvent]) -> u64 {
    events
        .iter()
        .rev()
        .find_map(|event| match event {
            WalletEvent::Reorg { info } => Some(info.disconnected_blocks),
            _ => None,
        })
        .unwrap_or(0)
}

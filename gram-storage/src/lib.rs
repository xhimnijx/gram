#![forbid(unsafe_code)]
//! Phase V1-2 durable `pool_v1` state.
//!
//! `gram-storage` is the sole authority for durable chain state.  It stores
//! versioned canonical binary rows in pure-Rust `redb` and makes every block
//! application (header, body, work, all tree/ledger writes, counters and the
//! undo record) one `Durability::Immediate` write transaction.
//!
//! Consensus checks implemented here follow `docs/GRAM_POW_STAGE0_SPEC.md`
//! sections 4-5: exact coinbase accounting, 100-block coinbase maturity, the
//! Normal/TurnstileExit effect split, compressed-radix nullifier SMT,
//! incremental commitments, anchor ring, immutable exit ledger, supply
//! conservation and resumable journaled reorgs.  Production block connection
//! verifies every regular proof directly with the frozen
//! `gram_circuit_v1::verify_spend_v1` through `RealProofV1Verifier`; the
//! test-only relaxed-PoW mode is compiled only under the default-off
//! `test-utils` feature.
//!
//! See `README.md` for the precise A2 root encodings and honest limitations.

pub mod schema;
mod trees;
mod types;

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::Path;

use gram_circuit_v1::types::StatementV1;
use gram_circuit_v1::{verify_spend_v1, ProofV1, MAX_PROOF_V1_BYTES};
use gram_pow::{
    add_work, asert_target_from_anchor, block_work, hash_pool_v1, subsidy_atoms, target_is_valid,
    validate_mtp, CoinbaseV1, DigestV1, Header, HEADER_VERSION, MAX_BLOCK_BYTES,
    MAX_REGULAR_TXS, MAX_TARGET, ASERT_ERA2_ANCHOR_HEIGHT,
    ASERT_HALFLIFE_ERA2_SECS,
};
use gram_types::Hash;
use redb::{Database, Durability, ReadTransaction, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition, WriteTransaction};
use sha2::{Digest, Sha512};
/// Per-header ASERT metadata (V1-6 additive table):
/// block1_timestamp u64 LE || has_era2 u8 || era2_parent_timestamp u64 LE || era2_target[32].
const TABLE_HEADER_ASERT: TableDefinition<&'static [u8], &'static [u8]> =
    TableDefinition::new("gram/v2/header_asert");
type AsertMeta = (u64, Option<(u64, U256Bytes)>);

fn encode_asert_meta(meta: AsertMeta) -> [u8; 49] {
    let mut out = [0u8; 49];
    out[..8].copy_from_slice(&meta.0.to_le_bytes());
    if let Some((parent_time, target)) = meta.1 {
        out[8] = 1;
        out[9..17].copy_from_slice(&parent_time.to_le_bytes());
        out[17..49].copy_from_slice(&target);
    }
    out
}
fn decode_asert_meta(bytes: &[u8]) -> Result<AsertMeta, StorageError> {
    if bytes.len() != 49 { return Err(StorageError::CorruptState("ASERT metadata is not 49 bytes".into())); }
    let block1 = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    match bytes[8] {
        0 => Ok((block1, None)),
        1 => {
            let t = u64::from_le_bytes(bytes[9..17].try_into().unwrap());
            let mut target = [0u8; 32]; target.copy_from_slice(&bytes[17..49]);
            Ok((block1, Some((t, target))))
        }
        _ => Err(StorageError::CorruptState("invalid ASERT metadata tag".into())),
    }
}
fn read_asert_meta<R: KvRead + ?Sized>(r: &R, block_id: &Hash) -> Result<Option<AsertMeta>, StorageError> {
    r.get_row(TABLE_HEADER_ASERT, block_id)?.map(|b| decode_asert_meta(&b)).transpose()
}
fn derive_legacy_asert_meta<R: KvRead + ?Sized>(r: &R, block_id: &Hash) -> Result<Option<AsertMeta>, StorageError> {
    let Some(header) = read_header(r, block_id)? else { return Ok(None); };
    if header.height == 0 { return Ok(Some((0, None))); }
    if header.height == 1 { return Ok(Some((header.timestamp, None))); }
    let Some(block1) = candidate_ancestor_header(r, block_id, 1)? else { return Ok(None); };
    if header.height < ASERT_ERA2_ANCHOR_HEIGHT { return Ok(Some((block1.timestamp, None))); }
    let Some(anchor) = candidate_ancestor_header(r, block_id, ASERT_ERA2_ANCHOR_HEIGHT)? else { return Ok(None); };
    // The anchor parent is already directly reachable from the anchor header:
    // read it by ID instead of walking the whole parent chain a second time.
    let Some(anchor_parent) = read_header(r, &anchor.parent_block_id)? else { return Ok(None); };
    Ok(Some((block1.timestamp, Some((anchor_parent.timestamp, anchor.target)))))
}
fn effective_asert_meta<R: KvRead + ?Sized>(r: &R, block_id: &Hash) -> Result<Option<AsertMeta>, StorageError> {
    match read_asert_meta(r, block_id)? { Some(meta) => Ok(Some(meta)), None => derive_legacy_asert_meta(r, block_id) }
}
fn child_asert_meta<R: KvRead + ?Sized>(r: &R, parent_id: &Hash, parent_header: &Header, child: &Header) -> Result<AsertMeta, StorageError> {
    if child.height == 0 { return Ok((0, None)); }
    if child.height == 1 { return Ok((child.timestamp, None)); }
    let parent = effective_asert_meta(r, parent_id)?.ok_or_else(|| StorageError::CorruptState("parent ASERT metadata missing".into()))?;
    let era = if child.height == ASERT_ERA2_ANCHOR_HEIGHT { Some((parent_header.timestamp, child.target)) } else { parent.1 };
    Ok((parent.0, era))
}
fn write_asert_meta(txn: &WriteTransaction, id: &Hash, meta: AsertMeta) -> Result<(), StorageError> {
    tx_put(txn, TABLE_HEADER_ASERT, id, &encode_asert_meta(meta))
}


use crate::schema::*;
use crate::trees::{
    commitment_node_key, compute_state_root, exit_zero_roots, field_to_digest, index_key,
    parse_u32, CommitmentTree, ExitTree, NfTrie, RootRef, ANCHOR_RING_SLOTS, IMMATURE_BUCKETS,
};
pub use crate::trees::{
    anchor_leaf_hash, anchor_ring_root, commitment_empty_roots, empty_state_root,
    immature_bucket_root, immature_queue_root, nf_empty_root, nf_leaf_hash, nf_node_hash,
};
pub use crate::types::{
    coinbase_output_commitment_v1, AnchorSlotBefore, BeforeImage, BlockBody, BlockTransaction,
    ExitClaim, ImmatureBucketBefore, RawBefore, ReorgJournal, ReorgPhase, StateInfo,
    SupplyCounters, Tip, TxKind, UndoBlock, U256Bytes,
};
use crate::types::STORAGE_FORMAT_VERSION;

const GENESIS_TIME: u64 = gram_pow::GENESIS_TIME;
const MATURITY: u64 = gram_pow::MATURITY_BLOCKS;
const ANCHOR_WINDOW: u64 = gram_pow::ANCHOR_WINDOW as u64;
const JOURNAL_KEY: &[u8] = b"current";
const FRONTIER_KEY: &[u8] = b"frontier";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageError {
    Database(String),
    Codec(String),
    InvalidInput(String),
    SchemaMismatch(String),
    NotInitialized,
    AlreadyInitialized,
    InvalidGenesis(String),
    InvalidBlock(String),
    DuplicateNullifier,
    DuplicateCommitment,
    ProofRejected(String),
    CorruptState(String),
    CorruptUndo(String),
    CorruptJournal(String),
    RecoveryRequired,
    NoReorgJournal,
    ReorgInProgress,
    CannotRollback,
    MissingBlock(Hash),
    SupplyInvariant(String),
    Failpoint(&'static str),
    /// Requested data was removed by the configured pruning mode.
    Pruned,
    /// The requested rollback/reorg crosses the persisted pruning floor.
    PrunedHistory,
    /// A database opened with a different persisted `PruneMode`.
    PruneModeMismatch,
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(message) => write!(f, "redb database error: {message}"),
            Self::Codec(message) => write!(f, "codec error: {message}"),
            Self::InvalidInput(message) => write!(f, "invalid input: {message}"),
            Self::SchemaMismatch(message) => write!(f, "schema mismatch: {message}"),
            Self::NotInitialized => write!(f, "storage has no genesis yet"),
            Self::AlreadyInitialized => write!(f, "storage already has a genesis"),
            Self::InvalidGenesis(message) => write!(f, "invalid genesis header: {message}"),
            Self::InvalidBlock(message) => write!(f, "invalid block: {message}"),
            Self::DuplicateNullifier => write!(f, "duplicate nullifier"),
            Self::DuplicateCommitment => write!(f, "duplicate commitment"),
            Self::ProofRejected(message) => write!(f, "proof rejected: {message}"),
            Self::CorruptState(message) => write!(f, "corrupt committed state: {message}"),
            Self::CorruptUndo(message) => write!(f, "corrupt undo record: {message}"),
            Self::CorruptJournal(message) => write!(f, "corrupt reorg journal: {message}"),
            Self::RecoveryRequired => write!(f, "reorg recovery is required before serving this state"),
            Self::NoReorgJournal => write!(f, "no reorg journal is present"),
            Self::ReorgInProgress => write!(f, "a reorg journal is already in progress"),
            Self::CannotRollback => write!(f, "cannot roll back the genesis block"),
            Self::MissingBlock(id) => write!(f, "missing persisted block {id:02x?}"),
            Self::SupplyInvariant(message) => write!(f, "supply invariant violated: {message}"),
            Self::Failpoint(name) => write!(f, "injected failpoint: {name}"),
            Self::Pruned => write!(f, "block body/proof was pruned by the configured PruneMode"),
            Self::PrunedHistory => write!(
                f,
                "rollback/reorg would cross the persisted pruning floor"
            ),
            Self::PruneModeMismatch => write!(
                f,
                "database was opened with a different persisted prune mode"
            ),
        }
    }
}

impl std::error::Error for StorageError {}

fn db_error<E: fmt::Display>(error: E) -> StorageError {
    StorageError::Database(error.to_string())
}

fn codec_err<E: fmt::Display>(error: E) -> StorageError {
    StorageError::Codec(error.to_string())
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidationMode {
    /// Production mode: genesis and every connected header must satisfy PoW.
    Strict,
    /// Test/debug mode: Argon2d PoW on connected headers is skipped.  Every
    /// other header, target, MTP, body, state and supply rule is still
    /// enforced.  Never use this to accept mainnet blocks.  This variant only
    /// exists for internal tests or an explicit `test-utils` feature build.
    #[cfg(any(test, feature = "test-utils"))]
    SkipPow,
}

/// V1-5 additive pruning policy.  `Archive` is the default and stores every
/// full body/proof forever.  `Proofs` keeps the last `keep_blocks` canonical
/// blocks full and strips only `ProofV1` bytes from older canonical bodies;
/// `Consensus` keeps the last `keep_blocks` full and drops older bodies while
/// retaining headers and every consensus tree/counter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PruneMode {
    #[default]
    Archive,
    Proofs { keep_blocks: u64 },
    Consensus { keep_blocks: u64 },
}

impl PruneMode {
    pub const MIN_KEEP_BLOCKS: u64 = 2000;

    pub fn keep_blocks(self) -> Option<u64> {
        match self {
            Self::Archive => None,
            Self::Proofs { keep_blocks } | Self::Consensus { keep_blocks } => Some(keep_blocks),
        }
    }

    fn validate(self) -> Result<(), StorageError> {
        if let Some(keep) = self.keep_blocks() {
            if keep < Self::MIN_KEEP_BLOCKS {
                return Err(StorageError::InvalidInput(format!(
                    "PruneMode keep_blocks {keep} is below the floor {}",
                    Self::MIN_KEEP_BLOCKS
                )));
            }
        }
        Ok(())
    }

    fn encode(self) -> Vec<u8> {
        match self {
            Self::Archive => vec![0u8],
            Self::Proofs { keep_blocks } => {
                let mut out = vec![1u8];
                out.extend_from_slice(&keep_blocks.to_le_bytes());
                out
            }
            Self::Consensus { keep_blocks } => {
                let mut out = vec![2u8];
                out.extend_from_slice(&keep_blocks.to_le_bytes());
                out
            }
        }
    }

    fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        match bytes.first().copied() {
            Some(0) if bytes.len() == 1 => Ok(Self::Archive),
            Some(tag @ (1 | 2)) if bytes.len() == 9 => {
                let keep_blocks = u64::from_le_bytes(bytes[1..9].try_into().unwrap());
                if keep_blocks < Self::MIN_KEEP_BLOCKS {
                    return Err(StorageError::CorruptState(format!(
                        "persisted PruneMode keep_blocks {keep_blocks} below floor"
                    )));
                }
                if tag == 1 {
                    Ok(Self::Proofs { keep_blocks })
                } else {
                    Ok(Self::Consensus { keep_blocks })
                }
            }
            _ => Err(StorageError::CorruptState(
                "invalid persisted PruneMode encoding".into(),
            )),
        }
    }
}

/// Result of an idempotent `Storage::prune` invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PruneOutcome {
    pub mode: PruneMode,
    pub pruned_below: u64,
    pub blocks_pruned: u64,
}

/// Template for `seal_next_block`: the caller supplies timestamp, nonce,
/// coinbase and regular transactions; storage derives height, target, tx_root
/// and the resulting state_root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockTemplate {
    pub timestamp: u64,
    pub nonce: u64,
    pub coinbase: CoinbaseV1,
    pub transactions: Vec<BlockTransaction>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectOutcome {
    pub block_id: Hash,
    pub height: u64,
    pub state_root: Hash,
    pub cumulative_work: U256Bytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackOutcome {
    pub rolled_back_block: Hash,
    pub prior_tip: Hash,
    pub prior_height: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReorgOutcome {
    pub from_tip: Hash,
    pub target_tip: Hash,
    pub common_ancestor: Hash,
    pub rolled_back: u64,
    pub attached: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReorgFailpoint {
    None,
    /// Fail before the first journal transaction is written.
    BeforeJournal,
    /// Commit the journal, then fail before any rollback.
    AfterJournal,
    /// Commit one rollback (and its journal cursor update), then fail.
    MidDisconnect,
    /// Roll back all the way to the common ancestor, then fail.
    AfterDisconnect,
    /// Attach one target-branch block (and its journal cursor update), then fail.
    MidConnect,
    /// Attach every target block, then fail before the final clear transaction.
    BeforeClear,
    /// During poison abort: commit one rollback of a partially attached target
    /// block, then fail so reopening must continue the unwind.
    MidAbortDisconnect,
    /// During poison abort: commit one restored original-branch block, then
    /// fail so reopening must continue restoring `from_tip`.
    MidAbortReattach,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageCounts {
    pub headers: u64,
    pub blocks: u64,
    pub work: u64,
    pub commitment_leaves: u64,
    pub commitment_nodes: u64,
    pub nullifiers: u64,
    pub smt_nodes: u64,
    pub anchors: u64,
    pub immature_buckets: u64,
    pub exit_claims: u64,
    pub verified_proofs: u64,
    pub undo_records: u64,
}

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

pub struct Storage {
    db: Database,
    g: Hash,
    g_pool1: DigestV1,
    empty_root: Hash,
    mode: ValidationMode,
    prune_mode: PruneMode,
}

impl Storage {
    /// Open (or create) storage in strict consensus mode.  `expected_empty_state_root`
    /// is optional; when supplied it MUST equal the canonical empty pool_v0 root.
    pub fn open(
        path: impl AsRef<Path>,
        g: Hash,
        expected_empty_state_root: Option<Hash>,
    ) -> Result<Self, StorageError> {
        Self::open_inner(
            path,
            g,
            expected_empty_state_root,
            ValidationMode::Strict,
            None,
            PruneMode::Archive,
        )
    }

    /// Strict production open with an explicit persisted pruning policy.
    pub fn open_with_prune(
        path: impl AsRef<Path>,
        g: Hash,
        expected_empty_state_root: Option<Hash>,
        prune_mode: PruneMode,
    ) -> Result<Self, StorageError> {
        Self::open_inner(
            path,
            g,
            expected_empty_state_root,
            ValidationMode::Strict,
            None,
            prune_mode,
        )
    }

    /// Strict production open which additionally pins the stored canonical
    /// genesis block id.  A database initialized for another genesis (or an
    /// uninitialized database) is rejected.
    pub fn open_pinned(
        path: impl AsRef<Path>,
        g: Hash,
        expected_empty_state_root: Option<Hash>,
        expected_genesis_id: Hash,
    ) -> Result<Self, StorageError> {
        Self::open_inner(
            path,
            g,
            expected_empty_state_root,
            ValidationMode::Strict,
            Some(expected_genesis_id),
            PruneMode::Archive,
        )
    }

    /// Pinned-genesis production open with an explicit persisted pruning mode.
    pub fn open_pinned_with_prune(
        path: impl AsRef<Path>,
        g: Hash,
        expected_empty_state_root: Option<Hash>,
        prune_mode: PruneMode,
        expected_genesis_id: Hash,
    ) -> Result<Self, StorageError> {
        Self::open_inner(
            path,
            g,
            expected_empty_state_root,
            ValidationMode::Strict,
            Some(expected_genesis_id),
            prune_mode,
        )
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn open_with_mode(
        path: impl AsRef<Path>,
        g: Hash,
        expected_empty_state_root: Option<Hash>,
        mode: ValidationMode,
    ) -> Result<Self, StorageError> {
        Self::open_inner(
            path,
            g,
            expected_empty_state_root,
            mode,
            None,
            PruneMode::Archive,
        )
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn open_with_mode_and_prune(
        path: impl AsRef<Path>,
        g: Hash,
        expected_empty_state_root: Option<Hash>,
        mode: ValidationMode,
        prune_mode: PruneMode,
    ) -> Result<Self, StorageError> {
        Self::open_inner(
            path,
            g,
            expected_empty_state_root,
            mode,
            None,
            prune_mode,
        )
    }

    fn open_inner(
        path: impl AsRef<Path>,
        g: Hash,
        expected_empty_state_root: Option<Hash>,
        mode: ValidationMode,
        expected_genesis_id: Option<Hash>,
        prune_mode: PruneMode,
    ) -> Result<Self, StorageError> {
        prune_mode.validate()?;
        let g_pool1 = hash_pool_v1(&g);
        let empty_root = empty_state_root(&g);
        if let Some(expected) = expected_empty_state_root {
            if expected != empty_root {
                return Err(StorageError::InvalidInput(
                    "expected empty state root does not equal the canonical pool_v0 root".into(),
                ));
            }
        }
        let db = Database::create(path).map_err(db_error)?;
        ensure_schema(&db, &g, &empty_root, prune_mode)?;
        let storage = Self {
            db,
            g,
            g_pool1,
            empty_root,
            mode,
            prune_mode,
        };
        storage.validate_identity(expected_genesis_id)?;
        storage.initialize_prune_metadata()?;
        // Validate the committed tip summary eagerly: a corrupted state root
        // or malformed height must make open fail, not surface only on a later
        // tip()/state() call.
        {
            let rt = storage.db.begin_read().map_err(db_error)?;
            if let Some(state) = load_state(&rt, &g_pool1)? {
                let header = read_header(&rt, &state.tip_id)?
                    .ok_or_else(|| StorageError::CorruptState("tip header missing".into()))?;
                if header.height != state.height {
                    return Err(StorageError::CorruptState(
                        "tip.height does not match the tip header height".into(),
                    ));
                }
            }
        }
        // A corrupt journal must fail startup, never be ignored or "repaired".
        let _ = storage.journal()?;
        Ok(storage)
    }

    pub fn g(&self) -> Hash {
        self.g
    }

    pub fn g_pool1(&self) -> DigestV1 {
        self.g_pool1
    }

    pub fn empty_state_root(&self) -> Hash {
        self.empty_root
    }

    pub fn validation_mode(&self) -> ValidationMode {
        self.mode
    }

    pub fn prune_mode(&self) -> PruneMode {
        self.prune_mode
    }

    /// Lowest height that may remain as a canonical tip after rollback.  Zero
    /// means no history has been pruned and full rollback is allowed.
    pub fn pruned_below(&self) -> Result<u64, StorageError> {
        let rt = self.db.begin_read().map_err(db_error)?;
        match read_get(&rt, TABLE_META, M_PRUNED_BELOW)? {
            Some(bytes) => decode_u64(&bytes),
            None => Ok(0),
        }
    }

    fn initialize_prune_metadata(&self) -> Result<(), StorageError> {
        let (persisted_mode, below_present) = {
            let rt = self.db.begin_read().map_err(db_error)?;
            let mode_bytes = read_get(&rt, TABLE_META, M_PRUNE_MODE)?;
            let below = read_get(&rt, TABLE_META, M_PRUNED_BELOW)?;
            match mode_bytes {
                Some(bytes) => (Some(PruneMode::decode(&bytes)?), below.is_some()),
                None => {
                    if below.is_some() {
                        return Err(StorageError::CorruptState(
                            "pruned_below exists without prune.mode".into(),
                        ));
                    }
                    (None, false)
                }
            }
        };
        match persisted_mode {
            Some(stored) => {
                if stored != self.prune_mode {
                    return Err(StorageError::PruneModeMismatch);
                }
                if !below_present {
                    let mut txn = self.db.begin_write().map_err(db_error)?;
                    txn.set_durability(Durability::Immediate).map_err(db_error)?;
                    tx_put(&txn, TABLE_META, M_PRUNED_BELOW, &0u64.to_le_bytes())?;
                    txn.commit().map_err(db_error)?;
                }
            }
            None => {
                // A pre-V1-5 database has no mode rows and is Archive.  Opening
                // it as Proofs/Consensus is a different-mode open and must fail
                // instead of silently enabling pruning on old data.
                if self.prune_mode != PruneMode::Archive {
                    return Err(StorageError::PruneModeMismatch);
                }
                let mut txn = self.db.begin_write().map_err(db_error)?;
                txn.set_durability(Durability::Immediate).map_err(db_error)?;
                tx_put(
                    &txn,
                    TABLE_META,
                    M_PRUNE_MODE,
                    &self.prune_mode.encode(),
                )?;
                tx_put(&txn, TABLE_META, M_PRUNED_BELOW, &0u64.to_le_bytes())?;
                txn.commit().map_err(db_error)?;
            }
        }
        Ok(())
    }

    fn validate_identity(
        &self,
        expected_genesis_id: Option<Hash>,
    ) -> Result<(), StorageError> {
        let rt = self.db.begin_read().map_err(db_error)?;
        let version_bytes = read_get(&rt, TABLE_META, M_SCHEMA_VERSION)?
            .ok_or_else(|| StorageError::SchemaMismatch("schema.version missing".into()))?;
        let version = parse_u32(&version_bytes)
            .map_err(|_| StorageError::SchemaMismatch("schema.version is not u32".into()))?;
        if version != STORAGE_FORMAT_VERSION {
            return Err(StorageError::SchemaMismatch(format!(
                "unsupported storage schema version {version}"
            )));
        }
        let network = read_get(&rt, TABLE_META, M_NETWORK_G)?
            .ok_or_else(|| StorageError::SchemaMismatch("network.g missing".into()))?;
        if network.as_slice() != self.g.as_slice() {
            return Err(StorageError::SchemaMismatch(
                "database belongs to a different chain id g".into(),
            ));
        }
        let empty = read_get(&rt, TABLE_META, M_EMPTY_STATE_ROOT)?
            .ok_or_else(|| StorageError::SchemaMismatch("empty_state_root missing".into()))?;
        if empty.as_slice() != self.empty_root.as_slice() {
            return Err(StorageError::SchemaMismatch(
                "stored empty state root is not the canonical one".into(),
            ));
        }
        match read_get(&rt, TABLE_META, M_GENESIS_ID)? {
            None => {
                if read_get(&rt, TABLE_META, M_GENESIS_TIME)?.is_some()
                    || read_get(&rt, TABLE_META, M_GENESIS_NONCE)?.is_some()
                    || read_get(&rt, TABLE_META, M_TIP_ID)?.is_some()
                {
                    return Err(StorageError::CorruptState(
                        "partial genesis/tip identity without genesis.id".into(),
                    ));
                }
                if expected_genesis_id.is_some() {
                    return Err(StorageError::InvalidGenesis(
                        "database has no genesis to match the pinned block id".into(),
                    ));
                }
            }
            Some(genesis_bytes) => {
                let genesis_id = decode_hash(&genesis_bytes)?;
                let time_bytes = read_get(&rt, TABLE_META, M_GENESIS_TIME)?
                    .ok_or_else(|| StorageError::CorruptState("genesis.time missing".into()))?;
                let nonce_bytes = read_get(&rt, TABLE_META, M_GENESIS_NONCE)?
                    .ok_or_else(|| StorageError::CorruptState("genesis.nonce missing".into()))?;
                let genesis_time = decode_u64(&time_bytes)?;
                let genesis_nonce = decode_u64(&nonce_bytes)?;
                let header = read_header(&rt, &genesis_id)?.ok_or_else(|| {
                    StorageError::CorruptState("genesis header row is missing".into())
                })?;
                if header.block_id() != genesis_id {
                    return Err(StorageError::CorruptState(
                        "genesis.id is not the canonical block id of its stored header".into(),
                    ));
                }
                if header.height != 0 || header.g != self.g {
                    return Err(StorageError::CorruptState(
                        "stored genesis header has the wrong height or chain id".into(),
                    ));
                }
                if header.timestamp != genesis_time {
                    return Err(StorageError::CorruptState(
                        "genesis.time does not match the stored genesis header".into(),
                    ));
                }
                if header.nonce != genesis_nonce {
                    return Err(StorageError::CorruptState(
                        "genesis.nonce does not match the stored genesis header".into(),
                    ));
                }
                if header.state_root != self.empty_root {
                    return Err(StorageError::CorruptState(
                        "stored genesis header does not commit to the canonical empty root".into(),
                    ));
                }
                if let Some(expected) = expected_genesis_id {
                    if genesis_id != expected {
                        return Err(StorageError::InvalidGenesis(
                            "stored genesis block id does not match the pinned expected id".into(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn ensure_no_journal(&self) -> Result<(), StorageError> {
        if self.journal()?.is_some() {
            Err(StorageError::RecoveryRequired)
        } else {
            Ok(())
        }
    }

    pub fn initialized(&self) -> Result<bool, StorageError> {
        let rt = self.db.begin_read().map_err(db_error)?;
        Ok(read_get(&rt, TABLE_META, M_GENESIS_ID)?.is_some())
    }

    /// Read and verify the current reorg journal without completing it.
    pub fn journal(&self) -> Result<Option<ReorgJournal>, StorageError> {
        let rt = self.db.begin_read().map_err(db_error)?;
        read_journal(&rt)
    }

    pub fn recovery_required(&self) -> Result<bool, StorageError> {
        Ok(self.journal()?.is_some())
    }

    // -----------------------------------------------------------------------
    // Genesis
    // -----------------------------------------------------------------------

    /// Validate and store the deterministic default-time genesis using the
    /// caller's expected least nonce.  Uses `gram_pow::GENESIS_TIME`.
    pub fn initialize_genesis(
        &mut self,
        header: &Header,
        expected_genesis_nonce: u64,
    ) -> Result<Hash, StorageError> {
        self.initialize_genesis_with_time(header, expected_genesis_nonce, GENESIS_TIME)
    }

    /// Time-parameterised genesis initialization.  In strict mode this calls
    /// `gram_pow::validate_genesis_header_with_time` (including PoW); in test
    /// mode all non-PoW fields and the expected nonce/block id are still
    /// checked.  Returns the genesis block id.
    pub fn initialize_genesis_with_time(
        &mut self,
        header: &Header,
        expected_genesis_nonce: u64,
        genesis_time: u64,
    ) -> Result<Hash, StorageError> {
        self.initialize_genesis_inner(header, expected_genesis_nonce, genesis_time, None)
    }

    /// As above, additionally pinning the expected genesis block id.
    pub fn initialize_genesis_with_time_and_id(
        &mut self,
        header: &Header,
        expected_genesis_nonce: u64,
        genesis_time: u64,
        expected_block_id: Hash,
    ) -> Result<Hash, StorageError> {
        self.initialize_genesis_inner(
            header,
            expected_genesis_nonce,
            genesis_time,
            Some(expected_block_id),
        )
    }

    pub fn initialize_genesis_with_id(
        &mut self,
        header: &Header,
        expected_genesis_nonce: u64,
        expected_block_id: Hash,
    ) -> Result<Hash, StorageError> {
        self.initialize_genesis_inner(
            header,
            expected_genesis_nonce,
            GENESIS_TIME,
            Some(expected_block_id),
        )
    }

    fn validate_genesis_fields(
        &self,
        header: &Header,
        expected_nonce: u64,
        genesis_time: u64,
    ) -> Result<(), StorageError> {
        let invalid = |what: &str| StorageError::InvalidGenesis(what.to_string());
        if header.version != HEADER_VERSION {
            return Err(invalid("version"));
        }
        if header.height != 0 {
            return Err(invalid("height"));
        }
        if header.g != self.g {
            return Err(invalid("chain id"));
        }
        if header.parent_block_id != [0u8; 64] {
            return Err(invalid("parent"));
        }
        if header.timestamp != genesis_time {
            return Err(invalid("timestamp"));
        }
        if header.target != MAX_TARGET {
            return Err(invalid("target"));
        }
        if header.state_root != self.empty_root {
            return Err(invalid("state root"));
        }
        if header.tx_root != gram_pow::tx_merkle_root(&[]) {
            return Err(invalid("tx root"));
        }
        if header.nonce != expected_nonce {
            return Err(invalid("non-minimal nonce"));
        }
        if self.mode == ValidationMode::Strict {
            match header.meets_pow() {
                Ok(true) => {}
                Ok(false) => return Err(invalid("proof of work")),
                Err(error) => return Err(StorageError::InvalidGenesis(error.to_string())),
            }
        }
        Ok(())
    }

    fn initialize_genesis_inner(
        &mut self,
        header: &Header,
        expected_nonce: u64,
        genesis_time: u64,
        expected_id: Option<Hash>,
    ) -> Result<Hash, StorageError> {
        if self.initialized()? {
            return Err(StorageError::AlreadyInitialized);
        }
        self.validate_genesis_fields(header, expected_nonce, genesis_time)?;
        let block_id = header.block_id();
        if let Some(expected) = expected_id {
            if expected != block_id {
                return Err(StorageError::InvalidGenesis(
                    "block id does not match expected genesis block id".into(),
                ));
            }
        }
        let zeros = commitment_empty_roots(&self.g_pool1);
        let empty_commitment = zeros[32];
        let mut anchor_slots = [None; ANCHOR_RING_SLOTS];
        anchor_slots[0] = Some(empty_commitment);
        let anchor_root = anchor_ring_root(&anchor_slots);
        let empty_buckets: [Option<Vec<DigestV1>>; IMMATURE_BUCKETS] =
            std::array::from_fn(|_| None);
        let immature_root = immature_queue_root(&empty_buckets);
        let exit_zeros = exit_zero_roots();
        let exit_root = exit_zeros[32];
        let supply = SupplyCounters::default();
        let root = compute_state_root(
            &self.g_pool1,
            0,
            &empty_commitment,
            &nf_empty_root(),
            &anchor_root,
            &immature_root,
            &exit_root,
            &supply,
            1,
        );
        if root != self.empty_root || header.state_root != root {
            return Err(StorageError::InvalidGenesis("state root".into()));
        }

        let mut txn = self.db.begin_write().map_err(db_error)?;
        txn.set_durability(Durability::Immediate).map_err(db_error)?;
        if tx_get(&txn, TABLE_META, M_GENESIS_ID)?.is_some() {
            return Err(StorageError::AlreadyInitialized);
        }
        tx_put(&txn, TABLE_HEADERS, &block_id, &header.encode())?;
        write_asert_meta(&txn, &block_id, (0, None))?;
        // V1-5 canonical height index includes the genesis header id.
        tx_put(
            &txn,
            TABLE_CANONICAL_HEIGHT,
            &0u64.to_le_bytes(),
            &block_id,
        )?;
        tx_put(&txn, TABLE_META, M_GENESIS_ID, &block_id)?;
        tx_put(&txn, TABLE_META, M_GENESIS_TIME, &genesis_time.to_le_bytes())?;
        tx_put(&txn, TABLE_META, M_GENESIS_NONCE, &expected_nonce.to_le_bytes())?;
        tx_put(&txn, TABLE_META, M_TIP_HEIGHT, &0u64.to_le_bytes())?;
        tx_put(&txn, TABLE_META, M_TIP_ID, &block_id)?;
        tx_put(&txn, TABLE_META, M_TIP_STATE_ROOT, &root)?;
        tx_put(&txn, TABLE_META, M_TIP_WORK, &[0u8; 32])?;
        tx_put(&txn, TABLE_META, M_COMMITMENT_COUNT, &0u64.to_le_bytes())?;
        tx_put(&txn, TABLE_META, M_COMMITMENT_ROOT, &crate::trees::digest_raw(&empty_commitment))?;
        tx_put(
            &txn,
            TABLE_COMMITMENT_FRONTIER,
            FRONTIER_KEY,
            &encode_digests(&zeros[..32]),
        )?;
        tx_put(&txn, TABLE_META, M_NULLIFIER_ROOT, &nf_empty_root())?;
        tx_put(&txn, TABLE_META, M_NULLIFIER_ROOT_REF, &RootRef::empty().encode())?;
        tx_put(&txn, TABLE_META, M_NULLIFIER_COUNT, &0u64.to_le_bytes())?;
        tx_put(&txn, TABLE_META, M_ANCHOR_RING_ROOT, &anchor_root)?;
        tx_put(
            &txn,
            TABLE_ANCHORS,
            &0u16.to_le_bytes(),
            &crate::trees::digest_raw(&empty_commitment),
        )?;
        tx_put(&txn, TABLE_META, M_IMMATURE_ROOT, &immature_root)?;
        tx_put(&txn, TABLE_META, M_EXIT_LEDGER_ROOT, &exit_root)?;
        tx_put(&txn, TABLE_META, M_EXIT_CLAIM_COUNT, &0u64.to_le_bytes())?;
        tx_put(
            &txn,
            TABLE_META,
            M_EXIT_FRONTIER,
            &encode_hashes(&exit_zeros[..32]),
        )?;
        put_supply(&txn, &supply)?;
        tx_put(&txn, TABLE_META, M_POOL_VERSION, &[1u8])?;
        txn.commit().map_err(db_error)?;
        Ok(block_id)
    }

    /// Mine and store the deterministic genesis exactly once.  Re-opening an
    /// already-initialized storage with the same genesis time returns the
    /// stored header without re-running Argon2d.
    pub fn mine_genesis_once(&mut self, genesis_time: u64) -> Result<Header, StorageError> {
        if self.initialized()? {
            let stored_time = self.genesis_time()?;
            if stored_time != genesis_time {
                return Err(StorageError::AlreadyInitialized);
            }
            return self.genesis_header();
        }
        let header =
            gram_pow::mine_genesis_header_with_time(self.g, self.empty_root, genesis_time)
                .map_err(|error| StorageError::InvalidGenesis(error.to_string()))?;
        self.initialize_genesis_with_time(&header, header.nonce, genesis_time)?;
        Ok(header)
    }

    pub fn mine_genesis_once_default(&mut self) -> Result<Header, StorageError> {
        self.mine_genesis_once(GENESIS_TIME)
    }

    pub fn genesis_time(&self) -> Result<u64, StorageError> {
        let rt = self.db.begin_read().map_err(db_error)?;
        let bytes = read_get(&rt, TABLE_META, M_GENESIS_TIME)?
            .ok_or(StorageError::NotInitialized)?;
        decode_u64(&bytes)
    }

    pub fn genesis_header(&self) -> Result<Header, StorageError> {
        let rt = self.db.begin_read().map_err(db_error)?;
        let id = read_get(&rt, TABLE_META, M_GENESIS_ID)?.ok_or(StorageError::NotInitialized)?;
        let bytes = read_get(&rt, TABLE_HEADERS, &id)?
            .ok_or_else(|| StorageError::CorruptState("genesis header row missing".into()))?;
        Header::decode(&bytes).map_err(codec_err)
    }

    // -----------------------------------------------------------------------
    // Block validation and application
    // -----------------------------------------------------------------------

    /// Deterministic miner helper: compute height, ASERT target, tx_root and
    /// the exact post-block state_root for a candidate block.  It validates the
    /// candidate's static shape and state transition but does NOT require the
    /// template nonce to satisfy PoW and does NOT verify STARK proofs; mine the
    /// returned header by varying only its nonce, then pass the body to
    /// `connect_block` with a verifier.  PoW never affects tx_root/state_root.
    pub fn seal_next_block(&self, template: BlockTemplate) -> Result<BlockBody, StorageError> {
        self.ensure_no_journal()?;
        let rt = self.db.begin_read().map_err(db_error)?;
        let prior = load_state(&rt, &self.g_pool1)?.ok_or(StorageError::NotInitialized)?;
        let parent = read_header(&rt, &prior.tip_id)?
            .ok_or_else(|| StorageError::CorruptState("tip header missing".into()))?;
        let height = prior.height + 1;
        let target = expected_target(&rt, height, parent.timestamp, &prior.tip_id)?;
        let mut header = Header::new(
            self.g,
            height,
            prior.tip_id,
            template.timestamp,
            target,
            [0u8; 64],
            [0u8; 64],
        );
        header.nonce = template.nonce;
        let mut ids = Vec::with_capacity(template.transactions.len() + 1);
        ids.push(
            template
                .coinbase
                .coinbase_id()
                .map_err(|error| StorageError::Codec(format!("coinbase id: {error}")))?,
        );
        for tx in &template.transactions {
            ids.push(tx.txid()?);
        }
        header.tx_root = gram_pow::tx_merkle_root(&ids);
        let mut body = BlockBody {
            header,
            coinbase: Some(template.coinbase),
            transactions: template.transactions,
        };
        let static_info = validate_block_static(&body, &self.g, &self.g_pool1, false)?;
        let execution = execute_block(&rt, &self.g_pool1, &body, &static_info)?;
        body.header.state_root = execution.computed_state_root;
        Ok(body)
    }

    /// Static checks that do not depend on the current tip: exact header
    /// shape/version/chain, target validity, optional PoW, body size, canonical
    /// coinbase validation, tx count, per-tx shape/chain/expiry, Normal/Exit
    /// ciphertext binding, TurnstileExit public openings, duplicate effect
    /// checks in the block, fee sum and tx_root.
    pub fn validate_block(&self, body: &BlockBody) -> Result<(), StorageError> {
        validate_block_static(
            body,
            &self.g,
            &self.g_pool1,
            self.mode == ValidationMode::Strict,
        )
        .map(|_| ())
    }

    /// Persist a candidate block by ID without making it canonical.  Proofs are
    /// verified and their records are stored; the reorg journal can later
    /// attach the block after re-validating all contextual state rules.
    pub fn store_block(
        &mut self,
        body: &BlockBody,
    ) -> Result<Hash, StorageError> {
        self.ensure_no_journal()?;
        let _static = validate_block_static(
            body,
            &self.g,
            &self.g_pool1,
            self.mode == ValidationMode::Strict,
        )?;
        verify_block_proofs(body)?;
        let encoded = body.encode()?;
        let block_id = body.header.block_id();
        let mut txn = self.db.begin_write().map_err(db_error)?;
        txn.set_durability(Durability::Immediate).map_err(db_error)?;
        if let Some(existing) = tx_get(&txn, TABLE_BLOCKS, &block_id)? {
            if existing != encoded {
                return Err(StorageError::InvalidBlock(
                    "a different block body is already stored for this block id".into(),
                ));
            }
        }
        tx_put(&txn, TABLE_HEADERS, &block_id, &body.header.encode())?;
        // Orphans may be stored before their parent exists. Their metadata is
        // written later by the connect/reorg path when the parent chain is known.
        let parent_header = if body.header.height > 0 {
            read_header(&txn, &body.header.parent_block_id)?
        } else { Some(body.header.clone()) };
        if let Some(parent_header) = parent_header {
            if let Some(parent_meta) = effective_asert_meta(&txn, &body.header.parent_block_id)? {
                let era = if body.header.height == ASERT_ERA2_ANCHOR_HEIGHT {
                    Some((parent_header.timestamp, body.header.target))
                } else { parent_meta.1 };
                let block1 = if body.header.height == 1 { body.header.timestamp } else { parent_meta.0 };
                write_asert_meta(&txn, &block_id, (block1, era))?;
            }
        }
        tx_put(&txn, TABLE_BLOCKS, &block_id, &encoded)?;
        write_verified_proofs(&txn, body)?;
        txn.commit().map_err(db_error)?;
        Ok(block_id)
    }

    /// Validate and canonically connect `body` to the current tip.  All state
    /// writes, the header/body/work rows, verified proof records, tip metadata
    /// and the undo record commit in one immediate-durability transaction.
    /// In non-Archive pruning modes, newly eligible old canonical bodies are
    /// pruned in this same transaction (see `PruneMode`).
    pub fn prune(&mut self) -> Result<PruneOutcome, StorageError> {
        self.ensure_no_journal()?;
        let tip = self.tip()?;
        if self.prune_mode == PruneMode::Archive {
            return Ok(PruneOutcome {
                mode: self.prune_mode,
                pruned_below: self.pruned_below()?,
                blocks_pruned: 0,
            });
        }
        let mut txn = self.db.begin_write().map_err(db_error)?;
        txn.set_durability(Durability::Immediate).map_err(db_error)?;
        let outcome = prune_in_txn(&txn, self.prune_mode, tip.height)?;
        txn.commit().map_err(db_error)?;
        Ok(outcome)
    }

    pub fn connect_block(
        &mut self,
        body: &BlockBody,
    ) -> Result<ConnectOutcome, StorageError> {
        self.ensure_no_journal()?;
        let static_info = validate_block_static(
            body,
            &self.g,
            &self.g_pool1,
            self.mode == ValidationMode::Strict,
        )?;
        verify_block_proofs(body)?;
        let block_id = body.header.block_id();
        let mut txn = self.db.begin_write().map_err(db_error)?;
        txn.set_durability(Durability::Immediate).map_err(db_error)?;
        if tx_get(&txn, TABLE_REORG_JOURNAL, JOURNAL_KEY)?.is_some() {
            return Err(StorageError::RecoveryRequired);
        }
        let execution = execute_block(&txn, &self.g_pool1, body, &static_info)?;
        if execution.computed_state_root != body.header.state_root {
            return Err(StorageError::InvalidBlock(format!(
                "state root mismatch: header {:02x?}, computed {:02x?}",
                &body.header.state_root[..8],
                &execution.computed_state_root[..8]
            )));
        }
        apply_execution(&txn, body, &execution)?;
        write_verified_proofs(&txn, body)?;
        // V1-5: non-Archive modes prune canonical history in the very same
        // immediate transaction as the block/write/index update, so a crash
        // can never observe mixed prune/consensus state.
        if self.prune_mode != PruneMode::Archive {
            prune_in_txn(&txn, self.prune_mode, body.header.height)?;
        }
        txn.commit().map_err(db_error)?;
        Ok(ConnectOutcome {
            block_id,
            height: body.header.height,
            state_root: execution.computed_state_root,
            cumulative_work: execution.new_work,
        })
    }

    // -----------------------------------------------------------------------
    // Manual rollback
    // -----------------------------------------------------------------------

    /// Atomically revert the current tip by one block using its checksummed
    /// undo record.  Headers, blocks, work rows and verified proof records of
    /// the disconnected branch are preserved by ID.
    pub fn rollback_tip(&mut self) -> Result<RollbackOutcome, StorageError> {
        self.ensure_no_journal()?;
        let tip = self.tip()?;
        if tip.height == 0 {
            return Err(StorageError::CannotRollback);
        }
        if tip.height - 1 < self.pruned_below()? {
            return Err(StorageError::PrunedHistory);
        }
        let mut txn = self.db.begin_write().map_err(db_error)?;
        txn.set_durability(Durability::Immediate).map_err(db_error)?;
        let (undo, prior) = rollback_tip_in_txn(&txn, &self.g_pool1)?;
        txn.commit().map_err(db_error)?;
        Ok(RollbackOutcome {
            rolled_back_block: undo.block_id,
            prior_tip: prior.tip_id,
            prior_height: prior.height,
        })
    }

    /// Manually roll back until `ancestor` is the tip.  Rejects if `ancestor`
    /// is not on the current canonical chain.  No journal is written; use
    /// `begin_reorg`/`resume_reorg` for crash-resumable deep reorgs.
    pub fn rollback_to(&mut self, ancestor: Hash) -> Result<u64, StorageError> {
        self.ensure_no_journal()?;
        // MEDIUM-6: decide everything from one read transaction BEFORE the
        // first rollback_tip.  A missing target, a target below the persisted
        // pruning floor, or a target header on a side branch must fail without
        // mutating the canonical tip or any canonical row.
        let rt = self.db.begin_read().map_err(db_error)?;
        let state = load_state(&rt, &self.g_pool1)?.ok_or(StorageError::NotInitialized)?;
        let Some(ancestor_header) = read_header(&rt, &ancestor)? else {
            return Err(StorageError::PrunedHistory);
        };
        let floor = match read_get(&rt, TABLE_META, M_PRUNED_BELOW)? {
            Some(bytes) => decode_u64(&bytes)?,
            None => 0,
        };
        if ancestor_header.height < floor {
            return Err(StorageError::PrunedHistory);
        }
        if !is_ancestor(&rt, ancestor, state.tip_id)? {
            return Err(StorageError::InvalidInput(
                "ancestor is not on the current canonical chain".into(),
            ));
        }
        drop(rt);
        let mut count = 0u64;
        loop {
            let tip = self.tip()?;
            if tip.block_id == ancestor {
                return Ok(count);
            }
            if tip.height == 0 {
                return Err(StorageError::InvalidInput(
                    "ancestor is not on the canonical chain".into(),
                ));
            }
            self.rollback_tip()?;
            count += 1;
        }
    }

    // -----------------------------------------------------------------------
    // Journaled reorg
    // -----------------------------------------------------------------------

    /// Persist a reorg plan without rolling anything back yet.  `common_ancestor`
    /// must be on the canonical chain and the persisted target branch must lead
    /// from it to `target_tip`.  Blocks of the outgoing branch are never deleted.
    pub fn begin_reorg(
        &mut self,
        common_ancestor: Hash,
        target_tip: Hash,
    ) -> Result<ReorgJournal, StorageError> {
        let rt = self.db.begin_read().map_err(db_error)?;
        if read_journal(&rt)?.is_some() {
            return Err(StorageError::ReorgInProgress);
        }
        let state = load_state(&rt, &self.g_pool1)?.ok_or(StorageError::NotInitialized)?;
        let from_tip = state.tip_id;
        let common_header = read_header(&rt, &common_ancestor)?
            .ok_or(StorageError::MissingBlock(common_ancestor))?;
        let floor = match read_get(&rt, TABLE_META, M_PRUNED_BELOW)? {
            Some(bytes) => decode_u64(&bytes)?,
            None => 0,
        };
        if common_header.height < floor {
            return Err(StorageError::PrunedHistory);
        }
        if read_header(&rt, &target_tip)?.is_none() {
            return Err(StorageError::MissingBlock(target_tip));
        }
        if !is_ancestor(&rt, common_ancestor, from_tip)? {
            return Err(StorageError::InvalidInput(
                "common ancestor is not on the current canonical chain".into(),
            ));
        }
        if target_tip == from_tip {
            return Err(StorageError::InvalidInput(
                "reorg target tip is already the current tip".into(),
            ));
        }
        if is_ancestor(&rt, target_tip, from_tip)? {
            return Err(StorageError::InvalidInput(
                "reorg target tip is an ancestor of the current tip".into(),
            ));
        }
        // Validate the whole target path and require bodies for every block that
        // will be attached.
        let path = target_path(&rt, common_ancestor, target_tip)?;
        for id in &path {
            read_block(&rt, id, &self.g)?
                .ok_or(StorageError::MissingBlock(*id))?;
        }
        // Recomputed target work starts at the persisted work of the common
        // ancestor and saturates per `add_work`, rather than trusting a target
        // tip's own work row (that row may already belong to another branch).
        let mut target_work: U256Bytes = if common_header.height == 0 {
            [0u8; 32]
        } else {
            read_get(&rt, TABLE_WORK, &common_ancestor)?
                .ok_or_else(|| {
                    StorageError::CorruptState(
                        "cumulative work row missing for the common ancestor".into(),
                    )
                })?
                .try_into()
                .map_err(|_| StorageError::CorruptState("persisted work is not 32 bytes".into()))?
        };
        for id in &path {
            let header = read_header(&rt, id)?.ok_or(StorageError::MissingBlock(*id))?;
            let delta = block_work(&header.target)
                .map_err(|error| StorageError::InvalidInput(format!("target block work: {error}")))?;
            target_work = add_work(&target_work, &delta);
        }
        if !gram_pow::better_work(&target_work, &target_tip, &state.work, &from_tip) {
            return Err(StorageError::InvalidInput(
                "reorg target is not a better chain under Spec Ã‚Â§3.5 cumulative-work tie-break"
                    .into(),
            ));
        }
        drop(rt);
        let phase = if from_tip == common_ancestor {
            ReorgPhase::Connecting
        } else {
            ReorgPhase::Disconnecting
        };
        let journal = ReorgJournal {
            from_tip,
            target_tip,
            common_ancestor,
            cursor: from_tip,
            phase,
        };
        let mut txn = self.db.begin_write().map_err(db_error)?;
        txn.set_durability(Durability::Immediate).map_err(db_error)?;
        if tx_get(&txn, TABLE_REORG_JOURNAL, JOURNAL_KEY)?.is_some() {
            return Err(StorageError::ReorgInProgress);
        }
        tx_put(
            &txn,
            TABLE_REORG_JOURNAL,
            JOURNAL_KEY,
            &journal.encode_checked(),
        )?;
        txn.commit().map_err(db_error)?;
        Ok(journal)
    }

    /// Convenience: begin and fully resume without injected failures.
    pub fn reorg_to(
        &mut self,
        common_ancestor: Hash,
        target_tip: Hash,
    ) -> Result<ReorgOutcome, StorageError> {
        self.reorg_to_with_failpoint(common_ancestor, target_tip, ReorgFailpoint::None)
    }

    /// Begin and resume with one deterministic crash point.  A failpoint error
    /// always leaves the database at a committed, reopenable cursor; call
    /// `resume_reorg` after reopening to finish.
    pub fn reorg_to_with_failpoint(
        &mut self,
        common_ancestor: Hash,
        target_tip: Hash,
        failpoint: ReorgFailpoint,
    ) -> Result<ReorgOutcome, StorageError> {
        if self.journal()?.is_some() {
            return Err(StorageError::ReorgInProgress);
        }
        if failpoint == ReorgFailpoint::BeforeJournal {
            return Err(StorageError::Failpoint("before-journal"));
        }
        let _journal = self.begin_reorg(common_ancestor, target_tip)?;
        if failpoint == ReorgFailpoint::AfterJournal {
            return Err(StorageError::Failpoint("after-journal"));
        }
        self.resume_reorg_with_failpoint(failpoint)
    }

    pub fn resume_reorg(&mut self) -> Result<ReorgOutcome, StorageError> {
        self.resume_reorg_with_failpoint(ReorgFailpoint::None)
    }

    /// Continue a persisted reorg from its committed cursor.  Each rollback or
    /// attach and its journal cursor update share one immediate transaction, so
    /// a crash can only lose the in-flight step.  The final clear is its own
    /// transaction; while a journal exists no tip/state is served and no block
    /// may be connected.
    ///
    /// A deterministic validation failure of a block on the target branch
    /// never bricks the database.  The persistent phase first unwinds every
    /// partially attached target block back to the common ancestor, then
    /// reattaches the original persisted honest branch to `from_tip`, clears
    /// the journal and returns `InvalidBlock` explaining that the poisoned
    /// target was rejected and the honest tip restored.  A crash at any step
    /// resumes the same abort from the committed cursor.
    pub fn resume_reorg_with_failpoint(
        &mut self,
        failpoint: ReorgFailpoint,
    ) -> Result<ReorgOutcome, StorageError> {
        if matches!(
            failpoint,
            ReorgFailpoint::BeforeJournal | ReorgFailpoint::AfterJournal
        ) {
            return Err(StorageError::Failpoint(
                if failpoint == ReorgFailpoint::BeforeJournal {
                    "before-journal"
                } else {
                    "after-journal"
                },
            ));
        }
        let mut rolled_back = 0u64;
        let mut attached = 0u64;
        loop {
            let journal = self.journal()?.ok_or(StorageError::NoReorgJournal)?;
            if journal.cursor == journal.target_tip && journal.phase == ReorgPhase::Connecting {
                if failpoint == ReorgFailpoint::BeforeClear {
                    return Err(StorageError::Failpoint("before-clear"));
                }
                let mut txn = self.db.begin_write().map_err(db_error)?;
                txn.set_durability(Durability::Immediate).map_err(db_error)?;
                let state =
                    load_state(&txn, &self.g_pool1)?.ok_or(StorageError::NotInitialized)?;
                if state.tip_id != journal.target_tip {
                    return Err(StorageError::CorruptState(
                        "journal cursor/target does not match the committed tip".into(),
                    ));
                }
                tx_del(&txn, TABLE_REORG_JOURNAL, JOURNAL_KEY)?;
                txn.commit().map_err(db_error)?;
                return Ok(ReorgOutcome {
                    from_tip: journal.from_tip,
                    target_tip: journal.target_tip,
                    common_ancestor: journal.common_ancestor,
                    rolled_back,
                    attached,
                });
            }
            match journal.phase {
                ReorgPhase::Disconnecting => {
                    let common_height = self
                        .header_by_id(&journal.common_ancestor)?
                        .ok_or_else(|| {
                            StorageError::CorruptState(
                                "journal common ancestor header missing".into(),
                            )
                        })?
                        .height;
                    if common_height < self.pruned_below()? {
                        return Err(StorageError::PrunedHistory);
                    }
                    if journal.cursor == journal.common_ancestor {
                        // Repair an older/partially normalised journal phase.
                        let mut txn = self.db.begin_write().map_err(db_error)?;
                        txn.set_durability(Durability::Immediate).map_err(db_error)?;
                        let mut next = journal.clone();
                        next.phase = ReorgPhase::Connecting;
                        write_journal(&txn, &next)?;
                        txn.commit().map_err(db_error)?;
                        continue;
                    }
                    let mut txn = self.db.begin_write().map_err(db_error)?;
                    txn.set_durability(Durability::Immediate).map_err(db_error)?;
                    let (undo, _prior) = rollback_tip_in_txn(&txn, &self.g_pool1)?;
                    let mut next = journal.clone();
                    next.cursor = undo.prior_tip;
                    if next.cursor == journal.common_ancestor {
                        next.phase = ReorgPhase::Connecting;
                    }
                    write_journal(&txn, &next)?;
                    txn.commit().map_err(db_error)?;
                    rolled_back += 1;
                    if failpoint == ReorgFailpoint::MidDisconnect {
                        return Err(StorageError::Failpoint("mid-disconnect"));
                    }
                    if failpoint == ReorgFailpoint::AfterDisconnect
                        && next.phase == ReorgPhase::Connecting
                        && next.cursor == journal.common_ancestor
                    {
                        return Err(StorageError::Failpoint("after-disconnect"));
                    }
                }
                ReorgPhase::Connecting => {
                    match self.connect_next_target(&journal) {
                        Ok(_next_id) => {
                            attached += 1;
                            if failpoint == ReorgFailpoint::MidConnect {
                                return Err(StorageError::Failpoint("mid-connect"));
                            }
                        }
                        Err(error) if is_target_validation_failure(&error) => {
                            // The failed attempt was rolled back by dropping its
                            // uncommitted transaction.  Durably switch into the
                            // abort state machine before doing any undo.
                            self.persist_poison_abort(&journal, &error)?;
                        }
                        Err(error) => return Err(error),
                    }
                }
                ReorgPhase::AbortDisconnecting => {
                    if journal.cursor == journal.common_ancestor {
                        // Normalise the phase, then reattach the honest branch.
                        let mut txn = self.db.begin_write().map_err(db_error)?;
                        txn.set_durability(Durability::Immediate).map_err(db_error)?;
                        let mut next = journal.clone();
                        next.phase = ReorgPhase::AbortReattaching;
                        write_journal(&txn, &next)?;
                        txn.commit().map_err(db_error)?;
                        continue;
                    }
                    let mut txn = self.db.begin_write().map_err(db_error)?;
                    txn.set_durability(Durability::Immediate).map_err(db_error)?;
                    let (undo, _prior) = rollback_tip_in_txn(&txn, &self.g_pool1)?;
                    let mut next = journal.clone();
                    next.cursor = undo.prior_tip;
                    if next.cursor == journal.common_ancestor {
                        next.phase = ReorgPhase::AbortReattaching;
                    }
                    write_journal(&txn, &next)?;
                    txn.commit().map_err(db_error)?;
                    if failpoint == ReorgFailpoint::MidAbortDisconnect {
                        return Err(StorageError::Failpoint("mid-abort-disconnect"));
                    }
                }
                ReorgPhase::AbortReattaching => {
                    if journal.cursor == journal.from_tip {
                        return self.finish_poison_abort(&journal);
                    }
                    self.reattach_next_original(&journal)?;
                    if failpoint == ReorgFailpoint::MidAbortReattach {
                        return Err(StorageError::Failpoint("mid-abort-reattach"));
                    }
                }
            }
        }
    }

    /// Validate, execute and atomically attach exactly one next target block,
    /// advancing the persistent journal cursor in the same transaction.  Any
    /// returned validation failure has committed nothing.
    fn connect_next_target(
        &self,
        journal: &ReorgJournal,
    ) -> Result<Hash, StorageError> {
        let rt = self.db.begin_read().map_err(db_error)?;
        let path = target_path(&rt, journal.cursor, journal.target_tip)?;
        let next_id = *path.first().ok_or_else(|| {
            StorageError::CorruptState(
                "journal in Connecting phase with empty target path".into(),
            )
        })?;
        let body = read_block(&rt, &next_id, &self.g)?
            .ok_or(StorageError::MissingBlock(next_id))?;
        drop(rt);
        let static_info = validate_block_static(
            &body,
            &self.g,
            &self.g_pool1,
            self.mode == ValidationMode::Strict,
        )?;
        let mut txn = self.db.begin_write().map_err(db_error)?;
        txn.set_durability(Durability::Immediate).map_err(db_error)?;
        ensure_verified(&txn, &body)?;
        let execution = execute_block(&txn, &self.g_pool1, &body, &static_info)?;
        if execution.computed_state_root != body.header.state_root {
            return Err(StorageError::InvalidBlock(
                "reorg target block state root mismatch".into(),
            ));
        }
        apply_execution(&txn, &body, &execution)?;
        let mut next = journal.clone();
        next.cursor = next_id;
        next.phase = ReorgPhase::Connecting;
        write_journal(&txn, &next)?;
        txn.commit().map_err(db_error)?;
        Ok(next_id)
    }

    /// Reattach one block of the original persisted canonical branch while
    /// aborting a poisoned target.  Its body, proof records and state were
    /// valid before the reorg attempt, so a failure here is state corruption,
    /// never a reason to treat the honest branch as poison.
    fn reattach_next_original(
        &self,
        journal: &ReorgJournal,
    ) -> Result<Hash, StorageError> {
        let rt = self.db.begin_read().map_err(db_error)?;
        let path = target_path(&rt, journal.cursor, journal.from_tip)?;
        let next_id = *path.first().ok_or_else(|| {
            StorageError::CorruptState(
                "journal in AbortReattaching phase with empty original path".into(),
            )
        })?;
        let body = read_block(&rt, &next_id, &self.g)?
            .ok_or_else(|| StorageError::MissingBlock(next_id))?;
        drop(rt);
        let static_info = validate_block_static(
            &body,
            &self.g,
            &self.g_pool1,
            self.mode == ValidationMode::Strict,
        )?;
        let mut txn = self.db.begin_write().map_err(db_error)?;
        txn.set_durability(Durability::Immediate).map_err(db_error)?;
        ensure_verified(&txn, &body)?;
        let execution = execute_block(&txn, &self.g_pool1, &body, &static_info)?;
        if execution.computed_state_root != body.header.state_root {
            return Err(StorageError::CorruptState(
                "persisted honest block state root changed during abort restore".into(),
            ));
        }
        apply_execution(&txn, &body, &execution)?;
        let mut next = journal.clone();
        next.cursor = next_id;
        next.phase = ReorgPhase::AbortReattaching;
        write_journal(&txn, &next)?;
        txn.commit().map_err(db_error)?;
        Ok(next_id)
    }

    /// Persist the poison-abort phase and the original validation failure in
    /// one immediate transaction, before the first abort rollback happens.
    fn persist_poison_abort(
        &self,
        journal: &ReorgJournal,
        cause: &StorageError,
    ) -> Result<(), StorageError> {
        let mut txn = self.db.begin_write().map_err(db_error)?;
        txn.set_durability(Durability::Immediate).map_err(db_error)?;
        let mut next = journal.clone();
        next.phase = if journal.cursor == journal.common_ancestor {
            ReorgPhase::AbortReattaching
        } else {
            ReorgPhase::AbortDisconnecting
        };
        write_journal(&txn, &next)?;
        tx_put(
            &txn,
            TABLE_META,
            M_REORG_ABORT_REASON,
            cause.to_string().as_bytes(),
        )?;
        txn.commit().map_err(db_error)?;
        Ok(())
    }

    /// After the original branch is fully reattached to `from_tip`, clear the
    /// journal and poison reason atomically and report the rejected target.
    fn finish_poison_abort(
        &self,
        journal: &ReorgJournal,
    ) -> Result<ReorgOutcome, StorageError> {
        let mut txn = self.db.begin_write().map_err(db_error)?;
        txn.set_durability(Durability::Immediate).map_err(db_error)?;
        let state = load_state(&txn, &self.g_pool1)?.ok_or(StorageError::NotInitialized)?;
        if state.tip_id != journal.from_tip {
            return Err(StorageError::CorruptState(
                "abort restore cursor/from_tip does not match the committed tip".into(),
            ));
        }
        let reason = tx_get(&txn, TABLE_META, M_REORG_ABORT_REASON)?
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_else(|| "target block failed contextual validation".into());
        tx_del(&txn, TABLE_META, M_REORG_ABORT_REASON)?;
        tx_del(&txn, TABLE_REORG_JOURNAL, JOURNAL_KEY)?;
        txn.commit().map_err(db_error)?;
        Err(poison_abort_error(journal, &reason))
    }

    // -----------------------------------------------------------------------
    // Read-only inspection
    // -----------------------------------------------------------------------

    /// Current committed canonical tip.  Refuses to serve a tip while a reorg
    /// journal exists.
    pub fn tip(&self) -> Result<Tip, StorageError> {
        self.ensure_no_journal()?;
        let rt = self.db.begin_read().map_err(db_error)?;
        let state = load_state(&rt, &self.g_pool1)?.ok_or(StorageError::NotInitialized)?;
        Ok(Tip {
            height: state.height,
            block_id: state.tip_id,
            state_root: state.state_root,
            cumulative_work: state.work,
        })
    }

    /// Complete committed public state plus invariant-checked supply totals.
    pub fn state(&self) -> Result<StateInfo, StorageError> {
        self.ensure_no_journal()?;
        let rt = self.db.begin_read().map_err(db_error)?;
        let state = load_state(&rt, &self.g_pool1)?.ok_or(StorageError::NotInitialized)?;
        let pool = state.supply.check_invariant()?;
        let total = state
            .supply
            .total_supply(pool)
            .ok_or_else(|| StorageError::SupplyInvariant("total supply overflow".into()))?;
        let smt_nodes = table_len(&rt, TABLE_SMT_NODES)?;
        Ok(StateInfo {
            height: state.height,
            tip_block_id: state.tip_id,
            state_root: state.state_root,
            cumulative_work: state.work,
            commitment_root: state.commit_root,
            commitment_leaf_count: state.commit_count,
            nullifier_root: state.nf_root,
            nullifier_count: state.nf_count,
            nullifier_smt_nodes: smt_nodes,
            anchor_ring_root: state.anchor_root,
            immature_queue_root: state.immature_root,
            exit_ledger_root: state.exit_root,
            exit_claim_count: state.exit_count,
            pool_version: state.pool_version,
            supply: state.supply,
            active_and_immature_pool_value: pool,
            total_supply: total,
        })
    }

    pub fn header_by_id(&self, block_id: &Hash) -> Result<Option<Header>, StorageError> {
        let rt = self.db.begin_read().map_err(db_error)?;
        read_header(&rt, block_id)
    }

    pub fn block_by_id(&self, block_id: &Hash) -> Result<Option<BlockBody>, StorageError> {
        let rt = self.db.begin_read().map_err(db_error)?;
        match self.prune_mode {
            // Proofs keeps a proof-stripped row for old canonical blocks, so
            // this best-effort accessor still serves wallet scanning/restore.
            PruneMode::Proofs { .. } => read_full_or_stripped_block(&rt, block_id, &self.g),
            // Archive has full bodies; Consensus drops old bodies entirely.
            PruneMode::Archive | PruneMode::Consensus { .. } => {
                read_block(&rt, block_id, &self.g)
            }
        }
    }

    /// V1-5 explicit full-body accessor.  Old pruned bodies return
    /// `StorageError::Pruned`; truly missing blocks return `MissingBlock`.
    pub fn load_full_block(&self, block_id: &Hash) -> Result<BlockBody, StorageError> {
        let rt = self.db.begin_read().map_err(db_error)?;
        if let Some(body) = read_full_block_raw(&rt, block_id, &self.g)? {
            return Ok(body);
        }
        if let Some(header) = read_header(&rt, block_id)? {
            if header.height == 0 {
                return Ok(BlockBody::genesis(header));
            }
            if self.is_pruned_in_read(&rt, block_id, &header)? {
                return Err(StorageError::Pruned);
            }
        }
        Err(StorageError::MissingBlock(*block_id))
    }

    /// V1-5 stripped-body accessor: Archive returns the full body; Proofs
    /// returns the full body for recent blocks and the proof-stripped body for
    /// old canonical blocks; Consensus returns `Pruned` for dropped bodies.
    pub fn load_stripped_block(&self, block_id: &Hash) -> Result<BlockBody, StorageError> {
        let rt = self.db.begin_read().map_err(db_error)?;
        if let Some(bytes) = read_get(&rt, TABLE_BLOCKS, block_id)? {
            let body = BlockBody::decode(&bytes)?;
            if body.header.g != self.g {
                return Err(StorageError::CorruptState(
                    "stored block has a different chain id".into(),
                ));
            }
            return Ok(body);
        }
        if let Some(bytes) = read_get(&rt, TABLE_BLOCKS_STRIPPED, block_id)? {
            let body = BlockBody::decode_stripped(&bytes)?;
            if body.header.g != self.g {
                return Err(StorageError::CorruptState(
                    "stored stripped block has a different chain id".into(),
                ));
            }
            return Ok(body);
        }
        if let Some(header) = read_header(&rt, block_id)? {
            if header.height == 0 {
                return Ok(BlockBody::genesis(header));
            }
            if self.is_pruned_in_read(&rt, block_id, &header)? {
                return Err(StorageError::Pruned);
            }
        }
        Err(StorageError::MissingBlock(*block_id))
    }

    /// True iff the block's stored body/proof was removed by pruning.
    pub fn is_pruned(&self, block_id: &Hash) -> Result<bool, StorageError> {
        let rt = self.db.begin_read().map_err(db_error)?;
        match read_header(&rt, block_id)? {
            Some(header) => self.is_pruned_in_read(&rt, block_id, &header),
            None => Ok(false),
        }
    }

    fn is_pruned_in_read(
        &self,
        rt: &ReadTransaction,
        block_id: &Hash,
        header: &Header,
    ) -> Result<bool, StorageError> {
        if header.height == 0 {
            return Ok(false);
        }
        if read_get(rt, TABLE_BLOCKS, block_id)?.is_some() {
            return Ok(false);
        }
        if read_get(rt, TABLE_BLOCKS_STRIPPED, block_id)?.is_some() {
            return Ok(true);
        }
        if self.prune_mode != PruneMode::Archive {
            let floor = match read_get(rt, TABLE_META, M_PRUNED_BELOW)? {
                Some(bytes) => decode_u64(&bytes)?,
                None => 0,
            };
            return Ok(header.height < floor);
        }
        Ok(false)
    }

    /// Height-floor form of `is_pruned`: true for non-genesis canonical
    /// heights below the persisted pruning floor in a non-Archive mode.
    pub fn is_height_pruned(&self, height: u64) -> Result<bool, StorageError> {
        if height == 0 || self.prune_mode == PruneMode::Archive {
            return Ok(false);
        }
        Ok(height < self.pruned_below()?)
    }

    /// O(1) active-commitment existence (existing `commitment_index`).
    pub fn is_active_commitment(&self, commitment: &DigestV1) -> Result<bool, StorageError> {
        self.ensure_no_journal()?;
        let rt = self.db.begin_read().map_err(db_error)?;
        Ok(read_get(
            &rt,
            TABLE_COMMITMENT_INDEX,
            &crate::trees::digest_raw(commitment),
        )?
        .is_some())
    }

    /// O(1) immature-coinbase refcount (V1-5 index; 0 if not immature).
    pub fn immature_commitment_count(&self, commitment: &DigestV1) -> Result<u64, StorageError> {
        self.ensure_no_journal()?;
        let rt = self.db.begin_read().map_err(db_error)?;
        match read_get(
            &rt,
            TABLE_IMMATURE_INDEX,
            &crate::trees::digest_raw(commitment),
        )? {
            Some(bytes) => decode_u64(&bytes),
            None => Ok(0),
        }
    }

    /// O(1) mempool commitment query: active leaf OR currently-immature
    /// coinbase output.  This is the parity-equivalent replacement for the
    /// legacy leaf+rolling-coinbase scan in gram-mempool.
    pub fn is_known_commitment(&self, commitment: &DigestV1) -> Result<bool, StorageError> {
        self.ensure_no_journal()?;
        let rt = self.db.begin_read().map_err(db_error)?;
        let raw = crate::trees::digest_raw(commitment);
        if read_get(&rt, TABLE_COMMITMENT_INDEX, &raw)?.is_some() {
            return Ok(true);
        }
        Ok(match read_get(&rt, TABLE_IMMATURE_INDEX, &raw)? {
            Some(bytes) => decode_u64(&bytes)? > 0,
            None => false,
        })
    }

    /// O(1) confirmed canonical regular-txid index.
    pub fn is_confirmed_txid(&self, txid: &Hash) -> Result<bool, StorageError> {
        self.ensure_no_journal()?;
        let rt = self.db.begin_read().map_err(db_error)?;
        Ok(read_get(&rt, TABLE_CONFIRMED_TXIDS, txid)?.is_some())
    }

    /// Anchor-ring slot root for `height` if it is still in the current
    /// parent window (heights `[tip+1-2000, tip]`).
    pub fn anchor_root_at_height(&self, height: u64) -> Result<Option<DigestV1>, StorageError> {
        self.ensure_no_journal()?;
        let rt = self.db.begin_read().map_err(db_error)?;
        let state = load_state(&rt, &self.g_pool1)?.ok_or(StorageError::NotInitialized)?;
        let lower = (state.height + 1).saturating_sub(ANCHOR_WINDOW);
        if height < lower || height > state.height {
            return Ok(None);
        }
        let key = ((height % ANCHOR_WINDOW) as u16).to_le_bytes();
        match read_get(&rt, TABLE_ANCHORS, &key)? {
            Some(bytes) => Ok(Some(gram_pow::decode_digest_v1(&bytes).map_err(
                |error| StorageError::CorruptState(format!("anchor digest: {error}")),
            )?)),
            None => Ok(None),
        }
    }

    /// ASERT target required for the next block at the current committed tip.
    pub fn next_target(&self) -> Result<U256Bytes, StorageError> {
        self.ensure_no_journal()?;
        let rt = self.db.begin_read().map_err(db_error)?;
        let state = load_state(&rt, &self.g_pool1)?.ok_or(StorageError::NotInitialized)?;
        let parent = read_header(&rt, &state.tip_id)?
            .ok_or_else(|| StorageError::CorruptState("tip header missing".into()))?;
        expected_target(&rt, state.height + 1, parent.timestamp, &state.tip_id)
    }

    /// O(1) canonical block id at `height` from the V1-5 height index.
    /// Refuses to serve while a reorg journal exists.
    pub fn block_id_at_height(&self, height: u64) -> Result<Option<Hash>, StorageError> {
        self.ensure_no_journal()?;
        let rt = self.db.begin_read().map_err(db_error)?;
        match read_get(&rt, TABLE_CANONICAL_HEIGHT, &height.to_le_bytes())? {
            Some(bytes) => Ok(Some(bytes.try_into().map_err(|_| {
                StorageError::CorruptState("canonical height block id is not 64 bytes".into())
            })?)),
            None => Ok(None),
        }
    }

    pub fn is_nullifier_spent(&self, nullifier: &DigestV1) -> Result<bool, StorageError> {
        self.ensure_no_journal()?;
        let rt = self.db.begin_read().map_err(db_error)?;
        Ok(read_get(
            &rt,
            TABLE_NULLIFIERS,
            &crate::trees::digest_raw(nullifier),
        )?
        .is_some())
    }

    pub fn spent_nullifiers(&self) -> Result<Vec<DigestV1>, StorageError> {
        self.ensure_no_journal()?;
        let rt = self.db.begin_read().map_err(db_error)?;
        let mut out = Vec::new();
        for (key, _) in read_iter(&rt, TABLE_NULLIFIERS)? {
            if key.len() != 48 {
                return Err(StorageError::CorruptState(
                    "nullifier table key is not 48 bytes".into(),
                ));
            }
            out.push(
                gram_pow::decode_digest_v1(&key)
                    .map_err(|error| StorageError::CorruptState(format!("nullifier key: {error}")))?,
            );
        }
        Ok(out)
    }

    pub fn commitment_leaf(&self, index: u64) -> Result<Option<DigestV1>, StorageError> {
        self.ensure_no_journal()?;
        if index > u32::MAX as u64 {
            return Ok(None);
        }
        let rt = self.db.begin_read().map_err(db_error)?;
        let bytes = read_get(&rt, TABLE_COMMITMENT_LEAVES, &index_key(index as u32))?;
        match bytes {
            None => Ok(None),
            Some(bytes) if bytes.len() == 48 => Ok(Some(
                gram_pow::decode_digest_v1(&bytes)
                    .map_err(|error| StorageError::CorruptState(format!("commitment leaf: {error}")))?,
            )),
            Some(_) => Err(StorageError::CorruptState(
                "commitment leaf row is not 48 bytes".into(),
            )),
        }
    }

    /// Merkle path for a populated commitment index; missing siblings use the
    /// canonical empty roots for `g_pool1`.
    pub fn commitment_path(&self, index: u64) -> Result<Option<[DigestV1; 32]>, StorageError> {
        self.ensure_no_journal()?;
        let rt = self.db.begin_read().map_err(db_error)?;
        let state = load_state(&rt, &self.g_pool1)?.ok_or(StorageError::NotInitialized)?;
        if index >= state.commit_count || index > u32::MAX as u64 {
            return Ok(None);
        }
        let zeros = crate::trees::commitment_empty_roots(&self.g_pool1);
        let index32 = index as u32;
        let mut path = [[0u32; 12]; 32];
        for (level, slot) in path.iter_mut().enumerate() {
            let sibling = (index32 >> level) ^ 1;
            let key = commitment_node_key(level as u8, sibling);
            *slot = match read_get(&rt, TABLE_COMMITMENT_NODES, &key)? {
                Some(bytes) if bytes.len() == 48 => gram_pow::decode_digest_v1(&bytes)
                    .map_err(|error| StorageError::CorruptState(format!("commitment node: {error}")))?,
                Some(_) => {
                    return Err(StorageError::CorruptState(
                        "commitment node row is not 48 bytes".into(),
                    ))
                }
                None => zeros[level],
            };
        }
        Ok(Some(path))
    }

    pub fn exit_claim(&self, txid: &Hash) -> Result<Option<ExitClaim>, StorageError> {
        self.ensure_no_journal()?;
        let rt = self.db.begin_read().map_err(db_error)?;
        match read_get(&rt, TABLE_EXIT_CLAIMS, txid)? {
            Some(bytes) => Ok(Some(ExitClaim::decode(&bytes)?)),
            None => Ok(None),
        }
    }

    pub fn exit_claim_txids(&self) -> Result<Vec<Hash>, StorageError> {
        self.ensure_no_journal()?;
        let rt = self.db.begin_read().map_err(db_error)?;
        let mut out = Vec::new();
        for (key, _) in read_iter(&rt, TABLE_EXIT_CLAIMS)? {
            if key.len() != 64 {
                return Err(StorageError::CorruptState(
                    "exit claim key is not 64 bytes".into(),
                ));
            }
            out.push(key.try_into().unwrap());
        }
        Ok(out)
    }

    pub fn is_proof_verified(&self, txid: &Hash) -> Result<bool, StorageError> {
        Ok(!self.verified_proof_records(txid)?.is_empty())
    }

    /// All composite verified-proof rows for a proof-independent txid.  There
    /// may be more than one when the same statement was re-proved (P1 != P2)
    /// and both proofs were accepted on persisted branches.
    pub fn verified_proof_records(&self, txid: &Hash) -> Result<Vec<Vec<u8>>, StorageError> {
        let rt = self.db.begin_read().map_err(db_error)?;
        let mut out = Vec::new();
        for (key, _) in read_iter(&rt, TABLE_VERIFIED_PROOFS)? {
            if key.len() == 64 + 66 && &key[..64] == txid.as_slice() {
                out.push(key[64..].to_vec());
            }
        }
        Ok(out)
    }

    /// True iff `anchor` equals a post-block commitment root of one of the
    /// parent's last 2,000 heights (including the current tip).  The next
    /// block's own root is never admissible.
    pub fn anchor_allowed(&self, anchor: &DigestV1) -> Result<bool, StorageError> {
        self.ensure_no_journal()?;
        let rt = self.db.begin_read().map_err(db_error)?;
        let state = load_state(&rt, &self.g_pool1)?.ok_or(StorageError::NotInitialized)?;
        let next_height = state.height + 1;
        let lower = next_height.saturating_sub(ANCHOR_WINDOW);
        let slots = load_anchor_slots(&rt)?;
        for height in lower..next_height {
            if slots[(height % ANCHOR_WINDOW) as usize] == Some(*anchor) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn raw_undo_bytes(&self, block_id: &Hash) -> Result<Option<Vec<u8>>, StorageError> {
        let rt = self.db.begin_read().map_err(db_error)?;
        read_get(&rt, TABLE_UNDO, block_id)
    }

    /// Test hook: overwrite a raw undo row so corruption/truncation/checksum
    /// tests can exercise the abort path through the public API.  Compiled
    /// only for internal tests or an explicit `test-utils` feature build.
    #[cfg(any(test, feature = "test-utils"))]
    #[doc(hidden)]
    pub fn replace_undo_bytes_for_testing(
        &mut self,
        block_id: &Hash,
        bytes: &[u8],
    ) -> Result<(), StorageError> {
        let mut txn = self.db.begin_write().map_err(db_error)?;
        txn.set_durability(Durability::Immediate).map_err(db_error)?;
        tx_put(&txn, TABLE_UNDO, block_id, bytes)?;
        txn.commit().map_err(db_error)?;
        Ok(())
    }

    pub fn counts(&self) -> Result<StorageCounts, StorageError> {
        let rt = self.db.begin_read().map_err(db_error)?;
        Ok(StorageCounts {
            headers: table_len(&rt, TABLE_HEADERS)?,
            blocks: table_len(&rt, TABLE_BLOCKS)?,
            work: table_len(&rt, TABLE_WORK)?,
            commitment_leaves: table_len(&rt, TABLE_COMMITMENT_LEAVES)?,
            commitment_nodes: table_len(&rt, TABLE_COMMITMENT_NODES)?,
            nullifiers: table_len(&rt, TABLE_NULLIFIERS)?,
            smt_nodes: table_len(&rt, TABLE_SMT_NODES)?,
            anchors: table_len(&rt, TABLE_ANCHORS)?,
            immature_buckets: table_len(&rt, TABLE_IMMATURE)?,
            exit_claims: table_len(&rt, TABLE_EXIT_CLAIMS)?,
            verified_proofs: table_len(&rt, TABLE_VERIFIED_PROOFS)?,
            undo_records: table_len(&rt, TABLE_UNDO)?,
        })
    }
}

// ---------------------------------------------------------------------------
// Schema bootstrap
// ---------------------------------------------------------------------------

fn ensure_schema(
    db: &Database,
    g: &Hash,
    empty_root: &Hash,
    prune_mode: PruneMode,
) -> Result<(), StorageError> {
    let mut txn = db.begin_write().map_err(db_error)?;
    txn.set_durability(Durability::Immediate).map_err(db_error)?;
    {
        let mut meta = txn.open_table(TABLE_META).map_err(db_error)?;
        if meta.get(M_SCHEMA_VERSION).map_err(db_error)?.is_none() {
            meta.insert(M_SCHEMA_VERSION, &STORAGE_FORMAT_VERSION.to_le_bytes()[..])
                .map_err(db_error)?;
            meta.insert(M_NETWORK_G, &g[..]).map_err(db_error)?;
            meta.insert(M_EMPTY_STATE_ROOT, &empty_root[..]).map_err(db_error)?;
            // A brand-new database adopts the requested persisted mode.  A
            // pre-V1-5 database (schema row present, no prune rows) is treated
            // as Archive by initialize_prune_metadata and refuses a mode switch.
            meta.insert(M_PRUNE_MODE, &prune_mode.encode()[..])
                .map_err(db_error)?;
            meta.insert(M_PRUNED_BELOW, &0u64.to_le_bytes()[..])
                .map_err(db_error)?;
        }
    }
    for definition in ALL_TABLES {
        let _ = txn.open_table(definition).map_err(db_error)?;
    }
    txn.commit().map_err(db_error)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Generic redb helpers
// ---------------------------------------------------------------------------

trait KvRead {
    fn get_row(&self, definition: BytesTable, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError>;
    fn iter_rows(&self, definition: BytesTable) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StorageError>;
}

fn read_get(
    rt: &ReadTransaction,
    definition: BytesTable,
    key: &[u8],
) -> Result<Option<Vec<u8>>, StorageError> {
    match rt.open_table(definition) {
        Ok(table) => {
            let value = table
                .get(key)
                .map_err(db_error)?
                .map(|guard| guard.value().to_vec());
            Ok(value)
        }
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
        Err(error) => Err(db_error(error)),
    }
}

fn read_iter(
    rt: &ReadTransaction,
    definition: BytesTable,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StorageError> {
    let table = match rt.open_table(definition) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
        Err(error) => return Err(db_error(error)),
    };
    let mut out = Vec::new();
    for entry in table.iter().map_err(db_error)? {
        let (key, value) = entry.map_err(db_error)?;
        out.push((key.value().to_vec(), value.value().to_vec()));
    }
    Ok(out)
}

fn table_len(rt: &ReadTransaction, definition: BytesTable) -> Result<u64, StorageError> {
    match rt.open_table(definition) {
        Ok(table) => table.len().map_err(db_error),
        Err(redb::TableError::TableDoesNotExist(_)) => Ok(0),
        Err(error) => Err(db_error(error)),
    }
}

impl KvRead for ReadTransaction {
    fn get_row(&self, definition: BytesTable, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        read_get(self, definition, key)
    }
    fn iter_rows(&self, definition: BytesTable) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StorageError> {
        read_iter(self, definition)
    }
}

fn tx_get(
    txn: &WriteTransaction,
    definition: BytesTable,
    key: &[u8],
) -> Result<Option<Vec<u8>>, StorageError> {
    let table = txn.open_table(definition).map_err(db_error)?;
    let value = table
        .get(key)
        .map_err(db_error)?
        .map(|guard| guard.value().to_vec());
    Ok(value)
}

fn tx_iter(
    txn: &WriteTransaction,
    definition: BytesTable,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StorageError> {
    let table = txn.open_table(definition).map_err(db_error)?;
    let mut out = Vec::new();
    for entry in table.iter().map_err(db_error)? {
        let (key, value) = entry.map_err(db_error)?;
        out.push((key.value().to_vec(), value.value().to_vec()));
    }
    Ok(out)
}

fn tx_put(
    txn: &WriteTransaction,
    definition: BytesTable,
    key: &[u8],
    value: &[u8],
) -> Result<(), StorageError> {
    let mut table = txn.open_table(definition).map_err(db_error)?;
    table.insert(key, value).map_err(db_error)?;
    Ok(())
}

fn tx_del(
    txn: &WriteTransaction,
    definition: BytesTable,
    key: &[u8],
) -> Result<(), StorageError> {
    let mut table = txn.open_table(definition).map_err(db_error)?;
    table.remove(key).map_err(db_error)?;
    Ok(())
}

impl KvRead for WriteTransaction {
    fn get_row(&self, definition: BytesTable, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        tx_get(self, definition, key)
    }
    fn iter_rows(&self, definition: BytesTable) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StorageError> {
        tx_iter(self, definition)
    }
}

fn decode_u64(bytes: &[u8]) -> Result<u64, StorageError> {
    if bytes.len() != 8 {
        return Err(StorageError::CorruptState("expected u64 row".into()));
    }
    Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
}

fn decode_u128(bytes: &[u8]) -> Result<u128, StorageError> {
    if bytes.len() != 16 {
        return Err(StorageError::CorruptState("expected u128 row".into()));
    }
    Ok(u128::from_le_bytes(bytes.try_into().unwrap()))
}

fn decode_hash(bytes: &[u8]) -> Result<Hash, StorageError> {
    if bytes.len() != 64 {
        return Err(StorageError::CorruptState("expected 64-byte hash row".into()));
    }
    Ok(bytes.try_into().unwrap())
}

fn decode_hashes(bytes: &[u8]) -> Result<[Hash; 32], StorageError> {
    if bytes.len() != 32 * 64 {
        return Err(StorageError::CorruptState(
            "expected 32-hash frontier row".into(),
        ));
    }
    let mut out = [[0u8; 64]; 32];
    for (index, hash) in out.iter_mut().enumerate() {
        hash.copy_from_slice(&bytes[index * 64..(index + 1) * 64]);
    }
    Ok(out)
}

fn encode_hashes(hashes: &[Hash]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hashes.len() * 64);
    for hash in hashes {
        out.extend_from_slice(hash);
    }
    out
}

fn decode_digests(bytes: &[u8]) -> Result<[DigestV1; 32], StorageError> {
    if bytes.len() != 32 * 48 {
        return Err(StorageError::CorruptState(
            "expected 32-digest frontier row".into(),
        ));
    }
    let mut out = [[0u32; 12]; 32];
    for (index, digest) in out.iter_mut().enumerate() {
        *digest = gram_pow::decode_digest_v1(&bytes[index * 48..(index + 1) * 48])
            .map_err(|error| StorageError::CorruptState(format!("frontier digest: {error}")))?;
    }
    Ok(out)
}

fn encode_digests(digests: &[DigestV1]) -> Vec<u8> {
    let mut out = Vec::with_capacity(digests.len() * 48);
    for digest in digests {
        out.extend_from_slice(
            &gram_pow::encode_digest_v1(digest).expect("canonical digest by construction"),
        );
    }
    out
}

// ---------------------------------------------------------------------------
// State snapshot
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct StateCore {
    height: u64,
    tip_id: Hash,
    state_root: Hash,
    work: U256Bytes,
    commit_count: u64,
    commit_frontier: [DigestV1; 32],
    commit_root: DigestV1,
    nf_root: Hash,
    nf_root_ref: RootRef,
    nf_count: u64,
    anchor_root: Hash,
    immature_root: Hash,
    exit_root: Hash,
    exit_count: u64,
    exit_frontier: [Hash; 32],
    supply: SupplyCounters,
    pool_version: u8,
}

fn load_state<R: KvRead + ?Sized>(
    r: &R,
    g_pool1: &DigestV1,
) -> Result<Option<StateCore>, StorageError> {
    let tip_id = match r.get_row(TABLE_META, M_TIP_ID)? {
        Some(bytes) => decode_hash(&bytes)?,
        None => return Ok(None),
    };
    let need = |key: &[u8]| -> Result<Vec<u8>, StorageError> {
        r.get_row(TABLE_META, key)?
            .ok_or_else(|| StorageError::CorruptState(format!("meta key {key:?} missing")))
    };
    let height = decode_u64(&need(M_TIP_HEIGHT)?)?;
    let state_root = decode_hash(&need(M_TIP_STATE_ROOT)?)?;
    let work: U256Bytes = need(M_TIP_WORK)?.try_into().map_err(|_| {
        StorageError::CorruptState("tip.work is not 32 bytes".into())
    })?;
    let commit_count = decode_u64(&need(M_COMMITMENT_COUNT)?)?;
    let commit_frontier_bytes = r
        .get_row(TABLE_COMMITMENT_FRONTIER, FRONTIER_KEY)?
        .ok_or_else(|| StorageError::CorruptState("commitment frontier missing".into()))?;
    let commit_frontier = decode_digests(&commit_frontier_bytes)?;
    let commit_root = gram_pow::decode_digest_v1(&need(M_COMMITMENT_ROOT)?)
        .map_err(|error| StorageError::CorruptState(format!("commitment root digest: {error}")))?;
    let nf_root = decode_hash(&need(M_NULLIFIER_ROOT)?)?;
    let nf_root_ref = RootRef::decode(&need(M_NULLIFIER_ROOT_REF)?)?;
    if nf_root_ref.hash != nf_root {
        return Err(StorageError::CorruptState(
            "nullifier root does not match its root reference".into(),
        ));
    }
    let nf_count = decode_u64(&need(M_NULLIFIER_COUNT)?)?;
    let anchor_root = decode_hash(&need(M_ANCHOR_RING_ROOT)?)?;
    let immature_root = decode_hash(&need(M_IMMATURE_ROOT)?)?;
    let exit_root = decode_hash(&need(M_EXIT_LEDGER_ROOT)?)?;
    let exit_count = decode_u64(&need(M_EXIT_CLAIM_COUNT)?)?;
    let exit_frontier = decode_hashes(&need(M_EXIT_FRONTIER)?)?;
    let supply = SupplyCounters {
        subsidy_issued: decode_u128(&need(M_SUPPLY_SUBSIDY_ISSUED)?)?,
        coinbase_value: decode_u128(&need(M_SUPPLY_COINBASE_VALUE)?)?,
        fees_charged: decode_u128(&need(M_SUPPLY_FEES_CHARGED)?)?,
        fees_reminted: decode_u128(&need(M_SUPPLY_FEES_REMINTED)?)?,
        exit_claims: decode_u128(&need(M_SUPPLY_EXIT_CLAIMS)?)?,
        burned: decode_u128(&need(M_SUPPLY_BURNED)?)?,
    };
    supply.check_invariant()?;
    let pool_version_bytes = need(M_POOL_VERSION)?;
    if pool_version_bytes.len() != 1 {
        return Err(StorageError::CorruptState("pool.version is not one byte".into()));
    }
    let pool_version = pool_version_bytes[0];
    let recomputed = compute_state_root(
        g_pool1,
        height,
        &commit_root,
        &nf_root,
        &anchor_root,
        &immature_root,
        &exit_root,
        &supply,
        pool_version,
    );
    if recomputed != state_root {
        return Err(StorageError::CorruptState(
            "tip.state_root does not match the stored state summary".into(),
        ));
    }
    Ok(Some(StateCore {
        height,
        tip_id,
        state_root,
        work,
        commit_count,
        commit_frontier,
        commit_root,
        nf_root,
        nf_root_ref,
        nf_count,
        anchor_root,
        immature_root,
        exit_root,
        exit_count,
        exit_frontier,
        supply,
        pool_version,
    }))
}

fn put_supply(txn: &WriteTransaction, supply: &SupplyCounters) -> Result<(), StorageError> {
    tx_put(txn, TABLE_META, M_SUPPLY_SUBSIDY_ISSUED, &supply.subsidy_issued.to_le_bytes())?;
    tx_put(txn, TABLE_META, M_SUPPLY_COINBASE_VALUE, &supply.coinbase_value.to_le_bytes())?;
    tx_put(txn, TABLE_META, M_SUPPLY_FEES_CHARGED, &supply.fees_charged.to_le_bytes())?;
    tx_put(txn, TABLE_META, M_SUPPLY_FEES_REMINTED, &supply.fees_reminted.to_le_bytes())?;
    tx_put(txn, TABLE_META, M_SUPPLY_EXIT_CLAIMS, &supply.exit_claims.to_le_bytes())?;
    tx_put(txn, TABLE_META, M_SUPPLY_BURNED, &supply.burned.to_le_bytes())?;
    Ok(())
}

fn read_header<R: KvRead + ?Sized>(r: &R, block_id: &Hash) -> Result<Option<Header>, StorageError> {
    match r.get_row(TABLE_HEADERS, block_id)? {
        None => Ok(None),
        Some(bytes) => Ok(Some(Header::decode(&bytes).map_err(codec_err)?)),
    }
}

fn read_block<R: KvRead + ?Sized>(
    r: &R,
    block_id: &Hash,
    g: &Hash,
) -> Result<Option<BlockBody>, StorageError> {
    if let Some(bytes) = r.get_row(TABLE_BLOCKS, block_id)? {
        let body = BlockBody::decode(&bytes)?;
        if body.header.g != *g {
            return Err(StorageError::CorruptState(
                "stored block has a different chain id".into(),
            ));
        }
        return Ok(Some(body));
    }
    // Genesis has no body row; synthesize the coinbase-free genesis body.
    if let Some(header) = read_header(r, block_id)? {
        if header.height == 0 {
            return Ok(Some(BlockBody::genesis(header)));
        }
    }
    Ok(None)
}

fn read_full_block_raw<R: KvRead + ?Sized>(
    r: &R,
    block_id: &Hash,
    g: &Hash,
) -> Result<Option<BlockBody>, StorageError> {
    if let Some(bytes) = r.get_row(TABLE_BLOCKS, block_id)? {
        let body = BlockBody::decode(&bytes)?;
        if body.header.g != *g {
            return Err(StorageError::CorruptState(
                "stored block has a different chain id".into(),
            ));
        }
        return Ok(Some(body));
    }
    if let Some(header) = read_header(r, block_id)? {
        if header.height == 0 {
            return Ok(Some(BlockBody::genesis(header)));
        }
    }
    Ok(None)
}

fn read_full_or_stripped_block<R: KvRead + ?Sized>(
    r: &R,
    block_id: &Hash,
    g: &Hash,
) -> Result<Option<BlockBody>, StorageError> {
    if let Some(body) = read_full_block_raw(r, block_id, g)? {
        return Ok(Some(body));
    }
    if let Some(bytes) = r.get_row(TABLE_BLOCKS_STRIPPED, block_id)? {
        let body = BlockBody::decode_stripped(&bytes)?;
        if body.header.g != *g {
            return Err(StorageError::CorruptState(
                "stored stripped block has a different chain id".into(),
            ));
        }
        return Ok(Some(body));
    }
    Ok(None)
}

/// Apply the configured pruning policy at `tip_height` inside `txn`.  This is
/// called both from `connect_block` (same transaction as the new block) and
/// from explicit `Storage::prune` (one immediate transaction).  It only
/// touches canonical bodies at heights below the new floor; no consensus
/// table, tree, supply counter, header, anchor, incomplete bucket or index is
/// modified.  `pruned_below` is monotonic and is persisted with the mode in
/// the same transaction.
fn prune_in_txn(
    txn: &WriteTransaction,
    mode: PruneMode,
    tip_height: u64,
) -> Result<PruneOutcome, StorageError> {
    let current_below = match tx_get(txn, TABLE_META, M_PRUNED_BELOW)? {
        Some(bytes) => decode_u64(&bytes)?,
        None => 0,
    };
    let Some(keep_blocks) = mode.keep_blocks() else {
        return Ok(PruneOutcome {
            mode,
            pruned_below: current_below,
            blocks_pruned: 0,
        });
    };
    let target_below = if tip_height > keep_blocks {
        tip_height - keep_blocks + 1
    } else {
        0
    };
    if target_below <= current_below {
        return Ok(PruneOutcome {
            mode,
            pruned_below: current_below,
            blocks_pruned: 0,
        });
    }
    let mut blocks_pruned = 0u64;
    for height in current_below..target_below {
        if height == 0 {
            // Genesis is header-only and is never body-pruned.
            continue;
        }
        let key = height.to_le_bytes();
        let Some(block_id_bytes) = tx_get(txn, TABLE_CANONICAL_HEIGHT, &key)? else {
            // A legacy DB without the additive height index cannot be pruned
            // safely; fail closed instead of guessing or deleting bodies.
            return Err(StorageError::CorruptState(format!(
                "canonical height index missing for prune height {height}"
            )));
        };
        let block_id: Hash = block_id_bytes.try_into().map_err(|_| {
            StorageError::CorruptState("canonical height block id is not 64 bytes".into())
        })?;
        if let Some(full_bytes) = tx_get(txn, TABLE_BLOCKS, &block_id)? {
            match mode {
                PruneMode::Archive => unreachable!("Archive handled above"),
                PruneMode::Proofs { .. } => {
                    let body = BlockBody::decode(&full_bytes)?;
                    let stripped = body.with_proofs_stripped().encode()?;
                    tx_put(txn, TABLE_BLOCKS_STRIPPED, &block_id, &stripped)?;
                    tx_del(txn, TABLE_BLOCKS, &block_id)?;
                    blocks_pruned += 1;
                }
                PruneMode::Consensus { .. } => {
                    tx_del(txn, TABLE_BLOCKS, &block_id)?;
                    blocks_pruned += 1;
                }
            }
        }
        // Missing full row means a previous invocation already pruned it (or
        // it was a header-only/legacy gap); do not manufacture a body.
    }
    tx_put(
        txn,
        TABLE_META,
        M_PRUNED_BELOW,
        &target_below.to_le_bytes(),
    )?;
    tx_put(txn, TABLE_META, M_PRUNE_MODE, &mode.encode())?;
    Ok(PruneOutcome {
        mode,
        pruned_below: target_below,
        blocks_pruned,
    })
}

fn load_anchor_slots<R: KvRead + ?Sized>(
    r: &R,
) -> Result<[Option<DigestV1>; ANCHOR_RING_SLOTS], StorageError> {
    let mut slots = [None; ANCHOR_RING_SLOTS];
    for (key, value) in r.iter_rows(TABLE_ANCHORS)? {
        if key.len() != 2 || value.len() != 48 {
            return Err(StorageError::CorruptState("invalid anchor row shape".into()));
        }
        let slot = u16::from_le_bytes(key.try_into().unwrap()) as usize;
        if slot >= ANCHOR_RING_SLOTS {
            return Err(StorageError::CorruptState("anchor slot out of range".into()));
        }
        slots[slot] = Some(
            gram_pow::decode_digest_v1(&value)
                .map_err(|error| StorageError::CorruptState(format!("anchor digest: {error}")))?,
        );
    }
    Ok(slots)
}

fn load_immature_buckets<R: KvRead + ?Sized>(
    r: &R,
) -> Result<[Option<Vec<DigestV1>>; IMMATURE_BUCKETS], StorageError> {
    let mut buckets: [Option<Vec<DigestV1>>; IMMATURE_BUCKETS] = std::array::from_fn(|_| None);
    for (key, value) in r.iter_rows(TABLE_IMMATURE)? {
        if key.len() != 1 || value.is_empty() {
            return Err(StorageError::CorruptState("invalid immature bucket row shape".into()));
        }
        let bucket = key[0] as usize;
        if bucket >= IMMATURE_BUCKETS {
            return Err(StorageError::CorruptState("immature bucket out of range".into()));
        }
        let count = value[0] as usize;
        if !(1..=128).contains(&count) || value.len() != 1 + count * 48 {
            return Err(StorageError::CorruptState(
                "invalid dynamic immature bucket encoding".into(),
            ));
        }
        let mut outputs = Vec::with_capacity(count);
        for index in 0..count {
            let at = 1 + index * 48;
            outputs.push(
                gram_pow::decode_digest_v1(&value[at..at + 48]).map_err(|error| {
                    StorageError::CorruptState(format!("immature digest: {error}"))
                })?,
            );
        }
        buckets[bucket] = Some(outputs);
    }
    Ok(buckets)
}

fn encode_bucket(outputs: &[DigestV1]) -> Result<Vec<u8>, StorageError> {
    if outputs.is_empty() || outputs.len() > 128 {
        return Err(StorageError::CorruptState(
            "immature bucket count outside 1..=128".into(),
        ));
    }
    let mut out = Vec::with_capacity(1 + outputs.len() * 48);
    out.push(outputs.len() as u8);
    for digest in outputs {
        out.extend_from_slice(
            &gram_pow::encode_digest_v1(digest).expect("canonical digest by construction"),
        );
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Static validation
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct StaticInfo {
    block_fees: u64,
    coinbase_total: u64,
    exit_values: Vec<Option<u64>>,
    coinbase_commitments: Vec<DigestV1>,
}

fn validate_block_static(
    body: &BlockBody,
    g: &Hash,
    g_pool1: &DigestV1,
    enforce_pow: bool,
) -> Result<StaticInfo, StorageError> {
    let header = &body.header;
    let invalid = |message: String| StorageError::InvalidBlock(message);
    if header.version != HEADER_VERSION {
        return Err(invalid("unsupported header version".into()));
    }
    if header.g != *g {
        return Err(invalid("header chain id is not this chain's g".into()));
    }
    if header.height == 0 {
        return Err(invalid("genesis is initialized separately".into()));
    }
    if !target_is_valid(&header.target) {
        return Err(invalid("invalid target".into()));
    }
    if enforce_pow {
        match header.meets_pow() {
            Ok(true) => {}
            Ok(false) => return Err(invalid("header proof of work".into())),
            Err(error) => return Err(invalid(format!("proof of work: {error}"))),
        }
    }
    let encoded = body.encode()?;
    if encoded.len() > MAX_BLOCK_BYTES {
        return Err(invalid(format!(
            "block is {} bytes, above MAX_BLOCK_BYTES",
            encoded.len()
        )));
    }
    if body.transactions.len() > MAX_REGULAR_TXS {
        return Err(invalid("too many regular transactions".into()));
    }
    let coinbase = body
        .coinbase
        .as_ref()
        .ok_or_else(|| invalid("non-genesis block has no coinbase".into()))?;

    let mut fees = 0u64;
    let mut exit_values = Vec::with_capacity(body.transactions.len());
    let mut nullifiers: HashSet<DigestV1> = HashSet::new();
    let mut ids: HashSet<Hash> = HashSet::new();
    if !ids.insert(
        coinbase
            .coinbase_id()
            .map_err(|error| invalid(format!("coinbase id: {error}")))?,
    ) {
        return Err(invalid("duplicate coinbase id in block".into()));
    }
    for entry in &body.transactions {
        entry
            .statement
            .validate()
            .map_err(|error| invalid(format!("statement: {error}")))?;
        if field_to_digest(&entry.statement.g_pool1) != *g_pool1 {
            return Err(invalid(
                "transaction statement g_pool1 does not equal this chain's pool context".into(),
            ));
        }
        // Canonical bounded proof shape; full Plonky3 verification happens
        // only through RealProofV1Verifier at connect/store time.
        if entry.proof.len() > MAX_PROOF_V1_BYTES {
            return Err(invalid(format!(
                "proof is {} bytes, above MAX_PROOF_V1_BYTES",
                entry.proof.len()
            )));
        }
        entry
            .proof_v1()
            .map_err(|error| invalid(format!("ProofV1 decode: {error}")))?;
        let bound = gram_pow::ct_binding_digest_v1(g_pool1, &entry.ct0, &entry.ct1)
            .map_err(|error| invalid(format!("ct binding digest: {error}")))?;
        if bound != field_to_digest(&entry.statement.ct_binding_digest) {
            return Err(invalid(
                "statement.ct_binding_digest does not bind ct0/ct1".into(),
            ));
        }
        let txid = entry.txid()?;
        if !ids.insert(txid) {
            return Err(invalid("duplicate txid in block".into()));
        }
        for nf in &entry.statement.nf {
            if !nullifiers.insert(field_to_digest(nf)) {
                return Err(StorageError::DuplicateNullifier);
            }
        }
        let kind = entry.kind()?;
        match (kind, &entry.exit_openings) {
            (TxKind::Normal, None) => {
                exit_values.push(None);
            }
            (TxKind::TurnstileExit, Some(openings)) => {
                let expected_commitments = [
                    field_to_digest(&entry.statement.cm_out[0]),
                    field_to_digest(&entry.statement.cm_out[1]),
                ];
                let value = gram_pow::validate_turnstile_exit_v1(
                    g_pool1,
                    &expected_commitments,
                    openings,
                    &entry.ct0,
                    &entry.ct1,
                )
                .map_err(|error| invalid(format!("TurnstileExit: {error}")))?;
                exit_values.push(Some(value));
            }
            _ => {
                return Err(invalid(
                    "transaction kind and public exit openings are inconsistent".into(),
                ))
            }
        }
        fees = fees
            .checked_add(entry.statement.fee)
            .ok_or_else(|| invalid("transaction fee total overflow".into()))?;
    }

    // All output commitments anywhere in the block, including coinbase and
    // TurnstileExit public outputs, must be pairwise distinct.
    let mut commitments: HashSet<DigestV1> = HashSet::new();
    let mut coinbase_commitments = Vec::with_capacity(coinbase.outputs.len());
    for output in &coinbase.outputs {
        let commitment = gram_pow::note_commitment_v1(
            g_pool1,
            output.value,
            &output.pk,
            &output.rho,
            &output.rcm,
        )
        .map_err(|error| invalid(format!("coinbase commitment: {error}")))?;
        if !commitments.insert(commitment) {
            return Err(StorageError::DuplicateCommitment);
        }
        coinbase_commitments.push(commitment);
    }
    for entry in &body.transactions {
        for commitment in &entry.statement.cm_out {
            if !commitments.insert(field_to_digest(commitment)) {
                return Err(StorageError::DuplicateCommitment);
            }
        }
    }

    // pool_v1 permits under-minting: this is the actual minted value, checked
    // to be 1 <= total <= subsidy + fees, not an exact entitlement.
    let coinbase_total = gram_pow::validate_coinbase(coinbase, g_pool1, header.height, fees)
        .map_err(|error| invalid(format!("coinbase: {error}")))?;

    let ids_in_order = body.txids_in_block_order()?;
    let tx_root = gram_pow::tx_merkle_root(&ids_in_order);
    if tx_root != header.tx_root {
        return Err(invalid("tx_root does not match the body".into()));
    }
    Ok(StaticInfo {
        block_fees: fees,
        coinbase_total,
        exit_values,
        coinbase_commitments,
    })
}

// ---------------------------------------------------------------------------
// Contextual transition
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Pending {
    writes: BTreeMap<(u8, Vec<u8>), Option<Vec<u8>>>,
}

impl Pending {
    fn put(&mut self, table: u8, key: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) {
        self.writes.insert((table, key.into()), Some(value.into()));
    }
    fn del(&mut self, table: u8, key: impl Into<Vec<u8>>) {
        self.writes.insert((table, key.into()), None);
    }
}

struct Execution {
    pending: Pending,
    computed_state_root: Hash,
    new_work: U256Bytes,
    prior: StateCore,
    activated_leaves: Vec<DigestV1>,
    nullifiers_added: Vec<DigestV1>,
    exit_claims_added: Vec<Hash>,
    anchor_slot: u16,
    anchor_slot_before: Option<DigestV1>,
    immature_bucket: u8,
    immature_bucket_before: Option<Vec<DigestV1>>,
}

fn candidate_ancestor_header<R: KvRead + ?Sized>(
    r: &R,
    parent_id: &Hash,
    target_height: u64,
) -> Result<Option<Header>, StorageError> {
    let mut cursor = *parent_id;
    loop {
        let Some(header) = read_header(r, &cursor)? else { return Ok(None); };
        if header.height == target_height {
            return Ok(Some(header));
        }
        if header.height < target_height || header.height == 0 {
            return Ok(None);
        }
        cursor = header.parent_block_id;
    }
}

fn expected_target<R: KvRead + ?Sized>(
    r: &R,
    height: u64,
    parent_timestamp: u64,
    parent_id: &Hash,
) -> Result<U256Bytes, StorageError> {
    if height == 1 {
        return Ok(MAX_TARGET);
    }
    let first = r
        .get_row(TABLE_META, M_BLOCK1_TIMESTAMP)?
        .ok_or_else(|| StorageError::CorruptState("block1 timestamp missing".into()))?;
    let block1_timestamp = decode_u64(&first)?;
    let target = if height <= ASERT_ERA2_ANCHOR_HEIGHT {
        gram_pow::asert_target(height, parent_timestamp, block1_timestamp)
    } else {
        let meta = effective_asert_meta(r, parent_id)?.ok_or_else(|| StorageError::CorruptState("candidate parent ASERT metadata missing".into()))?;
        let (anchor_time, anchor_target) = meta.1.ok_or_else(|| StorageError::CorruptState("candidate parent Era-2 anchor missing".into()))?;
        asert_target_from_anchor(height, parent_timestamp, ASERT_ERA2_ANCHOR_HEIGHT, anchor_time, &anchor_target, ASERT_HALFLIFE_ERA2_SECS)
    };
    target.map_err(|error| StorageError::InvalidBlock(format!("ASERT target: {error}")))
}

fn median_time_past<R: KvRead + ?Sized>(
    r: &R,
    parent_id: &Hash,
) -> Result<Vec<u64>, StorageError> {
    let mut previous = Vec::with_capacity(11);
    let mut cursor = *parent_id;
    while previous.len() < 11 {
        let header = read_header(r, &cursor)?
            .ok_or_else(|| StorageError::CorruptState("ancestor header missing".into()))?;
        previous.push(header.timestamp);
        if header.height == 0 {
            break;
        }
        cursor = header.parent_block_id;
    }
    Ok(previous)
}

fn execute_block<R: KvRead + ?Sized>(
    r: &R,
    g_pool1: &DigestV1,
    body: &BlockBody,
    static_info: &StaticInfo,
) -> Result<Execution, StorageError> {
    let invalid = |message: String| StorageError::InvalidBlock(message);
    let prior = load_state(r, g_pool1)?.ok_or(StorageError::NotInitialized)?;
    let header = &body.header;
    let height = header.height;
    if header.parent_block_id != prior.tip_id {
        return Err(invalid("parent is not the current tip".into()));
    }
    if prior.height.checked_add(1) != Some(height) {
        return Err(invalid("height is not tip height + 1".into()));
    }
    let parent = read_header(r, &prior.tip_id)?
        .ok_or_else(|| StorageError::CorruptState("tip header missing".into()))?;

    let expected = expected_target(r, height, parent.timestamp, &prior.tip_id)?;
    if header.target != expected {
        return Err(invalid("target does not equal the ASERT target".into()));
    }
    let previous = median_time_past(r, &prior.tip_id)?;
    if !validate_mtp(header.timestamp, &previous) {
        return Err(invalid("timestamp is not strictly above MTP".into()));
    }

    let coinbase = body
        .coinbase
        .as_ref()
        .ok_or_else(|| invalid("non-genesis block has no coinbase".into()))?;

    let slots_before = load_anchor_slots(r)?;
    let buckets_before = load_immature_buckets(r)?;
    let lower = height.saturating_sub(ANCHOR_WINDOW);
    let anchor_ok = |anchor: &DigestV1| -> bool {
        (lower..height).any(|ancestor_height| {
            slots_before[(ancestor_height % ANCHOR_WINDOW) as usize] == Some(*anchor)
        })
    };
    for entry in &body.transactions {
        if !anchor_ok(&field_to_digest(&entry.statement.anchor_root)) {
            return Err(invalid(format!(
                "transaction anchor is not a post-block root of the parent's last {ANCHOR_WINDOW} heights"
            )));
        }
    }

    // Immature activation happens at the start of a block before regular txs.
    let bucket_idx = (height % IMMATURE_BUCKETS as u64) as usize;
    let immature_bucket_before = buckets_before[bucket_idx].clone();
    let mut buckets = buckets_before;
    let mut tree = CommitmentTree::new(
        g_pool1,
        prior.commit_count,
        prior.commit_frontier,
        prior.commit_root,
    );
    let mut activated_leaves: Vec<DigestV1> = Vec::new();
    if height > MATURITY {
        let outputs = buckets[bucket_idx].take().ok_or_else(|| {
            StorageError::CorruptState(format!(
                "immature bucket {bucket_idx} missing at activation height {height}"
            ))
        })?;
        for commitment in &outputs {
            tree.append(commitment)?;
            activated_leaves.push(*commitment);
        }
    }

    // Every commitment in the block (coinbase, Normal outputs, Exit outputs)
    // must be absent from the active set, the still-immature buckets and the
    // commitments just activated in this block.  Pairwise block uniqueness was
    // checked in static validation.
    let activated_set: HashSet<DigestV1> = activated_leaves.iter().copied().collect();
    let mut pending_immature: HashSet<DigestV1> = HashSet::new();
    for bucket in buckets.iter().flatten() {
        for commitment in bucket {
            pending_immature.insert(*commitment);
        }
    }
    let mut block_outputs: Vec<DigestV1> = static_info.coinbase_commitments.clone();
    for entry in &body.transactions {
        block_outputs.push(field_to_digest(&entry.statement.cm_out[0]));
        block_outputs.push(field_to_digest(&entry.statement.cm_out[1]));
    }
    for commitment in &block_outputs {
        if r.get_row(TABLE_COMMITMENT_INDEX, &crate::trees::digest_raw(commitment))?
            .is_some()
            || activated_set.contains(commitment)
            || pending_immature.contains(commitment)
        {
            return Err(StorageError::DuplicateCommitment);
        }
    }
    drop(activated_set);

    let mut pending = Pending::default();
    let reader = |key: &[u8]| -> Result<Option<Vec<u8>>, StorageError> {
        r.get_row(TABLE_SMT_NODES, key)
    };
    let mut trie = NfTrie::new(prior.nf_root_ref, &reader);
    let mut exit_tree = ExitTree::new(prior.exit_count, prior.exit_frontier, prior.exit_root);
    let mut nullifiers_added: Vec<DigestV1> = Vec::new();
    let mut exit_claims_added: Vec<Hash> = Vec::new();
    let mut exit_total: u128 = 0;
    let mut fees_total: u64 = 0;

    for (index, entry) in body.transactions.iter().enumerate() {
        let txid = entry.txid()?;
        // V1-5 O(1) canonical confirmation index.  Before-images restore it
        // exactly on rollback/reorg because it is an undoable state table.
        pending.put(ID_CONFIRMED_TXIDS, txid.to_vec(), vec![1u8]);
        for nf in &entry.statement.nf {
            let nf = field_to_digest(nf);
            if r.get_row(TABLE_NULLIFIERS, &crate::trees::digest_raw(&nf))?
                .is_some()
            {
                return Err(StorageError::DuplicateNullifier);
            }
        }
        for nf in &entry.statement.nf {
            let nf = field_to_digest(nf);
            trie.insert(&nf)?;
            nullifiers_added.push(nf);
            pending.put(ID_NULLIFIERS, crate::trees::digest_raw(&nf).to_vec(), vec![1u8]);
        }
        match entry.kind()? {
            TxKind::Normal => {
                tree.append(&field_to_digest(&entry.statement.cm_out[0]))?;
                tree.append(&field_to_digest(&entry.statement.cm_out[1]))?;
            }
            TxKind::TurnstileExit => {
                let expected_commitments = [
                    field_to_digest(&entry.statement.cm_out[0]),
                    field_to_digest(&entry.statement.cm_out[1]),
                ];
                let openings = entry.exit_openings.as_ref().ok_or_else(|| {
                    invalid("TurnstileExit is missing public exit openings".into())
                })?;
                let value = gram_pow::validate_turnstile_exit_v1(
                    g_pool1,
                    &expected_commitments,
                    openings,
                    &entry.ct0,
                    &entry.ct1,
                )
                .map_err(|error| invalid(format!("TurnstileExit: {error}")))?;
                if static_info.exit_values.get(index).copied().flatten() != Some(value) {
                    return Err(StorageError::CorruptState(
                        "static exit value does not match revalidation".into(),
                    ));
                }
                if r.get_row(TABLE_EXIT_CLAIMS, &txid)?.is_some() {
                    return Err(invalid("duplicate exit claim txid".into()));
                }
                let claim = ExitClaim::from_openings(
                    g_pool1,
                    txid,
                    height,
                    openings,
                    value,
                    field_to_digest(&entry.statement.nf[0]),
                    field_to_digest(&entry.statement.nf[1]),
                )?;
                exit_tree.append(&claim)?;
                exit_total = exit_total
                    .checked_add(value as u128)
                    .ok_or_else(|| StorageError::SupplyInvariant("exit total overflow".into()))?;
                exit_claims_added.push(txid);
                pending.put(ID_EXIT_CLAIMS, txid.to_vec(), claim.encode()?);
            }
        }
        fees_total = fees_total
            .checked_add(entry.statement.fee)
            .ok_or_else(|| invalid("transaction fee total overflow".into()))?;
    }
    if fees_total != static_info.block_fees {
        return Err(invalid("fee total changed during execution".into()));
    }
    let coinbase_total = gram_pow::validate_coinbase(coinbase, g_pool1, height, fees_total)
        .map_err(|error| invalid(format!("coinbase: {error}")))?;
    if coinbase_total != static_info.coinbase_total {
        return Err(StorageError::CorruptState(
            "coinbase total changed during execution".into(),
        ));
    }

    if buckets[bucket_idx].is_some() {
        return Err(StorageError::CorruptState(
            "immature bucket should be empty before storing the new coinbase".into(),
        ));
    }
    if static_info.coinbase_commitments.len() != coinbase.outputs.len() {
        return Err(StorageError::CorruptState(
            "static coinbase commitment list has the wrong length".into(),
        ));
    }
    let new_bucket = static_info.coinbase_commitments.clone();
    // V1-5 O(1) immature-coinbase refcount index.  The bucket leaving the
    // 100-block window is decremented for every commitment (all outputs, in
    // any 1..=128 cardinality), then the new coinbase's outputs increment.
    // Counts are kept as canonical u64 LE; zero-count rows are removed.
    if let Some(old_outputs) = &immature_bucket_before {
        for commitment in old_outputs {
            let raw = crate::trees::digest_raw(commitment);
            let current = match r.get_row(TABLE_IMMATURE_INDEX, &raw)? {
                Some(bytes) => decode_u64(&bytes)?,
                None => 0,
            };
            if current == 0 {
                return Err(StorageError::CorruptState(format!(
                    "immature commitment refcount underflow at height {height}"
                )));
            }
            if current == 1 {
                pending.del(ID_IMMATURE_INDEX, raw);
            } else {
                pending.put(
                    ID_IMMATURE_INDEX,
                    raw,
                    (current - 1).to_le_bytes().to_vec(),
                );
            }
        }
    }
    for commitment in &new_bucket {
        let raw = crate::trees::digest_raw(commitment);
        let current = match r.get_row(TABLE_IMMATURE_INDEX, &raw)? {
            Some(bytes) => decode_u64(&bytes)?,
            None => 0,
        };
        let next = current
            .checked_add(1)
            .ok_or_else(|| StorageError::CorruptState("immature refcount overflow".into()))?;
        pending.put(ID_IMMATURE_INDEX, raw, next.to_le_bytes().to_vec());
    }
    pending.put(
        ID_IMMATURE,
        vec![bucket_idx as u8],
        encode_bucket(&new_bucket)?,
    );
    buckets[bucket_idx] = Some(new_bucket);
    let immature_root = immature_queue_root(&buckets);

    let anchor_slot = (height % ANCHOR_WINDOW) as u16;
    let anchor_slot_before = slots_before[anchor_slot as usize];
    let mut new_slots = slots_before;
    new_slots[anchor_slot as usize] = Some(tree.root);
    let anchor_root = trees::anchor_ring_root(&new_slots);
    pending.put(
        ID_ANCHORS,
        anchor_slot.to_le_bytes().to_vec(),
        crate::trees::digest_raw(&tree.root).to_vec(),
    );

    // Supply counters, all checked.
    let subsidy = subsidy_atoms(height) as u128;
    let mut supply = prior.supply;
    supply.subsidy_issued = supply
        .subsidy_issued
        .checked_add(subsidy)
        .ok_or_else(|| StorageError::SupplyInvariant("subsidy overflow".into()))?;
    supply.coinbase_value = supply
        .coinbase_value
        .checked_add(coinbase_total as u128)
        .ok_or_else(|| StorageError::SupplyInvariant("coinbase value overflow".into()))?;
    supply.fees_charged = supply
        .fees_charged
        .checked_add(fees_total as u128)
        .ok_or_else(|| StorageError::SupplyInvariant("fees charged overflow".into()))?;
    supply.fees_reminted = supply
        .fees_reminted
        .checked_add(fees_total as u128)
        .ok_or_else(|| StorageError::SupplyInvariant("fees reminted overflow".into()))?;
    supply.exit_claims = supply
        .exit_claims
        .checked_add(exit_total)
        .ok_or_else(|| StorageError::SupplyInvariant("exit claims overflow".into()))?;
    // Under-minting: subsidy + fees - actual minted is cumulative unclaimed
    // entitlement, tracked in `burned` so the conservation law stays exact.
    let entitlement = subsidy
        .checked_add(fees_total as u128)
        .ok_or_else(|| StorageError::SupplyInvariant("entitlement overflow".into()))?;
    let actual = coinbase_total as u128;
    if actual > entitlement {
        return Err(StorageError::InvalidBlock(
            "coinbase actual minted sum exceeds subsidy + fees".into(),
        ));
    }
    supply.burned = supply
        .burned
        .checked_add(entitlement - actual)
        .ok_or_else(|| StorageError::SupplyInvariant("unclaimed overflow".into()))?;
    let pool_value = supply.check_invariant()?;

    let computed_state_root = compute_state_root(
        g_pool1,
        height,
        &tree.root,
        &trie.root.hash,
        &anchor_root,
        &immature_root,
        &exit_tree.root,
        &supply,
        1,
    );

    let delta_work = block_work(&header.target)
        .map_err(|error| invalid(format!("work: {error}")))?;
    let new_work = add_work(&prior.work, &delta_work);
    let block_id = header.block_id();
    pending.put(
        ID_CANONICAL_HEIGHT,
        height.to_le_bytes().to_vec(),
        block_id.to_vec(),
    );

    // Pending writes: state tables/meta only.  Header/body/work/undo/proof rows
    // are written by `apply_execution` alongside these.
    for (level, index, digest) in &tree.node_writes {
        pending.put(
            ID_COMMITMENT_NODES,
            commitment_node_key(*level, *index),
            crate::trees::digest_raw(digest).to_vec(),
        );
    }
    for (index, commitment) in &tree.leaf_writes {
        let raw = crate::trees::digest_raw(commitment).to_vec();
        pending.put(ID_COMMITMENT_LEAVES, index_key(*index), raw.clone());
        pending.put(ID_COMMITMENT_INDEX, raw, index_key(*index));
    }
    pending.put(
        ID_COMMITMENT_FRONTIER,
        FRONTIER_KEY.to_vec(),
        encode_digests(&tree.frontier),
    );
    pending.put(ID_META, M_COMMITMENT_COUNT.to_vec(), tree.count.to_le_bytes().to_vec());
    pending.put(
        ID_META,
        M_COMMITMENT_ROOT.to_vec(),
        crate::trees::digest_raw(&tree.root).to_vec(),
    );
    for (key, value) in &trie.nodes {
        pending.put(ID_SMT_NODES, key.clone(), value.clone());
    }
    pending.put(ID_META, M_NULLIFIER_ROOT.to_vec(), trie.root.hash.to_vec());
    pending.put(ID_META, M_NULLIFIER_ROOT_REF.to_vec(), trie.root.encode());
    pending.put(
        ID_META,
        M_NULLIFIER_COUNT.to_vec(),
        (prior.nf_count + nullifiers_added.len() as u64)
            .to_le_bytes()
            .to_vec(),
    );
    pending.put(ID_META, M_ANCHOR_RING_ROOT.to_vec(), anchor_root.to_vec());
    pending.put(ID_META, M_IMMATURE_ROOT.to_vec(), immature_root.to_vec());
    pending.put(ID_META, M_EXIT_LEDGER_ROOT.to_vec(), exit_tree.root.to_vec());
    pending.put(
        ID_META,
        M_EXIT_CLAIM_COUNT.to_vec(),
        exit_tree.count.to_le_bytes().to_vec(),
    );
    pending.put(
        ID_META,
        M_EXIT_FRONTIER.to_vec(),
        encode_hashes(&exit_tree.frontier),
    );
    for (key, value) in [
        (M_SUPPLY_SUBSIDY_ISSUED, supply.subsidy_issued),
        (M_SUPPLY_COINBASE_VALUE, supply.coinbase_value),
        (M_SUPPLY_FEES_CHARGED, supply.fees_charged),
        (M_SUPPLY_FEES_REMINTED, supply.fees_reminted),
        (M_SUPPLY_EXIT_CLAIMS, supply.exit_claims),
        (M_SUPPLY_BURNED, supply.burned),
    ] {
        pending.put(ID_META, key.to_vec(), value.to_le_bytes().to_vec());
    }
    pending.put(ID_META, M_POOL_VERSION.to_vec(), vec![1u8]);
    if height == 1 {
        pending.put(
            ID_META,
            M_BLOCK1_TIMESTAMP.to_vec(),
            header.timestamp.to_le_bytes().to_vec(),
        );
    }
    pending.put(ID_META, M_TIP_HEIGHT.to_vec(), height.to_le_bytes().to_vec());
    pending.put(ID_META, M_TIP_ID.to_vec(), block_id.to_vec());
    pending.put(
        ID_META,
        M_TIP_STATE_ROOT.to_vec(),
        computed_state_root.to_vec(),
    );
    pending.put(ID_META, M_TIP_WORK.to_vec(), new_work.to_vec());
    let _ = pool_value;

    Ok(Execution {
        pending,
        computed_state_root,
        new_work,
        prior,
        activated_leaves,
        nullifiers_added,
        exit_claims_added,
        anchor_slot,
        anchor_slot_before,
        immature_bucket: bucket_idx as u8,
        immature_bucket_before,
    })
}

/// Apply all buffered state writes, recording before-images, then write the
/// header/body/work rows and encode the checksummed undo in the same
/// transaction.  The caller commits.
fn apply_execution(
    txn: &WriteTransaction,
    body: &BlockBody,
    execution: &Execution,
) -> Result<UndoBlock, StorageError> {
    let mut before_images = Vec::with_capacity(execution.pending.writes.len());
    for ((table_id, key), value) in &execution.pending.writes {
        if !is_state_table(*table_id) {
            return Err(StorageError::CorruptState(
                "attempt to put a non-state table into block state writes".into(),
            ));
        }
        let definition = table_for_id(*table_id)
            .ok_or_else(|| StorageError::CorruptState("unknown state table id".into()))?;
        let old = tx_get(txn, definition, key)?;
        before_images.push(BeforeImage {
            table: *table_id,
            key: key.clone(),
            prior: old,
        });
        match value {
            Some(value) => tx_put(txn, definition, key, value)?,
            None => tx_del(txn, definition, key)?,
        }
    }
    let prior = &execution.prior;
    let nullifier_nodes_before = before_images
        .iter()
        .filter(|image| image.table == ID_SMT_NODES)
        .map(|image| RawBefore {
            key: image.key.clone(),
            prior: image.prior.clone(),
        })
        .collect();
    let undo = UndoBlock {
        block_id: body.header.block_id(),
        block_height: body.header.height,
        prior_tip: prior.tip_id,
        prior_height: prior.height,
        prior_cumulative_work: prior.work,
        prior_state_root: prior.state_root,
        prior_commitment_leaf_count: prior.commit_count,
        prior_commitment_frontier: prior.commit_frontier,
        prior_commitment_root: prior.commit_root,
        prior_nullifier_root: prior.nf_root,
        prior_nullifier_root_ref: prior.nf_root_ref.encode(),
        nullifiers_added: execution.nullifiers_added.clone(),
        nullifier_nodes_before,
        prior_anchor_ring_root: prior.anchor_root,
        anchor_slots_before: vec![AnchorSlotBefore {
            slot: execution.anchor_slot,
            prior: execution.anchor_slot_before,
        }],
        prior_immature_root: prior.immature_root,
        immature_buckets_before: vec![ImmatureBucketBefore {
            bucket: execution.immature_bucket,
            prior: execution.immature_bucket_before.clone(),
        }],
        prior_exit_ledger_root: prior.exit_root,
        prior_exit_claim_count: prior.exit_count,
        prior_exit_frontier: prior.exit_frontier,
        exit_claims_added: execution.exit_claims_added.clone(),
        prior_supply: prior.supply,
        prior_pool_version: prior.pool_version,
        activated_leaves: execution.activated_leaves.clone(),
        state_before: before_images,
    };
    let block_id = body.header.block_id();
    tx_put(txn, TABLE_UNDO, &block_id, &undo.encode_checked())?;
    let parent_header = read_header(txn, &body.header.parent_block_id)?.ok_or_else(|| StorageError::MissingBlock(body.header.parent_block_id))?;
    let meta = child_asert_meta(txn, &body.header.parent_block_id, &parent_header, &body.header)?;
    tx_put(txn, TABLE_HEADERS, &block_id, &body.header.encode())?;
    write_asert_meta(txn, &block_id, meta)?;
    let encoded = body.encode()?;
    tx_put(txn, TABLE_BLOCKS, &block_id, &encoded)?;
    tx_put(txn, TABLE_WORK, &block_id, &execution.new_work)?;
    Ok(undo)
}

fn rollback_tip_in_txn(
    txn: &WriteTransaction,
    g_pool1: &DigestV1,
) -> Result<(UndoBlock, StateCore), StorageError> {
    let current = load_state(txn, g_pool1)?.ok_or(StorageError::NotInitialized)?;
    if current.height == 0 {
        return Err(StorageError::CannotRollback);
    }
    let raw = tx_get(txn, TABLE_UNDO, &current.tip_id)?
        .ok_or_else(|| StorageError::CorruptUndo("undo record missing for tip".into()))?;
    let undo = UndoBlock::decode_checked(&raw)?;
    if undo.block_id != current.tip_id || undo.block_height != current.height {
        return Err(StorageError::CorruptUndo(
            "undo record does not describe the current tip".into(),
        ));
    }
    if undo.prior_height.checked_add(1) != Some(current.height) {
        return Err(StorageError::CorruptUndo(
            "undo prior height is inconsistent".into(),
        ));
    }
    for image in undo.state_before.iter().rev() {
        if !is_state_table(image.table) {
            return Err(StorageError::CorruptUndo(
                "undo before-image references a non-state table".into(),
            ));
        }
        let definition = table_for_id(image.table)
            .ok_or_else(|| StorageError::CorruptUndo("unknown table id in undo".into()))?;
        match &image.prior {
            Some(value) => tx_put(txn, definition, &image.key, value)?,
            None => tx_del(txn, definition, &image.key)?,
        }
    }
    let restored = load_state(txn, g_pool1)?.ok_or_else(|| {
        StorageError::CorruptUndo("state is uninitialized after applying undo".into())
    })?;
    if restored.tip_id != undo.prior_tip
        || restored.height != undo.prior_height
        || restored.state_root != undo.prior_state_root
        || restored.work != undo.prior_cumulative_work
        || restored.commit_count != undo.prior_commitment_leaf_count
        || restored.commit_frontier != undo.prior_commitment_frontier
        || restored.commit_root != undo.prior_commitment_root
        || restored.nf_root != undo.prior_nullifier_root
        || restored.anchor_root != undo.prior_anchor_ring_root
        || restored.immature_root != undo.prior_immature_root
        || restored.exit_root != undo.prior_exit_ledger_root
        || restored.exit_count != undo.prior_exit_claim_count
        || restored.exit_frontier != undo.prior_exit_frontier
        || restored.supply != undo.prior_supply
        || restored.pool_version != undo.prior_pool_version
    {
        return Err(StorageError::CorruptUndo(
            "undo before-images do not restore the recorded prior summary".into(),
        ));
    }
    Ok((undo, restored))
}

// ---------------------------------------------------------------------------
// Proof verification records
// ---------------------------------------------------------------------------

/// Production proof verifier for `pool_v1`.  It calls the frozen circuit
/// crate's real `verify_spend_v1` directly; there is no mock implementation,
/// no default feature bypass, and no alternate verifier entry point in this
/// crate.  (The optional `test-utils` feature only relaxes Argon2d PoW for
/// long storage chains; it never relaxes STARK verification.)
#[derive(Clone, Copy, Debug, Default)]
pub struct RealProofV1Verifier;

impl RealProofV1Verifier {
    pub fn verify(
        &self,
        statement: &StatementV1,
        proof: &gram_circuit_v1::ProofV1,
    ) -> Result<(), gram_circuit_v1::VerifyError> {
        verify_spend_v1(statement, proof)
    }
}

/// Composite receipt record: version 2 || kind || SHA-512(statement bytes ||
/// canonical ProofV1 bytes).  The verified-proof table key is
/// `txid(64) || this_record(66)`, so two valid proofs P1 != P2 for the same
/// proof-independent txid occupy distinct rows and both bind their statement.
fn proof_record(entry: &BlockTransaction) -> Result<[u8; 66], StorageError> {
    let statement = entry.statement_bytes()?;
    let kind = entry.kind()?;
    let mut hasher = Sha512::new();
    hasher.update(statement);
    hasher.update(&entry.proof);
    let digest = hasher.finalize();
    let mut out = [0u8; 66];
    out[0] = crate::types::RECORD_VERSION;
    out[1] = kind as u8;
    out[2..].copy_from_slice(&digest);
    Ok(out)
}

fn verify_block_proofs(body: &BlockBody) -> Result<(), StorageError> {
    let verifier = RealProofV1Verifier;
    for entry in &body.transactions {
        entry
            .statement
            .validate()
            .map_err(|error| StorageError::ProofRejected(format!("invalid statement: {error}")))?;
        if entry.proof.len() > MAX_PROOF_V1_BYTES {
            return Err(StorageError::ProofRejected(
                "proof length exceeds MAX_PROOF_V1_BYTES".into(),
            ));
        }
        let proof = ProofV1::decode(&entry.proof)
            .map_err(|error| StorageError::ProofRejected(format!("ProofV1 decode: {error}")))?;
        verifier
            .verify(&entry.statement, &proof)
            .map_err(|error| StorageError::ProofRejected(format!("{error}")))?;
    }
    Ok(())
}

fn write_verified_proofs(txn: &WriteTransaction, body: &BlockBody) -> Result<(), StorageError> {
    for entry in &body.transactions {
        let txid = entry.txid()?;
        let record = proof_record(entry)?;
        let key = proof_key(&txid, &record);
        tx_put(txn, TABLE_VERIFIED_PROOFS, &key, &record)?;
    }
    Ok(())
}

/// Verified-proof rows are keyed by the full effect/proof tuple: the txid
/// alone is not unique across proof bytes (the proof is outside the txid
/// preimage).  The record contains the proof kind and a SHA-512 over the
/// canonical statement and proof bytes.
fn proof_key(txid: &Hash, record: &[u8; 66]) -> Vec<u8> {
    let mut key = Vec::with_capacity(64 + 66);
    key.extend_from_slice(txid);
    key.extend_from_slice(record);
    key
}

fn ensure_verified(txn: &WriteTransaction, body: &BlockBody) -> Result<(), StorageError> {
    for entry in &body.transactions {
        let txid = entry.txid()?;
        let expected = proof_record(entry)?;
        let key = proof_key(&txid, &expected);
        let stored = tx_get(txn, TABLE_VERIFIED_PROOFS, &key)?;
        if stored.as_deref() != Some(expected.as_slice()) {
            return Err(StorageError::ProofRejected(format!(
                "persisted block transaction {txid:02x?} has no matching verified proof record"
            )));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Reorg journal helpers
// ---------------------------------------------------------------------------

fn read_journal(rt: &ReadTransaction) -> Result<Option<ReorgJournal>, StorageError> {
    match read_get(rt, TABLE_REORG_JOURNAL, JOURNAL_KEY)? {
        Some(bytes) => Ok(Some(ReorgJournal::decode_checked(&bytes)?)),
        None => Ok(None),
    }
}

fn write_journal(txn: &WriteTransaction, journal: &ReorgJournal) -> Result<(), StorageError> {
    tx_put(
        txn,
        TABLE_REORG_JOURNAL,
        JOURNAL_KEY,
        &journal.encode_checked(),
    )
}

/// Deterministic target-branch failures (contextual state, proof provenance,
/// supply, duplicate effects or malformed persisted target data) trigger the
/// durable poison-abort fallback.  Database, journal, failpoint and lifecycle
/// errors are infrastructure errors and must propagate without mutating the
/// plan.
fn is_target_validation_failure(error: &StorageError) -> bool {
    matches!(
        error,
        StorageError::InvalidInput(_)
            | StorageError::InvalidBlock(_)
            | StorageError::ProofRejected(_)
            | StorageError::SupplyInvariant(_)
            | StorageError::DuplicateNullifier
            | StorageError::DuplicateCommitment
            | StorageError::CorruptState(_)
            | StorageError::MissingBlock(_)
            | StorageError::Codec(_)
    )
}

fn poison_abort_error(journal: &ReorgJournal, reason: &str) -> StorageError {
    StorageError::InvalidBlock(format!(
        "poisoned reorg target {:02x?} rejected; restored original honest tip {:02x?} \
         through the common ancestor {:02x?} and cleared the journal: {reason}",
        &journal.target_tip[..8],
        &journal.from_tip[..8],
        &journal.common_ancestor[..8],
    ))
}

fn is_ancestor<R: KvRead + ?Sized>(
    r: &R,
    ancestor: Hash,
    descendant: Hash,
) -> Result<bool, StorageError> {
    let mut cursor = descendant;
    loop {
        if cursor == ancestor {
            return Ok(true);
        }
        let header = match read_header(r, &cursor)? {
            Some(header) => header,
            None => return Ok(false),
        };
        if header.height == 0 {
            return Ok(false);
        }
        cursor = header.parent_block_id;
    }
}

/// Canonical path of block IDs from the child of `ancestor` through `target`.
/// Verifies every parent link and contiguous height.  Returns an empty path
/// when `ancestor == target`.
fn target_path<R: KvRead + ?Sized>(
    r: &R,
    ancestor: Hash,
    target: Hash,
) -> Result<Vec<Hash>, StorageError> {
    let ancestor_header = read_header(r, &ancestor)?.ok_or(StorageError::MissingBlock(ancestor))?;
    let mut cursor = target;
    let mut reversed = Vec::new();
    let mut seen: HashSet<Hash> = HashSet::new();
    while cursor != ancestor {
        if !seen.insert(cursor) {
            return Err(StorageError::InvalidInput("cycle in block parent links".into()));
        }
        let header = read_header(r, &cursor)?.ok_or(StorageError::MissingBlock(cursor))?;
        reversed.push(cursor);
        if header.height == 0 {
            return Err(StorageError::InvalidInput(
                "target branch does not descend from the common ancestor".into(),
            ));
        }
        cursor = header.parent_block_id;
    }
    reversed.reverse();
    for (index, id) in reversed.iter().enumerate() {
        let header = read_header(r, id)?.ok_or(StorageError::MissingBlock(*id))?;
        let expected = ancestor_header
            .height
            .checked_add(index as u64 + 1)
            .ok_or_else(|| StorageError::InvalidInput("height overflow".into()))?;
        if header.height != expected {
            return Err(StorageError::InvalidInput(
                "target branch heights are not contiguous".into(),
            ));
        }
    }
    Ok(reversed)
}

#[cfg(test)]
mod r2_high3_legacy_asert_tests {
    use super::*;
    use crate::schema::BytesTable;
    use redb::TableHandle;
    use std::collections::HashMap;

    /// Minimal in-memory KvRead fixture: keys are unique across the header and
    /// meta maps, so table identity does not matter for this single derivation
    /// path. No storage rows are mutated; this models a legacy DB that has
    /// headers at 1, 1,051,200 and the META block-1 timestamp, but is missing
    /// the additive TABLE_HEADER_ASERT row for height 1,051,200.
    struct LegacyFixture {
        headers: HashMap<Vec<u8>, Vec<u8>>,
        meta: HashMap<Vec<u8>, Vec<u8>>,
    }

    impl KvRead for LegacyFixture {
        fn get_row(
            &self,
            definition: BytesTable,
            key: &[u8],
        ) -> Result<Option<Vec<u8>>, StorageError> {
            if definition.name() == TABLE_HEADERS.name() {
                Ok(self.headers.get(key).cloned())
            } else if definition.name() == TABLE_META.name() {
                Ok(self.meta.get(key).cloned())
            } else {
                // TABLE_HEADER_ASERT is deliberately empty (legacy DB).
                Ok(None)
            }
        }
        fn iter_rows(
            &self,
            _definition: BytesTable,
        ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, StorageError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn legacy_db_without_asert_row_at_anchor_height_derives_height_1051201_target() {
        let g = [0x42u8; 64];
        let genesis_time = 1_700_000_000u64;
        let block1_time = genesis_time + 120;
        let anchor = ASERT_ERA2_ANCHOR_HEIGHT;
        // The anchor's parent is block 1 in this compact fixture: the legacy
        // walk only follows parent IDs, so it needs no intermediate headers.
        let anchor_time = block1_time + 120 * (anchor - 1);
        let anchor_target = MAX_TARGET;

        let genesis = Header::new(
            g,
            0,
            [0u8; 64],
            genesis_time,
            MAX_TARGET,
            [0u8; 64],
            [0u8; 64],
        );
        let block1 = Header::new(
            g,
            1,
            genesis.block_id(),
            block1_time,
            MAX_TARGET,
            [0u8; 64],
            [0u8; 64],
        );
        let anchor_header = Header::new(
            g,
            anchor,
            block1.block_id(),
            anchor_time,
            anchor_target,
            [0u8; 64],
            [0u8; 64],
        );
        let anchor_id = anchor_header.block_id();

        let mut headers: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
        for header in [&genesis, &block1, &anchor_header] {
            headers.insert(header.block_id().to_vec(), header.encode().to_vec());
        }
        let mut meta: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
        meta.insert(M_BLOCK1_TIMESTAMP.to_vec(), block1_time.to_le_bytes().to_vec());
        let fixture = LegacyFixture { headers, meta };

        // The additive per-header row is absent (legacy DB).
        assert!(read_asert_meta(&fixture, &anchor_id).unwrap().is_none());

        // Pre-fix this returned Some((block1_time, None)) because of the <=
        // off-by-one; expected_target then failed with CorruptState
        // "candidate parent Era-2 anchor missing" for height 1,051,201.
        let derived = derive_legacy_asert_meta(&fixture, &anchor_id)
            .expect("legacy derivation must not error")
            .expect("anchor header exists");
        assert_eq!(derived.0, block1_time);
        assert_eq!(derived.1, Some((block1_time, anchor_target)));

        let parent_time = anchor_time + 120;
        let target = expected_target(&fixture, anchor + 1, parent_time, &anchor_id)
            .expect("height 1,051,201 legacy target must compute without CorruptState");
        let expected = asert_target_from_anchor(
            anchor + 1,
            parent_time,
            anchor,
            block1_time,
            &anchor_target,
            ASERT_HALFLIFE_ERA2_SECS,
        )
        .expect("reference ASERT target");
        assert_eq!(target, expected);
    }
}

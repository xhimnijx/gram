//! Phase V1-3 reorg-safe `pool_v1` wallet state.
//!
//! The wallet consumes canonical `gram-storage` blocks, keeps the complete
//! depth-32 Poseidon1 commitment log (so witnesses can be rebuilt after any
//! reorg), tracks public coinbase openings, Normal outputs, nullifier spends,
//! activations, exits and pending spends, and asks a pluggable prover for a
//! fresh `pool_v1` proof whenever an anchor is orphaned or ages out of the
//! 2,000-block window.  `RealSpendProverV1` calls the frozen
//! `gram_circuit_v1::prove_spend_v1` directly; there is no mock default.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::Path;

use gram_circuit_v1::native::{hash_leaf_v1, hash_node_v1, WitnessV1};
use gram_circuit_v1::types::{StatementV1, Val, FEE_MAX};
use gram_circuit_v1::{prove_spend_v1, MAX_PROOF_V1_BYTES};
use gram_crypto::ml_kem::MlKemKeyPair;
use gram_crypto::os_random;
use gram_crypto::{ML_KEM_1024_PRIVATE_KEY_LEN, ML_KEM_1024_PUBLIC_KEY_LEN};
use gram_pow::{
    add_work, block_work, classify_tx_kind_v1, ct_binding_digest_v1,
    exit_openings_digest_v1, hash_pool_v1, note_commitment_v1,
    turnstile_exit_ciphertext_v1, validate_coinbase, validate_normal_ciphertext_v1,
    validate_turnstile_exit_v1, DigestV1, ExitOpeningV1, TxKindV1, ANCHOR_WINDOW,
    CT_V1_LEN, MATURITY_BLOCKS,
};
use gram_storage::{commitment_empty_roots, BlockBody, BlockTransaction, Storage, TxKind};
use gram_types::Hash;
use p3_field::PrimeCharacteristicRing;
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};
use zeroize::Zeroizing;

use crate::{
    canonical_words_v1, digest_to_field_v1, encrypt_note_v1, encrypt_zero_value_self_output_v1,
    field_to_digest_v1,
    fresh_dummy_input_v1, value_limbs_v1, words_to_field_v1, AddressBundle, DummyInputV1,
    EncryptedNoteV1, ScanTelemetry, WalletError, WalletKeys,
};
use crate::encsnap::{open_encrypted_snapshot_v1, seal_encrypted_snapshot_v1};
use crate::memo::{verify_outgoing_record_against_tx_v1, OutgoingPaymentRecord};
use crate::mnemonic::{
    master_key_v1, parse_mnemonic_v1, Argon2ParamsV1, ARGON2_PRODUCTION_V1,
};
use crate::payment::PaymentProofV1;

pub const DEFAULT_NORMAL_CONFIRMATIONS: u64 = 6;
pub const COINBASE_WALLET_CONFIRMATIONS: u64 = 6;
pub const COINBASE_ACTIVATION_DELAY: u64 = MATURITY_BLOCKS;

const WALLET_STATE_TABLE: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("gram-wallet/v1/pow_state");
const WALLET_STATE_KEY: &[u8] = b"state";
const STATE_MAGIC: &[u8] = b"GRAMWALLETPOWV1";

// ---------------------------------------------------------------------------
// Errors and public model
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
    NoteNotFound(DigestV1),
    NoteNotSpendable(DigestV1),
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
            Self::InvalidContext => write!(f, "keys are not bound to this chain's g_pool1"),
            Self::UnknownParent(parent) => write!(f, "unknown parent block {parent:02x?}"),
            Self::MissingAncestor { have, need } => {
                write!(f, "missing ancestor: wallet at height {have:?}, block requires parent {need}")
            }
            Self::InvalidBlock(message) => write!(f, "invalid block: {message}"),
            Self::NoteNotFound(note) => write!(f, "note {note:?} is not canonical"),
            Self::NoteNotSpendable(note) => write!(f, "note {note:?} is not spendable"),
            Self::DuplicateInput => write!(f, "inputs must be distinct notes/nullifiers"),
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
impl From<gram_crypto::CryptoError> for PowWalletError {
    fn from(value: gram_crypto::CryptoError) -> Self {
        Self::Wallet(WalletError::Crypto(value))
    }
}

fn corrupt(message: impl Into<String>) -> PowWalletError {
    PowWalletError::CorruptState(message.into())
}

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
    pub commitment: DigestV1,
    pub nullifier: DigestV1,
    pub value: u64,
    pub pk: DigestV1,
    pub rho: [u32; 4],
    pub rcm: [u32; 4],
    pub created_height: u64,
    pub output_index: u8,
    /// Subaddress index (0 = primary) that owns this note.
    pub subaddr_idx: u32,
    pub origin: NoteOrigin,
    pub created_by_txid: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletPaymentV1 {
    pub txid: Hash,
    pub height: u64,
    pub recipient_output_index: u8,
    pub record: OutgoingPaymentRecord,
    pub ct0: [u8; CT_V1_LEN],
    pub ct1: [u8; CT_V1_LEN],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoteStatus {
    Unconfirmed { confirmations: u64, required: u64 },
    ImmatureCoinbase {
        confirmations: u64,
        activation_height: u64,
        activation_confirmations: u64,
        required_activation_confirmations: u64,
    },
    Spendable,
    Reserved { txid: Hash },
    Spent { spend_height: u64, nullifier: DigestV1 },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WalletBalances {
    pub total: u128,
    pub spendable: u128,
    pub mature: u128,
    pub unconfirmed: u128,
    pub immature: u128,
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
    pub pk: DigestV1,
    pub rho: [u32; 4],
    pub rcm: [u32; 4],
    pub commitment: DigestV1,
    pub owned: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivationEvent {
    pub created_height: u64,
    pub at_height: u64,
    pub commitments: Vec<DigestV1>,
    pub leaf_indices: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitRecord {
    pub txid: Hash,
    pub height: u64,
    pub exit_value: u64,
    pub openings_digest: DigestV1,
    pub nullifiers: [DigestV1; 2],
    pub commitments: [DigestV1; 2],
    pub openings: [ExitOpeningV1; 2],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedHeight {
    pub height: u64,
    pub block_id: Hash,
    pub parent_id: Hash,
    pub block_work: [u8; 32],
    pub cumulative_work: [u8; 32],
    pub commitment_count: u64,
    pub commitment_root: DigestV1,
    pub commitments: Vec<DigestV1>,
    pub created_notes: Vec<DigestV1>,
    pub coinbase_outputs: Vec<CoinbasePublicOutput>,
    pub activations: Vec<ActivationEvent>,
    pub nullifiers: Vec<DigestV1>,
    pub txids: Vec<Hash>,
    pub exits: Vec<ExitRecord>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReasonKind {
    ConflictConfirmedSpent { nullifier: DigestV1, spent_height: u64 },
    InputNoteGone { note: DigestV1 },
    InputNotActivated { note: DigestV1 },
    CancelledByWallet,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingStatus {
    Pending,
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
pub struct PendingInputV1 {
    pub is_dummy: bool,
    pub note: DigestV1,
    pub nullifier: DigestV1,
    pub value: u64,
    pub pk: DigestV1,
    pub rho: [u32; 4],
    pub rcm: [u32; 4],
    pub sk: [u32; 4],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingOutgoing {
    pub txid: Hash,
    pub kind: TxKind,
    pub tx: BlockTransaction,
    pub anchor_root: DigestV1,
    pub anchor_height: u64,
    pub inputs: [PendingInputV1; 2],
    pub output_openings: [ExitOpeningV1; 2],
    pub fee: u64,
    pub status: PendingStatus,
    pub created_at_height: u64,
    pub lineage: Vec<Hash>,
    pub reproof_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletEvent {
    BlockConnected { height: u64, block_id: Hash },
    Reorg { info: ReorgInfo },
    NoteCreated { commitment: DigestV1, origin: NoteOrigin, height: u64, value: u64 },
    NoteOrphaned { commitment: DigestV1, created_height: u64 },
    NoteActivated { created_height: u64, at_height: u64, commitments: Vec<DigestV1> },
    NullifierSpent { nullifier: DigestV1, height: u64 },
    NoteSpent { commitment: DigestV1, nullifier: DigestV1, height: u64 },
    NoteRestored { commitment: DigestV1, nullifier: DigestV1, orphaned_spend_height: u64 },
    ExitClaimed { txid: Hash, height: u64, exit_value: u64 },
    PendingConfirmed { txid: Hash, height: u64 },
    PendingDropped { txid: Hash, at_height: u64, reason: DropReasonKind },
    ConflictConfirmedSpent { txid: Hash, nullifier: DigestV1, spent_height: u64 },
    PendingRequeued { txid: Hash, orphaned_at_height: u64 },
    PendingReproved { old_txid: Hash, new_txid: Hash, anchor_root: DigestV1, anchor_height: u64 },
    PendingNeedsReproof { txid: Hash, at_height: u64, reason: String },
    PendingCancelled { txid: Hash, at_height: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanOutcome {
    pub block_id: Hash,
    pub height: u64,
    pub reorg: Option<ReorgInfo>,
    pub events: Vec<WalletEvent>,
    pub already_known: bool,
    pub telemetry: ScanTelemetry,
}

// ---------------------------------------------------------------------------
// Prover boundary
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxWitnessInputV1 {
    pub is_dummy: bool,
    pub note: DigestV1,
    pub value: u64,
    pub pk: DigestV1,
    pub rho: [u32; 4],
    pub rcm: [u32; 4],
    pub sk: [u32; 4],
    pub nullifier: DigestV1,
    pub leaf_index: Option<u64>,
    pub path: [DigestV1; 32],
    pub root: DigestV1,
}

pub type SpendWitnessV1 = TxWitnessInputV1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOutputSpecV1 {
    pub value: u64,
    pub pk: DigestV1,
    pub rho: [u32; 4],
    pub rcm: [u32; 4],
    pub commitment: DigestV1,
    pub ciphertext: [u8; CT_V1_LEN],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxProveRequestV1 {
    pub g_chain: Hash,
    pub g_pool1: DigestV1,
    pub kind: TxKind,
    pub anchor_root: DigestV1,
    pub anchor_height: u64,
    pub fee: u64,
    pub inputs: [TxWitnessInputV1; 2],
    pub outputs: [TxOutputSpecV1; 2],
}

pub trait TxProver {
    fn prove(&self, request: &TxProveRequestV1) -> Result<BlockTransaction, PowWalletError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpendInputV1 {
    Note(DigestV1),
    Dummy,
}

#[derive(Clone, Debug)]
pub struct NormalOutputV1 {
    pub recipient: AddressBundle,
    pub value: u64,
}

pub fn statement_and_witness_v1(
    request: &TxProveRequestV1,
) -> Result<(StatementV1, WitnessV1), PowWalletError> {
    let g_field = digest_to_field_v1(&request.g_pool1)?;
    let anchor_root = digest_to_field_v1(&request.anchor_root)?;
    let mut nf = [[Val::ZERO; 12]; 2];
    let mut cm_out = [[Val::ZERO; 12]; 2];
    for index in 0..2 {
        nf[index] = digest_to_field_v1(&request.inputs[index].nullifier)?;
        cm_out[index] = digest_to_field_v1(&request.outputs[index].commitment)?;
    }
    let ct_digest = ct_binding_digest_v1(
        &request.g_pool1,
        &request.outputs[0].ciphertext,
        &request.outputs[1].ciphertext,
    )
    .map_err(|error| PowWalletError::InvalidBlock(format!("ct digest: {error}")))?;
    let ct_binding_digest = digest_to_field_v1(&ct_digest)?;
    let statement = StatementV1 {
        g_pool1: g_field,
        anchor_root,
        nf,
        cm_out,
        fee: request.fee,
        ct_binding_digest,
    };
    statement
        .validate()
        .map_err(|error| PowWalletError::InvalidSpend(format!("statement: {error}")))?;

    let mut sk = [[Val::ZERO; 4]; 2];
    let mut rho_in = [[Val::ZERO; 4]; 2];
    let mut rcm_in = [[Val::ZERO; 4]; 2];
    let mut pk_in = [[Val::ZERO; 12]; 2];
    let mut v_in = [[Val::ZERO; 4]; 2];
    let mut is_dummy = [Val::ZERO; 2];
    let mut pos_bits = [[Val::ZERO; 32]; 2];
    let mut siblings = [[[Val::ZERO; 12]; 32]; 2];
    for index in 0..2 {
        let input = &request.inputs[index];
        sk[index] = words_to_field_v1(&input.sk)?;
        rho_in[index] = words_to_field_v1(&input.rho)?;
        rcm_in[index] = words_to_field_v1(&input.rcm)?;
        pk_in[index] = digest_to_field_v1(&input.pk)?;
        v_in[index] = value_limbs_v1(input.value);
        is_dummy[index] = Val::new(if input.is_dummy { 1 } else { 0 });
        if !input.is_dummy {
            let leaf_index = input
                .leaf_index
                .ok_or_else(|| PowWalletError::InvalidSpend("real input missing leaf index".into()))?;
            for level in 0..32usize {
                pos_bits[index][level] =
                    Val::new(if ((leaf_index >> level) & 1) != 0 { 1 } else { 0 });
                siblings[index][level] = digest_to_field_v1(&input.path[level])?;
            }
        }
    }
    let mut pk_out = [[Val::ZERO; 12]; 2];
    let mut rho_out = [[Val::ZERO; 4]; 2];
    let mut rcm_out = [[Val::ZERO; 4]; 2];
    let mut v_out = [[Val::ZERO; 4]; 2];
    for index in 0..2 {
        let output = &request.outputs[index];
        pk_out[index] = digest_to_field_v1(&output.pk)?;
        rho_out[index] = words_to_field_v1(&output.rho)?;
        rcm_out[index] = words_to_field_v1(&output.rcm)?;
        v_out[index] = value_limbs_v1(output.value);
    }
    let witness = WitnessV1 {
        g_chain: request.g_chain,
        sk,
        rho_in: [rho_in[0], rho_in[1]],
        rcm_in,
        pk_in,
        v_in,
        is_dummy,
        pos_bits,
        siblings,
        pk_out,
        rho_out,
        rcm_out,
        v_out,
        fee: value_limbs_v1(request.fee),
        ct: [
            request.outputs[0].ciphertext.to_vec(),
            request.outputs[1].ciphertext.to_vec(),
        ],
    };
    Ok((statement, witness))
}

fn exit_openings_from_request(request: &TxProveRequestV1) -> [ExitOpeningV1; 2] {
    std::array::from_fn(|index| ExitOpeningV1 {
        value: request.outputs[index].value,
        pk: request.outputs[index].pk,
        rho: request.outputs[index].rho,
        rcm: request.outputs[index].rcm,
    })
}

/// Production wallet prover: directly calls the frozen Plonky3
/// `prove_spend_v1`. Every call builds a fresh hiding proof; no mock path exists
/// in default builds.
#[derive(Clone, Copy, Debug, Default)]
pub struct RealSpendProverV1;

impl TxProver for RealSpendProverV1 {
    fn prove(&self, request: &TxProveRequestV1) -> Result<BlockTransaction, PowWalletError> {
        let (statement, witness) = statement_and_witness_v1(request)?;
        let proof = prove_spend_v1(&statement, &witness)
            .map_err(|error| PowWalletError::Prover(error.to_string()))?;
        let ct0 = request.outputs[0].ciphertext;
        let ct1 = request.outputs[1].ciphertext;
        let exit_openings = match request.kind {
            TxKind::Normal => None,
            TxKind::TurnstileExit => Some(exit_openings_from_request(request)),
        };
        Ok(BlockTransaction {
            statement,
            ct0,
            ct1,
            proof: proof.encode(),
            exit_openings,
        })
    }
}

/// Test/fast prover gated behind `cfg(test)` or the non-default `test-utils`
/// feature. It still validates the relation but produces a placeholder proof;
/// storage's real verifier will reject it. Never compiled in production builds.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Clone, Copy, Debug, Default)]
pub struct FastMockSpendProverV1;

#[cfg(any(test, feature = "test-utils"))]
impl TxProver for FastMockSpendProverV1 {
    fn prove(&self, request: &TxProveRequestV1) -> Result<BlockTransaction, PowWalletError> {
        let (statement, witness) = statement_and_witness_v1(request)?;
        gram_circuit_v1::native::relation_v1(&statement, &witness)
            .map_err(|error| PowWalletError::Prover(format!("mock relation: {error}")))?;
        let exit_openings = match request.kind {
            TxKind::Normal => None,
            TxKind::TurnstileExit => Some(exit_openings_from_request(request)),
        };
        Ok(BlockTransaction {
            statement,
            ct0: request.outputs[0].ciphertext,
            ct1: request.outputs[1].ciphertext,
            proof: b"wallet-test-mock-proof".to_vec(),
            exit_openings,
        })
    }
}

// ---------------------------------------------------------------------------
// Poseidon1 depth-32 commitment tree
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct CommitmentTreeV1 {
    g_field: [Val; 12],
    zeros: [DigestV1; 33],
    nodes: [BTreeMap<u64, DigestV1>; 33],
    filled: u64,
    root: DigestV1,
}

impl CommitmentTreeV1 {
    fn new(g_pool1: &DigestV1) -> Result<Self, PowWalletError> {
        Ok(Self {
            g_field: digest_to_field_v1(g_pool1)?,
            zeros: commitment_empty_roots(g_pool1),
            nodes: std::array::from_fn(|_| BTreeMap::new()),
            filled: 0,
            root: commitment_empty_roots(g_pool1)[32],
        })
    }

    fn len(&self) -> u64 {
        self.filled
    }

    fn root(&self) -> DigestV1 {
        self.root
    }

    fn append(&mut self, commitment: &DigestV1) -> Result<(u64, DigestV1), PowWalletError> {
        if self.filled >= (1u64 << 32) {
            return Err(PowWalletError::InvalidBlock("commitment tree full".into()));
        }
        let index = self.filled;
        let mut current = field_to_digest_v1(&hash_leaf_v1(
            &self.g_field,
            &digest_to_field_v1(commitment)?,
        ));
        self.nodes[0].insert(index, current);
        for level in 0..32usize {
            let sibling_index = (index >> level) ^ 1;
            let sibling = self.nodes[level]
                .get(&sibling_index)
                .copied()
                .unwrap_or(self.zeros[level]);
            let (left, right) = if ((index >> level) & 1) == 0 {
                (current, sibling)
            } else {
                (sibling, current)
            };
            current = field_to_digest_v1(&hash_node_v1(
                &self.g_field,
                level as u32,
                &digest_to_field_v1(&left)?,
                &digest_to_field_v1(&right)?,
            ));
            self.nodes[level + 1].insert(index >> (level + 1), current);
        }
        self.filled += 1;
        self.root = current;
        Ok((index, current))
    }

    fn path(&self, index: u64) -> Result<[DigestV1; 32], PowWalletError> {
        if index >= self.filled {
            return Err(corrupt("commitment path index out of range"));
        }
        let mut path = [[0u32; 12]; 32];
        for level in 0..32usize {
            let sibling_index = (index >> level) ^ 1;
            path[level] = self.nodes[level]
                .get(&sibling_index)
                .copied()
                .unwrap_or(self.zeros[level]);
        }
        Ok(path)
    }
}

fn rebuild_tree(state: &WalletState) -> Result<CommitmentTreeV1, PowWalletError> {
    let mut tree = CommitmentTreeV1::new(&state.g_pool1)?;
    for commitment in &state.commitment_log {
        tree.append(commitment)?;
    }
    if let Some(tip) = state.tip_height() {
        let record = state
            .scanned
            .get(&tip)
            .ok_or_else(|| corrupt("tip record missing"))?;
        if record.commitment_count != state.commitment_log.len() as u64
            || record.commitment_root != tree.root()
        {
            return Err(corrupt("commitment log does not match the scanned tip root/count"));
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

// ---------------------------------------------------------------------------
// Durable snapshot codec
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
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, PowWalletError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], PowWalletError> {
        Ok(self.take(N)?.try_into().unwrap())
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
impl Encode for u8 {
    fn encode(&self, w: &mut Writer) {
        w.u8(*self);
    }
}
impl Decode for u8 {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        r.u8()
    }
}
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
        values.try_into().map_err(|_| corrupt("fixed array length mismatch"))
    }
}

fn decode_digest(r: &mut Reader<'_>) -> Result<DigestV1, PowWalletError> {
    let digest = <DigestV1 as Decode>::decode(r)?;
    if digest.iter().any(|word| *word >= gram_pow::KOALA_BEAR_MODULUS) {
        return Err(corrupt("non-canonical digest word in snapshot"));
    }
    Ok(digest)
}

impl Encode for WalletNote {
    fn encode(&self, w: &mut Writer) {
        w.hash_v1(&self.commitment);
        w.hash_v1(&self.nullifier);
        w.u64(self.value);
        w.hash_v1(&self.pk);
        w.fixed4(&self.rho);
        w.fixed4(&self.rcm);
        w.u64(self.created_height);
        w.u8(self.output_index);
        w.u32(self.subaddr_idx);
        w.u8(self.origin.to_u8());
        w.hash(&self.created_by_txid);
    }
}
impl Decode for WalletNote {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        Ok(Self {
            commitment: decode_digest(r)?,
            nullifier: decode_digest(r)?,
            value: r.u64()?,
            pk: decode_digest(r)?,
            rho: r.fixed4()?,
            rcm: r.fixed4()?,
            created_height: r.u64()?,
            output_index: r.u8()?,
            subaddr_idx: r.u32()?,
            origin: NoteOrigin::from_u8(r.u8()?)?,
            created_by_txid: <Hash as Decode>::decode(r)?,
        })
    }
}

impl Encode for WalletPaymentV1 {
    fn encode(&self, w: &mut Writer) {
        w.hash(&self.txid);
        w.u64(self.height);
        w.u8(self.recipient_output_index);
        w.hash_v1(&self.record.commitment);
        w.hash_v1(&self.record.pk);
        w.u64(self.record.value);
        w.fixed4(&self.record.rho);
        w.fixed4(&self.record.rcm);
        w.fixed(&self.record.sent_shared_secret);
        w.fixed(&self.record.ovk_mac);
        w.bytes(&self.record.memo);
        w.fixed(&self.ct0);
        w.fixed(&self.ct1);
    }
}
impl Decode for WalletPaymentV1 {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        Ok(Self {
            txid: <Hash as Decode>::decode(r)?,
            height: r.u64()?,
            recipient_output_index: r.u8()?,
            record: OutgoingPaymentRecord {
                commitment: decode_digest(r)?,
                pk: decode_digest(r)?,
                value: r.u64()?,
                rho: r.fixed4()?,
                rcm: r.fixed4()?,
                sent_shared_secret: r.fixed()?,
                ovk_mac: r.fixed()?,
                memo: r.bytes()?,
            },
            ct0: r.fixed()?,
            ct1: r.fixed()?,
        })
    }
}

impl Encode for WalletKeys {
    fn encode(&self, w: &mut Writer) {
        w.hash(&self.g_chain);
        w.hash_v1(&self.g_pool1);
        w.fixed4(&self.sk);
        w.hash_v1(&self.pk);
        w.fixed(&self.kem.encapsulation_key);
        w.fixed(&self.kem.decapsulation_key);
        w.fixed(&self.ovk);
    }
}

impl Decode for WalletKeys {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        let g_chain = <Hash as Decode>::decode(r)?;
        let g_pool1 = decode_digest(r)?;
        let sk = r.fixed4()?;
        if sk.iter().any(|word| *word >= gram_pow::KOALA_BEAR_MODULUS) {
            return Err(corrupt("non-canonical persisted subaddress sk"));
        }
        let pk = decode_digest(r)?;
        let ek: [u8; ML_KEM_1024_PUBLIC_KEY_LEN] = r.fixed()?;
        let dk: [u8; ML_KEM_1024_PRIVATE_KEY_LEN] = r.fixed()?;
        let ovk: [u8; 32] = r.fixed()?;
        if crate::address_from_sk_v1(&g_pool1, &sk)? != pk {
            return Err(corrupt("persisted subaddress pk/sk mismatch"));
        }
        Ok(WalletKeys {
            g_chain,
            g_pool1,
            sk,
            pk,
            kem: MlKemKeyPair {
                encapsulation_key: ek,
                decapsulation_key: dk,
            },
            ovk,
        })
    }
}

impl Encode for CoinbasePublicOutput {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.value);
        w.hash_v1(&self.pk);
        w.fixed4(&self.rho);
        w.fixed4(&self.rcm);
        w.hash_v1(&self.commitment);
        w.u8(if self.owned { 1 } else { 0 });
    }
}
impl Decode for CoinbasePublicOutput {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        let value = r.u64()?;
        let pk = decode_digest(r)?;
        let rho = r.fixed4()?;
        let rcm = r.fixed4()?;
        let commitment = decode_digest(r)?;
        let owned = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(corrupt("invalid owned flag")),
        };
        Ok(Self { value, pk, rho, rcm, commitment, owned })
    }
}

impl Encode for ActivationEvent {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.created_height);
        w.u64(self.at_height);
        w.vec(&self.commitments);
        w.vec(&self.leaf_indices);
    }
}
impl Decode for ActivationEvent {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        Ok(Self {
            created_height: r.u64()?,
            at_height: r.u64()?,
            commitments: r.vec_digest()?,
            leaf_indices: r.vec()?,
        })
    }
}

impl Encode for ExitOpeningV1 {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.value);
        w.hash_v1(&self.pk);
        w.fixed4(&self.rho);
        w.fixed4(&self.rcm);
    }
}
impl Decode for ExitOpeningV1 {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        Ok(Self {
            value: r.u64()?,
            pk: decode_digest(r)?,
            rho: r.fixed4()?,
            rcm: r.fixed4()?,
        })
    }
}

impl Encode for ExitRecord {
    fn encode(&self, w: &mut Writer) {
        w.hash(&self.txid);
        w.u64(self.height);
        w.u64(self.exit_value);
        w.hash_v1(&self.openings_digest);
        w.hash_v1(&self.nullifiers[0]);
        w.hash_v1(&self.nullifiers[1]);
        w.hash_v1(&self.commitments[0]);
        w.hash_v1(&self.commitments[1]);
        w.encode_openings(&self.openings);
    }
}
impl Decode for ExitRecord {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        Ok(Self {
            txid: <Hash as Decode>::decode(r)?,
            height: r.u64()?,
            exit_value: r.u64()?,
            openings_digest: decode_digest(r)?,
            nullifiers: [decode_digest(r)?, decode_digest(r)?],
            commitments: [decode_digest(r)?, decode_digest(r)?],
            openings: r.decode_openings()?,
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
        w.hash_v1(&self.commitment_root);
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
            block_id: <Hash as Decode>::decode(r)?,
            parent_id: <Hash as Decode>::decode(r)?,
            block_work: r.fixed()?,
            cumulative_work: r.fixed()?,
            commitment_count: r.u64()?,
            commitment_root: decode_digest(r)?,
            commitments: r.vec_digest()?,
            created_notes: r.vec_digest()?,
            coinbase_outputs: r.vec()?,
            activations: r.vec()?,
            nullifiers: r.vec_digest()?,
            txids: r.vec()?,
            exits: r.vec()?,
        })
    }
}

impl Encode for PendingInputV1 {
    fn encode(&self, w: &mut Writer) {
        w.u8(if self.is_dummy { 1 } else { 0 });
        w.hash_v1(&self.note);
        w.hash_v1(&self.nullifier);
        w.u64(self.value);
        w.hash_v1(&self.pk);
        w.fixed4(&self.rho);
        w.fixed4(&self.rcm);
        w.fixed4(&self.sk);
    }
}
impl Decode for PendingInputV1 {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        let is_dummy = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(corrupt("invalid dummy flag")),
        };
        Ok(Self {
            is_dummy,
            note: decode_digest(r)?,
            nullifier: decode_digest(r)?,
            value: r.u64()?,
            pk: decode_digest(r)?,
            rho: r.fixed4()?,
            rcm: r.fixed4()?,
            sk: r.fixed4()?,
        })
    }
}

fn encode_drop_reason(reason: &DropReasonKind, w: &mut Writer) {
    match reason {
        DropReasonKind::ConflictConfirmedSpent { nullifier, spent_height } => {
            w.u8(0);
            w.hash_v1(nullifier);
            w.u64(*spent_height);
        }
        DropReasonKind::InputNoteGone { note } => {
            w.u8(1);
            w.hash_v1(note);
        }
        DropReasonKind::InputNotActivated { note } => {
            w.u8(2);
            w.hash_v1(note);
        }
        DropReasonKind::CancelledByWallet => w.u8(3),
    }
}
fn decode_drop_reason(r: &mut Reader<'_>) -> Result<DropReasonKind, PowWalletError> {
    match r.u8()? {
        0 => Ok(DropReasonKind::ConflictConfirmedSpent {
            nullifier: decode_digest(r)?,
            spent_height: r.u64()?,
        }),
        1 => Ok(DropReasonKind::InputNoteGone { note: decode_digest(r)? }),
        2 => Ok(DropReasonKind::InputNotActivated { note: decode_digest(r)? }),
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
            1 => Ok(Self::NeedsReproof { at_height: r.u64()? }),
            2 => Ok(Self::Confirmed {
                height: r.u64()?,
                block_id: <Hash as Decode>::decode(r)?,
            }),
            3 => Ok(Self::Dropped {
                at_height: r.u64()?,
                reason: decode_drop_reason(r)?,
            }),
            _ => Err(corrupt("unknown pending status")),
        }
    }
}

impl Encode for PendingOutgoing {
    fn encode(&self, w: &mut Writer) {
        w.hash(&self.txid);
        w.u8(match self.kind {
            TxKind::Normal => 0,
            TxKind::TurnstileExit => 1,
        });
        encode_transaction(&self.tx, w);
        w.hash_v1(&self.anchor_root);
        w.u64(self.anchor_height);
        w.encode_pending_input(&self.inputs[0]);
        w.encode_pending_input(&self.inputs[1]);
        w.encode_openings(&self.output_openings);
        w.u64(self.fee);
        self.status.encode(w);
        w.u64(self.created_at_height);
        w.vec(&self.lineage);
        w.u32(self.reproof_count);
    }
}
impl Decode for PendingOutgoing {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        let txid = <Hash as Decode>::decode(r)?;
        let kind = match r.u8()? {
            0 => TxKind::Normal,
            1 => TxKind::TurnstileExit,
            _ => return Err(corrupt("unknown outgoing kind")),
        };
        let tx = decode_transaction(r)?;
        Ok(Self {
            txid,
            kind,
            tx,
            anchor_root: decode_digest(r)?,
            anchor_height: r.u64()?,
            inputs: [r.decode_pending_input()?, r.decode_pending_input()?],
            output_openings: r.decode_openings()?,
            fee: r.u64()?,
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
            block_id: <Hash as Decode>::decode(r)?,
        })
    }
}

fn encode_transaction(tx: &BlockTransaction, w: &mut Writer) {
    let statement = tx.statement.to_bytes().expect("canonical statement in wallet");
    w.raw(&statement);
    w.raw(&tx.ct0);
    w.raw(&tx.ct1);
    w.bytes(&tx.proof);
    w.opt(&tx.exit_openings);
}
fn decode_transaction(r: &mut Reader<'_>) -> Result<BlockTransaction, PowWalletError> {
    let statement_bytes = r.take(gram_circuit_v1::STATEMENT_V1_BYTES)?;
    let statement = StatementV1::from_bytes(statement_bytes)
        .map_err(|error| corrupt(format!("statement: {error}")))?;
    let ct0: [u8; CT_V1_LEN] = r.fixed()?;
    let ct1: [u8; CT_V1_LEN] = r.fixed()?;
    let proof = r.bytes()?;
    let exit_openings: Option<[ExitOpeningV1; 2]> = r.opt()?;
    Ok(BlockTransaction {
        statement,
        ct0,
        ct1,
        proof,
        exit_openings,
    })
}

trait ReaderExt {
    fn fixed4(&mut self) -> Result<[u32; 4], PowWalletError>;
    fn vec_digest(&mut self) -> Result<Vec<DigestV1>, PowWalletError>;
    fn decode_openings(&mut self) -> Result<[ExitOpeningV1; 2], PowWalletError>;
    fn decode_pending_input(&mut self) -> Result<PendingInputV1, PowWalletError>;
}
impl<'a> ReaderExt for Reader<'a> {
    fn fixed4(&mut self) -> Result<[u32; 4], PowWalletError> {
        let words = <[u32; 4] as Decode>::decode(self)?;
        if words.iter().any(|word| *word >= gram_pow::KOALA_BEAR_MODULUS) {
            return Err(corrupt("non-canonical words in snapshot"));
        }
        Ok(words)
    }
    fn vec_digest(&mut self) -> Result<Vec<DigestV1>, PowWalletError> {
        let count = self.count()?;
        let mut out = Vec::with_capacity(count.min(4096));
        for _ in 0..count {
            out.push(decode_digest(self)?);
        }
        Ok(out)
    }
    fn decode_openings(&mut self) -> Result<[ExitOpeningV1; 2], PowWalletError> {
        Ok([
            <ExitOpeningV1 as Decode>::decode(self)?,
            <ExitOpeningV1 as Decode>::decode(self)?,
        ])
    }
    fn decode_pending_input(&mut self) -> Result<PendingInputV1, PowWalletError> {
        PendingInputV1::decode(self)
    }
}

trait WriterExt {
    fn hash(&mut self, value: &Hash);
    fn hash_v1(&mut self, value: &DigestV1);
    fn fixed(&mut self, value: &[u8]) ;
    fn fixed4(&mut self, value: &[u32; 4]);
    fn encode_openings(&mut self, openings: &[ExitOpeningV1; 2]);
    fn encode_pending_input(&mut self, input: &PendingInputV1);
}
impl WriterExt for Writer {
    fn hash(&mut self, value: &Hash) {
        self.raw(value);
    }
    fn hash_v1(&mut self, value: &DigestV1) {
        for word in value {
            self.u32(*word);
        }
    }
    fn fixed(&mut self, value: &[u8]) {
        self.raw(value);
    }
    fn fixed4(&mut self, value: &[u32; 4]) {
        for word in value {
            self.u32(*word);
        }
    }
    fn encode_openings(&mut self, openings: &[ExitOpeningV1; 2]) {
        <ExitOpeningV1 as Encode>::encode(&openings[0], self);
        <ExitOpeningV1 as Encode>::encode(&openings[1], self);
    }
    fn encode_pending_input(&mut self, input: &PendingInputV1) {
        input.encode(self);
    }
}

#[derive(Clone, Debug)]
struct WalletState {
    chain_id: Hash,
    g_pool1: DigestV1,
    normal_confirmations: u64,
    /// Restored wallets do not credit notes/payments below this height (the
    /// authenticated commitment log is still rebuilt from genesis).
    note_floor_height: u64,
    /// Full subaddress key set (primary first, then gap indices). Persisted
    /// inside the authenticated snapshot so encrypted multi-subaddress wallets
    /// reopen with all spending/viewing keys, not just the caller's primary.
    subaddress_keys: Vec<WalletKeys>,
    scanned: BTreeMap<u64, ScannedHeight>,
    notes: BTreeMap<DigestV1, WalletNote>,
    nullifier_spends: BTreeMap<DigestV1, u64>,
    commitment_log: Vec<DigestV1>,
    outgoing: BTreeMap<Hash, PendingOutgoing>,
    payments: Vec<WalletPaymentV1>,
    last_common_ancestor: Option<Checkpoint>,
}

impl WalletState {
    fn new(chain_id: Hash, g_pool1: DigestV1, normal_confirmations: u64) -> Self {
        Self {
            chain_id,
            g_pool1,
            normal_confirmations,
            note_floor_height: 0,
            subaddress_keys: Vec::new(),
            scanned: BTreeMap::new(),
            notes: BTreeMap::new(),
            nullifier_spends: BTreeMap::new(),
            commitment_log: Vec::new(),
            outgoing: BTreeMap::new(),
            payments: Vec::new(),
            last_common_ancestor: None,
        }
    }
    fn tip_height(&self) -> Option<u64> {
        self.scanned.keys().next_back().copied()
    }
    fn tip_record(&self) -> Option<&ScannedHeight> {
        self.tip_height().and_then(|height| self.scanned.get(&height))
    }
}

impl WalletState {
    fn encode_snapshot(&self) -> Zeroizing<Vec<u8>> {
        let mut w = Writer::new();
        w.raw(STATE_MAGIC);
        w.hash(&self.chain_id);
        w.hash_v1(&self.g_pool1);
        w.u64(self.normal_confirmations);
        w.u64(self.note_floor_height);
        w.vec(&self.subaddress_keys);
        w.map(&self.scanned);
        w.map(&self.notes);
        w.map(&self.nullifier_spends);
        w.vec(&self.commitment_log);
        w.map(&self.outgoing);
        w.vec(&self.payments);
        w.opt(&self.last_common_ancestor);
        Zeroizing::new(w.bytes)
    }
    fn decode_snapshot(bytes: &[u8]) -> Result<Self, PowWalletError> {
        if !bytes.starts_with(STATE_MAGIC) {
            return Err(corrupt("wallet snapshot magic mismatch"));
        }
        let mut r = Reader::new(&bytes[STATE_MAGIC.len()..]);
        let state = Self {
            chain_id: <Hash as Decode>::decode(&mut r)?,
            g_pool1: decode_digest(&mut r)?,
            normal_confirmations: r.u64()?,
            note_floor_height: r.u64()?,
            subaddress_keys: r.vec()?,
            scanned: r.map()?,
            notes: r.map()?,
            nullifier_spends: r.map()?,
            commitment_log: r.vec_digest()?,
            outgoing: r.map()?,
            payments: r.vec()?,
            last_common_ancestor: r.opt()?,
        };
        r.finish()?;
        Ok(state)
    }
}

// Implement Encode/Decode for WalletState fields by reusing helper functions.
impl Encode for WalletState {
    fn encode(&self, w: &mut Writer) {
        let encoded = self.encode_snapshot();
        w.raw(&encoded[STATE_MAGIC.len()..]);
    }
}
impl Decode for WalletState {
    fn decode(r: &mut Reader<'_>) -> Result<Self, PowWalletError> {
        let mut w = Writer::new();
        w.raw(STATE_MAGIC);
        w.raw(&r.bytes[r.at..]);
        Self::decode_snapshot(&w.bytes)
    }
}

// ---------------------------------------------------------------------------
// PowWallet
// ---------------------------------------------------------------------------

pub struct PowWallet {
    keys: WalletKeys,
    /// Additional subaddress identities (indices 1..gap-1) for a restored
    /// multi-subaddress wallet. Ordinary wallets have no extra keys.
    extra_keys: Vec<WalletKeys>,
    state: WalletState,
    tree: CommitmentTreeV1,
    db: Option<Database>,
    telemetry: ScanTelemetry,
    password: Option<Zeroizing<Vec<u8>>>,
    argon2: Argon2ParamsV1,
}

impl fmt::Debug for PowWallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PowWallet")
            .field("chain_id", &self.state.chain_id)
            .field("g_pool1", &self.state.g_pool1)
            .field("tip_height", &self.state.tip_height())
            .field("normal_confirmations", &self.state.normal_confirmations)
            .field("notes", &self.state.notes.len())
            .field("outgoing", &self.state.outgoing.len())
            .field("persistent", &self.db.is_some())
            .finish()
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
fn validate_fee(fee: u64) -> Result<(), PowWalletError> {
    if fee == 0 || fee > FEE_MAX {
        Err(PowWalletError::InvalidSpend(format!("fee {fee} outside [1, 2^32-1]")))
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

impl PowWallet {
    pub fn new(chain_id: Hash, keys: WalletKeys) -> Result<Self, PowWalletError> {
        Self::with_confirmations(chain_id, keys, DEFAULT_NORMAL_CONFIRMATIONS)
    }

    pub fn with_confirmations(
        chain_id: Hash,
        keys: WalletKeys,
        normal_confirmations: u64,
    ) -> Result<Self, PowWalletError> {
        let g_pool1 = hash_pool_v1(&chain_id);
        if keys.g_chain != chain_id || keys.g_pool1 != g_pool1 {
            return Err(PowWalletError::InvalidContext);
        }
        validate_threshold(normal_confirmations)?;
        let mut state = WalletState::new(chain_id, g_pool1, normal_confirmations);
        state.subaddress_keys = vec![keys.clone()];
        let tree = CommitmentTreeV1::new(&g_pool1)?;
        Ok(Self {
            keys,
            extra_keys: Vec::new(),
            state,
            tree,
            db: None,
            telemetry: ScanTelemetry::default(),
            password: None,
            argon2: ARGON2_PRODUCTION_V1,
        })
    }

    fn with_subaddress_keys(
        chain_id: Hash,
        keys: Vec<WalletKeys>,
        normal_confirmations: u64,
    ) -> Result<Self, PowWalletError> {
        if keys.is_empty() || keys.len() > 64 {
            return Err(PowWalletError::InvalidConfiguration(
                "gap must be in 1..=64".into(),
            ));
        }
        validate_threshold(normal_confirmations)?;
        let g_pool1 = hash_pool_v1(&chain_id);
        for key in &keys {
            if key.g_chain != chain_id || key.g_pool1 != g_pool1 {
                return Err(PowWalletError::InvalidContext);
            }
        }
        let stored_keys = keys.clone();
        let mut keys = keys;
        let primary = keys.remove(0);
        let mut state = WalletState::new(chain_id, g_pool1, normal_confirmations);
        state.subaddress_keys = stored_keys;
        let tree = CommitmentTreeV1::new(&g_pool1)?;
        Ok(Self {
            keys: primary,
            extra_keys: keys,
            state,
            tree,
            db: None,
            telemetry: ScanTelemetry::default(),
            password: None,
            argon2: ARGON2_PRODUCTION_V1,
        })
    }

    /// Restore a multi-subaddress wallet from a 24/25-word mnemonic by
    /// scanning canonical `gram_storage` blocks. The authenticated commitment
    /// log is rebuilt from genesis, but notes/payments are only recovered at
    /// heights `>= birthday` (24-word callers supply the explicit height;
    /// 25-word phrases embed birthday week, restored at `week * 5040`).
    pub fn restore_from_mnemonic(
        storage: &Storage,
        phrase: &str,
        passphrase: &str,
        account: u32,
        gap: u32,
        birthday_height_for_24: Option<u64>,
        normal_confirmations: u64,
    ) -> Result<Self, PowWalletError> {
        let chain_id = storage.g();
        let g_pool1 = hash_pool_v1(&chain_id);
        if storage.g_pool1() != g_pool1 {
            return Err(PowWalletError::InvalidContext);
        }
        let tip = storage.tip().map_err(|e| PowWalletError::InvalidBlock(e.to_string()))?;
        let mut chain_blocks: Vec<BlockBody> = Vec::with_capacity(tip.height as usize + 1);
        let mut cursor = tip.block_id;
        loop {
            let header = storage
                .header_by_id(&cursor)
                .map_err(|e| PowWalletError::InvalidBlock(e.to_string()))?
                .ok_or_else(|| corrupt("restore header missing"))?;
            let body = if header.height == 0 {
                BlockBody::genesis(header.clone())
            } else {
                storage
                    .block_by_id(&cursor)
                    .map_err(|e| PowWalletError::InvalidBlock(e.to_string()))?
                    .ok_or_else(|| corrupt("restore block body missing"))?
            };
            let parent = header.parent_block_id;
            chain_blocks.push(body);
            if header.height == 0 {
                break;
            }
            cursor = parent;
        }
        chain_blocks.reverse();
        Self::restore_from_mnemonic_blocks(
            chain_id,
            &chain_blocks,
            phrase,
            passphrase,
            account,
            gap,
            birthday_height_for_24,
            normal_confirmations,
        )
    }

    /// Block-slice variant of `restore_from_mnemonic` (useful for synthetic
    /// canonical bodies/tests and offline snapshots).
    pub fn restore_from_mnemonic_blocks(
        chain_id: Hash,
        blocks: &[BlockBody],
        phrase: &str,
        passphrase: &str,
        account: u32,
        gap: u32,
        birthday_height_for_24: Option<u64>,
        normal_confirmations: u64,
    ) -> Result<Self, PowWalletError> {
        if gap == 0 || gap > 64 {
            return Err(PowWalletError::InvalidConfiguration(
                "gap must be in 1..=64".into(),
            ));
        }
        let parsed = parse_mnemonic_v1(phrase, birthday_height_for_24)?;
        let birthday_height = if parsed.word_count == 24 {
            birthday_height_for_24.ok_or(PowWalletError::InvalidConfiguration(
                "24-word restore requires an explicit birthday height".into(),
            ))?
        } else {
            parsed.birthday_height
        };
        let master = master_key_v1(phrase, passphrase, ARGON2_PRODUCTION_V1)?;
        let mut keys = Vec::with_capacity(gap as usize);
        for idx in 0..gap {
            keys.push(crate::mnemonic::wallet_keys_from_master_v1(
                &master,
                chain_id,
                account,
                idx,
            )?);
        }
        let mut wallet = Self::with_subaddress_keys(chain_id, keys, normal_confirmations)?;
        wallet.state.note_floor_height = birthday_height;
        let prover = RealSpendProverV1;
        for body in blocks {
            wallet.scan_block(body, &prover)?;
        }
        Ok(wallet)
    }

    fn attach_fresh_encrypted_db(
        &mut self,
        path: impl AsRef<Path>,
        password: &[u8],
    ) -> Result<(), PowWalletError> {
        let db = Database::create(path).map_err(persist)?;
        if read_db_snapshot(&db)?.is_some() {
            return Err(PowWalletError::InvalidConfiguration(
                "encrypted restore requires a fresh database path".into(),
            ));
        }
        self.db = Some(db);
        self.password = Some(Zeroizing::new(password.to_vec()));
        self.argon2 = ARGON2_PRODUCTION_V1;
        self.persist()
    }

    /// Restore from mnemonic via canonical `Storage`, persisting the full
    /// multi-subaddress key set into a fresh encrypted redb snapshot. Reopen
    /// with `open_encrypted` using only the primary key: extra keys come from
    /// the authenticated snapshot.
    pub fn restore_from_mnemonic_encrypted(
        path: impl AsRef<Path>,
        password: &[u8],
        storage: &Storage,
        phrase: &str,
        passphrase: &str,
        account: u32,
        gap: u32,
        birthday_height_for_24: Option<u64>,
        normal_confirmations: u64,
    ) -> Result<Self, PowWalletError> {
        let mut wallet = Self::restore_from_mnemonic(
            storage,
            phrase,
            passphrase,
            account,
            gap,
            birthday_height_for_24,
            normal_confirmations,
        )?;
        wallet.attach_fresh_encrypted_db(path, password)?;
        Ok(wallet)
    }

    /// Block-slice encrypted restore counterpart (synthetic/offline bodies).
    pub fn restore_from_mnemonic_blocks_encrypted(
        path: impl AsRef<Path>,
        password: &[u8],
        chain_id: Hash,
        blocks: &[BlockBody],
        phrase: &str,
        passphrase: &str,
        account: u32,
        gap: u32,
        birthday_height_for_24: Option<u64>,
        normal_confirmations: u64,
    ) -> Result<Self, PowWalletError> {
        let mut wallet = Self::restore_from_mnemonic_blocks(
            chain_id,
            blocks,
            phrase,
            passphrase,
            account,
            gap,
            birthday_height_for_24,
            normal_confirmations,
        )?;
        wallet.attach_fresh_encrypted_db(path, password)?;
        Ok(wallet)
    }

    pub fn open(
        path: impl AsRef<Path>,
        chain_id: Hash,
        keys: WalletKeys,
    ) -> Result<Self, PowWalletError> {
        Self::open_with_confirmations(path, chain_id, keys, DEFAULT_NORMAL_CONFIRMATIONS)
    }

    pub fn open_with_confirmations(
        path: impl AsRef<Path>,
        chain_id: Hash,
        keys: WalletKeys,
        normal_confirmations: u64,
    ) -> Result<Self, PowWalletError> {
        let g_pool1 = hash_pool_v1(&chain_id);
        if keys.g_chain != chain_id || keys.g_pool1 != g_pool1 {
            return Err(PowWalletError::InvalidContext);
        }
        validate_threshold(normal_confirmations)?;
        let db = Database::create(path).map_err(persist)?;
        let existing = read_db_snapshot(&db)?;
        let mut state = match existing {
            Some(bytes) => WalletState::decode_snapshot(&bytes)?,
            None => WalletState::new(chain_id, g_pool1, normal_confirmations),
        };
        if state.chain_id != chain_id || state.g_pool1 != g_pool1 {
            return Err(corrupt("wallet snapshot is bound to a different chain"));
        }
        let persisted_keys = Self::adopt_key_set(&mut state, &keys)?;
        state.normal_confirmations = normal_confirmations;
        let tree = rebuild_tree(&state)?;
        let wallet = Self {
            keys: persisted_keys[0].clone(),
            extra_keys: persisted_keys[1..].to_vec(),
            state,
            tree,
            db: Some(db),
            telemetry: ScanTelemetry::default(),
            password: None,
            argon2: ARGON2_PRODUCTION_V1,
        };
        wallet.persist()?;
        Ok(wallet)
    }

    /// Password-protected open/create. Existing snapshots must be encrypted
    /// `GRAMWLT1` envelopes; a fresh database starts empty and is persisted
    /// encrypted immediately. Production Argon2id parameters are used.
    pub fn open_encrypted(
        path: impl AsRef<Path>,
        password: &[u8],
        chain_id: Hash,
        keys: WalletKeys,
    ) -> Result<Self, PowWalletError> {
        Self::open_encrypted_with_confirmations(
            path,
            password,
            chain_id,
            keys,
            DEFAULT_NORMAL_CONFIRMATIONS,
        )
    }

    pub fn open_encrypted_with_confirmations(
        path: impl AsRef<Path>,
        password: &[u8],
        chain_id: Hash,
        keys: WalletKeys,
        normal_confirmations: u64,
    ) -> Result<Self, PowWalletError> {
        let g_pool1 = hash_pool_v1(&chain_id);
        if keys.g_chain != chain_id || keys.g_pool1 != g_pool1 {
            return Err(PowWalletError::InvalidContext);
        }
        validate_threshold(normal_confirmations)?;
        let db = Database::create(path).map_err(persist)?;
        let existing = read_db_snapshot(&db)?;
        let mut state = match existing {
            Some(bytes) => {
                if !bytes.starts_with(b"GRAMWLT1") {
                    return Err(PowWalletError::Wallet(WalletError::CorruptState));
                }
                let plaintext = open_encrypted_snapshot_v1(password, &bytes)?;
                WalletState::decode_snapshot(&plaintext)?
            }
            None => WalletState::new(chain_id, g_pool1, normal_confirmations),
        };
        if state.chain_id != chain_id || state.g_pool1 != g_pool1 {
            return Err(corrupt("wallet snapshot is bound to a different chain"));
        }
        let persisted_keys = Self::adopt_key_set(&mut state, &keys)?;
        state.normal_confirmations = normal_confirmations;
        let tree = rebuild_tree(&state)?;
        let wallet = Self {
            keys: persisted_keys[0].clone(),
            extra_keys: persisted_keys[1..].to_vec(),
            state,
            tree,
            db: Some(db),
            telemetry: ScanTelemetry::default(),
            password: Some(Zeroizing::new(password.to_vec())),
            argon2: ARGON2_PRODUCTION_V1,
        };
        wallet.persist()?;
        Ok(wallet)
    }

    /// Reuse the persisted full subaddress key set on open (legacy snapshots
    /// without it adopt the caller's primary key). A supplied primary key must
    /// match the persisted primary; extra keys are restored from the snapshot.
    fn adopt_key_set(
        state: &mut WalletState,
        supplied: &WalletKeys,
    ) -> Result<Vec<WalletKeys>, PowWalletError> {
        if state.subaddress_keys.is_empty() {
            state.subaddress_keys = vec![supplied.clone()];
        } else {
            let first = &state.subaddress_keys[0];
            if first.g_chain != supplied.g_chain
                || first.pk != supplied.pk
                || first.sk != supplied.sk
            {
                return Err(corrupt("supplied primary key does not match persisted subaddress key set"));
            }
            if state.subaddress_keys.len() > 64 {
                return Err(corrupt("persisted subaddress key set exceeds gap limit"));
            }
            for key in &state.subaddress_keys {
                if key.g_chain != state.chain_id || key.g_pool1 != state.g_pool1 {
                    return Err(corrupt("persisted subaddress key has wrong chain context"));
                }
            }
        }
        Ok(state.subaddress_keys.clone())
    }

    /// Create a fresh encrypted wallet from a full multi-subaddress key set.
    /// Use `open_encrypted` afterwards with the primary key only: the snapshot
    /// persists and restores all extra subaddress spending/viewing keys.
    pub fn open_encrypted_with_subaddress_keys(
        path: impl AsRef<Path>,
        password: &[u8],
        chain_id: Hash,
        keys: Vec<WalletKeys>,
        normal_confirmations: u64,
    ) -> Result<Self, PowWalletError> {
        if keys.is_empty() || keys.len() > 64 {
            return Err(PowWalletError::InvalidConfiguration(
                "gap must be in 1..=64".into(),
            ));
        }
        validate_threshold(normal_confirmations)?;
        let g_pool1 = hash_pool_v1(&chain_id);
        for key in &keys {
            if key.g_chain != chain_id || key.g_pool1 != g_pool1 {
                return Err(PowWalletError::InvalidContext);
            }
        }
        let db = Database::create(path).map_err(persist)?;
        if read_db_snapshot(&db)?.is_some() {
            return Err(PowWalletError::InvalidConfiguration(
                "encrypted multi-subaddress open requires a fresh database; use open_encrypted to reopen".into(),
            ));
        }
        let mut state = WalletState::new(chain_id, g_pool1, normal_confirmations);
        state.subaddress_keys = keys.clone();
        let tree = rebuild_tree(&state)?;
        let wallet = Self {
            keys: keys[0].clone(),
            extra_keys: keys[1..].to_vec(),
            state,
            tree,
            db: Some(db),
            telemetry: ScanTelemetry::default(),
            password: Some(Zeroizing::new(password.to_vec())),
            argon2: ARGON2_PRODUCTION_V1,
        };
        wallet.persist()?;
        Ok(wallet)
    }

    fn persist(&self) -> Result<(), PowWalletError> {
        self.persist_state(&self.state)
    }

    fn persist_state(&self, state: &WalletState) -> Result<(), PowWalletError> {
        let Some(db) = &self.db else {
            return Ok(());
        };
        let plaintext = state.encode_snapshot();
        let bytes = if let Some(password) = &self.password {
            seal_encrypted_snapshot_v1(password, &plaintext, self.argon2)?
        } else {
            plaintext.to_vec()
        };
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
    pub fn g_pool1(&self) -> DigestV1 {
        self.state.g_pool1
    }
    pub fn keys(&self) -> &WalletKeys {
        &self.keys
    }
    pub fn subaddress_keys_len(&self) -> u32 {
        1 + self.extra_keys.len() as u32
    }
    pub fn subaddress_key(&self, idx: u32) -> Option<&WalletKeys> {
        if idx == 0 {
            Some(&self.keys)
        } else {
            self.extra_keys.get((idx - 1) as usize)
        }
    }
    fn all_keys(&self) -> impl Iterator<Item = (u32, &WalletKeys)> {
        std::iter::once((0u32, &self.keys)).chain(
            self.extra_keys
                .iter()
                .enumerate()
                .map(|(index, key)| (index as u32 + 1, key)),
        )
    }
    pub fn normal_confirmations(&self) -> u64 {
        self.state.normal_confirmations
    }
    /// Latest durable redb snapshot bytes (plaintext or encrypted envelope).
    /// Useful for diagnostics/backup without closing the open wallet.
    pub fn snapshot_bytes(&self) -> Result<Option<Vec<u8>>, PowWalletError> {
        match &self.db {
            Some(db) => read_db_snapshot(db),
            None => Ok(None),
        }
    }
    pub fn set_normal_confirmations(&mut self, value: u64) -> Result<(), PowWalletError> {
        validate_threshold(value)?;
        self.state.normal_confirmations = value;
        self.persist()
    }
    pub fn scan_telemetry(&self) -> ScanTelemetry {
        self.telemetry
    }
    pub fn reset_scan_telemetry(&mut self) {
        self.telemetry = ScanTelemetry::default();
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
    pub fn note(&self, commitment: &DigestV1) -> Option<&WalletNote> {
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
        self.state.scanned.values().flat_map(|record| record.exits.iter())
    }
    pub fn commitment_log(&self) -> &[DigestV1] {
        &self.state.commitment_log
    }
    pub fn commitment_root(&self) -> DigestV1 {
        self.tree.root()
    }
    pub fn commitment_path(&self, index: u64) -> Option<[DigestV1; 32]> {
        if index >= self.tree.len() {
            return None;
        }
        self.tree.path(index).ok()
    }
    pub fn commitment_root_at(&self, height: u64) -> Option<DigestV1> {
        self.state.scanned.get(&height).map(|record| record.commitment_root)
    }
    pub fn confirmations(&self, block_height: u64) -> u64 {
        match self.state.tip_height() {
            Some(tip) if block_height <= tip => tip - block_height + 1,
            _ => 0,
        }
    }
    fn find_leaf(&self, commitment: &DigestV1) -> Option<u64> {
        self.state
            .commitment_log
            .iter()
            .position(|leaf| leaf == commitment)
            .map(|index| index as u64)
    }
    fn reservation_for(&self, commitment: &DigestV1) -> Option<Hash> {
        for (txid, outgoing) in &self.state.outgoing {
            if outgoing.status.reserves()
                && outgoing
                    .inputs
                    .iter()
                    .any(|input| !input.is_dummy && input.note == *commitment)
            {
                return Some(*txid);
            }
        }
        None
    }
    pub fn note_status(&self, commitment: &DigestV1) -> Option<NoteStatus> {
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
            let Some(status) = self.note_status(commitment) else { continue };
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
    pub fn spendable_notes(&self) -> Vec<DigestV1> {
        self.state
            .notes
            .keys()
            .filter(|commitment| matches!(self.note_status(commitment), Some(NoteStatus::Spendable)))
            .copied()
            .collect()
    }
    pub fn pending(&self, txid: &Hash) -> Option<&PendingOutgoing> {
        self.state.outgoing.get(txid)
    }
    pub fn pending_outgoings(&self) -> impl Iterator<Item = &PendingOutgoing> {
        self.state.outgoing.values()
    }
    pub fn pending_for_note(&self, commitment: &DigestV1) -> Option<Hash> {
        self.reservation_for(commitment)
    }
    pub fn payments(&self) -> impl Iterator<Item = &WalletPaymentV1> {
        self.state.payments.iter()
    }
    pub fn payment_for_txid(&self, txid: &Hash) -> Option<&WalletPaymentV1> {
        self.state.payments.iter().find(|payment| payment.txid == *txid)
    }

    /// Export a portable payment proof from a live or restored sender's
    /// memo02 `OutgoingPaymentRecord` (the record stores the recipient opening
    /// and sent shared secret; the transaction's two ciphertexts are preserved
    /// with it). The recipient output is the non-change output.
    pub fn export_payment_proof(&self, txid: &Hash) -> Result<PaymentProofV1, WalletError> {
        let payment = self
            .payment_for_txid(txid)
            .ok_or(WalletError::InvalidPaymentProof)?;
        PaymentProofV1::new(
            &self.state.g_pool1,
            txid,
            payment.recipient_output_index,
            &payment.record.pk,
            payment.record.value,
            payment.record.rho,
            payment.record.rcm,
            payment.record.sent_shared_secret,
        )
    }

    pub fn witness_for_note(
        &self,
        commitment: &DigestV1,
    ) -> Result<SpendWitnessV1, PowWalletError> {
        let note = self
            .state
            .notes
            .get(commitment)
            .ok_or(PowWalletError::NoteNotFound(*commitment))?;
        let leaf_index = self
            .find_leaf(commitment)
            .ok_or(PowWalletError::NoteNotSpendable(*commitment))?;
        if leaf_index > u32::MAX as u64 {
            return Err(corrupt("commitment leaf index exceeds depth-32 path API"));
        }
        let path = self
            .tree
            .path(leaf_index)
            .map_err(|_| PowWalletError::NoteNotSpendable(*commitment))?;
        let root = self.tree.root();
        if crate::path_root_v1(&self.state.g_pool1, commitment, leaf_index as u32, &path)? != root {
            return Err(corrupt("commitment log witness does not reproduce its root"));
        }
        if let Some(record) = self.state.tip_record() {
            if record.commitment_root != root || record.commitment_count != self.tree.len() {
                return Err(corrupt("commitment log and scanned tip summary diverged"));
            }
        }
        let tip = self.state.tip_height().ok_or(PowWalletError::NoTip)?;
        let _ = tip;
        let owner = self
            .subaddress_key(note.subaddr_idx)
            .filter(|key| key.pk == note.pk)
            .ok_or_else(|| corrupt("note subaddress key is not available"))?;
        Ok(TxWitnessInputV1 {
            is_dummy: false,
            note: note.commitment,
            value: note.value,
            pk: note.pk,
            rho: note.rho,
            rcm: note.rcm,
            sk: owner.sk,
            nullifier: note.nullifier,
            leaf_index: Some(leaf_index),
            path,
            root,
        })
    }
    pub fn spendable_witness(
        &self,
        commitment: &DigestV1,
    ) -> Result<SpendWitnessV1, PowWalletError> {
        match self.note_status(commitment) {
            Some(NoteStatus::Spendable) => self.witness_for_note(commitment),
            Some(_) => Err(PowWalletError::NoteNotSpendable(*commitment)),
            None => Err(PowWalletError::NoteNotFound(*commitment)),
        }
    }

    // -- scanning / rollback ------------------------------------------------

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
                    telemetry: ScanTelemetry::default(),
                });
            }
        }
        if block.header.g != self.state.chain_id {
            return Err(PowWalletError::InvalidBlock(
                "header chain id is not this wallet's chain".into(),
            ));
        }
        // HIGH-3: stage every mutation on a private working copy. Any error
        // (including an invalid competing block after rollback) leaves the
        // live wallet, its telemetry and the durable redb snapshot untouched.
        let mut staged = PowWallet {
            keys: self.keys.clone(),
            extra_keys: self.extra_keys.clone(),
            state: self.state.clone(),
            tree: self.tree.clone(),
            db: None,
            telemetry: self.telemetry,
            password: None,
            argon2: self.argon2,
        };
        let mut events = Vec::new();
        let mut reorg = None;
        if height == 0 {
            if block.header.parent_block_id != [0u8; 64] {
                return Err(PowWalletError::InvalidBlock("genesis parent must be zero".into()));
            }
            if staged.state.tip_height().is_some() {
                return Err(PowWalletError::InvalidBlock(
                    "a different genesis block was already scanned".into(),
                ));
            }
        } else {
            let tip = staged.state.tip_height().ok_or(PowWalletError::NoTip)?;
            let parent_height = height - 1;
            if parent_height > tip {
                return Err(PowWalletError::MissingAncestor {
                    have: Some(tip),
                    need: parent_height,
                });
            }
            let parent_matches = staged
                .state
                .scanned
                .get(&parent_height)
                .map(|record| record.block_id == block.header.parent_block_id)
                .unwrap_or(false);
            let rollback_height = if parent_matches {
                if parent_height < tip {
                    Some(parent_height)
                } else {
                    None
                }
            } else {
                let common = (0..=parent_height)
                    .rev()
                    .find(|candidate| {
                        staged
                            .state
                            .scanned
                            .get(candidate)
                            .map(|record| record.block_id == block.header.parent_block_id)
                            .unwrap_or(false)
                    })
                    .ok_or(PowWalletError::UnknownParent(block.header.parent_block_id))?;
                if common != parent_height {
                    return Err(PowWalletError::UnknownParent(block.header.parent_block_id));
                }
                Some(common)
            };
            if let Some(ancestor) = rollback_height {
                if let Some(info) = staged.rollback_to_internal(ancestor, &mut events)? {
                    reorg = Some(info);
                }
                // No premature revalidate_pending here: the competing block
                // must be prepared/applied first (coinbase activation leaves
                // from the new branch are not in the working tree yet).
            }
        }
        let prepared = staged.prepare_block(block)?;
        let telemetry = prepared.telemetry;
        staged.apply_prepared(prepared, &mut events)?;
        // Exactly one pending revalidation, after the whole new block is in
        // the staged state/tree.
        staged.revalidate_pending(prover, &mut events);
        staged.telemetry.add(&telemetry);
        // Persist the complete staged snapshot before exposing it in memory.
        // A redb failure also leaves self unchanged (disk keeps the old row).
        self.persist_state(&staged.state)?;
        self.state = staged.state;
        self.tree = staged.tree;
        self.telemetry = staged.telemetry;
        Ok(ScanOutcome {
            block_id,
            height,
            reorg,
            events,
            already_known: false,
            telemetry,
        })
    }

    fn rollback_to_internal(
        &mut self,
        ancestor_height: u64,
        events: &mut Vec<WalletEvent>,
    ) -> Result<Option<ReorgInfo>, PowWalletError> {
        let old_tip_height = self.state.tip_height().ok_or(PowWalletError::NoTip)?;
        if ancestor_height > old_tip_height {
            return Err(PowWalletError::InvalidBlock("rollback target above tip".into()));
        }
        if ancestor_height == old_tip_height {
            return Ok(None);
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
        for height in ((ancestor_height + 1)..=old_tip_height).rev() {
            let Some(record) = self.state.scanned.remove(&height) else {
                return Err(corrupt("scanned height missing during rollback"));
            };
            for nullifier in &record.nullifiers {
                if self.state.nullifier_spends.remove(nullifier) == Some(height) {
                    if let Some(note) = self
                        .state
                        .notes
                        .values()
                        .find(|note| note.nullifier == *nullifier)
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
        }
        self.state.payments.retain(|payment| payment.height <= ancestor_height);
        self.state.commitment_log.truncate(ancestor.commitment_count as usize);
        self.tree = rebuild_tree(&self.state)?;
        self.state.last_common_ancestor = Some(Checkpoint {
            height: ancestor_height,
            block_id: ancestor.block_id,
        });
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
        let info = ReorgInfo {
            from_height: old_tip_height,
            from_block_id: from.block_id,
            common_ancestor_height: ancestor_height,
            common_ancestor_id: ancestor.block_id,
            disconnected_blocks: old_tip_height - ancestor_height,
        };
        events.push(WalletEvent::Reorg { info });
        Ok(Some(info))
    }

    fn anchor_valid_at_tip(&self, anchor_root: &DigestV1, anchor_height: u64) -> bool {
        let Some(tip) = self.state.tip_height() else { return false };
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

    fn drop_pending(
        &mut self,
        txid: Hash,
        at_height: u64,
        reason: DropReasonKind,
        events: &mut Vec<WalletEvent>,
    ) {
        if let Some(entry) = self.state.outgoing.get_mut(&txid) {
            entry.status = PendingStatus::Dropped { at_height, reason };
        }
        events.push(WalletEvent::PendingDropped { txid, at_height, reason });
        if let DropReasonKind::ConflictConfirmedSpent { nullifier, spent_height } = reason {
            events.push(WalletEvent::ConflictConfirmedSpent {
                txid,
                nullifier,
                spent_height,
            });
        }
    }

    fn revalidate_pending(&mut self, prover: &dyn TxProver, events: &mut Vec<WalletEvent>) {
        let Some(tip) = self.state.tip_height() else { return };
        let keys: Vec<Hash> = self
            .state
            .outgoing
            .iter()
            .filter(|(_, outgoing)| outgoing.status.reserves())
            .map(|(txid, _)| *txid)
            .collect();
        for txid in keys {
            let Some(outgoing) = self.state.outgoing.get(&txid).cloned() else { continue };
            if !outgoing.status.reserves() {
                continue;
            }
            if let Some(input) = outgoing
                .inputs
                .iter()
                .find(|input| self.state.nullifier_spends.contains_key(&input.nullifier))
            {
                let spent_height = self
                    .state
                    .nullifier_spends
                    .get(&input.nullifier)
                    .copied()
                    .unwrap_or(tip);
                self.drop_pending(
                    txid,
                    tip,
                    DropReasonKind::ConflictConfirmedSpent {
                        nullifier: input.nullifier,
                        spent_height,
                    },
                    events,
                );
                continue;
            }
            if let Some(input) = outgoing
                .inputs
                .iter()
                .find(|input| !input.is_dummy && !self.state.notes.contains_key(&input.note))
            {
                self.drop_pending(
                    txid,
                    tip,
                    DropReasonKind::InputNoteGone { note: input.note },
                    events,
                );
                continue;
            }
            if let Some(input) = outgoing
                .inputs
                .iter()
                .find(|input| !input.is_dummy && self.find_leaf(&input.note).is_none())
            {
                self.drop_pending(
                    txid,
                    tip,
                    DropReasonKind::InputNotActivated { note: input.note },
                    events,
                );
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
        let anchor_root = self.tree.root();
        let mut inputs: Vec<TxWitnessInputV1> = Vec::with_capacity(2);
        for input in &outgoing.inputs {
            if input.is_dummy {
                inputs.push(TxWitnessInputV1 {
                    is_dummy: true,
                    note: input.note,
                    value: 0,
                    pk: input.pk,
                    rho: input.rho,
                    rcm: input.rcm,
                    sk: input.sk,
                    nullifier: input.nullifier,
                    leaf_index: None,
                    path: [[0u32; 12]; 32],
                    root: anchor_root,
                });
            } else {
                let witness = self.witness_for_note(&input.note)?;
                inputs.push(witness);
            }
        }
        let inputs: [TxWitnessInputV1; 2] = inputs
            .try_into()
            .map_err(|_| corrupt("pending transaction does not have two inputs"))?;
        let outputs: [TxOutputSpecV1; 2] = std::array::from_fn(|index| TxOutputSpecV1 {
            value: outgoing.output_openings[index].value,
            pk: outgoing.output_openings[index].pk,
            rho: outgoing.output_openings[index].rho,
            rcm: outgoing.output_openings[index].rcm,
            commitment: field_to_digest_v1(&outgoing.tx.statement.cm_out[index]),
            ciphertext: if index == 0 { outgoing.tx.ct0 } else { outgoing.tx.ct1 },
        });
        let request = TxProveRequestV1 {
            g_chain: self.state.chain_id,
            g_pool1: self.state.g_pool1,
            kind: outgoing.kind,
            anchor_root,
            anchor_height: tip,
            fee: outgoing.fee,
            inputs,
            outputs,
        };
        let tx = prover.prove(&request)?;
        validate_prover_transaction(&request, &tx)?;
        let txid = tx
            .txid()
            .map_err(|error| PowWalletError::InvalidProverTransaction(error.to_string()))?;
        let anchor_changed = anchor_root != outgoing.anchor_root;
        if anchor_changed && txid == outgoing.txid {
            return Err(PowWalletError::InvalidProverTransaction(
                "replacement txid did not change".into(),
            ));
        }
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
            output_openings: outgoing.output_openings.clone(),
            fee: outgoing.fee,
            status: PendingStatus::Pending,
            created_at_height: outgoing.created_at_height,
            lineage,
            reproof_count: outgoing.reproof_count.saturating_add(1),
        })
    }

    fn prepare_block(&self, block: &BlockBody) -> Result<PreparedBlock, PowWalletError> {
        let header = &block.header;
        let height = header.height;
        let g_pool1 = self.state.g_pool1;
        let mut telemetry = ScanTelemetry::default();
        let mut commitments: Vec<DigestV1> = Vec::new();
        let mut created_notes: Vec<WalletNote> = Vec::new();
        let mut created_note_ids: Vec<DigestV1> = Vec::new();
        let mut nullifiers: Vec<DigestV1> = Vec::new();
        let mut seen_nullifiers: HashSet<DigestV1> = HashSet::new();
        let mut txids: Vec<Hash> = Vec::new();
        let mut exits: Vec<ExitRecord> = Vec::new();
        let mut coinbase_outputs: Vec<CoinbasePublicOutput> = Vec::new();
        let mut activations: Vec<ActivationEvent> = Vec::new();
        let mut seen_created: HashSet<DigestV1> = HashSet::new();
        let mut payments: Vec<WalletPaymentV1> = Vec::new();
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
                fees = fees.checked_add(entry.statement.fee).ok_or_else(|| {
                    PowWalletError::InvalidBlock("fee total overflow".into())
                })?;
            }
            validate_coinbase(coinbase, &g_pool1, height, fees)
                .map_err(|error| PowWalletError::InvalidBlock(format!("coinbase: {error}")))?;
            let coinbase_id = coinbase
                .coinbase_id()
                .map_err(|error| PowWalletError::InvalidBlock(format!("coinbase id: {error}")))?;
            for (index, output) in coinbase.outputs.iter().enumerate() {
                let commitment = note_commitment_v1(
                    &g_pool1,
                    output.value,
                    &output.pk,
                    &output.rho,
                    &output.rcm,
                )
                .map_err(|error| {
                    PowWalletError::InvalidBlock(format!("coinbase commitment: {error}"))
                })?;
                let owner = if height >= self.state.note_floor_height {
                    self.all_keys()
                        .find(|(_, key)| key.pk == output.pk)
                        .map(|(idx, key)| (idx, key.pk, key.sk))
                } else {
                    None
                };
                let owned = owner.is_some();
                coinbase_outputs.push(CoinbasePublicOutput {
                    value: output.value,
                    pk: output.pk,
                    rho: output.rho,
                    rcm: output.rcm,
                    commitment,
                    owned,
                });
                if let Some((subaddr_idx, pk, sk)) = owner {
                    if self.state.notes.contains_key(&commitment)
                        || !seen_created.insert(commitment)
                    {
                        return Err(PowWalletError::InvalidBlock(
                            "duplicate wallet note commitment in block".into(),
                        ));
                    }
                    let _ = pk;
                    let nullifier = crate::nullifier_v1(&g_pool1, &sk, &output.rho)?;
                    created_note_ids.push(commitment);
                    created_notes.push(WalletNote {
                        commitment,
                        nullifier,
                        value: output.value,
                        pk: output.pk,
                        rho: output.rho,
                        rcm: output.rcm,
                        created_height: height,
                        output_index: index as u8,
                        subaddr_idx,
                        origin: NoteOrigin::Coinbase,
                        created_by_txid: coinbase_id,
                    });
                }
                telemetry.coinbase_outputs += 1;
            }
        }

        if height > MATURITY_BLOCKS {
            let created_height = height - MATURITY_BLOCKS;
            let created = self
                .state
                .scanned
                .get(&created_height)
                .ok_or_else(|| corrupt("coinbase creation record missing at activation height"))?;
            let activated: Vec<DigestV1> = created
                .coinbase_outputs
                .iter()
                .map(|output| output.commitment)
                .collect();
            if activated.is_empty() {
                return Err(PowWalletError::InvalidBlock(
                    "coinbase creation has no outputs".into(),
                ));
            }
            let start = self.state.commitment_log.len() as u64 + commitments.len() as u64;
            if start + activated.len() as u64 > u32::MAX as u64 {
                return Err(PowWalletError::InvalidBlock(
                    "commitment tree capacity exceeded".into(),
                ));
            }
            let leaf_indices: Vec<u64> =
                (0..activated.len() as u64).map(|offset| start + offset).collect();
            commitments.extend_from_slice(&activated);
            activations.push(ActivationEvent {
                created_height,
                at_height: height,
                commitments: activated,
                leaf_indices,
            });
        }

        for entry in &block.transactions {
            let statement = &entry.statement;
            statement
                .validate()
                .map_err(|error| PowWalletError::InvalidBlock(format!("statement: {error}")))?;
            if field_to_digest_v1(&statement.g_pool1) != g_pool1 {
                return Err(PowWalletError::InvalidBlock(
                    "transaction statement g_pool1 mismatch".into(),
                ));
            }
            let anchor_root = field_to_digest_v1(&statement.anchor_root);
            if !self.anchor_allowed_for_block(height, &anchor_root) {
                return Err(PowWalletError::InvalidBlock(
                    "transaction anchor is not a canonical post-block root in the parent window"
                        .into(),
                ));
            }
            let kind = entry
                .kind()
                .map_err(|error| PowWalletError::InvalidBlock(error.to_string()))?;
            let txid = entry
                .txid()
                .map_err(|error| PowWalletError::InvalidBlock(error.to_string()))?;
            txids.push(txid);
            let tx_nullifiers = [field_to_digest_v1(&statement.nf[0]), field_to_digest_v1(&statement.nf[1])];
            if tx_nullifiers[0] == tx_nullifiers[1] {
                return Err(PowWalletError::InvalidBlock("duplicate nullifier in transaction".into()));
            }
            for nullifier in &tx_nullifiers {
                if self.state.nullifier_spends.contains_key(nullifier)
                    || !seen_nullifiers.insert(*nullifier)
                {
                    return Err(PowWalletError::InvalidBlock(
                        "duplicate nullifier in block".into(),
                    ));
                }
                nullifiers.push(*nullifier);
            }
            match kind {
                TxKind::Normal => {
                    if entry.exit_openings.is_some()
                        || classify_tx_kind_v1(&entry.ct0, &entry.ct1) != TxKindV1::Normal
                    {
                        return Err(PowWalletError::InvalidBlock(
                            "Normal transaction has wrong ciphertext layout/openings".into(),
                        ));
                    }
                    validate_normal_ciphertext_v1(&entry.ct0).map_err(|error| {
                        PowWalletError::InvalidBlock(format!("Normal ct0: {error}"))
                    })?;
                    validate_normal_ciphertext_v1(&entry.ct1).map_err(|error| {
                        PowWalletError::InvalidBlock(format!("Normal ct1: {error}"))
                    })?;
                    for index in 0..2usize {
                        let commitment = field_to_digest_v1(&statement.cm_out[index]);
                        commitments.push(commitment);
                        let ciphertext = if index == 0 { &entry.ct0 } else { &entry.ct1 };
                        for (subaddr_idx, key) in
                            self.all_keys().filter(|_| height >= self.state.note_floor_height)
                        {
                            let Ok(scanned) =
                                key.scan_output_v1(&commitment, ciphertext, &mut telemetry)
                            else {
                                continue;
                            };
                            let outgoing_authenticated = match &scanned.outgoing {
                                Some(record) => {
                                    // HIGH-1/R2: the private ovk MAC + sibling
                                    // binding authenticate outgoing history only.
                                    let sibling_ok = verify_outgoing_record_against_tx_v1(
                                        &g_pool1,
                                        &key.ovk,
                                        &scanned.self_rho,
                                        &scanned.self_rcm,
                                        record,
                                        index as u8,
                                        entry,
                                    )
                                    .is_ok();
                                    // R2-HIGH-1: nullifier ownership is checked
                                    // strictly against wallet-owned (incl. spent)
                                    // notes and notes created earlier in this block.
                                    let nf_known = tx_nullifiers.iter().any(|nf| {
                                        self.state
                                            .notes
                                            .values()
                                            .any(|note| note.nullifier == *nf)
                                            || created_notes.iter().any(|note| note.nullifier == *nf)
                                    });
                                    sibling_ok && nf_known
                                }
                                None => false,
                            };
                            // ALWAYS credit a positively-valued spendable note,
                            // even when outgoing memo02 authentication fails.
                            if let Some(note) = scanned.spendable {
                                if self.state.notes.contains_key(&note.commitment)
                                    || !seen_created.insert(note.commitment)
                                {
                                    return Err(PowWalletError::InvalidBlock(
                                        "duplicate wallet note commitment in block".into(),
                                    ));
                                }
                                created_note_ids.push(note.commitment);
                                created_notes.push(WalletNote {
                                    commitment: note.commitment,
                                    nullifier: note.nullifier,
                                    value: note.value,
                                    pk: note.pk,
                                    rho: note.rho,
                                    rcm: note.rcm,
                                    created_height: height,
                                    output_index: index as u8,
                                    subaddr_idx,
                                    origin: NoteOrigin::Normal,
                                    created_by_txid: txid,
                                });
                            }
                            if outgoing_authenticated {
                                if let Some(record) = scanned.outgoing {
                                    payments.push(WalletPaymentV1 {
                                        txid,
                                        height,
                                        recipient_output_index: 1u8 - index as u8,
                                        record,
                                        ct0: entry.ct0,
                                        ct1: entry.ct1,
                                    });
                                }
                            }
                            break;
                        }
                    }
                }
                TxKind::TurnstileExit => {
                    let openings = entry.exit_openings.as_ref().ok_or_else(|| {
                        PowWalletError::InvalidBlock("TurnstileExit openings missing".into())
                    })?;
                    let expected_commitments = [
                        field_to_digest_v1(&statement.cm_out[0]),
                        field_to_digest_v1(&statement.cm_out[1]),
                    ];
                    let exit_value = validate_turnstile_exit_v1(
                        &g_pool1,
                        &expected_commitments,
                        openings,
                        &entry.ct0,
                        &entry.ct1,
                    )
                    .map_err(|error| {
                        PowWalletError::InvalidBlock(format!("TurnstileExit: {error}"))
                    })?;
                    let openings_digest = exit_openings_digest_v1(&g_pool1, openings)
                        .map_err(|error| PowWalletError::InvalidBlock(error.to_string()))?;
                    exits.push(ExitRecord {
                        txid,
                        height,
                        exit_value,
                        openings_digest,
                        nullifiers: tx_nullifiers,
                        commitments: expected_commitments,
                        openings: (*openings).clone(),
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
            telemetry,
            payments,
        })
    }

    fn anchor_allowed_for_block(&self, height: u64, anchor: &DigestV1) -> bool {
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
            self.tree.append(leaf)?;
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
                commitments: activation.commitments.clone(),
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
        self.state.payments.extend(prepared.payments);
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
            let Some(outgoing) = self.state.outgoing.get(&txid).cloned() else { continue };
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
                self.drop_pending(
                    txid,
                    height,
                    DropReasonKind::ConflictConfirmedSpent {
                        nullifier: input.nullifier,
                        spent_height,
                    },
                    events,
                );
            }
        }
        events.push(WalletEvent::BlockConnected { height, block_id });
        Ok(())
    }

    // -- spend construction -------------------------------------------------

    fn input_for_spend(
        &self,
        input: SpendInputV1,
    ) -> Result<(PendingInputV1, TxWitnessInputV1), PowWalletError> {
        let anchor_root = self.tree.root();
        match input {
            SpendInputV1::Dummy => {
                let dummy: DummyInputV1 = fresh_dummy_input_v1(self.state.chain_id)?;
                let pending = PendingInputV1 {
                    is_dummy: true,
                    note: dummy.commitment,
                    nullifier: dummy.nullifier,
                    value: 0,
                    pk: dummy.pk,
                    rho: dummy.rho,
                    rcm: dummy.rcm,
                    sk: dummy.sk,
                };
                let witness = TxWitnessInputV1 {
                    is_dummy: true,
                    note: dummy.commitment,
                    value: 0,
                    pk: dummy.pk,
                    rho: dummy.rho,
                    rcm: dummy.rcm,
                    sk: dummy.sk,
                    nullifier: dummy.nullifier,
                    leaf_index: None,
                    path: [[0u32; 12]; 32],
                    root: anchor_root,
                };
                Ok((pending, witness))
            }
            SpendInputV1::Note(commitment) => {
                let note = self
                    .state
                    .notes
                    .get(&commitment)
                    .ok_or(PowWalletError::NoteNotFound(commitment))?;
                match self.note_status(&commitment) {
                    Some(NoteStatus::Spendable) => {}
                    Some(_) => return Err(PowWalletError::NoteNotSpendable(commitment)),
                    None => return Err(PowWalletError::NoteNotFound(commitment)),
                }
                let witness = self.witness_for_note(&commitment)?;
                let owner = self
                    .subaddress_key(note.subaddr_idx)
                    .filter(|key| key.pk == note.pk)
                    .ok_or_else(|| corrupt("note subaddress key is not available"))?;
                let pending = PendingInputV1 {
                    is_dummy: false,
                    note: commitment,
                    nullifier: note.nullifier,
                    value: note.value,
                    pk: note.pk,
                    rho: note.rho,
                    rcm: note.rcm,
                    sk: owner.sk,
                };
                Ok((pending, witness))
            }
        }
    }

    fn prepare_inputs(
        &self,
        inputs: [SpendInputV1; 2],
    ) -> Result<([PendingInputV1; 2], [TxWitnessInputV1; 2]), PowWalletError> {
        if let (SpendInputV1::Note(left), SpendInputV1::Note(right)) = (inputs[0], inputs[1]) {
            if left == right {
                return Err(PowWalletError::DuplicateInput);
            }
        }
        let first = self.input_for_spend(inputs[0])?;
        let second = self.input_for_spend(inputs[1])?;
        if first.0.nullifier == second.0.nullifier {
            return Err(PowWalletError::DuplicateInput);
        }
        if !first.0.is_dummy && !second.0.is_dummy && first.0.note == second.0.note {
            return Err(PowWalletError::DuplicateInput);
        }
        Ok(([first.0, second.0], [first.1, second.1]))
    }

    fn fresh_opening_values(&self) -> Result<([u32; 4], [u32; 4]), PowWalletError> {
        let rho_bytes = os_random::<16>()?;
        let rcm_bytes = os_random::<16>()?;
        Ok((canonical_words_v1(&rho_bytes), canonical_words_v1(&rcm_bytes)))
    }

    pub fn create_normal_spend(
        &mut self,
        prover: &dyn TxProver,
        inputs: [SpendInputV1; 2],
        outputs: [NormalOutputV1; 2],
        fee: u64,
    ) -> Result<PendingOutgoing, PowWalletError> {
        self.create_normal_spend_internal(prover, inputs, outputs, fee, false)
    }

    fn create_normal_spend_internal(
        &mut self,
        prover: &dyn TxProver,
        inputs: [SpendInputV1; 2],
        outputs: [NormalOutputV1; 2],
        fee: u64,
        allow_zero_self_change: bool,
    ) -> Result<PendingOutgoing, PowWalletError> {
        validate_fee(fee)?;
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
            .ok_or_else(|| PowWalletError::InvalidSpend("outputs+fee overflow".into()))?;
        if input_total != needed {
            return Err(PowWalletError::InvalidSpend(format!(
                "inputs {input_total} do not equal outputs+fee {needed}"
            )));
        }
        if outputs.iter().any(|output| output.value == 0) {
            let self_bundle = self.keys.bundle();
            let valid_zero_change = allow_zero_self_change
                && outputs[0].value >= 1
                && outputs[1].value == 0
                && outputs[1].recipient == self_bundle;
            if !valid_zero_change {
                return Err(PowWalletError::InvalidSpend(
                    "wallet normal outputs must have value >= 1 (zero only as self change)".into(),
                ));
            }
        }
        let g_pool1 = self.state.g_pool1;
        let mut specs: Vec<TxOutputSpecV1> = Vec::with_capacity(2);
        let mut openings: Vec<ExitOpeningV1> = Vec::with_capacity(2);
        for output in &outputs {
            output.recipient.validate(&g_pool1)?;
            let (rho, rcm) = self.fresh_opening_values()?;
            let encrypted: EncryptedNoteV1 = if output.value == 0 {
                encrypt_zero_value_self_output_v1(&g_pool1, &output.recipient, &rho, &rcm)?
            } else {
                encrypt_note_v1(&g_pool1, &output.recipient, output.value, &rho, &rcm)?
            };
            openings.push(ExitOpeningV1 {
                value: output.value,
                pk: output.recipient.pk,
                rho,
                rcm,
            });
            specs.push(TxOutputSpecV1 {
                value: output.value,
                pk: output.recipient.pk,
                rho,
                rcm,
                commitment: encrypted.commitment,
                ciphertext: encrypted.ciphertext,
            });
        }
        let outputs: [TxOutputSpecV1; 2] = specs
            .try_into()
            .map_err(|_| corrupt("normal output count"))?;
        let output_openings: [ExitOpeningV1; 2] = openings
            .try_into()
            .map_err(|_| corrupt("normal opening count"))?;
        let anchor_root = self.tree.root();
        let request = TxProveRequestV1 {
            g_chain: self.state.chain_id,
            g_pool1,
            kind: TxKind::Normal,
            anchor_root,
            anchor_height: tip,
            fee,
            inputs: witnesses,
            outputs,
        };
        let tx = prover.prove(&request)?;
        validate_prover_transaction(&request, &tx)?;
        let txid = tx
            .txid()
            .map_err(|error| PowWalletError::InvalidProverTransaction(error.to_string()))?;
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
            status: PendingStatus::Pending,
            created_at_height: tip,
            lineage: Vec::new(),
            reproof_count: 0,
        };
        self.state.outgoing.insert(txid, pending.clone());
        self.persist()?;
        Ok(pending)
    }

    /// Build and prove an actual consolidation transaction to self using the
    /// two smallest strictly spendable/unreserved notes whose sum exceeds the
    /// selected tier fee. Maturity and confirmation policy are enforced by
    /// `note_status`, so locked/immature notes are never selected. Returns
    /// `None` when no profitable pair exists.
    pub fn build_consolidation_tx(
        &mut self,
        prover: &dyn TxProver,
        tier: crate::coinselect::FeeTier,
    ) -> Result<Option<PendingOutgoing>, PowWalletError> {
        let fee = tier.fee();
        let mut spendable: Vec<(DigestV1, u64, u64)> = self
            .state
            .notes
            .iter()
            .filter(|(commitment, _)| {
                matches!(self.note_status(commitment), Some(NoteStatus::Spendable))
            })
            .map(|(commitment, note)| (*commitment, note.value, note.created_height))
            .collect();
        spendable.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then(a.2.cmp(&b.2))
                .then(a.0.cmp(&b.0))
        });
        let mut pair = None;
        'search: for left in 0..spendable.len() {
            for right in (left + 1)..spendable.len() {
                if let Some(sum) = spendable[left].1.checked_add(spendable[right].1) {
                    if sum > fee {
                        pair = Some((spendable[left], spendable[right], sum));
                        break 'search;
                    }
                }
            }
        }
        let Some((left, right, sum)) = pair else {
            return Ok(None);
        };
        let output_total = sum - fee;
        if output_total < 1 {
            return Ok(None);
        }
        let bundle = self.keys.bundle();
        // Shared deterministic rule: ONE spendable self output of
        // `sum - fee` (Memo Empty) and ONE value-zero self output
        // (Memo Empty) that is deliberately never credited as a note.
        let pending = self.create_normal_spend_internal(
            prover,
            [SpendInputV1::Note(left.0), SpendInputV1::Note(right.0)],
            [
                NormalOutputV1 {
                    recipient: bundle.clone(),
                    value: output_total,
                },
                NormalOutputV1 {
                    recipient: bundle,
                    value: 0,
                },
            ],
            fee,
            true,
        )?;
        Ok(Some(pending))
    }

    pub fn create_turnstile_exit(
        &mut self,
        prover: &dyn TxProver,
        inputs: [SpendInputV1; 2],
        openings: [ExitOpeningV1; 2],
        fee: u64,
    ) -> Result<PendingOutgoing, PowWalletError> {
        validate_fee(fee)?;
        let tip = self.state.tip_height().ok_or(PowWalletError::NoTip)?;
        let g_pool1 = self.state.g_pool1;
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
            .ok_or_else(|| PowWalletError::InvalidSpend("exit+fee overflow".into()))?;
        if input_total != needed {
            return Err(PowWalletError::InvalidSpend(format!(
                "inputs {input_total} do not equal exit+fee {needed}"
            )));
        }
        let commitments = [
            note_commitment_v1(
                &g_pool1,
                openings[0].value,
                &openings[0].pk,
                &openings[0].rho,
                &openings[0].rcm,
            )
            .map_err(|error| PowWalletError::InvalidSpend(format!("opening 0: {error}")))?,
            note_commitment_v1(
                &g_pool1,
                openings[1].value,
                &openings[1].pk,
                &openings[1].rho,
                &openings[1].rcm,
            )
            .map_err(|error| PowWalletError::InvalidSpend(format!("opening 1: {error}")))?,
        ];
        let ct0 = turnstile_exit_ciphertext_v1(&g_pool1, &openings)
            .map_err(|error| PowWalletError::InvalidSpend(format!("exit ciphertext: {error}")))?;
        let ct1 = [0u8; CT_V1_LEN];
        validate_turnstile_exit_v1(&g_pool1, &commitments, &openings, &ct0, &ct1)
            .map_err(|error| PowWalletError::InvalidSpend(format!("TurnstileExit: {error}")))?;
        let outputs: [TxOutputSpecV1; 2] = std::array::from_fn(|index| TxOutputSpecV1 {
            value: openings[index].value,
            pk: openings[index].pk,
            rho: openings[index].rho,
            rcm: openings[index].rcm,
            commitment: commitments[index],
            ciphertext: if index == 0 { ct0 } else { ct1 },
        });
        let anchor_root = self.tree.root();
        let request = TxProveRequestV1 {
            g_chain: self.state.chain_id,
            g_pool1,
            kind: TxKind::TurnstileExit,
            anchor_root,
            anchor_height: tip,
            fee,
            inputs: witnesses,
            outputs,
        };
        let tx = prover.prove(&request)?;
        validate_prover_transaction(&request, &tx)?;
        let txid = tx
            .txid()
            .map_err(|error| PowWalletError::InvalidProverTransaction(error.to_string()))?;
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
            output_openings: openings,
            fee,
            status: PendingStatus::Pending,
            created_at_height: tip,
            lineage: Vec::new(),
            reproof_count: 0,
        };
        self.state.outgoing.insert(txid, pending.clone());
        self.persist()?;
        Ok(pending)
    }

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
                let reason = DropReasonKind::ConflictConfirmedSpent {
                    nullifier: input.nullifier,
                    spent_height: *spent_height,
                };
                self.drop_pending(*txid, tip, reason, &mut events);
                self.persist()?;
                return Ok(events);
            }
            if !input.is_dummy && !self.state.notes.contains_key(&input.note) {
                let reason = DropReasonKind::InputNoteGone { note: input.note };
                self.drop_pending(*txid, tip, reason, &mut events);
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

fn validate_prover_transaction(
    request: &TxProveRequestV1,
    tx: &BlockTransaction,
) -> Result<(), PowWalletError> {
    let rejects = |message: &str| PowWalletError::InvalidProverTransaction(message.into());
    if tx.proof.len() > MAX_PROOF_V1_BYTES {
        return Err(rejects("proof exceeds MAX_PROOF_V1_BYTES"));
    }
    let expected_ct_digest = ct_binding_digest_v1(
        &request.g_pool1,
        &request.outputs[0].ciphertext,
        &request.outputs[1].ciphertext,
    )
    .map_err(|error| PowWalletError::InvalidProverTransaction(error.to_string()))?;
    let expected = StatementV1 {
        g_pool1: digest_to_field_v1(&request.g_pool1)?,
        anchor_root: digest_to_field_v1(&request.anchor_root)?,
        nf: [
            digest_to_field_v1(&request.inputs[0].nullifier)?,
            digest_to_field_v1(&request.inputs[1].nullifier)?,
        ],
        cm_out: [
            digest_to_field_v1(&request.outputs[0].commitment)?,
            digest_to_field_v1(&request.outputs[1].commitment)?,
        ],
        fee: request.fee,
        ct_binding_digest: digest_to_field_v1(&expected_ct_digest)?,
    };
    if tx.statement != expected {
        return Err(rejects("statement differs from the fresh request"));
    }
    if tx.ct0 != request.outputs[0].ciphertext || tx.ct1 != request.outputs[1].ciphertext {
        return Err(rejects("ciphertexts differ from the request"));
    }
    match request.kind {
        TxKind::Normal => {
            if tx.exit_openings.is_some() || classify_tx_kind_v1(&tx.ct0, &tx.ct1) != TxKindV1::Normal {
                return Err(rejects("Normal layout/openings mismatch"));
            }
            validate_normal_ciphertext_v1(&tx.ct0).map_err(|_| rejects("ct0 not Normal v1"))?;
            validate_normal_ciphertext_v1(&tx.ct1).map_err(|_| rejects("ct1 not Normal v1"))?;
        }
        TxKind::TurnstileExit => {
            if classify_tx_kind_v1(&tx.ct0, &tx.ct1) != TxKindV1::TurnstileExit {
                return Err(rejects("TurnstileExit ciphertext layout mismatch"));
            }
            let openings = tx
                .exit_openings
                .as_ref()
                .ok_or_else(|| rejects("TurnstileExit openings missing"))?;
            let expected_openings = exit_openings_from_request(request);
            if *openings != expected_openings {
                return Err(rejects("TurnstileExit openings differ from request"));
            }
            validate_turnstile_exit_v1(
                &request.g_pool1,
                &[
                    request.outputs[0].commitment,
                    request.outputs[1].commitment,
                ],
                openings,
                &tx.ct0,
                &tx.ct1,
            )
            .map_err(|error| PowWalletError::InvalidProverTransaction(error.to_string()))?;
        }
    }
    Ok(())
}

struct PreparedBlock {
    height: u64,
    block_id: Hash,
    parent_id: Hash,
    block_work: [u8; 32],
    cumulative_work: [u8; 32],
    commitments: Vec<DigestV1>,
    created_notes: Vec<WalletNote>,
    created_note_ids: Vec<DigestV1>,
    coinbase_outputs: Vec<CoinbasePublicOutput>,
    activations: Vec<ActivationEvent>,
    nullifiers: Vec<DigestV1>,
    txids: Vec<Hash>,
    exits: Vec<ExitRecord>,
    telemetry: ScanTelemetry,
    payments: Vec<WalletPaymentV1>,
}

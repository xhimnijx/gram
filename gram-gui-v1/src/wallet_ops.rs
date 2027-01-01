//! Wallet lifecycle, 100% `gram-cli-v1` / `gram-mobile-ffi` on-disk parity
//! (`wallet.redb` + encrypted `wallet.redb.keys` sidecar), stripped-block sync,
//! real Plonky3 spend proving, payment proof export/verification, and exact
//! `GRAM` <-> atoms decimal formatting/parsing.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Local, Utc};
use gram_circuit_v1::native::{compute_merkle_root_v1, hash_leaf_v1};
use gram_circuit_v1::types::Val;
use gram_circuit_v1::{ProofV1, StatementV1, MAX_PROOF_V1_BYTES, STATEMENT_V1_BYTES};
use gram_cli_v1::rpcclient;
use gram_crypto::{aes256_gcm_decrypt, ml_kem, os_random};
use gram_pow::{
    classify_tx_kind_v1, decode_digest_v1, decode_exit_openings_v1, encode_digest_v1,
    encode_exit_openings_v1, hash_pool_v1, note_aead_aad_v1, note_commitment_v1, DigestV1,
    TxKindV1, ATOMS_PER_GRAM, CT_V1_AEAD_RANGE, CT_V1_KEM_LEN, CT_V1_KEM_RANGE, CT_V1_LEN,
    EXIT_OPENINGS_V1_LEN, MATURITY_BLOCKS, TARGET_SPACING,
};
use gram_storage::{BlockBody, BlockTransaction, TxKind};
use gram_wallet::address::{decode_address_v1, encode_address_v1, AddressV1, NetworkId};
use gram_wallet::cold::{
    BundleChangeV1, BundleInputV1, BundleRecipientV1, ColdSignerV1, UnsignedSpendBundleV1,
};
use gram_wallet::encsnap::{open_encrypted_snapshot_v1, seal_encrypted_snapshot_v1};
use gram_wallet::memo::{
    decode_note_plaintext_with_memo_v1, verify_outgoing_record_against_tx_v1, MemoV1,
};
use gram_wallet::mnemonic::{
    master_key_v1, mnemonic_from_entropy_25_v1, parse_mnemonic_24_v1, parse_mnemonic_25_v1,
    wallet_keys_from_master_v1, ARGON2_PRODUCTION_V1,
};
use gram_wallet::payment::{verify_payment_proof_v1, PaymentProofV1};
use gram_wallet::pow::{
    NoteOrigin, NoteStatus, PendingStatus, PowWallet, PowWalletError, RealSpendProverV1,
    COINBASE_WALLET_CONFIRMATIONS,
};
use gram_wallet::{
    aead_key_nonce_v1, canonical_words_v1, digest_to_field_v1, field_to_digest_v1, ScanTelemetry,
    WalletKeys,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::config::{
    create_private_file_new, payment_proofs_cache_path, read_file_limited, set_private_permissions,
    write_private_file_new, write_private_file_replace, NetworkKind,
};
use crate::rpc::WalletRpcTransport;
use crate::sanitize::{display_memo_bytes, sanitize_bounded};

pub const SIDECAR_FORMAT: &str = "gram-cli-v1-wallet-keys/1";
pub const SIDECAR_VERSION: u32 = 1;
pub const PAYMENT_PROOF_FORMAT: &str = "gram-mobile-payment-proof/1";
pub const GUI_DEFAULT_CONFIRMATIONS: u64 = 1;
pub const MAX_SIDECAR_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_PAYMENT_PROOF_JSON_BYTES: usize = 4 * 1024 * 1024;
pub const SYNC_BATCH_SIZE: u32 = 64;

const TX_RECORD_FIXED_BYTES: usize = STATEMENT_V1_BYTES + 2 * CT_V1_LEN + 1 + 4;
const MAX_RAW_TX_BYTES: usize = TX_RECORD_FIXED_BYTES + EXIT_OPENINGS_V1_LEN + MAX_PROOF_V1_BYTES;
const MAX_RAW_TX_FRAME_BYTES: usize = MAX_RAW_TX_BYTES + 4;

// ---------------------------------------------------------------------------
// Exact GRAM <-> atoms formatting & parsing (pure integer arithmetic)
// ---------------------------------------------------------------------------

/// Format an integer atom count cleanly in `GRAM` with 8 fractional digits.
pub fn format_gram(atoms: u64) -> String {
    let whole = atoms / ATOMS_PER_GRAM;
    let frac = atoms % ATOMS_PER_GRAM;
    format!("{}.{frac:08} GRAM", format_u64_commas(whole))
}

/// Format an integer atom count with thousands separators and unit suffix.
pub fn format_atoms(atoms: u64) -> String {
    format!("{} atoms", format_u64_commas(atoms))
}

/// Format a Unix timestamp cleanly in both UTC and local time.
pub fn format_timestamp_utc_and_local(unix_secs: u64) -> String {
    let Ok(secs) = i64::try_from(unix_secs) else {
        return format!("{unix_secs} (unix)");
    };
    let Some(utc) = DateTime::<Utc>::from_timestamp(secs, 0) else {
        return format!("{unix_secs} (unix)");
    };
    let local: DateTime<Local> = utc.with_timezone(&Local);
    format!(
        "{} UTC  (Local: {})",
        utc.format("%Y-%m-%d %H:%M:%S"),
        local.format("%Y-%m-%d %H:%M:%S %:z")
    )
}

/// Estimate human-readable remaining unlock time from a block count using the
/// consensus target block spacing (`TARGET_SPACING = 120` seconds).
pub fn format_estimated_duration_blocks(remaining_blocks: u64) -> String {
    if remaining_blocks == 0 {
        return "Unlocked".to_string();
    }
    let total_secs = remaining_blocks.saturating_mul(TARGET_SPACING);
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    if hours > 0 {
        format!("~{hours}h {mins:02}m")
    } else if mins > 0 {
        format!("~{mins}m")
    } else {
        "< 1m".to_string()
    }
}

/// Exact coinbase wallet-spendable confirmation requirement for a given
/// wallet `normal_confirmations`: consensus activation (`MATURITY_BLOCKS = 100`)
/// plus `max(COINBASE_WALLET_CONFIRMATIONS = 6, normal_confirmations)` blocks.
pub fn coinbase_required_total_confirmations(normal_confirmations: u64) -> u64 {
    MATURITY_BLOCKS.saturating_add(COINBASE_WALLET_CONFIRMATIONS.max(normal_confirmations))
}

/// Exact block height at which a coinbase mined at `created_height` becomes
/// spendable by `PowWallet` (`created_height + 100 + max(6, normal_confs) - 1`).
pub fn coinbase_unlock_height(created_height: u64, normal_confirmations: u64) -> u64 {
    created_height
        .saturating_add(coinbase_required_total_confirmations(normal_confirmations))
        .saturating_sub(1)
}

pub fn format_u64_commas(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    let len = digits.len();
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (len - idx) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Strictly parse a decimal `GRAM` string (up to 8 fractional digits) into an
/// exact `u64` atom amount without floating-point rounding.
pub fn parse_gram_to_atoms(input: &str) -> Result<u64, String> {
    let trimmed = input.trim().replace('_', "");
    let trimmed = trimmed
        .strip_suffix("GRAM")
        .or_else(|| trimmed.strip_suffix("gram"))
        .unwrap_or(&trimmed)
        .trim();
    if trimmed.is_empty() {
        return Err("amount is empty".to_string());
    }
    if trimmed.starts_with('-') || trimmed.starts_with('+') {
        return Err("amount must be a positive number".to_string());
    }
    let mut parts = trimmed.split('.');
    let whole_str = parts.next().unwrap_or("");
    let frac_str = parts.next();
    if parts.next().is_some() {
        return Err("amount contains more than one decimal point".to_string());
    }
    if whole_str.is_empty() && frac_str.map_or(true, str::is_empty) {
        return Err("amount must contain digits".to_string());
    }
    if !whole_str.chars().all(|c| c.is_ascii_digit()) {
        return Err("amount contains invalid characters".to_string());
    }
    let whole: u64 = if whole_str.is_empty() {
        0
    } else {
        whole_str
            .parse::<u64>()
            .map_err(|_| "amount exceeds maximum u64 range".to_string())?
    };
    let frac: u64 = match frac_str {
        None | Some("") => 0,
        Some(f) => {
            if !f.chars().all(|c| c.is_ascii_digit()) {
                return Err("fractional amount contains invalid characters".to_string());
            }
            if f.len() > 8 {
                return Err("GRAM amounts support at most 8 decimal places (1 atom = 0.00000001 GRAM)".to_string());
            }
            let mut padded = f.to_string();
            while padded.len() < 8 {
                padded.push('0');
            }
            padded
                .parse::<u64>()
                .map_err(|_| "invalid fractional amount".to_string())?
        }
    };
    let atoms = whole
        .checked_mul(ATOMS_PER_GRAM)
        .and_then(|v| v.checked_add(frac))
        .ok_or_else(|| "amount exceeds maximum u64 atoms".to_string())?;
    if atoms == 0 {
        return Err("amount must be greater than zero".to_string());
    }
    Ok(atoms)
}

// ---------------------------------------------------------------------------
// Live address validation
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressValidation {
    Empty,
    Valid {
        canonical: String,
        network: NetworkKind,
        pk_hex: String,
    },
    WrongNetwork {
        actual: NetworkKind,
        expected: NetworkKind,
    },
    Invalid(String),
}

pub fn validate_recipient_address(
    input: &str,
    expected_network: NetworkKind,
) -> AddressValidation {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return AddressValidation::Empty;
    }
    // Quick prefix feedback before full ML-KEM decode if it clearly belongs to
    // another Gram network.
    match decode_address_v1(trimmed) {
        Ok(decoded) => {
            let actual = NetworkKind::from_address_network(decoded.network);
            if actual != expected_network {
                return AddressValidation::WrongNetwork {
                    actual,
                    expected: expected_network,
                };
            }
            let pk_hex = encode_digest_v1(&decoded.pk)
                .map(hex::encode)
                .unwrap_or_default();
            let canonical = encode_address_v1(&decoded).unwrap_or_else(|_| trimmed.to_string());
            AddressValidation::Valid {
                canonical,
                network: actual,
                pk_hex,
            }
        }
        Err(_) => {
            for candidate in NetworkKind::ALL {
                if candidate != expected_network && trimmed.starts_with(candidate.address_prefix()) {
                    return AddressValidation::WrongNetwork {
                        actual: candidate,
                        expected: expected_network,
                    };
                }
            }
            AddressValidation::Invalid(format!(
                "invalid {} address (expected prefix '{}')",
                expected_network.as_str(),
                expected_network.address_prefix()
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// Exact `gram-cli-v1` / `gram-mobile-ffi` sidecar schema
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WalletSidecar {
    format: String,
    version: u32,
    g_chain_hex: String,
    g_pool1_hex: String,
    mnemonic: String,
    passphrase: String,
    account: u32,
    gap: u32,
    confirmations: u64,
    address_network: String,
}

impl Drop for WalletSidecar {
    fn drop(&mut self) {
        self.mnemonic.zeroize();
        self.passphrase.zeroize();
    }
}

pub fn wallet_paths(data_dir: &Path) -> (PathBuf, PathBuf) {
    (
        data_dir.join("wallet.redb"),
        data_dir.join("wallet.redb.keys"),
    )
}

pub fn wallet_exists(data_dir: &Path) -> bool {
    let (db, keys) = wallet_paths(data_dir);
    db.is_file() && keys.is_file()
}

// ---------------------------------------------------------------------------
// Unlocked wallet session & summaries
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletSnapshot {
    pub primary_address: String,
    pub network: NetworkKind,
    pub chain_id_hex: String,
    pub synced_height: u64,
    pub spendable_atoms: u64,
    /// Exact sum of all non-spendable unspent notes: immature coinbase +
    /// under-confirmation incoming + reserved outgoing inputs.
    /// Invariant: `spendable_atoms + pending_atoms == total_unspent_atoms`.
    pub pending_atoms: u64,
    pub immature_atoms: u64,
    pub unconfirmed_atoms: u64,
    pub reserved_atoms: u64,
    pub total_unspent_atoms: u64,
    pub unspent_note_count: u64,
    pub immature_note_count: u64,
    pub unconfirmed_note_count: u64,
    pub tx_count: u64,
    pub confirmations: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxCategory {
    Mined,
    Received,
    Sent,
    SelfTransfer,
}

impl TxCategory {
    pub fn badge_label(self) -> &'static str {
        match self {
            Self::Mined => "MINED",
            Self::Received => "RECEIVED",
            Self::Sent => "SENT",
            Self::SelfTransfer => "SELF",
        }
    }

    pub fn detail_label(self) -> &'static str {
        match self {
            Self::Mined => "Mined / Coinbase Reward",
            Self::Received => "Received Shielded Transfer",
            Self::Sent => "Sent Shielded Transfer",
            Self::SelfTransfer => "Self Transfer",
        }
    }

    pub fn is_outgoing(self) -> bool {
        matches!(self, Self::Sent | Self::SelfTransfer)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxMaturityState {
    ImmatureCoinbase {
        confirmations: u64,
        required_confirmations: u64,
        consensus_activation_height: u64,
        unlock_height: u64,
        remaining_blocks: u64,
    },
    Pending {
        confirmations: u64,
        required_confirmations: u64,
        unlock_height: u64,
        remaining_blocks: u64,
    },
    Confirmed {
        confirmations: u64,
        unlocked_at_height: u64,
    },
}

impl TxMaturityState {
    pub fn compact_label(self) -> String {
        match self {
            Self::ImmatureCoinbase {
                confirmations,
                required_confirmations,
                ..
            } => format!("Immature ({confirmations}/{required_confirmations})"),
            Self::Pending {
                confirmations,
                required_confirmations,
                ..
            } => format!("Pending ({confirmations}/{required_confirmations})"),
            Self::Confirmed { confirmations, .. } => {
                if confirmations == 1 {
                    "Confirmed (1 conf)".to_string()
                } else if confirmations > 1 {
                    format!("Confirmed ({confirmations} confs)")
                } else {
                    "Confirmed".to_string()
                }
            }
        }
    }

    pub fn is_spendable(self) -> bool {
        matches!(self, Self::Confirmed { .. })
    }

    pub fn progress_fraction(self) -> f32 {
        match self {
            Self::ImmatureCoinbase {
                confirmations,
                required_confirmations,
                ..
            }
            | Self::Pending {
                confirmations,
                required_confirmations,
                ..
            } => {
                if required_confirmations == 0 {
                    1.0
                } else {
                    (confirmations as f32 / required_confirmations as f32).clamp(0.0, 1.0)
                }
            }
            Self::Confirmed { .. } => 1.0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxHistoryRow {
    pub txid_hex: String,
    pub direction: TxDirection,
    pub category: TxCategory,
    pub amount_atoms: u64,
    pub fee_atoms: u64,
    pub height: u64,
    pub confirmed: bool,
    pub confirmations: u64,
    pub is_coinbase: bool,
    pub maturity: TxMaturityState,
    pub memo: String,
    pub has_cached_proof: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxNoteDetail {
    pub role: String,
    pub value_atoms: u64,
    pub status_label: String,
    pub commitment_hex: String,
    pub nullifier_hex: String,
    pub leaf_index: Option<u64>,
    pub is_coinbase: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxDetail {
    pub txid_hex: String,
    pub category: TxCategory,
    pub amount_atoms: u64,
    pub fee_atoms: u64,
    pub height: u64,
    pub confirmed: bool,
    pub confirmations: u64,
    pub maturity: TxMaturityState,
    pub block_hash_hex: Option<String>,
    pub block_timestamp: Option<u64>,
    pub address_label: String,
    pub address: Option<String>,
    pub memo: String,
    pub has_payment_proof: bool,
    pub notes: Vec<TxNoteDetail>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxDirection {
    Incoming,
    Outgoing,
}

impl TxDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Incoming => "incoming",
            Self::Outgoing => "outgoing",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendPreview {
    pub recipient_address: String,
    pub amount_atoms: u64,
    pub fee_atoms: u64,
    pub change_atoms: u64,
    pub input_count: usize,
    pub memo: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct SendOutcome {
    pub txid_hex: String,
    pub amount_atoms: u64,
    pub fee_atoms: u64,
    pub change_atoms: u64,
    pub payment_proof_json: String,
}

impl fmt::Debug for SendOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendOutcome")
            .field("txid_hex", &self.txid_hex)
            .field("amount_atoms", &self.amount_atoms)
            .field("fee_atoms", &self.fee_atoms)
            .field("change_atoms", &self.change_atoms)
            .field("payment_proof_json", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedProofInfo {
    pub valid: bool,
    pub txid_hex: String,
    pub value_atoms: u64,
    pub memo: String,
    pub recipient_address: String,
    pub network: NetworkKind,
}

#[derive(Clone, Debug)]
struct OutgoingExtra {
    height: u64,
    amount: u64,
    fee: u64,
    memo: Vec<u8>,
    recipient_pk: DigestV1,
}

#[derive(Clone, Debug)]
struct SessionPendingOutgoing {
    created_height: u64,
    amount: u64,
    fee: u64,
    memo: Vec<u8>,
    recipient_address: String,
    recipient_pk: DigestV1,
}

/// Unlocked in-memory wallet session. Dropping this value drops `PowWallet`
/// (whose secret keys are `ZeroizeOnDrop`) and zeroizes the mnemonic and
/// passphrase buffers immediately.
pub struct WalletSession {
    data_dir: PathBuf,
    wallet: PowWallet,
    chain_id: [u8; 64],
    account: u32,
    mnemonic: Zeroizing<String>,
    passphrase: Zeroizing<String>,
    network: NetworkKind,
    confirmations: u64,
    incoming_memos: HashMap<DigestV1, Vec<u8>>,
    outgoing_extras: HashMap<[u8; 64], OutgoingExtra>,
    session_pending: HashMap<[u8; 64], SessionPendingOutgoing>,
    exported_proofs: HashMap<String, String>,
    block_timestamps: HashMap<u64, u64>,
    sent_recipients: HashMap<String, String>,
}

impl WalletSession {
    pub fn network(&self) -> NetworkKind {
        self.network
    }

    pub fn chain_id(&self) -> [u8; 64] {
        self.chain_id
    }

    pub fn primary_address(&self) -> Result<String, String> {
        address_for(self.network.address_network(), self.wallet.keys())
    }

    pub fn tip_height(&self) -> Option<u64> {
        self.wallet.tip_height()
    }

    pub fn confirmations(&self) -> u64 {
        self.confirmations
    }

    pub fn snapshot(&self) -> Result<WalletSnapshot, String> {
        let primary_address = self.primary_address()?;
        let balances = self.wallet.balances();
        let spendable_atoms = u64::try_from(balances.spendable)
            .map_err(|_| "spendable balance exceeds u64 range".to_string())?;
        let immature_atoms = u64::try_from(balances.immature)
            .map_err(|_| "immature balance exceeds u64 range".to_string())?;
        let unconfirmed_atoms = u64::try_from(balances.unconfirmed)
            .map_err(|_| "unconfirmed balance exceeds u64 range".to_string())?;
        let reserved_atoms = u64::try_from(balances.reserved)
            .map_err(|_| "reserved balance exceeds u64 range".to_string())?;
        let pending_total = balances
            .immature
            .checked_add(balances.unconfirmed)
            .and_then(|v| v.checked_add(balances.reserved))
            .ok_or_else(|| "pending balance overflow".to_string())?;
        let pending_atoms = u64::try_from(pending_total)
            .map_err(|_| "pending balance exceeds u64 range".to_string())?;
        let total_unspent_atoms = u64::try_from(balances.total)
            .map_err(|_| "total balance exceeds u64 range".to_string())?;

        let mut unspent_note_count = 0u64;
        let mut immature_note_count = 0u64;
        let mut unconfirmed_note_count = 0u64;
        for note in self.wallet.notes() {
            match self.wallet.note_status(&note.commitment) {
                Some(NoteStatus::Spent { .. }) | None => {}
                Some(NoteStatus::ImmatureCoinbase { .. }) => {
                    unspent_note_count += 1;
                    immature_note_count += 1;
                }
                Some(NoteStatus::Unconfirmed { .. }) => {
                    unspent_note_count += 1;
                    unconfirmed_note_count += 1;
                }
                Some(NoteStatus::Spendable | NoteStatus::Reserved { .. }) => {
                    unspent_note_count += 1;
                }
            }
        }
        let history_count = self.history(usize::MAX).map(|v| v.len() as u64).unwrap_or(0);

        Ok(WalletSnapshot {
            primary_address,
            network: self.network,
            chain_id_hex: hex::encode(self.chain_id),
            synced_height: self.wallet.tip_height().unwrap_or(0),
            spendable_atoms,
            pending_atoms,
            immature_atoms,
            unconfirmed_atoms,
            reserved_atoms,
            total_unspent_atoms,
            unspent_note_count,
            immature_note_count,
            unconfirmed_note_count,
            tx_count: history_count,
            confirmations: self.confirmations,
        })
    }

    fn is_own_pk(&self, pk: &DigestV1) -> bool {
        let count = self.wallet.subaddress_keys_len();
        for idx in 0..count {
            if let Some(keys) = self.wallet.subaddress_key(idx) {
                if &keys.pk == pk {
                    return true;
                }
            }
        }
        &self.wallet.keys().pk == pk
    }

    fn compute_maturity(&self, height: u64, is_coinbase: bool, confirmed_on_chain: bool) -> (u64, TxMaturityState) {
        let tip = self.wallet.tip_height().unwrap_or(height);
        if !confirmed_on_chain {
            let required = self.confirmations.max(1);
            let unlock_height = height.saturating_add(required);
            return (
                0,
                TxMaturityState::Pending {
                    confirmations: 0,
                    required_confirmations: required,
                    unlock_height,
                    remaining_blocks: required,
                },
            );
        }
        let confs = if tip >= height {
            tip.saturating_sub(height).saturating_add(1)
        } else {
            0
        };
        if is_coinbase {
            let required_total = coinbase_required_total_confirmations(self.confirmations);
            let activation_height = height.saturating_add(MATURITY_BLOCKS);
            let unlock_height = coinbase_unlock_height(height, self.confirmations);
            if confs < required_total {
                let remaining_blocks = required_total.saturating_sub(confs);
                return (
                    confs,
                    TxMaturityState::ImmatureCoinbase {
                        confirmations: confs,
                        required_confirmations: required_total,
                        consensus_activation_height: activation_height,
                        unlock_height,
                        remaining_blocks,
                    },
                );
            }
            return (
                confs,
                TxMaturityState::Confirmed {
                    confirmations: confs,
                    unlocked_at_height: unlock_height,
                },
            );
        }
        let required = self.confirmations.max(1);
        let unlock_height = height.saturating_add(required.saturating_sub(1));
        if confs < required {
            return (
                confs,
                TxMaturityState::Pending {
                    confirmations: confs,
                    required_confirmations: required,
                    unlock_height,
                    remaining_blocks: required.saturating_sub(confs),
                },
            );
        }
        (
            confs,
            TxMaturityState::Confirmed {
                confirmations: confs,
                unlocked_at_height: unlock_height,
            },
        )
    }

    /// Transaction history rows, newest first, with sanitized memo strings,
    /// distinct Mined/Received/Sent/Self categories, and live maturity pills.
    pub fn history(&self, limit: usize) -> Result<Vec<TxHistoryRow>, String> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut outgoing_txids: HashSet<[u8; 64]> =
            self.wallet.payments().map(|p| p.txid).collect();
        for pending in self.wallet.pending_outgoings() {
            outgoing_txids.insert(pending.txid);
        }
        for txid in self.outgoing_extras.keys() {
            outgoing_txids.insert(*txid);
        }
        for txid in self.session_pending.keys() {
            outgoing_txids.insert(*txid);
        }

        struct InRow {
            height: u64,
            value: u64,
            is_coinbase: bool,
            memo: Vec<u8>,
        }
        let mut incoming: BTreeMap<[u8; 64], InRow> = BTreeMap::new();
        for note in self.wallet.notes() {
            if note.value == 0 || outgoing_txids.contains(&note.created_by_txid) {
                continue;
            }
            let entry = incoming
                .entry(note.created_by_txid)
                .or_insert_with(|| InRow {
                    height: note.created_height,
                    value: 0,
                    is_coinbase: matches!(note.origin, NoteOrigin::Coinbase),
                    memo: Vec::new(),
                });
            entry.value = entry.value.saturating_add(note.value);
            if matches!(note.origin, NoteOrigin::Coinbase) {
                entry.is_coinbase = true;
            }
            if entry.memo.is_empty() {
                if let Some(memo) = self.incoming_memos.get(&note.commitment) {
                    entry.memo = memo.clone();
                }
            }
        }

        struct OutRow {
            height: u64,
            amount: u64,
            fee: u64,
            confirmed: bool,
            is_self: bool,
            memo: Vec<u8>,
        }
        let mut outgoing: BTreeMap<[u8; 64], OutRow> = BTreeMap::new();
        for payment in self.wallet.payments() {
            let is_self = self.is_own_pk(&payment.record.pk);
            let entry = outgoing.entry(payment.txid).or_insert_with(|| OutRow {
                height: payment.height,
                amount: payment.record.value,
                fee: 0,
                confirmed: true,
                is_self,
                memo: payment.record.memo.clone(),
            });
            entry.height = payment.height;
            entry.amount = payment.record.value;
            entry.confirmed = true;
            entry.is_self = entry.is_self || is_self;
            if entry.memo.is_empty() {
                entry.memo = payment.record.memo.clone();
            }
        }
        for pending in self.wallet.pending_outgoings() {
            let is_self = self.is_own_pk(&pending.output_openings[0].pk);
            let memo_for_pending = || -> Vec<u8> {
                if let Some(payment) = self.wallet.payments().find(|p| p.txid == pending.txid) {
                    return payment.record.memo.clone();
                }
                outgoing_memo_from_tx(&self.wallet, &pending.tx).unwrap_or_default()
            };
            match pending.status {
                PendingStatus::Confirmed { height, .. } => {
                    let memo = memo_for_pending();
                    let entry = outgoing.entry(pending.txid).or_insert_with(|| OutRow {
                        height,
                        amount: pending.output_openings[0].value,
                        fee: pending.fee,
                        confirmed: true,
                        is_self,
                        memo: memo.clone(),
                    });
                    entry.height = height;
                    entry.fee = pending.fee;
                    entry.confirmed = true;
                    entry.is_self = entry.is_self || is_self;
                    if entry.memo.is_empty() {
                        entry.memo = memo;
                    }
                }
                PendingStatus::Pending | PendingStatus::NeedsReproof { .. } => {
                    let memo = memo_for_pending();
                    let entry = outgoing.entry(pending.txid).or_insert_with(|| OutRow {
                        height: pending.created_at_height,
                        amount: pending.output_openings[0].value,
                        fee: pending.fee,
                        confirmed: false,
                        is_self,
                        memo,
                    });
                    entry.fee = pending.fee;
                }
                PendingStatus::Dropped { .. } => {}
            }
        }
        for (txid, extra) in &self.outgoing_extras {
            let is_self = self.is_own_pk(&extra.recipient_pk);
            let entry = outgoing.entry(*txid).or_insert_with(|| OutRow {
                height: extra.height,
                amount: extra.amount,
                fee: extra.fee,
                confirmed: true,
                is_self,
                memo: extra.memo.clone(),
            });
            entry.height = extra.height;
            entry.amount = extra.amount;
            entry.fee = extra.fee;
            entry.confirmed = true;
            entry.is_self = entry.is_self || is_self;
            if entry.memo.is_empty() {
                entry.memo = extra.memo.clone();
            }
        }
        for (txid, pending) in &self.session_pending {
            let is_self = self.is_own_pk(&pending.recipient_pk);
            outgoing.entry(*txid).or_insert_with(|| OutRow {
                height: pending.created_height,
                amount: pending.amount,
                fee: pending.fee,
                confirmed: false,
                is_self,
                memo: pending.memo.clone(),
            });
        }

        let mut rows: Vec<(u64, [u8; 64], TxHistoryRow)> = Vec::new();
        for (txid, row) in incoming {
            let txid_hex = hex::encode(txid);
            let (confirmations, maturity) =
                self.compute_maturity(row.height, row.is_coinbase, true);
            let category = if row.is_coinbase {
                TxCategory::Mined
            } else {
                TxCategory::Received
            };
            rows.push((
                row.height,
                txid,
                TxHistoryRow {
                    txid_hex,
                    direction: TxDirection::Incoming,
                    category,
                    amount_atoms: row.value,
                    fee_atoms: 0,
                    height: row.height,
                    confirmed: true,
                    confirmations,
                    is_coinbase: row.is_coinbase,
                    maturity,
                    memo: display_memo_bytes(&row.memo),
                    has_cached_proof: false,
                },
            ));
        }
        for (txid, row) in outgoing {
            let txid_hex = hex::encode(txid);
            let has_cached_proof = self.exported_proofs.contains_key(&txid_hex);
            let (confirmations, maturity) =
                self.compute_maturity(row.height, false, row.confirmed);
            let category = if row.is_self {
                TxCategory::SelfTransfer
            } else {
                TxCategory::Sent
            };
            rows.push((
                row.height,
                txid,
                TxHistoryRow {
                    txid_hex,
                    direction: TxDirection::Outgoing,
                    category,
                    amount_atoms: row.amount,
                    fee_atoms: row.fee,
                    height: row.height,
                    confirmed: row.confirmed,
                    confirmations,
                    is_coinbase: false,
                    maturity,
                    memo: display_memo_bytes(&row.memo),
                    has_cached_proof,
                },
            ));
        }
        rows.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
        rows.truncate(limit);
        Ok(rows.into_iter().map(|(_, _, row)| row).collect())
    }

    /// Return cached local block hash (from `PowWallet::scanned_height`) and
    /// cached block timestamp (captured during sync) for `height`.
    pub fn block_header_info(&self, height: u64) -> (Option<String>, Option<u64>) {
        let hash = self
            .wallet
            .scanned_height(height)
            .map(|scanned| hex::encode(scanned.block_id));
        let ts = self.block_timestamps.get(&height).copied();
        (hash, ts)
    }

    /// Scan a single `BlockBody` directly into this `WalletSession` (updating
    /// `PowWallet`, block timestamp cache, incoming memos, and outgoing extras).
    pub fn scan_block_body(&mut self, body: &BlockBody) -> Result<(), String> {
        if body.header.g != self.chain_id {
            return Err("block chain_id does not match this wallet".to_string());
        }
        let outcome = self
            .wallet
            .scan_block(body, &RealSpendProverV1)
            .map_err(|error| format!("wallet scan error: {error}"))?;
        if !outcome.already_known {
            self.outgoing_extras
                .retain(|_, extra| extra.height < body.header.height);
        }
        self.block_timestamps
            .insert(body.header.height, body.header.timestamp);
        capture_block_memos(self, body);
        let confirmed_txids: HashSet<[u8; 64]> = self
            .wallet
            .payments()
            .map(|p| p.txid)
            .chain(self.outgoing_extras.keys().copied())
            .collect();
        self.session_pending
            .retain(|txid, _| !confirmed_txids.contains(txid));
        Ok(())
    }

    /// Read-only Transaction Details builder for the Cake Wallet-style inspector.
    /// Does not modify `wallet.redb` or `wallet.redb.keys`.
    pub fn tx_detail(
        &self,
        txid_hex: &str,
        block_hash_override: Option<String>,
        block_ts_override: Option<u64>,
    ) -> Result<TxDetail, String> {
        let normalized = txid_hex
            .trim()
            .strip_prefix("0x")
            .unwrap_or(txid_hex.trim())
            .to_ascii_lowercase();
        let target_txid = decode_hash_hex(&normalized)?;
        let rows = self.history(usize::MAX)?;
        let row = rows
            .into_iter()
            .find(|r| r.txid_hex == normalized)
            .ok_or_else(|| "transaction not found in wallet history".to_string())?;

        let (local_hash, local_ts) = if row.confirmed {
            self.block_header_info(row.height)
        } else {
            (None, None)
        };
        let block_hash_hex = block_hash_override.or(local_hash);
        let block_timestamp = block_ts_override.or(local_ts);

        let (address_label, address) = match row.category {
            TxCategory::Sent => {
                let known = self
                    .sent_recipients
                    .get(&normalized)
                    .cloned()
                    .or_else(|| {
                        self.session_pending
                            .get(&target_txid)
                            .map(|p| p.recipient_address.clone())
                    })
                    .or_else(|| {
                        self.exported_proofs.get(&normalized).and_then(|json_str| {
                            serde_json::from_str::<Value>(json_str)
                                .ok()
                                .and_then(|v| {
                                    v.get("recipient_address")
                                        .and_then(Value::as_str)
                                        .map(String::from)
                                })
                        })
                    });
                ("Recipient Address".to_string(), known)
            }
            TxCategory::Mined | TxCategory::Received | TxCategory::SelfTransfer => (
                "Wallet Receive Address".to_string(),
                self.primary_address().ok(),
            ),
        };

        let has_payment_proof = row.category.is_outgoing()
            && (self.exported_proofs.contains_key(&normalized)
                || self.wallet.payments().any(|p| p.txid == target_txid));

        let mut notes: Vec<TxNoteDetail> = Vec::new();
        for note in self.wallet.notes() {
            if note.created_by_txid != target_txid {
                continue;
            }
            let is_coinbase = matches!(note.origin, NoteOrigin::Coinbase);
            let role = if is_coinbase {
                "Coinbase Output".to_string()
            } else if row.category.is_outgoing() && note.output_index == 1 {
                "Change Output".to_string()
            } else {
                "Received Output".to_string()
            };
            let status_label = match self.wallet.note_status(&note.commitment) {
                Some(NoteStatus::Spendable) => "Unspent (Spendable)".to_string(),
                Some(NoteStatus::ImmatureCoinbase {
                    activation_height,
                    required_activation_confirmations,
                    ..
                }) => {
                    let unlock_h = activation_height
                        .saturating_add(required_activation_confirmations.saturating_sub(1));
                    format!("Unspent (Immature — unlocks at height {unlock_h})")
                }
                Some(NoteStatus::Unconfirmed { required, .. }) => {
                    let unlock_h = note
                        .created_height
                        .saturating_add(required.saturating_sub(1));
                    format!("Unspent (Unconfirmed — unlocks at height {unlock_h})")
                }
                Some(NoteStatus::Reserved { .. }) => "Unspent (Reserved by pending spend)".to_string(),
                Some(NoteStatus::Spent { spend_height, .. }) => {
                    format!("Spent (at height {spend_height})")
                }
                None => "Unknown".to_string(),
            };
            let commitment_hex = encode_digest_v1(&note.commitment)
                .map(hex::encode)
                .unwrap_or_default();
            let nullifier_hex = encode_digest_v1(&note.nullifier)
                .map(hex::encode)
                .unwrap_or_default();
            let leaf_index = self
                .wallet
                .witness_for_note(&note.commitment)
                .ok()
                .and_then(|w| w.leaf_index);

            notes.push(TxNoteDetail {
                role,
                value_atoms: note.value,
                status_label,
                commitment_hex,
                nullifier_hex,
                leaf_index,
                is_coinbase,
            });
        }
        notes.sort_by(|a, b| b.value_atoms.cmp(&a.value_atoms).then_with(|| a.commitment_hex.cmp(&b.commitment_hex)));

        Ok(TxDetail {
            txid_hex: row.txid_hex,
            category: row.category,
            amount_atoms: row.amount_atoms,
            fee_atoms: row.fee_atoms,
            height: row.height,
            confirmed: row.confirmed,
            confirmations: row.confirmations,
            maturity: row.maturity,
            block_hash_hex,
            block_timestamp,
            address_label,
            address,
            memo: row.memo,
            has_payment_proof,
            notes,
        })
    }

    /// Preview a spend transaction (address validation + positive-change note
    /// selection) without running the prover.
    pub fn preview_send(
        &self,
        recipient_address: &str,
        amount_atoms: u64,
        fee_atoms: u64,
        memo: &str,
    ) -> Result<SendPreview, String> {
        if amount_atoms == 0 {
            return Err("amount must be at least 1 atom".to_string());
        }
        if fee_atoms == 0 || fee_atoms > u64::from(u32::MAX) {
            return Err("fee must be in 1..=4,294,967,295 atoms".to_string());
        }
        if memo.len() > 88 {
            return Err(format!(
                "memo exceeds 88 UTF-8 bytes (currently {} bytes)",
                memo.len()
            ));
        }
        let recipient = match validate_recipient_address(recipient_address, self.network) {
            AddressValidation::Valid { canonical, .. } => canonical,
            AddressValidation::WrongNetwork { actual, expected } => {
                return Err(format!(
                    "cross-network send refused: recipient is a {} address ({}), but this wallet is on {} ({})",
                    actual.as_str(),
                    actual.address_prefix(),
                    expected.as_str(),
                    expected.address_prefix()
                ));
            }
            AddressValidation::Empty => return Err("recipient address is required".to_string()),
            AddressValidation::Invalid(reason) => return Err(reason),
        };
        let needed = amount_atoms
            .checked_add(fee_atoms)
            .ok_or_else(|| "amount + fee overflow".to_string())?;
        let (selected, change_atoms) = select_spendable(&self.wallet, needed)?;
        Ok(SendPreview {
            recipient_address: recipient,
            amount_atoms,
            fee_atoms,
            change_atoms,
            input_count: selected.len(),
            memo: memo.to_string(),
        })
    }

    /// Sync the wallet against the active local or remote RPC transport using
    /// only the V1-7a light-wallet RPC methods (`getblockchaininfo`,
    /// `getstrippedblockrange`).
    pub fn sync_with_transport<F>(
        &mut self,
        transport: &mut WalletRpcTransport,
        mut on_progress: F,
    ) -> Result<(u64, u64, u64), String>
    where
        F: FnMut(u64, u64),
    {
        let info = transport.call_wallet_method("getblockchaininfo", json!([]))?;
        let remote_chain_hex = info
            .get("chain_id")
            .or_else(|| info.get("g"))
            .and_then(Value::as_str)
            .ok_or_else(|| "getblockchaininfo is missing chain_id".to_string())?;
        let remote_chain = decode_hash_hex(remote_chain_hex)?;
        if remote_chain != self.chain_id {
            return Err(format!(
                "connected node chain_id does not match this {} wallet",
                self.network.as_str()
            ));
        }
        let mut tip_height = info
            .get("blocks")
            .and_then(Value::as_u64)
            .or_else(|| {
                info.get("tip")
                    .and_then(|t| t.get("height"))
                    .and_then(Value::as_u64)
            })
            .ok_or_else(|| "getblockchaininfo is missing tip height".to_string())?;

        let mut next_height = match self.wallet.tip_height() {
            Some(h) => h.saturating_add(1),
            None => 0,
        };
        let mut scanned_blocks: u64 = 0;
        let mut reorgs: u64 = 0;
        let mut retried_rollback = false;

        // If already at tip, still verify the tip block hash matches to detect
        // same-height reorgs.
        if let (Some(local_h), Some(local_id)) =
            (self.wallet.tip_height(), self.wallet.tip_block_id())
        {
            if local_h > tip_height {
                next_height = 0;
            } else if local_h == tip_height {
                if let Some(best_hex) = info.get("best_block_hash").and_then(Value::as_str) {
                    if let Ok(best_id) = decode_hash_hex(best_hex) {
                        if best_id != local_id {
                            next_height = local_h.saturating_sub(16);
                        }
                    }
                }
            }
        }

        // Perform up to 3 catch-up passes so any block mined/received during a
        // multi-block scan is picked up before returning `Synced at height N / N`.
        for _catchup_pass in 0..3 {
            while next_height <= tip_height {
                let remaining = tip_height.saturating_sub(next_height).saturating_add(1);
                let count = remaining.min(u64::from(SYNC_BATCH_SIZE)) as u32;
                let range = transport
                    .call_wallet_method("getstrippedblockrange", json!([next_height, count]))?;
                let entries = range
                    .get("blocks")
                    .and_then(Value::as_array)
                    .ok_or_else(|| "getstrippedblockrange is missing blocks array".to_string())?;
                if entries.is_empty() {
                    break;
                }
                let mut need_full_rescan = false;
                for entry in entries {
                    let body = rpcclient::block_from_stripped_json(entry)
                        .map_err(|error| format!("stripped block decode failed: {error}"))?;
                    if body.header.g != self.chain_id {
                        return Err("node served a block for a different chain_id".to_string());
                    }
                    match self.wallet.scan_block(&body, &RealSpendProverV1) {
                        Ok(outcome) => {
                            if !outcome.already_known {
                                self.outgoing_extras
                                    .retain(|_, extra| extra.height < body.header.height);
                                scanned_blocks = scanned_blocks.saturating_add(1);
                            }
                            if outcome.reorg.is_some() {
                                reorgs = reorgs.saturating_add(1);
                            }
                            self.block_timestamps
                                .insert(body.header.height, body.header.timestamp);
                            capture_block_memos(self, &body);
                            on_progress(body.header.height, tip_height);
                        }
                        Err(PowWalletError::MissingAncestor { .. })
                        | Err(PowWalletError::UnknownParent(_))
                        | Err(PowWalletError::NoTip) => {
                            if retried_rollback {
                                return Err(
                                    "chain discontinuity persisted after rollback rescan"
                                        .to_string(),
                                );
                            }
                            retried_rollback = true;
                            reorgs = reorgs.saturating_add(1);
                            next_height = 0;
                            need_full_rescan = true;
                            break;
                        }
                        Err(error) => {
                            return Err(format!("wallet scan error: {error}"));
                        }
                    }
                }
                if need_full_rescan {
                    continue;
                }
                let wallet_tip = self.wallet.tip_height().unwrap_or(0);
                on_progress(wallet_tip, tip_height);
                next_height = wallet_tip.saturating_add(1);
                if entries.len() < count as usize {
                    break;
                }
            }

            // Re-check node tip once; if a new block arrived during scanning, catch up.
            if let Ok(fresh) = transport.call_wallet_method("getblockchaininfo", json!([])) {
                let fresh_tip = fresh
                    .get("blocks")
                    .and_then(Value::as_u64)
                    .or_else(|| {
                        fresh
                            .get("tip")
                            .and_then(|t| t.get("height"))
                            .and_then(Value::as_u64)
                    })
                    .unwrap_or(tip_height);
                if fresh_tip > self.wallet.tip_height().unwrap_or(0) {
                    tip_height = fresh_tip;
                    next_height = self
                        .wallet
                        .tip_height()
                        .map(|h| h.saturating_add(1))
                        .unwrap_or(0);
                    continue;
                }
            }
            break;
        }

        // Remove any session-pending outgoings that are now confirmed on-chain.
        let confirmed_txids: HashSet<[u8; 64]> = self
            .wallet
            .payments()
            .map(|p| p.txid)
            .chain(self.outgoing_extras.keys().copied())
            .collect();
        self.session_pending
            .retain(|txid, _| !confirmed_txids.contains(txid));

        let synced_height = self.wallet.tip_height().unwrap_or(0);
        on_progress(synced_height, tip_height);
        Ok((scanned_blocks, synced_height, reorgs))
    }

    /// Execute a full real Plonky3 spend: validate address & anchor, fetch
    /// commitment paths over the active transport, prove off-thread via
    /// `RealSpendProverV1`, construct and verify the offline payment proof,
    /// broadcast via `sendrawtransaction`, and cache the proof envelope (`0o600`).
    pub fn execute_send<F>(
        &mut self,
        transport: &mut WalletRpcTransport,
        recipient_address: &str,
        amount_atoms: u64,
        fee_atoms: u64,
        memo: &str,
        mut on_stage: F,
    ) -> Result<SendOutcome, String>
    where
        F: FnMut(&str, f32),
    {
        on_stage("Validating recipient & syncing tip...", 0.10);
        let preview = self.preview_send(recipient_address, amount_atoms, fee_atoms, memo)?;
        let recipient = decode_address_v1(&preview.recipient_address)
            .map_err(|_| "recipient address failed decode".to_string())?;
        if recipient.network != self.network.address_network() {
            return Err("cross-network send refused".to_string());
        }

        // Sync first so the wallet tip & commitment root match the node's tip.
        let _ = self.sync_with_transport(transport, |_, _| {})?;

        on_stage("Fetching anchor root & Merkle witnesses...", 0.25);
        let anchor_val = transport.call_wallet_method("getanchorroots", json!([1]))?;
        let (anchor_height, anchor_root) = parse_anchor_tip(&anchor_val)?;
        if self.wallet.tip_height() != Some(anchor_height) {
            return Err("wallet is not synced to the node's anchor tip height".to_string());
        }
        if self.wallet.commitment_root_at(anchor_height) != Some(anchor_root) {
            return Err("wallet commitment root differs from node anchor root; resync required".to_string());
        }

        let needed = amount_atoms
            .checked_add(fee_atoms)
            .ok_or_else(|| "amount + fee overflow".to_string())?;
        let (selected, change_atoms) = select_spendable(&self.wallet, needed)?;

        let g_pool1 = self.wallet.g_pool1();
        let g_field = digest_to_field_v1(&g_pool1)
            .map_err(|error| format!("g_pool1 field error: {error}"))?;
        let zero_field = digest_to_field_v1(&DigestV1::default())
            .map_err(|error| format!("zero field error: {error}"))?;

        let mut bundle_inputs = Vec::with_capacity(selected.len());
        for (commitment, value) in &selected {
            let note = self
                .wallet
                .note(commitment)
                .ok_or_else(|| "selected note disappeared from wallet".to_string())?;
            let witness = self
                .wallet
                .spendable_witness(commitment)
                .map_err(|error| format!("selected note is not spendable: {error}"))?;
            let leaf_index = witness
                .leaf_index
                .ok_or_else(|| "selected note has no leaf index".to_string())?;
            if witness.value != *value || witness.root != anchor_root {
                return Err("wallet witness does not match anchor root".to_string());
            }

            // Cross-check with RPC `getcommitmentpath` (exact V1-7a public RPC flow).
            let path_val = transport.call_wallet_method("getcommitmentpath", json!([leaf_index]))?;
            let fetched = parse_commitment_path(&path_val)?;
            let bits = note_leaf_bits(leaf_index);
            if fetched.index != leaf_index
                || fetched.root != anchor_root
                || fetched.path != witness.path
                || fetched.position_bits != bits
            {
                return Err("node commitment path does not match local wallet witness".to_string());
            }
            let hashed_leaf = field_to_digest_v1(&hash_leaf_v1(
                &g_field,
                &digest_to_field_v1(commitment)
                    .map_err(|error| format!("commitment field error: {error}"))?,
            ));
            if fetched.leaf != *commitment && fetched.leaf != hashed_leaf {
                return Err("node commitment path leaf does not match planned note".to_string());
            }
            let mut siblings_fields: [[Val; 12]; 32] = [zero_field; 32];
            for level in 0..32usize {
                siblings_fields[level] = digest_to_field_v1(&fetched.path[level])
                    .map_err(|error| format!("sibling field error: {error}"))?;
            }
            let cm_field = digest_to_field_v1(commitment)
                .map_err(|error| format!("commitment field error: {error}"))?;
            let recomputed = compute_merkle_root_v1(
                &g_field,
                &cm_field,
                &fetched.position_bits,
                &siblings_fields,
            );
            if field_to_digest_v1(&recomputed) != anchor_root {
                return Err("recomputed Merkle root does not match anchor root".to_string());
            }

            bundle_inputs.push(BundleInputV1 {
                is_dummy: false,
                subaddr: note.subaddr_idx,
                value: note.value,
                rho: note.rho,
                rcm: note.rcm,
                pos_bits: fetched.position_bits,
                siblings: fetched.path,
            });
        }

        let recipient_rho = fresh_words4()?;
        let recipient_rcm = fresh_words4()?;
        let change_rho = fresh_words4()?;
        let change_rcm = fresh_words4()?;

        let bundle = UnsignedSpendBundleV1 {
            g_pool1,
            anchor_root,
            height: anchor_height,
            fee: fee_atoms,
            inputs: bundle_inputs,
            recipient: BundleRecipientV1 {
                pk: recipient.pk,
                ek_kem: recipient.ek,
                value: amount_atoms,
                rho: recipient_rho,
                rcm: recipient_rcm,
                memo: memo.to_string(),
            },
            change: BundleChangeV1 {
                is_self: true,
                subaddr: 0,
                value: change_atoms,
                rho: change_rho,
                rcm: change_rcm,
            },
            exit_openings: None,
        };

        on_stage("Generating quantum-safe STARK proof...", 0.45);
        let signer = ColdSignerV1::from_mnemonic_25_v1(
            self.mnemonic.as_str(),
            self.passphrase.as_str(),
            self.chain_id,
            self.account,
        )
        .map_err(|error| format!("cannot initialize signer: {error}"))?;
        let signed = signer
            .sign(&bundle, &RealSpendProverV1)
            .map_err(|error| format!("STARK proving failed: {error}"))?;
        drop(signer);

        let transaction = signed.transaction;
        let txid = transaction
            .txid()
            .map_err(|error| format!("txid derivation failed: {error}"))?;
        let txid_hex = hex::encode(txid);

        on_stage("Authenticating outgoing memo & building payment proof...", 0.80);
        let payment_proof_json = build_self_contained_payment_proof(
            &self.wallet,
            &transaction,
            &g_pool1,
            &recipient,
            amount_atoms,
            memo,
        )?;

        on_stage("Broadcasting transaction to network...", 0.90);
        let raw_tx = rpcclient::encode_raw_tx(&transaction)
            .map_err(|error| format!("raw tx encode failed: {error}"))?;
        let raw_tx_hex = hex::encode(&raw_tx);
        let _broadcast = transport.call_wallet_method("sendrawtransaction", json!([raw_tx_hex]))?;

        // Cache payment proof envelope and track pending outgoing in session.
        self.exported_proofs
            .insert(txid_hex.clone(), payment_proof_json.clone());
        let _ = save_proofs_cache(&self.data_dir, &self.exported_proofs);
        self.sent_recipients
            .insert(txid_hex.clone(), preview.recipient_address.clone());
        self.session_pending.insert(
            txid,
            SessionPendingOutgoing {
                created_height: anchor_height,
                amount: amount_atoms,
                fee: fee_atoms,
                memo: memo.as_bytes().to_vec(),
                recipient_address: preview.recipient_address,
                recipient_pk: recipient.pk,
            },
        );

        on_stage("Broadcast accepted!", 1.0);
        Ok(SendOutcome {
            txid_hex,
            amount_atoms,
            fee_atoms,
            change_atoms,
            payment_proof_json,
        })
    }

    /// Export a self-contained payment proof JSON envelope for a sent `txid`.
    /// Checks the local `0o600` proof cache first; if absent (e.g., wallet
    /// restored from CLI), exports `PaymentProofV1` from `PowWallet` and
    /// fetches the raw transaction from `getblock(height, 2)` via `transport`.
    pub fn export_payment_proof(
        &mut self,
        txid_hex: &str,
        transport: Option<&mut WalletRpcTransport>,
    ) -> Result<String, String> {
        let normalized = txid_hex.trim().strip_prefix("0x").unwrap_or(txid_hex.trim()).to_ascii_lowercase();
        if let Some(cached) = self.exported_proofs.get(&normalized) {
            return Ok(cached.clone());
        }
        let txid = decode_hash_hex(&normalized)?;
        let proof = self
            .wallet
            .export_payment_proof(&txid)
            .map_err(|error| format!("no payment proof available for txid: {error}"))?;
        let payment = self
            .wallet
            .payments()
            .find(|p| p.txid == txid)
            .ok_or_else(|| "payment record not found in wallet".to_string())?;
        let Some(transport) = transport else {
            return Err(
                "payment proof is not cached locally; connect to a node to fetch the confirmed transaction for offline envelope export"
                    .to_string(),
            );
        };
        let block_json = transport.call_wallet_method("getblock", json!([payment.height, 2]))?;
        let txs = block_json
            .get("transactions")
            .and_then(Value::as_array)
            .ok_or_else(|| "getblock response has no transactions".to_string())?;
        let tx_entry = txs
            .iter()
            .find(|entry| entry.get("txid").and_then(Value::as_str) == Some(normalized.as_str()))
            .ok_or_else(|| "transaction not found in its confirmed block".to_string())?;
        let tx = rpcclient::transaction_from_json(tx_entry)
            .map_err(|error| format!("block transaction decode failed: {error}"))?;
        let raw = encode_raw_transaction(&tx)?;
        // Note: `PaymentRecordV1` holds `pk`, not recipient ML-KEM `ek`, so for
        // restored CLI wallets without a cached recipient address we also
        // include `recipient_pk_hex` while preferring cached full envelopes
        // whenever available.
        let proof_hex = proof
            .to_hex()
            .map_err(|error| format!("cannot encode payment proof: {error}"))?;
        let recipient_pk_hex = encode_digest_v1(&payment.record.pk)
            .map(hex::encode)
            .map_err(|error| format!("cannot encode recipient pk: {error}"))?;
        let envelope = json!({
            "format": PAYMENT_PROOF_FORMAT,
            "proof_hex": proof_hex,
            "raw_tx_hex": hex::encode(raw),
            "recipient_pk_hex": recipient_pk_hex,
            "network": self.network.as_str(),
            "txid_hex": normalized,
        });
        let text = serde_json::to_string_pretty(&envelope)
            .map_err(|error| format!("cannot serialize payment proof: {error}"))?;
        self.exported_proofs.insert(normalized, text.clone());
        let _ = save_proofs_cache(&self.data_dir, &self.exported_proofs);
        Ok(text)
    }
}

// ---------------------------------------------------------------------------
// Wallet creation, restoration, and opening (100% CLI + Mobile parity)
// ---------------------------------------------------------------------------

pub fn create_wallet(
    data_dir: &Path,
    password: Zeroizing<String>,
    network: NetworkKind,
    passphrase: Zeroizing<String>,
) -> Result<(WalletSession, Zeroizing<String>), String> {
    if password.is_empty() {
        return Err("password must not be empty".to_string());
    }
    let (wallet_path, keys_path) = wallet_paths(data_dir);
    if wallet_path.exists() || keys_path.exists() {
        return Err(format!(
            "a wallet already exists in '{}'",
            data_dir.display()
        ));
    }
    std::fs::create_dir_all(data_dir)
        .map_err(|error| format!("cannot create data directory: {error}"))?;

    let chain_id = network.chain_id()?;
    let entropy = Zeroizing::new(
        os_random::<32>().map_err(|_| "OS CSPRNG unavailable".to_string())?,
    );
    let mnemonic = Zeroizing::new(
        mnemonic_from_entropy_25_v1(&entropy, 0)
            .map_err(|error| format!("mnemonic generation failed: {error}"))?,
    );
    let keys = derive_keys(mnemonic.as_str(), passphrase.as_str(), &chain_id, 0, 1)?;

    create_private_file_new(&wallet_path)?;
    let wallet = match PowWallet::open_encrypted_with_subaddress_keys(
        &wallet_path,
        password.as_bytes(),
        chain_id,
        keys,
        GUI_DEFAULT_CONFIRMATIONS,
    ) {
        Ok(wallet) => wallet,
        Err(error) => {
            let _ = std::fs::remove_file(&wallet_path);
            return Err(format!("cannot create encrypted wallet: {error}"));
        }
    };

    let g_pool1 = encode_digest_v1(&hash_pool_v1(&chain_id))
        .map_err(|error| format!("g_pool1 encoding failed: {error}"))?;
    let sidecar = WalletSidecar {
        format: SIDECAR_FORMAT.to_string(),
        version: SIDECAR_VERSION,
        g_chain_hex: hex::encode(chain_id),
        g_pool1_hex: hex::encode(g_pool1),
        mnemonic: mnemonic.to_string(),
        passphrase: passphrase.to_string(),
        account: 0,
        gap: 1,
        confirmations: GUI_DEFAULT_CONFIRMATIONS,
        address_network: network.as_str().to_string(),
    };
    if let Err(error) = save_sidecar(&keys_path, password.as_bytes(), &sidecar) {
        drop(sidecar);
        drop(wallet);
        let _ = std::fs::remove_file(&wallet_path);
        let _ = std::fs::remove_file(&keys_path);
        return Err(error);
    }

    let session = WalletSession {
        data_dir: data_dir.to_path_buf(),
        wallet,
        chain_id,
        account: 0,
        mnemonic: mnemonic.clone(),
        passphrase,
        network,
        confirmations: GUI_DEFAULT_CONFIRMATIONS,
        incoming_memos: HashMap::new(),
        outgoing_extras: HashMap::new(),
        session_pending: HashMap::new(),
        exported_proofs: HashMap::new(),
        block_timestamps: HashMap::new(),
        sent_recipients: HashMap::new(),
    };
    Ok((session, mnemonic))
}

pub fn restore_wallet(
    data_dir: &Path,
    mnemonic_input: Zeroizing<String>,
    birthday_height: u64,
    password: Zeroizing<String>,
    network: NetworkKind,
    passphrase: Zeroizing<String>,
) -> Result<WalletSession, String> {
    if password.is_empty() {
        return Err("password must not be empty".to_string());
    }
    let (wallet_path, keys_path) = wallet_paths(data_dir);
    if wallet_path.exists() || keys_path.exists() {
        return Err(format!(
            "a wallet already exists in '{}'",
            data_dir.display()
        ));
    }
    let canonical = canonicalize_mnemonic(mnemonic_input.as_str(), birthday_height)?;
    let chain_id = network.chain_id()?;
    std::fs::create_dir_all(data_dir)
        .map_err(|error| format!("cannot create data directory: {error}"))?;

    create_private_file_new(&wallet_path)?;
    let wallet = match PowWallet::restore_from_mnemonic_blocks_encrypted(
        &wallet_path,
        password.as_bytes(),
        chain_id,
        &[],
        canonical.as_str(),
        passphrase.as_str(),
        0,
        1,
        Some(birthday_height),
        GUI_DEFAULT_CONFIRMATIONS,
    ) {
        Ok(wallet) => wallet,
        Err(error) => {
            let _ = std::fs::remove_file(&wallet_path);
            return Err(format!("wallet restore failed: {error}"));
        }
    };
    set_private_permissions(&wallet_path)?;

    let g_pool1 = encode_digest_v1(&hash_pool_v1(&chain_id))
        .map_err(|error| format!("g_pool1 encoding failed: {error}"))?;
    let sidecar = WalletSidecar {
        format: SIDECAR_FORMAT.to_string(),
        version: SIDECAR_VERSION,
        g_chain_hex: hex::encode(chain_id),
        g_pool1_hex: hex::encode(g_pool1),
        mnemonic: canonical.to_string(),
        passphrase: passphrase.to_string(),
        account: 0,
        gap: 1,
        confirmations: GUI_DEFAULT_CONFIRMATIONS,
        address_network: network.as_str().to_string(),
    };
    if let Err(error) = save_sidecar(&keys_path, password.as_bytes(), &sidecar) {
        drop(sidecar);
        drop(wallet);
        let _ = std::fs::remove_file(&wallet_path);
        let _ = std::fs::remove_file(&keys_path);
        return Err(error);
    }

    Ok(WalletSession {
        data_dir: data_dir.to_path_buf(),
        wallet,
        chain_id,
        account: 0,
        mnemonic: canonical,
        passphrase,
        network,
        confirmations: GUI_DEFAULT_CONFIRMATIONS,
        incoming_memos: HashMap::new(),
        outgoing_extras: HashMap::new(),
        session_pending: HashMap::new(),
        exported_proofs: HashMap::new(),
        block_timestamps: HashMap::new(),
        sent_recipients: HashMap::new(),
    })
}

pub fn open_wallet(data_dir: &Path, password: Zeroizing<String>) -> Result<WalletSession, String> {
    if password.is_empty() {
        return Err("password must not be empty".to_string());
    }
    let (wallet_path, keys_path) = wallet_paths(data_dir);
    if !wallet_path.is_file() || !keys_path.is_file() {
        return Err(format!(
            "no wallet found in '{}'",
            data_dir.display()
        ));
    }
    let sidecar = load_sidecar(&keys_path, password.as_bytes())?;
    let chain_id = decode_hash_hex(&sidecar.g_chain_hex)?;
    let network = NetworkKind::parse(&sidecar.address_network)?;
    let gap = sidecar.gap.clamp(1, 64);
    let canonical = canonicalize_sidecar_mnemonic(&sidecar.mnemonic)?;
    let passphrase = Zeroizing::new(sidecar.passphrase.clone());
    let keys = derive_keys(
        canonical.as_str(),
        passphrase.as_str(),
        &chain_id,
        sidecar.account,
        gap,
    )?;

    set_private_permissions(&wallet_path)?;
    let wallet = PowWallet::open_encrypted_with_confirmations(
        &wallet_path,
        password.as_bytes(),
        chain_id,
        keys[0].clone(),
        sidecar.confirmations,
    )
    .map_err(|_| "wrong wallet password or corrupt encrypted wallet".to_string())?;

    let exported_proofs = load_proofs_cache(data_dir);
    Ok(WalletSession {
        data_dir: data_dir.to_path_buf(),
        wallet,
        chain_id,
        account: sidecar.account,
        mnemonic: canonical,
        passphrase,
        network,
        confirmations: sidecar.confirmations,
        incoming_memos: HashMap::new(),
        outgoing_extras: HashMap::new(),
        session_pending: HashMap::new(),
        exported_proofs,
        block_timestamps: HashMap::new(),
        sent_recipients: HashMap::new(),
    })
}

// ---------------------------------------------------------------------------
// Offline Payment Proof Verification
// ---------------------------------------------------------------------------

/// Verify a pasted self-contained `gram-mobile-payment-proof/1` JSON envelope
/// completely offline. Untrusted memos are sanitized against C0/DEL/C1/bidi.
pub fn verify_payment_proof_offline(
    proof_json: &str,
    expected_network: NetworkKind,
    expected_chain_id: Option<[u8; 64]>,
) -> Result<VerifiedProofInfo, String> {
    if proof_json.len() > MAX_PAYMENT_PROOF_JSON_BYTES {
        return Err("payment proof JSON exceeds 4 MiB cap".to_string());
    }
    let chain_id = match expected_chain_id {
        Some(id) => id,
        None => expected_network.chain_id()?,
    };
    let expected_g_pool1 = hash_pool_v1(&chain_id);

    let value: Value = serde_json::from_str(proof_json.trim())
        .map_err(|_| "payment proof is not valid JSON".to_string())?;
    let object = value
        .as_object()
        .ok_or_else(|| "payment proof must be a JSON object".to_string())?;
    let format = object
        .get("format")
        .and_then(Value::as_str)
        .ok_or_else(|| "payment proof is missing 'format'".to_string())?;
    if format != PAYMENT_PROOF_FORMAT {
        return Err(format!(
            "unsupported payment proof format '{}'",
            sanitize_bounded(format, 64)
        ));
    }
    let proof_hex = object
        .get("proof_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "payment proof is missing 'proof_hex'".to_string())?;
    let raw_tx_hex = object
        .get("raw_tx_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "payment proof is missing 'raw_tx_hex'".to_string())?;
    let txid_hex = object
        .get("txid_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "payment proof is missing 'txid_hex'".to_string())?;

    let (recipient_pk, recipient_display) = if let Some(addr_str) =
        object.get("recipient_address").and_then(Value::as_str)
    {
        let decoded = decode_address_v1(addr_str)
            .map_err(|_| "payment proof recipient_address is invalid".to_string())?;
        let actual_net = NetworkKind::from_address_network(decoded.network);
        if actual_net != expected_network {
            return Err(format!(
                "payment proof network ({}) does not match expected network ({})",
                actual_net.as_str(),
                expected_network.as_str()
            ));
        }
        let canonical = encode_address_v1(&decoded)
            .map_err(|_| "payment proof recipient_address cannot be canonically encoded".to_string())?;
        (decoded.pk, canonical)
    } else if let Some(pk_hex) = object.get("recipient_pk_hex").and_then(Value::as_str) {
        if let Some(net_str) = object.get("network").and_then(Value::as_str) {
            let actual_net = NetworkKind::parse(net_str)?;
            if actual_net != expected_network {
                return Err(format!(
                    "payment proof network ({}) does not match expected network ({})",
                    actual_net.as_str(),
                    expected_network.as_str()
                ));
            }
        }
        let pk = decode_digest_hex(pk_hex)?;
        (pk, format!("pk:{}", sanitize_bounded(pk_hex, 96)))
    } else {
        return Err("payment proof is missing 'recipient_address'".to_string());
    };

    let proof = PaymentProofV1::from_hex(proof_hex)
        .map_err(|_| "proof_hex is not a valid PaymentProofV1".to_string())?;
    let raw_tx = hex::decode(raw_tx_hex)
        .map_err(|_| "raw_tx_hex is not valid hexadecimal".to_string())?;
    let transaction = decode_raw_transaction(&raw_tx)?;
    let txid = transaction
        .txid()
        .map_err(|_| "transaction has no valid txid".to_string())?;
    let envelope_txid = decode_hash_hex(txid_hex)?;
    if envelope_txid != txid || proof.txid != txid {
        return Err("payment proof txid does not match the transaction".to_string());
    }

    let verified = verify_payment_proof_v1(
        &proof,
        &transaction,
        &expected_g_pool1,
        &recipient_pk,
        1,
    )
    .map_err(|_| "payment proof cryptographic verification failed".to_string())?;

    Ok(VerifiedProofInfo {
        valid: true,
        txid_hex: hex::encode(txid),
        value_atoms: verified.value,
        memo: display_memo_bytes(&verified.memo),
        recipient_address: recipient_display,
        network: expected_network,
    })
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn canonicalize_mnemonic(phrase: &str, birthday_height: u64) -> Result<Zeroizing<String>, String> {
    let words: Vec<&str> = phrase.split_whitespace().collect();
    match words.len() {
        25 => {
            let mut parsed = parse_mnemonic_25_v1(phrase)
                .map_err(|_| "invalid 25-word recovery phrase".to_string())?;
            parsed.entropy.zeroize();
            Ok(Zeroizing::new(words.join(" ")))
        }
        24 => {
            let mut parsed = parse_mnemonic_24_v1(phrase, birthday_height)
                .map_err(|_| "invalid 24-word recovery phrase or birthday height".to_string())?;
            let result = mnemonic_from_entropy_25_v1(&parsed.entropy, parsed.birthday_week)
                .map(Zeroizing::new)
                .map_err(|_| "cannot canonicalize 24-word recovery phrase".to_string());
            parsed.entropy.zeroize();
            result
        }
        count => Err(format!(
            "recovery phrase must contain 24 or 25 words (got {count})"
        )),
    }
}

fn canonicalize_sidecar_mnemonic(phrase: &str) -> Result<Zeroizing<String>, String> {
    let words: Vec<&str> = phrase.split_whitespace().collect();
    if words.len() != 25 {
        return Err("wallet key sidecar does not contain a canonical 25-word mnemonic".to_string());
    }
    let mut parsed = parse_mnemonic_25_v1(phrase)
        .map_err(|_| "wallet key sidecar mnemonic is invalid".to_string())?;
    parsed.entropy.zeroize();
    Ok(Zeroizing::new(words.join(" ")))
}

fn derive_keys(
    mnemonic: &str,
    passphrase: &str,
    chain_id: &[u8; 64],
    account: u32,
    gap: u32,
) -> Result<Vec<WalletKeys>, String> {
    let master = master_key_v1(mnemonic, passphrase, ARGON2_PRODUCTION_V1)
        .map_err(|error| format!("key derivation failed: {error}"))?;
    let mut keys = Vec::with_capacity(gap as usize);
    for idx in 0..gap {
        keys.push(
            wallet_keys_from_master_v1(&master, *chain_id, account, idx)
                .map_err(|error| format!("wallet key derivation failed: {error}"))?,
        );
    }
    Ok(keys)
}

fn address_for(network: NetworkId, keys: &WalletKeys) -> Result<String, String> {
    encode_address_v1(&AddressV1 {
        network,
        pk: keys.pk,
        ek: keys.kem.encapsulation_key,
    })
    .map_err(|error| format!("address encoding failed: {error}"))
}

fn save_sidecar(path: &Path, password: &[u8], sidecar: &WalletSidecar) -> Result<(), String> {
    let plaintext = Zeroizing::new(
        serde_json::to_vec(sidecar).map_err(|_| "cannot serialize wallet sidecar".to_string())?,
    );
    let envelope = seal_encrypted_snapshot_v1(password, &plaintext, ARGON2_PRODUCTION_V1)
        .map_err(|_| "cannot encrypt wallet sidecar".to_string())?;
    write_private_file_new(path, &envelope)
}

fn load_sidecar(path: &Path, password: &[u8]) -> Result<WalletSidecar, String> {
    let bytes = read_file_limited(path, MAX_SIDECAR_BYTES)?;
    let plaintext = open_encrypted_snapshot_v1(password, &bytes)
        .map_err(|_| "wrong wallet password or corrupt encrypted key file".to_string())?;
    let sidecar: WalletSidecar = serde_json::from_slice(&plaintext)
        .map_err(|_| "wallet key file is not a valid gram-cli-v1 sidecar".to_string())?;
    if sidecar.format != SIDECAR_FORMAT || sidecar.version != SIDECAR_VERSION {
        return Err("unsupported wallet key sidecar format".to_string());
    }
    Ok(sidecar)
}

fn load_proofs_cache(data_dir: &Path) -> HashMap<String, String> {
    let path = payment_proofs_cache_path(data_dir);
    let Ok(bytes) = read_file_limited(&path, 8 * 1024 * 1024) else {
        return HashMap::new();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn save_proofs_cache(data_dir: &Path, cache: &HashMap<String, String>) -> Result<(), String> {
    let path = payment_proofs_cache_path(data_dir);
    let bytes = serde_json::to_vec_pretty(cache)
        .map_err(|_| "cannot serialize payment proofs cache".to_string())?;
    write_private_file_replace(&path, &bytes)
}

fn fresh_words4() -> Result<[u32; 4], String> {
    let bytes = os_random::<16>().map_err(|_| "OS CSPRNG unavailable".to_string())?;
    Ok(canonical_words_v1(&bytes))
}

fn note_leaf_bits(index: u64) -> [bool; 32] {
    std::array::from_fn(|level| ((index >> level) & 1) == 1)
}

fn select_spendable(wallet: &PowWallet, needed: u64) -> Result<(Vec<(DigestV1, u64)>, u64), String> {
    let want = needed
        .checked_add(1)
        .ok_or_else(|| "amount + fee overflow".to_string())?;
    let mut candidates: Vec<(DigestV1, u64)> = wallet
        .spendable_notes()
        .into_iter()
        .filter_map(|cm| wallet.note(&cm).map(|n| (cm, n.value)))
        .collect();
    candidates.sort_by(|l, r| l.1.cmp(&r.1).then_with(|| l.0.cmp(&r.0)));
    if let Some((cm, val)) = candidates.iter().find(|(_, v)| *v >= want) {
        return Ok((vec![(*cm, *val)], val - needed));
    }
    let mut best: Option<(usize, usize, u64)> = None;
    for left in 0..candidates.len() {
        for right in (left + 1)..candidates.len() {
            let Some(sum) = candidates[left].1.checked_add(candidates[right].1) else {
                continue;
            };
            if sum >= want {
                let replace = match best {
                    None => true,
                    Some((_, _, best_sum)) => sum < best_sum,
                };
                if replace {
                    best = Some((left, right, sum));
                }
            }
        }
        if candidates[left].1 >= want {
            break;
        }
    }
    let Some((left, right, sum)) = best else {
        return Err(
            "insufficient spendable balance (a single note or pair must cover amount + fee + at least 1 atom change)"
                .to_string(),
        );
    };
    Ok((vec![candidates[left], candidates[right]], sum - needed))
}

fn decode_hash_hex(text: &str) -> Result<[u8; 64], String> {
    let trimmed = text.trim().strip_prefix("0x").unwrap_or(text.trim());
    if trimmed.len() != 128 {
        return Err(format!(
            "expected 128-character hex id (got {})",
            trimmed.len()
        ));
    }
    let bytes = hex::decode(trimmed).map_err(|_| "invalid hexadecimal hash".to_string())?;
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn decode_digest_hex(text: &str) -> Result<DigestV1, String> {
    let trimmed = text.trim().strip_prefix("0x").unwrap_or(text.trim());
    let bytes = hex::decode(trimmed).map_err(|_| "invalid hexadecimal digest".to_string())?;
    decode_digest_v1(&bytes).map_err(|error| format!("invalid canonical digest: {error}"))
}

fn parse_anchor_tip(value: &Value) -> Result<(u64, DigestV1), String> {
    let object = value
        .as_object()
        .ok_or_else(|| "getanchorroots result is not an object".to_string())?;
    let tip_height = object
        .get("tip_height")
        .and_then(Value::as_u64)
        .ok_or_else(|| "getanchorroots missing tip_height".to_string())?;
    let roots = object
        .get("roots")
        .and_then(Value::as_array)
        .ok_or_else(|| "getanchorroots missing roots".to_string())?;
    for entry in roots {
        if entry.get("height").and_then(Value::as_u64) != Some(tip_height) {
            continue;
        }
        let root_hex = entry
            .get("root")
            .and_then(Value::as_str)
            .ok_or_else(|| "anchor root entry missing root".to_string())?;
        return Ok((tip_height, decode_digest_hex(root_hex)?));
    }
    Err("getanchorroots did not contain the node tip root".to_string())
}

struct CommitmentPath {
    index: u64,
    leaf: DigestV1,
    path: [DigestV1; 32],
    root: DigestV1,
    position_bits: [bool; 32],
}

fn parse_commitment_path(value: &Value) -> Result<CommitmentPath, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "getcommitmentpath result is not an object".to_string())?;
    let index = object
        .get("index")
        .and_then(Value::as_u64)
        .ok_or_else(|| "getcommitmentpath missing index".to_string())?;
    let leaf = decode_digest_hex(
        object
            .get("leaf")
            .and_then(Value::as_str)
            .ok_or_else(|| "getcommitmentpath missing leaf".to_string())?,
    )?;
    let root = decode_digest_hex(
        object
            .get("root")
            .and_then(Value::as_str)
            .ok_or_else(|| "getcommitmentpath missing root".to_string())?,
    )?;
    let path_arr = object
        .get("path")
        .and_then(Value::as_array)
        .ok_or_else(|| "getcommitmentpath missing path".to_string())?;
    if path_arr.len() != 32 {
        return Err("getcommitmentpath must contain 32 siblings".to_string());
    }
    let mut path = [DigestV1::default(); 32];
    for (idx, item) in path_arr.iter().enumerate() {
        let hex_str = item
            .as_str()
            .ok_or_else(|| "getcommitmentpath sibling is not a string".to_string())?;
        path[idx] = decode_digest_hex(hex_str)?;
    }
    let bits_arr = object
        .get("position_bits")
        .and_then(Value::as_array)
        .ok_or_else(|| "getcommitmentpath missing position_bits".to_string())?;
    if bits_arr.len() != 32 {
        return Err("getcommitmentpath must contain 32 position bits".to_string());
    }
    let mut position_bits = [false; 32];
    for (idx, item) in bits_arr.iter().enumerate() {
        position_bits[idx] = match item.as_u64() {
            Some(0) => false,
            Some(1) => true,
            _ => return Err("position_bits must be 0 or 1".to_string()),
        };
    }
    Ok(CommitmentPath {
        index,
        leaf,
        path,
        root,
        position_bits,
    })
}

fn decrypt_note_memo(
    keys: &WalletKeys,
    g_pool1: &DigestV1,
    ciphertext: &[u8; CT_V1_LEN],
    expected_commitment: &DigestV1,
) -> Option<(DigestV1, Vec<u8>)> {
    if ciphertext[0] != 1 {
        return None;
    }
    let mut kem_ct = [0u8; CT_V1_KEM_LEN];
    kem_ct.copy_from_slice(&ciphertext[CT_V1_KEM_RANGE]);
    let shared_secret =
        Zeroizing::new(ml_kem::decapsulate(&keys.kem.decapsulation_key, &kem_ct).ok()?);
    let g_bytes = encode_digest_v1(g_pool1).ok()?;
    let (key, nonce) = aead_key_nonce_v1(&shared_secret, &g_bytes);
    let key = Zeroizing::new(key);
    let nonce = Zeroizing::new(nonce);
    let aad = note_aead_aad_v1(&g_bytes, ciphertext);
    let plaintext = Zeroizing::new(
        aes256_gcm_decrypt(&key, &nonce, &ciphertext[CT_V1_AEAD_RANGE], &aad).ok()?,
    );
    let (value, rho, rcm, memo) = decode_note_plaintext_with_memo_v1(&plaintext).ok()?;
    let commitment = note_commitment_v1(g_pool1, value, &keys.pk, &rho, &rcm).ok()?;
    if commitment != *expected_commitment {
        return None;
    }
    let memo_bytes = match memo {
        MemoV1::Empty => Vec::new(),
        MemoV1::Utf8(text) => text.into_bytes(),
        MemoV1::Outgoing(record) => record.memo,
    };
    Some((commitment, memo_bytes))
}

fn capture_block_memos(session: &mut WalletSession, body: &BlockBody) {
    let g_pool1 = session.wallet.g_pool1();
    let key_count = session.wallet.subaddress_keys_len();
    let mut incoming_found = Vec::new();
    let mut outgoing_found = Vec::new();
    for tx in &body.transactions {
        for (idx, ct) in [&tx.ct0, &tx.ct1].iter().enumerate() {
            let expected = field_to_digest_v1(&tx.statement.cm_out[idx]);
            for k in 0..key_count {
                let Some(keys) = session.wallet.subaddress_key(k) else {
                    continue;
                };
                if let Some(found) = decrypt_note_memo(keys, &g_pool1, ct, &expected) {
                    incoming_found.push(found);
                    break;
                }
            }
        }
        if let Ok(txid) = tx.txid() {
            let expected_change = field_to_digest_v1(&tx.statement.cm_out[1]);
            for k in 0..key_count {
                let Some(keys) = session.wallet.subaddress_key(k) else {
                    continue;
                };
                let mut telemetry = ScanTelemetry::default();
                if let Ok(scanned) = keys.scan_output_v1(&expected_change, &tx.ct1, &mut telemetry) {
                    if let Some(record) = scanned.outgoing {
                        outgoing_found.push((
                            txid,
                            OutgoingExtra {
                                height: body.header.height,
                                amount: record.value,
                                fee: tx.statement.fee,
                                memo: record.memo,
                                recipient_pk: record.pk,
                            },
                        ));
                        break;
                    }
                }
            }
        }
    }
    for (cm, memo) in incoming_found {
        session.incoming_memos.insert(cm, memo);
    }
    for (txid, extra) in outgoing_found {
        session.outgoing_extras.insert(txid, extra);
    }
}

fn outgoing_memo_from_tx(wallet: &PowWallet, tx: &BlockTransaction) -> Option<Vec<u8>> {
    let keys = wallet.subaddress_key(0)?;
    let expected = field_to_digest_v1(&tx.statement.cm_out[1]);
    let mut telemetry = ScanTelemetry::default();
    let scanned = keys.scan_output_v1(&expected, &tx.ct1, &mut telemetry).ok()?;
    scanned.outgoing.map(|record| record.memo)
}

fn build_self_contained_payment_proof(
    wallet: &PowWallet,
    transaction: &BlockTransaction,
    g_pool1: &DigestV1,
    recipient: &AddressV1,
    amount_atoms: u64,
    memo: &str,
) -> Result<String, String> {
    let txid = transaction
        .txid()
        .map_err(|error| format!("txid derivation failed: {error}"))?;
    let change_keys = wallet
        .subaddress_key(0)
        .ok_or_else(|| "primary change key unavailable".to_string())?;
    let change_cm = field_to_digest_v1(&transaction.statement.cm_out[1]);
    let mut telemetry = ScanTelemetry::default();
    let scanned = change_keys
        .scan_output_v1(&change_cm, &transaction.ct1, &mut telemetry)
        .map_err(|_| "cannot decrypt signed change output".to_string())?;
    let record = scanned
        .outgoing
        .as_ref()
        .ok_or_else(|| "signed change output has no memo02 outgoing record".to_string())?;
    verify_outgoing_record_against_tx_v1(
        g_pool1,
        &change_keys.ovk,
        &scanned.self_rho,
        &scanned.self_rcm,
        record,
        1,
        transaction,
    )
    .map_err(|_| "outgoing memo02 record authentication failed".to_string())?;

    let proof = PaymentProofV1::new(
        g_pool1,
        &txid,
        0,
        &record.pk,
        record.value,
        record.rho,
        record.rcm,
        record.sent_shared_secret,
    )
    .map_err(|_| "cannot construct payment proof".to_string())?;
    let verified = verify_payment_proof_v1(&proof, transaction, g_pool1, &recipient.pk, amount_atoms)
        .map_err(|_| "generated payment proof failed self-verification".to_string())?;
    if verified.value != amount_atoms || verified.memo != memo.as_bytes() {
        return Err("generated payment proof value or memo mismatch".to_string());
    }
    let raw = encode_raw_transaction(transaction)?;
    let recipient_address = encode_address_v1(recipient)
        .map_err(|error| format!("recipient address encode failed: {error}"))?;
    let proof_hex = proof
        .to_hex()
        .map_err(|error| format!("payment proof hex encode failed: {error}"))?;
    let envelope = json!({
        "format": PAYMENT_PROOF_FORMAT,
        "proof_hex": proof_hex,
        "raw_tx_hex": hex::encode(raw),
        "recipient_address": recipient_address,
        "txid_hex": hex::encode(txid),
    });
    serde_json::to_string_pretty(&envelope)
        .map_err(|error| format!("cannot serialize payment proof JSON: {error}"))
}

fn encode_raw_transaction(transaction: &BlockTransaction) -> Result<Vec<u8>, String> {
    if transaction.proof.len() > MAX_PROOF_V1_BYTES {
        return Err("transaction proof exceeds MAX_PROOF_V1_BYTES".to_string());
    }
    let statement = transaction
        .statement
        .to_bytes()
        .map_err(|_| "invalid transaction statement".to_string())?;
    let mut out = Vec::with_capacity(
        TX_RECORD_FIXED_BYTES + EXIT_OPENINGS_V1_LEN + transaction.proof.len(),
    );
    out.extend_from_slice(&statement);
    out.extend_from_slice(&transaction.ct0);
    out.extend_from_slice(&transaction.ct1);
    match (transaction.kind().ok(), &transaction.exit_openings) {
        (Some(TxKind::Normal), None) => out.push(0),
        (Some(TxKind::TurnstileExit), Some(openings)) => {
            out.push(1);
            let encoded = encode_exit_openings_v1(openings)
                .map_err(|_| "invalid exit openings".to_string())?;
            out.extend_from_slice(&encoded);
        }
        _ => return Err("transaction kind and exit openings are inconsistent".to_string()),
    }
    out.extend_from_slice(&(transaction.proof.len() as u32).to_le_bytes());
    out.extend_from_slice(&transaction.proof);
    Ok(out)
}

fn decode_raw_transaction_record(record: &[u8]) -> Result<BlockTransaction, String> {
    if record.len() > MAX_RAW_TX_BYTES {
        return Err("transaction record exceeds maximum size".to_string());
    }
    if record.len() < TX_RECORD_FIXED_BYTES {
        return Err("truncated transaction record".to_string());
    }
    let statement = StatementV1::from_bytes(&record[..STATEMENT_V1_BYTES])
        .map_err(|_| "invalid transaction statement".to_string())?;
    let mut ct0 = [0u8; CT_V1_LEN];
    ct0.copy_from_slice(&record[STATEMENT_V1_BYTES..STATEMENT_V1_BYTES + CT_V1_LEN]);
    let mut ct1 = [0u8; CT_V1_LEN];
    ct1.copy_from_slice(
        &record[STATEMENT_V1_BYTES + CT_V1_LEN..STATEMENT_V1_BYTES + 2 * CT_V1_LEN],
    );
    let kind = classify_tx_kind_v1(&ct0, &ct1);
    let mut at = STATEMENT_V1_BYTES + 2 * CT_V1_LEN;
    let exit_flag = record[at];
    at += 1;
    let exit_openings = match (kind, exit_flag) {
        (TxKindV1::Normal, 0) => None,
        (TxKindV1::TurnstileExit, 1) => {
            if record.len() < at + EXIT_OPENINGS_V1_LEN + 4 {
                return Err("truncated TurnstileExit openings".to_string());
            }
            let openings = decode_exit_openings_v1(&record[at..at + EXIT_OPENINGS_V1_LEN])
                .map_err(|_| "invalid TurnstileExit openings".to_string())?;
            at += EXIT_OPENINGS_V1_LEN;
            Some(openings)
        }
        (TxKindV1::Invalid, _) => return Err("invalid pool_v1 ciphertext layout".to_string()),
        _ => return Err("exit opening flag does not match ciphertext kind".to_string()),
    };
    if record.len() < at + 4 {
        return Err("truncated proof length".to_string());
    }
    let proof_len = u32::from_le_bytes(record[at..at + 4].try_into().unwrap()) as usize;
    at += 4;
    if proof_len > MAX_PROOF_V1_BYTES {
        return Err("proof length exceeds MAX_PROOF_V1_BYTES".to_string());
    }
    let end = at
        .checked_add(proof_len)
        .ok_or_else(|| "proof length overflow".to_string())?;
    if record.len() != end {
        return Err("proof length does not match record length".to_string());
    }
    let proof = record[at..end].to_vec();
    ProofV1::decode(&proof).map_err(|_| "invalid ProofV1 encoding".to_string())?;
    Ok(BlockTransaction {
        statement,
        ct0,
        ct1,
        proof,
        exit_openings,
    })
}

fn decode_raw_transaction(raw: &[u8]) -> Result<BlockTransaction, String> {
    if raw.len() > MAX_RAW_TX_FRAME_BYTES {
        return Err("transaction frame exceeds maximum size".to_string());
    }
    if raw.len() >= 4 {
        let framed_len = u32::from_le_bytes(raw[..4].try_into().unwrap()) as usize;
        if framed_len == raw.len() - 4 {
            return decode_raw_transaction_record(&raw[4..]);
        }
    }
    decode_raw_transaction_record(raw)
}

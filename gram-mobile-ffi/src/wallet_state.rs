//! CLI-compatible wallet file lifecycle and stateful summary/history logic.
//!
//! The on-disk layout is byte-compatible with `gram-cli-v1`: the encrypted
//! redb snapshot lives at `<data_dir>/wallet.redb` and the password-encrypted
//! re-creation sidecar at `<data_dir>/wallet.redb.keys` with schema
//! `gram-cli-v1-wallet-keys/1` and `serde(deny_unknown_fields)`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use gram_crypto::os_random;
use gram_pow::{encode_digest_v1, hash_pool_v1, DigestV1};
use gram_wallet::address::{encode_address_v1, AddressV1, NetworkId};
use gram_wallet::encsnap::{open_encrypted_snapshot_v1, seal_encrypted_snapshot_v1};
use gram_wallet::mnemonic::{
    master_key_v1, mnemonic_from_entropy_25_v1, parse_mnemonic_24_v1, parse_mnemonic_25_v1,
    wallet_keys_from_master_v1, ARGON2_PRODUCTION_V1,
};
use gram_wallet::pow::{NoteStatus, PendingStatus, PowWallet, PowWalletError};
use gram_wallet::{WalletError, WalletKeys};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::util::{atom_u64, decode_digest_hex, decode_hash_hex, map_wallet_error, network_name, parse_network};
use crate::{MobileWalletError, WalletCreated, WalletSummary, WalletTxRecord};

const SIDECAR_FORMAT: &str = "gram-cli-v1-wallet-keys/1";
const SIDECAR_VERSION: u32 = 1;
const MOBILE_NORMAL_CONFIRMATIONS: u64 = 1;
const MAX_SIDECAR_BYTES: usize = 4 * 1024 * 1024;
/// Stripped-range request batch ceiling. Matches the public RPC backend cap
/// (64), well below the gateway's 500-count ceiling.
pub(crate) const SYNC_MAX_BATCH: u32 = 64;

/// Exact CLI sidecar JSON schema. Field order matches `gram-cli-v1`.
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

/// Fully unlocked state of one mobile wallet. Dropping this value drops the
/// core `PowWallet` (its key material is `ZeroizeOnDrop`), the `Zeroizing`
/// mnemonic/passphrase copies and all pending send plans.
pub(crate) struct WalletState {
    pub(crate) wallet: PowWallet,
    pub(crate) chain_id: [u8; 64],
    pub(crate) account: u32,
    pub(crate) mnemonic: Zeroizing<String>,
    pub(crate) passphrase: Zeroizing<String>,
    pub(crate) network: NetworkId,
    pub(crate) network_name: String,
    pub(crate) confirmations: u64,
    pub(crate) plans: HashMap<String, crate::spend::SendPlanData>,
    /// Incoming memo plaintexts recovered from transactions while applying
    /// stripped ranges, keyed by note commitment. The core wallet snapshot
    /// stores the notes but not incoming memo plaintext, so this cache lives
    /// for the lifetime of the unlocked object.
    pub(crate) incoming_memos: HashMap<DigestV1, Vec<u8>>,
    /// Outgoing transaction metadata recovered from full block transactions
    /// during `apply_stripped_block_range`. The core `WalletPaymentV1` record
    /// does not carry the fee, so this cache supplies accurate fee/height/
    /// amount/memo history for outgoing rows (including restored sender
    /// wallets) while the object stays unlocked.
    pub(crate) outgoing_extras: HashMap<[u8; 64], OutgoingHistoryExtra>,
}

pub(crate) struct OutgoingHistoryExtra {
    pub(crate) height: u64,
    pub(crate) amount: u64,
    pub(crate) fee: u64,
    pub(crate) memo: Vec<u8>,
}

pub(crate) fn wallet_paths(data_dir: &str) -> (PathBuf, PathBuf) {
    let dir = Path::new(data_dir);
    (dir.join("wallet.redb"), dir.join("wallet.redb.keys"))
}

fn io_error(message: impl Into<String>) -> MobileWalletError {
    MobileWalletError::Io {
        message: message.into(),
    }
}

/// Create a new private file atomically (O_CREAT|O_EXCL, mode 0600 on Unix).
fn create_private_file(path: &Path) -> Result<(), MobileWalletError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options.open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            MobileWalletError::InvalidInput {
                message: "wallet already exists in data_dir".into(),
            }
        } else {
            io_error(format!("cannot create wallet file: {error}"))
        }
    })?;
    file.sync_all()
        .map_err(|error| io_error(format!("cannot sync wallet file: {error}")))?;
    set_private_permissions(path)
}

fn write_private_new(path: &Path, bytes: &[u8]) -> Result<(), MobileWalletError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            MobileWalletError::InvalidInput {
                message: "wallet already exists in data_dir".into(),
            }
        } else {
            io_error(format!("cannot create wallet key file: {error}"))
        }
    })?;
    if let Err(error) = file.write_all(bytes) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(io_error(format!("cannot write wallet key file: {error}")));
    }
    if let Err(error) = file.sync_all() {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(io_error(format!("cannot sync wallet key file: {error}")));
    }
    set_private_permissions(path)
}

fn set_private_permissions(path: &Path) -> Result<(), MobileWalletError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let metadata = std::fs::metadata(path)
            .map_err(|error| io_error(format!("cannot stat wallet file: {error}")))?;
        let mut permissions = metadata.permissions();
        permissions.set_mode(0o600);
        std::fs::set_permissions(path, permissions)
            .map_err(|error| io_error(format!("cannot set wallet file permissions: {error}")))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn read_file_limited(path: &Path, limit: usize) -> Result<Vec<u8>, MobileWalletError> {
    let metadata =
        std::fs::metadata(path).map_err(|error| io_error(format!("cannot stat wallet file: {error}")))?;
    if metadata.len() > limit as u64 {
        return Err(MobileWalletError::Wallet {
            message: "wallet key file is too large".into(),
        });
    }
    let bytes =
        std::fs::read(path).map_err(|error| io_error(format!("cannot read wallet file: {error}")))?;
    if bytes.len() > limit {
        return Err(MobileWalletError::Wallet {
            message: "wallet key file is too large".into(),
        });
    }
    Ok(bytes)
}

fn remove_wallet_files(wallet_path: &Path, keys_path: &Path) {
    let _ = std::fs::remove_file(wallet_path);
    let _ = std::fs::remove_file(keys_path);
}

fn save_sidecar(
    path: &Path,
    password: &[u8],
    sidecar: &WalletSidecar,
) -> Result<(), MobileWalletError> {
    let plaintext = Zeroizing::new(serde_json::to_vec(sidecar).map_err(|_| {
        MobileWalletError::Internal {
            message: "cannot serialize wallet sidecar".into(),
        }
    })?);
    let envelope = seal_encrypted_snapshot_v1(password, &plaintext, ARGON2_PRODUCTION_V1)
        .map_err(|_| MobileWalletError::Internal {
            message: "cannot encrypt wallet sidecar".into(),
        })?;
    write_private_new(path, &envelope)
}

fn load_sidecar(path: &Path, password: &[u8]) -> Result<WalletSidecar, MobileWalletError> {
    let bytes = read_file_limited(path, MAX_SIDECAR_BYTES).map_err(|_| {
        io_error("cannot read wallet key file (was the wallet created by gram-cli-v1?)")
    })?;
    let plaintext = open_encrypted_snapshot_v1(password, &bytes).map_err(|_| {
        MobileWalletError::WrongPassword
    })?;
    let sidecar: WalletSidecar = serde_json::from_slice(&plaintext).map_err(|_| {
        MobileWalletError::Wallet {
            message: "wallet key file is not a valid gram-cli-v1 sidecar".into(),
        }
    })?;
    if sidecar.format != SIDECAR_FORMAT || sidecar.version != SIDECAR_VERSION {
        return Err(MobileWalletError::Wallet {
            message: "unsupported wallet key file format".into(),
        });
    }
    Ok(sidecar)
}

fn derive_primary_key(
    mnemonic: &str,
    passphrase: &str,
    chain_id: &[u8; 64],
    account: u32,
) -> Result<WalletKeys, MobileWalletError> {
    let master = master_key_v1(mnemonic, passphrase, ARGON2_PRODUCTION_V1)
        .map_err(|_| MobileWalletError::InvalidInput {
            message: "invalid mnemonic or key derivation parameters".into(),
        })?;
    wallet_keys_from_master_v1(&master, *chain_id, account, 0).map_err(map_wallet_error)
}

fn address_for(network: NetworkId, keys: &WalletKeys) -> Result<String, MobileWalletError> {
    encode_address_v1(&AddressV1 {
        network,
        pk: keys.pk,
        ek: keys.kem.encapsulation_key,
    })
    .map_err(map_wallet_error)
}

/// Convert a 24- or 25-word phrase to the canonical 25-word phrase. For 24
/// words the supplied birthday height selects the embedded birthday week; for
/// 25 words the phrase's own embedded birthday is authoritative. The input is
/// never echoed in an error.
fn canonicalize_mnemonic(
    phrase: &str,
    birthday_height: u64,
) -> Result<Zeroizing<String>, MobileWalletError> {
    let words: Vec<&str> = phrase.split_whitespace().collect();
    match words.len() {
        25 => {
            parse_mnemonic_25_v1(phrase).map_err(|_| MobileWalletError::InvalidInput {
                message: "invalid 25-word mnemonic".into(),
            })?;
            Ok(Zeroizing::new(words.join(" ")))
        }
        24 => {
            let mut parsed = parse_mnemonic_24_v1(phrase, birthday_height).map_err(|_| {
                MobileWalletError::InvalidInput {
                    message: "invalid 24-word mnemonic or birthday height".into(),
                }
            })?;
            let result = mnemonic_from_entropy_25_v1(&parsed.entropy, parsed.birthday_week)
                .map_err(|_| MobileWalletError::InvalidInput {
                    message: "invalid mnemonic".into(),
                });
            parsed.entropy.zeroize();
            Ok(Zeroizing::new(result?))
        }
        _ => Err(MobileWalletError::InvalidInput {
            message: "mnemonic must contain 24 or 25 words".into(),
        }),
    }
}

fn canonical_sidecar_mnemonic(phrase: &str) -> Result<Zeroizing<String>, MobileWalletError> {
    let words: Vec<&str> = phrase.split_whitespace().collect();
    if words.len() != 25 {
        return Err(MobileWalletError::Wallet {
            message: "wallet sidecar does not contain a canonical 25-word mnemonic".into(),
        });
    }
    parse_mnemonic_25_v1(phrase).map_err(|_| MobileWalletError::Wallet {
        message: "wallet sidecar mnemonic is invalid".into(),
    })?;
    Ok(Zeroizing::new(words.join(" ")))
}

fn atom_balance(value: u128, what: &str) -> Result<u64, MobileWalletError> {
    atom_u64(value, what)
}

fn tx_count(wallet: &PowWallet) -> Result<u64, MobileWalletError> {
    let mut txids: HashSet<[u8; 64]> = HashSet::new();
    for note in wallet.notes() {
        txids.insert(note.created_by_txid);
    }
    for payment in wallet.payments() {
        txids.insert(payment.txid);
    }
    for outgoing in wallet.pending_outgoings() {
        if outgoing.status.reserves() {
            txids.insert(outgoing.txid);
        }
    }
    u64::try_from(txids.len()).map_err(|_| MobileWalletError::Wallet {
        message: "wallet transaction count exceeds u64".into(),
    })
}

fn summary_from_wallet(
    wallet: &PowWallet,
    network: NetworkId,
    network_name: &str,
) -> Result<WalletSummary, MobileWalletError> {
    let primary_address = address_for(network, wallet.keys())?;
    let balances = wallet.balances();
    let spendable_atoms = atom_balance(balances.spendable, "spendable balance")?;
    let pending = balances
        .unconfirmed
        .checked_add(balances.reserved)
        .ok_or_else(|| MobileWalletError::Wallet {
            message: "pending balance overflow".into(),
        })?;
    let pending_atoms = atom_balance(pending, "pending balance")?;
    let unspent_note_count = u64::try_from(
        wallet
            .notes()
            .filter(|note| {
                !matches!(
                    wallet.note_status(&note.commitment),
                    Some(NoteStatus::Spent { .. })
                )
            })
            .count(),
    )
    .map_err(|_| MobileWalletError::Wallet {
        message: "unspent note count exceeds u64".into(),
    })?;
    Ok(WalletSummary {
        primary_address,
        network: network_name.to_string(),
        synced_height: wallet.tip_height().unwrap_or(0),
        spendable_atoms,
        pending_atoms,
        unspent_note_count,
        tx_count: tx_count(wallet)?,
    })
}

impl WalletState {
    pub(crate) fn summary(&self) -> Result<WalletSummary, MobileWalletError> {
        summary_from_wallet(&self.wallet, self.network, &self.network_name)
    }

    /// History rows. Incoming rows are grouped by `created_by_txid` (summing
    /// value; self-change outputs from our own outgoing txids are excluded so
    /// a send is not double-counted as received change). Outgoing rows use the
    /// confirmed payment record and/or the pending-outgoing entry, which is the
    /// only core structure that carries the fee and original plan height.
    /// Memo bytes are sanitized for terminal/C1/bidi display.
    pub(crate) fn history(&self, limit: u32) -> Result<Vec<WalletTxRecord>, MobileWalletError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let wallet = &self.wallet;
        let mut outgoing_txids: HashSet<[u8; 64]> =
            wallet.payments().map(|payment| payment.txid).collect();
        for outgoing in wallet.pending_outgoings() {
            outgoing_txids.insert(outgoing.txid);
        }

        struct IncomingRow {
            height: u64,
            value: u64,
            memo: Vec<u8>,
        }
        let mut incoming: BTreeMap<[u8; 64], IncomingRow> = BTreeMap::new();
        for note in wallet.notes() {
            if note.value == 0 || outgoing_txids.contains(&note.created_by_txid) {
                continue;
            }
            let entry = incoming
                .entry(note.created_by_txid)
                .or_insert_with(|| IncomingRow {
                    height: note.created_height,
                    value: 0,
                    memo: Vec::new(),
                });
            entry.value = entry
                .value
                .checked_add(note.value)
                .ok_or_else(|| MobileWalletError::Wallet {
                    message: "incoming history amount overflow".into(),
                })?;
            if entry.memo.is_empty() {
                if let Some(memo) = self.incoming_memos.get(&note.commitment) {
                    entry.memo = memo.clone();
                }
            }
        }

        struct OutgoingRow {
            height: u64,
            amount: u64,
            fee: u64,
            memo: Vec<u8>,
        }
        let mut outgoing: BTreeMap<[u8; 64], OutgoingRow> = BTreeMap::new();
        for payment in wallet.payments() {
            let entry = outgoing
                .entry(payment.txid)
                .or_insert_with(|| OutgoingRow {
                    height: payment.height,
                    amount: payment.record.value,
                    fee: 0,
                    memo: payment.record.memo.clone(),
                });
            entry.height = payment.height;
            entry.amount = payment.record.value;
            if entry.memo.is_empty() {
                entry.memo = payment.record.memo.clone();
            }
        }
        for pending in wallet.pending_outgoings() {
            let memo_for_pending = || -> Vec<u8> {
                if let Some(payment) = wallet.payments().find(|payment| payment.txid == pending.txid) {
                    return payment.record.memo.clone();
                }
                crate::spend::outgoing_memo_from_tx(wallet, &pending.tx).unwrap_or_default()
            };
            match pending.status {
                PendingStatus::Confirmed { height, .. } => {
                    let memo = memo_for_pending();
                    let entry = outgoing
                        .entry(pending.txid)
                        .or_insert_with(|| OutgoingRow {
                            height,
                            amount: pending.output_openings[0].value,
                            fee: pending.fee,
                            memo: memo.clone(),
                        });
                    entry.height = height;
                    entry.fee = pending.fee;
                    if entry.memo.is_empty() {
                        entry.memo = memo;
                    }
                }
                PendingStatus::Pending | PendingStatus::NeedsReproof { .. } => {
                    let memo = memo_for_pending();
                    let entry = outgoing
                        .entry(pending.txid)
                        .or_insert_with(|| OutgoingRow {
                            height: pending.created_at_height,
                            amount: pending.output_openings[0].value,
                            fee: pending.fee,
                            memo,
                        });
                    entry.fee = pending.fee;
                }
                PendingStatus::Dropped { .. } => {}
            }
        }
        for (txid, extra) in &self.outgoing_extras {
            let entry = outgoing
                .entry(*txid)
                .or_insert_with(|| OutgoingRow {
                    height: extra.height,
                    amount: extra.amount,
                    fee: extra.fee,
                    memo: extra.memo.clone(),
                });
            entry.height = extra.height;
            entry.amount = extra.amount;
            entry.fee = extra.fee;
            if entry.memo.is_empty() {
                entry.memo = extra.memo.clone();
            }
        }

        let mut rows: Vec<(u64, [u8; 64], WalletTxRecord)> = Vec::new();
        for (txid, row) in incoming {
            rows.push((
                row.height,
                txid,
                WalletTxRecord {
                    txid_hex: hex::encode(txid),
                    direction: "incoming".into(),
                    amount_atoms: row.value,
                    fee_atoms: 0,
                    height: row.height,
                    memo: crate::sanitize::display_memo_bytes(&row.memo),
                },
            ));
        }
        for (txid, row) in outgoing {
            rows.push((
                row.height,
                txid,
                WalletTxRecord {
                    txid_hex: hex::encode(txid),
                    direction: "outgoing".into(),
                    amount_atoms: row.amount,
                    fee_atoms: row.fee,
                    height: row.height,
                    memo: crate::sanitize::display_memo_bytes(&row.memo),
                },
            ));
        }
        rows.sort_by(|left, right| {
            right
                .0
                .cmp(&left.0)
                .then_with(|| left.1.cmp(&right.1))
        });
        rows.truncate(limit as usize);
        Ok(rows.into_iter().map(|(_, _, row)| row).collect())
    }
}

/// Create a fresh mobile wallet. Always returns the canonical 25-word
/// mnemonic once; normal confirmations are 1 for mobile wallets.
pub(crate) fn wallet_create(
    data_dir: String,
    password: String,
    network: String,
    passphrase: Option<String>,
) -> Result<WalletCreated, MobileWalletError> {
    let network_id = parse_network(&network)?;
    let chain_id = crate::chain_id_for_network(&network)?;
    let password = Zeroizing::new(password);
    if password.is_empty() {
        return Err(MobileWalletError::InvalidInput {
            message: "password must not be empty".into(),
        });
    }
    if data_dir.trim().is_empty() {
        return Err(MobileWalletError::InvalidInput {
            message: "data_dir must not be empty".into(),
        });
    }
    let passphrase = Zeroizing::new(passphrase.unwrap_or_default());
    let (wallet_path, keys_path) = wallet_paths(&data_dir);
    if wallet_path.exists() || keys_path.exists() {
        return Err(MobileWalletError::InvalidInput {
            message: "wallet already exists in data_dir".into(),
        });
    }
    let dir = Path::new(&data_dir);
    std::fs::create_dir_all(dir)
        .map_err(|error| io_error(format!("cannot create data_dir: {error}")))?;

    let entropy = Zeroizing::new(os_random::<32>().map_err(|_| MobileWalletError::Internal {
        message: "operating system CSPRNG unavailable".into(),
    })?);
    let mnemonic = Zeroizing::new(
        mnemonic_from_entropy_25_v1(&entropy, 0).map_err(|_| MobileWalletError::Internal {
            message: "mnemonic generation failed".into(),
        })?,
    );
    let keys = derive_primary_key(mnemonic.as_str(), passphrase.as_str(), &chain_id, 0)?;
    let primary_address = address_for(network_id, &keys)?;

    create_private_file(&wallet_path)?;
    let wallet = match PowWallet::open_encrypted_with_subaddress_keys(
        &wallet_path,
        password.as_bytes(),
        chain_id,
        vec![keys],
        MOBILE_NORMAL_CONFIRMATIONS,
    ) {
        Ok(wallet) => wallet,
        Err(error) => {
            remove_wallet_files(&wallet_path, &keys_path);
            return Err(map_wallet_error(error));
        }
    };
    drop(wallet);
    let g_pool1 = encode_digest_v1(&hash_pool_v1(&chain_id)).map_err(|_| {
        MobileWalletError::Internal {
            message: "g_pool1 encoding failed".into(),
        }
    })?;
    let sidecar = WalletSidecar {
        format: SIDECAR_FORMAT.into(),
        version: SIDECAR_VERSION,
        g_chain_hex: hex::encode(chain_id),
        g_pool1_hex: hex::encode(g_pool1),
        mnemonic: mnemonic.to_string(),
        passphrase: passphrase.to_string(),
        account: 0,
        gap: 1,
        confirmations: MOBILE_NORMAL_CONFIRMATIONS,
        address_network: network.clone(),
    };
    if let Err(error) = save_sidecar(&keys_path, password.as_bytes(), &sidecar) {
        drop(sidecar);
        remove_wallet_files(&wallet_path, &keys_path);
        return Err(error);
    }
    Ok(WalletCreated {
        mnemonic: mnemonic.to_string(),
        primary_address,
        network,
    })
}

/// Restore a wallet from a 24/25-word mnemonic with an empty block slice and
/// the requested birthday. Normal confirmations are 1 for mobile wallets.
pub(crate) fn wallet_restore(
    data_dir: String,
    mnemonic: String,
    password: String,
    network: String,
    passphrase: Option<String>,
    birthday_height: u64,
) -> Result<WalletSummary, MobileWalletError> {
    let network_id = parse_network(&network)?;
    let chain_id = crate::chain_id_for_network(&network)?;
    let password = Zeroizing::new(password);
    if password.is_empty() {
        return Err(MobileWalletError::InvalidInput {
            message: "password must not be empty".into(),
        });
    }
    if data_dir.trim().is_empty() {
        return Err(MobileWalletError::InvalidInput {
            message: "data_dir must not be empty".into(),
        });
    }
    let mnemonic_input = Zeroizing::new(mnemonic);
    let canonical_mnemonic = canonicalize_mnemonic(mnemonic_input.as_str(), birthday_height)?;
    let passphrase = Zeroizing::new(passphrase.unwrap_or_default());
    let (wallet_path, keys_path) = wallet_paths(&data_dir);
    if wallet_path.exists() || keys_path.exists() {
        return Err(MobileWalletError::InvalidInput {
            message: "wallet already exists in data_dir".into(),
        });
    }
    let dir = Path::new(&data_dir);
    std::fs::create_dir_all(dir)
        .map_err(|error| io_error(format!("cannot create data_dir: {error}")))?;
    let keys = derive_primary_key(
        canonical_mnemonic.as_str(),
        passphrase.as_str(),
        &chain_id,
        0,
    )?;
    let primary_address = address_for(network_id, &keys)?;

    create_private_file(&wallet_path)?;
    let wallet = match PowWallet::restore_from_mnemonic_blocks_encrypted(
        &wallet_path,
        password.as_bytes(),
        chain_id,
        &[],
        canonical_mnemonic.as_str(),
        passphrase.as_str(),
        0,
        1,
        None,
        MOBILE_NORMAL_CONFIRMATIONS,
    ) {
        Ok(wallet) => wallet,
        Err(error) => {
            remove_wallet_files(&wallet_path, &keys_path);
            return Err(map_wallet_error(error));
        }
    };
    let summary = summary_from_wallet(&wallet, network_id, &network)?;
    drop(wallet);
    let g_pool1 = encode_digest_v1(&hash_pool_v1(&chain_id)).map_err(|_| {
        MobileWalletError::Internal {
            message: "g_pool1 encoding failed".into(),
        }
    })?;
    let sidecar = WalletSidecar {
        format: SIDECAR_FORMAT.into(),
        version: SIDECAR_VERSION,
        g_chain_hex: hex::encode(chain_id),
        g_pool1_hex: hex::encode(g_pool1),
        mnemonic: canonical_mnemonic.to_string(),
        passphrase: passphrase.to_string(),
        account: 0,
        gap: 1,
        confirmations: MOBILE_NORMAL_CONFIRMATIONS,
        address_network: network.clone(),
    };
    if let Err(error) = save_sidecar(&keys_path, password.as_bytes(), &sidecar) {
        drop(sidecar);
        remove_wallet_files(&wallet_path, &keys_path);
        return Err(error);
    }
    // `primary_address` was computed from the same derived key; keep the
    // summary returned by the core wallet (identical address).
    let _ = primary_address;
    Ok(summary)
}

/// Open a CLI-compatible wallet. Reads the actual chain id/address network
/// from the sidecar and passes the sidecar's confirmations value to the core
/// open (so CLI wallets with confirmations=6 are never silently rewritten to
/// the mobile default of 1).
pub(crate) fn wallet_open(data_dir: &str, password: &str) -> Result<WalletState, MobileWalletError> {
    let password = Zeroizing::new(password.to_string());
    if password.is_empty() {
        return Err(MobileWalletError::InvalidInput {
            message: "password must not be empty".into(),
        });
    }
    if data_dir.trim().is_empty() {
        return Err(MobileWalletError::InvalidInput {
            message: "data_dir must not be empty".into(),
        });
    }
    let (wallet_path, keys_path) = wallet_paths(data_dir);
    if !wallet_path.is_file() || !keys_path.is_file() {
        return Err(io_error("wallet files not found in data_dir"));
    }
    let mut sidecar = load_sidecar(&keys_path, password.as_bytes())?;
    let chain_id = decode_hash_hex(&sidecar.g_chain_hex).map_err(|_| MobileWalletError::Wallet {
        message: "wallet sidecar has an invalid chain id".into(),
    })?;
    let sidecar_g_pool1 =
        decode_digest_hex(&sidecar.g_pool1_hex).map_err(|_| MobileWalletError::Wallet {
            message: "wallet sidecar has an invalid g_pool1".into(),
        })?;
    if sidecar_g_pool1 != hash_pool_v1(&chain_id) {
        return Err(MobileWalletError::Wallet {
            message: "wallet sidecar chain context does not match its g_pool1".into(),
        });
    }
    if sidecar.gap == 0 || sidecar.gap > 64 {
        return Err(MobileWalletError::Wallet {
            message: "wallet sidecar gap is out of range".into(),
        });
    }
    if sidecar.confirmations == 0 {
        return Err(MobileWalletError::Wallet {
            message: "wallet sidecar confirmation threshold must be at least one".into(),
        });
    }
    let network = parse_network(&sidecar.address_network).map_err(|_| {
        MobileWalletError::Wallet {
            message: "wallet sidecar has an unsupported address network".into(),
        }
    })?;
    let account = sidecar.account;
    let confirmations = sidecar.confirmations;
    let mnemonic = {
        let raw = Zeroizing::new(std::mem::take(&mut sidecar.mnemonic));
        canonical_sidecar_mnemonic(raw.as_str())?
    };
    let passphrase = Zeroizing::new(std::mem::take(&mut sidecar.passphrase));
    let keys = derive_primary_key(mnemonic.as_str(), passphrase.as_str(), &chain_id, account)?;
    let wallet = PowWallet::open_encrypted_with_confirmations(
        &wallet_path,
        password.as_bytes(),
        chain_id,
        keys,
        confirmations,
    )
    .map_err(|error| match error {
        PowWalletError::Wallet(WalletError::DecryptionFailed) => MobileWalletError::WrongPassword,
        other => map_wallet_error(other),
    })?;
    // Record the threshold actually in effect in the core wallet (the core
    // open above persists the sidecar's value, never a hardcoded mobile
    // default).
    let effective_confirmations = wallet.normal_confirmations();
    Ok(WalletState {
        wallet,
        chain_id,
        account,
        mnemonic,
        passphrase,
        network,
        network_name: network_name(network).to_string(),
        confirmations: effective_confirmations,
        plans: HashMap::new(),
        incoming_memos: HashMap::new(),
        outgoing_extras: HashMap::new(),
    })
}

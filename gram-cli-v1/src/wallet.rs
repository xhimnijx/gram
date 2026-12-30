#![forbid(unsafe_code)]
//! `wallet` subcommand family: encrypted full wallet, RPC-only sync/restore,
//! sends via frozen gram-wallet proving APIs, payment proofs, watch-only
//! descriptors and the inspect/sign/broadcast cold-signing flow.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use gram_circuit_v1::native::{hash_leaf_v1, hash_node_v1};
use gram_circuit_v1::types::Val;
use gram_pow::{note_commitment_v1, DigestV1};
use gram_rpc::client::RpcClient;
use gram_storage::{commitment_empty_roots, BlockBody, TxKind};
use sha2::{Digest as _, Sha512};
use gram_wallet::address::{decode_address_v1, encode_address_v1, AddressV1, NetworkId};
use gram_wallet::coinselect::FeeTier;
use gram_wallet::cold::{
    BundleChangeV1, BundleInputV1, BundleRecipientV1, ColdSignerV1, SignedTransactionBundleV1,
    UnsignedSpendBundleV1,
};
use gram_wallet::encsnap::{open_encrypted_snapshot_v1, seal_encrypted_snapshot_v1};
use gram_wallet::mnemonic::{
    master_key_v1, mnemonic_from_entropy_25_v1, parse_mnemonic_24_v1, parse_mnemonic_25_v1,
    wallet_keys_from_master_v1, ARGON2_PRODUCTION_V1,
};
use gram_wallet::payment::{verify_payment_proof_v1, PaymentProofV1};
use gram_wallet::pow::{
    NormalOutputV1, PowWallet, RealSpendProverV1, SpendInputV1, DEFAULT_NORMAL_CONFIRMATIONS,
};
use gram_wallet::mnemonic::FullViewKeyV1;
use gram_wallet::{
    canonical_words_v1, digest_to_field_v1, field_to_digest_v1, AddressBundle, WalletKeys,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::args::Args;
use crate::error::CliError;
use crate::genesis::{chain_from_args, decode_digest_hex};
use crate::rpcclient;
use crate::secret::{
    random_array, read_file_limited, read_secret, set_private_permissions, write_file_0600,
    write_json_0600,
};
use crate::tui::sanitize_terminal_text;

const SIDECAR_FORMAT: &str = "gram-cli-v1-wallet-keys/1";
const WATCH_FORMAT: &str = "gram-cli-v1-watch-view/1";
const SIGNED_FORMAT: &str = "gram-cli-v1-signed-tx/1";
const MAX_SECRET_FILE: usize = 4 * 1024 * 1024;
const MAX_BUNDLE_FILE: usize = 8 * 1024 * 1024;
const MAX_SIGNED_FILE: usize = 8 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Wallet sidecar (password-encrypted mnemonic + settings)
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

fn sidecar_path(wallet_path: &Path, args: &Args) -> PathBuf {
    if let Some(path) = args.opt("keys-file") {
        return PathBuf::from(path);
    }
    let mut name = wallet_path.as_os_str().to_os_string();
    name.push(".keys");
    PathBuf::from(name)
}

fn wallet_paths(args: &Args) -> Result<(PathBuf, PathBuf), CliError> {
    let wallet = PathBuf::from(args.req("wallet")?);
    let keys = sidecar_path(&wallet, args);
    Ok((wallet, keys))
}

fn read_wallet_password(args: &Args) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let explicit = read_secret(
        args,
        "password-source",
        "password-file",
        "password-env",
        "password-stdin",
        "wallet password",
        None,
    )?;
    if let Some(value) = explicit {
        return Ok(value);
    }
    if let Ok(value) = std::env::var("GRAM_WALLET_PASSWORD") {
        if !value.is_empty() {
            return Ok(Zeroizing::new(value.into_bytes()));
        }
    }
    crate::secret::SecretSource::Prompt.read("wallet password")
}

fn read_optional_passphrase(args: &Args) -> Result<Zeroizing<String>, CliError> {
    let value = read_secret(
        args,
        "passphrase-source",
        "passphrase-file",
        "passphrase-env",
        "passphrase-stdin",
        "mnemonic passphrase",
        None,
    )?;
    match value {
        Some(bytes) => String::from_utf8(bytes.to_vec())
            .map(Zeroizing::new)
            .map_err(|_| CliError::runtime("mnemonic passphrase must be valid UTF-8")),
        None => Ok(Zeroizing::new(String::new())),
    }
}

fn read_mnemonic(args: &Args) -> Result<Zeroizing<String>, CliError> {
    let bytes = read_secret(
        args,
        "mnemonic-source",
        "mnemonic-file",
        "mnemonic-env",
        "mnemonic-stdin",
        "mnemonic",
        Some("prompt"),
    )?
    .ok_or_else(|| CliError::usage("missing mnemonic source"))?;
    let text = String::from_utf8(bytes.to_vec())
        .map_err(|_| CliError::runtime("mnemonic must be valid UTF-8"))?;
    Ok(Zeroizing::new(text.trim().to_string()))
}

fn network_id_from_name(name: &str) -> Result<NetworkId, CliError> {
    match name {
        "mainnet" => Ok(NetworkId::Mainnet),
        "testnet" => Ok(NetworkId::Testnet),
        "regtest" => Ok(NetworkId::Regtest),
        _ => Err(CliError::usage(
            "--address-network must be mainnet, testnet or regtest",
        )),
    }
}

fn decode_hash(text: &str) -> Result<[u8; 64], CliError> {
    crate::genesis::decode_hash_hex(text)
}

/// Convert a 24- or 25-word phrase to the equivalent 25-word phrase with the
/// birthday week embedded. The master key is unchanged.
fn canonical_25_word(
    phrase: &str,
    birthday_height: Option<u64>,
) -> Result<Zeroizing<String>, CliError> {
    match phrase.split_whitespace().count() {
        25 => {
            let mut parsed = parse_mnemonic_25_v1(phrase)
                .map_err(|error| CliError::runtime(format!("invalid mnemonic: {error}")))?;
            let normalized = Zeroizing::new(phrase.split_whitespace().collect::<Vec<_>>().join(" "));
            parsed.entropy.zeroize();
            Ok(normalized)
        }
        24 => {
            let height = birthday_height.ok_or_else(|| {
                CliError::usage("a 24-word mnemonic requires an explicit --birthday HEIGHT")
            })?;
            let mut parsed = parse_mnemonic_24_v1(phrase, height)
                .map_err(|error| CliError::runtime(format!("invalid mnemonic: {error}")))?;
            let result = mnemonic_from_entropy_25_v1(&parsed.entropy, parsed.birthday_week)
                .map(Zeroizing::new)
                .map_err(|error| CliError::runtime(format!("invalid mnemonic: {error}")));
            parsed.entropy.zeroize();
            result
        }
        count => Err(CliError::usage(format!(
            "mnemonic must have 24 or 25 words, got {count}"
        ))),
    }
}

fn derive_keys(
    mnemonic: &str,
    passphrase: &str,
    chain_id: &[u8; 64],
    account: u32,
    gap: u32,
) -> Result<Vec<WalletKeys>, CliError> {
    if gap == 0 || gap > 64 {
        return Err(CliError::usage("--gap must be in 1..=64"));
    }
    let master = master_key_v1(mnemonic, passphrase, ARGON2_PRODUCTION_V1)
        .map_err(|error| CliError::runtime(format!("mnemonic key derivation: {error}")))?;
    let mut keys = Vec::with_capacity(gap as usize);
    for index in 0..gap {
        keys.push(
            wallet_keys_from_master_v1(&master, *chain_id, account, index)
                .map_err(|error| CliError::runtime(format!("wallet key derivation: {error}")))?,
        );
    }
    Ok(keys)
}

fn save_sidecar(
    path: &Path,
    password: &[u8],
    sidecar: &WalletSidecar,
    force: bool,
) -> Result<(), CliError> {
    let plaintext = Zeroizing::new(serde_json::to_vec(sidecar)?);
    let envelope = seal_encrypted_snapshot_v1(password, &plaintext, ARGON2_PRODUCTION_V1)
        .map_err(|error| CliError::runtime(format!("wallet key encryption: {error}")))?;
    write_file_0600(path, &envelope, force)
}

fn load_sidecar(path: &Path, password: &[u8]) -> Result<WalletSidecar, CliError> {
    let bytes = read_file_limited(path, MAX_SECRET_FILE).map_err(|_| {
        CliError::runtime(format!(
            "cannot read wallet key file '{}' (was the wallet created by gram-cli-v1?)",
            path.display()
        ))
    })?;
    let plaintext: Zeroizing<Vec<u8>> = open_encrypted_snapshot_v1(password, &bytes).map_err(|_| {
        CliError::runtime("wallet password is wrong or the encrypted key/bundle file is corrupt")
    })?;
    let sidecar: WalletSidecar = serde_json::from_slice(&plaintext)
        .map_err(|_| CliError::runtime("wallet key file is not a valid gram-cli-v1 sidecar"))?;
    if sidecar.format != SIDECAR_FORMAT || sidecar.version != 1 {
        return Err(CliError::runtime("unsupported wallet key file format"));
    }
    Ok(sidecar)
}

struct OpenedWallet {
    wallet: PowWallet,
    sidecar: WalletSidecar,
    wallet_path: PathBuf,
    keys_path: PathBuf,
}

fn check_chain_flags(args: &Args, sidecar_chain_id: &[u8; 64]) -> Result<(), CliError> {
    if args.has_opt("chain-id")
        || args.has_opt("network")
        || args.has_opt("timestamp")
        || args.has_opt("genesis-time")
        || args.has_opt("anchor-source")
    {
        let chain = chain_from_args(args)?;
        if &chain.chain_id != sidecar_chain_id {
            return Err(CliError::runtime(
                "wallet is bound to a different chain id than the supplied --network/--timestamp/--anchor-source/--chain-id",
            ));
        }
    }
    Ok(())
}

fn open_wallet(args: &Args, password: &[u8]) -> Result<OpenedWallet, CliError> {
    let (wallet_path, keys_path) = wallet_paths(args)?;
    let sidecar = load_sidecar(&keys_path, password)?;
    let chain_id = decode_hash(&sidecar.g_chain_hex)?;
    check_chain_flags(args, &chain_id)?;
    let confirmations = args
        .opt_u64("confirmations")?
        .unwrap_or(sidecar.confirmations);
    let keys = derive_keys(
        &sidecar.mnemonic,
        &sidecar.passphrase,
        &chain_id,
        sidecar.account,
        sidecar.gap.max(1),
    )?;
    // Tighten an existing wallet file to 0600 before opening it.
    set_private_permissions(&wallet_path)?;
    let wallet = PowWallet::open_encrypted_with_confirmations(
        &wallet_path,
        password,
        chain_id,
        keys[0].clone(),
        confirmations,
    )
    .map_err(|error| CliError::runtime(format!("cannot open encrypted wallet: {error}")))?;
    Ok(OpenedWallet {
        wallet,
        sidecar,
        wallet_path,
        keys_path,
    })
}

fn wallet_address(
    network: NetworkId,
    pk: DigestV1,
    ek_kem: [u8; 1568],
) -> Result<String, CliError> {
    encode_address_v1(&AddressV1 {
        network,
        pk,
        ek: ek_kem,
    })
    .map_err(|error| CliError::runtime(format!("cannot encode address: {error}")))
}

fn print_balances(wallet: &PowWallet) {
    let balances = wallet.balances();
    println!("balance_total_atoms: {}", balances.total);
    println!("balance_spendable_atoms: {}", balances.spendable);
    println!("balance_mature_atoms: {}", balances.mature);
    println!("balance_unconfirmed_atoms: {}", balances.unconfirmed);
    println!("balance_immature_atoms: {}", balances.immature);
    println!("balance_reserved_atoms: {}", balances.reserved);
    println!("notes: {}", wallet.notes().count());
    println!("pending: {}", wallet.pending_outgoings().count());
}

// ---------------------------------------------------------------------------
// RPC sync + block fetching
// ---------------------------------------------------------------------------

fn fetch_stripped_range(
    client: &mut RpcClient,
    start: u64,
    chain_id: &[u8; 64],
) -> Result<(Vec<BlockBody>, u64), CliError> {
    let value = rpcclient::stripped_range(client, start, 64)?;
    let blocks = value
        .get("blocks")
        .and_then(Value::as_array)
        .ok_or_else(|| CliError::runtime("getstrippedblockrange response has no blocks array"))?;
    let mut out = Vec::with_capacity(blocks.len());
    for (offset, block) in blocks.iter().enumerate() {
        let body = rpcclient::block_from_stripped_json(block)?;
        if body.header.g != *chain_id {
            return Err(CliError::runtime(
                "RPC returned a block for a different chain id",
            ));
        }
        let expected_height = start + offset as u64;
        if body.header.height != expected_height {
            return Err(CliError::runtime(format!(
                "RPC returned height {} where {expected_height} was requested",
                body.header.height
            )));
        }
        out.push(body);
    }
    let next_height = value
        .get("next_height")
        .and_then(Value::as_u64)
        .unwrap_or(start + out.len() as u64);
    Ok((out, next_height))
}

/// Sync a wallet against canonical RPC data. Never touches node storage.
fn sync_wallet(
    wallet: &mut PowWallet,
    client: &mut RpcClient,
    chain_id: &[u8; 64],
) -> Result<(u64, u64), CliError> {
    let info = rpcclient::blockchain_info(client)?;
    let tip = rpcclient::field_u64(&info, "blocks")?;
    let best_hex = rpcclient::field_str(&info, "best_block_hash")?;
    let best = decode_hash(best_hex)?;
    let wallet_tip = wallet.tip_height();
    let wallet_id = wallet.tip_block_id();
    if let Some(height) = wallet_tip {
        if height > tip {
            return Err(CliError::runtime(format!(
                "node tip {tip} is behind wallet tip {height}; refusing an implicit rollback"
            )));
        }
    }
    if wallet_tip == Some(tip) && wallet_id == Some(best) {
        return Ok((0, 0));
    }
    let mut full_rescan = wallet_tip == Some(tip) && wallet_id != Some(best);
    let mut scanned = 0u64;
    let mut reorgs = 0u64;
    for attempt in 0..2 {
        let mut start = if full_rescan {
            0
        } else {
            wallet_tip.map_or(0, |height| height + 1)
        };
        while start <= tip {
            let (blocks, next) = fetch_stripped_range(client, start, chain_id)?;
            if blocks.is_empty() {
                return Err(CliError::runtime(format!(
                    "node returned no block data at height {start}; is the node pruned or syncing?"
                )));
            }
            let mut previous_id: Option<[u8; 64]> = None;
            for (offset, body) in blocks.iter().enumerate() {
                if offset == 0 && start > 0 {
                    // Parent link is checked against the already scanned
                    // height-1 record by the wallet itself.
                }
                if let Some(parent) = previous_id {
                    if body.header.parent_block_id != parent {
                        return Err(CliError::runtime(
                            "RPC block range is not a parent-linked canonical chain",
                        ));
                    }
                }
                let outcome = wallet
                    .scan_block(body, &RealSpendProverV1)
                    .map_err(|error| CliError::runtime(format!("wallet scan: {error}")))?;
                if outcome.reorg.is_some() {
                    reorgs += 1;
                }
                previous_id = Some(body.header.block_id());
                scanned += 1;
            }
            let advanced = next > start;
            start = if advanced {
                next
            } else {
                start + blocks.len() as u64
            };
            if scanned > 10_000_000 {
                return Err(CliError::runtime("sync exceeded the safety block limit"));
            }
        }
        if wallet.tip_height() == Some(tip) && wallet.tip_block_id() == Some(best) {
            return Ok((scanned, reorgs));
        }
        if attempt == 0 {
            full_rescan = true;
        }
    }
    Err(CliError::runtime(format!(
        "wallet tip does not match the node after sync (wallet {:?}, node {tip})",
        wallet.tip_height()
    )))
}

/// Fetch every canonical block body from RPC (proof-stripped) for restore.
fn fetch_all_blocks(
    client: &mut RpcClient,
    chain_id: &[u8; 64],
    tip: u64,
) -> Result<Vec<BlockBody>, CliError> {
    let mut blocks: Vec<BlockBody> = Vec::with_capacity((tip + 1) as usize);
    let mut start = 0u64;
    while start <= tip {
        let (range, next) = fetch_stripped_range(client, start, chain_id)?;
        if range.is_empty() {
            return Err(CliError::runtime(format!(
                "node returned no block data at height {start}; cannot restore from a pruned feed"
            )));
        }
        for (offset, body) in range.iter().enumerate() {
            let height = start + offset as u64;
            if body.header.height != height {
                return Err(CliError::runtime("RPC returned a non-contiguous chain"));
            }
            if height == 0 {
                if body.coinbase.is_some() || !body.transactions.is_empty() {
                    return Err(CliError::runtime("genesis block from RPC contains outputs"));
                }
            } else if let Some(previous) = blocks.last() {
                if body.header.parent_block_id != previous.header.block_id() {
                    return Err(CliError::runtime("RPC chain is not parent-linked"));
                }
            }
            blocks.push(body.clone());
        }
        let advanced = next > start;
        start = if advanced {
            next
        } else {
            start + range.len() as u64
        };
    }
    if blocks.len() as u64 != tip + 1 {
        return Err(CliError::runtime(format!(
            "RPC returned {} blocks for tip {tip}",
            blocks.len()
        )));
    }
    Ok(blocks)
}

// ---------------------------------------------------------------------------
// Note selection helpers
// ---------------------------------------------------------------------------

struct SelectedInputs {
    notes: Vec<DigestV1>,
    change: u64,
}

fn select_inputs(
    mut candidates: Vec<(DigestV1, u64)>,
    needed: u64,
) -> Result<SelectedInputs, CliError> {
    if needed == 0 {
        return Err(CliError::runtime("amount+fee must be positive"));
    }
    let want = needed
        .checked_add(1)
        .ok_or_else(|| CliError::runtime("amount+fee overflow"))?;
    candidates.sort_by(|left, right| left.1.cmp(&right.1).then(left.0.cmp(&right.0)));
    if let Some((commitment, value)) = candidates.iter().find(|(_, value)| *value >= want) {
        return Ok(SelectedInputs {
            notes: vec![*commitment],
            change: value - needed,
        });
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
        return Err(CliError::runtime(
            "no spendable single note or pair covers amount+fee with positive change",
        ));
    };
    Ok(SelectedInputs {
        notes: vec![candidates[left].0, candidates[right].0],
        change: sum - needed,
    })
}

fn fresh_words4() -> Result<[u32; 4], CliError> {
    let bytes = random_array::<16>()?;
    Ok(canonical_words_v1(&bytes))
}

fn build_unsigned_bundle(
    g_pool1: &DigestV1,
    anchor_root: &DigestV1,
    anchor_height: u64,
    fee: u64,
    inputs: Vec<BundleInputV1>,
    recipient: &AddressV1,
    amount: u64,
    memo: &str,
    change_subaddr: u32,
    change_value: u64,
) -> Result<UnsignedSpendBundleV1, CliError> {
    if inputs.is_empty() || inputs.len() > 2 {
        return Err(CliError::runtime("unsigned bundle needs one or two inputs"));
    }
    if memo.len() > 88 {
        return Err(CliError::usage(
            "--memo exceeds 88 UTF-8 bytes (cold-sign bundle recipient memo limit)",
        ));
    }
    Ok(UnsignedSpendBundleV1 {
        g_pool1: *g_pool1,
        anchor_root: *anchor_root,
        height: anchor_height,
        fee,
        inputs,
        recipient: BundleRecipientV1 {
            pk: recipient.pk,
            ek_kem: recipient.ek,
            value: amount,
            rho: fresh_words4()?,
            rcm: fresh_words4()?,
            memo: memo.to_string(),
        },
        change: BundleChangeV1 {
            is_self: true,
            subaddr: change_subaddr,
            value: change_value,
            rho: fresh_words4()?,
            rcm: fresh_words4()?,
        },
        exit_openings: None,
    })
}

fn note_leaf_bits(index: u64) -> [bool; 32] {
    std::array::from_fn(|level| ((index >> level) & 1) == 1)
}

fn bundle_input_from_witness(
    witness: &gram_wallet::TxWitnessInputV1,
    subaddr: u32,
    value: u64,
) -> Result<BundleInputV1, CliError> {
    let leaf_index = witness
        .leaf_index
        .ok_or_else(|| CliError::runtime("wallet witness has no leaf index"))?;
    Ok(BundleInputV1 {
        is_dummy: false,
        subaddr,
        value,
        rho: witness.rho,
        rcm: witness.rcm,
        pos_bits: note_leaf_bits(leaf_index),
        siblings: witness.path,
    })
}

// ---------------------------------------------------------------------------
// Watch-only descriptor and local commitment tree
// ---------------------------------------------------------------------------

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchAddressJson {
    idx: u32,
    pk_hex: String,
    ek_hex: String,
    dk_hex: String,
}

impl std::fmt::Debug for WatchAddressJson {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchAddressJson")
            .field("idx", &self.idx)
            .field("pk_hex", &self.pk_hex)
            .field("ek_hex", &self.ek_hex)
            .field("dk_hex", &"<redacted>")
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchDescriptor {
    format: String,
    version: u32,
    g_chain_hex: String,
    g_pool1_hex: String,
    ovk_hex: String,
    birthday_week: u16,
    birthday_height: u64,
    account: u32,
    gap: u32,
    addresses: Vec<WatchAddressJson>,
}

/// Manual redacted Debug: the outgoing-view key and every ML-KEM
/// decapsulation key are secret viewing material and must never be formatted.
impl std::fmt::Debug for WatchDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchDescriptor")
            .field("format", &self.format)
            .field("version", &self.version)
            .field("g_chain_hex", &self.g_chain_hex)
            .field("g_pool1_hex", &self.g_pool1_hex)
            .field("ovk_hex", &"<redacted>")
            .field("birthday_week", &self.birthday_week)
            .field("birthday_height", &self.birthday_height)
            .field("account", &self.account)
            .field("gap", &self.gap)
            .field("addresses", &self.addresses)
            .finish()
    }
}

impl Drop for WatchDescriptor {
    fn drop(&mut self) {
        self.ovk_hex.zeroize();
        for address in &mut self.addresses {
            address.dk_hex.zeroize();
        }
    }
}

fn descriptor_from_view(chain_id: &[u8; 64], view: &FullViewKeyV1) -> Result<WatchDescriptor, CliError> {
    let g_pool1 = gram_pow::encode_digest_v1(&view.g_pool1)
        .map_err(|error| CliError::runtime(format!("g_pool1: {error}")))?;
    let mut addresses = Vec::with_capacity(view.addresses.len());
    for address in &view.addresses {
        addresses.push(WatchAddressJson {
            idx: address.idx,
            pk_hex: hex::encode(gram_pow::encode_digest_v1(&address.pk).map_err(|error| {
                CliError::runtime(format!("address pk: {error}"))
            })?),
            ek_hex: hex::encode(address.ek),
            dk_hex: hex::encode(address.dk),
        });
    }
    Ok(WatchDescriptor {
        format: WATCH_FORMAT.into(),
        version: 1,
        g_chain_hex: hex::encode(chain_id),
        g_pool1_hex: hex::encode(g_pool1),
        ovk_hex: hex::encode(view.ovk),
        birthday_week: view.birthday_week,
        birthday_height: (view.birthday_week as u64) * gram_wallet::mnemonic::BIRTHDAY_WEEK_BLOCKS,
        account: view.account,
        gap: view.gap,
        addresses,
    })
}

fn fixed_hex<const N: usize>(name: &str, text: &str) -> Result<[u8; N], CliError> {
    let bytes = hex::decode(text)
        .map_err(|_| CliError::runtime(format!("watch descriptor {name} is not hex")))?;
    if bytes.len() != N {
        return Err(CliError::runtime(format!(
            "watch descriptor {name} must be {N} bytes"
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn view_from_descriptor(descriptor: &WatchDescriptor) -> Result<FullViewKeyV1, CliError> {
    if descriptor.format != WATCH_FORMAT || descriptor.version != 1 {
        return Err(CliError::runtime("unsupported watch descriptor format"));
    }
    let g_pool1 = decode_digest_hex(&descriptor.g_pool1_hex)?;
    let mut addresses = Vec::with_capacity(descriptor.addresses.len());
    for address in &descriptor.addresses {
        let pk_bytes = fixed_hex::<48>("pk_hex", &address.pk_hex)?;
        let pk = gram_pow::decode_digest_v1(&pk_bytes)
            .map_err(|error| CliError::runtime(format!("watch descriptor pk: {error}")))?;
        addresses.push(gram_wallet::mnemonic::ViewAddressV1 {
            idx: address.idx,
            pk,
            ek: fixed_hex::<1568>("ek_hex", &address.ek_hex)?,
            dk: fixed_hex::<3168>("dk_hex", &address.dk_hex)?,
        });
    }
    Ok(FullViewKeyV1 {
        g_pool1,
        ovk: fixed_hex::<32>("ovk_hex", &descriptor.ovk_hex)?,
        birthday_week: descriptor.birthday_week,
        account: descriptor.account,
        gap: descriptor.gap,
        addresses,
    })
}

fn save_watch_descriptor(
    path: &Path,
    password: &[u8],
    descriptor: &WatchDescriptor,
    force: bool,
) -> Result<(), CliError> {
    let plaintext = Zeroizing::new(serde_json::to_vec(descriptor)?);
    let envelope = seal_encrypted_snapshot_v1(password, &plaintext, ARGON2_PRODUCTION_V1)
        .map_err(|error| CliError::runtime(format!("watch descriptor encryption: {error}")))?;
    write_file_0600(path, &envelope, force)
}

fn load_watch_descriptor(path: &Path, password: &[u8]) -> Result<WatchDescriptor, CliError> {
    let bytes = read_file_limited(path, MAX_SECRET_FILE)?;
    let plaintext: Zeroizing<Vec<u8>> = open_encrypted_snapshot_v1(password, &bytes)
        .map_err(|_| CliError::runtime("watch password is wrong or the descriptor is corrupt"))?;
    let descriptor: WatchDescriptor = serde_json::from_slice(&plaintext)
        .map_err(|_| CliError::runtime("watch descriptor is not valid JSON"))?;
    if descriptor.format != WATCH_FORMAT {
        return Err(CliError::runtime("unsupported watch descriptor format"));
    }
    Ok(descriptor)
}

/// Minimal copy of the frozen wallet's depth-32 Poseidon commitment tree so
/// watch-only preparation can compute leaf indices and Merkle paths.
struct SimpleTree {
    g_field: [Val; 12],
    zeros: [DigestV1; 33],
    nodes: [BTreeMap<u64, DigestV1>; 33],
    filled: u64,
    root: DigestV1,
}

fn wallet_error(error: impl std::fmt::Display) -> CliError {
    CliError::runtime(format!("commitment tree: {error}"))
}

impl SimpleTree {
    fn new(g_pool1: &DigestV1) -> Result<Self, CliError> {
        let zeros = commitment_empty_roots(g_pool1);
        Ok(Self {
            g_field: digest_to_field_v1(g_pool1).map_err(wallet_error)?,
            zeros,
            nodes: std::array::from_fn(|_| BTreeMap::new()),
            filled: 0,
            root: zeros[32],
        })
    }

    fn append(&mut self, commitment: &DigestV1) -> Result<u64, CliError> {
        if self.filled >= (1u64 << 32) {
            return Err(CliError::runtime("commitment tree is full"));
        }
        let index = self.filled;
        let mut current = field_to_digest_v1(&hash_leaf_v1(
            &self.g_field,
            &digest_to_field_v1(commitment).map_err(wallet_error)?,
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
                &digest_to_field_v1(&left).map_err(wallet_error)?,
                &digest_to_field_v1(&right).map_err(wallet_error)?,
            ));
            self.nodes[level + 1].insert(index >> (level + 1), current);
        }
        self.filled += 1;
        self.root = current;
        Ok(index)
    }

    fn path(&self, index: u64) -> Result<[DigestV1; 32], CliError> {
        if index >= self.filled {
            return Err(CliError::runtime("commitment path index is out of range"));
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

struct WatchScan {
    watch: gram_wallet::cold::WatchOnlyWallet,
    tree: SimpleTree,
    positions: BTreeMap<DigestV1, u64>,
    tip: u64,
}

fn scan_watch_chain(
    view: FullViewKeyV1,
    client: &mut RpcClient,
    chain_id: &[u8; 64],
) -> Result<WatchScan, CliError> {
    let info = rpcclient::blockchain_info(client)?;
    let tip = rpcclient::field_u64(&info, "blocks")?;
    let g_pool1 = view.g_pool1;
    let mut watch = gram_wallet::cold::WatchOnlyWallet::from_full_view_key(view);
    let mut tree = SimpleTree::new(&g_pool1)?;
    let mut positions: BTreeMap<DigestV1, u64> = BTreeMap::new();
    let mut coinbase_commitments: BTreeMap<u64, Vec<DigestV1>> = BTreeMap::new();
    let mut start = 0u64;
    while start <= tip {
        let (blocks, next) = fetch_stripped_range(client, start, chain_id)?;
        if blocks.is_empty() {
            return Err(CliError::runtime(format!(
                "node returned no block data at height {start}"
            )));
        }
        for (offset, body) in blocks.iter().enumerate() {
            let height = start + offset as u64;
            // 1) Activate coinbase outputs created 100 blocks earlier.
            if height > gram_pow::MATURITY_BLOCKS {
                if let Some(activated) = coinbase_commitments.remove(&(height - gram_pow::MATURITY_BLOCKS)) {
                    for commitment in activated {
                        let index = tree.append(&commitment)?;
                        positions.insert(commitment, index);
                    }
                }
            }
            // 2) Remember this block's coinbase commitments (not yet active).
            if let Some(coinbase) = &body.coinbase {
                let mut commitments = Vec::with_capacity(coinbase.outputs.len());
                for output in &coinbase.outputs {
                    let commitment = note_commitment_v1(
                        &g_pool1,
                        output.value,
                        &output.pk,
                        &output.rho,
                        &output.rcm,
                    )
                    .map_err(|error| CliError::runtime(format!("coinbase commitment: {error}")))?;
                    commitments.push(commitment);
                }
                coinbase_commitments.insert(height, commitments);
            }
            // 3) Normal transaction outputs become active at this height,
            //    in transaction/output order. TurnstileExit outputs are public
            //    exit claims, not spendable notes.
            for entry in &body.transactions {
                if entry
                    .kind()
                    .map_err(|error| CliError::runtime(format!("transaction kind: {error}")))?
                    != TxKind::Normal
                {
                    continue;
                }
                for output in 0..2usize {
                    let commitment = field_to_digest_v1(&entry.statement.cm_out[output]);
                    let index = tree.append(&commitment)?;
                    positions.insert(commitment, index);
                }
            }
            let mut telemetry = gram_wallet::ScanTelemetry::default();
            watch
                .scan_block(body, &mut telemetry)
                .map_err(|error| CliError::runtime(format!("watch-only scan: {error}")))?;
        }
        let advanced = next > start;
        start = if advanced {
            next
        } else {
            start + blocks.len() as u64
        };
    }
    Ok(WatchScan {
        watch,
        tree,
        positions,
        tip,
    })
}

fn watch_note_values(scan: &WatchScan, commitments: &[DigestV1]) -> Result<Vec<BundleInputV1>, CliError> {
    let mut inputs = Vec::with_capacity(commitments.len());
    for commitment in commitments {
        let note = scan
            .watch
            .notes
            .iter()
            .find(|note| note.commitment == *commitment)
            .ok_or_else(|| CliError::runtime("selected watch-only note is missing"))?;
        let index = *scan
            .positions
            .get(commitment)
            .ok_or_else(|| CliError::runtime("watch-only note is not yet active"))?;
        inputs.push(BundleInputV1 {
            is_dummy: false,
            subaddr: note.idx,
            value: note.value,
            rho: note.rho,
            rcm: note.rcm,
            pos_bits: note_leaf_bits(index),
            siblings: scan.tree.path(index)?,
        });
    }
    Ok(inputs)
}

// ---------------------------------------------------------------------------
// wallet init / restore / address / sync / balance
// ---------------------------------------------------------------------------

fn wallet_init(args: &Args) -> Result<i32, CliError> {
    args.ensure_known(&[
        "wallet",
        "keys-file",
        "network",
        "chain-id",
        "anchor-source",
        "timestamp",
        "genesis-time",
        "account",
        "gap",
        "confirmations",
        "week",
        "address-network",
        "password-source",
        "password-file",
        "password-env",
        "password-stdin",
        "passphrase-source",
        "passphrase-file",
        "passphrase-env",
        "passphrase-stdin",
    ])?;
    args.ensure_no_positionals()?;
    let chain = chain_from_args(args)?;
    let (wallet_path, keys_path) = wallet_paths(args)?;
    if crate::secret::path_exists(&wallet_path) {
        return Err(CliError::runtime(format!(
            "wallet '{}' already exists; refusing to overwrite",
            wallet_path.display()
        )));
    }
    if crate::secret::path_exists(&keys_path) {
        return Err(CliError::runtime(format!(
            "wallet key file '{}' already exists; refusing to overwrite",
            keys_path.display()
        )));
    }
    let password = read_wallet_password(args)?;
    let passphrase = read_optional_passphrase(args)?;
    let account = args.opt_u32("account")?.unwrap_or(0);
    let gap = args.opt_u32("gap")?.unwrap_or(1);
    if gap == 0 || gap > 64 {
        return Err(CliError::usage("--gap must be in 1..=64"));
    }
    let confirmations = args
        .opt_u64("confirmations")?
        .unwrap_or(DEFAULT_NORMAL_CONFIRMATIONS);
    let week = args
        .opt("week")
        .map(|text| text.parse::<u16>().map_err(|_| CliError::usage("--week must be 0..=2047")))
        .transpose()?
        .unwrap_or(0);
    if week > 2047 {
        return Err(CliError::usage("--week must be 0..=2047"));
    }
    let address_network = args.opt("address-network").unwrap_or("mainnet").to_string();
    network_id_from_name(&address_network)?;
    let entropy = Zeroizing::new(random_array::<32>()?);
    let mnemonic = Zeroizing::new(
        mnemonic_from_entropy_25_v1(&entropy, week)
            .map_err(|error| CliError::runtime(format!("mnemonic generation: {error}")))?,
    );
    let keys = derive_keys(mnemonic.as_str(), passphrase.as_str(), &chain.chain_id, account, gap)?;
    // Create the redb wallet file with mode 0600 atomically (O_CREAT|O_EXCL +
    // OpenOptionsExt::mode) before the frozen wallet opens and writes it.
    crate::secret::create_private_file(&wallet_path)?;
    let _wallet = match PowWallet::open_encrypted_with_subaddress_keys(
        &wallet_path,
        &password,
        chain.chain_id,
        keys.clone(),
        confirmations,
    ) {
        Ok(wallet) => wallet,
        Err(error) => {
            let _ = std::fs::remove_file(&wallet_path);
            return Err(CliError::runtime(format!(
                "cannot create encrypted wallet: {error}"
            )));
        }
    };
    set_private_permissions(&wallet_path)?;
    let g_pool1 = gram_pow::encode_digest_v1(&chain.g_pool1)
        .map_err(|error| CliError::runtime(format!("g_pool1: {error}")))?;
    let sidecar = WalletSidecar {
        format: SIDECAR_FORMAT.into(),
        version: 1,
        g_chain_hex: hex::encode(chain.chain_id),
        g_pool1_hex: hex::encode(g_pool1),
        mnemonic: mnemonic.to_string(),
        passphrase: passphrase.to_string(),
        account,
        gap,
        confirmations,
        address_network: address_network.clone(),
    };
    save_sidecar(&keys_path, &password, &sidecar, false)?;
    set_private_permissions(&wallet_path)?;
    set_private_permissions(&keys_path)?;
    let network = network_id_from_name(&address_network)?;
    let address = wallet_address(
        network,
        keys[0].pk,
        keys[0].kem.encapsulation_key,
    )?;
    eprintln!(
        "WARNING: write down the mnemonic shown below. It is displayed exactly once and is the only backup of your spending keys; anyone who reads it can spend your funds."
    );
    println!("{}", mnemonic.as_str());
    println!("address: {address}");
    println!("wallet: {}", wallet_path.display());
    println!("keys_file: {}", keys_path.display());
    println!("chain_id: {}", chain.chain_id_hex());
    println!("account: {account}");
    println!("gap: {gap}");
    println!("confirmations: {confirmations}");
    Ok(0)
}

fn wallet_restore(args: &Args) -> Result<i32, CliError> {
    args.ensure_known(&[
        "wallet",
        "keys-file",
        "network",
        "chain-id",
        "anchor-source",
        "timestamp",
        "genesis-time",
        "account",
        "gap",
        "confirmations",
        "birthday",
        "address-network",
        "password-source",
        "password-file",
        "password-env",
        "password-stdin",
        "mnemonic-source",
        "mnemonic-file",
        "mnemonic-env",
        "mnemonic-stdin",
        "passphrase-source",
        "passphrase-file",
        "passphrase-env",
        "passphrase-stdin",
        "rpc",
        "rpc-url",
        "token-source",
        "token-file",
        "token-env",
        "token-stdin",
    ])?;
    args.ensure_no_positionals()?;
    let chain = chain_from_args(args)?;
    let (wallet_path, keys_path) = wallet_paths(args)?;
    if crate::secret::path_exists(&wallet_path) || crate::secret::path_exists(&keys_path) {
        return Err(CliError::runtime(
            "wallet or key file already exists; restore requires fresh paths",
        ));
    }
    let password = read_wallet_password(args)?;
    let passphrase = read_optional_passphrase(args)?;
    let original = read_mnemonic(args)?;
    let birthday = args.opt_u64("birthday")?;
    let mnemonic = canonical_25_word(original.as_str(), birthday)?;
    let account = args.opt_u32("account")?.unwrap_or(0);
    let gap = args.opt_u32("gap")?.unwrap_or(1);
    if gap == 0 || gap > 64 {
        return Err(CliError::usage("--gap must be in 1..=64"));
    }
    let confirmations = args
        .opt_u64("confirmations")?
        .unwrap_or(DEFAULT_NORMAL_CONFIRMATIONS);
    let address_network = args.opt("address-network").unwrap_or("mainnet").to_string();
    network_id_from_name(&address_network)?;
    let (mut client, _addr) = rpcclient::connect_from_args(args)?;
    let info = rpcclient::blockchain_info(&mut client)?;
    let tip = rpcclient::field_u64(&info, "blocks")?;
    let blocks = fetch_all_blocks(&mut client, &chain.chain_id, tip)?;
    // Pre-create the redb file atomically at 0600 before the frozen restore
    // opens and persists into it.
    crate::secret::create_private_file(&wallet_path)?;
    let wallet = match PowWallet::restore_from_mnemonic_blocks_encrypted(
        &wallet_path,
        &password,
        chain.chain_id,
        &blocks,
        mnemonic.as_str(),
        passphrase.as_str(),
        account,
        gap,
        None,
        confirmations,
    ) {
        Ok(wallet) => wallet,
        Err(error) => {
            let _ = std::fs::remove_file(&wallet_path);
            return Err(CliError::runtime(format!("wallet restore failed: {error}")));
        }
    };
    set_private_permissions(&wallet_path)?;
    let g_pool1 = gram_pow::encode_digest_v1(&chain.g_pool1)
        .map_err(|error| CliError::runtime(format!("g_pool1: {error}")))?;
    let sidecar = WalletSidecar {
        format: SIDECAR_FORMAT.into(),
        version: 1,
        g_chain_hex: hex::encode(chain.chain_id),
        g_pool1_hex: hex::encode(g_pool1),
        mnemonic: mnemonic.to_string(),
        passphrase: passphrase.to_string(),
        account,
        gap,
        confirmations,
        address_network: address_network.clone(),
    };
    save_sidecar(&keys_path, &password, &sidecar, false)?;
    set_private_permissions(&keys_path)?;
    let network = network_id_from_name(&address_network)?;
    let address = wallet_address(
        network,
        wallet.keys().pk,
        wallet.keys().kem.encapsulation_key,
    )?;
    println!("address: {address}");
    println!("wallet: {}", wallet_path.display());
    println!("keys_file: {}", keys_path.display());
    println!("chain_id: {}", chain.chain_id_hex());
    println!("restored_tip: {}", wallet.tip_height().unwrap_or(0));
    println!("restored_blocks: {}", blocks.len());
    print_balances(&wallet);
    Ok(0)
}

fn wallet_address_cmd(args: &Args) -> Result<i32, CliError> {
    args.ensure_known(&[
        "wallet",
        "keys-file",
        "password-source",
        "password-file",
        "password-env",
        "password-stdin",
        "index",
        "confirmations",
    ])?;
    args.ensure_no_positionals()?;
    let password = read_wallet_password(args)?;
    let opened = open_wallet(args, &password)?;
    let index = args.opt_u32("index")?.unwrap_or(0);
    let key = opened.wallet.subaddress_key(index).ok_or_else(|| {
        CliError::runtime(format!(
            "subaddress {index} is outside the wallet gap {}",
            opened.wallet.subaddress_keys_len()
        ))
    })?;
    let network = network_id_from_name(&opened.sidecar.address_network)?;
    let address = wallet_address(network, key.pk, key.kem.encapsulation_key)?;
    println!("address: {address}");
    println!("index: {index}");
    println!("pk_hex: {}", hex::encode(gram_pow::encode_digest_v1(&key.pk).map_err(|error| {
        CliError::runtime(format!("pk: {error}"))
    })?));
    Ok(0)
}

fn wallet_balance_cmd(args: &Args) -> Result<i32, CliError> {
    args.ensure_known(&[
        "wallet",
        "keys-file",
        "password-source",
        "password-file",
        "password-env",
        "password-stdin",
        "confirmations",
    ])?;
    args.ensure_no_positionals()?;
    let password = read_wallet_password(args)?;
    let opened = open_wallet(args, &password)?;
    println!("wallet: {}", opened.wallet_path.display());
    println!("keys_file: {}", opened.keys_path.display());
    println!("chain_id: {}", hex::encode(opened.wallet.chain_id()));
    println!("tip: {:?}", opened.wallet.tip_height());
    print_balances(&opened.wallet);
    Ok(0)
}

fn wallet_sync_cmd(args: &Args) -> Result<i32, CliError> {
    args.ensure_known(&[
        "wallet",
        "keys-file",
        "password-source",
        "password-file",
        "password-env",
        "password-stdin",
        "confirmations",
        "rpc",
        "rpc-url",
        "token-source",
        "token-file",
        "token-env",
        "token-stdin",
        "network",
        "chain-id",
        "anchor-source",
        "timestamp",
        "genesis-time",
    ])?;
    args.ensure_no_positionals()?;
    let password = read_wallet_password(args)?;
    let mut opened = open_wallet(args, &password)?;
    let chain_id = opened.wallet.chain_id();
    let (mut client, addr) = rpcclient::connect_from_args(args)?;
    let (scanned, reorgs) = sync_wallet(&mut opened.wallet, &mut client, &chain_id)?;
    println!("rpc: http://{addr}");
    println!("chain_id: {}", hex::encode(chain_id));
    println!("scanned_blocks: {scanned}");
    println!("reorgs: {reorgs}");
    println!("tip: {:?}", opened.wallet.tip_height());
    print_balances(&opened.wallet);
    Ok(0)
}

// ---------------------------------------------------------------------------
// send / consolidate
// ---------------------------------------------------------------------------

fn parse_fee(args: &Args) -> Result<u64, CliError> {
    if let Some(fee) = args.opt("fee") {
        let fee = fee
            .parse::<u64>()
            .map_err(|_| CliError::usage("--fee must be an unsigned atom amount"))?;
        if fee == 0 {
            return Err(CliError::usage("--fee must be at least 1 atom"));
        }
        return Ok(fee);
    }
    let tier = match args.opt("tier").unwrap_or("standard") {
        "standard" => FeeTier::Standard,
        "priority" => FeeTier::Priority,
        "urgent" => FeeTier::Urgent,
        other => {
            return Err(CliError::usage(format!(
                "--tier must be standard, priority or urgent (got {other})"
            )))
        }
    };
    Ok(tier.fee())
}

fn parse_tier(args: &Args) -> Result<FeeTier, CliError> {
    match args.opt("tier").unwrap_or("standard") {
        "standard" => Ok(FeeTier::Standard),
        "priority" => Ok(FeeTier::Priority),
        "urgent" => Ok(FeeTier::Urgent),
        other => Err(CliError::usage(format!(
            "--tier must be standard, priority or urgent (got {other})"
        ))),
    }
}

fn report_broadcast(result: &Result<Value, CliError>, txid: &str, pending_note: &str) {
    match result {
        Ok(value) => {
            println!("txid: {txid}");
            println!("broadcast: {}", serde_json::to_string(value).unwrap_or_default());
        }
        Err(error) => {
            println!("txid: {txid}");
            eprintln!("broadcast failed: {error}");
            if !pending_note.is_empty() {
                eprintln!("{pending_note}");
            }
        }
    }
}

fn wallet_send_cmd(args: &Args) -> Result<i32, CliError> {
    args.ensure_known(&[
        "wallet",
        "keys-file",
        "password-source",
        "password-file",
        "password-env",
        "password-stdin",
        "confirmations",
        "rpc",
        "rpc-url",
        "token-source",
        "token-file",
        "token-env",
        "token-stdin",
        "to",
        "amount",
        "fee",
        "tier",
        "memo",
        "change-subaddr",
        "network",
        "chain-id",
        "anchor-source",
        "timestamp",
        "genesis-time",
    ])?;
    args.ensure_no_positionals()?;
    let password = read_wallet_password(args)?;
    let mut opened = open_wallet(args, &password)?;
    let to = args.req("to")?;
    let recipient = decode_address_v1(to)
        .map_err(|error| CliError::usage(format!("invalid recipient address: {error}")))?;
    // Network binding is a local wallet property: reject cross-network
    // recipients before touching RPC or selecting notes.
    let wallet_network = network_id_from_name(&opened.sidecar.address_network)?;
    if recipient.network != wallet_network {
        return Err(CliError::runtime(format!(
            "recipient address network ({:?}) does not match wallet address network ({:?}); cross-network sends are refused",
            recipient.network, wallet_network
        )));
    }
    let amount = args.req_u64("amount")?;
    if amount == 0 {
        return Err(CliError::usage("--amount must be at least 1 atom"));
    }
    let fee = parse_fee(args)?;
    let needed = amount
        .checked_add(fee)
        .ok_or_else(|| CliError::usage("amount+fee overflow"))?;
    let memo = args.opt("memo").unwrap_or("");
    if memo.len() > 88 {
        return Err(CliError::usage(
            "--memo exceeds 88 UTF-8 bytes (cold-sign bundle recipient memo limit)",
        ));
    }
    let change_subaddr = args.opt_u32("change-subaddr")?.unwrap_or(0);
    let chain_id = opened.wallet.chain_id();
    let (mut client, _addr) = rpcclient::connect_from_args(args)?;
    let (_, _) = sync_wallet(&mut opened.wallet, &mut client, &chain_id)?;
    let mut candidates: Vec<(DigestV1, u64)> = opened
        .wallet
        .spendable_notes()
        .into_iter()
        .filter_map(|commitment| {
            opened
                .wallet
                .note(&commitment)
                .map(|note| (commitment, note.value))
        })
        .collect();
    // Deterministic order for selection.
    candidates.sort_by(|left, right| left.1.cmp(&right.1).then(left.0.cmp(&right.0)));
    let selected = select_inputs(candidates, needed)?;
    let recipient_bundle = AddressBundle {
        pk: recipient.pk,
        ek_kem: recipient.ek,
    };

    if memo.is_empty() {
        let self_bundle = opened.wallet.keys().bundle();
        let inputs: [SpendInputV1; 2] = if selected.notes.len() == 1 {
            [SpendInputV1::Note(selected.notes[0]), SpendInputV1::Dummy]
        } else {
            [
                SpendInputV1::Note(selected.notes[0]),
                SpendInputV1::Note(selected.notes[1]),
            ]
        };
        let outputs = [
            NormalOutputV1 {
                recipient: recipient_bundle,
                value: amount,
            },
            NormalOutputV1 {
                recipient: self_bundle,
                value: selected.change,
            },
        ];
        let pending = opened
            .wallet
            .create_normal_spend(&RealSpendProverV1, inputs, outputs, fee)
            .map_err(|error| CliError::runtime(format!("cannot create spend: {error}")))?;
        let txid = hex::encode(pending.txid);
        let raw = rpcclient::encode_raw_tx(&pending.tx)?;
        let result = rpcclient::broadcast_raw(&mut client, &raw);
        let note = format!(
            "transaction {txid} remains reserved in the wallet as pending; re-run wallet sync to reconcile"
        );
        report_broadcast(&result, &txid, &note);
        result?;
        println!("amount_atoms: {amount}");
        println!("fee_atoms: {fee}");
        println!("change_atoms: {}", selected.change);
        return Ok(0);
    }

    // Memo path: the frozen full-wallet create_normal_spend API has no memo
    // parameter, so use the frozen cold-bundle builder + verifier/signer with
    // the wallet's exact spendable witnesses and this wallet's mnemonic.
    eprintln!(
        "note: memo sends use the cold-bundle builder; pending tracking is unavailable until the transaction confirms"
    );
    let mut inputs = Vec::with_capacity(selected.notes.len());
    for commitment in &selected.notes {
        let note = opened
            .wallet
            .note(commitment)
            .ok_or_else(|| CliError::runtime("selected note disappeared"))?;
        let witness = opened
            .wallet
            .spendable_witness(commitment)
            .map_err(|error| CliError::runtime(format!("cannot build witness: {error}")))?;
        inputs.push(bundle_input_from_witness(&witness, note.subaddr_idx, note.value)?);
    }
    let anchor_root = opened.wallet.commitment_root();
    let anchor_height = opened
        .wallet
        .tip_height()
        .ok_or_else(|| CliError::runtime("wallet has no scanned tip"))?;
    let bundle = build_unsigned_bundle(
        &opened.wallet.g_pool1(),
        &anchor_root,
        anchor_height,
        fee,
        inputs,
        &recipient,
        amount,
        memo,
        change_subaddr,
        selected.change,
    )?;
    let signer = ColdSignerV1::from_mnemonic_25_v1(
        &opened.sidecar.mnemonic,
        &opened.sidecar.passphrase,
        chain_id,
        opened.sidecar.account,
    )
    .map_err(|error| CliError::runtime(format!("cannot create signer: {error}")))?;
    let signed = signer
        .sign(&bundle, &RealSpendProverV1)
        .map_err(|error| CliError::runtime(format!("memo signing failed: {error}")))?;
    let txid = hex::encode(
        signed
            .txid()
            .map_err(|error| CliError::runtime(format!("txid: {error}")))?,
    );
    let raw = rpcclient::encode_raw_tx(&signed.transaction)?;
    let result = rpcclient::broadcast_raw(&mut client, &raw);
    report_broadcast(&result, &txid, "");
    result?;
    println!("amount_atoms: {amount}");
    println!("fee_atoms: {fee}");
    println!("change_atoms: {}", selected.change);
    println!("memo_bytes: {}", memo.len());
    Ok(0)
}

fn wallet_consolidate_cmd(args: &Args) -> Result<i32, CliError> {
    args.ensure_known(&[
        "wallet",
        "keys-file",
        "password-source",
        "password-file",
        "password-env",
        "password-stdin",
        "confirmations",
        "rpc",
        "rpc-url",
        "token-source",
        "token-file",
        "token-env",
        "token-stdin",
        "tier",
        "network",
        "chain-id",
        "anchor-source",
        "timestamp",
        "genesis-time",
    ])?;
    args.ensure_no_positionals()?;
    let password = read_wallet_password(args)?;
    let mut opened = open_wallet(args, &password)?;
    let chain_id = opened.wallet.chain_id();
    let (mut client, _addr) = rpcclient::connect_from_args(args)?;
    let (_, _) = sync_wallet(&mut opened.wallet, &mut client, &chain_id)?;
    let tier = parse_tier(args)?;
    let pending = opened
        .wallet
        .build_consolidation_tx(&RealSpendProverV1, tier)
        .map_err(|error| CliError::runtime(format!("cannot build consolidation: {error}")))?;
    let Some(pending) = pending else {
        println!("consolidation: nothing to do (no profitable spendable pair)");
        return Ok(0);
    };
    let txid = hex::encode(pending.txid);
    let raw = rpcclient::encode_raw_tx(&pending.tx)?;
    let result = rpcclient::broadcast_raw(&mut client, &raw);
    let note = format!(
        "transaction {txid} remains reserved in the wallet as pending; re-run wallet sync to reconcile"
    );
    report_broadcast(&result, &txid, &note);
    result?;
    println!("tier: {}", args.opt("tier").unwrap_or("standard"));
    println!("fee_atoms: {}", tier.fee());
    Ok(0)
}

// ---------------------------------------------------------------------------
// Payment proofs
// ---------------------------------------------------------------------------

fn wallet_export_proof_cmd(args: &Args) -> Result<i32, CliError> {
    args.ensure_known(&[
        "wallet",
        "keys-file",
        "password-source",
        "password-file",
        "password-env",
        "password-stdin",
        "confirmations",
        "txid",
        "out",
        "force",
    ])?;
    args.ensure_no_positionals()?;
    let password = read_wallet_password(args)?;
    let opened = open_wallet(args, &password)?;
    let txid = rpcclient::decode_txid(args.req("txid")?)?;
    let proof = opened
        .wallet
        .export_payment_proof(&txid)
        .map_err(|error| CliError::runtime(format!("cannot export payment proof: {error}")))?;
    let text = proof
        .to_hex()
        .map_err(|error| CliError::runtime(format!("cannot encode payment proof: {error}")))?;
    if let Some(out) = args.opt("out") {
        let mut bytes = text.into_bytes();
        bytes.push(b'\n');
        write_file_0600(Path::new(out), &bytes, args.flag("force"))?;
        println!("proof_file: {out}");
        println!("txid: {}", hex::encode(proof.txid));
        println!("value_atoms: {}", proof.value);
    } else {
        println!("{text}");
    }
    Ok(0)
}

/// Format an untrusted verified payment memo for terminal output. Chain data
/// is never written raw: terminal controls and bidi overrides are escaped.
pub fn display_payment_memo(memo: &[u8]) -> String {
    sanitize_terminal_text(&String::from_utf8_lossy(memo))
}

fn wallet_verify_proof_cmd(args: &Args) -> Result<i32, CliError> {
    args.ensure_known(&[
        "proof",
        "proof-file",
        "block",
        "recipient",
        "min-value",
        "rpc",
        "rpc-url",
        "token-source",
        "token-file",
        "token-env",
        "token-stdin",
    ])?;
    args.ensure_no_positionals()?;
    let proof_text = if let Some(text) = args.opt("proof") {
        text.trim().to_string()
    } else if let Some(path) = args.opt("proof-file") {
        let bytes = read_file_limited(Path::new(path), 1024 * 1024)?;
        String::from_utf8(bytes)
            .map_err(|_| CliError::usage("payment proof file is not UTF-8/hex text"))?
            .trim()
            .to_string()
    } else if args.flag("proof-stdin") {
        String::from_utf8(crate::secret::read_stdin_limited(1024 * 1024)?)
            .map_err(|_| CliError::usage("payment proof stdin is not UTF-8/hex text"))?
            .trim()
            .to_string()
    } else {
        return Err(CliError::usage(
            "provide --proof HEX, --proof-file PATH or --proof-stdin",
        ));
    };
    let proof = PaymentProofV1::parse_text(&proof_text)
        .map_err(|error| CliError::runtime(format!("invalid payment proof: {error}")))?;
    let block = args.req("block")?;
    let selector: Value = if block.chars().all(|character| character.is_ascii_digit()) {
        Value::from(
            block
                .parse::<u64>()
                .map_err(|_| CliError::usage("--block height must be a u64"))?,
        )
    } else {
        let hash = decode_hash(block)?;
        Value::from(hex::encode(hash))
    };
    let recipient = decode_address_v1(args.req("recipient")?)
        .map_err(|error| CliError::usage(format!("invalid recipient address: {error}")))?;
    let min_value = args.opt_u64("min-value")?.unwrap_or(1);
    if min_value == 0 {
        return Err(CliError::usage("--min-value must be at least 1"));
    }
    let (mut client, _addr) = rpcclient::connect_from_args(args)?;
    let info = rpcclient::blockchain_info(&mut client)?;
    let chain_g_pool1 = decode_digest_hex(rpcclient::field_str(&info, "g_pool1")?)?;
    let block_json = rpcclient::call(&mut client, "getblock", json!([selector, 2]))?;
    let txid_hex = hex::encode(proof.txid);
    let transactions = block_json
        .get("transactions")
        .and_then(Value::as_array)
        .ok_or_else(|| CliError::runtime("getblock response has no transactions"))?;
    let entry = transactions
        .iter()
        .find(|tx| tx.get("txid").and_then(Value::as_str) == Some(txid_hex.as_str()))
        .ok_or_else(|| CliError::runtime("proof txid is not in the requested block"))?;
    let tx = rpcclient::transaction_from_json(entry)?;
    let verified = verify_payment_proof_v1(&proof, &tx, &chain_g_pool1, &recipient.pk, min_value)
        .map_err(|_| CliError::runtime("payment proof rejected"))?;
    println!("valid: true");
    println!("txid: {txid_hex}");
    println!("value_atoms: {}", verified.value);
    println!("memo: {}", display_payment_memo(&verified.memo));
    Ok(0)
}

// ---------------------------------------------------------------------------
// Watch-only init / balance
// ---------------------------------------------------------------------------

fn wallet_watch_init_cmd(args: &Args) -> Result<i32, CliError> {
    args.ensure_known(&[
        "out",
        "force",
        "network",
        "chain-id",
        "anchor-source",
        "timestamp",
        "genesis-time",
        "account",
        "gap",
        "birthday",
        "address-network",
        "password-source",
        "password-file",
        "password-env",
        "password-stdin",
        "mnemonic-source",
        "mnemonic-file",
        "mnemonic-env",
        "mnemonic-stdin",
        "passphrase-source",
        "passphrase-file",
        "passphrase-env",
        "passphrase-stdin",
    ])?;
    args.ensure_no_positionals()?;
    let chain = chain_from_args(args)?;
    let out = PathBuf::from(args.req("out")?);
    let password = read_wallet_password(args)?;
    let passphrase = read_optional_passphrase(args)?;
    let original = read_mnemonic(args)?;
    let mnemonic = canonical_25_word(original.as_str(), args.opt_u64("birthday")?)?;
    let account = args.opt_u32("account")?.unwrap_or(0);
    let gap = args.opt_u32("gap")?.unwrap_or(1);
    if gap == 0 || gap > 64 {
        return Err(CliError::usage("--gap must be in 1..=64"));
    }
    let address_network = args.opt("address-network").unwrap_or("mainnet").to_string();
    network_id_from_name(&address_network)?;
    let view = gram_wallet::mnemonic::full_view_key_from_mnemonic_v1(
        mnemonic.as_str(),
        passphrase.as_str(),
        None,
        &chain.g_pool1,
        account,
        gap,
    )
    .map_err(|error| CliError::runtime(format!("cannot derive view key: {error}")))?;
    let descriptor = descriptor_from_view(&chain.chain_id, &view)?;
    save_watch_descriptor(&out, &password, &descriptor, args.flag("force"))?;
    let network = network_id_from_name(&address_network)?;
    let first = view
        .address(0)
        .ok_or_else(|| CliError::runtime("view key has no address 0"))?;
    println!("watch_file: {}", out.display());
    println!("address: {}", wallet_address(network, first.pk, first.ek)?);
    println!("chain_id: {}", chain.chain_id_hex());
    println!("gap: {gap}");
    println!("secret_note: the descriptor contains the view/decryption key, no spending key");
    Ok(0)
}

fn wallet_watch_balance_cmd(args: &Args) -> Result<i32, CliError> {
    args.ensure_known(&[
        "watch",
        "password-source",
        "password-file",
        "password-env",
        "password-stdin",
        "confirmations",
        "rpc",
        "rpc-url",
        "token-source",
        "token-file",
        "token-env",
        "token-stdin",
    ])?;
    args.ensure_no_positionals()?;
    let watch_path = PathBuf::from(args.req("watch")?);
    let password = read_wallet_password(args)?;
    let descriptor = load_watch_descriptor(&watch_path, &password)?;
    let view = view_from_descriptor(&descriptor)?;
    let chain_id = decode_hash(&descriptor.g_chain_hex)?;
    let confirmations = args.opt_u64("confirmations")?.unwrap_or(DEFAULT_NORMAL_CONFIRMATIONS);
    let (mut client, _addr) = rpcclient::connect_from_args(args)?;
    let scan = scan_watch_chain(view, &mut client, &chain_id)?;
    let candidates = scan.watch.candidates_v1(confirmations);
    let candidate_sum: u128 = candidates.iter().map(|candidate| candidate.value as u128).sum();
    println!("watch_only: true");
    println!("tip: {}", scan.tip);
    println!("notes_seen: {}", scan.watch.notes.len());
    println!("spendable_candidates: {}", candidates.len());
    println!("candidate_balance_atoms: {candidate_sum}");
    println!("note: view-only balance cannot exclude already-spent notes (no spending key -> no nullifiers)");
    Ok(0)
}

// ---------------------------------------------------------------------------
// prepare-unsigned / cold-inspect / cold-sign / broadcast-signed
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedSummaryJson {
    g_pool1_hex: String,
    anchor_root_hex: String,
    height: u64,
    fee: u64,
    input_count: u8,
    input_subaddrs: Vec<u32>,
    recipient_pk_hex: String,
    recipient_ek_fingerprint_hex: String,
    recipient_memo: String,
    recipient_value_atoms: u64,
    change_subaddr: u32,
    change_pk_hex: String,
    change_value_atoms: u64,
    change_is_self: bool,
    is_exit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedArtifactJson {
    format: String,
    version: u32,
    txid_hex: String,
    raw_tx_hex: String,
    summary: SignedSummaryJson,
}

fn digest_hex(digest: &DigestV1) -> Result<String, CliError> {
    Ok(hex::encode(gram_pow::encode_digest_v1(digest).map_err(|error| {
        CliError::runtime(format!("digest encoding: {error}"))
    })?))
}

fn signed_artifact(signed: &SignedTransactionBundleV1) -> Result<SignedArtifactJson, CliError> {
    let summary = &signed.summary;
    let raw = rpcclient::encode_raw_tx(&signed.transaction)?;
    let txid = signed
        .txid()
        .map_err(|error| CliError::runtime(format!("txid: {error}")))?;
    Ok(SignedArtifactJson {
        format: SIGNED_FORMAT.into(),
        version: 1,
        txid_hex: hex::encode(txid),
        raw_tx_hex: hex::encode(raw),
        summary: SignedSummaryJson {
            g_pool1_hex: digest_hex(&summary.g_pool1)?,
            anchor_root_hex: digest_hex(&summary.anchor_root)?,
            height: summary.height,
            fee: summary.fee,
            input_count: summary.input_count,
            input_subaddrs: summary.input_subaddrs.clone(),
            recipient_pk_hex: digest_hex(&summary.recipient_pk)?,
            recipient_ek_fingerprint_hex: hex::encode(summary.recipient_ek_fingerprint),
            recipient_memo: summary.recipient_memo.clone(),
            recipient_value_atoms: summary.recipient_value,
            change_subaddr: summary.change_subaddr,
            change_pk_hex: digest_hex(&summary.change_pk)?,
            change_value_atoms: summary.change_value,
            change_is_self: summary.change_is_self,
            is_exit: summary.is_exit,
        },
    })
}

fn wallet_prepare_unsigned_cmd(args: &Args) -> Result<i32, CliError> {
    args.ensure_known(&[
        "wallet",
        "watch",
        "keys-file",
        "password-source",
        "password-file",
        "password-env",
        "password-stdin",
        "confirmations",
        "rpc",
        "rpc-url",
        "token-source",
        "token-file",
        "token-env",
        "token-stdin",
        "to",
        "amount",
        "fee",
        "tier",
        "memo",
        "change-subaddr",
        "out",
        "force",
        "network",
        "chain-id",
        "anchor-source",
        "timestamp",
        "genesis-time",
    ])?;
    args.ensure_no_positionals()?;
    let password = read_wallet_password(args)?;
    let to = args.req("to")?;
    let recipient = decode_address_v1(to)
        .map_err(|error| CliError::usage(format!("invalid recipient address: {error}")))?;
    let amount = args.req_u64("amount")?;
    if amount == 0 {
        return Err(CliError::usage("--amount must be at least 1 atom"));
    }
    let fee = parse_fee(args)?;
    let needed = amount
        .checked_add(fee)
        .ok_or_else(|| CliError::usage("amount+fee overflow"))?;
    let memo = args.opt("memo").unwrap_or("");
    let change_subaddr = args.opt_u32("change-subaddr")?.unwrap_or(0);
    let out = PathBuf::from(args.req("out")?);
    let (mut client, _addr) = rpcclient::connect_from_args(args)?;

    let (g_pool1, anchor_root, anchor_height, inputs, change) = if let Some(watch) = args.opt("watch") {
        let path = PathBuf::from(watch);
        let descriptor = load_watch_descriptor(&path, &password)?;
        let chain_id = decode_hash(&descriptor.g_chain_hex)?;
        let view = view_from_descriptor(&descriptor)?;
        let g_pool1 = view.g_pool1;
        let scan = scan_watch_chain(view, &mut client, &chain_id)?;
        let confirmations = args.opt_u64("confirmations")?.unwrap_or(DEFAULT_NORMAL_CONFIRMATIONS);
        let candidate_notes = scan.watch.candidates_v1(confirmations);
        let candidates: Vec<(DigestV1, u64)> = candidate_notes
            .iter()
            .map(|candidate| (candidate.id, candidate.value))
            .collect();
        let selected = select_inputs(candidates, needed)?;
        let inputs = watch_note_values(&scan, &selected.notes)?;
        let root = scan.tree.root;
        let height = scan.tip;
        eprintln!(
            "warning: view-only preparation cannot exclude spent notes; if the signer rejects an input already spent, re-run with a full-wallet --wallet or after a sync"
        );
        (g_pool1, root, height, inputs, selected.change)
    } else if args.opt("wallet").is_some() {
        let mut opened = open_wallet(args, &password)?;
        let wallet_network = network_id_from_name(&opened.sidecar.address_network)?;
        if recipient.network != wallet_network {
            return Err(CliError::runtime(format!(
                "recipient address network ({:?}) does not match wallet address network ({:?}); cross-network sends are refused",
                recipient.network, wallet_network
            )));
        }
        let chain_id = opened.wallet.chain_id();
        let (_, _) = sync_wallet(&mut opened.wallet, &mut client, &chain_id)?;
        let candidates: Vec<(DigestV1, u64)> = opened
            .wallet
            .spendable_notes()
            .into_iter()
            .filter_map(|commitment| {
                opened
                    .wallet
                    .note(&commitment)
                    .map(|note| (commitment, note.value))
            })
            .collect();
        let selected = select_inputs(candidates, needed)?;
        let mut inputs = Vec::with_capacity(selected.notes.len());
        for commitment in &selected.notes {
            let note = opened
                .wallet
                .note(commitment)
                .ok_or_else(|| CliError::runtime("selected note disappeared"))?;
            let witness = opened
                .wallet
                .spendable_witness(commitment)
                .map_err(|error| CliError::runtime(format!("cannot build witness: {error}")))?;
            inputs.push(bundle_input_from_witness(&witness, note.subaddr_idx, note.value)?);
        }
        let anchor_root = opened.wallet.commitment_root();
        let anchor_height = opened
            .wallet
            .tip_height()
            .ok_or_else(|| CliError::runtime("wallet has no scanned tip"))?;
        (opened.wallet.g_pool1(), anchor_root, anchor_height, inputs, selected.change)
    } else {
        return Err(CliError::usage(
            "prepare-unsigned needs --watch PATH or --wallet PATH",
        ));
    };

    let bundle = build_unsigned_bundle(
        &g_pool1,
        &anchor_root,
        anchor_height,
        fee,
        inputs,
        &recipient,
        amount,
        memo,
        change_subaddr,
        change,
    )?;
    let bytes = bundle
        .encode()
        .map_err(|error| CliError::runtime(format!("bundle encode: {error}")))?;
    write_file_0600(&out, &bytes, args.flag("force"))?;
    println!("bundle_file: {}", out.display());
    println!("bundle_bytes: {}", bytes.len());
    println!("anchor_height: {anchor_height}");
    println!("anchor_root_hex: {}", digest_hex(&anchor_root)?);
    println!("input_count: {}", bundle.inputs.len());
    println!("recipient_value_atoms: {amount}");
    println!("fee_atoms: {fee}");
    println!("change_atoms: {change}");
    println!("change_subaddr: {change_subaddr}");
    println!("memo_bytes: {}", memo.len());
    Ok(0)
}

fn wallet_cold_inspect_cmd(args: &Args) -> Result<i32, CliError> {
    args.ensure_known(&["bundle"])?;
    args.ensure_no_positionals()?;
    let bytes = read_file_limited(Path::new(args.req("bundle")?), MAX_BUNDLE_FILE)?;
    let bundle = UnsignedSpendBundleV1::decode(&bytes)
        .map_err(|error| CliError::runtime(format!("unsigned bundle decode: {error}")))?;
    let input_total: u128 = bundle
        .inputs
        .iter()
        .filter(|input| !input.is_dummy)
        .map(|input| input.value as u128)
        .sum();
    let output_total = bundle.recipient.value as u128 + bundle.change.value as u128 + bundle.fee as u128;
    if input_total != output_total {
        return Err(CliError::runtime(
            "unsigned bundle fails value conservation (inputs != recipient+change+fee)",
        ));
    }
    let mut fingerprint_hasher = Sha512::new();
    fingerprint_hasher.update(b"gram/v1/recipient-ek-fingerprint");
    fingerprint_hasher.update(bundle.recipient.ek_kem);
    let recipient_fp = fingerprint_hasher.finalize();
    println!("bundle_format: gram-wallet UnsignedSpendBundleV1");
    println!("g_pool1_hex: {}", digest_hex(&bundle.g_pool1)?);
    println!("anchor_height: {}", bundle.height);
    println!("anchor_root_hex: {}", digest_hex(&bundle.anchor_root)?);
    println!("fee_atoms: {}", bundle.fee);
    println!("input_count: {}", bundle.inputs.len());
    let subaddrs: Vec<String> = bundle
        .inputs
        .iter()
        .map(|input| {
            if input.is_dummy {
                "dummy".to_string()
            } else {
                input.subaddr.to_string()
            }
        })
        .collect();
    println!("input_subaddrs: {}", subaddrs.join(","));
    println!("input_total_atoms: {input_total}");
    println!("recipient_pk_hex: {}", digest_hex(&bundle.recipient.pk)?);
    println!("recipient_value_atoms: {}", bundle.recipient.value);
    println!("recipient_memo: {}", sanitize_terminal_text(&bundle.recipient.memo));
    println!("recipient_ek_fingerprint_hex: {}", hex::encode(&recipient_fp[..32]));
    println!("change_subaddr: {}", bundle.change.subaddr);
    println!("change_value_atoms: {}", bundle.change.value);
    println!("change_is_self: {}", bundle.change.is_self);
    println!("turnstile_exit: {}", bundle.exit_openings.is_some());
    println!("inspect_ok: true (signature and Merkle proofs are checked again at cold-sign)");
    Ok(0)
}

fn wallet_cold_sign_cmd(args: &Args) -> Result<i32, CliError> {
    args.ensure_known(&[
        "bundle",
        "out",
        "force",
        "network",
        "chain-id",
        "anchor-source",
        "timestamp",
        "genesis-time",
        "account",
        "mnemonic-source",
        "mnemonic-file",
        "mnemonic-env",
        "mnemonic-stdin",
        "passphrase-source",
        "passphrase-file",
        "passphrase-env",
        "passphrase-stdin",
    ])?;
    args.ensure_no_positionals()?;
    let bytes = read_file_limited(Path::new(args.req("bundle")?), MAX_BUNDLE_FILE)?;
    let bundle = UnsignedSpendBundleV1::decode(&bytes)
        .map_err(|error| CliError::runtime(format!("unsigned bundle decode: {error}")))?;
    let chain = chain_from_args(args)?;
    let original = read_mnemonic(args)?;
    let phrase = canonical_25_word(original.as_str(), None)?;
    let passphrase = read_optional_passphrase(args)?;
    let account = args.opt_u32("account")?.unwrap_or(0);
    let signer =
        ColdSignerV1::from_mnemonic_25_v1(phrase.as_str(), passphrase.as_str(), chain.chain_id, account)
        .map_err(|error| CliError::runtime(format!("cannot create cold signer: {error}")))?;
    eprintln!("signing bundle with the frozen real prover (this may take a while)...");
    let signed = signer
        .sign(&bundle, &RealSpendProverV1)
        .map_err(|error| CliError::runtime(format!("cold signing failed: {error}")))?;
    let artifact = signed_artifact(&signed)?;
    let out = PathBuf::from(args.req("out")?);
    write_json_0600(&out, &artifact, args.flag("force"))?;
    println!("signed_file: {}", out.display());
    println!("txid: {}", artifact.txid_hex);
    println!("recipient_value_atoms: {}", signed.summary.recipient_value);
    println!("change_value_atoms: {}", signed.summary.change_value);
    println!("fee_atoms: {}", signed.summary.fee);
    println!("turnstile_exit: {}", signed.summary.is_exit);
    Ok(0)
}

fn wallet_broadcast_signed_cmd(args: &Args) -> Result<i32, CliError> {
    args.ensure_known(&[
        "signed",
        "rpc",
        "rpc-url",
        "token-source",
        "token-file",
        "token-env",
        "token-stdin",
    ])?;
    args.ensure_no_positionals()?;
    let bytes = read_file_limited(Path::new(args.req("signed")?), MAX_SIGNED_FILE)?;
    let text = String::from_utf8(bytes)
        .map_err(|_| CliError::runtime("signed transaction file is not UTF-8 JSON or hex"))?;
    let (txid_hex, raw) = if text.trim_start().starts_with('{') {
        let artifact: SignedArtifactJson = serde_json::from_str(&text)
            .map_err(|_| CliError::runtime("signed transaction artifact is not valid JSON"))?;
        if artifact.format != SIGNED_FORMAT || artifact.version != 1 {
            return Err(CliError::runtime("unsupported signed transaction artifact"));
        }
        let raw = hex::decode(artifact.raw_tx_hex.trim())
            .map_err(|_| CliError::runtime("signed artifact raw_tx_hex is not hexadecimal"))?;
        (Some(artifact.txid_hex), raw)
    } else {
        let raw = hex::decode(text.split_whitespace().collect::<String>().as_str())
            .map_err(|_| CliError::runtime("signed transaction file is not hex"))?;
        (None, raw)
    };
    if raw.is_empty() || raw.len() > 4 * 1024 * 1024 {
        return Err(CliError::runtime("signed raw transaction size is out of range"));
    }
    let decoded = gram_rpc::wire::decode_raw_transaction(&raw)
        .map_err(|error| CliError::runtime(format!("signed raw transaction is invalid: {error}")))?;
    let computed_txid = hex::encode(
        decoded
            .txid()
            .map_err(|error| CliError::runtime(format!("txid: {error}")))?,
    );
    if let Some(expected) = &txid_hex {
        if expected != &computed_txid {
            return Err(CliError::runtime(
                "signed artifact txid does not match the raw transaction",
            ));
        }
    }
    let (mut client, _addr) = rpcclient::connect_from_args(args)?;
    let result = rpcclient::broadcast_raw(&mut client, &raw)?;
    println!("txid: {computed_txid}");
    println!("broadcast: {}", serde_json::to_string(&result).unwrap_or_default());
    Ok(0)
}

// ---------------------------------------------------------------------------
// Wallet dispatcher
// ---------------------------------------------------------------------------

fn wallet_help() {
    println!("gram-cli-v1 wallet <command> [options]");
    println!();
    println!("Commands:");
    println!("  init                 create an encrypted wallet; prints a 25-word mnemonic once");
    println!("  restore              RPC-only restore from a 24/25-word mnemonic (--mnemonic-file etc.)");
    println!("  address              show a bech32 address [--index N]");
    println!("  sync                 scan canonical blocks via getstrippedblockrange");
    println!("  balance              show local scanned balances");
    println!("  send                 spend via RPC (--to --amount --fee|--tier [--memo TEXT])");
    println!("  consolidate          consolidate the two smallest spendable notes");
    println!("  export-payment-proof export a portable proof (--txid HEX [--out PATH])");
    println!("  verify-payment-proof verify a proof against getblock (--proof/--proof-file --block --recipient)");
    println!("  watch-init           write an encrypted view-only descriptor (--out PATH)");
    println!("  watch-balance        view-only candidate scan (--watch PATH)");
    println!("  prepare-unsigned     build a cold-signing bundle (--watch PATH | --wallet PATH --out PATH)");
    println!("  cold-inspect         inspect an unsigned bundle without any key");
    println!("  cold-sign            sign an unsigned bundle offline with a 25-word mnemonic");
    println!("  broadcast-signed     broadcast a signed artifact or raw tx hex via sendrawtransaction");
    println!();
    println!("Secret sources: --password-source/--mnemonic-source/--token-source/--passphrase-source");
    println!("accept file:PATH, env:VAR, prompt (hidden interactive) or stdin (pipe). Secret");
    println!("value flags such as --password, --mnemonic or --token are always rejected.");
    println!("Per-wallet encrypted key sidecar: <wallet>.keys (or --keys-file); both wallet");
    println!("and sidecar are written with Unix mode 0600.");
    println!();
    println!("Chain binding: --network/--timestamp/--anchor-source or --chain-id (init/restore/");
    println!("cold-sign/watch-init). RPC commands use --rpc HOST:PORT and an optional token.");
}

pub fn run(raw: &[String]) -> Result<i32, CliError> {
    let Some(command) = raw.first().map(String::as_str) else {
        wallet_help();
        return Ok(0);
    };
    let rest: Vec<String> = raw.iter().skip(1).cloned().collect();
    if command == "--help" || command == "-h" || command == "help" {
        wallet_help();
        return Ok(0);
    }
    let args = Args::parse(
        &rest,
        &[
            "help",
            "force",
            "proof-stdin",
            "password-stdin",
            "mnemonic-stdin",
            "passphrase-stdin",
            "token-stdin",
        ],
    )?;
    if args.flag("help") {
        wallet_help();
        return Ok(0);
    }
    match command {
        "init" => wallet_init(&args),
        "restore" => wallet_restore(&args),
        "address" => wallet_address_cmd(&args),
        "sync" => wallet_sync_cmd(&args),
        "balance" => wallet_balance_cmd(&args),
        "send" => wallet_send_cmd(&args),
        "consolidate" => wallet_consolidate_cmd(&args),
        "export-payment-proof" => wallet_export_proof_cmd(&args),
        "verify-payment-proof" => wallet_verify_proof_cmd(&args),
        "watch-init" => wallet_watch_init_cmd(&args),
        "watch-balance" => wallet_watch_balance_cmd(&args),
        "prepare-unsigned" => wallet_prepare_unsigned_cmd(&args),
        "cold-inspect" => wallet_cold_inspect_cmd(&args),
        "cold-sign" => wallet_cold_sign_cmd(&args),
        "broadcast-signed" => wallet_broadcast_signed_cmd(&args),
        other => Err(CliError::usage(format!(
            "unknown wallet command '{other}' (try: gram-cli-v1 wallet --help)"
        ))),
    }
}

#[cfg(test)]
mod b2_watch_debug_tests {
    use super::*;

    fn sample_descriptor(ovk_hex: &str, dk_hex: &str) -> WatchDescriptor {
        WatchDescriptor {
            format: WATCH_FORMAT.into(),
            version: 1,
            g_chain_hex: "11".repeat(64),
            g_pool1_hex: "22".repeat(48),
            ovk_hex: ovk_hex.into(),
            birthday_week: 0,
            birthday_height: 0,
            account: 0,
            gap: 1,
            addresses: vec![WatchAddressJson {
                idx: 0,
                pk_hex: "33".repeat(48),
                ek_hex: "44".repeat(16),
                dk_hex: dk_hex.into(),
            }],
        }
    }

    #[test]
    fn watch_descriptor_debug_redacts_ovk_and_decapsulation_keys() {
        let ovk_secret = "OVK_SECRET_MARKER_should_never_be_formatted";
        let dk_secret = "DK_SECRET_MARKER_should_never_be_formatted";
        let descriptor = sample_descriptor(ovk_secret, dk_secret);
        let rendered = format!("{descriptor:?}");
        assert!(!rendered.contains(ovk_secret), "ovk leaked: {rendered}");
        assert!(!rendered.contains(dk_secret), "dk leaked: {rendered}");
        assert!(rendered.contains("<redacted>"), "expected redaction: {rendered}");
        assert!(rendered.contains("WatchDescriptor"));
        // The public framing fields remain inspectable for diagnostics.
        assert!(rendered.contains("birthday_week"));
        // Nested address Debug is redacted as well.
        let address_debug = format!("{:?}", descriptor.addresses[0]);
        assert!(!address_debug.contains(dk_secret));
        assert!(address_debug.contains("<redacted>"));
    }
}

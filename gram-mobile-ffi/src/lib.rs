#![forbid(unsafe_code)]
//! Phase V1-7b Gram mobile wallet UniFFI surface.
//!
//! This crate is a thin FFI shell over the frozen `gram-wallet` core. It owns
//! no proving, note, signature or consensus logic of its own: wallet state,
//! note scanning, spend proving, memo02 outgoing records and payment-proof
//! verification all come from `gram-wallet` / `gram-circuit-v1`. The mobile
//! crate adds file lifecycle compatible with the `gram-cli-v1` wallet sidecar,
//! JSON adapters for the public wallet RPC surface, and the exported UniFFI
//! object/record API.
//!
//! Security notes:
//! * the sidecar/wallet files use the exact CLI names `<data_dir>/wallet.redb`
//!   and `<data_dir>/wallet.redb.keys`; both are created with mode 0600 on
//!   Unix and the sidecar uses the CLI's encrypted snapshot envelope and JSON
//!   schema;
//! * only the canonical 25-word mnemonic is stored in the sidecar (24-word
//!   input is converted through the core's existing canonical helper);
//! * passwords and passphrases are UniFFI `String`s and therefore UTF-8; the
//!   CLI-compatible file format's arbitrary binary password bytes cannot be
//!   supplied through this API;
//! * `MobileWallet::lock` drops the complete wallet state, sidecar secrets,
//!   pending plans and any freshly derived signer; every later stateful call
//!   returns `WalletLocked` until the object is reopened;
//! * returned records never contain the wallet password or mnemonic (except
//!   the one-time `WalletCreated.mnemonic` the caller explicitly requested);
//!   `BuiltTransaction.payment_proof_json` intentionally carries the portable
//!   recipient proof material required for offline verification;
//! * memo text returned to the UI (`history` and verified payment proofs)
//!   passes the same terminal/C0/C1/bidi sanitizer as `gram-cli-v1`.
//!
//! `WalletSummary.pending_atoms` is the sum of the core's `unconfirmed`
//! (incoming not yet confirmation-eligible) and `reserved` (inputs reserved by
//! an active outgoing) balances. Balances wider than `u64` are an explicit
//! error, never silently truncated.
//!
//! Network names are mapped deterministically because the mobile API has no
//! chain-id parameter: `mainnet` uses `gram_pow::mainnet_chain_id(GENESIS_TIME)`;
//! `testnet` and `regtest` are product test networks derived with
//! `gram_pow::derive_chain_id("gram-testnet-v0" / "gram-regtest-v0",
//! GENESIS_TIME, &mainnet_genesis_seed())`. `wallet_open` always reads the
//! actual chain id and address network from the sidecar, so wallets created by
//! `gram-cli-v1` for arbitrary chain ids with one of those supported address
//! networks remain openable. `wallet_create`/`wallet_restore` only produce the
//! three deterministic product networks above.

use std::fmt;
use std::sync::{Arc, Mutex};

pub mod benchmark;
pub mod sanitize;
pub mod spend;
pub mod sync;
pub mod wallet_state;
pub(crate) mod util;

uniffi::setup_scaffolding!();

/// Clean mobile-wallet error surface. Variants never contain passwords,
/// mnemonics, passphrases or bearer tokens.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MobileWalletError {
    /// The wallet was locked; reopening is required.
    #[error("wallet is locked")]
    WalletLocked,
    /// A competing block branch was observed and the caller must re-fetch from
    /// the conservative rollback height.
    #[error("reorg detected; resync from height {rollback_height}")]
    ReorgDetected { rollback_height: u64 },
    /// Invalid arguments or malformed JSON supplied by the caller.
    #[error("invalid input: {message}")]
    InvalidInput { message: String },
    /// A Gram address could not be decoded for an operation that requires one.
    #[error("invalid address: {message}")]
    InvalidAddress { message: String },
    /// A payment-proof envelope, proof or raw transaction failed validation.
    #[error("invalid payment proof: {message}")]
    InvalidProof { message: String },
    /// The address/proof network does not match the expected network.
    #[error("network mismatch: {message}")]
    NetworkMismatch { message: String },
    /// Wrong wallet password (or an unreadable encrypted wallet).
    #[error("wrong password or unreadable wallet")]
    WrongPassword,
    /// Wallet/storage/state failure.
    #[error("wallet error: {message}")]
    Wallet { message: String },
    /// File-system I/O failure.
    #[error("io error: {message}")]
    Io { message: String },
    /// Internal failure (should not expose secrets).
    #[error("internal error: {message}")]
    Internal { message: String },
}

/// Result of the one-time wallet creation. The mnemonic is returned exactly
/// once here; it is never logged or stored in any other returned record.
#[derive(Clone, uniffi::Record)]
pub struct WalletCreated {
    pub mnemonic: String,
    pub primary_address: String,
    pub network: String,
}

impl fmt::Debug for WalletCreated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletCreated")
            .field("mnemonic", &"<redacted>")
            .field("primary_address", &self.primary_address)
            .field("network", &self.network)
            .finish()
    }
}

/// Current wallet summary. All atom/height/count fields are `u64`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct WalletSummary {
    pub primary_address: String,
    pub network: String,
    pub synced_height: u64,
    pub spendable_atoms: u64,
    pub pending_atoms: u64,
    pub unspent_note_count: u64,
    pub tx_count: u64,
}

/// One wallet history row. `direction` is exactly `incoming` or `outgoing`.
/// Incoming memos are recovered while applying stripped ranges and are kept in
/// memory for the lifetime of the unlocked object; the core wallet snapshot
/// does not retain incoming memo plaintext.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct WalletTxRecord {
    pub txid_hex: String,
    pub direction: String,
    pub amount_atoms: u64,
    pub fee_atoms: u64,
    pub height: u64,
    pub memo: String,
}

/// Result of validating an address against an expected network.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AddressInfo {
    pub valid: bool,
    pub address: String,
    pub network: String,
    pub pk_hex: String,
}

/// Result of offline verification of a self-contained payment-proof envelope.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VerifiedPaymentProof {
    pub valid: bool,
    pub txid_hex: String,
    pub value_atoms: u64,
    pub amount_atoms: u64,
    pub memo: String,
    pub recipient_address: String,
}

/// Cursor for the next `getstrippedblockrange` request. `max_batch` is 64.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncCursor {
    pub next_height: u64,
    pub max_batch: u32,
    pub last_block_hash: Option<String>,
}

/// Progress after applying one stripped range.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncProgress {
    pub synced_height: u64,
    pub blocks_applied: u64,
    pub last_block_hash: Option<String>,
    pub spendable_atoms: u64,
    pub reorged: bool,
    pub rollback_height: Option<u64>,
}

/// Single-use send plan for one recipient and up to two wallet notes.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SendPlan {
    pub plan_id: String,
    pub recipient_address: String,
    pub amount_atoms: u64,
    pub fee_atoms: u64,
    pub change_atoms: u64,
    pub anchor_height: u64,
    pub commitment_indices: Vec<u64>,
}

/// Signed transaction and its self-contained offline payment-proof envelope.
#[derive(Clone, uniffi::Record)]
pub struct BuiltTransaction {
    pub raw_tx_hex: String,
    pub txid_hex: String,
    pub fee_atoms: u64,
    pub change_atoms: u64,
    pub payment_proof_json: String,
}

impl fmt::Debug for BuiltTransaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BuiltTransaction")
            .field("txid_hex", &self.txid_hex)
            .field("fee_atoms", &self.fee_atoms)
            .field("change_atoms", &self.change_atoms)
            .field("raw_tx_hex", &"<redacted>")
            .field("payment_proof_json", &"<redacted>")
            .finish()
    }
}

/// One real Plonky3 spend-proof benchmark measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct ProofBenchmark {
    pub elapsed_ms: u64,
    pub proof_bytes: u64,
    pub peak_rss_kib: u64,
}

/// Deterministic network-name to chain-id mapping used by every mobile API
/// entry point that takes a network name. This helper is Rust-only (not
/// exported through UniFFI) and is used by the parity/e2e tests.
///
/// * `mainnet` -> `gram_pow::mainnet_chain_id(gram_pow::GENESIS_TIME)`
/// * `testnet` -> `derive_chain_id("gram-testnet-v0", GENESIS_TIME, &mainnet_genesis_seed())`
/// * `regtest` -> `derive_chain_id("gram-regtest-v0", GENESIS_TIME, &mainnet_genesis_seed())`
///
/// `testnet`/`regtest` are deliberate product test-network mappings, not
/// mainnet aliases.
pub fn chain_id_for_network(network: &str) -> Result<[u8; 64], MobileWalletError> {
    let seed = gram_pow::mainnet_genesis_seed();
    let derived = match network {
        "mainnet" => gram_pow::mainnet_chain_id(gram_pow::GENESIS_TIME),
        "testnet" => gram_pow::derive_chain_id("gram-testnet-v0", gram_pow::GENESIS_TIME, &seed),
        "regtest" => gram_pow::derive_chain_id("gram-regtest-v0", gram_pow::GENESIS_TIME, &seed),
        _ => {
            return Err(MobileWalletError::InvalidInput {
                message: "network must be mainnet, testnet or regtest".into(),
            })
        }
    };
    derived.map_err(|error| MobileWalletError::Internal {
        message: format!("chain id derivation failed: {error}"),
    })
}

/// Mobile wallet handle. All state lives behind one mutex so `lock` can drop
/// the complete sensitive state atomically.
#[derive(uniffi::Object)]
pub struct MobileWallet {
    pub(crate) inner: Mutex<Option<wallet_state::WalletState>>,
}

impl MobileWallet {
    pub(crate) fn with_state<R>(
        &self,
        operation: impl FnOnce(&mut wallet_state::WalletState) -> Result<R, MobileWalletError>,
    ) -> Result<R, MobileWalletError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let state = guard.as_mut().ok_or(MobileWalletError::WalletLocked)?;
        operation(state)
    }

    /// Rust-only diagnostic (not exported through UniFFI): the normal
    /// confirmation threshold actually in effect for this opened wallet.
    pub fn normal_confirmations(&self) -> Result<u64, MobileWalletError> {
        self.with_state(|state| Ok(state.confirmations))
    }
}

/// Create a new mobile wallet in `data_dir`, returning the one-time canonical
/// 25-word mnemonic plus the primary address and network. Existing files are
/// never overwritten. `passphrase` is optional; `None` means an empty
/// passphrase.
#[uniffi::export]
pub fn wallet_create(
    data_dir: String,
    password: String,
    network: String,
    passphrase: Option<String>,
) -> Result<WalletCreated, MobileWalletError> {
    wallet_state::wallet_create(data_dir, password, network, passphrase)
}

/// Restore a mobile wallet from a 24/25-word mnemonic with an empty block
/// slice and the supplied birthday height. The chain is synced later through
/// `apply_stripped_block_range`. Returns the initial summary. `passphrase` is
/// optional; `None` means an empty passphrase.
#[uniffi::export]
pub fn wallet_restore(
    data_dir: String,
    mnemonic: String,
    password: String,
    network: String,
    passphrase: Option<String>,
    birthday_height: u64,
) -> Result<WalletSummary, MobileWalletError> {
    wallet_state::wallet_restore(
        data_dir,
        mnemonic,
        password,
        network,
        passphrase,
        birthday_height,
    )
}

/// Open an existing CLI-compatible wallet and return a UniFFI object handle.
/// The sidecar's actual chain id, address network and confirmation threshold
/// are honored.
#[uniffi::export]
pub fn wallet_open(
    data_dir: String,
    password: String,
) -> Result<Arc<MobileWallet>, MobileWalletError> {
    let state = wallet_state::wallet_open(&data_dir, &password)?;
    Ok(Arc::new(MobileWallet {
        inner: Mutex::new(Some(state)),
    }))
}

/// Validate a Gram address for the expected network. Unknown
/// `expected_network` names are an error; undecodable or cross-network
/// addresses are returned as `valid: false` with an empty `pk_hex`.
#[uniffi::export]
pub fn wallet_validate_address(
    address: String,
    expected_network: String,
) -> Result<AddressInfo, MobileWalletError> {
    let expected = util::parse_network(&expected_network)?;
    let decoded = match gram_wallet::address::decode_address_v1(&address) {
        Ok(decoded) => decoded,
        Err(_) => {
            return Ok(AddressInfo {
                valid: false,
                address,
                network: expected_network,
                pk_hex: String::new(),
            })
        }
    };
    if decoded.network != expected {
        return Ok(AddressInfo {
            valid: false,
            address,
            network: util::network_name(decoded.network).to_string(),
            pk_hex: String::new(),
        });
    }
    let pk_hex = gram_pow::encode_digest_v1(&decoded.pk)
        .map(hex::encode)
        .map_err(|_| MobileWalletError::InvalidInput {
            message: "address public key is not canonical".into(),
        })?;
    Ok(AddressInfo {
        valid: true,
        address,
        network: util::network_name(decoded.network).to_string(),
        pk_hex,
    })
}

/// Verify a self-contained payment-proof envelope completely offline against
/// the deterministic chain context of `expected_network`.
#[uniffi::export]
pub fn wallet_verify_payment_proof(
    proof_json: String,
    expected_network: String,
) -> Result<VerifiedPaymentProof, MobileWalletError> {
    spend::wallet_verify_payment_proof(&proof_json, &expected_network)
}

/// Prove one real one-real + one-dummy spend proof and report its elapsed
/// time, encoded size and process peak RSS.
#[uniffi::export]
pub fn wallet_benchmark_spend_proof() -> Result<ProofBenchmark, MobileWalletError> {
    benchmark::run_benchmark()
}

#[uniffi::export]
impl MobileWallet {
    /// Current address, sync height, balances and counters.
    pub fn summary(&self) -> Result<WalletSummary, MobileWalletError> {
        self.with_state(|state| state.summary())
    }

    /// Transaction history rows, newest first, capped to `limit`. Direction
    /// values are exactly `incoming` and `outgoing`.
    pub fn history(&self, limit: u32) -> Result<Vec<WalletTxRecord>, MobileWalletError> {
        self.with_state(|state| state.history(limit))
    }

    /// Cursor for the next `getstrippedblockrange` request (`max_batch` 64).
    pub fn next_sync_cursor(&self) -> Result<SyncCursor, MobileWalletError> {
        self.with_state(|state| sync::next_sync_cursor(state))
    }

    /// Apply one `getstrippedblockrange` result through the core wallet
    /// scanner. Reorgs already handled by `PowWallet::scan_block` are reported
    /// in `SyncProgress`; unhandled parent gaps return `ReorgDetected`.
    pub fn apply_stripped_block_range(
        &self,
        json: String,
    ) -> Result<SyncProgress, MobileWalletError> {
        self.with_state(|state| sync::apply_stripped_block_range(state, &json))
    }

    /// Plan a spend from this wallet's spendable notes. The returned plan is
    /// single-use and its one-time openings live only in the unlocked state.
    pub fn plan_send(
        &self,
        recipient_address: String,
        amount_atoms: u64,
        fee_atoms: u64,
        memo: String,
        anchor_roots_rpc_result_json: String,
    ) -> Result<SendPlan, MobileWalletError> {
        self.with_state(|state| {
            spend::plan_send(
                state,
                recipient_address,
                amount_atoms,
                fee_atoms,
                memo,
                &anchor_roots_rpc_result_json,
            )
        })
    }

    /// Prove and sign the single-use plan with fetched commitment paths,
    /// returning the raw transaction and its offline payment-proof envelope.
    /// `commitment_paths_rpc_results_json` contains one serialized
    /// `getcommitmentpath` result object per planned input.
    pub fn build_signed_tx(
        &self,
        plan_id: String,
        commitment_paths_rpc_results_json: Vec<String>,
    ) -> Result<BuiltTransaction, MobileWalletError> {
        self.with_state(|state| {
            spend::build_signed_tx(state, &plan_id, &commitment_paths_rpc_results_json)
        })
    }

    /// Drop all sensitive wallet state. Every later stateful call returns
    /// `WalletLocked`; this object cannot be unlocked again.
    pub fn lock(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = guard.take();
    }
}

//! Non-blocking background worker and testable controller driving:
//! - Encrypted wallet lifecycle (`create` / `restore` / `unlock` / `lock`)
//! - Embedded `NodeV1` (`Proofs` default, `Consensus` / `Archive` selectable)
//! - One-click V1-7a read-only `public_rpc` Mobile/Remote Wallet Gateway toggle
//! - Wallet-Only Remote Mode (zero local `NodeV1`, strict 9-method public RPC)
//! - Integrated `gram-miner` solo CPU mining directly to the wallet's address
//! - Off-thread Plonky3 spend proving with live progress events
//! - Immediate zeroization on `Lock` and on `Drop`/shutdown.

use std::fmt;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use gram_cli_v1::public_rpc::{
    non_loopback_warning, PublicWalletRpcConfig, PublicWalletRpcHandle, PublicWalletRpcToken,
};
use gram_miner::{PayoutSpec, SharedMetrics, SoloConfig, SoloMiner};
use gram_net::P2pConfig;
use gram_node_v1::{NodeV1, NodeV1Config};
use gram_rpc::{BearerToken, RpcConfig, SystemClock};
use gram_storage::Storage;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::config::{
    node_db_path, public_gateway_token_path, read_file_limited, remote_token_path,
    write_private_file_replace, ConnectionMode, EcosystemConfig, GuiConfig, NetworkKind,
    PruneChoice, MAINNET_PRELAUNCH_LOCK_MESSAGE,
};
use crate::rpc::WalletRpcTransport;
use crate::sanitize::{sanitize_bounded, ActivityEntry, ActivityLog, MAX_ACTIVITY_ENTRIES};
use crate::wallet_ops::{
    create_wallet, open_wallet, restore_wallet, verify_payment_proof_offline, wallet_exists,
    SendOutcome, SendPreview, TxDetail, TxHistoryRow, VerifiedProofInfo, WalletSession,
    WalletSnapshot,
};

const HISTORY_DISPLAY_LIMIT: usize = 500;

/// Live chain / node / mempool / peer snapshot displayed in Overview and Node & Network.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeStatusSnapshot {
    pub connection_mode: ConnectionMode,
    pub connected: bool,
    pub local_node_running: bool,
    pub endpoint_label: String,
    pub chain_name: String,
    pub height: u64,
    pub headers: u64,
    pub best_block_hash: String,
    pub prune_mode_label: String,
    pub peers_total: u64,
    pub peers_inbound: u64,
    pub peers_outbound: u64,
    pub mempool_txs: u64,
    pub mempool_bytes: u64,
    pub mempool_pending: u64,
    pub last_error: Option<String>,
}

/// Live status of the opt-in V1-7a public wallet RPC gateway for mobile/remote pairing.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct GatewayStatusSnapshot {
    pub running: bool,
    pub bind_addr: String,
    pub listen_url: String,
    pub token_protected: bool,
    pub token_file_path: String,
    pub pairing_payload: String,
    pub non_loopback_warning: Option<String>,
    pub last_error: Option<String>,
}

impl fmt::Debug for GatewayStatusSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayStatusSnapshot")
            .field("running", &self.running)
            .field("bind_addr", &self.bind_addr)
            .field("listen_url", &self.listen_url)
            .field("token_protected", &self.token_protected)
            .field("token_file_path", &self.token_file_path)
            .field("pairing_payload", &"<redacted>")
            .field("non_loopback_warning", &self.non_loopback_warning)
            .field("last_error", &self.last_error)
            .finish()
    }
}

/// Live status of the integrated `gram-miner` solo CPU miner.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MinerStatusSnapshot {
    pub running: bool,
    pub available_in_mode: bool,
    pub unavailable_reason: Option<String>,
    pub threads: usize,
    pub hashrate_hps: f64,
    pub hashes_total: u64,
    pub shares_accepted: u64,
    pub shares_rejected: u64,
    pub blocks_found: u64,
    pub active_job_id: Option<String>,
    pub payout_address: Option<String>,
    pub last_error: Option<String>,
}

/// Commands sent from the UI (or headless test harness) to the background worker.
pub enum BackendCommand {
    CreateWallet {
        network: NetworkKind,
        connection_mode: ConnectionMode,
        remote_url: String,
        remote_token: Option<Zeroizing<String>>,
        password: Zeroizing<String>,
        passphrase: Zeroizing<String>,
    },
    RestoreWallet {
        network: NetworkKind,
        connection_mode: ConnectionMode,
        remote_url: String,
        remote_token: Option<Zeroizing<String>>,
        mnemonic: Zeroizing<String>,
        birthday_height: u64,
        password: Zeroizing<String>,
        passphrase: Zeroizing<String>,
    },
    UnlockWallet {
        password: Zeroizing<String>,
    },
    LockWallet,
    SyncWallet,
    RefreshStatus,
    InspectTransaction {
        txid_hex: String,
    },
    PreviewSend {
        recipient: String,
        amount_atoms: u64,
        fee_atoms: u64,
        memo: String,
    },
    ExecuteSend {
        recipient: String,
        amount_atoms: u64,
        fee_atoms: u64,
        memo: String,
    },
    SetConnectionConfig {
        connection_mode: ConnectionMode,
        prune_mode: PruneChoice,
        remote_url: String,
        remote_token: Option<Zeroizing<String>>,
    },
    TogglePublicGateway {
        enable: bool,
        bind_addr: String,
        require_token: bool,
        regenerate_token: bool,
    },
    StartMiner {
        threads: usize,
    },
    StopMiner,
    ExportPaymentProof {
        txid_hex: String,
    },
    VerifyPaymentProofOffline {
        proof_json: String,
        expected_network: NetworkKind,
    },
    SaveUiMode {
        ui_mode: crate::config::UiMode,
    },
    Shutdown,
}

/// Events pushed from the background worker to the UI (or headless test harness).
#[derive(Clone, Debug)]
pub enum BackendEvent {
    WalletCreated {
        mnemonic: Zeroizing<String>,
        snapshot: WalletSnapshot,
        history: Vec<TxHistoryRow>,
    },
    WalletUnlocked {
        snapshot: WalletSnapshot,
        history: Vec<TxHistoryRow>,
        config: GuiConfig,
    },
    WalletLocked,
    WalletUpdated {
        snapshot: WalletSnapshot,
        history: Vec<TxHistoryRow>,
    },
    SyncProgress {
        synced_height: u64,
        target_height: u64,
    },
    SyncFinished {
        scanned_blocks: u64,
        synced_height: u64,
        reorgs: u64,
        snapshot: WalletSnapshot,
        history: Vec<TxHistoryRow>,
    },
    SendPreviewReady(SendPreview),
    SendProgress {
        stage: String,
        fraction: f32,
    },
    SendCompleted {
        outcome: SendOutcome,
        snapshot: WalletSnapshot,
        history: Vec<TxHistoryRow>,
    },
    NodeStarting(String),
    NodeStatus(NodeStatusSnapshot),
    TxDetailLoaded(TxDetail),
    GatewayStatus(GatewayStatusSnapshot),
    MinerStatus(MinerStatusSnapshot),
    PaymentProofExported {
        txid_hex: String,
        proof_json: String,
    },
    PaymentProofVerified(VerifiedProofInfo),
    ConfigUpdated(GuiConfig),
    ActivityUpdated(Vec<ActivityEntry>),
    Notice(String),
    Error(String),
    ShutdownComplete,
}

struct RunningLocalNode {
    node: NodeV1,
    rpc_addr: SocketAddr,
    admin_token: Arc<BearerToken>,
    network: NetworkKind,
    prune_mode: PruneChoice,
}

impl RunningLocalNode {
    fn shutdown(self) {
        let _ = self.node.shutdown();
    }
}

struct RunningPublicGateway {
    handle: PublicWalletRpcHandle,
    bind_addr: SocketAddr,
    token: Option<Zeroizing<String>>,
    token_path: PathBuf,
    warning: Option<String>,
}

impl RunningPublicGateway {
    fn shutdown(mut self) {
        self.handle.shutdown();
    }
}

struct RunningMiner {
    stop: Arc<AtomicBool>,
    metrics: SharedMetrics,
    threads: usize,
    payout_address: String,
    last_error: Arc<Mutex<Option<String>>>,
    join: Option<JoinHandle<()>>,
}

impl RunningMiner {
    fn stop_and_join(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

/// Handle to the non-blocking background worker.
/// Dropping the handle triggers a clean shutdown (zeroizing unlocked keys,
/// stopping miner, gateway, and embedded node).
pub struct BackendHandle {
    data_dir: PathBuf,
    cmd_tx: mpsc::Sender<BackendCommand>,
    evt_rx: Arc<Mutex<mpsc::Receiver<BackendEvent>>>,
    worker: Option<JoinHandle<()>>,
    wallet_present_at_boot: bool,
    initial_config: GuiConfig,
    ecosystem: EcosystemConfig,
    ecosystem_source: Option<PathBuf>,
}

impl BackendHandle {
    /// Start the background worker for `data_dir`, optionally applying a
    /// `--network` startup override if no wallet/config overrides it.
    pub fn start(data_dir: PathBuf, network_override: Option<NetworkKind>) -> Result<Self, String> {
        if let Some(net) = network_override {
            if net.is_prelaunch_locked() {
                return Err(MAINNET_PRELAUNCH_LOCK_MESSAGE.to_string());
            }
        }
        std::fs::create_dir_all(&data_dir).map_err(|error| {
            format!(
                "cannot create data directory '{}': {error}",
                data_dir.display()
            )
        })?;
        let (ecosystem, ecosystem_source) = EcosystemConfig::discover(&data_dir);
        let mut config = GuiConfig::load_or_default(&data_dir, &ecosystem)?;
        let wallet_present_at_boot = wallet_exists(&data_dir);
        if let Some(net) = network_override {
            config.network = net;
        } else if !wallet_present_at_boot && config.network.is_prelaunch_locked() {
            config.network = NetworkKind::Testnet;
        }

        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (evt_tx, evt_rx) = mpsc::channel();

        let worker_dir = data_dir.clone();
        let worker_cfg = config.clone();
        let worker_eco = ecosystem.clone();

        let worker = thread::Builder::new()
            .name("gram-gui-worker".to_string())
            .spawn(move || {
                let mut state = WorkerState::new(worker_dir, worker_cfg, worker_eco, evt_tx);
                state.run(cmd_rx);
            })
            .map_err(|error| format!("cannot spawn GUI background worker: {error}"))?;

        Ok(Self {
            data_dir,
            cmd_tx,
            evt_rx: Arc::new(Mutex::new(evt_rx)),
            worker: Some(worker),
            wallet_present_at_boot,
            initial_config: config,
            ecosystem,
            ecosystem_source,
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn wallet_present_at_boot(&self) -> bool {
        self.wallet_present_at_boot
    }

    pub fn initial_config(&self) -> &GuiConfig {
        &self.initial_config
    }

    pub fn ecosystem(&self) -> &EcosystemConfig {
        &self.ecosystem
    }

    pub fn ecosystem_source(&self) -> Option<&Path> {
        self.ecosystem_source.as_deref()
    }

    pub fn send(&self, cmd: BackendCommand) -> Result<(), String> {
        self.cmd_tx
            .send(cmd)
            .map_err(|_| "background worker is no longer running".to_string())
    }

    /// Non-blocking drain of all pending backend events (called by the UI loop).
    pub fn drain_events(&self) -> Vec<BackendEvent> {
        let mut out = Vec::new();
        let guard = self
            .evt_rx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while let Ok(evt) = guard.try_recv() {
            out.push(evt);
        }
        out
    }

    /// Blocking receive with timeout — used by headless automated E2E tests.
    pub fn recv_event_timeout(&self, timeout: Duration) -> Option<BackendEvent> {
        let guard = self
            .evt_rx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.recv_timeout(timeout).ok()
    }

    /// Explicitly shut down the worker (wipes secrets, stops miner/gateway/node).
    pub fn shutdown(&mut self) {
        let _ = self.cmd_tx.send(BackendCommand::Shutdown);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for BackendHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// ---------------------------------------------------------------------------
// Worker implementation
// ---------------------------------------------------------------------------

struct WorkerState {
    data_dir: PathBuf,
    config: GuiConfig,
    ecosystem: EcosystemConfig,
    evt_tx: mpsc::Sender<BackendEvent>,
    wallet: Option<WalletSession>,
    local_node: Option<RunningLocalNode>,
    public_gateway: Option<RunningPublicGateway>,
    miner: Option<RunningMiner>,
    remote_token: Option<Zeroizing<String>>,
    activity: ActivityLog,
}

impl WorkerState {
    fn new(
        data_dir: PathBuf,
        config: GuiConfig,
        ecosystem: EcosystemConfig,
        evt_tx: mpsc::Sender<BackendEvent>,
    ) -> Self {
        let remote_token = load_optional_token_file(&remote_token_path(&data_dir));
        let mut activity = ActivityLog::new(MAX_ACTIVITY_ENTRIES);
        activity.push(
            "boot",
            &format!(
                "gram-gui-v1 worker ready (mode={}, network={})",
                config.connection_mode.label(),
                config.network.as_str()
            ),
        );
        let state = Self {
            data_dir,
            config,
            ecosystem,
            evt_tx,
            wallet: None,
            local_node: None,
            public_gateway: None,
            miner: None,
            remote_token,
            activity,
        };
        state.emit_activity();
        state
    }

    fn emit(&self, event: BackendEvent) {
        let _ = self.evt_tx.send(event);
    }

    fn log(&mut self, category: &str, message: &str) {
        self.activity.push(category, message);
        self.emit_activity();
    }

    fn emit_activity(&self) {
        self.emit(BackendEvent::ActivityUpdated(self.activity.entries()));
    }

    fn run(&mut self, cmd_rx: mpsc::Receiver<BackendCommand>) {
        while let Ok(cmd) = cmd_rx.recv() {
            match cmd {
                BackendCommand::Shutdown => {
                    self.shutdown_all();
                    self.emit(BackendEvent::ShutdownComplete);
                    break;
                }
                other => self.handle_command(other),
            }
        }
        self.shutdown_all();
    }

    fn shutdown_all(&mut self) {
        // Drop unlocked wallet keys first so secrets are zeroized immediately.
        self.wallet = None;
        self.remote_token = None;
        self.stop_miner_internal();
        self.stop_gateway_internal();
        self.stop_local_node_internal();
    }

    fn handle_command(&mut self, cmd: BackendCommand) {
        match cmd {
            BackendCommand::CreateWallet {
                network,
                connection_mode,
                remote_url,
                remote_token,
                password,
                passphrase,
            } => self.cmd_create_wallet(
                network,
                connection_mode,
                remote_url,
                remote_token,
                password,
                passphrase,
            ),
            BackendCommand::RestoreWallet {
                network,
                connection_mode,
                remote_url,
                remote_token,
                mnemonic,
                birthday_height,
                password,
                passphrase,
            } => self.cmd_restore_wallet(
                network,
                connection_mode,
                remote_url,
                remote_token,
                mnemonic,
                birthday_height,
                password,
                passphrase,
            ),
            BackendCommand::UnlockWallet { password } => self.cmd_unlock_wallet(password),
            BackendCommand::LockWallet => self.cmd_lock_wallet(),
            BackendCommand::SyncWallet => self.cmd_sync_wallet(),
            BackendCommand::RefreshStatus => self.cmd_refresh_status(),
            BackendCommand::InspectTransaction { txid_hex } => {
                self.cmd_inspect_transaction(&txid_hex)
            }
            BackendCommand::PreviewSend {
                recipient,
                amount_atoms,
                fee_atoms,
                memo,
            } => self.cmd_preview_send(&recipient, amount_atoms, fee_atoms, &memo),
            BackendCommand::ExecuteSend {
                recipient,
                amount_atoms,
                fee_atoms,
                memo,
            } => self.cmd_execute_send(&recipient, amount_atoms, fee_atoms, &memo),
            BackendCommand::SetConnectionConfig {
                connection_mode,
                prune_mode,
                remote_url,
                remote_token,
            } => self.cmd_set_connection_config(connection_mode, prune_mode, remote_url, remote_token),
            BackendCommand::TogglePublicGateway {
                enable,
                bind_addr,
                require_token,
                regenerate_token,
            } => self.cmd_toggle_gateway(enable, bind_addr, require_token, regenerate_token),
            BackendCommand::StartMiner { threads } => self.cmd_start_miner(threads),
            BackendCommand::StopMiner => {
                self.stop_miner_internal();
                self.log("miner", "CPU miner stopped");
                self.emit_miner_status();
            }
            BackendCommand::ExportPaymentProof { txid_hex } => {
                self.cmd_export_payment_proof(&txid_hex)
            }
            BackendCommand::VerifyPaymentProofOffline {
                proof_json,
                expected_network,
            } => self.cmd_verify_payment_proof(&proof_json, expected_network),
            BackendCommand::SaveUiMode { ui_mode } => {
                self.config.ui_mode = ui_mode;
                let _ = self.config.save(&self.data_dir);
                self.emit(BackendEvent::ConfigUpdated(self.config.clone()));
            }
            BackendCommand::Shutdown => {}
        }
    }

    fn apply_connection_settings(
        &mut self,
        network: NetworkKind,
        connection_mode: ConnectionMode,
        remote_url: String,
        remote_token: Option<Zeroizing<String>>,
    ) {
        self.config.network = network;
        self.config.connection_mode = connection_mode;
        if !remote_url.trim().is_empty() {
            self.config.remote_rpc_url = sanitize_bounded(remote_url.trim(), 256);
        }
        if let Some(tok) = remote_token {
            let trimmed = tok.trim().to_string();
            if trimmed.is_empty() {
                self.remote_token = None;
                let _ = std::fs::remove_file(remote_token_path(&self.data_dir));
            } else {
                let z = Zeroizing::new(trimmed);
                let _ = save_token_file_0600(&remote_token_path(&self.data_dir), &z);
                self.remote_token = Some(z);
            }
        }
        let _ = self.config.save(&self.data_dir);
        self.emit(BackendEvent::ConfigUpdated(self.config.clone()));
    }

    fn cmd_create_wallet(
        &mut self,
        network: NetworkKind,
        connection_mode: ConnectionMode,
        remote_url: String,
        remote_token: Option<Zeroizing<String>>,
        password: Zeroizing<String>,
        passphrase: Zeroizing<String>,
    ) {
        if network.is_prelaunch_locked() {
            self.log("security", MAINNET_PRELAUNCH_LOCK_MESSAGE);
            self.emit(BackendEvent::Error(
                MAINNET_PRELAUNCH_LOCK_MESSAGE.to_string(),
            ));
            return;
        }
        match create_wallet(&self.data_dir, password, network, passphrase) {
            Ok((session, mnemonic)) => {
                self.apply_connection_settings(network, connection_mode, remote_url, remote_token);
                let snapshot = match session.snapshot() {
                    Ok(s) => s,
                    Err(err) => {
                        self.emit(BackendEvent::Error(sanitize_bounded(&err, 256)));
                        return;
                    }
                };
                let history = session.history(HISTORY_DISPLAY_LIMIT).unwrap_or_default();
                self.wallet = Some(session);
                self.log(
                    "wallet",
                    &format!("created new {} wallet ({})", network.as_str(), connection_mode.label()),
                );
                self.emit(BackendEvent::WalletCreated {
                    mnemonic,
                    snapshot,
                    history,
                });
                self.ensure_connection_ready();
                self.cmd_refresh_status();
            }
            Err(error) => {
                let clean = sanitize_bounded(&error, 256);
                self.log("wallet", &format!("create failed: {clean}"));
                self.emit(BackendEvent::Error(clean));
            }
        }
    }

    fn cmd_restore_wallet(
        &mut self,
        network: NetworkKind,
        connection_mode: ConnectionMode,
        remote_url: String,
        remote_token: Option<Zeroizing<String>>,
        mnemonic: Zeroizing<String>,
        birthday_height: u64,
        password: Zeroizing<String>,
        passphrase: Zeroizing<String>,
    ) {
        if network.is_prelaunch_locked() {
            self.log("security", MAINNET_PRELAUNCH_LOCK_MESSAGE);
            self.emit(BackendEvent::Error(
                MAINNET_PRELAUNCH_LOCK_MESSAGE.to_string(),
            ));
            return;
        }
        match restore_wallet(
            &self.data_dir,
            mnemonic,
            birthday_height,
            password,
            network,
            passphrase,
        ) {
            Ok(session) => {
                self.apply_connection_settings(network, connection_mode, remote_url, remote_token);
                let snapshot = match session.snapshot() {
                    Ok(s) => s,
                    Err(err) => {
                        self.emit(BackendEvent::Error(sanitize_bounded(&err, 256)));
                        return;
                    }
                };
                let history = session.history(HISTORY_DISPLAY_LIMIT).unwrap_or_default();
                self.wallet = Some(session);
                self.log(
                    "wallet",
                    &format!(
                        "restored {} wallet from mnemonic (birthday={})",
                        network.as_str(),
                        birthday_height
                    ),
                );
                self.emit(BackendEvent::WalletUnlocked {
                    snapshot,
                    history,
                    config: self.config.clone(),
                });
                self.ensure_connection_ready();
                self.cmd_refresh_status();
            }
            Err(error) => {
                let clean = sanitize_bounded(&error, 256);
                self.log("wallet", &format!("restore failed: {clean}"));
                self.emit(BackendEvent::Error(clean));
            }
        }
    }

    fn cmd_unlock_wallet(&mut self, password: Zeroizing<String>) {
        match open_wallet(&self.data_dir, password) {
            Ok(session) => {
                let wallet_network = session.network();
                if self.config.network != wallet_network {
                    self.config.network = wallet_network;
                    let _ = self.config.save(&self.data_dir);
                }
                let snapshot = match session.snapshot() {
                    Ok(s) => s,
                    Err(err) => {
                        self.emit(BackendEvent::Error(sanitize_bounded(&err, 256)));
                        return;
                    }
                };
                let history = session.history(HISTORY_DISPLAY_LIMIT).unwrap_or_default();
                self.wallet = Some(session);
                self.log(
                    "wallet",
                    &format!("unlocked {} wallet", wallet_network.as_str()),
                );
                self.emit(BackendEvent::WalletUnlocked {
                    snapshot,
                    history,
                    config: self.config.clone(),
                });
                self.ensure_connection_ready();
                self.cmd_refresh_status();
            }
            Err(error) => {
                let clean = sanitize_bounded(&error, 256);
                self.log("wallet", &format!("unlock failed: {clean}"));
                self.emit(BackendEvent::Error(clean));
            }
        }
    }

    fn cmd_lock_wallet(&mut self) {
        // Stop miner (it holds receive payout info) and drop WalletSession so
        // every in-memory key/mnemonic/passphrase is zeroized immediately.
        self.stop_miner_internal();
        self.wallet = None;
        self.log("security", "wallet locked; in-memory keys zeroized");
        self.emit_miner_status();
        self.emit(BackendEvent::WalletLocked);
    }

    fn cmd_set_connection_config(
        &mut self,
        connection_mode: ConnectionMode,
        prune_mode: PruneChoice,
        remote_url: String,
        remote_token: Option<Zeroizing<String>>,
    ) {
        let mode_changed = self.config.connection_mode != connection_mode;
        let prune_changed = self.config.prune_mode != prune_mode;

        self.config.connection_mode = connection_mode;
        self.config.prune_mode = prune_mode;
        if !remote_url.trim().is_empty() {
            self.config.remote_rpc_url = sanitize_bounded(remote_url.trim(), 256);
        }
        if let Some(tok) = remote_token {
            let trimmed = tok.trim().to_string();
            if trimmed.is_empty() {
                self.remote_token = None;
                let _ = std::fs::remove_file(remote_token_path(&self.data_dir));
            } else {
                let z = Zeroizing::new(trimmed);
                let _ = save_token_file_0600(&remote_token_path(&self.data_dir), &z);
                self.remote_token = Some(z);
            }
        }
        let _ = self.config.save(&self.data_dir);
        self.emit(BackendEvent::ConfigUpdated(self.config.clone()));

        if connection_mode == ConnectionMode::Remote {
            // Wallet-Only Remote Mode runs ZERO local NodeV1, gateway, or miner.
            self.stop_miner_internal();
            self.stop_gateway_internal();
            self.stop_local_node_internal();
            self.log(
                "node",
                &format!(
                    "switched to Wallet-Only Remote Mode ({})",
                    self.config.remote_rpc_url
                ),
            );
        } else if mode_changed || prune_changed || self.local_node.is_none() {
            self.stop_miner_internal();
            self.stop_gateway_internal();
            self.stop_local_node_internal();
            self.ensure_connection_ready();
        }
        self.cmd_refresh_status();
    }

    fn ensure_connection_ready(&mut self) {
        if self.config.connection_mode != ConnectionMode::Local {
            return;
        }
        let target_network = self
            .wallet
            .as_ref()
            .map(WalletSession::network)
            .unwrap_or(self.config.network);
        if target_network.is_prelaunch_locked() {
            self.stop_miner_internal();
            self.stop_gateway_internal();
            self.stop_local_node_internal();
            self.log("security", MAINNET_PRELAUNCH_LOCK_MESSAGE);
            self.emit(BackendEvent::Error(
                MAINNET_PRELAUNCH_LOCK_MESSAGE.to_string(),
            ));
            return;
        }
        let target_prune = self.config.prune_mode;
        if let Some(running) = &self.local_node {
            if running.network == target_network && running.prune_mode == target_prune {
                return;
            }
        }
        self.stop_miner_internal();
        self.stop_gateway_internal();
        self.stop_local_node_internal();

        self.emit(BackendEvent::NodeStarting(format!(
            "Starting embedded NodeV1 ({}, prune={})...",
            target_network.as_str(),
            target_prune.short_name()
        )));
        match self.start_local_node(target_network, target_prune) {
            Ok(running) => {
                let addr = running.rpc_addr;
                self.local_node = Some(running);
                self.log(
                    "node",
                    &format!(
                        "embedded NodeV1 started (network={}, prune={}, rpc={})",
                        target_network.as_str(),
                        target_prune.short_name(),
                        addr
                    ),
                );
                if self.config.public_gateway_enabled {
                    let bind = self.config.public_gateway_bind.clone();
                    let req_tok = self.config.public_gateway_require_token;
                    self.cmd_toggle_gateway(true, bind, req_tok, false);
                }
            }
            Err(error) => {
                let clean = sanitize_bounded(&error, 256);
                self.log("node", &format!("embedded node start failed: {clean}"));
                self.emit(BackendEvent::Error(clean));
            }
        }
    }

    fn start_local_node(
        &self,
        network: NetworkKind,
        prune_choice: PruneChoice,
    ) -> Result<RunningLocalNode, String> {
        if network.is_prelaunch_locked() {
            return Err(MAINNET_PRELAUNCH_LOCK_MESSAGE.to_string());
        }
        let chain_id = self
            .wallet
            .as_ref()
            .map(WalletSession::chain_id)
            .unwrap_or(network.chain_id()?);
        let db_path = node_db_path(&self.data_dir, network);
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| format!("cannot create node db directory: {error}"))?;
        }
        let prune_mode = prune_choice.to_storage_mode();

        // Always generate an in-process internal loopback admin token; never
        // expose it in UI, config, or logs.
        let admin_token = Arc::new(
            BearerToken::generate()
                .map_err(|_| "cannot generate internal node RPC bearer token".to_string())?,
        );
        let mut rpc = RpcConfig::default();
        rpc.bind_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        rpc.allow_non_loopback = false;
        rpc.bearer_token = Some(Arc::clone(&admin_token));

        let mut node_cfg = NodeV1Config::new(network.chain_name(), chain_id, &db_path);
        node_cfg.prune_mode = prune_mode;
        node_cfg.genesis_time = Some(gram_pow::GENESIS_TIME);
        node_cfg.rpc = rpc;

        // Configure optional P2P from gui-config / ecosystem bootstrap peers.
        let peer_strings = if !self.config.bootstrap_peers.is_empty() {
            &self.config.bootstrap_peers
        } else {
            &self.ecosystem.bootstrap_peers
        };
        let mut seeds: Vec<SocketAddr> = Vec::new();
        for raw in peer_strings {
            if let Ok(mut resolved) = raw.trim().to_socket_addrs() {
                if let Some(addr) = resolved.next() {
                    seeds.push(addr);
                }
            }
        }
        let p2p_listen: Option<SocketAddr> = self
            .config
            .p2p_listen
            .as_deref()
            .and_then(|text| text.trim().parse().ok());

        if p2p_listen.is_some() || !seeds.is_empty() {
            let mut pre = Storage::open_with_prune(&db_path, chain_id, None, prune_mode)
                .map_err(|error| format!("node storage open failed: {error}"))?;
            if !pre
                .initialized()
                .map_err(|error| format!("node storage check failed: {error}"))?
            {
                pre.mine_genesis_once(gram_pow::GENESIS_TIME)
                    .map_err(|error| format!("genesis initialization failed: {error}"))?;
            }
            let header = pre
                .genesis_header()
                .map_err(|error| format!("genesis header read failed: {error}"))?;
            drop(pre);
            let mut p2p = P2pConfig::new(chain_id, header.encode());
            p2p.listen = p2p_listen;
            p2p.seeds = seeds;
            node_cfg.p2p = Some(p2p);
        }

        node_cfg
            .validate()
            .map_err(|error| format!("invalid node configuration: {error}"))?;
        let mut node = NodeV1::open(node_cfg, Arc::new(SystemClock)).map_err(|error| {
            let msg = error.to_string();
            if msg.contains("PruneMode") || msg.contains("prune") {
                format!(
                    "node prune mode mismatch on '{}': existing chain DB uses a different prune mode ({msg})",
                    db_path.display()
                )
            } else {
                format!("cannot open embedded NodeV1: {msg}")
            }
        })?;
        node.start()
            .map_err(|error| format!("cannot start embedded NodeV1: {error}"))?;
        let rpc_addr = node
            .local_rpc_addr()
            .ok_or_else(|| "embedded NodeV1 did not expose a loopback RPC address".to_string())?;
        Ok(RunningLocalNode {
            node,
            rpc_addr,
            admin_token,
            network,
            prune_mode: prune_choice,
        })
    }

    fn stop_local_node_internal(&mut self) {
        if let Some(node) = self.local_node.take() {
            node.shutdown();
        }
    }

    fn cmd_toggle_gateway(
        &mut self,
        enable: bool,
        bind_addr_text: String,
        require_token: bool,
        regenerate_token: bool,
    ) {
        let clean_bind = sanitize_bounded(bind_addr_text.trim(), 128);
        if !clean_bind.is_empty() {
            self.config.public_gateway_bind = clean_bind.clone();
        }
        self.config.public_gateway_require_token = require_token;
        self.config.public_gateway_enabled = enable;
        let _ = self.config.save(&self.data_dir);
        self.emit(BackendEvent::ConfigUpdated(self.config.clone()));

        if !enable {
            self.stop_gateway_internal();
            self.log("gateway", "public mobile/remote wallet RPC gateway stopped");
            self.emit_gateway_status(None);
            return;
        }

        let active_network = self
            .wallet
            .as_ref()
            .map(WalletSession::network)
            .unwrap_or(self.config.network);
        if active_network.is_prelaunch_locked() {
            self.config.public_gateway_enabled = false;
            let _ = self.config.save(&self.data_dir);
            let msg = MAINNET_PRELAUNCH_LOCK_MESSAGE.to_string();
            self.emit_gateway_status(Some(msg.clone()));
            self.emit(BackendEvent::Error(msg));
            return;
        }

        if self.config.connection_mode != ConnectionMode::Local {
            self.config.public_gateway_enabled = false;
            let _ = self.config.save(&self.data_dir);
            let msg = "public wallet RPC gateway requires Embedded Local Node mode".to_string();
            self.emit_gateway_status(Some(msg.clone()));
            self.emit(BackendEvent::Error(msg));
            return;
        }
        self.ensure_connection_ready();
        if self.local_node.is_none() {
            let msg = "embedded local node is not running; cannot start public gateway".to_string();
            self.emit_gateway_status(Some(msg.clone()));
            self.emit(BackendEvent::Error(msg));
            return;
        }

        let bind_addr: SocketAddr = match self.config.public_gateway_bind.parse::<SocketAddr>() {
            Ok(addr) => addr,
            Err(_) => {
                let msg = format!(
                    "invalid gateway bind address '{}' (expected ip:port, e.g. 127.0.0.1:8546 or 0.0.0.0:8546)",
                    self.config.public_gateway_bind
                );
                self.emit_gateway_status(Some(msg.clone()));
                self.emit(BackendEvent::Error(msg));
                return;
            }
        };

        // Stop any previous instance cleanly before starting the new bind/token.
        self.stop_gateway_internal();
        let Some(local) = &self.local_node else {
            return;
        };

        let token_path = public_gateway_token_path(&self.data_dir);
        let (public_token_obj, token_plain): (Option<Arc<PublicWalletRpcToken>>, Option<Zeroizing<String>>) =
            if require_token {
                let existing = if regenerate_token {
                    None
                } else {
                    load_optional_token_file(&token_path)
                };
                let token_str = match existing {
                    Some(tok) if tok.len() >= 32 && tok.len() <= 1024 => tok,
                    _ => match generate_random_hex_token_32() {
                        Ok(tok) => {
                            if let Err(err) = save_token_file_0600(&token_path, &tok) {
                                self.emit_gateway_status(Some(err.clone()));
                                self.emit(BackendEvent::Error(err));
                                return;
                            }
                            tok
                        }
                        Err(err) => {
                            self.emit_gateway_status(Some(err.clone()));
                            self.emit(BackendEvent::Error(err));
                            return;
                        }
                    },
                };
                match PublicWalletRpcToken::from_bytes(token_str.as_bytes()) {
                    Ok(pub_tok) => {
                        if pub_tok.matches_bearer(local.admin_token.as_ref()) {
                            let err = "generated public token collided with internal admin token; retry".to_string();
                            self.emit_gateway_status(Some(err.clone()));
                            self.emit(BackendEvent::Error(err));
                            return;
                        }
                        (Some(Arc::new(pub_tok)), Some(token_str))
                    }
                    Err(err) => {
                        let msg = sanitize_bounded(&err.to_string(), 256);
                        self.emit_gateway_status(Some(msg.clone()));
                        self.emit(BackendEvent::Error(msg));
                        return;
                    }
                }
            } else {
                (None, None)
            };

        let mut gw_cfg = PublicWalletRpcConfig::new(
            bind_addr,
            local.rpc_addr,
            Arc::clone(&local.admin_token),
        );
        gw_cfg.public_token = public_token_obj;

        match PublicWalletRpcHandle::start(gw_cfg) {
            Ok(handle) => {
                let actual_addr = handle.local_addr();
                let warning = non_loopback_warning(actual_addr).map(|w| sanitize_bounded(&w, 256));
                self.public_gateway = Some(RunningPublicGateway {
                    handle,
                    bind_addr: actual_addr,
                    token: token_plain,
                    token_path,
                    warning,
                });
                self.log(
                    "gateway",
                    &format!(
                        "V1-7a public wallet RPC gateway started on http://{actual_addr} (token_auth={require_token})"
                    ),
                );
                self.emit_gateway_status(None);
            }
            Err(error) => {
                self.config.public_gateway_enabled = false;
                let _ = self.config.save(&self.data_dir);
                let msg = sanitize_bounded(&error.to_string(), 256);
                self.log("gateway", &format!("gateway start failed: {msg}"));
                self.emit_gateway_status(Some(msg.clone()));
                self.emit(BackendEvent::Error(msg));
            }
        }
    }

    fn stop_gateway_internal(&mut self) {
        if let Some(gw) = self.public_gateway.take() {
            gw.shutdown();
        }
    }

    fn emit_gateway_status(&self, last_error: Option<String>) {
        let network = self
            .wallet
            .as_ref()
            .map(WalletSession::network)
            .unwrap_or(self.config.network);
        let snap = match &self.public_gateway {
            Some(gw) => {
                let listen_url = format!("http://{}/rpc", gw.bind_addr);
                let pairing = match &gw.token {
                    Some(tok) => json!({
                        "protocol": "gram-public-wallet-rpc/1",
                        "url": listen_url,
                        "network": network.as_str(),
                        "bearer_token": tok.as_str(),
                    })
                    .to_string(),
                    None => json!({
                        "protocol": "gram-public-wallet-rpc/1",
                        "url": listen_url,
                        "network": network.as_str(),
                    })
                    .to_string(),
                };
                GatewayStatusSnapshot {
                    running: true,
                    bind_addr: gw.bind_addr.to_string(),
                    listen_url,
                    token_protected: gw.token.is_some(),
                    token_file_path: gw.token_path.display().to_string(),
                    pairing_payload: pairing,
                    non_loopback_warning: gw.warning.clone(),
                    last_error,
                }
            }
            None => GatewayStatusSnapshot {
                running: false,
                bind_addr: self.config.public_gateway_bind.clone(),
                listen_url: String::new(),
                token_protected: self.config.public_gateway_require_token,
                token_file_path: public_gateway_token_path(&self.data_dir)
                    .display()
                    .to_string(),
                pairing_payload: String::new(),
                non_loopback_warning: None,
                last_error,
            },
        };
        self.emit(BackendEvent::GatewayStatus(snap));
    }

    fn cmd_start_miner(&mut self, threads: usize) {
        let active_network = self
            .wallet
            .as_ref()
            .map(WalletSession::network)
            .unwrap_or(self.config.network);
        if active_network.is_prelaunch_locked() {
            let msg = MAINNET_PRELAUNCH_LOCK_MESSAGE.to_string();
            self.log("miner", &msg);
            self.emit_miner_status();
            self.emit(BackendEvent::Error(msg));
            return;
        }
        if self.config.connection_mode != ConnectionMode::Local {
            let msg =
                "CPU mining is disabled in Wallet-Only Remote Mode (switch to Embedded Local Node to solo mine)"
                    .to_string();
            self.log("miner", &msg);
            self.emit_miner_status();
            self.emit(BackendEvent::Error(msg));
            return;
        }
        let Some(wallet) = &self.wallet else {
            let msg = "unlock a wallet before starting the CPU miner".to_string();
            self.emit(BackendEvent::Error(msg));
            return;
        };
        let payout_address = match wallet.primary_address() {
            Ok(addr) => addr,
            Err(err) => {
                self.emit(BackendEvent::Error(sanitize_bounded(&err, 256)));
                return;
            }
        };
        self.ensure_connection_ready();
        if self.local_node.is_none() {
            let msg = "embedded local node is not running; cannot start CPU miner".to_string();
            self.emit(BackendEvent::Error(msg));
            return;
        }

        let clamped_threads = threads.clamp(1, gram_miner::MAX_THREADS);
        self.config.miner_threads = clamped_threads;
        let _ = self.config.save(&self.data_dir);
        self.emit(BackendEvent::ConfigUpdated(self.config.clone()));

        self.stop_miner_internal();
        let Some(local) = &self.local_node else {
            return;
        };

        let payout_spec = match PayoutSpec::parse(&payout_address) {
            Ok(spec) => spec,
            Err(err) => {
                let msg = sanitize_bounded(&format!("invalid miner payout address: {err}"), 256);
                self.emit(BackendEvent::Error(msg));
                return;
            }
        };
        let solo_cfg = SoloConfig::new(local.rpc_addr, vec![payout_spec])
            .with_token(Arc::clone(&local.admin_token))
            .with_threads(clamped_threads)
            .with_tip_poll_interval(Duration::from_millis(500));

        let mut miner = match SoloMiner::new(solo_cfg) {
            Ok(m) => m,
            Err(err) => {
                let msg = sanitize_bounded(&format!("cannot initialize CPU miner: {err}"), 256);
                self.log("miner", &msg);
                self.emit(BackendEvent::Error(msg));
                return;
            }
        };
        let metrics = miner.metrics();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let last_error = Arc::new(Mutex::new(None::<String>));
        let err_thread = Arc::clone(&last_error);

        let join = match thread::Builder::new()
            .name("gram-gui-miner".to_string())
            .spawn(move || {
                if let Err(err) = miner.run(&stop_thread) {
                    let clean = sanitize_bounded(&err.to_string(), 256);
                    let mut guard = err_thread
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    *guard = Some(clean);
                }
            }) {
            Ok(h) => h,
            Err(err) => {
                let msg = format!("cannot spawn CPU miner thread: {err}");
                self.emit(BackendEvent::Error(msg));
                return;
            }
        };

        self.miner = Some(RunningMiner {
            stop,
            metrics,
            threads: clamped_threads,
            payout_address: payout_address.clone(),
            last_error,
            join: Some(join),
        });
        self.log(
            "miner",
            &format!("started solo CPU miner ({clamped_threads} threads)"),
        );
        self.emit_miner_status();
    }

    fn stop_miner_internal(&mut self) {
        if let Some(miner) = self.miner.take() {
            miner.stop_and_join();
        }
    }

    fn emit_miner_status(&self) {
        let active_network = self
            .wallet
            .as_ref()
            .map(WalletSession::network)
            .unwrap_or(self.config.network);
        let mainnet_locked = active_network.is_prelaunch_locked();
        let available = self.config.connection_mode == ConnectionMode::Local && !mainnet_locked;
        let unavailable_reason = if mainnet_locked {
            Some(MAINNET_PRELAUNCH_LOCK_MESSAGE.to_string())
        } else if self.config.connection_mode != ConnectionMode::Local {
            Some("CPU mining requires an Embedded Local Node. In Wallet-Only Remote Mode, admin and mining RPCs are disabled by design.".to_string())
        } else if self.wallet.is_none() {
            Some("Unlock a wallet to set the solo mining payout address.".to_string())
        } else {
            None
        };
        let snap = match &self.miner {
            Some(running) => {
                let m = running.metrics.snapshot();
                let err = running
                    .last_error
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                MinerStatusSnapshot {
                    running: !running.stop.load(Ordering::Acquire),
                    available_in_mode: available,
                    unavailable_reason,
                    threads: running.threads,
                    hashrate_hps: m.hashrate_hps,
                    hashes_total: m.hashes_total,
                    shares_accepted: m.shares_accepted,
                    shares_rejected: m.shares_rejected,
                    blocks_found: m.blocks_found,
                    active_job_id: m.active_job_id.map(|j| sanitize_bounded(&j, 64)),
                    payout_address: Some(running.payout_address.clone()),
                    last_error: err,
                }
            }
            None => MinerStatusSnapshot {
                running: false,
                available_in_mode: available,
                unavailable_reason,
                threads: self.config.miner_threads,
                hashrate_hps: 0.0,
                hashes_total: 0,
                shares_accepted: 0,
                shares_rejected: 0,
                blocks_found: 0,
                active_job_id: None,
                payout_address: self
                    .wallet
                    .as_ref()
                    .and_then(|w| w.primary_address().ok()),
                last_error: None,
            },
        };
        self.emit(BackendEvent::MinerStatus(snap));
    }

    fn build_transport(&self) -> Result<WalletRpcTransport, String> {
        match self.config.connection_mode {
            ConnectionMode::Local => {
                let local = self
                    .local_node
                    .as_ref()
                    .ok_or_else(|| "embedded local node is not running".to_string())?;
                Ok(WalletRpcTransport::local(
                    local.rpc_addr,
                    Arc::clone(&local.admin_token),
                ))
            }
            ConnectionMode::Remote => WalletRpcTransport::remote(
                &self.config.remote_rpc_url,
                self.remote_token.as_deref().map(String::as_str),
            ),
        }
    }

    fn cmd_sync_wallet(&mut self) {
        if self.config.connection_mode == ConnectionMode::Local && self.local_node.is_none() {
            self.ensure_connection_ready();
        }
        let mut transport = match self.build_transport() {
            Ok(t) => t,
            Err(err) => {
                let clean = sanitize_bounded(&err, 256);
                self.log("sync", &format!("sync unavailable: {clean}"));
                self.emit(BackendEvent::Error(clean));
                return;
            }
        };
        let Some(wallet) = self.wallet.as_mut() else {
            self.emit(BackendEvent::Error("wallet is locked".to_string()));
            return;
        };
        let evt_tx = self.evt_tx.clone();
        match wallet.sync_with_transport(&mut transport, |synced, target| {
            let _ = evt_tx.send(BackendEvent::SyncProgress {
                synced_height: synced,
                target_height: target,
            });
        }) {
            Ok((scanned, synced_height, reorgs)) => {
                let snapshot = match wallet.snapshot() {
                    Ok(s) => s,
                    Err(err) => {
                        self.emit(BackendEvent::Error(sanitize_bounded(&err, 256)));
                        return;
                    }
                };
                let history = wallet.history(HISTORY_DISPLAY_LIMIT).unwrap_or_default();
                if scanned > 0 || reorgs > 0 {
                    self.log(
                        "sync",
                        &format!(
                            "synced to height {synced_height} (+{scanned} blocks, reorgs={reorgs})"
                        ),
                    );
                }
                self.emit(BackendEvent::SyncFinished {
                    scanned_blocks: scanned,
                    synced_height,
                    reorgs,
                    snapshot,
                    history,
                });
            }
            Err(err) => {
                let clean = sanitize_bounded(&err, 256);
                self.log("sync", &format!("sync failed: {clean}"));
                self.emit(BackendEvent::Error(clean));
            }
        }
        self.cmd_refresh_status();
    }

    fn cmd_preview_send(
        &mut self,
        recipient: &str,
        amount_atoms: u64,
        fee_atoms: u64,
        memo: &str,
    ) {
        let Some(wallet) = &self.wallet else {
            self.emit(BackendEvent::Error("wallet is locked".to_string()));
            return;
        };
        match wallet.preview_send(recipient, amount_atoms, fee_atoms, memo) {
            Ok(preview) => self.emit(BackendEvent::SendPreviewReady(preview)),
            Err(err) => {
                let clean = sanitize_bounded(&err, 256);
                self.log("send", &format!("preview rejected: {clean}"));
                self.emit(BackendEvent::Error(clean));
            }
        }
    }

    fn cmd_execute_send(
        &mut self,
        recipient: &str,
        amount_atoms: u64,
        fee_atoms: u64,
        memo: &str,
    ) {
        if self.config.connection_mode == ConnectionMode::Local && self.local_node.is_none() {
            self.ensure_connection_ready();
        }
        let mut transport = match self.build_transport() {
            Ok(t) => t,
            Err(err) => {
                let clean = sanitize_bounded(&err, 256);
                self.emit(BackendEvent::Error(clean));
                return;
            }
        };
        let Some(wallet) = self.wallet.as_mut() else {
            self.emit(BackendEvent::Error("wallet is locked".to_string()));
            return;
        };
        let evt_tx = self.evt_tx.clone();
        match wallet.execute_send(
            &mut transport,
            recipient,
            amount_atoms,
            fee_atoms,
            memo,
            |stage, fraction| {
                let _ = evt_tx.send(BackendEvent::SendProgress {
                    stage: stage.to_string(),
                    fraction,
                });
            },
        ) {
            Ok(outcome) => {
                let snapshot = match wallet.snapshot() {
                    Ok(s) => s,
                    Err(err) => {
                        self.emit(BackendEvent::Error(sanitize_bounded(&err, 256)));
                        return;
                    }
                };
                let history = wallet.history(HISTORY_DISPLAY_LIMIT).unwrap_or_default();
                self.log(
                    "send",
                    &format!(
                        "broadcast tx {} (amount={} atoms, fee={} atoms)",
                        &outcome.txid_hex[..16.min(outcome.txid_hex.len())],
                        outcome.amount_atoms,
                        outcome.fee_atoms
                    ),
                );
                self.emit(BackendEvent::SendCompleted {
                    outcome,
                    snapshot,
                    history,
                });
            }
            Err(err) => {
                let clean = sanitize_bounded(&err, 256);
                self.log("send", &format!("send failed: {clean}"));
                self.emit(BackendEvent::Error(clean));
            }
        }
    }

    fn cmd_inspect_transaction(&mut self, txid_hex: &str) {
        let mut transport = self.build_transport().ok();
        let Some(wallet) = &self.wallet else {
            self.emit(BackendEvent::Error("wallet is locked".to_string()));
            return;
        };
        let initial = match wallet.tx_detail(txid_hex, None, None) {
            Ok(detail) => detail,
            Err(err) => {
                self.emit(BackendEvent::Error(sanitize_bounded(&err, 256)));
                return;
            }
        };

        // Enrich block hash and timestamp via `getblockheader` (allowed on both
        // embedded local nodes and V1-7a public remote nodes; survives all prune modes).
        let final_detail = if initial.confirmed
            && (initial.block_hash_hex.is_none() || initial.block_timestamp.is_none())
        {
            if let Some(ref mut tr) = transport {
                if let Ok(hdr) = tr.call_wallet_method("getblockheader", json!([initial.height, true]))
                {
                    let rpc_hash = hdr
                        .get("block_id")
                        .or_else(|| hdr.get("hash"))
                        .and_then(Value::as_str)
                        .map(|s| sanitize_bounded(s, 128))
                        .filter(|s| !s.is_empty());
                    let rpc_ts = hdr
                        .get("timestamp")
                        .or_else(|| hdr.get("time"))
                        .and_then(Value::as_u64);
                    wallet
                        .tx_detail(txid_hex, rpc_hash, rpc_ts)
                        .unwrap_or(initial)
                } else {
                    initial
                }
            } else {
                initial
            }
        } else {
            initial
        };

        self.emit(BackendEvent::TxDetailLoaded(final_detail));
    }

    fn cmd_export_payment_proof(&mut self, txid_hex: &str) {
        let mut transport = self.build_transport().ok();
        let Some(wallet) = self.wallet.as_mut() else {
            self.emit(BackendEvent::Error("wallet is locked".to_string()));
            return;
        };
        match wallet.export_payment_proof(txid_hex, transport.as_mut()) {
            Ok(proof_json) => {
                let clean_id = sanitize_bounded(txid_hex.trim(), 128);
                self.log("proof", &format!("exported payment proof for {clean_id}"));
                self.emit(BackendEvent::PaymentProofExported {
                    txid_hex: clean_id,
                    proof_json,
                });
            }
            Err(err) => {
                let clean = sanitize_bounded(&err, 256);
                self.log("proof", &format!("export failed: {clean}"));
                self.emit(BackendEvent::Error(clean));
            }
        }
    }

    fn cmd_verify_payment_proof(&mut self, proof_json: &str, expected_network: NetworkKind) {
        let expected_chain_id = self
            .wallet
            .as_ref()
            .filter(|w| w.network() == expected_network)
            .map(WalletSession::chain_id);
        match verify_payment_proof_offline(proof_json, expected_network, expected_chain_id) {
            Ok(info) => {
                self.log(
                    "proof",
                    &format!(
                        "verified offline payment proof (value={} atoms, memo='{}')",
                        info.value_atoms,
                        sanitize_bounded(&info.memo, 64)
                    ),
                );
                self.emit(BackendEvent::PaymentProofVerified(info));
            }
            Err(err) => {
                let clean = sanitize_bounded(&err, 256);
                self.log("proof", &format!("verification failed: {clean}"));
                self.emit(BackendEvent::Error(clean));
            }
        }
    }

    fn cmd_refresh_status(&mut self) {
        let mut snap = NodeStatusSnapshot {
            connection_mode: self.config.connection_mode,
            local_node_running: self.local_node.is_some(),
            endpoint_label: match self.config.connection_mode {
                ConnectionMode::Local => self
                    .local_node
                    .as_ref()
                    .map(|n| format!("Local NodeV1 ({})", n.rpc_addr))
                    .unwrap_or_else(|| "Embedded Local Node (stopped)".to_string()),
                ConnectionMode::Remote => self.config.remote_rpc_url.clone(),
            },
            prune_mode_label: match self.config.connection_mode {
                ConnectionMode::Local => self.config.prune_mode.short_name().to_string(),
                ConnectionMode::Remote => "remote".to_string(),
            },
            ..NodeStatusSnapshot::default()
        };

        if let Ok(mut transport) = self.build_transport() {
            match transport.call_wallet_method("getblockchaininfo", json!([])) {
                Ok(info) => {
                    snap.connected = true;
                    snap.chain_name = sanitize_bounded(
                        info.get("chain").and_then(Value::as_str).unwrap_or("unknown"),
                        64,
                    );
                    snap.height = info
                        .get("blocks")
                        .and_then(Value::as_u64)
                        .or_else(|| {
                            info.get("tip")
                                .and_then(|t| t.get("height"))
                                .and_then(Value::as_u64)
                        })
                        .unwrap_or(0);
                    snap.headers = info
                        .get("headers")
                        .and_then(Value::as_u64)
                        .unwrap_or(snap.height);
                    snap.best_block_hash = sanitize_bounded(
                        info.get("best_block_hash")
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                        128,
                    );
                    if let Some(mode) = info
                        .get("prune")
                        .and_then(|p| p.get("mode"))
                        .and_then(Value::as_str)
                    {
                        snap.prune_mode_label = sanitize_bounded(mode, 32);
                    }
                }
                Err(err) => {
                    snap.connected = false;
                    snap.last_error = Some(sanitize_bounded(&err, 256));
                }
            }

            if snap.connected {
                if let Ok(mem) = transport.call_wallet_method("getmempoolinfo", json!([])) {
                    snap.mempool_txs = mem.get("size").and_then(Value::as_u64).unwrap_or(0);
                    snap.mempool_bytes = mem.get("bytes").and_then(Value::as_u64).unwrap_or(0);
                    snap.mempool_pending = mem.get("pending").and_then(Value::as_u64).unwrap_or(0);
                }
                if !transport.is_remote() {
                    if let Ok(Value::Array(peers)) = transport.get_peer_info_local_only() {
                        snap.peers_total = peers.len() as u64;
                        for peer in &peers {
                            match peer.get("direction").and_then(Value::as_str) {
                                Some("inbound") => snap.peers_inbound += 1,
                                Some("outbound") => snap.peers_outbound += 1,
                                _ => {}
                            }
                        }
                    }
                }
            }
        }

        self.emit(BackendEvent::NodeStatus(snap));
        self.emit_gateway_status(None);
        self.emit_miner_status();
    }
}

fn generate_random_hex_token_32() -> Result<Zeroizing<String>, String> {
    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::fill(raw.as_mut()).map_err(|_| "OS CSPRNG unavailable".to_string())?;
    Ok(Zeroizing::new(hex::encode(&*raw)))
}

fn save_token_file_0600(path: &Path, token: &Zeroizing<String>) -> Result<(), String> {
    let mut bytes = Zeroizing::new(token.as_bytes().to_vec());
    bytes.push(b'\n');
    write_private_file_replace(path, &bytes)
}

fn load_optional_token_file(path: &Path) -> Option<Zeroizing<String>> {
    if !path.is_file() {
        return None;
    }
    let bytes = Zeroizing::new(read_file_limited(path, 4096).ok()?);
    let text = String::from_utf8(bytes.to_vec()).ok()?;
    let trimmed = text.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(Zeroizing::new(trimmed))
    }
}

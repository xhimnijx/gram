//! Main `iced 0.14` Elm-architecture application state, navigation model,
//! message dispatch, non-blocking event polling, and strict secret zeroization.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use gram_wallet::coinselect::FeeTier;
use iced::widget::{qr_code, text_editor};
use iced::{clipboard, time, window, Element, Subscription, Task, Theme};
use zeroize::{Zeroize, Zeroizing};

use crate::backend::{
    BackendCommand, BackendEvent, BackendHandle, GatewayStatusSnapshot, MinerStatusSnapshot,
    NodeStatusSnapshot,
};
use crate::config::{
    ConnectionMode, GuiConfig, NetworkKind, PruneChoice, UiMode, MAINNET_PRELAUNCH_LOCK_MESSAGE,
};
use crate::sanitize::{sanitize_bounded, ActivityEntry};
use crate::theme;
use crate::views;
use crate::wallet_ops::{
    parse_gram_to_atoms, validate_recipient_address, AddressValidation, SendOutcome, SendPreview,
    TxCategory, TxDetail, TxHistoryRow, VerifiedProofInfo, WalletSnapshot,
};

/// Build version badge displayed in Security & Diagnostics.
pub const APP_VERSION: &str = concat!("gram-gui-v1 ", env!("CARGO_PKG_VERSION"), " (pool_v1)");

/// Navigation tabs across Simple and Advanced modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Receive,
    Send,
    NodeNetwork,
    Miner,
    Proofs,
    Diagnostics,
}

impl Tab {
    pub const SIMPLE_TABS: [Tab; 3] = [Tab::Overview, Tab::Receive, Tab::Send];
    pub const ADVANCED_TABS: [Tab; 7] = [
        Tab::Overview,
        Tab::Receive,
        Tab::Send,
        Tab::NodeNetwork,
        Tab::Miner,
        Tab::Proofs,
        Tab::Diagnostics,
    ];

    pub fn is_advanced_only(self) -> bool {
        matches!(
            self,
            Self::NodeNetwork | Self::Miner | Self::Proofs | Self::Diagnostics
        )
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Receive => "Receive",
            Self::Send => "Send",
            Self::NodeNetwork => "Node & Network",
            Self::Miner => "CPU Miner",
            Self::Proofs => "Payment Proofs",
            Self::Diagnostics => "Security & Diagnostics",
        }
    }

    pub fn visible_for(mode: UiMode) -> &'static [Tab] {
        match mode {
            UiMode::Simple => &Self::SIMPLE_TABS,
            UiMode::Advanced => &Self::ADVANCED_TABS,
        }
    }
}

/// Pure testable navigation helper separating Simple vs Advanced mode transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NavigationState {
    pub ui_mode: UiMode,
    pub active_tab: Tab,
}

impl NavigationState {
    pub fn new(ui_mode: UiMode) -> Self {
        Self {
            ui_mode,
            active_tab: Tab::Overview,
        }
    }

    pub fn visible_tabs(&self) -> &'static [Tab] {
        Tab::visible_for(self.ui_mode)
    }

    pub fn set_ui_mode(&mut self, mode: UiMode) {
        self.ui_mode = mode;
        if mode == UiMode::Simple && self.active_tab.is_advanced_only() {
            self.active_tab = Tab::Overview;
        }
    }

    pub fn select_tab(&mut self, tab: Tab) -> bool {
        if self.ui_mode == UiMode::Simple && tab.is_advanced_only() {
            return false;
        }
        self.active_tab = tab;
        true
    }
}

/// Onboarding / Lock screen flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnboardingMode {
    Unlock,
    Create,
    CreateMnemonicBackup,
    Restore,
}

/// Fee selection option in the Send view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeeSelection {
    Standard,
    Priority,
    Urgent,
    Custom,
}

impl FeeSelection {
    pub fn label(self) -> &'static str {
        match self {
            Self::Standard => "Standard (10,000 atoms)",
            Self::Priority => "Priority (20,000 atoms)",
            Self::Urgent => "Urgent (50,000 atoms)",
            Self::Custom => "Custom atoms",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxFilter {
    All,
    Received,
    Sent,
    Mined,
}

impl TxFilter {
    pub const ALL: [TxFilter; 4] = [Self::All, Self::Received, Self::Sent, Self::Mined];

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Received => "Received",
            Self::Sent => "Sent",
            Self::Mined => "Mined",
        }
    }

    pub fn matches(self, row: &TxHistoryRow) -> bool {
        match self {
            Self::All => true,
            Self::Received => row.category == TxCategory::Received,
            Self::Sent => matches!(row.category, TxCategory::Sent | TxCategory::SelfTransfer),
            Self::Mined => row.category == TxCategory::Mined,
        }
    }
}

/// Pure, deterministic transaction list filter (category pill + case-insensitive
/// TXID / block height / memo search).
pub fn filter_transactions<'a>(
    history: &'a [TxHistoryRow],
    filter: TxFilter,
    query: &str,
) -> Vec<&'a TxHistoryRow> {
    let q = query.trim().to_ascii_lowercase();
    history
        .iter()
        .filter(|row| {
            if !filter.matches(row) {
                return false;
            }
            if q.is_empty() {
                return true;
            }
            row.txid_hex.to_ascii_lowercase().contains(&q)
                || row.height.to_string().contains(&q)
                || row.memo.to_ascii_lowercase().contains(&q)
                || row.category.badge_label().to_ascii_lowercase().contains(&q)
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BannerKind {
    NodeStartup,
    Info,
    Success,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Banner {
    pub kind: BannerKind,
    pub text: String,
}

/// Automatically clears the transient `NodeStartup` banner as soon as the node
/// transitions to Connected/Ready, while leaving non-startup banners untouched.
pub fn reconcile_startup_banner(banner: &mut Option<Banner>, status: &NodeStatusSnapshot) {
    if status.connected
        && matches!(banner.as_ref().map(|b| &b.kind), Some(BannerKind::NodeStartup))
    {
        *banner = None;
    }
}

/// Startup parameters passed from CLI args (`main.rs`) into `GramApp`.
#[derive(Clone, Debug)]
pub struct LaunchOptions {
    pub data_dir: PathBuf,
    pub network_override: Option<NetworkKind>,
}

/// All `iced` UI messages.
#[derive(Clone, Debug)]
pub enum Message {
    Tick,
    WindowCloseRequested(window::Id),
    EscapePressed,

    // Top bar & navigation
    SetUiMode(UiMode),
    SelectTab(Tab),
    LockWallet,
    DismissBanner,
    CopyToClipboard {
        label: String,
        value: String,
    },

    // Transaction history filter, search & Cake Wallet-style inspector
    TxFilterChanged(TxFilter),
    TxSearchChanged(String),
    InspectTransaction(String),
    CloseTxDetail,
    ExportAndCopyPaymentProof(String),
    OpenTxInProofsTab(String),

    // Onboarding & Lock screen
    SwitchOnboarding(OnboardingMode),
    OnboardingNetworkChanged(NetworkKind),
    OnboardingConnectionModeChanged(ConnectionMode),
    OnboardingRemoteUrlChanged(String),
    OnboardingRemoteTokenChanged(String),
    UnlockPasswordChanged(String),
    SubmitUnlock,
    CreatePasswordChanged(String),
    CreatePasswordConfirmChanged(String),
    CreatePassphraseChanged(String),
    SubmitCreateWallet,
    MnemonicAckToggled(bool),
    ConfirmMnemonicSaved,
    RestoreMnemonicChanged(String),
    RestoreBirthdayChanged(String),
    RestorePasswordChanged(String),
    RestorePassphraseChanged(String),
    SubmitRestoreWallet,

    // Wallet sync
    TriggerSync,

    // Send flow
    SendRecipientChanged(String),
    SendAmountChanged(String),
    SendFeeSelectionChanged(FeeSelection),
    SendCustomFeeChanged(String),
    SendMemoChanged(String),
    RequestSendPreview,
    CancelSendModal,
    ConfirmSend,
    ClearSendOutcome,

    // Node & Network (Advanced)
    SettingsConnectionModeChanged(ConnectionMode),
    SettingsPruneModeChanged(PruneChoice),
    SettingsRemoteUrlChanged(String),
    SettingsRemoteTokenChanged(String),
    SelectRemotePreset(usize),
    ApplyConnectionSettings,
    GatewayBindChanged(String),
    GatewayRequireTokenToggled(bool),
    TogglePublicGateway(bool),
    RegenerateGatewayToken,

    // CPU Miner (Advanced)
    MinerThreadsChanged(usize),
    StartMiner,
    StopMiner,

    // Payment Proofs (Advanced)
    ExportTxidInputChanged(String),
    RequestExportPaymentProof(String),
    VerifyNetworkChanged(NetworkKind),
    VerifyProofEditorAction(text_editor::Action),
    SubmitVerifyPaymentProof,
    ClearVerifyResult,
}

/// Root `iced` desktop application state.
pub struct GramApp {
    pub backend: BackendHandle,
    pub config: GuiConfig,
    pub nav: NavigationState,
    pub unlocked: bool,
    pub onboarding: OnboardingMode,
    pub busy_label: Option<String>,
    pub banner: Option<Banner>,

    // Wallet & chain snapshots
    pub wallet_snapshot: Option<WalletSnapshot>,
    pub history: Vec<TxHistoryRow>,
    pub tx_filter: TxFilter,
    pub tx_search: String,
    pub selected_tx_detail: Option<TxDetail>,
    pub loading_tx_detail: bool,
    pub node_status: NodeStatusSnapshot,
    pub gateway_status: GatewayStatusSnapshot,
    pub miner_status: MinerStatusSnapshot,
    pub activity_log: Vec<ActivityEntry>,

    // Live sync & proving indicators
    pub syncing: bool,
    pub sync_current: u64,
    pub sync_target: u64,
    pub proving_stage: Option<(String, f32)>,

    // Cached scannable QR codes (pure-CPU tiny-skia canvas)
    pub receive_qr: Option<qr_code::Data>,
    pub gateway_qr: Option<qr_code::Data>,

    // Onboarding sensitive buffers (all Zeroizing, cleared on Lock/Drop/Continue)
    pub onboard_network: NetworkKind,
    pub onboard_conn_mode: ConnectionMode,
    pub onboard_remote_url: String,
    pub onboard_remote_token: Zeroizing<String>,
    pub unlock_password: Zeroizing<String>,
    pub create_password: Zeroizing<String>,
    pub create_password_confirm: Zeroizing<String>,
    pub create_passphrase: Zeroizing<String>,
    pub created_mnemonic: Option<Zeroizing<String>>,
    pub mnemonic_backed_up: bool,
    pub restore_mnemonic: Zeroizing<String>,
    pub restore_birthday: String,
    pub restore_password: Zeroizing<String>,
    pub restore_passphrase: Zeroizing<String>,

    // Send form & confirmation modal state
    pub send_recipient: String,
    pub send_amount_gram: String,
    pub send_fee_selection: FeeSelection,
    pub send_custom_fee_atoms: String,
    pub send_memo: String,
    pub send_preview_modal: Option<SendPreview>,
    pub last_send_outcome: Option<SendOutcome>,

    // Node & Network settings draft fields
    pub draft_conn_mode: ConnectionMode,
    pub draft_prune_mode: PruneChoice,
    pub draft_remote_url: String,
    pub draft_remote_token: Zeroizing<String>,
    pub draft_gateway_bind: String,
    pub draft_gateway_require_token: bool,

    // Miner draft threads
    pub draft_miner_threads: usize,

    // Payment Proofs view state
    pub export_txid_input: String,
    pub exported_proof_json: Option<String>,
    pub verify_network: NetworkKind,
    pub verify_proof_editor: text_editor::Content,
    pub verified_proof_result: Option<VerifiedProofInfo>,
    copy_next_exported_proof: bool,
    navigate_to_proofs_on_export: bool,

    // Periodic status refresh timer
    last_status_poll: Instant,
    last_auto_sync: Instant,
}

impl Drop for GramApp {
    fn drop(&mut self) {
        self.wipe_sensitive_fields();
        self.backend.shutdown();
    }
}

impl GramApp {
    pub fn boot(options: LaunchOptions) -> (Self, Task<Message>) {
        let backend = BackendHandle::start(options.data_dir, options.network_override)
            .expect("failed to initialize Gram GUI backend");
        let config = backend.initial_config().clone();
        let onboarding = if backend.wallet_present_at_boot() {
            OnboardingMode::Unlock
        } else {
            OnboardingMode::Create
        };
        let nav = NavigationState::new(config.ui_mode);

        let initial_onboard_network = if config.network.is_prelaunch_locked() {
            NetworkKind::Testnet
        } else {
            config.network
        };
        let app = Self {
            onboard_network: initial_onboard_network,
            onboard_conn_mode: config.connection_mode,
            onboard_remote_url: config.remote_rpc_url.clone(),
            draft_conn_mode: config.connection_mode,
            draft_prune_mode: config.prune_mode,
            draft_remote_url: config.remote_rpc_url.clone(),
            draft_gateway_bind: config.public_gateway_bind.clone(),
            draft_gateway_require_token: config.public_gateway_require_token,
            draft_miner_threads: config.miner_threads.max(1),
            verify_network: config.network,
            backend,
            config,
            nav,
            unlocked: false,
            onboarding,
            busy_label: None,
            banner: None,
            wallet_snapshot: None,
            history: Vec::new(),
            tx_filter: TxFilter::All,
            tx_search: String::new(),
            selected_tx_detail: None,
            loading_tx_detail: false,
            node_status: NodeStatusSnapshot::default(),
            gateway_status: GatewayStatusSnapshot::default(),
            miner_status: MinerStatusSnapshot::default(),
            activity_log: Vec::new(),
            syncing: false,
            sync_current: 0,
            sync_target: 0,
            proving_stage: None,
            receive_qr: None,
            gateway_qr: None,
            onboard_remote_token: Zeroizing::new(String::new()),
            unlock_password: Zeroizing::new(String::new()),
            create_password: Zeroizing::new(String::new()),
            create_password_confirm: Zeroizing::new(String::new()),
            create_passphrase: Zeroizing::new(String::new()),
            created_mnemonic: None,
            mnemonic_backed_up: false,
            restore_mnemonic: Zeroizing::new(String::new()),
            restore_birthday: "0".to_string(),
            restore_password: Zeroizing::new(String::new()),
            restore_passphrase: Zeroizing::new(String::new()),
            send_recipient: String::new(),
            send_amount_gram: String::new(),
            send_fee_selection: FeeSelection::Standard,
            send_custom_fee_atoms: FeeTier::Standard.fee().to_string(),
            send_memo: String::new(),
            send_preview_modal: None,
            last_send_outcome: None,
            draft_remote_token: Zeroizing::new(String::new()),
            export_txid_input: String::new(),
            exported_proof_json: None,
            verify_proof_editor: text_editor::Content::new(),
            verified_proof_result: None,
            copy_next_exported_proof: false,
            navigate_to_proofs_on_export: false,
            last_status_poll: Instant::now(),
            last_auto_sync: Instant::now(),
        };
        (app, Task::none())
    }

    pub fn title(&self) -> String {
        let net = self
            .wallet_snapshot
            .as_ref()
            .map(|s| s.network.as_str())
            .unwrap_or(self.config.network.as_str());
        format!("Gram Desktop Wallet — {net}")
    }

    pub fn theme(&self) -> Theme {
        theme::gram_theme()
    }

    pub fn subscription(&self) -> Subscription<Message> {
        Subscription::batch([
            time::every(Duration::from_millis(120)).map(|_| Message::Tick),
            window::close_requests().map(Message::WindowCloseRequested),
            iced::event::listen_with(|event, _status, _id| match event {
                iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
                    key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Escape),
                    ..
                }) => Some(Message::EscapePressed),
                _ => None,
            }),
        ])
    }

    /// Immediately zeroize every in-memory secret string in the UI state.
    pub fn wipe_sensitive_fields(&mut self) {
        self.onboard_remote_token.zeroize();
        self.unlock_password.zeroize();
        self.create_password.zeroize();
        self.create_password_confirm.zeroize();
        self.create_passphrase.zeroize();
        if let Some(mut m) = self.created_mnemonic.take() {
            m.zeroize();
        }
        self.mnemonic_backed_up = false;
        self.restore_mnemonic.zeroize();
        self.restore_password.zeroize();
        self.restore_passphrase.zeroize();
        self.draft_remote_token.zeroize();
        self.send_preview_modal = None;
        self.last_send_outcome = None;
        self.exported_proof_json = None;
        self.selected_tx_detail = None;
        self.loading_tx_detail = false;
        self.tx_search.clear();
        self.tx_filter = TxFilter::All;
        self.copy_next_exported_proof = false;
        self.navigate_to_proofs_on_export = false;
    }

    pub fn current_network(&self) -> NetworkKind {
        self.wallet_snapshot
            .as_ref()
            .map(|s| s.network)
            .unwrap_or(self.config.network)
    }

    pub fn live_recipient_validation(&self) -> AddressValidation {
        validate_recipient_address(&self.send_recipient, self.current_network())
    }

    pub fn selected_fee_atoms(&self) -> Result<u64, String> {
        match self.send_fee_selection {
            FeeSelection::Standard => Ok(FeeTier::Standard.fee()),
            FeeSelection::Priority => Ok(FeeTier::Priority.fee()),
            FeeSelection::Urgent => Ok(FeeTier::Urgent.fee()),
            FeeSelection::Custom => {
                let fee = self
                    .send_custom_fee_atoms
                    .trim()
                    .replace([',', '_'], "")
                    .parse::<u64>()
                    .map_err(|_| "custom fee must be an integer atom count".to_string())?;
                if fee == 0 || fee > u64::from(u32::MAX) {
                    return Err("custom fee must be in 1..=4,294,967,295 atoms".to_string());
                }
                Ok(fee)
            }
        }
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Tick => {
                let task = self.drain_backend_events();
                if self.unlocked && self.proving_stage.is_none() {
                    if self.last_status_poll.elapsed() >= Duration::from_secs(3) {
                        self.last_status_poll = Instant::now();
                        let _ = self.backend.send(BackendCommand::RefreshStatus);
                    }
                    if !self.syncing && self.last_auto_sync.elapsed() >= Duration::from_secs(12) {
                        self.last_auto_sync = Instant::now();
                        self.syncing = true;
                        let _ = self.backend.send(BackendCommand::SyncWallet);
                    }
                }
                task
            }
            Message::WindowCloseRequested(id) => {
                self.wipe_sensitive_fields();
                self.backend.shutdown();
                window::close(id)
            }
            Message::EscapePressed => {
                if self.send_preview_modal.is_some() {
                    self.send_preview_modal = None;
                } else if self.selected_tx_detail.is_some() || self.loading_tx_detail {
                    self.selected_tx_detail = None;
                    self.loading_tx_detail = false;
                }
                Task::none()
            }
            Message::TxFilterChanged(filter) => {
                self.tx_filter = filter;
                Task::none()
            }
            Message::TxSearchChanged(query) => {
                self.tx_search = query;
                Task::none()
            }
            Message::InspectTransaction(txid_hex) => {
                self.loading_tx_detail = true;
                let _ = self
                    .backend
                    .send(BackendCommand::InspectTransaction { txid_hex });
                Task::none()
            }
            Message::CloseTxDetail => {
                self.selected_tx_detail = None;
                self.loading_tx_detail = false;
                Task::none()
            }
            Message::ExportAndCopyPaymentProof(txid) => {
                let target = txid.trim().to_string();
                if target.is_empty() {
                    return Task::none();
                }
                self.export_txid_input = target.clone();
                self.copy_next_exported_proof = true;
                self.navigate_to_proofs_on_export = false;
                let _ = self
                    .backend
                    .send(BackendCommand::ExportPaymentProof { txid_hex: target });
                Task::none()
            }
            Message::OpenTxInProofsTab(txid) => {
                let target = txid.trim().to_string();
                self.selected_tx_detail = None;
                self.loading_tx_detail = false;
                self.nav.set_ui_mode(UiMode::Advanced);
                self.config.ui_mode = UiMode::Advanced;
                let _ = self.backend.send(BackendCommand::SaveUiMode {
                    ui_mode: UiMode::Advanced,
                });
                let _ = self.nav.select_tab(Tab::Proofs);
                if !target.is_empty() {
                    self.export_txid_input = target.clone();
                    self.copy_next_exported_proof = false;
                    self.navigate_to_proofs_on_export = true;
                    let _ = self
                        .backend
                        .send(BackendCommand::ExportPaymentProof { txid_hex: target });
                }
                Task::none()
            }
            Message::SetUiMode(mode) => {
                self.nav.set_ui_mode(mode);
                self.config.ui_mode = mode;
                let _ = self.backend.send(BackendCommand::SaveUiMode { ui_mode: mode });
                Task::none()
            }
            Message::SelectTab(tab) => {
                let _ = self.nav.select_tab(tab);
                Task::none()
            }
            Message::LockWallet => {
                self.wipe_sensitive_fields();
                self.unlocked = false;
                self.wallet_snapshot = None;
                self.history.clear();
                self.receive_qr = None;
                self.proving_stage = None;
                self.syncing = false;
                self.onboarding = OnboardingMode::Unlock;
                let _ = self.backend.send(BackendCommand::LockWallet);
                self.banner = Some(Banner {
                    kind: BannerKind::Info,
                    text: "Wallet locked and in-memory keys zeroized.".to_string(),
                });
                Task::none()
            }
            Message::DismissBanner => {
                self.banner = None;
                Task::none()
            }
            Message::CopyToClipboard { label, value } => {
                self.banner = Some(Banner {
                    kind: BannerKind::Success,
                    text: format!("Copied {} to clipboard.", sanitize_bounded(&label, 48)),
                });
                clipboard::write(value)
            }

            // Onboarding & Lock screen
            Message::SwitchOnboarding(mode) => {
                self.banner = None;
                self.onboarding = mode;
                Task::none()
            }
            Message::OnboardingNetworkChanged(net) => {
                if net.is_prelaunch_locked() {
                    self.set_error(MAINNET_PRELAUNCH_LOCK_MESSAGE);
                    return Task::none();
                }
                self.onboard_network = net;
                self.verify_network = net;
                Task::none()
            }
            Message::OnboardingConnectionModeChanged(mode) => {
                self.onboard_conn_mode = mode;
                Task::none()
            }
            Message::OnboardingRemoteUrlChanged(url) => {
                self.onboard_remote_url = url;
                Task::none()
            }
            Message::OnboardingRemoteTokenChanged(tok) => {
                self.onboard_remote_token = Zeroizing::new(tok);
                Task::none()
            }
            Message::UnlockPasswordChanged(pw) => {
                self.unlock_password = Zeroizing::new(pw);
                Task::none()
            }
            Message::SubmitUnlock => {
                if self.unlock_password.is_empty() {
                    self.set_error("Enter your wallet password.");
                    return Task::none();
                }
                self.busy_label = Some("Unlocking encrypted wallet...".to_string());
                let pw = std::mem::replace(&mut self.unlock_password, Zeroizing::new(String::new()));
                let _ = self.backend.send(BackendCommand::UnlockWallet { password: pw });
                Task::none()
            }
            Message::CreatePasswordChanged(pw) => {
                self.create_password = Zeroizing::new(pw);
                Task::none()
            }
            Message::CreatePasswordConfirmChanged(pw) => {
                self.create_password_confirm = Zeroizing::new(pw);
                Task::none()
            }
            Message::CreatePassphraseChanged(pp) => {
                self.create_passphrase = Zeroizing::new(pp);
                Task::none()
            }
            Message::SubmitCreateWallet => {
                if self.onboard_network.is_prelaunch_locked() {
                    self.set_error(MAINNET_PRELAUNCH_LOCK_MESSAGE);
                    return Task::none();
                }
                if self.create_password.is_empty() {
                    self.set_error("Choose a wallet encryption password.");
                    return Task::none();
                }
                if self.create_password.as_str() != self.create_password_confirm.as_str() {
                    self.set_error("Passwords do not match.");
                    return Task::none();
                }
                self.busy_label = Some("Deriving Argon2id wallet keys...".to_string());
                let pw = std::mem::replace(&mut self.create_password, Zeroizing::new(String::new()));
                self.create_password_confirm.zeroize();
                let pp = std::mem::replace(&mut self.create_passphrase, Zeroizing::new(String::new()));
                let remote_token = if self.onboard_conn_mode == ConnectionMode::Remote
                    && !self.onboard_remote_token.trim().is_empty()
                {
                    Some(std::mem::replace(
                        &mut self.onboard_remote_token,
                        Zeroizing::new(String::new()),
                    ))
                } else {
                    None
                };
                let _ = self.backend.send(BackendCommand::CreateWallet {
                    network: self.onboard_network,
                    connection_mode: self.onboard_conn_mode,
                    remote_url: self.onboard_remote_url.clone(),
                    remote_token,
                    password: pw,
                    passphrase: pp,
                });
                Task::none()
            }
            Message::MnemonicAckToggled(checked) => {
                self.mnemonic_backed_up = checked;
                Task::none()
            }
            Message::ConfirmMnemonicSaved => {
                if !self.mnemonic_backed_up {
                    self.set_error("Confirm you have safely recorded your 25-word recovery phrase first.");
                    return Task::none();
                }
                if let Some(mut m) = self.created_mnemonic.take() {
                    m.zeroize();
                }
                self.mnemonic_backed_up = false;
                self.unlocked = true;
                self.nav.active_tab = Tab::Overview;
                self.syncing = true;
                let _ = self.backend.send(BackendCommand::SyncWallet);
                Task::none()
            }
            Message::RestoreMnemonicChanged(text) => {
                self.restore_mnemonic = Zeroizing::new(text);
                Task::none()
            }
            Message::RestoreBirthdayChanged(text) => {
                self.restore_birthday = text;
                Task::none()
            }
            Message::RestorePasswordChanged(pw) => {
                self.restore_password = Zeroizing::new(pw);
                Task::none()
            }
            Message::RestorePassphraseChanged(pp) => {
                self.restore_passphrase = Zeroizing::new(pp);
                Task::none()
            }
            Message::SubmitRestoreWallet => {
                if self.onboard_network.is_prelaunch_locked() {
                    self.set_error(MAINNET_PRELAUNCH_LOCK_MESSAGE);
                    return Task::none();
                }
                if self.restore_mnemonic.trim().is_empty() {
                    self.set_error("Paste your 25-word (or 24-word) recovery phrase.");
                    return Task::none();
                }
                if self.restore_password.is_empty() {
                    self.set_error("Set an encryption password for the restored wallet.");
                    return Task::none();
                }
                let birthday_height = match self.restore_birthday.trim().parse::<u64>() {
                    Ok(h) => h,
                    Err(_) => {
                        self.set_error("Birthday height must be an unsigned integer (0 for genesis).");
                        return Task::none();
                    }
                };
                self.busy_label = Some("Restoring encrypted wallet...".to_string());
                let mnemonic =
                    std::mem::replace(&mut self.restore_mnemonic, Zeroizing::new(String::new()));
                let password =
                    std::mem::replace(&mut self.restore_password, Zeroizing::new(String::new()));
                let passphrase =
                    std::mem::replace(&mut self.restore_passphrase, Zeroizing::new(String::new()));
                let remote_token = if self.onboard_conn_mode == ConnectionMode::Remote
                    && !self.onboard_remote_token.trim().is_empty()
                {
                    Some(std::mem::replace(
                        &mut self.onboard_remote_token,
                        Zeroizing::new(String::new()),
                    ))
                } else {
                    None
                };
                let _ = self.backend.send(BackendCommand::RestoreWallet {
                    network: self.onboard_network,
                    connection_mode: self.onboard_conn_mode,
                    remote_url: self.onboard_remote_url.clone(),
                    remote_token,
                    mnemonic,
                    birthday_height,
                    password,
                    passphrase,
                });
                Task::none()
            }

            // Sync
            Message::TriggerSync => {
                if !self.syncing && self.proving_stage.is_none() {
                    self.syncing = true;
                    self.last_auto_sync = Instant::now();
                    let _ = self.backend.send(BackendCommand::SyncWallet);
                }
                Task::none()
            }

            // Send flow
            Message::SendRecipientChanged(text) => {
                self.send_recipient = text;
                Task::none()
            }
            Message::SendAmountChanged(text) => {
                self.send_amount_gram = text;
                Task::none()
            }
            Message::SendFeeSelectionChanged(sel) => {
                self.send_fee_selection = sel;
                if sel != FeeSelection::Custom {
                    if let Ok(atoms) = self.selected_fee_atoms() {
                        self.send_custom_fee_atoms = atoms.to_string();
                    }
                }
                Task::none()
            }
            Message::SendCustomFeeChanged(text) => {
                self.send_custom_fee_atoms = text;
                Task::none()
            }
            Message::SendMemoChanged(text) => {
                self.send_memo = text;
                Task::none()
            }
            Message::RequestSendPreview => {
                match self.live_recipient_validation() {
                    AddressValidation::Valid { .. } => {}
                    AddressValidation::Empty => {
                        self.set_error("Enter a recipient Gram address.");
                        return Task::none();
                    }
                    AddressValidation::WrongNetwork { actual, expected } => {
                        self.set_error(&format!(
                            "Cross-network address rejected: recipient is {} ({}) but wallet is {} ({}).",
                            actual.as_str(),
                            actual.address_prefix(),
                            expected.as_str(),
                            expected.address_prefix()
                        ));
                        return Task::none();
                    }
                    AddressValidation::Invalid(msg) => {
                        self.set_error(&msg);
                        return Task::none();
                    }
                }
                let amount_atoms = match parse_gram_to_atoms(&self.send_amount_gram) {
                    Ok(a) => a,
                    Err(err) => {
                        self.set_error(&err);
                        return Task::none();
                    }
                };
                let fee_atoms = match self.selected_fee_atoms() {
                    Ok(f) => f,
                    Err(err) => {
                        self.set_error(&err);
                        return Task::none();
                    }
                };
                if self.send_memo.len() > 88 {
                    self.set_error("Memo exceeds the 88-byte UTF-8 maximum.");
                    return Task::none();
                }
                let _ = self.backend.send(BackendCommand::PreviewSend {
                    recipient: self.send_recipient.trim().to_string(),
                    amount_atoms,
                    fee_atoms,
                    memo: self.send_memo.clone(),
                });
                Task::none()
            }
            Message::CancelSendModal => {
                self.send_preview_modal = None;
                Task::none()
            }
            Message::ConfirmSend => {
                let Some(preview) = self.send_preview_modal.take() else {
                    return Task::none();
                };
                self.proving_stage = Some((
                    "Generating quantum-safe STARK proof...".to_string(),
                    0.10,
                ));
                self.last_send_outcome = None;
                let _ = self.backend.send(BackendCommand::ExecuteSend {
                    recipient: preview.recipient_address,
                    amount_atoms: preview.amount_atoms,
                    fee_atoms: preview.fee_atoms,
                    memo: preview.memo,
                });
                Task::none()
            }
            Message::ClearSendOutcome => {
                self.last_send_outcome = None;
                Task::none()
            }

            // Node & Network settings
            Message::SettingsConnectionModeChanged(mode) => {
                self.draft_conn_mode = mode;
                Task::none()
            }
            Message::SettingsPruneModeChanged(prune) => {
                self.draft_prune_mode = prune;
                Task::none()
            }
            Message::SettingsRemoteUrlChanged(url) => {
                self.draft_remote_url = url;
                Task::none()
            }
            Message::SettingsRemoteTokenChanged(tok) => {
                self.draft_remote_token = Zeroizing::new(tok);
                Task::none()
            }
            Message::SelectRemotePreset(idx) => {
                if let Some(preset) = self.backend.ecosystem().remote_nodes.get(idx) {
                    self.draft_remote_url = preset.url.clone();
                }
                Task::none()
            }
            Message::ApplyConnectionSettings => {
                let tok = if self.draft_remote_token.is_empty() {
                    None
                } else {
                    Some(std::mem::replace(
                        &mut self.draft_remote_token,
                        Zeroizing::new(String::new()),
                    ))
                };
                self.busy_label = Some("Applying node connection settings...".to_string());
                let _ = self.backend.send(BackendCommand::SetConnectionConfig {
                    connection_mode: self.draft_conn_mode,
                    prune_mode: self.draft_prune_mode,
                    remote_url: self.draft_remote_url.clone(),
                    remote_token: tok,
                });
                Task::none()
            }
            Message::GatewayBindChanged(bind) => {
                self.draft_gateway_bind = bind;
                Task::none()
            }
            Message::GatewayRequireTokenToggled(req) => {
                self.draft_gateway_require_token = req;
                Task::none()
            }
            Message::TogglePublicGateway(enable) => {
                let _ = self.backend.send(BackendCommand::TogglePublicGateway {
                    enable,
                    bind_addr: self.draft_gateway_bind.clone(),
                    require_token: self.draft_gateway_require_token,
                    regenerate_token: false,
                });
                Task::none()
            }
            Message::RegenerateGatewayToken => {
                let _ = self.backend.send(BackendCommand::TogglePublicGateway {
                    enable: true,
                    bind_addr: self.draft_gateway_bind.clone(),
                    require_token: true,
                    regenerate_token: true,
                });
                Task::none()
            }

            // CPU Miner
            Message::MinerThreadsChanged(threads) => {
                self.draft_miner_threads = threads.clamp(1, gram_miner::MAX_THREADS);
                Task::none()
            }
            Message::StartMiner => {
                let _ = self.backend.send(BackendCommand::StartMiner {
                    threads: self.draft_miner_threads,
                });
                Task::none()
            }
            Message::StopMiner => {
                let _ = self.backend.send(BackendCommand::StopMiner);
                Task::none()
            }

            // Payment Proofs
            Message::ExportTxidInputChanged(text) => {
                self.export_txid_input = text;
                Task::none()
            }
            Message::RequestExportPaymentProof(txid) => {
                let target = if txid.trim().is_empty() {
                    self.export_txid_input.trim().to_string()
                } else {
                    self.export_txid_input = txid.trim().to_string();
                    txid.trim().to_string()
                };
                if target.is_empty() {
                    self.set_error("Enter or select a sent transaction ID to export.");
                    return Task::none();
                }
                self.copy_next_exported_proof = false;
                self.navigate_to_proofs_on_export = true;
                let _ = self
                    .backend
                    .send(BackendCommand::ExportPaymentProof { txid_hex: target });
                Task::none()
            }
            Message::VerifyNetworkChanged(net) => {
                self.verify_network = net;
                Task::none()
            }
            Message::VerifyProofEditorAction(action) => {
                self.verify_proof_editor.perform(action);
                Task::none()
            }
            Message::SubmitVerifyPaymentProof => {
                let text = self.verify_proof_editor.text();
                if text.trim().is_empty() {
                    self.set_error("Paste a payment proof JSON envelope to verify offline.");
                    return Task::none();
                }
                let _ = self.backend.send(BackendCommand::VerifyPaymentProofOffline {
                    proof_json: text,
                    expected_network: self.verify_network,
                });
                Task::none()
            }
            Message::ClearVerifyResult => {
                self.verified_proof_result = None;
                Task::none()
            }
        }
    }

    fn drain_backend_events(&mut self) -> Task<Message> {
        let mut tasks: Vec<Task<Message>> = Vec::new();
        for event in self.backend.drain_events() {
            match event {
                BackendEvent::WalletCreated {
                    mnemonic,
                    snapshot,
                    history,
                } => {
                    self.busy_label = None;
                    self.receive_qr = build_address_qr(&snapshot.primary_address);
                    self.verify_network = snapshot.network;
                    self.wallet_snapshot = Some(snapshot);
                    self.history = history;
                    self.created_mnemonic = Some(mnemonic);
                    self.mnemonic_backed_up = false;
                    self.onboarding = OnboardingMode::CreateMnemonicBackup;
                    self.banner = Some(Banner {
                        kind: BannerKind::Success,
                        text: "Wallet created! Write down your 25-word recovery phrase before continuing."
                            .to_string(),
                    });
                }
                BackendEvent::WalletUnlocked {
                    snapshot,
                    history,
                    config,
                } => {
                    self.busy_label = None;
                    self.receive_qr = build_address_qr(&snapshot.primary_address);
                    self.verify_network = snapshot.network;
                    self.wallet_snapshot = Some(snapshot);
                    self.history = history;
                    self.apply_config(config);
                    self.unlocked = true;
                    self.banner = None;
                    self.syncing = true;
                    self.last_auto_sync = Instant::now();
                    let _ = self.backend.send(BackendCommand::SyncWallet);
                }
                BackendEvent::WalletLocked => {
                    self.busy_label = None;
                    self.unlocked = false;
                    self.wallet_snapshot = None;
                    self.history.clear();
                    self.selected_tx_detail = None;
                    self.loading_tx_detail = false;
                    self.receive_qr = None;
                    self.onboarding = OnboardingMode::Unlock;
                }
                BackendEvent::WalletUpdated { snapshot, history } => {
                    self.receive_qr = build_address_qr(&snapshot.primary_address);
                    self.wallet_snapshot = Some(snapshot);
                    self.history = history;
                    if let Some(open) = &self.selected_tx_detail {
                        let _ = self.backend.send(BackendCommand::InspectTransaction {
                            txid_hex: open.txid_hex.clone(),
                        });
                    }
                }
                BackendEvent::SyncProgress {
                    synced_height,
                    target_height,
                } => {
                    self.syncing = true;
                    self.sync_current = synced_height;
                    self.sync_target = target_height;
                }
                BackendEvent::SyncFinished {
                    synced_height,
                    snapshot,
                    history,
                    ..
                } => {
                    self.syncing = false;
                    self.sync_current = synced_height;
                    self.sync_target = self.node_status.height.max(synced_height);
                    self.receive_qr = build_address_qr(&snapshot.primary_address);
                    self.wallet_snapshot = Some(snapshot);
                    self.history = history;
                    if let Some(open) = &self.selected_tx_detail {
                        let _ = self.backend.send(BackendCommand::InspectTransaction {
                            txid_hex: open.txid_hex.clone(),
                        });
                    }
                }
                BackendEvent::SendPreviewReady(preview) => {
                    self.send_preview_modal = Some(preview);
                }
                BackendEvent::SendProgress { stage, fraction } => {
                    self.proving_stage = Some((stage, fraction));
                }
                BackendEvent::SendCompleted {
                    outcome,
                    snapshot,
                    history,
                } => {
                    self.proving_stage = None;
                    self.send_recipient.clear();
                    self.send_amount_gram.clear();
                    self.send_memo.clear();
                    self.wallet_snapshot = Some(snapshot);
                    self.history = history;
                    self.banner = Some(Banner {
                        kind: BannerKind::Success,
                        text: format!(
                            "Transaction broadcast! txid: {}...",
                            &outcome.txid_hex[..16.min(outcome.txid_hex.len())]
                        ),
                    });
                    self.last_send_outcome = Some(outcome);
                }
                BackendEvent::NodeStarting(msg) => {
                    self.banner = Some(Banner {
                        kind: BannerKind::NodeStartup,
                        text: sanitize_bounded(&msg, 256),
                    });
                }
                BackendEvent::NodeStatus(snap) => {
                    self.busy_label = None;
                    reconcile_startup_banner(&mut self.banner, &snap);
                    let synced_h = self
                        .wallet_snapshot
                        .as_ref()
                        .map(|w| w.synced_height)
                        .unwrap_or(0);
                    let should_catch_up = self.unlocked
                        && snap.connected
                        && snap.height > synced_h
                        && !self.syncing
                        && self.proving_stage.is_none();
                    self.sync_target = snap.height.max(synced_h);
                    self.node_status = snap;
                    if should_catch_up {
                        self.syncing = true;
                        self.last_auto_sync = Instant::now();
                        let _ = self.backend.send(BackendCommand::SyncWallet);
                    }
                }
                BackendEvent::TxDetailLoaded(detail) => {
                    self.loading_tx_detail = false;
                    self.selected_tx_detail = Some(detail);
                }
                BackendEvent::GatewayStatus(snap) => {
                    self.gateway_qr = if snap.running && !snap.pairing_payload.is_empty() {
                        qr_code::Data::with_error_correction(
                            snap.pairing_payload.as_bytes(),
                            qr_code::ErrorCorrection::Low,
                        )
                        .ok()
                    } else {
                        None
                    };
                    self.gateway_status = snap;
                }
                BackendEvent::MinerStatus(snap) => {
                    self.miner_status = snap;
                }
                BackendEvent::PaymentProofExported { proof_json, .. } => {
                    let copy_now = self.copy_next_exported_proof;
                    let open_tab = self.navigate_to_proofs_on_export;
                    self.copy_next_exported_proof = false;
                    self.navigate_to_proofs_on_export = false;
                    self.exported_proof_json = Some(proof_json.clone());
                    if copy_now {
                        tasks.push(clipboard::write(proof_json));
                        self.banner = Some(Banner {
                            kind: BannerKind::Success,
                            text: "Payment proof exported and copied to clipboard.".to_string(),
                        });
                    } else {
                        self.banner = Some(Banner {
                            kind: BannerKind::Success,
                            text: "Payment proof exported.".to_string(),
                        });
                    }
                    if open_tab && self.nav.ui_mode == UiMode::Advanced {
                        let _ = self.nav.select_tab(Tab::Proofs);
                    }
                }
                BackendEvent::PaymentProofVerified(info) => {
                    self.verified_proof_result = Some(info);
                    self.banner = Some(Banner {
                        kind: BannerKind::Success,
                        text: "Payment proof cryptographically verified offline.".to_string(),
                    });
                }
                BackendEvent::ConfigUpdated(cfg) => {
                    self.apply_config(cfg);
                }
                BackendEvent::ActivityUpdated(entries) => {
                    self.activity_log = entries;
                }
                BackendEvent::Notice(msg) => {
                    self.busy_label = None;
                    self.banner = Some(Banner {
                        kind: BannerKind::Info,
                        text: sanitize_bounded(&msg, 256),
                    });
                }
                BackendEvent::Error(msg) => {
                    self.busy_label = None;
                    self.syncing = false;
                    self.loading_tx_detail = false;
                    self.proving_stage = None;
                    self.set_error(&msg);
                }
                BackendEvent::ShutdownComplete => {}
            }
        }
        Task::batch(tasks)
    }

    fn apply_config(&mut self, cfg: GuiConfig) {
        self.draft_conn_mode = cfg.connection_mode;
        self.draft_prune_mode = cfg.prune_mode;
        self.draft_remote_url = cfg.remote_rpc_url.clone();
        self.draft_gateway_bind = cfg.public_gateway_bind.clone();
        self.draft_gateway_require_token = cfg.public_gateway_require_token;
        self.draft_miner_threads = cfg.miner_threads.max(1);
        self.nav.set_ui_mode(cfg.ui_mode);
        self.config = cfg;
    }

    fn set_error(&mut self, msg: &str) {
        self.banner = Some(Banner {
            kind: BannerKind::Error,
            text: sanitize_bounded(msg, 320),
        });
    }

    pub fn view(&self) -> Element<'_, Message> {
        views::view_root(self)
    }
}

/// Build a scannable `qr_code::Data` for a full Gram `AddressV1` (~2,608 chars).
/// Uses `ErrorCorrection::Low` (Version 40 byte-mode ceiling is 2,953 bytes) so
/// canonical lowercase post-quantum ML-KEM-1024 addresses always encode cleanly.
pub fn build_address_qr(address: &str) -> Option<qr_code::Data> {
    if address.is_empty() {
        return None;
    }
    qr_code::Data::with_error_correction(address.as_bytes(), qr_code::ErrorCorrection::Low).ok()
}

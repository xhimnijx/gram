//! Persistent GUI configuration (`gui-config.toml`), optional installer
//! handoff (`ecosystem.toml`), platform data-dir resolution, and atomic 0600
//! private file helpers.

use std::ffi::OsStr;
use std::fmt;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use gram_storage::PruneMode;
use gram_wallet::address::NetworkId;
use serde::{Deserialize, Serialize};

use crate::sanitize::sanitize_bounded;

/// Maximum config/ecosystem TOML file size accepted (256 KiB).
pub const MAX_CONFIG_FILE_BYTES: usize = 256 * 1024;
/// Default loopback bind for the opt-in V1-7a public wallet RPC gateway.
pub const DEFAULT_PUBLIC_GATEWAY_BIND: &str = "127.0.0.1:8546";
/// Default remote endpoint hint shown in Wallet-Only mode.
pub const DEFAULT_REMOTE_RPC_URL: &str = "http://127.0.0.1:8546";
/// Default GUI config filename inside the data directory.
pub const GUI_CONFIG_FILENAME: &str = "gui-config.toml";
/// Optional ecosystem handoff filename beside the binary or inside the data directory.
pub const ECOSYSTEM_FILENAME: &str = "ecosystem.toml";
/// Pre-launch Mainnet lockout flag (disabled only for the Jan 16, 2027 v1.0.0
/// Bitcoin-anchored genesis release).
pub const MAINNET_PRELAUNCH_LOCKED: bool = true;
/// User-facing error message shown whenever Mainnet node/mining/wallet setup is blocked pre-launch.
pub const MAINNET_PRELAUNCH_LOCK_MESSAGE: &str =
    "Mainnet is locked until the January 16, 2027 Bitcoin-anchored genesis release (v1.0.0). Please use Testnet or Regtest.";

/// Supported Gram product networks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkKind {
    Mainnet,
    #[default]
    Testnet,
    Regtest,
}

impl NetworkKind {
    pub const ALL: [NetworkKind; 3] = [
        NetworkKind::Mainnet,
        NetworkKind::Testnet,
        NetworkKind::Regtest,
    ];

    /// Networks selectable in onboarding while Mainnet is locked pre-launch.
    pub const SELECTABLE: [NetworkKind; 2] = [NetworkKind::Testnet, NetworkKind::Regtest];

    /// Returns `true` when this network is locked prior to the v1.0.0 mainnet genesis release.
    pub fn is_prelaunch_locked(self) -> bool {
        MAINNET_PRELAUNCH_LOCKED && self == Self::Mainnet
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Regtest => "regtest",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "mainnet" => Ok(Self::Mainnet),
            "testnet" => Ok(Self::Testnet),
            "regtest" => Ok(Self::Regtest),
            other => Err(format!(
                "unsupported network '{}' (expected mainnet, testnet, or regtest)",
                sanitize_bounded(other, 32)
            )),
        }
    }

    pub fn address_network(self) -> NetworkId {
        match self {
            Self::Mainnet => NetworkId::Mainnet,
            Self::Testnet => NetworkId::Testnet,
            Self::Regtest => NetworkId::Regtest,
        }
    }

    pub fn from_address_network(network: NetworkId) -> Self {
        match network {
            NetworkId::Mainnet => Self::Mainnet,
            NetworkId::Testnet => Self::Testnet,
            NetworkId::Regtest => Self::Regtest,
        }
    }

    pub fn address_prefix(self) -> &'static str {
        self.address_network().hrp()
    }

    pub fn chain_name(self) -> &'static str {
        match self {
            Self::Mainnet => gram_pow::GENESIS_NETWORK_NAME,
            Self::Testnet => "gram-testnet-v0",
            Self::Regtest => "gram-regtest-v0",
        }
    }

    /// Deterministic chain-id mapping identical to `gram-mobile-ffi` and
    /// `gram-cli-v1`.
    pub fn chain_id(self) -> Result<[u8; 64], String> {
        let seed = gram_pow::mainnet_genesis_seed();
        let derived = match self {
            Self::Mainnet => gram_pow::mainnet_chain_id(gram_pow::GENESIS_TIME),
            Self::Testnet => {
                gram_pow::derive_chain_id("gram-testnet-v0", gram_pow::GENESIS_TIME, &seed)
            }
            Self::Regtest => {
                gram_pow::derive_chain_id("gram-regtest-v0", gram_pow::GENESIS_TIME, &seed)
            }
        };
        derived.map_err(|error| format!("chain id derivation failed: {error}"))
    }
}

impl fmt::Display for NetworkKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Connection mode: in-process NodeV1 vs Wallet-Only remote V1-7a public RPC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectionMode {
    #[default]
    Local,
    Remote,
}

impl ConnectionMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Local => "Embedded Local Node",
            Self::Remote => "Wallet-Only (Remote Node)",
        }
    }
}

impl fmt::Display for ConnectionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Persisted prune mode selection for Embedded Local Node mode.
/// Defaults to `Proofs` so light/full wallet scans work out of the box.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PruneChoice {
    #[default]
    Proofs,
    Consensus,
    Archive,
}

impl PruneChoice {
    pub const ALL: [PruneChoice; 3] = [
        PruneChoice::Proofs,
        PruneChoice::Consensus,
        PruneChoice::Archive,
    ];

    pub fn to_storage_mode(self) -> PruneMode {
        match self {
            Self::Proofs => PruneMode::Proofs {
                keep_blocks: PruneMode::MIN_KEEP_BLOCKS,
            },
            Self::Consensus => PruneMode::Consensus {
                keep_blocks: PruneMode::MIN_KEEP_BLOCKS,
            },
            Self::Archive => PruneMode::Archive,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Proofs => "Proofs (default — wallet sync ready)",
            Self::Consensus => "Consensus (minimal disk, no historical scan)",
            Self::Archive => "Archive (full historical proofs)",
        }
    }

    pub fn short_name(self) -> &'static str {
        match self {
            Self::Proofs => "proofs",
            Self::Consensus => "consensus",
            Self::Archive => "archive",
        }
    }
}

impl fmt::Display for PruneChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Top-bar interface density mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UiMode {
    #[default]
    Simple,
    Advanced,
}

/// Named remote public RPC node preset (for example from `ecosystem.toml`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteNodePreset {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub network: Option<NetworkKind>,
}

impl RemoteNodePreset {
    pub fn sanitized(&self) -> Self {
        Self {
            name: sanitize_bounded(&self.name, 64),
            url: sanitize_bounded(&self.url, 256),
            network: self.network,
        }
    }
}

impl fmt::Display for RemoteNodePreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.name, self.url)
    }
}

/// Optional `ecosystem.toml` handoff written by Phase V1-6d `Gram-Setup.exe`
/// or an operator package. Unknown fields are ignored for forward compatibility.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EcosystemConfig {
    #[serde(default)]
    pub installed_version: Option<String>,
    #[serde(default)]
    pub install_dir: Option<String>,
    #[serde(default)]
    pub release_pubkey_fingerprint: Option<String>,
    #[serde(default)]
    pub default_network: Option<NetworkKind>,
    #[serde(default)]
    pub default_connection_mode: Option<ConnectionMode>,
    #[serde(default)]
    pub bootstrap_peers: Vec<String>,
    #[serde(default)]
    pub installed_components: Vec<String>,
    #[serde(default)]
    pub remote_nodes: Vec<RemoteNodePreset>,
}

impl EcosystemConfig {
    pub fn parse_toml(text: &str) -> Result<Self, String> {
        let parsed: Self =
            toml::from_str(text).map_err(|error| format!("invalid ecosystem.toml: {error}"))?;
        Ok(parsed.sanitized())
    }

    pub fn sanitized(self) -> Self {
        Self {
            installed_version: self
                .installed_version
                .map(|v| sanitize_bounded(&v, 64))
                .filter(|v| !v.is_empty()),
            install_dir: self
                .install_dir
                .map(|v| sanitize_bounded(&v, 260))
                .filter(|v| !v.is_empty()),
            release_pubkey_fingerprint: self
                .release_pubkey_fingerprint
                .map(|v| sanitize_bounded(&v, 128))
                .filter(|v| !v.is_empty()),
            default_network: self.default_network,
            default_connection_mode: self.default_connection_mode,
            bootstrap_peers: self
                .bootstrap_peers
                .into_iter()
                .map(|peer| sanitize_bounded(&peer, 128))
                .filter(|peer| !peer.is_empty())
                .collect(),
            installed_components: self
                .installed_components
                .into_iter()
                .map(|comp| sanitize_bounded(&comp, 64))
                .filter(|comp| !comp.is_empty())
                .collect(),
            remote_nodes: self
                .remote_nodes
                .into_iter()
                .map(|preset| preset.sanitized())
                .filter(|preset| !preset.url.is_empty())
                .collect(),
        }
    }

    /// Load optional `ecosystem.toml` from beside the executable and/or inside
    /// `data_dir`. If both exist, values from `data_dir/ecosystem.toml` overlay
    /// the executable directory defaults.
    pub fn discover(data_dir: &Path) -> (Self, Option<PathBuf>) {
        let exe_candidate = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join(ECOSYSTEM_FILENAME)));
        let data_candidate = data_dir.join(ECOSYSTEM_FILENAME);
        Self::discover_from_paths(exe_candidate.as_deref(), &data_candidate)
    }

    pub fn discover_from_paths(
        exe_ecosystem: Option<&Path>,
        data_ecosystem: &Path,
    ) -> (Self, Option<PathBuf>) {
        let mut merged = Self::default();
        let mut source = None;

        if let Some(path) = exe_ecosystem {
            if let Ok(Some(cfg)) = Self::load_if_exists(path) {
                merged = cfg;
                source = Some(path.to_path_buf());
            }
        }
        if let Ok(Some(overlay)) = Self::load_if_exists(data_ecosystem) {
            if overlay.installed_version.is_some() {
                merged.installed_version = overlay.installed_version;
            }
            if overlay.install_dir.is_some() {
                merged.install_dir = overlay.install_dir;
            }
            if overlay.release_pubkey_fingerprint.is_some() {
                merged.release_pubkey_fingerprint = overlay.release_pubkey_fingerprint;
            }
            if overlay.default_network.is_some() {
                merged.default_network = overlay.default_network;
            }
            if overlay.default_connection_mode.is_some() {
                merged.default_connection_mode = overlay.default_connection_mode;
            }
            if !overlay.bootstrap_peers.is_empty() {
                merged.bootstrap_peers = overlay.bootstrap_peers;
            }
            if !overlay.installed_components.is_empty() {
                merged.installed_components = overlay.installed_components;
            }
            if !overlay.remote_nodes.is_empty() {
                merged.remote_nodes = overlay.remote_nodes;
            }
            source = Some(data_ecosystem.to_path_buf());
        }
        (merged, source)
    }

    fn load_if_exists(path: &Path) -> Result<Option<Self>, String> {
        if !path.is_file() {
            return Ok(None);
        }
        let bytes = read_file_limited(path, MAX_CONFIG_FILE_BYTES)?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| format!("{} is not valid UTF-8", path.display()))?;
        Ok(Some(Self::parse_toml(text)?))
    }
}

/// Persistent user settings saved to `<data_dir>/gui-config.toml`.
/// Never contains passwords, mnemonics, passphrases, or bearer tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuiConfig {
    pub network: NetworkKind,
    pub connection_mode: ConnectionMode,
    pub ui_mode: UiMode,
    pub prune_mode: PruneChoice,
    pub remote_rpc_url: String,
    pub public_gateway_enabled: bool,
    pub public_gateway_bind: String,
    pub public_gateway_require_token: bool,
    pub miner_threads: usize,
    #[serde(default)]
    pub bootstrap_peers: Vec<String>,
    #[serde(default)]
    pub p2p_listen: Option<String>,
}

impl Default for GuiConfig {
    fn default() -> Self {
        let default_threads = std::thread::available_parallelism()
            .map(|n| n.get().clamp(1, 4))
            .unwrap_or(1);
        Self {
            network: NetworkKind::Testnet,
            connection_mode: ConnectionMode::Local,
            ui_mode: UiMode::Simple,
            prune_mode: PruneChoice::Proofs,
            remote_rpc_url: DEFAULT_REMOTE_RPC_URL.to_string(),
            public_gateway_enabled: false,
            public_gateway_bind: DEFAULT_PUBLIC_GATEWAY_BIND.to_string(),
            public_gateway_require_token: true,
            miner_threads: default_threads,
            bootstrap_peers: Vec::new(),
            p2p_listen: None,
        }
    }
}

impl GuiConfig {
    /// Construct initial defaults seeded from an optional `EcosystemConfig`.
    /// While Mainnet is locked pre-launch, an installer handoff requesting
    /// `mainnet` safely falls back to `Testnet`.
    pub fn from_ecosystem(ecosystem: &EcosystemConfig) -> Self {
        let mut cfg = Self::default();
        if let Some(network) = ecosystem.default_network {
            cfg.network = if network.is_prelaunch_locked() {
                NetworkKind::Testnet
            } else {
                network
            };
        }
        if let Some(mode) = ecosystem.default_connection_mode {
            cfg.connection_mode = mode;
        }
        if !ecosystem.bootstrap_peers.is_empty() {
            cfg.bootstrap_peers = ecosystem.bootstrap_peers.clone();
        }
        if let Some(preset) = ecosystem
            .remote_nodes
            .iter()
            .find(|node| node.network.is_none() || node.network == Some(cfg.network))
            .or_else(|| ecosystem.remote_nodes.first())
        {
            cfg.remote_rpc_url = preset.url.clone();
        }
        cfg
    }

    pub fn config_path(data_dir: &Path) -> PathBuf {
        data_dir.join(GUI_CONFIG_FILENAME)
    }

    /// Load `gui-config.toml` from `data_dir`, falling back to ecosystem-seeded
    /// defaults if the file does not yet exist.
    pub fn load_or_default(data_dir: &Path, ecosystem: &EcosystemConfig) -> Result<Self, String> {
        let path = Self::config_path(data_dir);
        if !path.is_file() {
            return Ok(Self::from_ecosystem(ecosystem));
        }
        let bytes = read_file_limited(&path, MAX_CONFIG_FILE_BYTES)?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| format!("{} is not valid UTF-8", path.display()))?;
        let mut cfg: Self =
            toml::from_str(text).map_err(|error| format!("invalid gui-config.toml: {error}"))?;
        cfg.remote_rpc_url = sanitize_bounded(&cfg.remote_rpc_url, 256);
        cfg.public_gateway_bind = sanitize_bounded(&cfg.public_gateway_bind, 128);
        cfg.miner_threads = cfg.miner_threads.clamp(1, gram_miner::MAX_THREADS);
        Ok(cfg)
    }

    /// Persist `gui-config.toml` with restrictive permissions on Unix.
    pub fn save(&self, data_dir: &Path) -> Result<PathBuf, String> {
        std::fs::create_dir_all(data_dir)
            .map_err(|error| format!("cannot create data dir '{}': {error}", data_dir.display()))?;
        let path = Self::config_path(data_dir);
        let serialized = toml::to_string_pretty(self)
            .map_err(|error| format!("cannot serialize gui-config.toml: {error}"))?;
        write_private_file_replace(&path, serialized.as_bytes())?;
        Ok(path)
    }
}

/// Target desktop OS family used for platform data-directory resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataDirPlatform {
    Windows,
    MacOs,
    Linux,
}

/// Pure, cross-platform testable implementation of default data-dir resolution:
/// - Windows: `%APPDATA%\Gram` (fallback `%USERPROFILE%\AppData\Roaming\Gram`)
/// - macOS:   `$HOME/Library/Application Support/Gram`
/// - Linux:   `$XDG_DATA_HOME/gram` (fallback `$HOME/.local/share/gram`)
/// Overridable via `--data-dir`.
pub fn resolve_data_dir_for_platform(
    platform: DataDirPlatform,
    override_dir: Option<&Path>,
    appdata: Option<&OsStr>,
    userprofile: Option<&OsStr>,
    xdg_data_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> PathBuf {
    if let Some(path) = override_dir {
        return path.to_path_buf();
    }
    match platform {
        DataDirPlatform::Windows => {
            if let Some(dir) = appdata.filter(|v| !v.is_empty()) {
                return PathBuf::from(dir).join("Gram");
            }
            if let Some(profile) = userprofile.filter(|v| !v.is_empty()) {
                return PathBuf::from(profile)
                    .join("AppData")
                    .join("Roaming")
                    .join("Gram");
            }
            PathBuf::from("GramData")
        }
        DataDirPlatform::MacOs => {
            if let Some(home_dir) = home.filter(|v| !v.is_empty()) {
                return PathBuf::from(home_dir)
                    .join("Library")
                    .join("Application Support")
                    .join("Gram");
            }
            PathBuf::from(".gram-gui")
        }
        DataDirPlatform::Linux => {
            if let Some(xdg) = xdg_data_home.filter(|v| !v.is_empty()) {
                return PathBuf::from(xdg).join("gram");
            }
            if let Some(home_dir) = home.filter(|v| !v.is_empty()) {
                return PathBuf::from(home_dir)
                    .join(".local")
                    .join("share")
                    .join("gram");
            }
            PathBuf::from(".gram-gui")
        }
    }
}

/// Resolve the default platform data directory:
/// - Windows: `%APPDATA%\Gram`
/// - macOS:   `$HOME/Library/Application Support/Gram`
/// - Linux:   `$XDG_DATA_HOME/gram` or `$HOME/.local/share/gram`
/// Overridable via `--data-dir`.
pub fn resolve_data_dir(override_dir: Option<&Path>) -> PathBuf {
    #[cfg(target_os = "windows")]
    let platform = DataDirPlatform::Windows;
    #[cfg(target_os = "macos")]
    let platform = DataDirPlatform::MacOs;
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    let platform = DataDirPlatform::Linux;

    let appdata = std::env::var_os("APPDATA");
    let userprofile = std::env::var_os("USERPROFILE");
    let xdg = std::env::var_os("XDG_DATA_HOME");
    let home = std::env::var_os("HOME");
    resolve_data_dir_for_platform(
        platform,
        override_dir,
        appdata.as_deref(),
        userprofile.as_deref(),
        xdg.as_deref(),
        home.as_deref(),
    )
}

/// Node database path isolated per network inside `<data_dir>/node/<network>/chain.redb`.
pub fn node_db_path(data_dir: &Path, network: NetworkKind) -> PathBuf {
    data_dir
        .join("node")
        .join(network.as_str())
        .join("chain.redb")
}

/// Public gateway bearer token file path (`0o600` on Unix).
pub fn public_gateway_token_path(data_dir: &Path) -> PathBuf {
    data_dir.join("public-rpc.token")
}

/// Wallet-only remote bearer token file path (`0o600` on Unix), kept strictly
/// out of `gui-config.toml`.
pub fn remote_token_path(data_dir: &Path) -> PathBuf {
    data_dir.join("remote-rpc.token")
}

/// Path for cached offline payment proof JSON envelopes (`0o600` on Unix).
pub fn payment_proofs_cache_path(data_dir: &Path) -> PathBuf {
    data_dir.join("payment-proofs.json")
}

/// Atomically create a new empty file with mode `0o600` on Unix (`O_CREAT|O_EXCL`).
pub fn create_private_file_new(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            format!("cannot create directory '{}': {error}", parent.display())
        })?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options.open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            format!("refusing to overwrite existing file '{}'", path.display())
        } else {
            format!("cannot create '{}': {error}", path.display())
        }
    })?;
    file.sync_all()
        .map_err(|error| format!("cannot sync '{}': {error}", path.display()))?;
    set_private_permissions(path)
}

/// Atomically create a new file with mode `0o600` on Unix and write `bytes`.
/// Fails if the target path already exists.
pub fn write_private_file_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            format!("cannot create directory '{}': {error}", parent.display())
        })?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            format!("refusing to overwrite existing file '{}'", path.display())
        } else {
            format!("cannot create '{}': {error}", path.display())
        }
    })?;
    if let Err(error) = file.write_all(bytes) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(format!("cannot write '{}': {error}", path.display()));
    }
    if let Err(error) = file.sync_all() {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(format!("cannot sync '{}': {error}", path.display()));
    }
    set_private_permissions(path)
}

/// Write `bytes` to a temporary `0o600` sibling file and atomically rename into
/// `path`, ensuring no world-readable window exists.
pub fn write_private_file_replace(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            format!("cannot create directory '{}': {error}", parent.display())
        })?;
    }
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|_| "OS randomness unavailable".to_string())?;
    let mut tmp_name = path
        .file_name()
        .map(|name| name.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("file"));
    tmp_name.push(format!(".tmp.{}", hex::encode(nonce)));
    let tmp_path = path.with_file_name(tmp_name);
    write_private_file_new(&tmp_path, bytes)?;
    if let Err(error) = std::fs::rename(&tmp_path, path) {
        // On Windows, rename fails if destination exists; remove and retry cleanly.
        #[cfg(windows)]
        {
            let _ = std::fs::remove_file(path);
            if std::fs::rename(&tmp_path, path).is_ok() {
                return Ok(());
            }
        }
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("cannot replace '{}': {error}", path.display()));
    }
    set_private_permissions(path)
}

/// Enforce `0o600` permissions on Unix.
pub fn set_private_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let metadata = std::fs::metadata(path)
            .map_err(|error| format!("cannot stat '{}': {error}", path.display()))?;
        let mut perms = metadata.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(path, perms)
            .map_err(|error| format!("cannot chmod 0600 '{}': {error}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Read at most `limit` bytes from `path`.
pub fn read_file_limited(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("cannot stat '{}': {error}", path.display()))?;
    if metadata.len() > limit as u64 {
        return Err(format!(
            "file '{}' exceeds {} byte limit",
            path.display(),
            limit
        ));
    }
    let file = std::fs::File::open(path)
        .map_err(|error| format!("cannot open '{}': {error}", path.display()))?;
    let mut buf = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|error| format!("cannot read '{}': {error}", path.display()))?;
    if buf.len() > limit {
        return Err(format!(
            "file '{}' exceeds {} byte limit",
            path.display(),
            limit
        ));
    }
    Ok(buf)
}

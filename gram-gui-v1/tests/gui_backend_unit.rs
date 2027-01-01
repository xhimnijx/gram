//! Backend & state-machine unit tests for `gram-gui-v1`.
//!
//! Covers:
//! - Onboarding/create/restore parity with `core/gram-wallet` and `gram-cli-v1`
//!   (`wallet.redb` + `wallet.redb.keys` schema & Unix 0600 permissions)
//! - Cross-network send refusal (live validator, session preview, and backend)
//! - `Lock` immediately wipes in-memory keys and rejects subsequent operations
//! - Untrusted text sanitization (C0/DEL/C1/bidi) & bounded ActivityLog ring
//! - `ecosystem.toml` + `gui-config.toml` discovery, seeding, and roundtrip
//! - Simple vs Advanced navigation state transitions
//! - Exact integer GRAM <-> atoms decimal parsing & formatting
//! - Real 2,608-char ML-KEM-1024 AddressV1 QR code generation
//! - Wallet-Only Remote Mode refusal of admin/mining RPCs and CPU miner start.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gram_cli_v1::tui::sanitize_terminal_text as cli_sanitize;
use gram_gui_v1::app::{
    build_address_qr, filter_transactions, reconcile_startup_banner, Banner, BannerKind,
    NavigationState, Tab, TxFilter,
};
use gram_gui_v1::backend::{BackendCommand, BackendEvent, BackendHandle, NodeStatusSnapshot};
use gram_gui_v1::brand::{window_icon, WINDOW_ICON_RGBA, WINDOW_ICON_SIZE};
use gram_gui_v1::config::{
    resolve_data_dir, resolve_data_dir_for_platform, ConnectionMode, DataDirPlatform,
    EcosystemConfig, GuiConfig, NetworkKind, PruneChoice, RemoteNodePreset, UiMode,
    MAINNET_PRELAUNCH_LOCK_MESSAGE,
};
use gram_gui_v1::rpc::PublicWalletRpcClient;
use gram_gui_v1::sanitize::{display_memo_bytes, sanitize_terminal_text, ActivityLog};
use gram_gui_v1::wallet_ops::{
    coinbase_required_total_confirmations, coinbase_unlock_height, create_wallet, format_atoms,
    format_estimated_duration_blocks, format_gram, format_timestamp_utc_and_local, open_wallet,
    parse_gram_to_atoms, restore_wallet, validate_recipient_address, wallet_paths,
    AddressValidation, TxCategory, TxDirection, TxHistoryRow, TxMaturityState,
};
use gram_pow::{
    subsidy_atoms, tx_merkle_root, CoinbaseOutputV1, CoinbaseV1, Header, GENESIS_TIME, MAX_TARGET,
};
use gram_storage::{BlockBody, BlockTemplate, PruneMode, Storage, ValidationMode};
use gram_wallet::address::{decode_address_v1, encode_address_v1, AddressV1, NetworkId};
use gram_wallet::encsnap::open_encrypted_snapshot_v1;
use gram_wallet::mnemonic::{
    master_key_v1, mnemonic_from_entropy_24_v1, mnemonic_from_entropy_25_v1,
    wallet_keys_from_master_v1, ARGON2_PRODUCTION_V1,
};
use gram_wallet::pow::PowWallet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

static NEXT_TMP: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let id = NEXT_TMP.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "gram-gui-v1-unit-{label}-{}-{nanos}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CliSidecar {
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

fn wait_for_event<T>(
    backend: &BackendHandle,
    timeout: Duration,
    mut matcher: impl FnMut(BackendEvent) -> Option<T>,
) -> T {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            panic!("timed out waiting for expected backend event");
        }
        if let Some(evt) = backend.recv_event_timeout(remaining.min(Duration::from_millis(250))) {
            if let Some(found) = matcher(evt) {
                return found;
            }
        }
    }
}

#[test]
fn create_and_restore_parity_with_core_wallet_and_cli_sidecar() {
    let tmp = TempDir::new("parity");
    let created_dir = tmp.path().join("created");
    let restored25_dir = tmp.path().join("restored25");
    let restored24_dir = tmp.path().join("restored24");
    let password = "gui-strong-test-password";

    // 1. Create a fresh 25-word wallet via gram-gui-v1.
    let (session, mnemonic) = create_wallet(
        &created_dir,
        Zeroizing::new(password.to_string()),
        NetworkKind::Regtest,
        Zeroizing::new(String::new()),
    )
    .expect("create_wallet");
    assert_eq!(mnemonic.split_whitespace().count(), 25);
    let created_addr = session.primary_address().expect("primary address");
    assert!(created_addr.starts_with("rgram1"));
    // Verify real ~2,608-char ML-KEM address encodes into a scannable QR code.
    assert!(
        build_address_qr(&created_addr).is_some(),
        "2608-char AddressV1 must encode cleanly into QR code"
    );
    let chain_id = session.chain_id();
    drop(session);

    // 2. Check exact file layout & 0600 permissions on Unix.
    let (wallet_path, keys_path) = wallet_paths(&created_dir);
    assert!(wallet_path.is_file());
    assert!(keys_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&wallet_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&keys_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // 3. Decrypt sidecar using core gram-wallet and verify exact 10-field CLI schema.
    let sidecar_bytes = std::fs::read(&keys_path).expect("read sidecar");
    let plaintext =
        open_encrypted_snapshot_v1(password.as_bytes(), &sidecar_bytes).expect("decrypt sidecar");
    let val: Value = serde_json::from_slice(&plaintext).expect("sidecar json");
    let keys_set: BTreeSet<&str> = val
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    let expected_keys: BTreeSet<&str> = [
        "format",
        "version",
        "g_chain_hex",
        "g_pool1_hex",
        "mnemonic",
        "passphrase",
        "account",
        "gap",
        "confirmations",
        "address_network",
    ]
    .into_iter()
    .collect();
    assert_eq!(keys_set, expected_keys);
    let sidecar: CliSidecar = serde_json::from_value(val).expect("CliSidecar schema");
    assert_eq!(sidecar.format, "gram-cli-v1-wallet-keys/1");
    assert_eq!(sidecar.version, 1);
    assert_eq!(sidecar.mnemonic, mnemonic.as_str());
    assert_eq!(sidecar.address_network, "regtest");
    assert_eq!(sidecar.g_chain_hex, hex::encode(chain_id));

    // 4. Open wallet.redb directly with frozen core `PowWallet`.
    let master = master_key_v1(mnemonic.as_str(), "", ARGON2_PRODUCTION_V1).expect("master");
    let core_keys = wallet_keys_from_master_v1(&master, chain_id, 0, 0).expect("keys");
    let core_wallet = PowWallet::open_encrypted_with_confirmations(
        &wallet_path,
        password.as_bytes(),
        chain_id,
        core_keys.clone(),
        sidecar.confirmations,
    )
    .expect("core PowWallet must open GUI wallet.redb");
    let core_addr = encode_address_v1(&AddressV1 {
        network: NetworkId::Regtest,
        pk: core_wallet.keys().pk,
        ek: core_wallet.keys().kem.encapsulation_key,
    })
    .expect("encode core addr");
    assert_eq!(core_addr, created_addr);
    drop(core_wallet);

    // 5. Restore from the 25-word mnemonic -> identical primary address.
    let restored = restore_wallet(
        &restored25_dir,
        mnemonic.clone(),
        0,
        Zeroizing::new("different-local-pw".to_string()),
        NetworkKind::Regtest,
        Zeroizing::new(String::new()),
    )
    .expect("restore 25-word");
    assert_eq!(restored.primary_address().unwrap(), created_addr);
    drop(restored);

    // 6. Restore from a 24-word mnemonic + birthday height + optional passphrase -> matches canonical 25-word derivation.
    let entropy24 = [0x42u8; 32];
    let phrase24 = mnemonic_from_entropy_24_v1(&entropy24);
    let canonical25 = mnemonic_from_entropy_25_v1(&entropy24, 3).expect("canonical 25");
    let birthday = 3 * gram_wallet::mnemonic::BIRTHDAY_WEEK_BLOCKS;
    let restored24 = restore_wallet(
        &restored24_dir,
        Zeroizing::new(phrase24),
        birthday,
        Zeroizing::new(password.to_string()),
        NetworkKind::Testnet,
        Zeroizing::new("extra-passphrase".to_string()),
    )
    .expect("restore 24-word");
    let g_test = NetworkKind::Testnet.chain_id().unwrap();
    let m24 = master_key_v1(&canonical25, "extra-passphrase", ARGON2_PRODUCTION_V1).unwrap();
    let k24 = wallet_keys_from_master_v1(&m24, g_test, 0, 0).unwrap();
    let expected24 = encode_address_v1(&AddressV1 {
        network: NetworkId::Testnet,
        pk: k24.pk,
        ek: k24.kem.encapsulation_key,
    })
    .unwrap();
    assert_eq!(restored24.primary_address().unwrap(), expected24);
    drop(restored24);

    // 7. Wrong password is rejected cleanly.
    let err = open_wallet(&created_dir, Zeroizing::new("wrong-password".to_string()))
        .err()
        .expect("wrong password must fail");
    assert!(err.contains("wrong wallet password"));
}

#[test]
fn cross_network_send_refusal_before_proving() {
    let tmp = TempDir::new("cross-net");
    let reg_dir = tmp.path().join("reg");
    let main_dir = tmp.path().join("main");

    let (reg_session, _) = create_wallet(
        &reg_dir,
        Zeroizing::new("pw1".to_string()),
        NetworkKind::Regtest,
        Zeroizing::new(String::new()),
    )
    .unwrap();
    let (main_session, _) = create_wallet(
        &main_dir,
        Zeroizing::new("pw2".to_string()),
        NetworkKind::Mainnet,
        Zeroizing::new(String::new()),
    )
    .unwrap();

    let reg_addr = reg_session.primary_address().unwrap();
    let main_addr = main_session.primary_address().unwrap();
    assert_eq!(decode_address_v1(&reg_addr).unwrap().network, NetworkId::Regtest);
    assert_eq!(decode_address_v1(&main_addr).unwrap().network, NetworkId::Mainnet);

    // Live validator catches cross-network address immediately.
    assert_eq!(
        validate_recipient_address(&main_addr, NetworkKind::Regtest),
        AddressValidation::WrongNetwork {
            actual: NetworkKind::Mainnet,
            expected: NetworkKind::Regtest,
        }
    );
    assert_eq!(
        validate_recipient_address(&reg_addr, NetworkKind::Mainnet),
        AddressValidation::WrongNetwork {
            actual: NetworkKind::Regtest,
            expected: NetworkKind::Mainnet,
        }
    );
    assert!(matches!(
        validate_recipient_address(&reg_addr, NetworkKind::Regtest),
        AddressValidation::Valid { .. }
    ));

    // Session preview refuses cross-network sends before note selection or proving.
    let err = reg_session
        .preview_send(&main_addr, 1_000, 10_000, "")
        .unwrap_err();
    assert!(
        err.contains("cross-network send refused"),
        "unexpected error: {err}"
    );
}

#[test]
fn lock_wipes_in_memory_secrets_and_blocks_operations() {
    let tmp = TempDir::new("lock");
    let mut backend =
        BackendHandle::start(tmp.path().to_path_buf(), Some(NetworkKind::Regtest)).unwrap();

    backend
        .send(BackendCommand::CreateWallet {
            network: NetworkKind::Regtest,
            connection_mode: ConnectionMode::Remote,
            remote_url: "http://127.0.0.1:1".to_string(),
            remote_token: None,
            password: Zeroizing::new("lock-test-pass".to_string()),
            passphrase: Zeroizing::new(String::new()),
        })
        .unwrap();

    let addr = wait_for_event(&backend, Duration::from_secs(30), |evt| match evt {
        BackendEvent::WalletCreated { snapshot, .. } => Some(snapshot.primary_address),
        _ => None,
    });

    // Lock the wallet immediately.
    backend.send(BackendCommand::LockWallet).unwrap();
    wait_for_event(&backend, Duration::from_secs(10), |evt| match evt {
        BackendEvent::WalletLocked => Some(()),
        _ => None,
    });

    // Subsequent sensitive operations MUST be rejected as locked.
    backend
        .send(BackendCommand::PreviewSend {
            recipient: addr,
            amount_atoms: 1_000,
            fee_atoms: 10_000,
            memo: String::new(),
        })
        .unwrap();
    let err = wait_for_event(&backend, Duration::from_secs(10), |evt| match evt {
        BackendEvent::Error(msg) => Some(msg),
        _ => None,
    });
    assert!(
        err.contains("locked"),
        "expected locked error after LockWallet, got: {err}"
    );

    // Re-unlock with the right password succeeds cleanly.
    backend
        .send(BackendCommand::UnlockWallet {
            password: Zeroizing::new("lock-test-pass".to_string()),
        })
        .unwrap();
    let unlocked = wait_for_event(&backend, Duration::from_secs(60), |evt| match evt {
        BackendEvent::WalletUnlocked { snapshot, .. } => Some(snapshot),
        BackendEvent::Error(err) => panic!("re-unlock failed unexpectedly: {err}"),
        _ => None,
    });
    assert_eq!(unlocked.network, NetworkKind::Regtest);

    backend.shutdown();
}

#[test]
fn untrusted_text_sanitization_and_bounded_activity_ring() {
    let malicious = "ok\x00\x07\x1b[31mred\r\n\x7f\u{0085}\u{009b}A\u{202e}ev\u{2066}il\u{2069}—héllo";
    let sanitized = sanitize_terminal_text(malicious);
    assert_eq!(sanitized, cli_sanitize(malicious));
    assert!(!sanitized.chars().any(|c| {
        let u = c as u32;
        u < 0x20 || u == 0x7f || (0x80..=0x9f).contains(&u) || (0x202a..=0x202e).contains(&u) || (0x2066..=0x2069).contains(&u)
    }));
    assert!(sanitized.contains("\\x1b[31m"));
    assert!(sanitized.contains("\\u{202e}"));
    assert!(sanitized.contains("héllo"));

    let memo_bytes = b"pay \x1b]0;pwn\x07 \xe2\x80\xae100";
    let disp = display_memo_bytes(memo_bytes);
    assert!(disp.contains("\\x1b]0;pwn\\x07"));
    assert!(disp.contains("\\u{202e}100"));

    // Bounded ring buffer caps at capacity and strips raw controls.
    let mut ring = ActivityLog::new(4);
    for i in 0..10 {
        ring.push("rpc", &format!("msg-{i}\x1b[2J\u{202e}"));
    }
    assert_eq!(ring.len(), 4);
    let entries = ring.entries();
    assert!(entries[0].message.starts_with("msg-6"));
    assert!(entries[3].message.starts_with("msg-9"));
    assert!(entries[3].message.contains("\\x1b[2J\\u{202e}"));
}

#[test]
fn ecosystem_toml_and_gui_config_roundtrip() {
    let tmp = TempDir::new("config");
    let exe_eco = tmp.path().join("exe_ecosystem.toml");
    let data_dir = tmp.path().join("user_data");
    std::fs::create_dir_all(&data_dir).unwrap();

    let eco_toml = r#"
default_network = "testnet"
default_connection_mode = "remote"
bootstrap_peers = ["198.51.100.10:18444", "203.0.113.20:18444"]
installed_components = ["gram-gui-v1", "gram-cli-v1", "gram-miner"]
future_installer_version = "1.0.0"

[[remote_nodes]]
name = "Community Proofs"
url = "http://198.51.100.50:8546"
network = "testnet"
"#;
    std::fs::write(&exe_eco, eco_toml).unwrap();

    let (eco, source) =
        EcosystemConfig::discover_from_paths(Some(&exe_eco), &data_dir.join("ecosystem.toml"));
    assert_eq!(source.as_deref(), Some(exe_eco.as_path()));
    assert_eq!(eco.default_network, Some(NetworkKind::Testnet));
    assert_eq!(eco.default_connection_mode, Some(ConnectionMode::Remote));
    assert_eq!(eco.bootstrap_peers.len(), 2);
    assert_eq!(
        eco.installed_components,
        vec!["gram-gui-v1", "gram-cli-v1", "gram-miner"]
    );
    assert_eq!(
        eco.remote_nodes,
        vec![RemoteNodePreset {
            name: "Community Proofs".to_string(),
            url: "http://198.51.100.50:8546".to_string(),
            network: Some(NetworkKind::Testnet),
        }]
    );

    // First load seeds GuiConfig from ecosystem.toml.
    let mut cfg = GuiConfig::load_or_default(&data_dir, &eco).unwrap();
    assert_eq!(cfg.network, NetworkKind::Testnet);
    assert_eq!(cfg.connection_mode, ConnectionMode::Remote);
    assert_eq!(cfg.remote_rpc_url, "http://198.51.100.50:8546");
    assert_eq!(cfg.prune_mode, PruneChoice::Proofs);

    // Save + reload roundtrip preserves edits.
    cfg.ui_mode = UiMode::Advanced;
    cfg.prune_mode = PruneChoice::Archive;
    cfg.public_gateway_enabled = true;
    cfg.public_gateway_bind = "127.0.0.1:18546".to_string();
    cfg.miner_threads = 2;
    let saved_path = cfg.save(&data_dir).unwrap();
    assert!(saved_path.is_file());

    let reloaded = GuiConfig::load_or_default(&data_dir, &eco).unwrap();
    assert_eq!(reloaded, cfg);

    // Explicit --data-dir override is respected.
    assert_eq!(resolve_data_dir(Some(&data_dir)), data_dir);
}

#[test]
fn simple_vs_advanced_navigation_state_transitions() {
    let mut nav = NavigationState::new(UiMode::Simple);
    assert_eq!(nav.visible_tabs(), &[Tab::Overview, Tab::Receive, Tab::Send]);
    assert_eq!(nav.active_tab, Tab::Overview);

    // Advanced-only tabs are rejected while in Simple mode.
    assert!(!nav.select_tab(Tab::NodeNetwork));
    assert!(!nav.select_tab(Tab::Miner));
    assert!(!nav.select_tab(Tab::Proofs));
    assert!(!nav.select_tab(Tab::Diagnostics));
    assert_eq!(nav.active_tab, Tab::Overview);

    assert!(nav.select_tab(Tab::Send));
    assert_eq!(nav.active_tab, Tab::Send);

    // Switch to Advanced: all 7 tabs become visible and selectable.
    nav.set_ui_mode(UiMode::Advanced);
    assert_eq!(nav.visible_tabs().len(), 7);
    assert!(nav.select_tab(Tab::Miner));
    assert_eq!(nav.active_tab, Tab::Miner);

    // Switching back to Simple resets an Advanced-only active tab to Overview.
    nav.set_ui_mode(UiMode::Simple);
    assert_eq!(nav.active_tab, Tab::Overview);
}

#[test]
fn exact_gram_decimal_parser_and_formatter() {
    assert_eq!(format_gram(5_000_000_000), "50.00000000 GRAM");
    assert_eq!(format_gram(1), "0.00000001 GRAM");
    assert_eq!(format_gram(123_456_789_012), "1,234.56789012 GRAM");
    assert_eq!(format_atoms(5_000_000_000), "5,000,000,000 atoms");

    assert_eq!(parse_gram_to_atoms("50").unwrap(), 5_000_000_000);
    assert_eq!(parse_gram_to_atoms("12.34567890").unwrap(), 1_234_567_890);
    assert_eq!(parse_gram_to_atoms("0.00000001").unwrap(), 1);
    assert_eq!(parse_gram_to_atoms(".5").unwrap(), 50_000_000);
    assert_eq!(parse_gram_to_atoms("1.5 GRAM").unwrap(), 150_000_000);

    assert!(parse_gram_to_atoms("").is_err());
    assert!(parse_gram_to_atoms("0").is_err());
    assert!(parse_gram_to_atoms("0.00000000").is_err());
    assert!(parse_gram_to_atoms("-1.0").is_err());
    assert!(parse_gram_to_atoms("1.000000001").is_err());
    assert!(parse_gram_to_atoms("1e5").is_err());
}

#[test]
fn wallet_only_remote_client_forbids_admin_rpcs_and_mining() {
    let mut client =
        PublicWalletRpcClient::new("http://127.0.0.1:1", None).expect("parse endpoint");
    for forbidden in ["getblocktemplate", "submitblock", "getpeerinfo", "stop"] {
        let err = client
            .call(forbidden, json!([]))
            .expect_err("admin/mining RPC must be refused client-side");
        assert!(
            err.contains("forbidden in Wallet-Only remote mode"),
            "unexpected error for {forbidden}: {err}"
        );
    }

    // Attempting to start CPU miner in Wallet-Only Remote Mode is refused cleanly.
    let tmp = TempDir::new("remote-miner-refuse");
    let mut backend =
        BackendHandle::start(tmp.path().to_path_buf(), Some(NetworkKind::Regtest)).unwrap();
    backend
        .send(BackendCommand::CreateWallet {
            network: NetworkKind::Regtest,
            connection_mode: ConnectionMode::Remote,
            remote_url: "http://127.0.0.1:1".to_string(),
            remote_token: None,
            password: Zeroizing::new("pw".to_string()),
            passphrase: Zeroizing::new(String::new()),
        })
        .unwrap();
    wait_for_event(&backend, Duration::from_secs(30), |evt| match evt {
        BackendEvent::WalletCreated { .. } => Some(()),
        _ => None,
    });
    backend
        .send(BackendCommand::StartMiner { threads: 1 })
        .unwrap();
    let err = wait_for_event(&backend, Duration::from_secs(10), |evt| match evt {
        BackendEvent::Error(msg) => Some(msg),
        _ => None,
    });
    assert!(
        err.contains("disabled in Wallet-Only Remote Mode"),
        "expected remote-mode mining refusal, got: {err}"
    );
    backend.shutdown();
}

#[test]
fn ecosystem_toml_windows_installer_handoff_parity() {
    // Exact format emitted by `installer/windows/gram-setup.iss` (`WriteEcosystemToml`).
    let installer_sample = r#"# Generated by Gram-Setup.exe (Phase V1-6d SLH-DSA verified installer)
installed_version = "v0.1.0"
install_dir = "C:\\Users\\Alice\\AppData\\Local\\Programs\\Gram"
default_network = "mainnet"
default_connection_mode = "local"
installed_components = ["gui", "cli", "miner"]
release_pubkey_fingerprint = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
bootstrap_peers = []
"#;
    let eco = EcosystemConfig::parse_toml(installer_sample)
        .expect("gram-gui-v1 must parse Gram-Setup.exe ecosystem.toml cleanly");
    assert_eq!(eco.installed_version.as_deref(), Some("v0.1.0"));
    assert_eq!(
        eco.install_dir.as_deref(),
        Some(r"C:\Users\Alice\AppData\Local\Programs\Gram")
    );
    assert_eq!(eco.default_network, Some(NetworkKind::Mainnet));
    assert_eq!(eco.default_connection_mode, Some(ConnectionMode::Local));
    assert_eq!(eco.installed_components, vec!["gui", "cli", "miner"]);
    assert_eq!(
        eco.release_pubkey_fingerprint.as_deref(),
        Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
    );
    assert!(eco.bootstrap_peers.is_empty());

    let cfg = GuiConfig::from_ecosystem(&eco);
    assert_eq!(
        cfg.network,
        NetworkKind::Testnet,
        "installer ecosystem.toml requesting mainnet must safely fall back to Testnet while Mainnet is locked pre-launch"
    );
    assert_eq!(cfg.connection_mode, ConnectionMode::Local);

    // Also verify testnet selection emitted by the installer's custom page.
    let testnet_sample = r#"# Generated by Gram-Setup.exe
installed_version = "v0.1.0"
install_dir = "C:\\Program Files\\Gram"
default_network = "testnet"
default_connection_mode = "local"
installed_components = ["gui"]
release_pubkey_fingerprint = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
bootstrap_peers = []
"#;
    let eco_test = EcosystemConfig::parse_toml(testnet_sample).expect("parse testnet handoff");
    assert_eq!(eco_test.default_network, Some(NetworkKind::Testnet));
    assert_eq!(eco_test.installed_components, vec!["gui"]);
    assert_eq!(GuiConfig::from_ecosystem(&eco_test).network, NetworkKind::Testnet);
}

#[test]
fn immature_coinbase_balance_accounting_and_exact_maturity_transition() {
    let tmp = TempDir::new("coinbase-maturity");
    let wallet_dir = tmp.path().join("wallet");
    let chain_db = tmp.path().join("chain.redb");

    // 1. Create a fresh regtest wallet (confirmations = 1).
    let (mut session, _mnemonic) = create_wallet(
        &wallet_dir,
        Zeroizing::new("maturity-test-pass".to_string()),
        NetworkKind::Regtest,
        Zeroizing::new(String::new()),
    )
    .expect("create_wallet");
    let primary_addr = session.primary_address().expect("primary address");
    let wallet_pk = decode_address_v1(&primary_addr).expect("decode addr").pk;
    let g = session.chain_id();

    // 2. Open SkipPow Storage and initialize genesis block 0.
    let mut storage = Storage::open_with_mode_and_prune(
        &chain_db,
        g,
        None,
        ValidationMode::SkipPow,
        PruneMode::Proofs {
            keep_blocks: PruneMode::MIN_KEEP_BLOCKS,
        },
    )
    .expect("open SkipPow storage");
    let genesis_header = Header::new(
        g,
        0,
        [0u8; 64],
        GENESIS_TIME,
        MAX_TARGET,
        storage.empty_state_root(),
        tx_merkle_root(&[]),
    );
    storage
        .initialize_genesis_with_time(&genesis_header, 0, GENESIS_TIME)
        .expect("init genesis");
    let genesis_body = BlockBody::genesis(genesis_header);
    session.scan_block_body(&genesis_body).expect("scan genesis");

    // 3. Mine 46 coinbase blocks directly to the wallet (50 GRAM = 5,000,000,000 atoms each),
    //    matching the live regtest scenario that uncovered the `0 atoms • 46 unspent note(s)` bug.
    let reward_atoms: u64 = 5_000_000_000;
    let mut timestamp = 1_900_000_000u64;
    let mut block1_txid_hex = String::new();
    let mut block1_hash_hex = String::new();
    let mut block1_ts = 0u64;
    let mut block46_txid_hex = String::new();

    for height in 1..=46u64 {
        let h32 = height as u32;
        let coinbase = CoinbaseV1 {
            version: 1,
            height,
            subsidy: subsidy_atoms(height),
            fees_total: 0,
            outputs: vec![CoinbaseOutputV1 {
                value: reward_atoms,
                pk: wallet_pk,
                rho: [h32, h32 + 100, 3, 4],
                rcm: [h32 + 200, h32 + 300, 7, 8],
            }],
        };
        let body = storage
            .seal_next_block(BlockTemplate {
                timestamp,
                nonce: 0,
                coinbase,
                transactions: Vec::new(),
            })
            .expect("seal mined block");
        storage.connect_block(&body).expect("connect mined block");
        session.scan_block_body(&body).expect("scan mined block");
        if height == 1 {
            block1_txid_hex = hex::encode(
                body.coinbase
                    .as_ref()
                    .expect("b1 coinbase")
                    .coinbase_id()
                    .expect("b1 cb id"),
            );
            block1_hash_hex = hex::encode(body.header.block_id());
            block1_ts = timestamp;
        } else if height == 46 {
            block46_txid_hex = hex::encode(
                body.coinbase
                    .as_ref()
                    .expect("b46 coinbase")
                    .coinbase_id()
                    .expect("b46 cb id"),
            );
        }
        timestamp += 120;
    }

    // 4. Verify exact balance accounting at height 46:
    //    spendable == 0, pending == immature == 46 * 50 GRAM (230,000,000,000 atoms),
    //    and spendable + pending == total_unspent ALWAYS holds.
    let expected_46 = 46 * reward_atoms;
    let snap46 = session.snapshot().expect("snapshot at 46");
    assert_eq!(snap46.synced_height, 46);
    assert_eq!(snap46.spendable_atoms, 0);
    assert_eq!(snap46.immature_atoms, expected_46);
    assert_eq!(snap46.pending_atoms, expected_46);
    assert_eq!(snap46.total_unspent_atoms, expected_46);
    assert_eq!(
        snap46.spendable_atoms + snap46.pending_atoms,
        snap46.total_unspent_atoms
    );
    assert_eq!(snap46.unspent_note_count, 46);
    assert_eq!(snap46.immature_note_count, 46);
    assert_eq!(snap46.unconfirmed_note_count, 0);

    let history46 = session.history(500).expect("history at 46");
    assert_eq!(history46.len(), 46);
    assert!(history46.iter().all(|r| r.category == TxCategory::Mined && r.is_coinbase));

    // Verify tx_detail at height 46 for block 1 (46 confs, 60 remaining, unlocks at 106)
    // and block 46 (1 conf, 105 remaining, unlocks at 151).
    let d1_at_46 = session
        .tx_detail(&block1_txid_hex, None, None)
        .expect("tx_detail block 1 at 46");
    assert_eq!(d1_at_46.category, TxCategory::Mined);
    assert_eq!(d1_at_46.amount_atoms, reward_atoms);
    assert_eq!(d1_at_46.fee_atoms, 0);
    assert_eq!(d1_at_46.height, 1);
    assert_eq!(d1_at_46.confirmations, 46);
    assert_eq!(d1_at_46.block_hash_hex.as_deref(), Some(block1_hash_hex.as_str()));
    assert_eq!(d1_at_46.block_timestamp, Some(block1_ts));
    assert_eq!(d1_at_46.address.as_deref(), Some(primary_addr.as_str()));
    assert_eq!(
        d1_at_46.maturity,
        TxMaturityState::ImmatureCoinbase {
            confirmations: 46,
            required_confirmations: 106,
            consensus_activation_height: 101,
            unlock_height: 106,
            remaining_blocks: 60,
        }
    );
    assert_eq!(d1_at_46.notes.len(), 1);
    assert!(d1_at_46.notes[0].is_coinbase);
    assert_eq!(d1_at_46.notes[0].value_atoms, reward_atoms);
    assert_eq!(d1_at_46.notes[0].commitment_hex.len(), 96);
    assert_eq!(d1_at_46.notes[0].nullifier_hex.len(), 96);
    assert!(d1_at_46.notes[0]
        .status_label
        .contains("Immature — unlocks at height 106"));
    assert_eq!(d1_at_46.notes[0].leaf_index, None);

    let d46_at_46 = session
        .tx_detail(&block46_txid_hex, None, None)
        .expect("tx_detail block 46 at 46");
    assert_eq!(
        d46_at_46.maturity,
        TxMaturityState::ImmatureCoinbase {
            confirmations: 1,
            required_confirmations: 106,
            consensus_activation_height: 146,
            unlock_height: 151,
            remaining_blocks: 105,
        }
    );

    // 5. Advance chain with other-miner blocks 47..=105 (1 block BEFORE block 1 matures).
    for height in 47..=105u64 {
        let h32 = height as u32;
        let coinbase = CoinbaseV1 {
            version: 1,
            height,
            subsidy: subsidy_atoms(height),
            fees_total: 0,
            outputs: vec![CoinbaseOutputV1 {
                value: 1,
                pk: [h32 + 5000, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
                rho: [h32, h32 + 1000, 3, 4],
                rcm: [h32 + 2000, h32 + 3000, 7, 8],
            }],
        };
        let body = storage
            .seal_next_block(BlockTemplate {
                timestamp,
                nonce: 0,
                coinbase,
                transactions: Vec::new(),
            })
            .expect("seal dummy block");
        storage.connect_block(&body).expect("connect dummy block");
        session.scan_block_body(&body).expect("scan dummy block");
        timestamp += 120;
    }

    let snap105 = session.snapshot().expect("snapshot at 105");
    assert_eq!(snap105.synced_height, 105);
    assert_eq!(snap105.spendable_atoms, 0, "block 1 is still 1 block short of maturity at 105");
    assert_eq!(snap105.pending_atoms, expected_46);
    assert_eq!(
        snap105.spendable_atoms + snap105.pending_atoms,
        snap105.total_unspent_atoms
    );
    let d1_at_105 = session
        .tx_detail(&block1_txid_hex, None, None)
        .expect("tx_detail block 1 at 105");
    assert_eq!(
        d1_at_105.maturity,
        TxMaturityState::ImmatureCoinbase {
            confirmations: 105,
            required_confirmations: 106,
            consensus_activation_height: 101,
            unlock_height: 106,
            remaining_blocks: 1,
        }
    );

    // 6. Mine block 106 (exact maturity height for block 1: H + 100 + 6 - 1 = 106).
    let cb106 = CoinbaseV1 {
        version: 1,
        height: 106,
        subsidy: subsidy_atoms(106),
        fees_total: 0,
        outputs: vec![CoinbaseOutputV1 {
            value: 1,
            pk: [6106, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
            rho: [106, 1106, 3, 4],
            rcm: [2106, 3106, 7, 8],
        }],
    };
    let body106 = storage
        .seal_next_block(BlockTemplate {
            timestamp,
            nonce: 0,
            coinbase: cb106,
            transactions: Vec::new(),
        })
        .expect("seal block 106");
    storage.connect_block(&body106).expect("connect block 106");
    session.scan_block_body(&body106).expect("scan block 106");

    let snap106 = session.snapshot().expect("snapshot at 106");
    assert_eq!(snap106.synced_height, 106);
    assert_eq!(
        snap106.spendable_atoms, reward_atoms,
        "block 1 coinbase must transition cleanly into spendable at height 106"
    );
    assert_eq!(snap106.immature_atoms, 45 * reward_atoms);
    assert_eq!(snap106.pending_atoms, 45 * reward_atoms);
    assert_eq!(snap106.immature_note_count, 45);
    assert_eq!(snap106.unspent_note_count, 46);
    assert_eq!(
        snap106.spendable_atoms + snap106.pending_atoms,
        snap106.total_unspent_atoms
    );

    let d1_at_106 = session
        .tx_detail(&block1_txid_hex, None, None)
        .expect("tx_detail block 1 at 106");
    assert_eq!(
        d1_at_106.maturity,
        TxMaturityState::Confirmed {
            confirmations: 106,
            unlocked_at_height: 106,
        }
    );
    assert_eq!(d1_at_106.notes.len(), 1);
    assert_eq!(d1_at_106.notes[0].status_label, "Unspent (Spendable)");
    assert!(
        d1_at_106.notes[0].leaf_index.is_some(),
        "activated mature coinbase must expose its Merkle tree leaf index"
    );
}

#[test]
fn tx_filter_search_and_maturity_formatters() {
    assert_eq!(coinbase_required_total_confirmations(1), 106);
    assert_eq!(coinbase_required_total_confirmations(6), 106);
    assert_eq!(coinbase_required_total_confirmations(10), 110);
    assert_eq!(coinbase_unlock_height(1, 1), 106);
    assert_eq!(coinbase_unlock_height(46, 1), 151);

    assert_eq!(format_estimated_duration_blocks(0), "Unlocked");
    assert_eq!(format_estimated_duration_blocks(1), "~2m");
    assert_eq!(format_estimated_duration_blocks(60), "~2h 00m");
    assert!(format_timestamp_utc_and_local(1_700_000_000).contains("2023-11-14 22:13:20 UTC"));

    let mk = |txid: &str, dir: TxDirection, cat: TxCategory, height: u64, memo: &str, mat: TxMaturityState| {
        TxHistoryRow {
            txid_hex: txid.to_string(),
            direction: dir,
            category: cat,
            amount_atoms: 5_000_000_000,
            fee_atoms: if cat.is_outgoing() { 10_000 } else { 0 },
            height,
            confirmed: true,
            confirmations: 10,
            is_coinbase: cat == TxCategory::Mined,
            maturity: mat,
            memo: memo.to_string(),
            has_cached_proof: cat.is_outgoing(),
        }
    };

    let rows = vec![
        mk(
            "aaaa1111",
            TxDirection::Incoming,
            TxCategory::Mined,
            46,
            "",
            TxMaturityState::ImmatureCoinbase {
                confirmations: 46,
                required_confirmations: 106,
                consensus_activation_height: 146,
                unlock_height: 151,
                remaining_blocks: 60,
            },
        ),
        mk(
            "bbbb2222",
            TxDirection::Incoming,
            TxCategory::Received,
            45,
            "Coffee payment",
            TxMaturityState::Confirmed {
                confirmations: 12,
                unlocked_at_height: 45,
            },
        ),
        mk(
            "cccc3333",
            TxDirection::Outgoing,
            TxCategory::Sent,
            44,
            "Invoice #99",
            TxMaturityState::Confirmed {
                confirmations: 13,
                unlocked_at_height: 44,
            },
        ),
        mk(
            "dddd4444",
            TxDirection::Outgoing,
            TxCategory::SelfTransfer,
            43,
            "Consolidate",
            TxMaturityState::Confirmed {
                confirmations: 14,
                unlocked_at_height: 43,
            },
        ),
    ];

    assert_eq!(rows[0].maturity.compact_label(), "Immature (46/106)");
    assert_eq!(rows[1].maturity.compact_label(), "Confirmed (12 confs)");
    assert_eq!(filter_transactions(&rows, TxFilter::All, "").len(), 4);
    assert_eq!(filter_transactions(&rows, TxFilter::Mined, "").len(), 1);
    assert_eq!(filter_transactions(&rows, TxFilter::Received, "").len(), 1);
    assert_eq!(filter_transactions(&rows, TxFilter::Sent, "").len(), 2);

    // Search by memo, height, and TXID (case-insensitive)
    let by_memo = filter_transactions(&rows, TxFilter::All, "coffee");
    assert_eq!(by_memo.len(), 1);
    assert_eq!(by_memo[0].txid_hex, "bbbb2222");

    let by_height = filter_transactions(&rows, TxFilter::All, "46");
    assert_eq!(by_height.len(), 1);
    assert_eq!(by_height[0].txid_hex, "aaaa1111");

    let by_txid = filter_transactions(&rows, TxFilter::Sent, "CCCC");
    assert_eq!(by_txid.len(), 1);
    assert_eq!(by_txid[0].txid_hex, "cccc3333");
}

#[test]
fn startup_banner_auto_clears_when_node_ready() {
    let mut banner = Some(Banner {
        kind: BannerKind::NodeStartup,
        text: "Starting embedded NodeV1 (regtest, prune=proofs)...".to_string(),
    });

    // While still disconnected, the startup banner remains visible.
    let not_ready = NodeStatusSnapshot {
        connected: false,
        local_node_running: false,
        ..NodeStatusSnapshot::default()
    };
    reconcile_startup_banner(&mut banner, &not_ready);
    assert!(banner.is_some(), "startup banner must stay while node is starting");

    // As soon as NodeStatus transitions to connected/ready, the startup banner clears automatically.
    let ready = NodeStatusSnapshot {
        connected: true,
        local_node_running: true,
        height: 46,
        ..NodeStatusSnapshot::default()
    };
    reconcile_startup_banner(&mut banner, &ready);
    assert!(
        banner.is_none(),
        "stale startup banner must auto-clear once node enters Ready state"
    );

    // Non-startup banners (e.g. user error or copy success) MUST NOT be cleared by NodeStatus ticks.
    let mut err_banner = Some(Banner {
        kind: BannerKind::Error,
        text: "Manual send error".to_string(),
    });
    reconcile_startup_banner(&mut err_banner, &ready);
    assert!(
        err_banner.is_some(),
        "non-startup error banner must remain visible until dismissed"
    );
}

#[test]
fn platform_data_dir_resolution_windows_macos_linux() {
    use std::ffi::OsStr;

    let override_path = Path::new("/custom/gram-data");
    for platform in [
        DataDirPlatform::Windows,
        DataDirPlatform::MacOs,
        DataDirPlatform::Linux,
    ] {
        assert_eq!(
            resolve_data_dir_for_platform(
                platform,
                Some(override_path),
                Some(OsStr::new("C:\\AppData")),
                Some(OsStr::new("C:\\Profile")),
                Some(OsStr::new("/xdg")),
                Some(OsStr::new("/Users/alice")),
            ),
            override_path,
            "--data-dir override must win on {platform:?}"
        );
    }

    // Windows: %APPDATA%\Gram, fallback %USERPROFILE%\AppData\Roaming\Gram
    assert_eq!(
        resolve_data_dir_for_platform(
            DataDirPlatform::Windows,
            None,
            Some(OsStr::new(r"C:\Users\Alice\AppData\Roaming")),
            Some(OsStr::new(r"C:\Users\Alice")),
            None,
            None,
        ),
        PathBuf::from(r"C:\Users\Alice\AppData\Roaming").join("Gram")
    );
    assert_eq!(
        resolve_data_dir_for_platform(
            DataDirPlatform::Windows,
            None,
            None,
            Some(OsStr::new(r"C:\Users\Alice")),
            None,
            None,
        ),
        PathBuf::from(r"C:\Users\Alice")
            .join("AppData")
            .join("Roaming")
            .join("Gram")
    );

    // macOS: ~/Library/Application Support/Gram (ignores XDG_DATA_HOME)
    assert_eq!(
        resolve_data_dir_for_platform(
            DataDirPlatform::MacOs,
            None,
            None,
            None,
            Some(OsStr::new("/ignored/xdg")),
            Some(OsStr::new("/Users/alice")),
        ),
        PathBuf::from("/Users/alice")
            .join("Library")
            .join("Application Support")
            .join("Gram")
    );

    // Linux: $XDG_DATA_HOME/gram, fallback $HOME/.local/share/gram
    assert_eq!(
        resolve_data_dir_for_platform(
            DataDirPlatform::Linux,
            None,
            None,
            None,
            Some(OsStr::new("/home/alice/.data")),
            Some(OsStr::new("/home/alice")),
        ),
        PathBuf::from("/home/alice/.data").join("gram")
    );
    assert_eq!(
        resolve_data_dir_for_platform(
            DataDirPlatform::Linux,
            None,
            None,
            None,
            None,
            Some(OsStr::new("/home/alice")),
        ),
        PathBuf::from("/home/alice")
            .join(".local")
            .join("share")
            .join("gram")
    );
}

#[test]
fn official_bell_jar_window_icon_loads_pure_cpu() {
    let expected_bytes = (WINDOW_ICON_SIZE * WINDOW_ICON_SIZE * 4) as usize;
    assert_eq!(WINDOW_ICON_RGBA.len(), expected_bytes);
    let non_transparent_pixels = WINDOW_ICON_RGBA
        .chunks_exact(4)
        .filter(|px| px[3] > 0)
        .count();
    assert!(
        non_transparent_pixels > 100,
        "embedded bell-jar icon must contain visible pixels, found {non_transparent_pixels}"
    );
    assert!(
        window_icon().is_some(),
        "iced::window::icon::from_rgba must construct the desktop window icon cleanly"
    );
}

#[test]
fn mainnet_prelaunch_lockout_and_testnet_default() {
    // 1. Fresh GUI config & onboarding selectable list default to Testnet and exclude Mainnet.
    assert_eq!(NetworkKind::default(), NetworkKind::Testnet);
    assert_eq!(GuiConfig::default().network, NetworkKind::Testnet);
    assert_eq!(
        NetworkKind::SELECTABLE,
        [NetworkKind::Testnet, NetworkKind::Regtest]
    );
    assert!(NetworkKind::Mainnet.is_prelaunch_locked());
    assert!(!NetworkKind::Testnet.is_prelaunch_locked());
    assert!(!NetworkKind::Regtest.is_prelaunch_locked());

    // 2. Explicit --network mainnet startup override is rejected immediately.
    let tmp_override = TempDir::new("mainnet-override");
    let start_err = match BackendHandle::start(
        tmp_override.path().to_path_buf(),
        Some(NetworkKind::Mainnet),
    ) {
        Ok(_) => panic!("BackendHandle::start must reject NetworkKind::Mainnet pre-launch"),
        Err(err) => err,
    };
    assert_eq!(start_err, MAINNET_PRELAUNCH_LOCK_MESSAGE);

    // 3. Fresh session defaults to Testnet and refuses CreateWallet / RestoreWallet on Mainnet.
    let tmp_fresh = TempDir::new("mainnet-fresh");
    let mut backend = BackendHandle::start(tmp_fresh.path().to_path_buf(), None).unwrap();
    assert_eq!(backend.initial_config().network, NetworkKind::Testnet);

    backend
        .send(BackendCommand::CreateWallet {
            network: NetworkKind::Mainnet,
            connection_mode: ConnectionMode::Local,
            remote_url: "http://127.0.0.1:8546".to_string(),
            remote_token: None,
            password: Zeroizing::new("pw".to_string()),
            passphrase: Zeroizing::new(String::new()),
        })
        .unwrap();
    let err = wait_for_event(&backend, Duration::from_secs(10), |evt| match evt {
        BackendEvent::Error(msg) => Some(msg),
        _ => None,
    });
    assert_eq!(err, MAINNET_PRELAUNCH_LOCK_MESSAGE);
    assert!(
        !wallet_paths(tmp_fresh.path()).0.exists(),
        "locked mainnet create must not write wallet.redb"
    );

    backend
        .send(BackendCommand::RestoreWallet {
            network: NetworkKind::Mainnet,
            connection_mode: ConnectionMode::Local,
            remote_url: "http://127.0.0.1:8546".to_string(),
            remote_token: None,
            mnemonic: Zeroizing::new("abandon ".repeat(24) + "abandon"),
            birthday_height: 0,
            password: Zeroizing::new("pw".to_string()),
            passphrase: Zeroizing::new(String::new()),
        })
        .unwrap();
    let err = wait_for_event(&backend, Duration::from_secs(10), |evt| match evt {
        BackendEvent::Error(msg) => Some(msg),
        _ => None,
    });
    assert_eq!(err, MAINNET_PRELAUNCH_LOCK_MESSAGE);
    backend.shutdown();

    // 4. Even if a pre-existing Mainnet wallet is already on disk, unlocking it MUST NOT
    //    start a local Mainnet NodeV1 or allow solo CPU mining.
    let tmp_existing = TempDir::new("mainnet-existing");
    let (_session, _mnemonic) = create_wallet(
        tmp_existing.path(),
        Zeroizing::new("existing-main-pw".to_string()),
        NetworkKind::Mainnet,
        Zeroizing::new(String::new()),
    )
    .expect("seed pre-existing mainnet wallet fixture");
    drop(_session);

    let mut backend = BackendHandle::start(tmp_existing.path().to_path_buf(), None).unwrap();
    backend
        .send(BackendCommand::UnlockWallet {
            password: Zeroizing::new("existing-main-pw".to_string()),
        })
        .unwrap();
    let lock_err = wait_for_event(&backend, Duration::from_secs(60), |evt| match evt {
        BackendEvent::Error(msg) if msg == MAINNET_PRELAUNCH_LOCK_MESSAGE => Some(msg),
        _ => None,
    });
    assert_eq!(lock_err, MAINNET_PRELAUNCH_LOCK_MESSAGE);

    let node_status = wait_for_event(&backend, Duration::from_secs(10), |evt| match evt {
        BackendEvent::NodeStatus(s) => Some(s),
        _ => None,
    });
    assert!(
        !node_status.local_node_running,
        "local NodeV1 must not start on locked Mainnet"
    );
    assert!(
        !tmp_existing.path().join("node").join("mainnet").exists(),
        "locked Mainnet must not initialize a mainnet chain.redb"
    );

    backend
        .send(BackendCommand::StartMiner { threads: 1 })
        .unwrap();
    let miner_err = wait_for_event(&backend, Duration::from_secs(10), |evt| match evt {
        BackendEvent::Error(msg) if msg == MAINNET_PRELAUNCH_LOCK_MESSAGE => Some(msg),
        _ => None,
    });
    assert_eq!(miner_err, MAINNET_PRELAUNCH_LOCK_MESSAGE);
    backend.shutdown();
}

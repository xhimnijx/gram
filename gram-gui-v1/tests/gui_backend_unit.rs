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
use gram_gui_v1::app::{build_address_qr, NavigationState, Tab};
use gram_gui_v1::backend::{BackendCommand, BackendEvent, BackendHandle};
use gram_gui_v1::config::{
    resolve_data_dir, ConnectionMode, EcosystemConfig, GuiConfig, NetworkKind, PruneChoice,
    RemoteNodePreset, UiMode,
};
use gram_gui_v1::rpc::PublicWalletRpcClient;
use gram_gui_v1::sanitize::{display_memo_bytes, sanitize_terminal_text, ActivityLog};
use gram_gui_v1::wallet_ops::{
    create_wallet, format_atoms, format_gram, open_wallet, parse_gram_to_atoms, restore_wallet,
    validate_recipient_address, wallet_paths, AddressValidation,
};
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
    assert_eq!(cfg.network, NetworkKind::Mainnet);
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

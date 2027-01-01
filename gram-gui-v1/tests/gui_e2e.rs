//! Live headless E2E tests for the `gram-gui-v1` backend controller
//! (no display server required).
//!
//! 1. `e2e_wallet_only_remote_mode_real_plonky3_spend_and_proof`:
//!    Drives two `BackendHandle` instances in **Wallet-Only Remote Mode**
//!    against a real `NodeV1` + V1-7a `PublicWalletRpcHandle` (zero local node
//!    storage in either wallet dir):
//!    - Syncs 106 mined blocks so block 1's coinbase matures
//!    - Sends a real Plonky3 STARK transaction with a bidi-containing memo
//!    - Mines confirmation blocks 107 & 108 via the node's admin RPC
//!    - Syncs recipient wallet, verifies exact balance & sanitized memo
//!    - Verifies Sender's exported payment proof JSON completely offline.
//!
//! 2. `e2e_embedded_local_node_and_public_gateway_toggle`:
//!    Drives `BackendHandle` in **Embedded Local Node** mode (`Proofs` default):
//!    - Confirms embedded strict `NodeV1` starts cleanly
//!    - Toggles the V1-7a Mobile/Remote Wallet Gateway ON (0600 bearer token)
//!    - Verifies authenticated 9-method public RPC succeeds, unauthenticated
//!      call is rejected, and forbidden admin RPC (`getblocktemplate`) returns
//!      HTTP 403 at the gateway
//!    - Toggles gateway OFF and shuts down cleanly.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gram_cli_v1::public_rpc::{PublicWalletRpcConfig, PublicWalletRpcHandle, PublicWalletRpcToken};
use gram_gui_v1::app::{reconcile_startup_banner, Banner, BannerKind};
use gram_gui_v1::backend::{
    BackendCommand, BackendEvent, BackendHandle, GatewayStatusSnapshot, NodeStatusSnapshot,
};
use gram_gui_v1::wallet_ops::{TxCategory, TxDetail, TxMaturityState};
use gram_gui_v1::config::{node_db_path, public_gateway_token_path, ConnectionMode, NetworkKind};
use gram_gui_v1::rpc::PublicWalletRpcClient;
use gram_node_v1::{NodeV1, NodeV1Config};
use gram_pow::{
    subsidy_atoms, tx_merkle_root, CoinbaseOutputV1, CoinbaseV1, DigestV1, Header, GENESIS_TIME,
    MAX_TARGET,
};
use gram_rpc::client::RpcClient;
use gram_rpc::config::{BearerToken, RpcConfig};
use gram_rpc::wire::patch_block_skeleton;
use gram_rpc::ManualClock;
use gram_storage::{BlockTemplate, PruneMode, Storage, ValidationMode};
use gram_wallet::address::decode_address_v1;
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
            "gram-gui-v1-e2e-{label}-{}-{nanos}-{id}",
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

fn wait_for<T>(
    backend: &BackendHandle,
    timeout: Duration,
    label: &str,
    mut matcher: impl FnMut(BackendEvent) -> Option<T>,
) -> T {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            panic!("timed out waiting for {label}");
        }
        if let Some(evt) = backend.recv_event_timeout(remaining.min(Duration::from_millis(250))) {
            if let Some(found) = matcher(evt) {
                return found;
            }
        }
    }
}

fn open_skip_pow(path: &Path, g: [u8; 64]) -> Storage {
    let mut storage = Storage::open_with_mode_and_prune(
        path,
        g,
        None,
        ValidationMode::SkipPow,
        PruneMode::Proofs {
            keep_blocks: PruneMode::MIN_KEEP_BLOCKS,
        },
    )
    .expect("open SkipPow storage");
    let header = Header::new(
        g,
        0,
        [0u8; 64],
        GENESIS_TIME,
        MAX_TARGET,
        storage.empty_state_root(),
        tx_merkle_root(&[]),
    );
    storage
        .initialize_genesis_with_time(&header, 0, GENESIS_TIME)
        .expect("init SkipPow genesis");
    storage
}

fn dummy_payout(index: u32) -> CoinbaseOutputV1 {
    CoinbaseOutputV1 {
        value: 1,
        pk: [index + 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        rho: [index + 1, index + 101, 3, 4],
        rcm: [index + 201, index + 301, 7, 8],
    }
}

fn dummy_payout_json(index: u32) -> Value {
    json!({
        "value": 1,
        "pk": [index + 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        "rho": [index + 1, index + 101, 3, 4],
        "rcm": [index + 201, index + 301, 7, 8],
    })
}

fn build_mature_chain(
    path: &Path,
    g: [u8; 64],
    sender_pk: DigestV1,
    coinbase_atoms: u64,
) -> (Storage, u64) {
    let mut storage = open_skip_pow(path, g);
    let mut timestamp = 1_900_000_000u64;
    for height in 1..=106u64 {
        let coinbase = if height == 1 {
            CoinbaseV1 {
                version: 1,
                height,
                subsidy: subsidy_atoms(height),
                fees_total: 0,
                outputs: vec![CoinbaseOutputV1 {
                    value: coinbase_atoms,
                    pk: sender_pk,
                    rho: [11, 22, 33, 44],
                    rcm: [55, 66, 77, 88],
                }],
            }
        } else {
            CoinbaseV1 {
                version: 1,
                height,
                subsidy: subsidy_atoms(height),
                fees_total: 0,
                outputs: vec![dummy_payout(1000 + height as u32)],
            }
        };
        let body = storage
            .seal_next_block(BlockTemplate {
                timestamp,
                nonce: 0,
                coinbase,
                transactions: Vec::new(),
            })
            .expect("seal block");
        storage.connect_block(&body).expect("connect block");
        timestamp += 10;
    }
    (storage, timestamp)
}

fn mine_template_block(admin: &mut RpcClient, payout_index: u32) -> Value {
    let template = admin
        .call("getblocktemplate", json!([[dummy_payout_json(payout_index)]]))
        .expect("getblocktemplate");
    let skeleton_hex = template["block_skeleton_hex"]
        .as_str()
        .expect("block_skeleton_hex");
    let skeleton = hex::decode(skeleton_hex).expect("decode skeleton");
    let raw_block = patch_block_skeleton(&skeleton, 0, None).expect("patch skeleton");
    admin
        .call("submitblock", json!([hex::encode(raw_block)]))
        .expect("submitblock")
}

#[test]
fn e2e_wallet_only_remote_mode_real_plonky3_spend_and_proof() {
    let tmp = TempDir::new("remote-e2e");
    let sender_dir = tmp.path().join("sender-wallet");
    let recipient_dir = tmp.path().join("recipient-wallet");
    let node_db = tmp.path().join("remote-node.redb");

    // 1. Pre-create Sender and Recipient wallets in Wallet-Only Remote Mode
    //    (placeholder remote URL first; switched to the live public gateway once started).
    let mut sender =
        BackendHandle::start(sender_dir.clone(), Some(NetworkKind::Regtest)).expect("sender");
    sender
        .send(BackendCommand::CreateWallet {
            network: NetworkKind::Regtest,
            connection_mode: ConnectionMode::Remote,
            remote_url: "http://127.0.0.1:1".to_string(),
            remote_token: None,
            password: Zeroizing::new("sender-pass".to_string()),
            passphrase: Zeroizing::new(String::new()),
        })
        .unwrap();
    let sender_addr = wait_for(&sender, Duration::from_secs(30), "sender created", |evt| {
        match evt {
            BackendEvent::WalletCreated { snapshot, .. } => Some(snapshot.primary_address),
            _ => None,
        }
    });
    let sender_pk = decode_address_v1(&sender_addr).expect("decode sender addr").pk;

    let mut recipient =
        BackendHandle::start(recipient_dir.clone(), Some(NetworkKind::Regtest)).expect("recipient");
    recipient
        .send(BackendCommand::CreateWallet {
            network: NetworkKind::Regtest,
            connection_mode: ConnectionMode::Remote,
            remote_url: "http://127.0.0.1:1".to_string(),
            remote_token: None,
            password: Zeroizing::new("recipient-pass".to_string()),
            passphrase: Zeroizing::new(String::new()),
        })
        .unwrap();
    let recipient_addr =
        wait_for(&recipient, Duration::from_secs(30), "recipient created", |evt| match evt {
            BackendEvent::WalletCreated { snapshot, .. } => Some(snapshot.primary_address),
            _ => None,
        });

    // 2. Build a 106-block regtest chain paying 20.00000000 GRAM (2,000,000,000 atoms)
    //    to Sender in block 1 (mature at height 106) and start real NodeV1 + V1-7a gateway.
    let g = NetworkKind::Regtest.chain_id().unwrap();
    let coinbase_atoms = 2_000_000_000u64;
    let (storage, next_ts) = build_mature_chain(&node_db, g, sender_pk, coinbase_atoms);
    let clock = Arc::new(ManualClock::new(next_ts));

    let admin_token = Arc::new(BearerToken::generate().expect("admin token"));
    let mut rpc = RpcConfig::default();
    rpc.bind_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    rpc.bearer_token = Some(Arc::clone(&admin_token));

    let mut node_cfg = NodeV1Config::new("gram-regtest-v0", g, &node_db);
    node_cfg.prune_mode = PruneMode::Proofs {
        keep_blocks: PruneMode::MIN_KEEP_BLOCKS,
    };
    node_cfg.rpc = rpc;
    node_cfg.allow_test_storage = true;
    let mut node = NodeV1::from_storage(node_cfg, storage, clock.clone()).expect("open NodeV1");
    node.start().expect("start NodeV1");
    let admin_addr = node.local_rpc_addr().expect("admin rpc addr");

    let public_token_str = "a".repeat(64);
    let public_token = Arc::new(
        PublicWalletRpcToken::from_bytes(public_token_str.as_bytes()).expect("public token"),
    );
    let mut gw_cfg = PublicWalletRpcConfig::new(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        admin_addr,
        Arc::clone(&admin_token),
    );
    gw_cfg.public_token = Some(public_token);
    let mut gateway = PublicWalletRpcHandle::start(gw_cfg).expect("start V1-7a gateway");
    let gateway_url = format!("http://{}/rpc", gateway.local_addr());

    // 3. Point both GUI backends at the V1-7a public gateway (Wallet-Only Remote Mode).
    for handle in [&sender, &recipient] {
        handle
            .send(BackendCommand::SetConnectionConfig {
                connection_mode: ConnectionMode::Remote,
                prune_mode: gram_gui_v1::config::PruneChoice::Proofs,
                remote_url: gateway_url.clone(),
                remote_token: Some(Zeroizing::new(public_token_str.clone())),
            })
            .unwrap();
        let status: NodeStatusSnapshot =
            wait_for(handle, Duration::from_secs(15), "remote node status", |evt| match evt {
                BackendEvent::NodeStatus(s) if s.connected => Some(s),
                _ => None,
            });
        assert_eq!(status.connection_mode, ConnectionMode::Remote);
        assert!(!status.local_node_running);
        assert_eq!(status.height, 106);
    }

    // Confirm ZERO local blockchain DB was created in Wallet-Only Remote Mode.
    assert!(!node_db_path(&sender_dir, NetworkKind::Regtest).exists());
    assert!(!node_db_path(&recipient_dir, NetworkKind::Regtest).exists());

    // 4. Sync Sender via Wallet-Only Remote Mode -> verify matured 20 GRAM spendable.
    //    (Frozen `PowWallet::scan_block` runs Argon2id snapshot sealing per block;
    //    under throttled/contended QEMU TCG emulation 107 blocks can take 8-14 minutes.)
    sender.send(BackendCommand::SyncWallet).unwrap();
    let synced_sender = wait_for(&sender, Duration::from_secs(1200), "sender sync", |evt| {
        match evt {
            BackendEvent::SyncFinished { snapshot, .. } => Some(snapshot),
            BackendEvent::Error(err) => panic!("sender sync failed: {err}"),
            _ => None,
        }
    });
    assert_eq!(synced_sender.synced_height, 106);
    assert_eq!(synced_sender.spendable_atoms, coinbase_atoms);

    // 5. Execute real Plonky3 STARK spend from Sender -> Recipient with untrusted bidi in memo.
    let send_atoms = 1_234_567_890u64;
    let fee_atoms = 10_000u64;
    let raw_memo = "Order #77 \u{202e}verified";
    sender
        .send(BackendCommand::ExecuteSend {
            recipient: recipient_addr.clone(),
            amount_atoms: send_atoms,
            fee_atoms,
            memo: raw_memo.to_string(),
        })
        .unwrap();

    let mut saw_proving_progress = false;
    let outcome = wait_for(&sender, Duration::from_secs(300), "real Plonky3 send", |evt| {
        match evt {
            BackendEvent::SendProgress { stage, .. } => {
                if stage.contains("STARK") {
                    saw_proving_progress = true;
                }
                None
            }
            BackendEvent::SendCompleted { outcome, .. } => Some(outcome),
            BackendEvent::Error(err) => panic!("real Plonky3 send failed: {err}"),
            _ => None,
        }
    });
    assert!(
        saw_proving_progress,
        "must emit non-blocking STARK proving progress events"
    );
    assert_eq!(outcome.amount_atoms, send_atoms);
    assert_eq!(outcome.fee_atoms, fee_atoms);
    assert_eq!(outcome.change_atoms, coinbase_atoms - send_atoms - fee_atoms);
    assert_eq!(outcome.txid_hex.len(), 128);

    // 6. Mine block 107 (includes the real Plonky3 tx from mempool) + block 108 (confirmation).
    let mut admin_client = RpcClient::new(admin_addr).with_token(Arc::clone(&admin_token));
    let mempool = admin_client
        .call("getmempoolinfo", json!([]))
        .expect("getmempoolinfo");
    assert_eq!(mempool["size"].as_u64(), Some(1), "tx must be in mempool");

    clock.advance(10);
    let b107 = mine_template_block(&mut admin_client, 2001);
    assert_eq!(b107["height"].as_u64(), Some(107));
    clock.advance(10);
    let b108 = mine_template_block(&mut admin_client, 2002);
    assert_eq!(b108["height"].as_u64(), Some(108));

    // 7. Sync Recipient over V1-7a public gateway -> verify balance & sanitized memo.
    recipient.send(BackendCommand::SyncWallet).unwrap();
    let (recip_snap, recip_history) =
        wait_for(&recipient, Duration::from_secs(1200), "recipient sync", |evt| match evt {
            BackendEvent::SyncFinished {
                snapshot, history, ..
            } => Some((snapshot, history)),
            BackendEvent::Error(err) => panic!("recipient sync failed: {err}"),
            _ => None,
        });
    assert_eq!(recip_snap.synced_height, 108);
    assert_eq!(recip_snap.spendable_atoms, send_atoms);
    assert_eq!(recip_history.len(), 1);
    assert_eq!(recip_history[0].txid_hex, outcome.txid_hex);
    assert_eq!(recip_history[0].amount_atoms, send_atoms);
    assert_eq!(recip_history[0].memo, "Order #77 \\u{202e}verified");
    assert!(
        !recip_history[0].memo.contains('\u{202e}'),
        "raw bidi override must never reach UI history"
    );

    // 8. Offline payment proof verification via Recipient backend controller.
    recipient
        .send(BackendCommand::VerifyPaymentProofOffline {
            proof_json: outcome.payment_proof_json.clone(),
            expected_network: NetworkKind::Regtest,
        })
        .unwrap();
    let verified = wait_for(
        &recipient,
        Duration::from_secs(15),
        "offline payment proof verify",
        |evt| match evt {
            BackendEvent::PaymentProofVerified(info) => Some(info),
            BackendEvent::Error(err) => panic!("proof verification failed: {err}"),
            _ => None,
        },
    );
    assert!(verified.valid);
    assert_eq!(verified.txid_hex, outcome.txid_hex);
    assert_eq!(verified.value_atoms, send_atoms);
    assert_eq!(verified.recipient_address, recipient_addr);
    assert_eq!(verified.memo, "Order #77 \\u{202e}verified");

    // 9. Cake Wallet-style Transaction Details inspection over V1-7a public RPC gateway
    //    (verifies header hash + timestamp enrichment, sanitized memo, notes, and proof flag).
    recipient
        .send(BackendCommand::InspectTransaction {
            txid_hex: outcome.txid_hex.clone(),
        })
        .unwrap();
    let recip_detail: TxDetail = wait_for(
        &recipient,
        Duration::from_secs(15),
        "recipient tx detail",
        |evt| match evt {
            BackendEvent::TxDetailLoaded(d) => Some(d),
            BackendEvent::Error(err) => panic!("recipient inspect failed: {err}"),
            _ => None,
        },
    );
    assert_eq!(recip_detail.category, TxCategory::Received);
    assert_eq!(recip_detail.amount_atoms, send_atoms);
    assert_eq!(recip_detail.height, 107);
    assert_eq!(recip_detail.confirmations, 2);
    assert_eq!(
        recip_detail.maturity,
        TxMaturityState::Confirmed {
            confirmations: 2,
            unlocked_at_height: 107,
        }
    );
    assert!(recip_detail.block_hash_hex.as_ref().is_some_and(|h| h.len() == 128));
    assert!(recip_detail.block_timestamp.is_some());
    assert_eq!(recip_detail.memo, "Order #77 \\u{202e}verified");
    assert_eq!(recip_detail.notes.len(), 1);
    assert!(!recip_detail.notes[0].is_coinbase);
    assert_eq!(recip_detail.notes[0].value_atoms, send_atoms);
    assert_eq!(recip_detail.notes[0].status_label, "Unspent (Spendable)");
    assert!(recip_detail.notes[0].leaf_index.is_some());

    // Sync Sender to 108 and inspect the outgoing transaction as well.
    sender.send(BackendCommand::SyncWallet).unwrap();
    wait_for(&sender, Duration::from_secs(120), "sender sync to 108", |evt| match evt {
        BackendEvent::SyncFinished { synced_height, .. } if synced_height == 108 => Some(()),
        BackendEvent::Error(err) => panic!("sender post-send sync failed: {err}"),
        _ => None,
    });
    sender
        .send(BackendCommand::InspectTransaction {
            txid_hex: outcome.txid_hex.clone(),
        })
        .unwrap();
    let sender_detail: TxDetail = wait_for(
        &sender,
        Duration::from_secs(15),
        "sender tx detail",
        |evt| match evt {
            BackendEvent::TxDetailLoaded(d) => Some(d),
            BackendEvent::Error(err) => panic!("sender inspect failed: {err}"),
            _ => None,
        },
    );
    assert_eq!(sender_detail.category, TxCategory::Sent);
    assert_eq!(sender_detail.amount_atoms, send_atoms);
    assert_eq!(sender_detail.fee_atoms, fee_atoms);
    assert!(sender_detail.has_payment_proof);
    assert_eq!(sender_detail.address.as_deref(), Some(recipient_addr.as_str()));
    assert_eq!(sender_detail.memo, "Order #77 \\u{202e}verified");
    assert!(sender_detail.block_hash_hex.is_some());
    assert!(sender_detail.block_timestamp.is_some());
    assert_eq!(sender_detail.notes.len(), 1);
    assert_eq!(sender_detail.notes[0].role, "Change Output");
    assert_eq!(sender_detail.notes[0].value_atoms, outcome.change_atoms);

    // Clean shutdown of GUI backends, gateway, and node.
    sender.shutdown();
    recipient.shutdown();
    gateway.shutdown();
    node.shutdown().expect("node shutdown");
}

#[test]
fn e2e_embedded_local_node_and_public_gateway_toggle() {
    let tmp = TempDir::new("embedded-node");
    let data_dir = tmp.path().join("gui-local");

    // Pre-initialize only genesis block 0 in the node DB (using SkipPow in the
    // test fixture so we avoid grinding ~4,096 Argon2d hashes under QEMU TCG),
    // then close storage so the GUI backend opens it through production
    // strict `NodeV1::open` (`ValidationMode::Strict`, `PruneMode::Proofs`).
    let regtest_db = node_db_path(&data_dir, NetworkKind::Regtest);
    std::fs::create_dir_all(regtest_db.parent().unwrap()).expect("create node db dir");
    let g = NetworkKind::Regtest.chain_id().unwrap();
    let pre_storage = open_skip_pow(&regtest_db, g);
    drop(pre_storage);

    let mut backend =
        BackendHandle::start(data_dir.clone(), Some(NetworkKind::Regtest)).expect("start backend");

    // 1. Create wallet in Embedded Local Node mode (default Proofs prune mode).
    backend
        .send(BackendCommand::CreateWallet {
            network: NetworkKind::Regtest,
            connection_mode: ConnectionMode::Local,
            remote_url: String::new(),
            remote_token: None,
            password: Zeroizing::new("local-node-pw".to_string()),
            passphrase: Zeroizing::new(String::new()),
        })
        .unwrap();

    // Embedded strict NodeV1 starts RPC; verify startup banner event is emitted
    // and auto-clears once NodeStatus transitions to Ready.
    let mut startup_banner: Option<Banner> = None;
    let status = wait_for(&backend, Duration::from_secs(120), "embedded NodeV1 ready", |evt| {
        match evt {
            BackendEvent::NodeStarting(msg) => {
                startup_banner = Some(Banner {
                    kind: BannerKind::NodeStartup,
                    text: msg,
                });
                None
            }
            BackendEvent::NodeStatus(s) if s.connected && s.local_node_running => {
                reconcile_startup_banner(&mut startup_banner, &s);
                Some(s)
            }
            BackendEvent::Error(err) => panic!("embedded node startup failed: {err}"),
            _ => None,
        }
    });
    assert!(
        startup_banner.is_none(),
        "startup banner must auto-clear once embedded NodeV1 transitions to Ready"
    );
    assert_eq!(status.connection_mode, ConnectionMode::Local);
    assert_eq!(status.prune_mode_label, "proofs");
    assert_eq!(status.height, 0);
    assert!(node_db_path(&data_dir, NetworkKind::Regtest).is_file());

    // 2. Toggle V1-7a Mobile/Remote Wallet Gateway ON (ephemeral loopback port + 0600 bearer token).
    backend
        .send(BackendCommand::TogglePublicGateway {
            enable: true,
            bind_addr: "127.0.0.1:0".to_string(),
            require_token: true,
            regenerate_token: false,
        })
        .unwrap();
    let gw: GatewayStatusSnapshot =
        wait_for(&backend, Duration::from_secs(15), "gateway started", |evt| match evt {
            BackendEvent::GatewayStatus(s) if s.running => Some(s),
            BackendEvent::Error(err) => panic!("gateway start failed: {err}"),
            _ => None,
        });
    assert!(gw.token_protected);
    assert!(gw.listen_url.starts_with("http://127.0.0.1:"));

    let token_path = public_gateway_token_path(&data_dir);
    assert!(token_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let pairing: Value = serde_json::from_str(&gw.pairing_payload).expect("pairing JSON");
    let pub_url = pairing["url"].as_str().expect("pairing url");
    let pub_tok = pairing["bearer_token"].as_str().expect("pairing bearer_token");
    assert_eq!(pairing["network"].as_str(), Some("regtest"));

    // 3. Authenticated remote 9-method call succeeds.
    let mut remote_ok =
        PublicWalletRpcClient::new(pub_url, Some(pub_tok)).expect("remote client");
    let info = remote_ok.get_blockchain_info().expect("public getblockchaininfo");
    assert_eq!(info["blocks"].as_u64(), Some(0));

    // 4. Unauthenticated request is rejected with HTTP 401.
    let mut remote_noauth = PublicWalletRpcClient::new(pub_url, None).expect("noauth client");
    let err_unauth = remote_noauth
        .get_blockchain_info()
        .expect_err("unauthenticated request must fail");
    assert!(
        err_unauth.contains("401") || err_unauth.contains("unauthorized") || err_unauth.contains("-32001"),
        "expected auth rejection, got: {err_unauth}"
    );

    // 5. Direct HTTP call for forbidden admin method `getblocktemplate` returns HTTP 403.
    let gw_addr: SocketAddr = gw.bind_addr.parse().expect("gateway addr");
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"getblocktemplate","params":[]}"#;
    let req = format!(
        "POST /rpc HTTP/1.1\r\nHost: {gw_addr}\r\nAuthorization: Bearer {pub_tok}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect(gw_addr).expect("connect gateway");
    stream.write_all(req.as_bytes()).expect("write request");
    let mut raw_resp = String::new();
    stream.read_to_string(&mut raw_resp).expect("read response");
    assert!(
        raw_resp.starts_with("HTTP/1.1 403"),
        "expected 403 Forbidden for admin RPC on public gateway, got: {}",
        raw_resp.lines().next().unwrap_or("")
    );

    // 6. Toggle public gateway OFF cleanly.
    backend
        .send(BackendCommand::TogglePublicGateway {
            enable: false,
            bind_addr: gw.bind_addr.clone(),
            require_token: true,
            regenerate_token: false,
        })
        .unwrap();
    wait_for(&backend, Duration::from_secs(15), "gateway stopped", |evt| match evt {
        BackendEvent::GatewayStatus(s) if !s.running => Some(()),
        _ => None,
    });

    // 7. Clean shutdown.
    backend.send(BackendCommand::Shutdown).unwrap();
    wait_for(&backend, Duration::from_secs(20), "clean shutdown", |evt| match evt {
        BackendEvent::ShutdownComplete => Some(()),
        _ => None,
    });
    backend.shutdown();
}

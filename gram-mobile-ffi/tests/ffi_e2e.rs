//! Phase V1-7b mobile FFI integration tests.
//!
//! * `mobile_wallet_restore_matches_core_cli_sidecar_and_honors_confirmations`
//!   proves CLI sidecar/schema parity and confirms `wallet_open` passes the
//!   sidecar's confirmation threshold to the core.
//! * `mobile_ffi_live_public_gateway_spend_proof_negative_and_lock` runs a
//!   complete regtest-chain spend over a real NodeV1 and the V1-7a public
//!   wallet gateway, rebuilding block 107 through the internal admin template
//!   path with the real Plonky3 proof, then exercises a clean fork rollback.
//! * `mobile_ffi_benchmark_spend_proof_runs_real_plonky3` runs the
//!   self-contained one-real/one-dummy benchmark.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gram_cli_v1::public_rpc::{PublicWalletRpcConfig, PublicWalletRpcHandle};
use gram_cli_v1::tui::sanitize_terminal_text;
use gram_mobile_ffi::{
    chain_id_for_network, wallet_benchmark_spend_proof, wallet_create, wallet_open, wallet_restore,
    wallet_validate_address, wallet_verify_payment_proof, MobileWallet, MobileWalletError,
    SyncProgress, WalletTxRecord,
};
use gram_node_v1::{NodeV1, NodeV1Config};
use gram_pow::{
    subsidy_atoms, tx_merkle_root, CoinbaseOutputV1, CoinbaseV1, DigestV1, Header, GENESIS_TIME,
    MAX_TARGET,
};
use gram_rpc::client::RpcClient;
use gram_rpc::config::{BearerToken, RpcConfig};
use gram_rpc::wire::patch_block_skeleton;
use gram_rpc::{ManualClock, RpcClock};
use gram_storage::{BlockTemplate, PruneMode, Storage, ValidationMode};
use gram_wallet::address::{decode_address_v1, encode_address_v1, AddressV1, NetworkId};
use gram_wallet::cold::ColdSignerV1;
use gram_wallet::encsnap::{open_encrypted_snapshot_v1, seal_encrypted_snapshot_v1};
use gram_wallet::mnemonic::{
    master_key_v1, mnemonic_from_entropy_24_v1, mnemonic_from_entropy_25_v1,
    wallet_keys_from_master_v1, ARGON2_PRODUCTION_V1,
};
use gram_wallet::pow::PowWallet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let id = NEXT_TEMP.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "gram-mobile-ffi-{label}-{}-{nanos}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create test temp directory");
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

fn wallet_dir(root: &TempDir, label: &str) -> String {
    root.path().join(label).to_string_lossy().into_owned()
}

/// Exact `gram-cli-v1` sidecar JSON schema (private in the CLI crate).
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

fn read_sidecar_plaintext(dir: &str, password: &str) -> Vec<u8> {
    let bytes = std::fs::read(Path::new(dir).join("wallet.redb.keys")).expect("read sidecar");
    open_encrypted_snapshot_v1(password.as_bytes(), &bytes)
        .expect("decrypt sidecar")
        .to_vec()
}

fn write_sidecar_plaintext(dir: &str, password: &str, plaintext: &[u8]) {
    let envelope = seal_encrypted_snapshot_v1(password.as_bytes(), plaintext, ARGON2_PRODUCTION_V1)
        .expect("seal sidecar");
    std::fs::write(Path::new(dir).join("wallet.redb.keys"), envelope)
        .expect("write sidecar");
}

fn expected_address(phrase: &str, network: NetworkId, chain_id: [u8; 64]) -> String {
    let master = master_key_v1(phrase, "", ARGON2_PRODUCTION_V1).expect("master");
    let keys = wallet_keys_from_master_v1(&master, chain_id, 0, 0).expect("keys");
    encode_address_v1(&AddressV1 {
        network,
        pk: keys.pk,
        ek: keys.kem.encapsulation_key,
    })
    .expect("address")
}

// ---------------------------------------------------------------------------
// Parity test: known mnemonic, core derivation, CLI sidecar and confirmations
// ---------------------------------------------------------------------------

#[test]
fn mobile_wallet_restore_matches_core_cli_sidecar_and_honors_confirmations() {
    let temp = TempDir::new("parity");
    let password = "mobile-ffi-test-password";
    let phrase = mnemonic_from_entropy_25_v1(&[0x6Cu8; 32], 0).expect("known 25-word phrase");
    let g = chain_id_for_network("regtest").expect("regtest chain id");
    let expected = expected_address(&phrase, NetworkId::Regtest, g);
    // Cross-check the address with the cold signer path used by the CLI.
    let signer = ColdSignerV1::from_mnemonic_25_v1(&phrase, "", g, 0).expect("cold signer");
    let bundle = signer.address_bundle_v1(0).expect("signer address bundle");
    let master = master_key_v1(&phrase, "", ARGON2_PRODUCTION_V1).expect("master");
    let keys = wallet_keys_from_master_v1(&master, g, 0, 0).expect("wallet keys");
    assert_eq!(bundle.pk, keys.pk);
    assert_eq!(bundle.ek_kem, keys.kem.encapsulation_key);

    let dir = wallet_dir(&temp, "wallet-regtest");
    let summary = wallet_restore(
        dir.clone(),
        phrase.clone(),
        password.to_string(),
        "regtest".to_string(),
        None,
        0,
    )
    .expect("restore known mnemonic");
    assert_eq!(summary.primary_address, expected);
    assert_eq!(summary.network, "regtest");
    assert_eq!(summary.synced_height, 0);
    assert_eq!(summary.spendable_atoms, 0);
    assert_eq!(summary.pending_atoms, 0);
    assert_eq!(summary.unspent_note_count, 0);
    assert_eq!(summary.tx_count, 0);

    // Decrypt the mobile sidecar with the same envelope as the CLI and check
    // the exact schema and every field.
    let plaintext = read_sidecar_plaintext(&dir, password);
    let value: Value = serde_json::from_slice(&plaintext).expect("sidecar JSON");
    let object = value.as_object().expect("sidecar object");
    let actual_keys: BTreeSet<&str> = object.keys().map(String::as_str).collect();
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
    assert_eq!(actual_keys, expected_keys, "CLI sidecar field set must match");
    let sidecar: CliSidecar = serde_json::from_value(value).expect("CLI sidecar schema");
    assert_eq!(sidecar.format, "gram-cli-v1-wallet-keys/1");
    assert_eq!(sidecar.version, 1);
    assert_eq!(sidecar.g_chain_hex, hex::encode(g));
    assert_eq!(
        sidecar.g_pool1_hex,
        hex::encode(gram_pow::encode_digest_v1(&gram_pow::hash_pool_v1(&g)).unwrap())
    );
    assert_eq!(sidecar.mnemonic, phrase);
    assert_eq!(sidecar.passphrase, "");
    assert_eq!(sidecar.account, 0);
    assert_eq!(sidecar.gap, 1);
    assert_eq!(sidecar.confirmations, 1);
    assert_eq!(sidecar.address_network, "regtest");

    // The mobile-created wallet.redb opens with the frozen core wallet and
    // the same mnemonic-derived key.
    let wallet_path = temp.path().join("wallet-regtest").join("wallet.redb");
    let core_wallet = PowWallet::open_encrypted_with_confirmations(
        &wallet_path,
        password.as_bytes(),
        g,
        keys.clone(),
        1,
    )
    .expect("core PowWallet opens mobile wallet.redb");
    assert_eq!(core_wallet.chain_id(), g);
    assert_eq!(core_wallet.tip_height(), None);
    assert_eq!(core_wallet.keys().pk, keys.pk);
    drop(core_wallet);

    // FFI open honors sidecar.confirmations. Re-seal the same sidecar with
    // confirmations=6, reopen, and verify the core wallet receives (and
    // persists) that value rather than a hardcoded mobile default of 1.
    let wallet = wallet_open(dir.clone(), password.to_string()).expect("open restored wallet");
    assert_eq!(wallet.normal_confirmations().expect("confirmations"), 1);
    assert_eq!(wallet.summary().expect("summary"), summary);
    drop(wallet);
    let mut sidecar: CliSidecar =
        serde_json::from_slice(&read_sidecar_plaintext(&dir, password)).expect("sidecar");
    sidecar.confirmations = 6;
    let sidecar_bytes = serde_json::to_vec(&sidecar).expect("serialize sidecar");
    write_sidecar_plaintext(&dir, password, &sidecar_bytes);
    let reopened =
        wallet_open(dir.clone(), password.to_string()).expect("reopen with confirmations=6");
    assert_eq!(
        reopened.normal_confirmations().expect("confirmations"),
        6,
        "wallet_open must pass sidecar.confirmations to PowWallet"
    );
    assert_eq!(
        reopened.summary().expect("summary").primary_address,
        expected
    );
    drop(reopened);

    // Wrong password is rejected cleanly and never echoed.
    let wrong = wallet_open(dir.clone(), "definitely-the-wrong-password".to_string())
        .err()
        .expect("wrong password must fail");
    assert!(matches!(wrong, MobileWalletError::WrongPassword));

    // 24-word input is converted to the canonical 25-word form in the
    // sidecar, with the requested birthday week embedded.
    let entropy24 = [0x3Bu8; 32];
    let phrase24 = mnemonic_from_entropy_24_v1(&entropy24);
    let canonical25 = mnemonic_from_entropy_25_v1(&entropy24, 2).expect("canonical 25");
    let g_testnet = chain_id_for_network("testnet").expect("testnet chain id");
    let dir24 = wallet_dir(&temp, "wallet-testnet-24");
    let summary24 = wallet_restore(
        dir24.clone(),
        phrase24,
        password.to_string(),
        "testnet".to_string(),
        Some("passphrase-ignored-in-address".to_string()),
        2 * gram_wallet::mnemonic::BIRTHDAY_WEEK_BLOCKS,
    )
    .expect("restore 24-word mnemonic");
    assert_eq!(summary24.network, "testnet");
    // The expected address uses the empty passphrase because the test wallet
    // above was restored with that passphrase; derive it explicitly here.
    let master24 = master_key_v1(
        &canonical25,
        "passphrase-ignored-in-address",
        ARGON2_PRODUCTION_V1,
    )
    .expect("master");
    let keys24 = wallet_keys_from_master_v1(&master24, g_testnet, 0, 0).expect("keys");
    let expected24 = encode_address_v1(&AddressV1 {
        network: NetworkId::Testnet,
        pk: keys24.pk,
        ek: keys24.kem.encapsulation_key,
    })
    .expect("address");
    assert_eq!(summary24.primary_address, expected24);
    let sidecar24: CliSidecar =
        serde_json::from_slice(&read_sidecar_plaintext(&dir24, password)).expect("sidecar24");
    assert_eq!(sidecar24.mnemonic, canonical25, "sidecar stores canonical 25 words");
    assert_eq!(sidecar24.address_network, "testnet");
    assert_eq!(sidecar24.confirmations, 1);
}

// ---------------------------------------------------------------------------
// Helpers for the live E2E
// ---------------------------------------------------------------------------

fn open_skip_pow(path: &Path, g: [u8; 64]) -> Storage {
    let mut storage = Storage::open_with_mode_and_prune(
        path,
        g,
        None,
        ValidationMode::SkipPow,
        PruneMode::Archive,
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
        .expect("initialize SkipPow genesis");
    storage
}

fn payout_output(index: u32) -> CoinbaseOutputV1 {
    CoinbaseOutputV1 {
        value: 1,
        pk: [index + 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        rho: [index + 1, index + 101, 3, 4],
        rcm: [index + 201, index + 301, 7, 8],
    }
}

fn payout_json(index: u32) -> Value {
    json!({
        "value": 1,
        "pk": [index + 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        "rho": [index + 1, index + 101, 3, 4],
        "rcm": [index + 201, index + 301, 7, 8],
    })
}

/// Build 0..=106 where block 1's coinbase pays 100000 atoms to the wallet A
/// opening supplied. Mirrors the chaos-soak fixture.
fn build_chain(
    path: &Path,
    g: [u8; 64],
    pk: DigestV1,
    rho: [u32; 4],
    rcm: [u32; 4],
) -> Storage {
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
                    value: 100_000,
                    pk,
                    rho,
                    rcm,
                }],
            }
        } else {
            CoinbaseV1 {
                version: 1,
                height,
                subsidy: subsidy_atoms(height),
                fees_total: 0,
                outputs: vec![payout_output(1000 + height as u32)],
            }
        };
        let body = storage
            .seal_next_block(BlockTemplate {
                timestamp,
                nonce: 0,
                coinbase,
                transactions: Vec::new(),
            })
            .expect("seal canonical chain block");
        storage
            .connect_block(&body)
            .expect("connect canonical chain block");
        timestamp += 10;
    }
    storage
}

fn call_ok(client: &mut RpcClient, method: &str, params: Value) -> Value {
    client
        .call(method, params)
        .unwrap_or_else(|error| panic!("{method} failed: {error}"))
}

fn wait_until_interval(
    label: &str,
    timeout: Duration,
    poll_interval: Duration,
    mut condition: impl FnMut() -> bool,
) {
    let deadline = Instant::now() + timeout;
    loop {
        if condition() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("timed out waiting for {label}");
        }
        std::thread::sleep(poll_interval);
    }
}

/// Pull and apply stripped ranges from the public gateway until `target_tip`.
/// Returns the last applied progress (None if already at/above target).
fn sync_to_tip(
    wallet: &Arc<MobileWallet>,
    client: &mut RpcClient,
    target_tip: u64,
) -> Option<SyncProgress> {
    let mut last = None;
    for _ in 0..32 {
        let cursor = wallet.next_sync_cursor().expect("next_sync_cursor");
        assert_eq!(cursor.max_batch, 64, "mobile sync batch must be 64");
        if cursor.next_height > target_tip {
            return last;
        }
        let range = client
            .call(
                "getstrippedblockrange",
                json!([cursor.next_height, cursor.max_batch]),
            )
            .unwrap_or_else(|error| {
                panic!(
                    "public getstrippedblockrange({}, {}) failed: {error}",
                    cursor.next_height, cursor.max_batch
                )
            });
        assert!(
            range["blocks"]
                .as_array()
                .map(|blocks| !blocks.is_empty())
                .unwrap_or(false),
            "empty stripped range at height {}",
            cursor.next_height
        );
        let json = serde_json::to_string(&range).expect("serialize range result");
        let progress = wallet
            .apply_stripped_block_range(json)
            .unwrap_or_else(|error| panic!("apply_stripped_block_range failed: {error:?}"));
        last = Some(progress);
    }
    panic!("sync exceeded iteration safety limit");
}

fn history_contains(records: &[WalletTxRecord], direction: &str, txid_hex: &str) -> bool {
    records
        .iter()
        .any(|record| record.direction == direction && record.txid_hex == txid_hex)
}

// ---------------------------------------------------------------------------
// Live E2E
// ---------------------------------------------------------------------------

#[test]
fn mobile_ffi_live_public_gateway_spend_proof_negative_and_lock() {
    let temp = TempDir::new("live");
    let password = "mobile-ffi-e2e-password";
    let dir_a = wallet_dir(&temp, "wallet-a");
    let dir_b = wallet_dir(&temp, "wallet-b");
    let created_a = wallet_create(
        dir_a.clone(),
        password.to_string(),
        "regtest".to_string(),
        None,
    )
    .expect("create wallet A");
    let created_b = wallet_create(
        dir_b.clone(),
        password.to_string(),
        "regtest".to_string(),
        None,
    )
    .expect("create wallet B");
    assert_eq!(created_a.mnemonic.split_whitespace().count(), 25);
    assert_eq!(created_b.mnemonic.split_whitespace().count(), 25);
    let a_address_info =
        wallet_validate_address(created_a.primary_address.clone(), "regtest".to_string())
            .expect("validate A address");
    assert!(a_address_info.valid);
    assert_eq!(a_address_info.network, "regtest");
    let a_decoded = decode_address_v1(&created_a.primary_address).expect("decode A address");
    assert_eq!(a_decoded.network, NetworkId::Regtest);
    let b_decoded = decode_address_v1(&created_b.primary_address).expect("decode B address");
    assert_eq!(b_decoded.network, NetworkId::Regtest);
    let g = chain_id_for_network("regtest").expect("regtest chain id");

    let db_path = temp.path().join("node.redb");
    let mut storage = build_chain(&db_path, g, a_decoded.pk, [1, 2, 3, 4], [5, 6, 7, 8]);
    let tip106 = storage.tip().expect("chain tip 106").block_id;
    assert_eq!(storage.tip().expect("chain tip").height, 106);

    // Build a competing block at height 107 on the same state at 106, keep its
    // serialized fields for a later clean reorg test, and roll storage back to
    // 106 before starting the node.
    let fork_coinbase = CoinbaseV1 {
        version: 1,
        height: 107,
        subsidy: subsidy_atoms(107),
        fees_total: 0,
        outputs: vec![payout_output(7777)],
    };
    let fork_body = storage
        .seal_next_block(BlockTemplate {
            timestamp: 1_900_001_060,
            nonce: 0,
            coinbase: fork_coinbase,
            transactions: Vec::new(),
        })
        .expect("seal fork block 107");
    let fork_header_hex = hex::encode(fork_body.header.encode());
    let fork_coinbase_hex = hex::encode(
        fork_body
            .coinbase
            .as_ref()
            .expect("fork coinbase")
            .encode()
            .expect("encode fork coinbase"),
    );
    let fork_id_hex = hex::encode(fork_body.header.block_id());
    storage.connect_block(&fork_body).expect("connect fork block");
    let rolled = storage.rollback_to(tip106).expect("rollback to 106");
    assert_eq!(rolled, 1);
    assert_eq!(storage.tip().expect("tip after rollback").block_id, tip106);
    let fork_range_json = serde_json::to_string(&json!({
        "blocks": [{
            "height": 107,
            "header": {"header_hex": fork_header_hex},
            "coinbase": {"coinbase_hex": fork_coinbase_hex},
            "transactions": []
        }],
        "count": 1,
        "tip_height": 107,
        "next_height": null
    }))
    .expect("serialize fork range");

    let admin_token = Arc::new(BearerToken::generate().expect("admin token"));
    let mut config = NodeV1Config::new("gram-v1-mobile-e2e", g, &db_path);
    config.rpc = RpcConfig::loopback(0);
    config.rpc.bearer_token = Some(admin_token.clone());
    config.allow_test_storage = true;
    let clock: Arc<dyn RpcClock> = Arc::new(ManualClock::new(1_900_000_000));
    let mut node = NodeV1::from_storage(config, storage, clock).expect("build NodeV1");
    node.start().expect("start NodeV1 RPC");
    let node_addr = node.local_rpc_addr().expect("NodeV1 RPC address");
    let mut gateway = PublicWalletRpcHandle::start(PublicWalletRpcConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        node_addr,
        admin_token.clone(),
    ))
    .expect("start public wallet gateway");
    let gateway_addr = gateway.local_addr();
    // Public client knows no admin token and uses the gateway for all wallet
    // sync/anchor/commitment-path reads and the broadcast. The admin client is
    // used only for test mining (`getblocktemplate`/`submitblock`).
    let mut public = RpcClient::new(gateway_addr);
    let mut admin_client = RpcClient::new(node_addr).with_token(admin_token.clone());

    let wallet_a = wallet_open(dir_a.clone(), password.to_string()).expect("open A");
    let wallet_b = wallet_open(dir_b.clone(), password.to_string()).expect("open B");
    assert_eq!(wallet_a.normal_confirmations().expect("A confirmations"), 1);
    assert_eq!(wallet_b.normal_confirmations().expect("B confirmations"), 1);

    let initial_cursor = wallet_a.next_sync_cursor().expect("initial cursor");
    assert_eq!(initial_cursor.next_height, 0);
    assert_eq!(initial_cursor.max_batch, 64);
    assert_eq!(initial_cursor.last_block_hash, None);

    // Sync A and B to height 106 strictly through the public gateway.
    let progress_a =
        sync_to_tip(&wallet_a, &mut public, 106).expect("initial A sync progress");
    assert_eq!(progress_a.synced_height, 106);
    assert!(!progress_a.reorged);
    assert_eq!(progress_a.spendable_atoms, 100_000);
    let progress_b =
        sync_to_tip(&wallet_b, &mut public, 106).expect("initial B sync progress");
    assert_eq!(progress_b.synced_height, 106);
    assert_eq!(progress_b.spendable_atoms, 0);

    let tip106_hex = hex::encode(tip106);
    let cursor_a = wallet_a.next_sync_cursor().expect("cursor A at 106");
    assert_eq!(cursor_a.next_height, 107);
    assert_eq!(cursor_a.last_block_hash.as_deref(), Some(tip106_hex.as_str()));
    let summary_a = wallet_a.summary().expect("summary A at 106");
    assert_eq!(summary_a.synced_height, 106);
    assert_eq!(summary_a.spendable_atoms, 100_000);
    assert_eq!(summary_a.pending_atoms, 0);
    assert_eq!(summary_a.unspent_note_count, 1);
    assert_eq!(summary_a.tx_count, 1);
    let summary_b = wallet_b.summary().expect("summary B at 106");
    assert_eq!(summary_b.synced_height, 106);
    assert_eq!(summary_b.spendable_atoms, 0);
    assert_eq!(summary_b.unspent_note_count, 0);
    assert_eq!(summary_b.tx_count, 0);

    let anchors = call_ok(&mut public, "getanchorroots", json!([null, 500]));
    assert_eq!(anchors["tip_height"], 106);
    let anchors_json = serde_json::to_string(&anchors).expect("serialize anchor roots");
    let memo = "pay \u{1b}[31mRED\u{1b}[0m \u{202e}bidi\u{7}";
    let sanitized_memo = sanitize_terminal_text(memo);
    assert!(memo.len() <= 88);
    let plan = wallet_a
        .plan_send(
            created_b.primary_address.clone(),
            90_000,
            1_000,
            memo.to_string(),
            anchors_json.clone(),
        )
        .expect("plan_send");
    assert_eq!(plan.amount_atoms, 90_000);
    assert_eq!(plan.fee_atoms, 1_000);
    assert_eq!(plan.change_atoms, 9_000);
    assert_eq!(plan.anchor_height, 106);
    assert_eq!(plan.commitment_indices.len(), 1);
    assert_eq!(plan.recipient_address, created_b.primary_address);

    let mut paths: Vec<String> = Vec::new();
    for index in &plan.commitment_indices {
        let path = call_ok(&mut public, "getcommitmentpath", json!([*index]));
        paths.push(serde_json::to_string(&path).expect("serialize one commitment path"));
    }
    let built = wallet_a
        .build_signed_tx(plan.plan_id.clone(), paths)
        .expect("build_signed_tx");
    assert_eq!(built.fee_atoms, 1_000);
    assert_eq!(built.change_atoms, 9_000);
    assert_eq!(built.txid_hex.len(), 128);
    assert!(!built.payment_proof_json.is_empty());

    // Broadcast through the public gateway only. A real proof-carrying raw
    // transaction is ~650 KB as hex+JSON, so the gateway's method-aware cap
    // must admit this `sendrawtransaction` body without any admin fallback.
    assert!(built.raw_tx_hex.len() > 512 * 1024);
    let sent = call_ok(
        &mut public,
        "sendrawtransaction",
        json!([built.raw_tx_hex.clone()]),
    );
    assert_eq!(sent["status"], "accepted", "send result: {sent}");
    assert_eq!(sent["txid"], built.txid_hex);

    // Poll mining-side observations through the public gateway too, slowly
    // enough to stay well inside its read token bucket (20/s refill).
    wait_until_interval(
        "mempool to contain the signed transaction",
        Duration::from_secs(30),
        Duration::from_millis(250),
        || {
            public
                .call("getmempoolinfo", json!([]))
                .ok()
                .and_then(|value| value["size"].as_u64())
                == Some(1)
        },
    );
    let template = call_ok(
        &mut admin_client,
        "getblocktemplate",
        json!([[payout_json(3000)]]),
    );
    assert_eq!(template["height"], 107, "template: {template}");
    assert_eq!(template["regular_count"], 1, "template: {template}");
    assert_eq!(template["txids"][0], built.txid_hex, "template: {template}");
    let skeleton = hex::decode(
        template["block_skeleton_hex"]
            .as_str()
            .expect("template block_skeleton_hex"),
    )
    .expect("decode template skeleton");
    // SkipPow storage accepts a zero nonce; the real Plonky3 spend proof is
    // still verified when the block is connected.
    let mined = patch_block_skeleton(&skeleton, 0, None).expect("patch template nonce");
    let submitted = call_ok(
        &mut admin_client,
        "submitblock",
        json!([hex::encode(&mined)]),
    );
    assert_eq!(submitted["accepted"], true, "submitblock: {submitted}");
    assert_eq!(submitted["status"], "connected", "submitblock: {submitted}");
    wait_until_interval(
        "node tip 107",
        Duration::from_secs(30),
        Duration::from_millis(250),
        || {
            public
                .call("getblockchaininfo", json!([]))
                .ok()
                .and_then(|value| value["blocks"].as_u64())
                == Some(107)
        },
    );
    let chain_info = call_ok(&mut public, "getblockchaininfo", json!([]));
    let block107_hex = chain_info["best_block_hash"]
        .as_str()
        .expect("best_block_hash")
        .to_string();

    // Resync A and B through the public gateway.
    let progress_a = sync_to_tip(&wallet_a, &mut public, 107).expect("A progress at 107");
    assert_eq!(progress_a.synced_height, 107);
    assert_eq!(progress_a.blocks_applied, 1);
    assert!(!progress_a.reorged);
    assert_eq!(progress_a.rollback_height, None);
    assert_eq!(progress_a.spendable_atoms, 9_000);
    assert_eq!(progress_a.last_block_hash.as_deref(), Some(block107_hex.as_str()));
    let progress_b = sync_to_tip(&wallet_b, &mut public, 107).expect("B progress at 107");
    assert_eq!(progress_b.synced_height, 107);
    assert_eq!(progress_b.blocks_applied, 1);
    assert_eq!(progress_b.spendable_atoms, 90_000);

    let cursor_a = wallet_a.next_sync_cursor().expect("cursor A at 107");
    assert_eq!(cursor_a.next_height, 108);
    assert_eq!(cursor_a.last_block_hash.as_deref(), Some(block107_hex.as_str()));
    assert_eq!(cursor_a.max_batch, 64);

    let summary_a = wallet_a.summary().expect("summary A at 107");
    assert_eq!(summary_a.primary_address, created_a.primary_address);
    assert_eq!(summary_a.network, "regtest");
    assert_eq!(summary_a.synced_height, 107);
    assert_eq!(summary_a.spendable_atoms, 9_000);
    assert_eq!(summary_a.pending_atoms, 0);
    assert_eq!(summary_a.unspent_note_count, 1);
    assert_eq!(summary_a.tx_count, 2);
    let summary_b = wallet_b.summary().expect("summary B at 107");
    assert_eq!(summary_b.primary_address, created_b.primary_address);
    assert_eq!(summary_b.network, "regtest");
    assert_eq!(summary_b.synced_height, 107);
    assert_eq!(summary_b.spendable_atoms, 90_000);
    assert_eq!(summary_b.pending_atoms, 0);
    assert_eq!(summary_b.unspent_note_count, 1);
    assert_eq!(summary_b.tx_count, 1);

    let history_a = wallet_a.history(50).expect("A history");
    let outgoing = history_a
        .iter()
        .find(|record| record.direction == "outgoing" && record.txid_hex == built.txid_hex)
        .unwrap_or_else(|| panic!("A history missing outgoing tx: {history_a:?}"));
    assert_eq!(outgoing.amount_atoms, 90_000);
    assert_eq!(outgoing.fee_atoms, 1_000);
    assert_eq!(outgoing.height, 107);
    assert_eq!(outgoing.memo, sanitized_memo);
    let incoming_a = history_a
        .iter()
        .find(|record| record.direction == "incoming")
        .unwrap_or_else(|| panic!("A history missing coinbase incoming tx: {history_a:?}"));
    assert_eq!(incoming_a.amount_atoms, 100_000);
    assert_eq!(incoming_a.fee_atoms, 0);
    assert_eq!(incoming_a.height, 1);
    assert_eq!(incoming_a.memo, "");
    let history_b = wallet_b.history(50).expect("B history");
    assert_eq!(history_b.len(), 1, "B history: {history_b:?}");
    let received_b = &history_b[0];
    assert_eq!(received_b.txid_hex, built.txid_hex);
    assert_eq!(received_b.direction, "incoming");
    assert_eq!(received_b.amount_atoms, 90_000);
    assert_eq!(received_b.fee_atoms, 0);
    assert_eq!(received_b.height, 107);
    assert_eq!(received_b.memo, sanitized_memo);
    assert!(
        !received_b.memo.contains('\u{1b}') && !received_b.memo.contains('\u{202e}'),
        "memo must be terminal-sanitized: {:?}",
        received_b.memo
    );

    // Offline payment-proof verification and its negative cases.
    let verified = wallet_verify_payment_proof(
        built.payment_proof_json.clone(),
        "regtest".to_string(),
    )
    .expect("verify payment proof");
    assert!(verified.valid);
    assert_eq!(verified.txid_hex, built.txid_hex);
    assert_eq!(verified.value_atoms, 90_000);
    assert_eq!(verified.amount_atoms, 90_000);
    assert_eq!(verified.recipient_address, created_b.primary_address);
    assert_eq!(verified.memo, sanitized_memo);
    let wrong_network = wallet_verify_payment_proof(
        built.payment_proof_json.clone(),
        "mainnet".to_string(),
    )
    .expect_err("cross-network proof must fail");
    assert!(matches!(wrong_network, MobileWalletError::NetworkMismatch { .. }));
    let mut tampered: Value =
        serde_json::from_str(&built.payment_proof_json).expect("parse proof envelope");
    tampered["txid_hex"] = json!("00".repeat(64));
    let tampered = serde_json::to_string(&tampered).expect("serialize tampered proof");
    let tampered_error = wallet_verify_payment_proof(tampered, "regtest".to_string())
        .expect_err("tampered proof must fail");
    assert!(matches!(tampered_error, MobileWalletError::InvalidProof { .. }));

    // Address validation negative forms.
    let b_mainnet = encode_address_v1(&AddressV1 {
        network: NetworkId::Mainnet,
        pk: b_decoded.pk,
        ek: b_decoded.ek,
    })
    .expect("mainnet address");
    let mismatch = wallet_validate_address(created_b.primary_address.clone(), "mainnet".to_string())
        .expect("validation returns record");
    assert!(!mismatch.valid);
    assert_eq!(mismatch.network, "regtest");
    assert_eq!(mismatch.pk_hex, "");
    assert_eq!(mismatch.address, created_b.primary_address);
    let undecodable =
        wallet_validate_address("not-a-gram-address".to_string(), "regtest".to_string())
            .expect("validation returns record");
    assert!(!undecodable.valid);
    assert_eq!(undecodable.network, "regtest");
    assert_eq!(undecodable.pk_hex, "");
    let unknown_network =
        wallet_validate_address(created_b.primary_address.clone(), "bogus".to_string())
            .expect_err("unknown expected network must error");
    assert!(matches!(unknown_network, MobileWalletError::InvalidInput { .. }));

    // Cross-network plan_send refusal (local check precedes anchor selection).
    let cross_plan = wallet_a
        .plan_send(
            b_mainnet,
            1_000,
            1_000,
            String::new(),
            anchors_json.clone(),
        )
        .expect_err("cross-network recipient must be refused");
    assert!(matches!(cross_plan, MobileWalletError::NetworkMismatch { .. }));

    // Wrong password.
    let wrong = wallet_open(dir_a.clone(), "wrong-password".to_string())
        .err()
        .expect("wrong password");
    assert!(matches!(wrong, MobileWalletError::WrongPassword));

    // Empty stripped range is rejected without state change.
    let empty_range = wallet_a
        .apply_stripped_block_range("{\"blocks\":[]}".to_string())
        .expect_err("empty stripped range must fail");
    assert!(matches!(empty_range, MobileWalletError::InvalidInput { .. }));

    // Clean in-range fork at height 107: both wallets roll back to common
    // ancestor 106 and apply the competing block atomically via scan_block.
    let reorg_a = wallet_a
        .apply_stripped_block_range(fork_range_json.clone())
        .expect("A clean fork rollback");
    assert!(reorg_a.reorged);
    assert_eq!(reorg_a.rollback_height, Some(106));
    assert_eq!(reorg_a.synced_height, 107);
    assert_eq!(reorg_a.blocks_applied, 1);
    assert_eq!(reorg_a.spendable_atoms, 100_000);
    assert_eq!(reorg_a.last_block_hash.as_deref(), Some(fork_id_hex.as_str()));
    let reorg_b = wallet_b
        .apply_stripped_block_range(fork_range_json.clone())
        .expect("B clean fork rollback");
    assert!(reorg_b.reorged);
    assert_eq!(reorg_b.rollback_height, Some(106));
    assert_eq!(reorg_b.synced_height, 107);
    assert_eq!(reorg_b.spendable_atoms, 0);
    assert_eq!(reorg_b.last_block_hash.as_deref(), Some(fork_id_hex.as_str()));

    let summary_a = wallet_a.summary().expect("summary A after fork");
    assert_eq!(summary_a.spendable_atoms, 100_000);
    assert_eq!(summary_a.unspent_note_count, 1);
    assert_eq!(summary_a.tx_count, 1);
    let history_a = wallet_a.history(50).expect("A history after fork");
    assert!(
        !history_contains(&history_a, "outgoing", &built.txid_hex),
        "orphaned outgoing tx must disappear after rollback: {history_a:?}"
    );
    assert!(history_a.iter().any(|record| record.direction == "incoming"));
    let summary_b = wallet_b.summary().expect("summary B after fork");
    assert_eq!(summary_b.spendable_atoms, 0);
    assert_eq!(summary_b.unspent_note_count, 0);
    assert_eq!(summary_b.tx_count, 0);
    assert!(wallet_b.history(50).expect("B history after fork").is_empty());
    let cursor_a = wallet_a.next_sync_cursor().expect("cursor A after fork");
    assert_eq!(cursor_a.next_height, 108);
    assert_eq!(cursor_a.last_block_hash.as_deref(), Some(fork_id_hex.as_str()));

    // Lock blocks every stateful method.
    wallet_a.lock();
    assert!(matches!(wallet_a.summary(), Err(MobileWalletError::WalletLocked)));
    assert!(matches!(wallet_a.history(10), Err(MobileWalletError::WalletLocked)));
    assert!(matches!(
        wallet_a.next_sync_cursor(),
        Err(MobileWalletError::WalletLocked)
    ));
    assert!(matches!(
        wallet_a.apply_stripped_block_range(fork_range_json.clone()),
        Err(MobileWalletError::WalletLocked)
    ));
    assert!(matches!(
        wallet_a.plan_send(
            created_b.primary_address.clone(),
            1,
            1,
            String::new(),
            anchors_json.clone()
        ),
        Err(MobileWalletError::WalletLocked)
    ));
    assert!(matches!(
        wallet_a.build_signed_tx("plan".to_string(), Vec::new()),
        Err(MobileWalletError::WalletLocked)
    ));
    wallet_a.lock();

    drop(wallet_b);
    gateway.shutdown();
    node.shutdown().expect("shutdown node");
}

// ---------------------------------------------------------------------------
// Real Plonky3 benchmark
// ---------------------------------------------------------------------------

#[test]
fn mobile_ffi_benchmark_spend_proof_runs_real_plonky3() {
    let benchmark = wallet_benchmark_spend_proof().expect("benchmark proof");
    println!(
        "gram-mobile-ffi benchmark: elapsed_ms={} proof_bytes={} peak_rss_kib={}",
        benchmark.elapsed_ms, benchmark.proof_bytes, benchmark.peak_rss_kib
    );
    assert!(benchmark.proof_bytes > 0, "proof_bytes must be positive");
    assert!(
        benchmark.proof_bytes <= 524_288,
        "proof exceeds MAX_PROOF_V1_BYTES: {}",
        benchmark.proof_bytes
    );
    if Path::new("/proc/self/status").exists() {
        assert!(
            benchmark.peak_rss_kib > 0,
            "VmHWM should be parsed on Linux"
        );
    }
}

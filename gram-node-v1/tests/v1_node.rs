// Phase V1-5 NodeV1 integration tests for the standalone gram-node-v1 crate.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gram_pow::{
    subsidy_atoms, tx_merkle_root, CoinbaseOutputV1, CoinbaseV1, Header, MAX_TARGET,
};
use gram_rpc::client::{ClientError, RpcClient};
use gram_rpc::util::encode_hex;
use gram_rpc::wire::patch_block_skeleton;
use gram_rpc::{
    ManualClock, RpcClock, RpcConfig, StratumConfig, ERR_PRUNED, ERR_REJECTED,
};
use gram_storage::{BlockTemplate, PruneMode, Storage, ValidationMode};
use serde_json::{json, Value};
use gram_node_v1::{NodeV1, NodeV1Config};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempNode {
    path: PathBuf,
}

impl TempNode {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "gram-v1-node-{label}-{}-{nanos}-{id}.redb",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        Self { path }
    }
}

impl Drop for TempNode {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn test_chain_id(seed: u8) -> [u8; 64] {
    [seed; 64]
}

fn open_skip_pow(path: &PathBuf, g: [u8; 64], prune: PruneMode) -> Storage {
    let mut storage = Storage::open_with_mode_and_prune(
        path,
        g,
        None,
        ValidationMode::SkipPow,
        prune,
    )
    .expect("open test storage");
    let genesis_time = 1_800_000_000u64;
    let header = Header::new(
        g,
        0,
        [0u8; 64],
        genesis_time,
        MAX_TARGET,
        storage.empty_state_root(),
        tx_merkle_root(&[]),
    );
    storage
        .initialize_genesis_with_time(&header, 0, genesis_time)
        .expect("initialize test genesis without PoW");
    storage
}

fn payout(index: u32) -> Value {
    json!({
        "value": 1,
        "pk": [index + 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        "rho": [index + 1, index + 101, 3, 4],
        "rcm": [index + 201, index + 301, 7, 8],
    })
}

fn payout_output(index: u32) -> CoinbaseOutputV1 {
    CoinbaseOutputV1 {
        value: 1,
        pk: [index + 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        rho: [index + 1, index + 101, 3, 4],
        rcm: [index + 201, index + 301, 7, 8],
    }
}

/// Build a private alternate branch on its own SkipPow storage. The caller
/// receives canonical full block encodings for heights `1..=count`.
fn build_private_branch(
    path: &PathBuf,
    g: [u8; 64],
    count: u64,
    seed_base: u32,
) -> Vec<(Vec<u8>, [u8; 64])> {
    let mut storage = open_skip_pow(path, g, PruneMode::Archive);
    let mut timestamp = 1_900_000_000u64;
    let mut blocks = Vec::new();
    for height in 1..=count {
        let coinbase = CoinbaseV1 {
            version: 1,
            height,
            subsidy: subsidy_atoms(height),
            fees_total: 0,
            outputs: vec![payout_output(seed_base + height as u32)],
        };
        let body = storage
            .seal_next_block(BlockTemplate {
                timestamp,
                nonce: 0,
                coinbase,
                transactions: Vec::new(),
            })
            .expect("seal private branch block");
        let id = body.header.block_id();
        let raw = body.encode().expect("encode private branch block");
        storage.connect_block(&body).expect("connect private branch block");
        blocks.push((raw, id));
        timestamp += 10;
    }
    blocks
}

fn config_for(path: &PathBuf, g: [u8; 64]) -> NodeV1Config {
    let mut config = NodeV1Config::new("gram-v1-test", g, path);
    config.rpc = RpcConfig::loopback(0);
    config.allow_test_storage = true;
    config
}

fn call_ok(client: &mut RpcClient, method: &str, params: Value) -> Value {
    client
        .call(method, params)
        .unwrap_or_else(|error| panic!("{method} failed: {error}"))
}

/// Minimal recording NetHost used as an observer/attacker P2P peer in the
/// compact-relay regression tests. It records every block body and compact
/// reassembly event delivered by gram-net's real ML-KEM/AES P2P stack.
#[derive(Default)]
struct RelaySpyState {
    blocks: std::collections::HashMap<[u8; 64], Vec<u8>>,
    accepted_blocks: Vec<[u8; 64]>,
    accepted_headers: Vec<[u8; 64]>,
    compact_events: Vec<[u8; 64]>,
}

#[derive(Default)]
struct RelaySpyHost {
    state: std::sync::Mutex<RelaySpyState>,
}

impl RelaySpyHost {
    fn state(&self) -> std::sync::MutexGuard<'_, RelaySpyState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn add_block(&self, raw: &[u8]) -> [u8; 64] {
        let parts = gram_net::decode_block_v1(raw).expect("decode relay-spy block");
        let id = parts.block_id;
        self.state().blocks.insert(id, raw.to_vec());
        id
    }

    fn reset_observations(&self) {
        let mut state = self.state();
        state.accepted_blocks.clear();
        state.accepted_headers.clear();
        state.compact_events.clear();
    }

    fn observation_count(&self) -> usize {
        let state = self.state();
        state.accepted_blocks.len() + state.accepted_headers.len() + state.compact_events.len()
    }

    fn has_accepted_block(&self, id: &[u8; 64]) -> bool {
        self.state().accepted_blocks.contains(id)
    }

    fn has_compact_event(&self, id: &[u8; 64]) -> bool {
        self.state().compact_events.contains(id)
    }

    fn compact_events(&self) -> Vec<[u8; 64]> {
        self.state().compact_events.clone()
    }
}

impl gram_net::NetHost for RelaySpyHost {
    fn accept_header(&self, id: &[u8; 64], header: &[u8; 316]) -> Result<(), String> {
        let decoded = Header::decode(header).map_err(|error| format!("header decode: {error}"))?;
        if &decoded.block_id() != id {
            return Err("header id does not match header bytes".into());
        }
        self.state().accepted_headers.push(*id);
        Ok(())
    }

    fn accept_block(&self, block: &[u8]) -> Result<gram_net::BlockAcceptance, String> {
        let parts = gram_net::decode_block_v1(block).map_err(|error| error.to_string())?;
        let mut state = self.state();
        state.accepted_blocks.push(parts.block_id);
        state.blocks.insert(parts.block_id, block.to_vec());
        // Observer never needs to claim Accepted or relay: recording the event
        // is the assertion surface for "C received no relayed CompactBlock".
        Ok(gram_net::BlockAcceptance::AlreadyKnown)
    }

    fn block_by_id(&self, id: &[u8; 64]) -> Option<Vec<u8>> {
        self.state().blocks.get(id).cloned()
    }

    fn known_txids(&self) -> Vec<[u8; 64]> {
        Vec::new()
    }

    fn transaction_by_id(&self, _txid: &[u8; 64]) -> Option<Vec<u8>> {
        None
    }

    fn accept_transaction(&self, _txid: &[u8; 64], _transaction: &[u8]) -> Result<(), String> {
        Ok(())
    }

    fn on_event(&self, event: &gram_net::NetEvent) {
        if let gram_net::NetEvent::CompactBlockReassembled { block_id, .. } = event {
            self.state().compact_events.push(*block_id);
        }
    }
}

fn wait_for_test(label: &str, timeout: std::time::Duration, mut condition: impl FnMut() -> bool) {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if condition() {
            return;
        }
        if std::time::Instant::now() >= deadline {
            panic!("timed out waiting for {label}");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

fn quiet_spy_and_reset(
    host: &RelaySpyHost,
    quiet: std::time::Duration,
    max_wait: std::time::Duration,
) {
    // Drain any initial header/full-block sync traffic, then require a full
    // quiet window with zero new observations and reset the counters. From that
    // point only a relayed block/compact can produce an observer event.
    let deadline = std::time::Instant::now() + max_wait;
    loop {
        host.reset_observations();
        let start = std::time::Instant::now();
        let mut saw_event = false;
        while start.elapsed() < quiet && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
            if host.observation_count() != 0 {
                saw_event = true;
                break;
            }
        }
        if !saw_event || std::time::Instant::now() >= deadline {
            return;
        }
    }
}

#[test]
fn nodev1_config_validation_and_non_strict_guard() {
    let temp = TempNode::new("config");
    let g = test_chain_id(0x31);
    let mut config = config_for(&temp.path, g);
    assert!(config.validate().is_ok());

    config.prune_mode = PruneMode::Proofs { keep_blocks: 1999 };
    assert!(config.validate().is_err());
    config.prune_mode = PruneMode::Archive;
    config.rpc.bind_addr = "0.0.0.0:0".parse().unwrap();
    assert!(config.validate().is_err());
    config.rpc.allow_non_loopback = true;
    config.rpc.bearer_token = Some(Arc::new(gram_rpc::BearerToken::generate().unwrap()));
    assert!(config.validate().is_ok());
    config.rpc.bind_addr = "127.0.0.1:0".parse().unwrap();
    config.chain_name = String::new();
    assert!(config.validate().is_err());
    config.chain_name = "gram-v1-test".into();

    // A SkipPow storage is rejected unless allow_test_storage is explicitly true.
    let storage = open_skip_pow(&temp.path, g, PruneMode::Archive);
    let mut config = config_for(&temp.path, g);
    config.allow_test_storage = false;
    config.expected_empty_state_root = None;
    let error = NodeV1::from_storage(config.clone(), storage, Arc::new(ManualClock::new(1)))
        .err()
        .expect("SkipPow must be refused");
    assert!(matches!(error, gram_node_v1::NodeV1Error::NonStrictStorage));

    // A storage opened with a different chain id is rejected.
    let other = TempNode::new("config-other");
    let mut config = config_for(&other.path, test_chain_id(0x32));
    config.chain_id = test_chain_id(0x32);
    let storage = open_skip_pow(&other.path, test_chain_id(0x32), PruneMode::Archive);
    // Supply the mismatch explicitly on an otherwise self-consistent config.
    let mut mismatched = config;
    mismatched.chain_id = test_chain_id(0x33);
    assert!(matches!(
        NodeV1::from_storage(mismatched, storage, Arc::new(ManualClock::new(1))),
        Err(gram_node_v1::NodeV1Error::ChainMismatch)
    ));
}

#[test]
fn nodev1_starts_real_storage_rpc_and_serves_chain_state() {
    let temp = TempNode::new("state");
    let g = test_chain_id(0x41);
    let storage = open_skip_pow(&temp.path, g, PruneMode::Archive);
    let config = config_for(&temp.path, g);
    let clock: Arc<dyn RpcClock> = Arc::new(ManualClock::new(1_900_000_000));
    let mut node = NodeV1::from_storage(config, storage, clock).expect("build NodeV1");
    assert!(!node.is_started());
    node.start().expect("start RPC");
    assert!(node.is_started());
    assert!(node.local_rpc_addr().is_some());
    let addr = node.local_rpc_addr().unwrap();
    let mut client = RpcClient::new(addr);

    let info = call_ok(&mut client, "getblockchaininfo", json!([]));
    assert_eq!(info["chain"], "gram-v1-test");
    assert_eq!(info["pool"], "pool_v1");
    assert_eq!(info["blocks"], 0);
    assert_eq!(info["tip"]["height"], 0);
    assert_eq!(info["prune"]["mode"], "archive");
    assert_eq!(info["prune"]["pruned_below"], 0);
    assert_eq!(info["g_pool1"].as_str().unwrap().len(), 96);
    assert_eq!(info["supply"]["total_supply_atoms"], 0);
    assert_eq!(info["target"].as_str().unwrap().len(), 64);
    assert_eq!(info["target_le"].as_str().unwrap().len(), 64);
    assert_eq!(
        info["tip_target"],
        gram_rpc::target::target_hex(&MAX_TARGET)
    );

    let peers = call_ok(&mut client, "getpeerinfo", json!([]));
    assert!(peers.as_array().unwrap().is_empty());
    let mempool = call_ok(&mut client, "getmempoolinfo", json!([]));
    assert_eq!(mempool["loaded"], true);
    assert_eq!(mempool["size"], 0);
    assert_eq!(mempool["max_transactions"], 64);
    assert_eq!(mempool["max_bytes"], 64 * 1024 * 1024);

    let header0 = call_ok(&mut client, "getblockheader", json!([0]));
    assert_eq!(header0["height"], 0);
    assert_eq!(header0["target"], gram_rpc::target::target_hex(&MAX_TARGET));
    let block0 = call_ok(&mut client, "getblock", json!([0, 1]));
    assert_eq!(block0["height"], 0);
    assert!(block0["txids"].as_array().unwrap().is_empty());

    // No commitments have activated yet at height 0.
    let commitment = client.call("getcommitmentpath", json!([0])).unwrap_err();
    assert!(matches!(commitment, ClientError::Rpc(error) if error.code == -8));
    // The anchor ring already has the genesis commitment root.
    let anchors = call_ok(&mut client, "getanchorroots", json!([0, 1]));
    assert_eq!(anchors["roots"].as_array().unwrap().len(), 1);
    assert_eq!(anchors["roots"][0]["height"], 0);

    // Archive serves stripped blocks at genesis and a bounded range.
    let stripped = call_ok(&mut client, "getstrippedblock", json!([0]));
    assert_eq!(stripped["stripped"], true);
    let range = call_ok(&mut client, "getstrippedblockrange", json!([0, 4]));
    assert_eq!(range["count"], 1);
    let too_wide = client
        .call("getstrippedblockrange", json!([0, 100]))
        .unwrap_err();
    assert!(matches!(too_wide, ClientError::Rpc(error) if error.code == -32602));

    // Unknown method / invalid params stay inside the JSON-RPC error envelope.
    let unknown = client.call("no_such_method", json!([])).unwrap_err();
    assert!(matches!(unknown, ClientError::Rpc(error) if error.code == -32601));

    node.shutdown().expect("graceful shutdown");
}

#[test]
fn nodev1_template_real_storage_strict_connect_and_views() {
    let temp = TempNode::new("template");
    let g = test_chain_id(0x51);
    let storage = open_skip_pow(&temp.path, g, PruneMode::Archive);
    let config = config_for(&temp.path, g);
    let clock: Arc<dyn RpcClock> = Arc::new(ManualClock::new(1_900_000_000));
    let mut node = NodeV1::from_storage(config, storage, clock).expect("build NodeV1");
    node.start().expect("start RPC");
    let addr = node.local_rpc_addr().unwrap();
    let mut client = RpcClient::new(addr);

    let template = call_ok(&mut client, "getblocktemplate", json!([[payout(0)]]));
    assert_eq!(template["height"], 1);
    assert_eq!(template["coinbase"]["output_count"], 1);
    assert_eq!(template["coinbase"]["subsidy"], 5_000_000_000u64);
    assert_eq!(template["coinbase"]["fees_total"], 0);
    assert_eq!(template["regular_count"], 0);
    assert_eq!(template["max_regular_txs"], 16);
    assert_eq!(template["max_block_bytes"], 8 * 1024 * 1024);
    let skeleton = gram_rpc::util::decode_hex(template["block_skeleton_hex"].as_str().unwrap())
        .expect("template skeleton hex");
    let mined = patch_block_skeleton(&skeleton, 17, None).expect("patch nonce");
    let submitted = call_ok(&mut client, "submitblock", json!([encode_hex(&mined)]));
    assert_eq!(submitted["accepted"], true);
    assert_eq!(submitted["height"], 1);
    assert_eq!(submitted["block_id"].as_str().unwrap().len(), 128);
    assert_eq!(submitted["compact_relay"], false);

    let info = call_ok(&mut client, "getblockchaininfo", json!([]));
    assert_eq!(info["blocks"], 1);
    assert_eq!(info["tip"]["height"], 1);
    assert_eq!(info["best_block_hash"], submitted["block_id"]);
    assert_eq!(info["prune"]["mode"], "archive");

    let header = call_ok(&mut client, "getblockheader", json!([1]));
    assert_eq!(header["height"], 1);
    assert_eq!(header["block_id"], submitted["block_id"]);
    let header_raw = call_ok(&mut client, "getblockheader", json!([1, false]));
    assert_eq!(header_raw.as_str().unwrap().len(), 316 * 2);

    let block = call_ok(&mut client, "getblock", json!([1, 1]));
    assert_eq!(block["height"], 1);
    assert_eq!(block["proofs_present"], true);
    assert_eq!(block["txids"].as_array().unwrap().len(), 1);
    assert_eq!(block["coinbase"]["output_count"], 1);
    assert_eq!(block["coinbase"]["outputs"][0]["commitment"].as_str().unwrap().len(), 96);
    let raw = call_ok(&mut client, "getblock", json!([1, 0]));
    assert_eq!(raw.as_str().unwrap(), encode_hex(&mined));
    let full = call_ok(&mut client, "getblock", json!([1, 2]));
    assert_eq!(full["transactions"].as_array().unwrap().len(), 0);

    // A duplicate block is rejected (not silently accepted or double-applied).
    let duplicate = client
        .call("submitblock", json!([encode_hex(&mined)]))
        .unwrap_err();
    assert!(matches!(duplicate, ClientError::Rpc(error) if error.code == ERR_REJECTED));

    // Stripped surface remains proof-free for the mined block.
    let stripped = call_ok(&mut client, "getstrippedblock", json!([1]));
    assert_eq!(stripped["height"], 1);
    assert_eq!(stripped["coinbase"]["output_count"], 1);
    assert!(stripped["transactions"].as_array().unwrap().is_empty());
    let range = call_ok(&mut client, "getstrippedblockrange", json!([0, 4]));
    assert_eq!(range["count"], 2);

    // The next template builds on the connected tip with the next subsidy.
    let template2 = call_ok(&mut client, "getblocktemplate", json!({"payouts": [payout(3)]}));
    assert_eq!(template2["height"], 2);
    assert_eq!(template2["coinbase"]["subsidy"], 5_000_000_000u64);
    assert_eq!(template2["coinbase"]["output_count"], 1);

    // 128 payouts build; 129 are rejected before consensus work. Start at
    // index 1: payout(0) is the immature coinbase commitment from block 1.
    let many: Vec<Value> = (1..=128).map(payout).collect();
    let big_template = call_ok(&mut client, "getblocktemplate", json!([many]));
    assert_eq!(big_template["coinbase"]["output_count"], 128);
    assert_eq!(big_template["height"], 2);
    let too_many: Vec<Value> = (1..=129).map(payout).collect();
    assert!(matches!(
        client.call("getblocktemplate", json!([too_many])),
        Err(ClientError::Rpc(error)) if error.code == -32602
    ));
    // Duplicate payout commitments are rejected as invalid params.
    assert!(matches!(
        client.call("getblocktemplate", json!([[payout(0), payout(0)]])),
        Err(ClientError::Rpc(error)) if error.code == -32602
    ));
    // Payout total over subsidy is rejected.
    let mut huge = payout(0);
    huge["value"] = json!(6_000_000_000u64);
    assert!(matches!(
        client.call("getblocktemplate", json!([[huge]])),
        Err(ClientError::Rpc(error)) if error.code == -32602
    ));

    // A bogus block is rejected by strict decode/connect validation.
    let bogus = client.call("submitblock", json!(["00"])).unwrap_err();
    assert!(matches!(bogus, ClientError::Rpc(error) if error.code == -32602 || error.code == ERR_REJECTED));

    node.shutdown().expect("graceful shutdown");
}

#[test]
fn nodev1_prune_modes_serve_headers_but_prune_bodies_explicitly() {
    let temp = TempNode::new("consensus");
    let g = test_chain_id(0x61);
    // Keep 2000 blocks, but with tip 1 nothing is old enough to be pruned yet;
    // we exercise the explicit Consensus privacy-sync policy directly.
    let storage = open_skip_pow(&temp.path, g, PruneMode::Consensus { keep_blocks: 2000 });
    let config = config_for(&temp.path, g);
    let mut config = config;
    config.prune_mode = PruneMode::Consensus { keep_blocks: 2000 };
    let mut node = NodeV1::from_storage(config, storage, Arc::new(ManualClock::new(1_900_000_000)))
        .expect("build consensus-prune NodeV1");
    node.start().expect("start RPC");
    let addr = node.local_rpc_addr().unwrap();
    let mut client = RpcClient::new(addr);

    let info = call_ok(&mut client, "getblockchaininfo", json!([]));
    assert_eq!(info["prune"]["mode"], "consensus");
    assert_eq!(info["prune"]["keep_blocks"], 2000);
    assert_eq!(info["prune"]["stripped_history"], false);
    assert_eq!(info["prune"]["pruned_below"], 0);

    // Privacy-sync stripped endpoints are explicitly unavailable in Consensus.
    let stripped = client.call("getstrippedblock", json!([0])).unwrap_err();
    match stripped {
        ClientError::Rpc(error) => {
            assert_eq!(error.code, ERR_PRUNED);
            assert_eq!(error.data.as_ref().unwrap()["mode"], "consensus");
        }
        other => panic!("unexpected: {other}"),
    }
    let range = client
        .call("getstrippedblockrange", json!([0, 2]))
        .unwrap_err();
    assert!(matches!(range, ClientError::Rpc(error) if error.code == ERR_PRUNED));

    // Headers and recent full bodies remain available until pruned.
    let header = call_ok(&mut client, "getblockheader", json!([0]));
    assert_eq!(header["height"], 0);
    let block = call_ok(&mut client, "getblock", json!([0, 1]));
    assert_eq!(block["height"], 0);

    // Mine one block and check that the recent block still serves fully.
    let template = call_ok(&mut client, "getblocktemplate", json!([[payout(0)]]));
    let skeleton = gram_rpc::util::decode_hex(template["block_skeleton_hex"].as_str().unwrap()).unwrap();
    let mined = patch_block_skeleton(&skeleton, 5, None).unwrap();
    call_ok(&mut client, "submitblock", json!([encode_hex(&mined)]));

    node.shutdown().expect("graceful shutdown");
}

#[test]
fn nodev1_side_chain_orphan_and_heavier_fork_reorg_via_rpc() {
    let temp = TempNode::new("reorg");
    let g = test_chain_id(0x91);
    let storage = open_skip_pow(&temp.path, g, PruneMode::Archive);
    let config = config_for(&temp.path, g);
    let clock: Arc<dyn RpcClock> = Arc::new(ManualClock::new(1_900_000_000));
    let mut node = NodeV1::from_storage(config, storage, clock).expect("build node");
    node.start().expect("start RPC");
    let mut client = RpcClient::new(node.local_rpc_addr().unwrap());

    // Canonical chain A: three coinbase-only blocks through the RPC template
    // and strict connect path (SkipPow test storage).
    for index in 0..3u32 {
        let template = call_ok(&mut client, "getblocktemplate", json!([[payout(index)]]));
        let skeleton =
            gram_rpc::util::decode_hex(template["block_skeleton_hex"].as_str().unwrap()).unwrap();
        let mined = patch_block_skeleton(&skeleton, 0, None).unwrap();
        let submitted = call_ok(&mut client, "submitblock", json!([encode_hex(&mined)]));
        assert_eq!(submitted["status"], "connected");
    }
    assert_eq!(call_ok(&mut client, "getblockchaininfo", json!([]))["blocks"], 3);

    // A private four-block branch built on identical genesis state (its own
    // storage) is valid and strictly heavier once the fourth block arrives.
    let private = TempNode::new("reorg-private");
    let branch = build_private_branch(&private.path, g, 4, 10);
    let mut saw_reorg = false;
    for (raw, _id) in &branch {
        let result = call_ok(&mut client, "submitblock", json!([encode_hex(raw)]));
        assert_eq!(result["accepted"], true);
        match result["status"].as_str().unwrap() {
            "reorged" => saw_reorg = true,
            "side_chain" => {}
            "connected" => {}
            other => panic!("unexpected fork status {other}: {result}"),
        }
    }
    assert!(saw_reorg, "the heavier branch must have produced a reorg");
    let info = call_ok(&mut client, "getblockchaininfo", json!([]));
    assert_eq!(info["blocks"], 4);
    let expected_tip = encode_hex(&branch[3].1);
    assert_eq!(info["tip"]["block_id"], expected_tip);
    let header = call_ok(&mut client, "getblockheader", json!([4]));
    assert_eq!(header["block_id"], expected_tip);
    // Old canonical block 1 is no longer canonical; the private branch block 1
    // is served at height 1.
    let canonical_one = call_ok(&mut client, "getblockheader", json!([1]));
    assert_eq!(canonical_one["block_id"], encode_hex(&branch[0].1));

    // Unknown-parent block: validate/store as orphan, accepted-not-banned.
    // (Its parent height-1 block is not yet known to this node.)
    let orphan_root = TempNode::new("reorg-orphan");
    let orphan_branch = build_private_branch(&orphan_root.path, g, 2, 30);
    let orphan = call_ok(
        &mut client,
        "submitblock",
        json!([encode_hex(&orphan_branch[1].0)]),
    );
    assert_eq!(orphan["accepted"], true);
    assert_eq!(orphan["status"], "orphan");
    // Its parent arrives later: it is a valid (non-better) side-chain block.
    let parent = call_ok(
        &mut client,
        "submitblock",
        json!([encode_hex(&orphan_branch[0].0)]),
    );
    assert_eq!(parent["accepted"], true);
    assert!(matches!(
        parent["status"].as_str().unwrap(),
        "side_chain" | "reorged" | "connected"
    ));
    // Tip remains on the four-block private branch: two blocks cannot win.
    assert_eq!(call_ok(&mut client, "getblockchaininfo", json!([]))["blocks"], 4);

    node.shutdown().expect("shutdown");
}

#[test]
fn nodev1_stored_orphan_descendant_cascades_when_parent_chain_arrives() {
    let temp = TempNode::new("orphan-cascade");
    let g = test_chain_id(0x93);
    let storage = open_skip_pow(&temp.path, g, PruneMode::Archive);
    let config = config_for(&temp.path, g);
    let clock: Arc<dyn RpcClock> = Arc::new(ManualClock::new(1_900_000_000));
    let mut node = NodeV1::from_storage(config, storage, clock).expect("build node");
    node.start().expect("start RPC");
    let mut client = RpcClient::new(node.local_rpc_addr().unwrap());

    // Canonical G-A1-A2: two blocks on the A branch.
    for index in 0..2u32 {
        let template = call_ok(&mut client, "getblocktemplate", json!([[payout(index)]]));
        let skeleton =
            gram_rpc::util::decode_hex(template["block_skeleton_hex"].as_str().unwrap()).unwrap();
        let mined = patch_block_skeleton(&skeleton, 0, None).unwrap();
        let submitted = call_ok(&mut client, "submitblock", json!([encode_hex(&mined)]));
        assert_eq!(submitted["status"], "connected");
    }
    assert_eq!(call_ok(&mut client, "getblockchaininfo", json!([]))["blocks"], 2);

    // Private heavier B branch (B1,B2,B3) built on identical genesis state.
    // Deliver B3 FIRST: its parent B2 is unknown -> stored orphan, no ban.
    let private = TempNode::new("orphan-cascade-private");
    let branch = build_private_branch(&private.path, g, 3, 20);
    let b3 = call_ok(
        &mut client,
        "submitblock",
        json!([encode_hex(&branch[2].0)]),
    );
    assert_eq!(b3["accepted"], true);
    assert_eq!(b3["status"], "orphan");
    assert_eq!(call_ok(&mut client, "getblockchaininfo", json!([]))["blocks"], 2);

    // B1 arrives: parent G exists but B1 is not heavier than A1-A2.
    let b1 = call_ok(
        &mut client,
        "submitblock",
        json!([encode_hex(&branch[0].0)]),
    );
    assert_eq!(b1["accepted"], true);
    assert!(matches!(
        b1["status"].as_str().unwrap(),
        "side_chain" | "reorged"
    ));
    // B2 arrives: its parent B1 is now stored, and the BFS cascade must
    // automatically attach the already-stored B3, reorging to height 3 B3.
    let b2 = call_ok(
        &mut client,
        "submitblock",
        json!([encode_hex(&branch[1].0)]),
    );
    assert_eq!(b2["accepted"], true);
    let info = call_ok(&mut client, "getblockchaininfo", json!([]));
    assert_eq!(info["blocks"], 3, "stored orphan B3 must auto-cascade");
    assert_eq!(info["tip"]["block_id"], encode_hex(&branch[2].1));
    let header3 = call_ok(&mut client, "getblockheader", json!([3]));
    assert_eq!(header3["block_id"], encode_hex(&branch[2].1));
    // Submitting B3 again is now a canonical duplicate (not an orphan/side).
    let duplicate = client
        .call("submitblock", json!([encode_hex(&branch[2].0)]))
        .unwrap_err();
    assert!(matches!(duplicate, ClientError::Rpc(error) if error.code == ERR_REJECTED));

    node.shutdown().expect("shutdown");
}

#[test]
fn nodev1_two_nodes_exchange_coinbase_block_over_real_p2p_loopback() {
    use gram_net::P2pConfig;
    use std::time::{Duration, Instant};

    let temp_a = TempNode::new("p2p-a");
    let temp_b = TempNode::new("p2p-b");
    let g = test_chain_id(0x81);
    let clock: Arc<dyn RpcClock> = Arc::new(ManualClock::new(1_900_000_000));

    let storage_a = open_skip_pow(&temp_a.path, g, PruneMode::Archive);
    let genesis = storage_a.genesis_header().expect("genesis header").encode();
    let mut config_a = config_for(&temp_a.path, g);
    let mut p2p_a = P2pConfig::new(g, genesis);
    p2p_a.listen = Some("127.0.0.1:0".parse().unwrap());
    config_a.p2p = Some(p2p_a);
    let mut node_a = NodeV1::from_storage(config_a, storage_a, clock.clone()).expect("node A");
    node_a.start().expect("start node A");
    let p2p_addr_a = node_a.local_p2p_addr().expect("node A P2P listener");

    let storage_b = open_skip_pow(&temp_b.path, g, PruneMode::Archive);
    let mut config_b = config_for(&temp_b.path, g);
    let mut p2p_b = P2pConfig::new(g, genesis);
    p2p_b.listen = Some("127.0.0.1:0".parse().unwrap());
    p2p_b.seeds = vec![p2p_addr_a];
    config_b.p2p = Some(p2p_b);
    let mut node_b = NodeV1::from_storage(config_b, storage_b, clock).expect("node B");
    node_b.start().expect("start node B");
    assert!(node_b.local_p2p_addr().is_some());

    let mut client_a = RpcClient::new(node_a.local_rpc_addr().unwrap());
    let mut client_b = RpcClient::new(node_b.local_rpc_addr().unwrap());

    // Wait for the loopback ML-KEM handshake to produce one peer on each side.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let peers_a = call_ok(&mut client_a, "getpeerinfo", json!([]));
        let peers_b = call_ok(&mut client_b, "getpeerinfo", json!([]));
        if !peers_a.as_array().unwrap().is_empty() && !peers_b.as_array().unwrap().is_empty() {
            let text = peers_a.to_string().to_ascii_lowercase();
            assert!(!text.contains("stem"));
            assert!(peers_a[0].get("stem_owner").is_none());
            break;
        }
        if Instant::now() > deadline {
            panic!("P2P peers did not connect: a={peers_a}, b={peers_b}");
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    // Coinbase-only block built from real storage state and relayed compactly.
    let template = call_ok(&mut client_a, "getblocktemplate", json!([[payout(0)]]));
    let skeleton = gram_rpc::util::decode_hex(template["block_skeleton_hex"].as_str().unwrap())
        .expect("decode template skeleton");
    let mined = patch_block_skeleton(&skeleton, 3, None).expect("patch nonce");
    let submitted = call_ok(&mut client_a, "submitblock", json!([encode_hex(&mined)]));
    assert_eq!(submitted["accepted"], true);
    assert_eq!(submitted["compact_relay"], true);

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let info = call_ok(&mut client_b, "getblockchaininfo", json!([]));
        if info["blocks"] == 1 {
            assert_eq!(info["tip"]["block_id"], submitted["block_id"]);
            let header = call_ok(&mut client_b, "getblockheader", json!([1]));
            assert_eq!(header["block_id"], submitted["block_id"]);
            break;
        }
        if Instant::now() > deadline {
            panic!("compact relay did not connect on node B: {info}");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let block_b = call_ok(&mut client_b, "getblock", json!([1, 1]));
    assert_eq!(block_b["coinbase"]["output_count"], 1);
    assert_eq!(block_b["proofs_present"], true);

    node_a.shutdown().expect("shutdown node A");
    node_b.shutdown().expect("shutdown node B");
}

#[test]
fn nodev1_already_known_compact_replay_relays_nothing_and_leaves_relay_fifo_usable() {
    use gram_net::P2pConfig;
    use std::time::Duration;

    let temp_b = TempNode::new("ak-b");
    let temp_source = TempNode::new("ak-source");
    let g = test_chain_id(0x82);
    let clock: Arc<dyn RpcClock> = Arc::new(ManualClock::new(1_900_000_000));

    // X exists in victim B's storage BEFORE B starts: B has never relayed it,
    // so B's bounded relayed_blocks FIFO is empty (and X is absent from it).
    let (x_raw, x_id) = build_private_branch(&temp_source.path, g, 1, 0xA100)
        .into_iter()
        .next()
        .expect("source block X");
    let storage_b = open_skip_pow(&temp_b.path, g, PruneMode::Archive);
    let genesis = storage_b.genesis_header().expect("genesis header").encode();

    let mut config_b = config_for(&temp_b.path, g);
    let mut p2p_b = P2pConfig::new(g, genesis.clone());
    p2p_b.listen = Some("127.1.0.1:0".parse().unwrap());
    config_b.p2p = Some(p2p_b);
    let mut node_b = NodeV1::from_storage(config_b, storage_b, clock).expect("node B");
    node_b.start().expect("start node B");
    let p2p_b_addr = node_b.local_p2p_addr().expect("node B P2P listener");
    let mut client_b = RpcClient::new(node_b.local_rpc_addr().expect("node B RPC listener"));
    assert_eq!(call_ok(&mut client_b, "getblockchaininfo", json!([]))["blocks"], 0);

    // Observer C is a real gram-net P2P peer with a recording host (not a
    // NodeV1 peer): it can see a wrongly relayed compact without changing the
    // victim's storage or RPC state. It connects after B already knows X.
    let host_c = Arc::new(RelaySpyHost::default());
    let mut p2p_c = P2pConfig::new(g, genesis.clone());
    p2p_c.listen = Some("127.2.0.1:0".parse().unwrap());
    let net_clock: Arc<dyn gram_net::Clock> = Arc::new(gram_net::SystemClock);
    let node_c = gram_net::P2pNode::start(p2p_c, net_clock.clone(), host_c.clone())
        .expect("start observer C");
    node_c.connect(p2p_b_addr).expect("observer C dials victim B");
    wait_for_test(
        "observer C and victim B peer connection",
        Duration::from_secs(20),
        || {
            !node_c.peers().is_empty()
                && call_ok(&mut client_b, "getpeerinfo", json!([]))
                    .as_array()
                    .map_or(false, |peers| !peers.is_empty())
        },
    );
    // Let any initial header/full-block sync settle, then zero the counters:
    // from here on ONLY a relayed compact can produce an observer event.
    quiet_spy_and_reset(&host_c, Duration::from_millis(500), Duration::from_secs(8));

    // Attacker/sender A is a raw gram-net peer that holds X and deliberately
    // replays a compact announcement for it to B. The header is already known
    // to B, so real NodeV1 admission must return AlreadyKnown.
    let host_a = Arc::new(RelaySpyHost::default());
    let _ = host_a.add_block(&x_raw);
    let mut p2p_a = P2pConfig::new(g, genesis.clone());
    p2p_a.listen = Some("127.3.0.1:0".parse().unwrap());
    let node_a = gram_net::P2pNode::start(p2p_a, net_clock, host_a.clone())
        .expect("start compact replay sender A");
    node_a.connect(p2p_b_addr).expect("sender A dials victim B");
    wait_for_test(
        "fake sender and observer are both connected to victim B",
        Duration::from_secs(20),
        || {
            !node_a.peers().is_empty()
                && call_ok(&mut client_b, "getpeerinfo", json!([]))
                    .as_array()
                    .map_or(false, |peers| peers.len() >= 2)
        },
    );
    // Admit X through B's normal RPC path now that both peers are connected,
    // wait for that legitimate compact to reach C, then reset observations.
    let submitted_x = call_ok(&mut client_b, "submitblock", json!([encode_hex(&x_raw)]));
    assert_eq!(submitted_x["accepted"], true);
    assert_eq!(submitted_x["status"], "connected");
    wait_for_test("observer C receives legitimate relay of X", Duration::from_secs(20), || host_c.has_compact_event(&x_id));
    quiet_spy_and_reset(&host_c, Duration::from_millis(300), Duration::from_secs(5));
    let header_x = Header::decode(&x_raw[..316]).expect("decode X header");
    let queued = node_a
        .relay_compact_block(&x_raw, header_x.nonce)
        .expect("queue compact replay of X");
    assert!(queued >= 1, "sender must queue the replay compact to victim B");
    std::thread::sleep(Duration::from_millis(1000));

    // AlreadyKnown must produce ZERO relayed CompactBlock to C and must not
    // consume/poison the victim's relay FIFO for future accepted blocks.
    assert_eq!(
        call_ok(&mut client_b, "getblockchaininfo", json!([]))["blocks"],
        1,
        "AlreadyKnown replay must not change victim tip"
    );
    assert!(
        !host_c.has_compact_event(&x_id),
        "observer C received a relayed CompactBlock for an AlreadyKnown replay of X"
    );
    assert!(
        !host_c.has_accepted_block(&x_id),
        "observer C received a block body/compact for an AlreadyKnown replay of X"
    );

    // A real fresh block Y submitted to B must still be compact-relayed to C:
    // the replay did not poison the relay FIFO/dedup/worker path.
    let template = call_ok(&mut client_b, "getblocktemplate", json!([[payout(0)]]));
    let skeleton = gram_rpc::util::decode_hex(
        template["block_skeleton_hex"]
            .as_str()
            .expect("template skeleton"),
    )
    .expect("decode template skeleton");
    let y_raw = patch_block_skeleton(&skeleton, 3, None).expect("patch Y nonce");
    let submitted = call_ok(
        &mut client_b,
        "submitblock",
        json!([encode_hex(&y_raw)]),
    );
    assert_eq!(submitted["accepted"], true);
    assert_eq!(submitted["status"], "connected");
    assert_eq!(submitted["compact_relay"], true);
    let y_id_vec = gram_rpc::util::decode_hex(
        submitted["block_id"]
            .as_str()
            .expect("fresh block id"),
    )
    .expect("decode Y id");
    let y_id: [u8; 64] = y_id_vec.try_into().expect("64-byte Y id");
    wait_for_test(
        "observer C receives the compact relay of fresh block Y",
        Duration::from_secs(20),
        || host_c.has_compact_event(&y_id),
    );
    assert!(!host_c.has_compact_event(&x_id));
    assert!(!host_c.has_accepted_block(&x_id));
    assert_eq!(
        host_c.compact_events().first().copied(),
        Some(y_id),
        "the first relayed compact after the replay must be fresh Y, never X"
    );

    node_a.stop();
    node_c.stop();
    node_b.shutdown().expect("shutdown victim B");
}

#[test]
fn nodev1_p2p_start_streams_hydration_beyond_two_thousand_persisted_headers() {
    use gram_net::P2pConfig;

    let temp = TempNode::new("hydrate-2001");
    let g = test_chain_id(0x97);
    let mut storage = open_skip_pow(&temp.path, g, PruneMode::Archive);
    let mut timestamp = 1_900_000_000u64;
    for height in 1..=2_001u64 {
        let coinbase = CoinbaseV1 {
            version: 1,
            height,
            subsidy: subsidy_atoms(height),
            fees_total: 0,
            outputs: vec![payout_output(0xC400 + height as u32)],
        };
        let body = storage
            .seal_next_block(BlockTemplate {
                timestamp,
                nonce: 0,
                coinbase,
                transactions: Vec::new(),
            })
            .expect("seal persisted hydration block");
        storage
            .connect_block(&body)
            .expect("connect persisted hydration block");
        timestamp = timestamp.checked_add(10).expect("timestamp overflow");
    }
    assert_eq!(storage.tip().expect("persisted tip").height, 2_001);
    let genesis = storage.genesis_header().expect("genesis header").encode();

    let mut config = config_for(&temp.path, g);
    config.p2p = Some(P2pConfig::new(g, genesis));
    let mut node = NodeV1::from_storage(
        config,
        storage,
        Arc::new(ManualClock::new(1_900_000_000)),
    )
    .expect("build hydration node");
    node.start()
        .expect("P2P startup must stream more than 2,000 persisted headers");
    let mut client = RpcClient::new(node.local_rpc_addr().expect("hydration RPC"));
    assert_eq!(
        call_ok(&mut client, "getblockchaininfo", json!([]))["blocks"],
        2_001
    );
    node.shutdown().expect("shutdown hydration node");
}

#[test]
fn nodev1_unknown_parent_compact_orphan_relays_nothing_and_leaves_relay_fifo_usable() {
    use gram_net::P2pConfig;
    use std::time::Duration;

    let temp_b = TempNode::new("orphan-b");
    let temp_source = TempNode::new("orphan-source");
    let g = test_chain_id(0x84);
    let clock: Arc<dyn RpcClock> = Arc::new(ManualClock::new(1_900_000_000));

    // Block 2 of a private branch: parent block 1 is never given to B, so this
    // compact is a structurally valid unknown-parent orphan (Queued), not a
    // malformed/invalid block and not a ban candidate.
    let (orphan_raw, orphan_id) = build_private_branch(&temp_source.path, g, 2, 0xB200)
        .into_iter()
        .nth(1)
        .expect("orphan-parent block");

    let storage_b = open_skip_pow(&temp_b.path, g, PruneMode::Archive);
    let genesis = storage_b.genesis_header().expect("genesis header").encode();
    let mut config_b = config_for(&temp_b.path, g);
    let mut p2p_b = P2pConfig::new(g, genesis.clone());
    p2p_b.listen = Some("127.0.0.1:0".parse().unwrap());
    config_b.p2p = Some(p2p_b);
    let mut node_b = NodeV1::from_storage(config_b, storage_b, clock).expect("node B");
    node_b.start().expect("start node B");
    let p2p_b_addr = node_b.local_p2p_addr().expect("node B P2P listener");
    let mut client_b = RpcClient::new(node_b.local_rpc_addr().expect("node B RPC listener"));
    assert_eq!(call_ok(&mut client_b, "getblockchaininfo", json!([]))["blocks"], 0);

    let host_c = Arc::new(RelaySpyHost::default());
    let mut p2p_c = P2pConfig::new(g, genesis.clone());
    p2p_c.listen = Some("127.0.0.1:0".parse().unwrap());
    let net_clock: Arc<dyn gram_net::Clock> = Arc::new(gram_net::SystemClock);
    let node_c = gram_net::P2pNode::start(p2p_c, net_clock.clone(), host_c.clone())
        .expect("start observer C");
    node_c.connect(p2p_b_addr).expect("observer C dials victim B");
    wait_for_test(
        "observer C connected to empty victim B",
        Duration::from_secs(20),
        || {
            !node_c.peers().is_empty()
                && call_ok(&mut client_b, "getpeerinfo", json!([]))
                    .as_array()
                    .map_or(false, |peers| !peers.is_empty())
        },
    );
    quiet_spy_and_reset(&host_c, Duration::from_millis(500), Duration::from_secs(8));

    let host_a = Arc::new(RelaySpyHost::default());
    let _ = host_a.add_block(&orphan_raw);
    let mut p2p_a = P2pConfig::new(g, genesis.clone());
    p2p_a.listen = Some("127.0.0.1:0".parse().unwrap());
    let node_a = gram_net::P2pNode::start(p2p_a, net_clock, host_a.clone())
        .expect("start compact orphan sender A");
    node_a.connect(p2p_b_addr).expect("orphan sender A dials victim B");
    wait_for_test(
        "orphan sender and observer are both connected to victim B",
        Duration::from_secs(20),
        || {
            !node_a.peers().is_empty()
                && call_ok(&mut client_b, "getpeerinfo", json!([]))
                    .as_array()
                    .map_or(false, |peers| peers.len() >= 2)
        },
    );
    let orphan_header = Header::decode(&orphan_raw[..316]).expect("decode orphan header");
    let queued = node_a
        .relay_compact_block(&orphan_raw, orphan_header.nonce)
        .expect("queue unknown-parent compact");
    assert!(queued >= 1, "sender must queue the orphan compact to victim B");

    // Wait until B has actually processed the compact and stored the orphan.
    // The orphan is addressable by hash but is NOT canonical (height remains 0).
    wait_for_test(
        "victim B stores the unknown-parent compact as an orphan",
        Duration::from_secs(20),
        || {
            client_b
                .call("getblock", json!([encode_hex(&orphan_id), 0]))
                .is_ok()
        },
    );
    assert_eq!(call_ok(&mut client_b, "getblockchaininfo", json!([]))["blocks"], 0);
    assert!(
        call_ok(&mut client_b, "getpeerinfo", json!([]))
            .as_array()
            .map_or(false, |peers| peers.len() >= 2),
        "a valid unknown-parent compact orphan must not ban/disconnect its sender"
    );
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        !host_c.has_compact_event(&orphan_id),
        "unknown-parent compact orphan produced a relayed CompactBlock to C"
    );
    assert!(
        !host_c.has_accepted_block(&orphan_id),
        "unknown-parent compact orphan produced a relayed block/compact body to C"
    );

    // The orphan must not poison relayed_blocks/FIFO: a fresh canonical block Y
    // submitted to B still relays compactly to C, and the orphan remains silent.
    let template = call_ok(&mut client_b, "getblocktemplate", json!([[payout(0)]]));
    let skeleton = gram_rpc::util::decode_hex(
        template["block_skeleton_hex"]
            .as_str()
            .expect("template skeleton"),
    )
    .expect("decode template skeleton");
    let y_raw = patch_block_skeleton(&skeleton, 3, None).expect("patch Y nonce");
    let submitted = call_ok(
        &mut client_b,
        "submitblock",
        json!([encode_hex(&y_raw)]),
    );
    assert_eq!(submitted["accepted"], true);
    assert_eq!(submitted["status"], "connected");
    assert_eq!(submitted["compact_relay"], true);
    let y_id_vec = gram_rpc::util::decode_hex(
        submitted["block_id"]
            .as_str()
            .expect("fresh block id"),
    )
    .expect("decode Y id");
    let y_id: [u8; 64] = y_id_vec.try_into().expect("64-byte Y id");
    wait_for_test(
        "observer C receives compact relay of fresh Y after orphan",
        Duration::from_secs(20),
        || host_c.has_compact_event(&y_id),
    );
    assert!(!host_c.has_compact_event(&orphan_id));
    assert!(!host_c.has_accepted_block(&orphan_id));
    assert_eq!(host_c.compact_events().first().copied(), Some(y_id));

    node_a.stop();
    node_c.stop();
    node_b.shutdown().expect("shutdown victim B");
}

#[test]
fn nodev1_two_hop_compact_relay_reaches_observer_and_converges_without_direct_sender_link() {
    use gram_net::P2pConfig;
    use std::time::Duration;

    let temp_a = TempNode::new("hop-a");
    let temp_b = TempNode::new("hop-b");
    let temp_c = TempNode::new("hop-c");
    let g = test_chain_id(0x85);
    let clock: Arc<dyn RpcClock> = Arc::new(ManualClock::new(1_900_000_000));

    // Line topology A - B - C only: B dials A, C dials B; C is never seeded
    // with A and A is never seeded with C.
    let storage_a = open_skip_pow(&temp_a.path, g, PruneMode::Archive);
    let genesis = storage_a.genesis_header().expect("genesis header").encode();
    let mut config_a = config_for(&temp_a.path, g);
    let mut p2p_a = P2pConfig::new(g, genesis.clone());
    p2p_a.listen = Some("127.0.0.1:0".parse().unwrap());
    config_a.p2p = Some(p2p_a);
    let mut node_a = NodeV1::from_storage(config_a, storage_a, clock.clone()).expect("node A");
    node_a.start().expect("start node A");
    let p2p_a_addr = node_a.local_p2p_addr().expect("node A P2P listener");

    let storage_b = open_skip_pow(&temp_b.path, g, PruneMode::Archive);
    let mut config_b = config_for(&temp_b.path, g);
    let mut p2p_b = P2pConfig::new(g, genesis.clone());
    p2p_b.listen = Some("127.0.0.1:0".parse().unwrap());
    p2p_b.seeds = vec![p2p_a_addr];
    config_b.p2p = Some(p2p_b);
    let mut node_b = NodeV1::from_storage(config_b, storage_b, clock.clone()).expect("node B");
    node_b.start().expect("start node B");
    let p2p_b_addr = node_b.local_p2p_addr().expect("node B P2P listener");

    let storage_c = open_skip_pow(&temp_c.path, g, PruneMode::Archive);
    let mut config_c = config_for(&temp_c.path, g);
    let mut p2p_c = P2pConfig::new(g, genesis);
    p2p_c.listen = Some("127.0.0.1:0".parse().unwrap());
    p2p_c.seeds = vec![p2p_b_addr];
    config_c.p2p = Some(p2p_c);
    let mut node_c = NodeV1::from_storage(config_c, storage_c, clock).expect("node C");
    node_c.start().expect("start node C");

    let mut client_a = RpcClient::new(node_a.local_rpc_addr().expect("node A RPC"));
    let mut client_b = RpcClient::new(node_b.local_rpc_addr().expect("node B RPC"));
    let mut client_c = RpcClient::new(node_c.local_rpc_addr().expect("node C RPC"));

    wait_for_test(
        "A-B-C line topology with exactly one A peer and one C peer",
        Duration::from_secs(20),
        || {
            let peers_a = call_ok(&mut client_a, "getpeerinfo", json!([]));
            let peers_b = call_ok(&mut client_b, "getpeerinfo", json!([]));
            let peers_c = call_ok(&mut client_c, "getpeerinfo", json!([]));
            peers_a.as_array().map_or(0, |peers| peers.len()) == 1
                && peers_b.as_array().map_or(0, |peers| peers.len()) == 2
                && peers_c.as_array().map_or(0, |peers| peers.len()) == 1
        },
    );

    // A mines and submits the only new accepted block. The RPC path compact-
    // relays to B; B must reassemble it and relay it from on_event to C, which
    // has no direct route to A and therefore can only learn it via B.
    let template = call_ok(&mut client_a, "getblocktemplate", json!([[payout(0)]]));
    let skeleton = gram_rpc::util::decode_hex(
        template["block_skeleton_hex"]
            .as_str()
            .expect("template skeleton"),
    )
    .expect("decode template skeleton");
    let mined = patch_block_skeleton(&skeleton, 3, None).expect("patch block nonce");
    let submitted = call_ok(
        &mut client_a,
        "submitblock",
        json!([encode_hex(&mined)]),
    );
    assert_eq!(submitted["accepted"], true);
    assert_eq!(submitted["status"], "connected");
    assert_eq!(submitted["compact_relay"], true);
    let block_id = submitted["block_id"].clone();

    wait_for_test(
        "B reassembles the compact and relays it two hops to C",
        Duration::from_secs(20),
        || {
            let info_b = call_ok(&mut client_b, "getblockchaininfo", json!([]));
            let info_c = call_ok(&mut client_c, "getblockchaininfo", json!([]));
            info_b["blocks"] == 1
                && info_c["blocks"] == 1
                && info_b["tip"]["block_id"] == block_id
                && info_c["tip"]["block_id"] == block_id
        },
    );
    let info_a = call_ok(&mut client_a, "getblockchaininfo", json!([]));
    let info_b = call_ok(&mut client_b, "getblockchaininfo", json!([]));
    let info_c = call_ok(&mut client_c, "getblockchaininfo", json!([]));
    assert_eq!(info_a["blocks"], 1);
    assert_eq!(info_a["tip"]["block_id"], block_id);
    assert_eq!(info_a["tip"], info_b["tip"]);
    assert_eq!(info_b["tip"], info_c["tip"]);

    // Still a pure line: no peer was added during propagation.
    for (client, expected) in [
        (&mut client_a, 1usize),
        (&mut client_b, 2usize),
        (&mut client_c, 1usize),
    ] {
        let peers = call_ok(&mut *client, "getpeerinfo", json!([]));
        assert_eq!(peers.as_array().map_or(0, |peers| peers.len()), expected);
    }

    node_a.shutdown().expect("shutdown node A");
    node_b.shutdown().expect("shutdown node B");
    node_c.shutdown().expect("shutdown node C");
}

#[test]
fn nodev1_serves_real_stratum_config_when_payouts_present() {
    let temp = TempNode::new("stratum");
    let g = test_chain_id(0x71);
    let storage = open_skip_pow(&temp.path, g, PruneMode::Archive);
    let mut config = config_for(&temp.path, g);
    config.stratum = Some(StratumConfig::loopback(
        0,
        vec![gram_pow::CoinbaseOutputV1 {
            value: 1,
            pk: [1u32; 12],
            rho: [2u32; 4],
            rcm: [3u32; 4],
        }],
    ));
    let mut node =
        NodeV1::from_storage(config, storage, Arc::new(ManualClock::new(1_900_000_000))).unwrap();
    node.start().expect("start RPC + Stratum");
    assert!(node.local_stratum_addr().is_some());
    let mut client = RpcClient::new(node.local_rpc_addr().unwrap());
    assert_eq!(call_ok(&mut client, "getblockchaininfo", json!([]))["blocks"], 0);
    node.shutdown().expect("graceful shutdown");
}

#[test]
fn nodev1_cascade_beyond_cap_frees_orphan_children_and_pending_chain_survives() {
    let temp = TempNode::new("cascade-leak");
    let g = test_chain_id(0x95);
    let storage = open_skip_pow(&temp.path, g, PruneMode::Archive);
    let mut node = NodeV1::from_storage(
        config_for(&temp.path, g),
        storage,
        Arc::new(ManualClock::new(1_900_000_000)),
    )
    .expect("build cascade-leak node");
    node.start().expect("start cascade-leak RPC");
    let mut client = RpcClient::new(node.local_rpc_addr().expect("cascade-leak RPC"));

    let source = TempNode::new("cascade-leak-source");
    // 602-block canonical branch built on independent SkipPow storage.
    let branch = build_private_branch(&source.path, g, 602, 0x7200);

    // 32 genuine pending orphans C_571..=C_602 (parents not yet delivered).
    for height in 571usize..=602 {
        let response = call_ok(
            &mut client,
            "submitblock",
            json!([encode_hex(&branch[height - 1].0)]),
        );
        assert_eq!(response["accepted"], true, "pending orphan {height}: {response}");
        assert_eq!(response["status"], "orphan", "pending orphan {height}: {response}");
    }

    // 285 out-of-order pairs (child then parent) from height 1..=570. Each pair
    // cascades one stored child on the canonical tip. Without freeing resolved
    // children, these cascades leak into orphan_children and evict the genuine
    // pending C_571..=C_602 links above.
    let mut parent = 1usize;
    while parent <= 569 {
        let child = parent + 1;
        let child_response = client
            .call("submitblock", json!([encode_hex(&branch[child - 1].0)]))
            .expect("submit orphan child");
        assert_eq!(child_response["accepted"], true, "child {child}: {child_response}");
        assert_eq!(child_response["status"], "orphan", "child {child}: {child_response}");
        let parent_response = call_ok(
            &mut client,
            "submitblock",
            json!([encode_hex(&branch[parent - 1].0)]),
        );
        assert_eq!(parent_response["accepted"], true, "parent {parent}: {parent_response}");
        assert_eq!(parent_response["status"], "connected", "parent {parent}: {parent_response}");
        parent += 2;
    }

    let info = call_ok(&mut client, "getblockchaininfo", json!([]));
    assert_eq!(
        info["blocks"], 602,
        "pending chain 571..=602 must survive 285 cascades: {info}"
    );
    assert_eq!(info["tip"]["block_id"], encode_hex(&branch[601].1));
    node.shutdown().expect("shutdown cascade-leak node");
}

#[test]
fn nodev1_cascade_relay_is_asynchronous_not_a_synchronous_compact_inside_accept_block() {
    use gram_net::P2pConfig;
    use std::time::Duration;

    let temp_b = TempNode::new("cascade-relay-b");
    let temp_source = TempNode::new("cascade-relay-source");
    let g = test_chain_id(0x96);
    let clock: Arc<dyn RpcClock> = Arc::new(ManualClock::new(1_900_000_000));
    let storage_b = open_skip_pow(&temp_b.path, g, PruneMode::Archive);
    let genesis = storage_b.genesis_header().expect("genesis header").encode();
    let mut config_b = config_for(&temp_b.path, g);
    let mut p2p_b = P2pConfig::new(g, genesis.clone());
    p2p_b.listen = Some("127.1.0.1:0".parse().unwrap());
    config_b.p2p = Some(p2p_b);
    let mut node_b = NodeV1::from_storage(config_b, storage_b, clock).expect("node B");
    node_b.start().expect("start victim B");
    let p2p_b_addr = node_b.local_p2p_addr().expect("victim B P2P listener");
    let mut client_b = RpcClient::new(node_b.local_rpc_addr().expect("victim B RPC listener"));

    // B1-B2-B3 private branch; B1 is admitted via RPC, B3 is then stored as an
    // orphan, and peer A delivers B2 as a CompactBlock to trigger the cascade.
    let branch = build_private_branch(&temp_source.path, g, 3, 0xB300);
    let b2_raw = branch[1].0.clone();
    let b3_id = branch[2].1;

    let net_clock: Arc<dyn gram_net::Clock> = Arc::new(gram_net::SystemClock);
    let host_c = Arc::new(RelaySpyHost::default());
    let mut p2p_c = P2pConfig::new(g, genesis.clone());
    p2p_c.listen = Some("127.2.0.1:0".parse().unwrap());
    let node_c = gram_net::P2pNode::start(p2p_c, net_clock.clone(), host_c.clone())
        .expect("start observer C");
    node_c.connect(p2p_b_addr).expect("observer C dials victim B");
    wait_for_test("observer C connected to victim B", Duration::from_secs(20), || {
        !node_c.peers().is_empty()
            && call_ok(&mut client_b, "getpeerinfo", json!([]))
                .as_array()
                .map_or(false, |peers| !peers.is_empty())
    });

    let host_a = Arc::new(RelaySpyHost::default());
    let _ = host_a.add_block(&b2_raw);
    let mut p2p_a = P2pConfig::new(g, genesis);
    p2p_a.listen = Some("127.3.0.1:0".parse().unwrap());
    let node_a = gram_net::P2pNode::start(p2p_a, net_clock, host_a.clone())
        .expect("start compact sender A");
    node_a.connect(p2p_b_addr).expect("sender A dials victim B");
    wait_for_test("sender A and observer C connected to victim B", Duration::from_secs(20), || {
        !node_a.peers().is_empty()
            && call_ok(&mut client_b, "getpeerinfo", json!([]))
                .as_array()
                .map_or(false, |peers| peers.len() >= 2)
    });

    let b1 = call_ok(&mut client_b, "submitblock", json!([encode_hex(&branch[0].0)]));
    assert_eq!(b1["accepted"], true);
    assert_eq!(b1["status"], "connected");
    let b3 = call_ok(&mut client_b, "submitblock", json!([encode_hex(&branch[2].0)]));
    assert_eq!(b3["accepted"], true);
    assert_eq!(b3["status"], "orphan");
    assert_eq!(call_ok(&mut client_b, "getblockchaininfo", json!([]))["blocks"], 1);

    quiet_spy_and_reset(&host_c, Duration::from_millis(500), Duration::from_secs(10));
    node_b.reset_relay_path_counts();
    let b2_header = Header::decode(&b2_raw[..316]).expect("B2 header");
    let queued = node_a
        .relay_compact_block(&b2_raw, b2_header.nonce)
        .expect("queue CompactBlock(B2) to victim B");
    assert!(queued >= 1, "sender A must queue CompactBlock(B2)");

    wait_for_test("victim B cascades B3 after CompactBlock(B2)", Duration::from_secs(20), || {
        call_ok(&mut client_b, "getblockchaininfo", json!([]))["blocks"] == 3
    });
    wait_for_test("observer C receives the asynchronously relayed CompactBlock(B3)", Duration::from_secs(20), || {
        host_c.has_compact_event(&b3_id)
    });

    // The regression: cascaded B3 must be dispatched to the bounded async relay
    // worker. No synchronous relay_compact (which would run while gram-net holds
    // shared.compact.lock() inside accept_block) may be observed.
    let (sync_relays, async_enqueues) = node_b.relay_path_counts();
    assert_eq!(
        sync_relays, 0,
        "cascade must not call synchronous relay_compact inside accept_block"
    );
    assert!(
        async_enqueues >= 1,
        "cascade must enqueue through the bounded async relay worker: {async_enqueues}"
    );

    node_a.stop();
    node_c.stop();
    node_b.shutdown().expect("shutdown victim B");
}

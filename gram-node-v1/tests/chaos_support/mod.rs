// Phase V1-5 remediation E2E: three live loopback nodes (Archive / Proofs /
// Consensus) over real ML-KEM-1024 + AES-256-GCM gram-net, real hiding
// Plonky3 `ProofV1` produced by `gram-wallet::pow::RealSpendProverV1`,
// Dandelion++ local submission, compact-block relay, a live two-block heavier
// fork reorg with mempool reconciliation, and a fresh 25-word wallet restored
// only from the Proofs node's proof-free RPC stripped range.
//
// The three nodes use `gram-storage` `ValidationMode::SkipPow` only to avoid
// mining Argon2d PoW for the 106 setup coinbase blocks on a 7.8 GiB VM.
// STARK generation and verification are real: wallet proving is
// `prove_spend_v1`; `sendrawtransaction` verifies with
// `RealMempoolVerifierV1` on every node; block connection verifies the proof
// again through `gram-storage::connect_block` (`RealProofV1Verifier`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gram_circuit_v1::StatementV1;
use gram_node_v1::{NodeV1, NodeV1Config};
use gram_pow::{
    decode_digest_v1, subsidy_atoms, tx_merkle_root, CoinbaseOutputV1, CoinbaseV1, DigestV1,
    ExitOpeningV1, Header, CT_V1_LEN, KOALA_BEAR_MODULUS, MAX_TARGET,
};
use gram_rpc::client::RpcClient;
use gram_rpc::util::{decode_hex, encode_hex};
use gram_rpc::{ManualClock, RpcClock, RpcConfig, ERR_PRUNED};
use gram_storage::{
    BlockBody, BlockTemplate, BlockTransaction, PruneMode, Storage, ValidationMode,
};
use gram_wallet::cold::ColdSignerV1;
use gram_wallet::mnemonic::mnemonic_from_entropy_25_v1;
use gram_wallet::pow::{NormalOutputV1, PowWallet, RealSpendProverV1, SpendInputV1};
use gram_wallet::WalletKeys;
use serde_json::{json, Value};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
const GENESIS_TIME: u64 = 1_800_000_000;
const MATURITY_HEIGHT: u64 = 106;

struct TempPath {
    path: PathBuf,
}

impl TempPath {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "gram-v1-e2e-{label}-{}-{nanos}-{id}.redb",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        Self { path }
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn chain_id() -> [u8; 64] {
    [0x91u8; 64]
}

fn words(seed: u32, index: u8) -> [u32; 4] {
    std::array::from_fn(|i| {
        (seed
            .wrapping_mul(0x9e37_79b9)
            .wrapping_add((i as u32 + 1).wrapping_mul(0x45d9_f3b))
            .wrapping_add(index as u32 * 97))
            % KOALA_BEAR_MODULUS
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

fn payout_json(index: u32) -> Value {
    json!({
        "value": 1,
        "pk": [index + 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        "rho": [index + 1, index + 101, 3, 4],
        "rcm": [index + 201, index + 301, 7, 8],
    })
}

fn open_skip_pow(path: &PathBuf, g: [u8; 64], prune: PruneMode) -> Storage {
    let mut storage = Storage::open_with_mode_and_prune(
        path,
        g,
        None,
        ValidationMode::SkipPow,
        prune,
    )
    .expect("open SkipPow E2E storage");
    if !storage.initialized().expect("storage initialized flag") {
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
            .expect("initialize E2E genesis");
    }
    storage
}

/// Deterministic canonical chain 0..=106 (block 1 pays the fresh wallet note)
/// plus a private two-block branch 107'/108' built on the SAME state at 106 on
/// the same storage. Returns (canonical raws 1..=106, fork raws 107'..=108').
fn build_chain_and_fork(
    path: &PathBuf,
    g: [u8; 64],
    pk0: &DigestV1,
    rho0: &[u32; 4],
    rcm0: &[u32; 4],
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut storage = open_skip_pow(path, g, PruneMode::Archive);
    let mut timestamp = 1_900_000_000u64;
    let mut canonical = Vec::new();
    for height in 1..=MATURITY_HEIGHT {
        let coinbase = if height == 1 {
            CoinbaseV1 {
                version: 1,
                height,
                subsidy: subsidy_atoms(height),
                fees_total: 0,
                outputs: vec![CoinbaseOutputV1 {
                    value: 100_000,
                    pk: *pk0,
                    rho: *rho0,
                    rcm: *rcm0,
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
            .expect("seal canonical block");
        canonical.push(body.encode().expect("encode canonical block"));
        storage.connect_block(&body).expect("connect canonical block");
        timestamp += 10;
    }
    let mut fork = Vec::new();
    for height in (MATURITY_HEIGHT + 1)..=(MATURITY_HEIGHT + 2) {
        let coinbase = CoinbaseV1 {
            version: 1,
            height,
            subsidy: subsidy_atoms(height),
            fees_total: 0,
            outputs: vec![payout_output(2500 + height as u32)],
        };
        let body = storage
            .seal_next_block(BlockTemplate {
                timestamp,
                nonce: 0,
                coinbase,
                transactions: Vec::new(),
            })
            .expect("seal fork block");
        fork.push(body.encode().expect("encode fork block"));
        storage.connect_block(&body).expect("connect fork block");
        timestamp += 10;
    }
    (canonical, fork)
}

fn call_ok(client: &mut RpcClient, method: &str, params: Value) -> Value {
    client
        .call(method, params)
        .unwrap_or_else(|error| panic!("{method} failed: {error}"))
}

fn wait_until(label: &str, timeout: Duration, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    loop {
        if condition() {
            return;
        }
        if Instant::now() > deadline {
            panic!("timed out waiting for {label}");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn wait_height(client: &mut RpcClient, height: u64, timeout: Duration) {
    wait_until(&format!("height {height}"), timeout, || {
        call_ok(client, "getblockchaininfo", json!([]))["blocks"] == height
    });
}

fn wait_mempool(client: &mut RpcClient, at_least: u64, timeout: Duration) {
    wait_until(&format!("mempool size >= {at_least}"), timeout, || {
        call_ok(client, "getmempoolinfo", json!([]))["size"].as_u64().unwrap_or(0) >= at_least
    });
}

fn hash_hex(header: &Header) -> String {
    encode_hex(&header.block_id())
}

struct E2eNode {
    node: NodeV1,
    client: RpcClient,
}

fn start_node(
    path: &PathBuf,
    g: [u8; 64],
    prune: PruneMode,
    seeds: Vec<std::net::SocketAddr>,
    clock: Arc<dyn RpcClock>,
) -> (E2eNode, std::net::SocketAddr) {
    start_node_full(
        path,
        g,
        prune,
        "127.0.0.1:0".parse().unwrap(),
        seeds,
        clock,
        None,
    )
}

/// V1-6 chaos variant: fixed P2P listen address (needed for reconnect after a
/// Proofs restart) and optional real Stratum server configuration.
fn start_node_full(
    path: &PathBuf,
    g: [u8; 64],
    prune: PruneMode,
    p2p_listen: std::net::SocketAddr,
    seeds: Vec<std::net::SocketAddr>,
    clock: Arc<dyn RpcClock>,
    stratum: Option<gram_rpc::StratumConfig>,
) -> (E2eNode, std::net::SocketAddr) {
    let storage = open_skip_pow(path, g, prune);
    let genesis_header = storage.genesis_header().expect("genesis header").encode();
    let mut config = NodeV1Config::new("gram-v1-e2e", g, path);
    config.rpc = RpcConfig::loopback(0);
    config.allow_test_storage = true;
    config.prune_mode = prune;
    config.stratum = stratum;
    let mut p2p = gram_net::P2pConfig::new(g, genesis_header);
    p2p.listen = Some(p2p_listen);
    p2p.seeds = seeds;
    config.p2p = Some(p2p);
    let mut node = NodeV1::from_storage(config, storage, clock).expect("build E2E node");
    node.start().expect("start E2E node");
    let p2p_addr = node.local_p2p_addr().expect("E2E P2P listener");
    let client = RpcClient::new(node.local_rpc_addr().expect("E2E RPC listener"))
        .with_timeout(Duration::from_secs(120));
    (E2eNode { node, client }, p2p_addr)
}

fn parse_u32_words(value: &Value) -> [u32; 4] {
    let array = value.as_array().expect("word array");
    let mut out = [0u32; 4];
    for (index, item) in array.iter().enumerate().take(4) {
        out[index] = item.as_u64().expect("u32 word") as u32;
    }
    out
}

fn parse_digest(value: &Value) -> DigestV1 {
    let bytes = decode_hex(value.as_str().expect("digest hex")).expect("digest hex");
    decode_digest_v1(&bytes).expect("canonical digest")
}

fn parse_opening(value: &Value) -> ExitOpeningV1 {
    ExitOpeningV1 {
        value: value["value"].as_u64().expect("opening value"),
        pk: parse_digest(&value["pk"]),
        rho: parse_u32_words(&value["rho"]),
        rcm: parse_u32_words(&value["rcm"]),
    }
}

fn parse_coinbase(value: &Value) -> Option<CoinbaseV1> {
    if value.is_null() {
        return None;
    }
    let outputs = value["outputs"]
        .as_array()
        .expect("coinbase outputs")
        .iter()
        .map(|output| CoinbaseOutputV1 {
            value: output["value"].as_u64().expect("coinbase value"),
            pk: parse_digest(&output["pk"]),
            rho: parse_u32_words(&output["rho"]),
            rcm: parse_u32_words(&output["rcm"]),
        })
        .collect();
    Some(CoinbaseV1 {
        version: value["version"].as_u64().expect("coinbase version") as u8,
        height: value["height"].as_u64().expect("coinbase height"),
        subsidy: value["subsidy"].as_u64().expect("coinbase subsidy"),
        fees_total: value["fees_total"].as_u64().expect("coinbase fees"),
        outputs,
    })
}

fn fixed_ct(value: &Value) -> [u8; CT_V1_LEN] {
    let bytes = decode_hex(value.as_str().expect("ciphertext hex")).expect("ciphertext hex");
    let mut out = [0u8; CT_V1_LEN];
    out.copy_from_slice(&bytes);
    out
}

/// Rebuild a `BlockBody` from the proof-free JSON of `getstrippedblockrange`.
/// Proof bytes are intentionally empty; the wallet scanner only needs public
/// statement/ciphertext/coinbase data and does not accept proofs from RPC.
fn block_body_from_stripped(value: &Value) -> BlockBody {
    let header_bytes = decode_hex(value["header"]["header_hex"].as_str().expect("header hex"))
        .expect("header hex");
    let header = Header::decode(&header_bytes).expect("header decode");
    if header.height == 0 {
        return BlockBody::genesis(header);
    }
    let coinbase = parse_coinbase(&value["coinbase"]).expect("non-genesis coinbase");
    let transactions = value["transactions"]
        .as_array()
        .expect("stripped transactions")
        .iter()
        .map(|tx| {
            let statement_bytes =
                decode_hex(tx["statement_hex"].as_str().expect("statement hex")).expect("statement hex");
            let statement = StatementV1::from_bytes(&statement_bytes).expect("canonical statement");
            let exit_openings = if tx["exit_openings"].is_null() {
                None
            } else {
                let openings = tx["exit_openings"].as_array().expect("exit openings");
                Some([
                    parse_opening(&openings[0]),
                    parse_opening(&openings[1]),
                ])
            };
            BlockTransaction {
                statement,
                ct0: fixed_ct(&tx["ct0"]),
                ct1: fixed_ct(&tx["ct1"]),
                proof: Vec::new(),
                exit_openings,
            }
        })
        .collect();
    BlockBody {
        header,
        coinbase: Some(coinbase),
        transactions,
    }
}

fn fetch_stripped_chain(client: &mut RpcClient, tip_height: u64) -> Vec<BlockBody> {
    let mut bodies = Vec::new();
    let mut start = 0u64;
    while start <= tip_height {
        let range = call_ok(&mut *client, "getstrippedblockrange", json!([start, 32]));
        let blocks = range["blocks"].as_array().expect("range blocks");
        assert!(!blocks.is_empty(), "empty stripped range at {start}");
        for block in blocks {
            bodies.push(block_body_from_stripped(block));
        }
        match range["next_height"].as_u64() {
            Some(next) => start = next,
            None => break,
        }
    }
    bodies.sort_by_key(|body| body.header.height);
    assert_eq!(bodies.len() as u64, tip_height + 1);
    bodies
}


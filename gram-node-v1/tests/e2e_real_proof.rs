//! Phase V1-5 remediation E2E: three live loopback nodes (Archive / Proofs /
//! Consensus) over real ML-KEM-1024 + AES-256-GCM gram-net, real hiding
//! Plonky3 `ProofV1` produced by `gram-wallet::pow::RealSpendProverV1`,
//! Dandelion++ local submission, compact-block relay, a live two-block heavier
//! fork reorg with mempool reconciliation, and a fresh 25-word wallet restored
//! only from the Proofs node's proof-free RPC stripped range.
//!
//! The three nodes use `gram-storage` `ValidationMode::SkipPow` only to avoid
//! mining Argon2d PoW for the 106 setup coinbase blocks on a 7.8 GiB VM.
//! STARK generation and verification are real: wallet proving is
//! `prove_spend_v1`; `sendrawtransaction` verifies with
//! `RealMempoolVerifierV1` on every node; block connection verifies the proof
//! again through `gram-storage::connect_block` (`RealProofV1Verifier`).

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
use gram_rpc::wire::patch_block_skeleton;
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
    let storage = open_skip_pow(path, g, prune);
    let genesis_header = storage.genesis_header().expect("genesis header").encode();
    let mut config = NodeV1Config::new("gram-v1-e2e", g, path);
    config.rpc = RpcConfig::loopback(0);
    config.allow_test_storage = true;
    config.prune_mode = prune;
    let mut p2p = gram_net::P2pConfig::new(g, genesis_header);
    p2p.listen = Some("127.0.0.1:0".parse().unwrap());
    p2p.seeds = seeds;
    config.p2p = Some(p2p);
    let mut node = NodeV1::from_storage(config, storage, clock).expect("build E2E node");
    node.start().expect("start E2E node");
    let p2p_addr = node.local_p2p_addr().expect("E2E P2P listener");
    let client = RpcClient::new(node.local_rpc_addr().expect("E2E RPC listener")).with_timeout(Duration::from_secs(120));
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

#[test]
fn three_node_real_plonky3_archive_proofs_consensus_e2e() {
    let g = chain_id();
    let clock: Arc<ManualClock> = Arc::new(ManualClock::new(1_900_000_000));
    let rpc_clock: Arc<dyn RpcClock> = clock.clone();

    // Fresh 25-word phrase; wallet pk0 receives the only spendable note.
    let entropy = [0x3Cu8; 32];
    let phrase = mnemonic_from_entropy_25_v1(&entropy, 0).expect("25-word phrase");
    let signer = ColdSignerV1::from_mnemonic_25_v1(&phrase, "", g, 0).expect("cold signer");
    let pk0 = signer.derive_pk_v1(0).expect("wallet pk0");
    let rho0 = words(0x5100, 0);
    let rcm0 = words(0x5100, 1);

    // Source storage: canonical 0..=106 and private heavier branch 107',108'.
    let source = TempPath::new("source");
    let (canonical, fork_blocks) = build_chain_and_fork(&source.path, g, &pk0, &rho0, &rcm0);
    assert_eq!(canonical.len(), MATURITY_HEIGHT as usize);
    assert_eq!(fork_blocks.len(), 2);
    let fork_tip_header = Header::decode(&fork_blocks[1][..316]).expect("fork tip header");
    let fork_tip_id = fork_tip_header.block_id();

    // Live nodes: Archive first (hub, no outbound peers -> Dandelion fluff-safe),
    // Proofs and Consensus dial Archive over real ML-KEM/AES P2P.
    let archive_path = TempPath::new("archive");
    let proofs_path = TempPath::new("proofs");
    let consensus_path = TempPath::new("consensus");
    let (mut archive, archive_p2p) = start_node(
        &archive_path.path,
        g,
        PruneMode::Archive,
        Vec::new(),
        rpc_clock.clone(),
    );
    let (mut proofs, _proofs_p2p) = start_node(
        &proofs_path.path,
        g,
        PruneMode::Proofs { keep_blocks: 2000 },
        vec![archive_p2p],
        rpc_clock.clone(),
    );
    let (mut consensus, _consensus_p2p) = start_node(
        &consensus_path.path,
        g,
        PruneMode::Consensus { keep_blocks: 2000 },
        vec![archive_p2p],
        rpc_clock,
    );

    wait_until("three-node P2P mesh", Duration::from_secs(20), || {
        let archive_peers = call_ok(&mut archive.client, "getpeerinfo", json!([]));
        let proofs_peers = call_ok(&mut proofs.client, "getpeerinfo", json!([]));
        let consensus_peers = call_ok(&mut consensus.client, "getpeerinfo", json!([]));
        archive_peers.as_array().map_or(0, |a| a.len()) >= 2
            && !proofs_peers.as_array().unwrap_or(&Vec::new()).is_empty()
            && !consensus_peers.as_array().unwrap_or(&Vec::new()).is_empty()
    });

    // Feed the canonical 106-block chain to Archive via RPC; every block is
    // compact-relayed to both peers and must connect on all three nodes.
    let relay_timeout = Duration::from_secs(30);
    for (index, raw) in canonical.iter().enumerate() {
        let height = index as u64 + 1;
        let submitted = call_ok(
            &mut archive.client,
            "submitblock",
            json!([encode_hex(raw)]),
        );
        assert_eq!(submitted["accepted"], true);
        assert_eq!(submitted["status"], "connected");
        assert_eq!(submitted["height"], height);
        wait_height(&mut archive.client, height, relay_timeout);
        wait_height(&mut proofs.client, height, relay_timeout);
        wait_height(&mut consensus.client, height, relay_timeout);
    }
    let archive_info = call_ok(&mut archive.client, "getblockchaininfo", json!([]));
    let proofs_info = call_ok(&mut proofs.client, "getblockchaininfo", json!([]));
    let consensus_info = call_ok(&mut consensus.client, "getblockchaininfo", json!([]));
    assert_eq!(archive_info["blocks"], MATURITY_HEIGHT);
    assert_eq!(archive_info["tip"], proofs_info["tip"]);
    assert_eq!(archive_info["tip"], consensus_info["tip"]);
    assert_eq!(archive_info["supply"], proofs_info["supply"]);
    assert_eq!(archive_info["supply"], consensus_info["supply"]);
    assert!(!archive_info["supply"]["total_supply_atoms"].is_null());

    // Fresh 25-word wallet restore ONLY from Proofs node's proof-free RPC
    // stripped range (no local storage access, no proofs on the wire).
    let stripped_bodies = fetch_stripped_chain(&mut proofs.client, MATURITY_HEIGHT);
    assert!(stripped_bodies
        .iter()
        .skip(1)
        .all(|body| body.transactions.iter().all(|tx| tx.proof.is_empty())));
    let mut wallet = PowWallet::restore_from_mnemonic_blocks(
        g,
        &stripped_bodies,
        &phrase,
        "",
        0,
        4,
        None,
        6,
    )
    .expect("fresh 25-word wallet restore from RPC stripped range");
    assert_eq!(wallet.tip_height(), Some(MATURITY_HEIGHT));
    let spendable = wallet.spendable_notes();
    assert_eq!(
        spendable.len(),
        1,
        "one matured coinbase note should be spendable, balances={:?}",
        wallet.balances()
    );
    let note_commitment = spendable[0];

    // Build a real normal spend with the frozen Plonky3 prover.
    let recipient_keys = WalletKeys::from_seed(g, &[0xC1u8; 32], 0).expect("recipient keys");
    let outputs = [
        NormalOutputV1 {
            recipient: recipient_keys.bundle(),
            value: 90_000,
        },
        NormalOutputV1 {
            recipient: wallet.keys().bundle(),
            value: 9_000,
        },
    ];
    let pending = wallet
        .create_normal_spend(
            &RealSpendProverV1,
            [SpendInputV1::Note(note_commitment), SpendInputV1::Dummy],
            outputs,
            1_000,
        )
        .expect("prove real spend");
    assert!(pending.tx.proof.starts_with(b"GRAMV1P\0"));
    let txid = pending.txid;
    let record = gram_rpc::wire::encode_raw_transaction(&pending.tx).expect("encode tx record");

    // sendrawtransaction: Archive runs the real mempool verifier, then the
    // Dandelion++ path (Archive has no outbound stem peer -> fluff-safe Inv)
    // makes Proofs and Consensus fetch and independently verify the exact tx.
    // While Archive is verifying, an independent RPC connection must still
    // answer getblockchaininfo promptly: the verifier runs after dropping the
    // storage+mempool locks (three-section admission).
    let archive_addr = archive.node.local_rpc_addr().expect("archive RPC addr");
    let probe = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(250));
        let mut probe_client =
            RpcClient::new(archive_addr).with_timeout(Duration::from_secs(10));
        let started = Instant::now();
        let result = probe_client.call("getblockchaininfo", json!([]));
        (started.elapsed(), result.is_ok())
    });
    let sent = call_ok(
        &mut archive.client,
        "sendrawtransaction",
        json!([encode_hex(&record)]),
    );
    let (probe_latency, probe_ok) = probe.join().expect("getblockchaininfo probe thread");
    assert!(probe_ok, "getblockchaininfo must succeed concurrently with proof verification");
    assert!(
        probe_latency < Duration::from_secs(2),
        "getblockchaininfo blocked on proof verification for {:?}",
        probe_latency
    );
    assert_eq!(sent["status"], "accepted");
    assert_eq!(sent["txid"], encode_hex(&txid));
    assert!(matches!(sent["relay"].as_str(), Some("fluff") | Some("stem") | Some("none")));
    let mempool_timeout = Duration::from_secs(30);
    wait_mempool(&mut archive.client, 1, mempool_timeout);
    wait_mempool(&mut proofs.client, 1, mempool_timeout);
    wait_mempool(&mut consensus.client, 1, mempool_timeout);
    for client in [&mut archive.client, &mut proofs.client, &mut consensus.client] {
        let mempool = call_ok(client, "getmempoolinfo", json!([]));
        assert_eq!(mempool["size"], 1);
        assert_eq!(mempool["total_fees_atoms"], 0); // documented zero aggregate
    }

    // getblocktemplate selects the verified tx; submitblock connects it with
    // strict proof verification and compact-relays the block to both peers.
    let template = call_ok(
        &mut archive.client,
        "getblocktemplate",
        json!([[payout_json(3000)]]),
    );
    assert_eq!(template["regular_count"], 1);
    assert_eq!(template["txids"].as_array().unwrap().len(), 1);
    assert_eq!(template["txids"][0], encode_hex(&txid));
    assert_eq!(template["fees_total"], 1_000);
    assert_eq!(template["height"], MATURITY_HEIGHT + 1);
    let skeleton =
        decode_hex(template["block_skeleton_hex"].as_str().expect("template skeleton")).unwrap();
    let mined = patch_block_skeleton(&skeleton, 0, None).expect("patch template nonce");
    let mined_header = Header::decode(&mined[..316]).expect("mined header");
    let mined_id = hash_hex(&mined_header);
    let submitted = call_ok(
        &mut archive.client,
        "submitblock",
        json!([encode_hex(&mined)]),
    );
    assert_eq!(submitted["accepted"], true);
    assert_eq!(submitted["status"], "connected");
    assert_eq!(submitted["block_id"], mined_id);
    assert_eq!(submitted["compact_relay"], true);
    let block_timeout = Duration::from_secs(30);
    wait_height(&mut archive.client, 107, block_timeout);
    wait_height(&mut proofs.client, 107, block_timeout);
    wait_height(&mut consensus.client, 107, block_timeout);
    let info_archive = call_ok(&mut archive.client, "getblockchaininfo", json!([]));
    let info_proofs = call_ok(&mut proofs.client, "getblockchaininfo", json!([]));
    let info_consensus = call_ok(&mut consensus.client, "getblockchaininfo", json!([]));
    assert_eq!(info_archive["tip"]["block_id"], mined_id);
    assert_eq!(info_archive["tip"], info_proofs["tip"]);
    assert_eq!(info_archive["tip"], info_consensus["tip"]);
    assert_eq!(info_archive["supply"], info_proofs["supply"]);
    assert_eq!(info_archive["supply"], info_consensus["supply"]);
    for client in [&mut archive.client, &mut proofs.client, &mut consensus.client] {
        wait_until("mempool reconciled after block", block_timeout, || {
            call_ok(client, "getmempoolinfo", json!([]))["size"] == 0
        });
    }

    // Live two-block heavier fork. First private block may be side-chain or
    // equal-work tie-break reorg; the second makes the branch strictly heavier.
    let mut saw_reorg = false;
    for raw in &fork_blocks {
        let submitted = call_ok(
            &mut archive.client,
            "submitblock",
            json!([encode_hex(raw)]),
        );
        assert_eq!(submitted["accepted"], true);
        match submitted["status"].as_str().unwrap() {
            "reorged" => saw_reorg = true,
            "side_chain" | "connected" => {}
            other => panic!("unexpected fork status {other}: {submitted}"),
        }
    }
    assert!(saw_reorg, "two-block heavier fork must trigger a reorg");
    let reorg_timeout = Duration::from_secs(30);
    wait_height(&mut archive.client, 108, reorg_timeout);
    wait_height(&mut proofs.client, 108, reorg_timeout);
    wait_height(&mut consensus.client, 108, reorg_timeout);
    let fork_tip_hex = encode_hex(&fork_tip_id);
    for client in [&mut archive.client, &mut proofs.client, &mut consensus.client] {
        let info = call_ok(client, "getblockchaininfo", json!([]));
        assert_eq!(info["blocks"], 108);
        assert_eq!(info["tip"]["block_id"], fork_tip_hex);
        // No peer was banned by the valid side/orphan/reorg blocks.
        assert!(!call_ok(client, "getpeerinfo", json!([]))
            .as_array()
            .unwrap()
            .is_empty());
    }
    let info_archive = call_ok(&mut archive.client, "getblockchaininfo", json!([]));
    let info_proofs = call_ok(&mut proofs.client, "getblockchaininfo", json!([]));
    let info_consensus = call_ok(&mut consensus.client, "getblockchaininfo", json!([]));
    assert_eq!(info_archive["supply"], info_proofs["supply"]);
    assert_eq!(info_archive["supply"], info_consensus["supply"]);

    // The disconnected real-proof tx must be resurrected into all mempools
    // (its anchor at 106 and unspent nullifier remain valid on the fork).
    let reconcile_timeout = Duration::from_secs(30);
    wait_mempool(&mut archive.client, 1, reconcile_timeout);
    wait_mempool(&mut proofs.client, 1, reconcile_timeout);
    wait_mempool(&mut consensus.client, 1, reconcile_timeout);

    // Consensus prune mode explicitly refuses the privacy-sync surface.
    let pruned = consensus
        .client
        .call("getstrippedblock", json!([0]))
        .unwrap_err();
    match pruned {
        gram_rpc::client::ClientError::Rpc(error) => {
            assert_eq!(error.code, ERR_PRUNED);
            assert_eq!(error.data.as_ref().unwrap()["mode"], "consensus");
        }
        other => panic!("unexpected consensus stripped error: {other}"),
    }
    // Proofs node served the stripped range used for restore; Archive too.
    let archive_stripped = call_ok(&mut archive.client, "getstrippedblock", json!([1]));
    assert_eq!(archive_stripped["stripped"], true);
    assert_eq!(archive_stripped["proofs_omitted"], true);
    assert!(archive_stripped.get("proof").is_none());

    archive.node.shutdown().expect("shutdown archive");
    proofs.node.shutdown().expect("shutdown proofs");
    consensus.node.shutdown().expect("shutdown consensus");
}

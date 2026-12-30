//! Phase V1-6 chaos soak (release, real crypto, real network, real miner PoW).
//!
//! Topology: two isolated groups during the partition: ArchiveA + ArchiveB and
//! ProofsC + ConsensusD. All four are live NodeV1 instances over real
//! ML-KEM-1024/AES-256-GCM gram-net (loopback).
//!
//! Storage/PoW model (read carefully):
//! * All four soak nodes open `gram-storage` with `ValidationMode::SkipPow`
//!   (`NodeV1` `allow_test_storage = true`), exactly like the V1-5 E2E, so the
//!   0..=106 setup chain can be built without 106 Argon2d searches on the small
//!   VM. `SkipPow` disables only `gram-storage`'s header proof-of-work check:
//!   real STARK proof verification (`RealProofV1Verifier`), coinbase/supply/
//!   state rules and all other static/contextual checks remain active.
//! * Blocks 107 and 108 are produced by the real `gram-miner` `SoloMiner` over
//!   RPC. Its CPU workers compute real Argon2d tags and the engine
//!   host-cross-checks every candidate against frozen `gram_pow`
//!   (`crosscheck_failures == 0`).
//! * Block 109 is produced by the real `gram-miner` `StratumMiner`.
//!   `gram-rpc`'s `StratumServer` independently recomputes the Argon2d tag and
//!   checks the submitted nonce against the share target (which equals the
//!   network target in this soak, multiplier 1) and the network target before
//!   accepting and connecting the block.
//! * Because storage is `SkipPow`, the post-106 headers' PoW is enforced by
//!   `gram-miner` and `StratumServer`; `gram-storage` does not re-check it on
//!   connect. No block is accepted on a "local Argon2d fallback" path.
//!
//! Phases:
//!  1. Feed canonical chain to both partitions; all four converge at height 106.
//!  2. ArchiveA mines two real-PoW blocks 107/108 (the heavier branch) over
//!     ArchiveB; ProofsC/ConsensusD stay on the old branch (partition).
//!  3. Out-of-order orphan: submit 108 to ProofsC first (Orphan), then 107.
//!     The R2 parent->child cascade must auto-connect stored 108 on C; D then
//!     converges to the same fork tip purely over P2P relay (no manual RPC
//!     injection fallback).
//!  4. Abrupt Proofs restart on the same storage and fixed P2P listener; it
//!     reconnects to A/B/D and the whole graph heals.
//!  5. Malicious raw P2P noise is sent to all four listeners.
//!  6. Restore a fresh 25-word wallet from ProofsC's proof-free stripped chain,
//!     prove a real hiding Plonky3 spend, submit on ArchiveA, wait until every
//!     node has independently verified it in its mempool.
//!  7. Mine the final block 109 via real Stratum mining (CPU) on ArchiveA,
//!     include the real spend, and require exact convergence of all four.
//!  8. Restore the wallet again from Proofs at the final height; Consensus
//!     explicitly refuses the pruned privacy-sync surface (ERR_PRUNED). Both
//!     the sender (9000-atom change) and the recipient (90000-atom output) are
//!     recovered by independent wallet scans/restores against ProofsC.

#![allow(dead_code)]

include!("chaos_support/mod.rs");

use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::AtomicBool;

use gram_miner::{PayoutSpec, SoloConfig, SoloMiner, StratumConfig as MinerStratumConfig, StratumMiner};
use gram_wallet::address::{encode_address_v1, AddressV1, NetworkId};

fn free_loopback_addr(ip: &str) -> SocketAddr {
    let listener = TcpListener::bind((ip, 0)).expect("bind ephemeral port");
    listener.local_addr().expect("ephemeral addr")
}

fn peer_count(client: &mut RpcClient) -> usize {
    call_ok(client, "getpeerinfo", json!([]))
        .as_array()
        .map_or(0, |peers| peers.len())
}

fn wait_peers_min(client: &mut RpcClient, min: usize, timeout: Duration, label: &str) {
    wait_until(label, timeout, || peer_count(client) >= min);
}

fn tip_id(client: &mut RpcClient) -> String {
    call_ok(client, "getblockchaininfo", json!([]))["tip"]["block_id"]
        .as_str()
        .expect("tip block id")
        .to_string()
}

fn root_hex_with_leading_zero(raw: &Value) -> String {
    raw.as_str().expect("hex block").to_string()
}

/// Build a canonical V1 payout address for gram-miner's PayoutSpec (the miner
/// validates payouts with the frozen wallet address codec).
fn payout_address_text(g: [u8; 64], seed: [u8; 32]) -> String {
    let keys = WalletKeys::from_seed(g, &seed, 0).expect("payout wallet keys");
    let bundle = keys.bundle();
    encode_address_v1(&AddressV1 {
        network: NetworkId::Regtest,
        pk: bundle.pk,
        ek: bundle.ek_kem,
    })
    .expect("encode payout address")
}

/// REAL gram-miner CPU solo mining: SoloMiner::mine_one builds the template via
/// getblocktemplate, runs the frozen Argon2d worker/CpuBackend, and submits the
/// accepted block itself over RPC. Returns the mined block descriptor.
fn solo_mine_next_block(
    rpc_addr: SocketAddr,
    payout: &str,
    expected_height: u64,
) -> gram_miner::MinedBlock {
    let spec = PayoutSpec::parse(payout).expect("parse solo payout spec");
    let config = SoloConfig::new(rpc_addr, vec![spec])
        .with_threads(6)
        .with_io_timeout(Duration::from_secs(120))
        .with_tip_poll_interval(Duration::from_secs(1));
    let mut miner = SoloMiner::new(config).expect("build real SoloMiner");
    let stop = Arc::new(AtomicBool::new(false));
    let mined = miner
        .mine_one(&stop)
        .expect("SoloMiner::mine_one failed")
        .expect("SoloMiner stopped before block");
    let metrics = miner.metrics().snapshot();
    eprintln!(
        "gram-miner SOLO: height {} job {} nonce {} status {} hashes_total {} hashrate {:.2} H/s",
        mined.height, mined.job_id, mined.nonce, mined.status, metrics.hashes_total, metrics.hashrate_hps
    );
    assert_eq!(mined.height, expected_height);
    assert_eq!(mined.status, "connected", "solo block submit result: {:?}", mined.submit_result);
    assert!(!mined.block_hex.is_empty());
    let mined_raw = decode_hex(&mined.block_hex).expect("solo block hex");
    assert!(mined_raw.len() > 316, "solo block must include its header and body");
    assert!(metrics.hashes_total >= 1, "solo CPU must evaluate at least one real hash");
    assert_eq!(metrics.crosscheck_failures, 0);
    mined
}

/// REAL gram-miner CPU Stratum mining: run StratumMiner::run (authorize ->
/// subscribe -> mining.notify -> Argon2d workers -> mining.submit) until
/// ArchiveA reaches the expected next height, then stop and join the miner.
/// The server itself patches the winning nonce into its immutable template and
/// connects the block, which retains the verified real-proof mempool tx.
fn stratum_mine_next_block(
    client: &mut RpcClient,
    stratum_addr: SocketAddr,
    expected_height: u64,
    max_wait: Duration,
) -> String {
    let mut config = MinerStratumConfig::new(stratum_addr, "chaos-soak")
        .with_threads(6)
        .with_job_poll_interval(Duration::from_millis(500));
    config.io_timeout = Duration::from_secs(20);
    config.request_timeout = Duration::from_secs(20);
    config.expiry_margin = Duration::from_secs(3);
    let miner = StratumMiner::new(config).expect("build real StratumMiner");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let mut miner = miner;
        let result = miner.run(&stop_thread);
        let metrics = miner.metrics().snapshot();
        let _ = done_tx.send((result, metrics));
    });
    let deadline = Instant::now() + max_wait;
    let mut finished_early = None;
    loop {
        match done_rx.try_recv() {
            Ok(pair) => {
                finished_early = Some(pair);
                break;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                panic!("StratumMiner thread disconnected before a block was found")
            }
        }
        let blocks = call_ok(client, "getblockchaininfo", json!([]))["blocks"]
            .as_u64()
            .unwrap_or(0);
        if blocks >= expected_height {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "StratumMiner did not produce height {expected_height} within {max_wait:?}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    stop.store(true, Ordering::SeqCst);
    let (result, metrics) = match finished_early {
        Some(pair) => pair,
        None => done_rx
            .recv_timeout(Duration::from_secs(45))
            .expect("StratumMiner did not stop promptly after block"),
    };
    let _ = handle.join();
    let summary = format!(
        "hashes_total={} shares_accepted={} shares_rejected={} blocks_found={} active_job={:?}",
        metrics.hashes_total,
        metrics.shares_accepted,
        metrics.shares_rejected,
        metrics.blocks_found,
        metrics.active_job_id
    );
    eprintln!("gram-miner STRATUM: {summary}");
    result.expect("StratumMiner::run returned an error");
    assert!(metrics.hashes_total >= 1, "Stratum CPU must evaluate at least one real hash");
    assert_eq!(metrics.crosscheck_failures, 0);
    // The server may accept and connect the block while this worker is already being stopped,
    // so blocks_found is the authoritative success metric at shutdown; share acknowledgement
    // can arrive after the local metrics snapshot.
    assert!(metrics.blocks_found >= 1, "Stratum miner must have found the block: {summary}");
    summary
}

#[test]
fn four_node_chaos_soak_partition_orphan_restart_noise_real_pow_and_real_plonky3_spend() {
    let g = chain_id();
    let clock: Arc<ManualClock> = Arc::new(ManualClock::new(1_900_000_000));
    let rpc_clock: Arc<dyn RpcClock> = clock.clone();

    // Fresh 25-word wallet; only block 1's coinbase pays this wallet note.
    let entropy = [0x6Cu8; 32];
    let phrase = mnemonic_from_entropy_25_v1(&entropy, 0).expect("25-word phrase");
    let signer = ColdSignerV1::from_mnemonic_25_v1(&phrase, "", g, 0).expect("cold signer");
    let pk0 = signer.derive_pk_v1(0).expect("wallet pk0");
    let rho0 = words(0x6C00, 0);
    let rcm0 = words(0x6C00, 1);
    let solo_payout = payout_address_text(g, [0x71u8; 32]);

    // Deterministic canonical 0..=106 and an unused private fork for the
    // wallet-note chain. Only the canonical raws are fed to the live nodes.
    let source = TempPath::new("chaos-source");
    let (canonical, _ignored_prebuilt_fork) =
        build_chain_and_fork(&source.path, g, &pk0, &rho0, &rcm0);
    assert_eq!(canonical.len(), MATURITY_HEIGHT as usize);

    // Fixed P2P listen ports so restart/reconnect is deterministic.
    let addr_a = free_loopback_addr("127.1.0.1");
    let addr_b = free_loopback_addr("127.2.0.1");
    let addr_c = free_loopback_addr("127.3.0.1");
    let addr_d = free_loopback_addr("127.4.0.1");

    let archive_a_path = TempPath::new("chaos-archive-a");
    let archive_b_path = TempPath::new("chaos-archive-b");
    let proofs_path = TempPath::new("chaos-proofs");
    let consensus_path = TempPath::new("chaos-consensus");

    // Real Stratum server on ArchiveA for the final spend block. Share target
    // equals network target (multiplier 1), so a share that meets the share
    // target is a real network-target block; generous buckets avoid artificial
    // rate limiting during the soak.
    let mut stratum_config =
        gram_rpc::StratumConfig::loopback(0, vec![payout_output(4100)]);
    stratum_config.share_target_multiplier = 1;
    stratum_config.job_max_age_secs = 3600;
    stratum_config.request_rate_burst = 100_000;
    stratum_config.request_rate_refill_per_sec = 100_000;
    stratum_config.share_rate_burst = 100_000;
    stratum_config.share_rate_refill_per_sec = 100_000;
    stratum_config.max_requests_per_connection = 10_000_000;

    // Partition group 1: ArchiveA <- ArchiveB (B dials A).
    let (mut archive_a, p2p_a) = start_node_full(
        &archive_a_path.path,
        g,
        PruneMode::Archive,
        addr_a,
        Vec::new(),
        rpc_clock.clone(),
        Some(stratum_config),
    );
    assert_eq!(p2p_a, addr_a);
    let archive_a_rpc = archive_a.node.local_rpc_addr().expect("ArchiveA RPC addr");
    let stratum_addr = archive_a
        .node
        .local_stratum_addr()
        .expect("ArchiveA Stratum listener");
    let (mut archive_b, p2p_b) = start_node_full(
        &archive_b_path.path,
        g,
        PruneMode::Archive,
        addr_b,
        vec![addr_a],
        rpc_clock.clone(),
        None,
    );
    assert_eq!(p2p_b, addr_b);

    // Partition group 2: ProofsC <- ConsensusD (D dials C).
    let (mut proofs, p2p_c) = start_node_full(
        &proofs_path.path,
        g,
        PruneMode::Proofs { keep_blocks: 2000 },
        addr_c,
        Vec::new(),
        rpc_clock.clone(),
        None,
    );
    assert_eq!(p2p_c, addr_c);
    let (mut consensus, p2p_d) = start_node_full(
        &consensus_path.path,
        g,
        PruneMode::Consensus { keep_blocks: 2000 },
        addr_d,
        vec![addr_c],
        rpc_clock.clone(),
        None,
    );
    assert_eq!(p2p_d, addr_d);

    wait_peers_min(&mut archive_a.client, 1, Duration::from_secs(30), "A peers B");
    wait_peers_min(&mut archive_b.client, 1, Duration::from_secs(30), "B peers A");
    wait_peers_min(&mut proofs.client, 1, Duration::from_secs(30), "C peers D");
    wait_peers_min(&mut consensus.client, 1, Duration::from_secs(30), "D peers C");

    // Both partitions receive the same canonical chain independently.
    let relay_timeout = Duration::from_secs(60);
    for (index, raw) in canonical.iter().enumerate() {
        let height = index as u64 + 1;
        let hex = encode_hex(raw);
        for (label, client) in [
            ("A", &mut archive_a.client),
            ("C", &mut proofs.client),
        ] {
            let submitted = call_ok(client, "submitblock", json!([hex]));
            assert_eq!(submitted["accepted"], true, "{label} setup block {height}: {submitted}");
            assert_eq!(submitted["status"], "connected");
            assert_eq!(submitted["height"], height);
        }
        wait_height(&mut archive_a.client, height, relay_timeout);
        wait_height(&mut archive_b.client, height, relay_timeout);
        wait_height(&mut proofs.client, height, relay_timeout);
        wait_height(&mut consensus.client, height, relay_timeout);
    }
    for client in [
        &mut archive_a.client,
        &mut archive_b.client,
        &mut proofs.client,
        &mut consensus.client,
    ] {
        let info = call_ok(client, "getblockchaininfo", json!([]));
        assert_eq!(info["blocks"], MATURITY_HEIGHT);
    }

    // Phase 2: partition divergence. A/B stay isolated from C/D while ArchiveA
    // produces two REAL-PoW CPU solo blocks; ArchiveB receives them via P2P.
    for index in 0..2u64 {
        let mined = solo_mine_next_block(archive_a_rpc, &solo_payout, 107 + index);
        assert_eq!(
            mined.submit_result["compact_relay"], true,
            "solo-mined block must compact-relay to ArchiveB: {:?}",
            mined.submit_result
        );
        assert_eq!(mined.status, "connected");
    }
    let fork_tip = tip_id(&mut archive_a.client);
    let fork_tip_b = tip_id(&mut archive_b.client);
    assert_eq!(fork_tip, fork_tip_b, "ArchiveB must follow the solo-mined branch");
    wait_height(&mut archive_b.client, 108, relay_timeout);
    for client in [&mut proofs.client, &mut consensus.client] {
        assert_eq!(
            call_ok(client, "getblockchaininfo", json!([]))["blocks"],
            MATURITY_HEIGHT,
            "the other partition must still be on the old branch"
        );
    }
    let raw107 = root_hex_with_leading_zero(&call_ok(
        &mut archive_a.client,
        "getblock",
        json!([107, 0]),
    ));
    let raw108 = root_hex_with_leading_zero(&call_ok(
        &mut archive_a.client,
        "getblock",
        json!([108, 0]),
    ));

    // Phase 3: out-of-order orphan on ProofsC: 108 first (unknown parent), then
    // 107. R2 cascade must automatically attach stored 108 and reorg C to 108.
    let orphan = call_ok(&mut proofs.client, "submitblock", json!([raw108]));
    assert_eq!(orphan["accepted"], true);
    assert_eq!(orphan["status"], "orphan");
    assert_eq!(
        call_ok(&mut proofs.client, "getblockchaininfo", json!([]))["blocks"],
        MATURITY_HEIGHT,
        "orphan must not move the tip"
    );
    let first = call_ok(&mut proofs.client, "submitblock", json!([raw107]));
    assert_eq!(first["accepted"], true, "first fork block rejected: {first}");
    wait_height(&mut proofs.client, 108, Duration::from_secs(60));
    assert_eq!(tip_id(&mut proofs.client), fork_tip, "C must cascade to stored 108");
    // D must catch the fork naturally over P2P: NodeV1::cascade_stored_descendants
    // relays each newly attached tip, so ConsensusD has to converge without any
    // manual submitblock fallback.
    let d_started = Instant::now();
    while call_ok(&mut consensus.client, "getblockchaininfo", json!([]))["blocks"] != 108 {
        assert!(
            Instant::now() < d_started + Duration::from_secs(90),
            "ConsensusD did not reach fork height 108 via natural P2P cascade relay"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(tip_id(&mut consensus.client), fork_tip);
    for client in [&mut archive_a.client, &mut archive_b.client, &mut proofs.client, &mut consensus.client] {
        assert!(!call_ok(client, "getpeerinfo", json!([])).as_array().unwrap().is_empty());
    }
    let supply_before = call_ok(&mut archive_a.client, "getblockchaininfo", json!([]))["supply"].clone();
    for client in [&mut archive_b.client, &mut proofs.client, &mut consensus.client] {
        let info = call_ok(client, "getblockchaininfo", json!([]));
        assert_eq!(info["blocks"], 108);
        assert_eq!(info["tip"]["block_id"], fork_tip);
        assert_eq!(info["supply"], supply_before);
    }

    // Phase 4: abrupt ProofsC restart on the same storage and fixed P2P port.
    // It now seeds A, B and D, healing the partition.
    let E2eNode { node: old_proofs_node, client: old_proofs_client } = proofs;
    drop(old_proofs_client);
    old_proofs_node.shutdown().expect("abrupt Proofs stop");
    std::thread::sleep(Duration::from_millis(100));
    let (new_proofs, restarted_p2p) = start_node_full(
        &proofs_path.path,
        g,
        PruneMode::Proofs { keep_blocks: 2000 },
        addr_c,
        vec![addr_a, addr_b, addr_d],
        rpc_clock.clone(),
        None,
    );
    assert_eq!(restarted_p2p, addr_c);
    proofs = new_proofs;
    wait_until("healed four-node peer graph", Duration::from_secs(300), || {
        peer_count(&mut archive_a.client) >= 2
            && peer_count(&mut archive_b.client) >= 1
            && peer_count(&mut proofs.client) >= 2
            && peer_count(&mut consensus.client) >= 1
    });
    for client in [&mut archive_a.client, &mut archive_b.client, &mut proofs.client, &mut consensus.client] {
        let info = call_ok(client, "getblockchaininfo", json!([]));
        assert_eq!(info["blocks"], 108);
        assert_eq!(info["tip"]["block_id"], fork_tip);
    }

    // Phase 5: malicious raw noise at every P2P listener; honest mesh and RPC
    // must survive unchanged.
    let before_noise: Vec<usize> = [
        &mut archive_a.client,
        &mut archive_b.client,
        &mut proofs.client,
        &mut consensus.client,
    ]
    .into_iter()
    .map(peer_count)
    .collect();
    let mut noise_threads = Vec::new();
    for target in [addr_a, addr_b, addr_c, addr_d] {
        noise_threads.push(std::thread::spawn(move || {
            let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ (target.port() as u64);
            for attempt in 0..8u8 {
                let Ok(mut stream) = TcpStream::connect(target) else { continue };
                let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
                let mut bytes = Vec::with_capacity(4096);
                // random garbage/noise, plus a fake oversized frame header in
                // the last attempt; never a valid authenticated handshake.
                for _ in 0..4096 {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    bytes.push(state as u8);
                }
                if attempt == 7 {
                    bytes[..8].copy_from_slice(&[0xff; 8]);
                }
                let _ = stream.write_all(&bytes);
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        }));
    }
    for thread in noise_threads {
        thread.join().expect("noise thread");
    }
    std::thread::sleep(Duration::from_millis(600));
    let after_noise: Vec<usize> = [
        &mut archive_a.client,
        &mut archive_b.client,
        &mut proofs.client,
        &mut consensus.client,
    ]
    .into_iter()
    .map(peer_count)
    .collect();
    for (index, (before, after)) in before_noise.iter().zip(after_noise.iter()).enumerate() {
        assert!(*after >= 1, "node {index} lost all honest peers after noise: before={before} after={after}");
    }
    for client in [&mut archive_a.client, &mut archive_b.client, &mut proofs.client, &mut consensus.client] {
        let info = call_ok(client, "getblockchaininfo", json!([]));
        assert_eq!(info["blocks"], 108);
        assert_eq!(info["tip"]["block_id"], fork_tip);
    }

    // Phase 6: fresh 25-word wallet restore ONLY from ProofsC's proof-free RPC
    // stripped range, then real hiding Plonky3 spend submitted on ArchiveA.
    let stripped108 = fetch_stripped_chain(&mut proofs.client, 108);
    assert!(stripped108
        .iter()
        .skip(1)
        .all(|body| body.transactions.iter().all(|tx| tx.proof.is_empty())));
    let mut wallet = PowWallet::restore_from_mnemonic_blocks(
        g,
        &stripped108,
        &phrase,
        "",
        0,
        4,
        None,
        6,
    )
    .expect("wallet restore via Proofs stripped range at 108");
    assert_eq!(wallet.tip_height(), Some(108));
    let spendable = wallet.spendable_notes();
    assert_eq!(spendable.len(), 1, "wallet note must remain spendable on fork");
    let note_commitment = spendable[0];
    // Mnemonic-derived recipient so the final phase can restore and scan the
    // recipient wallet through the ordinary 25-word wallet path.
    let recipient_entropy = [0xD1u8; 32];
    let recipient_phrase =
        mnemonic_from_entropy_25_v1(&recipient_entropy, 0).expect("recipient 25-word phrase");
    let recipient_signer = ColdSignerV1::from_mnemonic_25_v1(&recipient_phrase, "", g, 0)
        .expect("recipient cold signer");
    let recipient_bundle = recipient_signer
        .address_bundle_v1(0)
        .expect("recipient address bundle");
    let outputs = [
        NormalOutputV1 {
            recipient: recipient_bundle,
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
        .expect("prove real Plonky3 spend");
    assert!(pending.tx.proof.starts_with(b"GRAMV1P\0"));
    let txid = pending.txid;
    let record = gram_rpc::wire::encode_raw_transaction(&pending.tx).expect("encode tx record");
    let sent = call_ok(
        &mut archive_a.client,
        "sendrawtransaction",
        json!([encode_hex(&record)]),
    );
    assert_eq!(sent["status"], "accepted");
    assert_eq!(sent["txid"], encode_hex(&txid));
    let mempool_timeout = Duration::from_secs(180);
    for (label, client) in [
        ("A", &mut archive_a.client),
        ("B", &mut archive_b.client),
        ("C", &mut proofs.client),
        ("D", &mut consensus.client),
    ] {
        wait_until(&format!("mempool {label} has the real proof tx"), mempool_timeout, || {
            call_ok(client, "getmempoolinfo", json!([]))["size"].as_u64().unwrap_or(0) >= 1
        });
    }

    // Phase 7: final block 109 via real Stratum CPU mining on ArchiveA. Its job
    // template selects the verified real-proof transaction (fees 1000).
    let stratum_summary = stratum_mine_next_block(
        &mut archive_a.client,
        stratum_addr,
        109,
        Duration::from_secs(1200),
    );
    eprintln!("stratum summary: {stratum_summary}");
    let final_tip = tip_id(&mut archive_a.client);
    let final_block = call_ok(&mut archive_a.client, "getblock", json!([109, 1]));
    let final_txids = final_block["txids"].as_array().expect("final block txids");
    assert!(
        final_txids.iter().any(|candidate| candidate == &Value::String(encode_hex(&txid))),
        "final Stratum block must include the real-proof spend tx {txid:?}; txids={final_txids:?}"
    );
    for (label, client) in [
        ("ArchiveA", &mut archive_a.client),
        ("ArchiveB", &mut archive_b.client),
        ("ProofsC", &mut proofs.client),
        ("ConsensusD", &mut consensus.client),
    ] {
        wait_height(client, 109, Duration::from_secs(60));
        wait_until(&format!("mempool {label} reconciled"), Duration::from_secs(60), || {
            call_ok(client, "getmempoolinfo", json!([]))["size"] == 0
        });
    }
    let final_supply = call_ok(&mut archive_a.client, "getblockchaininfo", json!([]))["supply"].clone();
    for client in [&mut archive_a.client, &mut archive_b.client, &mut proofs.client, &mut consensus.client] {
        let info = call_ok(client, "getblockchaininfo", json!([]));
        assert_eq!(info["blocks"], 109);
        assert_eq!(info["tip"]["block_id"], final_tip);
        assert_eq!(info["supply"], final_supply);
        assert!(!call_ok(client, "getpeerinfo", json!([])).as_array().unwrap().is_empty());
    }

    // Phase 8: wallet restore again from Proofs at the final height, and the
    // Consensus privacy-sync surface must explicitly return ERR_PRUNED.
    let stripped109 = fetch_stripped_chain(&mut proofs.client, 109);
    assert!(stripped109
        .iter()
        .skip(1)
        .all(|body| body.transactions.iter().all(|tx| tx.proof.is_empty())));
    let wallet_final = PowWallet::restore_from_mnemonic_blocks(
        g,
        &stripped109,
        &phrase,
        "",
        0,
        4,
        None,
        6,
    )
    .expect("wallet restore via Proofs stripped range at final 109");
    assert_eq!(wallet_final.tip_height(), Some(109));
    // Recipient-side verification: independently restore the recipient wallet
    // from the same ProofsC proof-free stripped chain and require its exact
    // 90000-atom output. `confirmations = 1` makes the tip-height note
    // spendable for this assertion.
    let recipient_wallet = PowWallet::restore_from_mnemonic_blocks(
        g,
        &stripped109,
        &recipient_phrase,
        "",
        0,
        4,
        None,
        1,
    )
    .expect("recipient wallet restore via Proofs stripped range at final 109");
    assert_eq!(recipient_wallet.tip_height(), Some(109));
    let recipient_balances = recipient_wallet.balances();
    assert_eq!(
        recipient_balances.spendable, 90_000,
        "recipient wallet must observe its 90000-atom output as spendable: {recipient_balances:?}"
    );
    assert_eq!(
        recipient_balances.total, 90_000,
        "recipient wallet must hold exactly the 90000-atom output: {recipient_balances:?}"
    );
    assert!(
        recipient_wallet
            .notes()
            .any(|note| note.value == 90_000 && note.created_height == 109),
        "recipient wallet must have scanned the 90000-atom note created at height 109"
    );
    // Compiled CLI binary restore check: the node never receives wallet secrets via RPC.
    let cli = std::env::current_exe().expect("test exe").parent().expect("deps dir").parent().expect("release dir")
        .join(format!("gram-cli-v1{}", std::env::consts::EXE_SUFFIX));
    assert!(cli.is_file(), "compiled gram-cli-v1 binary missing at {}", cli.display());
    let cli_dir = TempPath::new("chaos-cli-restore");
    std::fs::create_dir_all(&cli_dir.path).expect("create CLI temp dir");
    let password_file = cli_dir.path.join("password.txt");
    let mnemonic_file = cli_dir.path.join("mnemonic.txt");
    let wallet_file = cli_dir.path.join("wallet.redb");
    std::fs::write(&password_file, b"chaos-soak-cli-password\n").unwrap();
    std::fs::write(&mnemonic_file, format!("{phrase}\n")).unwrap();
    let cli_rpc = proofs.node.local_rpc_addr().expect("ProofsC RPC address").to_string();
    let chain_hex = hex::encode(g);
    let restore = std::process::Command::new(&cli).args([
        "wallet", "restore", "--wallet", wallet_file.to_str().unwrap(),
        "--password-file", password_file.to_str().unwrap(),
        "--mnemonic-file", mnemonic_file.to_str().unwrap(),
        "--chain-id", &chain_hex, "--rpc", &cli_rpc,
        "--gap", "4", "--confirmations", "1", "--address-network", "regtest",
    ]).output().expect("run compiled CLI restore");
    assert!(restore.status.success(), "CLI restore failed: stdout={} stderr={}", String::from_utf8_lossy(&restore.stdout), String::from_utf8_lossy(&restore.stderr));
    let sync = std::process::Command::new(&cli).args([
        "wallet", "sync", "--wallet", wallet_file.to_str().unwrap(),
        "--password-file", password_file.to_str().unwrap(), "--rpc", &cli_rpc,
        "--confirmations", "1",
    ]).output().expect("run compiled CLI sync");
    assert!(sync.status.success(), "CLI sync failed: stdout={} stderr={}", String::from_utf8_lossy(&sync.stdout), String::from_utf8_lossy(&sync.stderr));
    let balance = std::process::Command::new(&cli).args([
        "wallet", "balance", "--wallet", wallet_file.to_str().unwrap(),
        "--password-file", password_file.to_str().unwrap(), "--confirmations", "1",
    ]).output().expect("run compiled CLI balance");
    assert!(balance.status.success(), "CLI balance failed: stdout={} stderr={}", String::from_utf8_lossy(&balance.stdout), String::from_utf8_lossy(&balance.stderr));
    let balance_text = String::from_utf8(balance.stdout).expect("CLI balance UTF-8");
    assert!(balance_text.contains("balance_spendable_atoms: 9000"), "CLI restored spendable change mismatch: {balance_text}");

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
    let proofs_stripped = call_ok(&mut proofs.client, "getstrippedblock", json!([0]));
    assert_eq!(proofs_stripped["stripped"], true);
    assert_eq!(proofs_stripped["proofs_omitted"], true);
    assert!(proofs_stripped.get("proof").is_none());

    archive_a.node.shutdown().expect("shutdown ArchiveA");
    archive_b.node.shutdown().expect("shutdown ArchiveB");
    proofs.node.shutdown().expect("shutdown ProofsC");
    consensus.node.shutdown().expect("shutdown ConsensusD");
}

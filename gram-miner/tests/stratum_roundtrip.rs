//! Stratum round trip against the in-tree `gram-rpc` `StratumServer` and
//! `MockBackend`: real loopback TCP, real JSON lines, real Argon2d on both
//! sides. At the mock's MAX_TARGET every tag is a share and a block.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use gram_miner::stratum::{mining_job_from_notify, validate_subscribe_result, StratumClient};
use gram_miner::{CpuBackend, MinerBackend, MinerError, StratumConfig, StratumMiner};
use gram_pow::{CoinbaseOutputV1, Header, MAX_TARGET};
use gram_rpc::clock::SystemClock;
use gram_rpc::mock::MockBackend;
use gram_rpc::{
    BearerToken, StratumConfig as ServerStratumConfig, StratumServer, StratumServerHandle,
};
use serde_json::{json, Value};

fn payout() -> CoinbaseOutputV1 {
    CoinbaseOutputV1 {
        value: 1,
        pk: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        rho: [1, 101, 3, 4],
        rcm: [201, 301, 7, 8],
    }
}

fn start(
    backend: &Arc<MockBackend>,
    config: ServerStratumConfig,
) -> (StratumServerHandle, SocketAddr) {
    let server = StratumServer::bind(config, backend.clone(), Arc::new(SystemClock))
        .expect("bind stratum server");
    let addr = server.local_addr().expect("local addr");
    let handle = server.run().expect("run stratum server");
    (handle, addr)
}

fn server_config(backend: &Arc<MockBackend>) -> ServerStratumConfig {
    let mut config = ServerStratumConfig::loopback(0, vec![payout()]);
    // Every Argon2d tag meets MAX_TARGET, so MAX_TARGET practice generates
    // shares as fast as the CPU can hash. Give the share bucket headroom so
    // the round trip test is deterministic rather than rate-limit bound.
    config.share_rate_burst = 1_000;
    config.share_rate_refill_per_sec = 1_000;
    config.request_rate_burst = 1_000;
    config.request_rate_refill_per_sec = 1_000;
    config.job_max_age_secs = 60;
    let _ = backend;
    config
}

fn stopped() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

/// `MockBackend::new()` + `one_payout()` at height 1 has a known valid share
/// nonce 1180 (pre-computed with frozen `gram-pow::Header::pow_tag` in
/// `gram-rpc/tests/stratum.rs`). MAX_TARGET is 2^244-1, so a random tag wins
/// only with probability 2^-12; starting the nonce range at 1180 makes these
/// round-trip tests deterministic without weakening any check.
const KNOWN_VALID_SHARE_NONCE: u64 = 1180;

#[test]
fn stratum_miner_authorizes_subscribes_mines_and_submits() {
    let backend = Arc::new(MockBackend::new());
    let (server, addr) = start(&backend, server_config(&backend));
    let config = StratumConfig::new(addr, "v1-6-stratum-test")
        .with_threads(1)
        .with_nonce_batch(8)
        .with_nonce_start(KNOWN_VALID_SHARE_NONCE)
        .with_job_poll_interval(Duration::from_millis(200));
    let mut miner = StratumMiner::new(config).expect("build stratum miner");
    let metrics = miner.metrics();
    let stop = stopped();
    let stop_thread = Arc::clone(&stop);
    let join = thread::spawn(move || miner.run(&stop_thread));

    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if join.is_finished() {
            let result = join.join().expect("stratum thread");
            panic!("stratum miner exited before mining: {result:?}");
        }
        if server.accepted_shares() >= 1
            && server.blocks_found() >= 1
            && backend.tip_height() >= 1
            && metrics.shares_accepted() >= 1
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out: server accepted={} blocks={} tip={} client accepted={} rejected={} hashes={}",
            server.accepted_shares(),
            server.blocks_found(),
            backend.tip_height(),
            metrics.shares_accepted(),
            metrics.shares_rejected(),
            metrics.hashes_total()
        );
        thread::sleep(Duration::from_millis(10));
    }

    stop.store(true, Ordering::Release);
    let result = join.join().expect("stratum thread joins");
    assert!(result.is_ok(), "stratum run returned: {result:?}");

    assert!(server.accepted_shares() >= 1);
    assert!(server.blocks_found() >= 1);
    assert!(backend.tip_height() >= 1);
    assert!(metrics.shares_accepted() >= 1);
    assert!(metrics.blocks_found() >= 1);
    assert_eq!(metrics.crosscheck_failures(), 0);
    assert_eq!(metrics.active_job_id(), None);
    assert!(metrics.hashes_total() >= 1);
    // Every submitted block that the mock accepted carries a real frozen PoW
    // tag: verify the first submission independently.
    let submitted = backend.submit_calls();
    assert!(!submitted.is_empty());
    let header = Header::decode(&submitted[0][..316]).expect("submitted header");
    assert!(header.meets_pow().expect("frozen PoW check"));
    assert_eq!(header.target, MAX_TARGET);

    server.stop();
    let _ = server.wait();
}

#[test]
fn stratum_authorize_false_is_reported_as_auth_error() {
    let backend = Arc::new(MockBackend::new());
    let raw = vec![0x6bu8; 32];
    let token = Arc::new(BearerToken::from_bytes(&raw).unwrap());
    let mut config = server_config(&backend);
    config.bearer_token = Some(token);
    let (server, addr) = start(&backend, config);
    let stop = stopped();

    let mut wrong = StratumMiner::new(
        StratumConfig::new(addr, "worker-wrong").with_password("not-the-pool-token-not-the-pool-token"),
    )
    .unwrap();
    let error = wrong.run_session(&stop).unwrap_err();
    assert!(
        matches!(error, MinerError::Auth(_)),
        "expected Auth error, got {error:?}"
    );
    assert_eq!(backend.tip_height(), 0);

    // The correct password (the raw token) authorizes and mines.
    let password = String::from_utf8(raw).unwrap();
    let mut right = StratumMiner::new(
        StratumConfig::new(addr, "worker-right")
            .with_password(password)
            .with_threads(1)
            .with_nonce_start(KNOWN_VALID_SHARE_NONCE)
            .with_job_poll_interval(Duration::from_millis(200)),
    )
    .unwrap();
    let metrics = right.metrics();
    let stop_thread = Arc::clone(&stop);
    let join = thread::spawn(move || right.run(&stop_thread));
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if join.is_finished() {
            let result = join.join().expect("stratum thread");
            panic!("authorized miner exited early: {result:?}");
        }
        if metrics.shares_accepted() >= 1 && backend.tip_height() >= 1 {
            break;
        }
        assert!(Instant::now() < deadline, "authorized miner timed out");
        thread::sleep(Duration::from_millis(10));
    }
    stop.store(true, Ordering::Release);
    let result = join.join().expect("thread joins");
    assert!(result.is_ok(), "authorized run: {result:?}");
    server.stop();
    let _ = server.wait();
}

#[test]
fn low_level_client_does_its_own_handshake_and_submits_a_frozen_pow_share() {
    let backend = Arc::new(MockBackend::new());
    let (server, addr) = start(&backend, server_config(&backend));
    let mut client = StratumClient::connect(addr, Duration::from_secs(10)).expect("connect");

    // Token-protected servers require authorize first; no token here.
    assert_eq!(
        client
            .call("mining.authorize", json!(["low-level", ""]), Duration::from_secs(10))
            .unwrap(),
        json!(true)
    );
    let subscribe = client
        .call("mining.subscribe", json!([]), Duration::from_secs(10))
        .unwrap();
    let session = validate_subscribe_result(&subscribe).expect("subscribe result");
    assert!(!session.is_empty());

    // The server immediately pushes mining.notify after the subscribe result.
    let notify = client
        .read_message(Duration::from_secs(10))
        .expect("read notify")
        .expect("notify arrived");
    assert_eq!(notify["method"], "mining.notify");
    let job = mining_job_from_notify(&notify["params"]).expect("valid notify job");
    assert_eq!(job.network_target, MAX_TARGET);
    assert_eq!(job.share_target, MAX_TARGET);
    assert_eq!(job.height, 1);

    // Nonce 1180 is the known valid share for this deterministic mock
    // template; recompute its tag with the CPU backend and confirm it meets
    // the job's share target and the network target.
    let tag = CpuBackend
        .pow_tag(&job.header_for_nonce(KNOWN_VALID_SHARE_NONCE), &job.g)
        .expect("cpu tag");
    assert!(gram_miner::tag_meets_target(&tag, &job.share_target));
    assert!(gram_miner::tag_meets_target(&tag, &job.network_target));
    let submit_id = client
        .send_request(
            "mining.submit",
            json!({
                "job_id": job.id,
                "nonce": format!("{:016x}", KNOWN_VALID_SHARE_NONCE),
                "worker": "low-level"
            }),
        )
        .expect("submit request");
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        assert!(Instant::now() < deadline, "no submit response");
        let Some(message) = client
            .read_message(Duration::from_millis(200))
            .expect("read submit response")
        else {
            continue;
        };
        if message.get("id").and_then(Value::as_u64) == Some(submit_id) {
            assert!(message["error"].is_null(), "submit error: {message}");
            assert_eq!(message["result"]["accepted"], json!(true));
            assert_eq!(message["result"]["network_target_met"], json!(true));
            break;
        }
    }
    assert!(server.accepted_shares() >= 1);
    assert!(server.blocks_found() >= 1);
    assert_eq!(backend.tip_height(), 1);

    server.stop();
    let _ = server.wait();
}

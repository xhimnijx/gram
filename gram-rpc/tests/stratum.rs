use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use gram_rpc::mock::MockBackend;
use gram_rpc::stratum::{ERR_DUPLICATE_SHARE, ERR_LOW_DIFFICULTY, ERR_STALE_JOB};
use gram_rpc::target::{share_target, target_hex};
use gram_rpc::util::encode_hex;
use gram_rpc::wire::patch_block_skeleton;
use gram_rpc::{
    BearerToken, ConfigError, ManualClock, RpcBackend, RpcError, RpcClock, StratumConfig,
    StratumServer, StratumServerHandle, ERR_INVALID_PARAMS, ERR_RATE_LIMITED, ERR_UNAUTHORIZED,
};
use serde_json::{json, Value};

fn payout_obj(index: u32) -> gram_pow::CoinbaseOutputV1 {
    gram_pow::CoinbaseOutputV1 {
        value: 1,
        pk: [index + 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        rho: [index + 1, index + 101, 3, 4],
        rcm: [index + 201, index + 301, 7, 8],
    }
}

fn payout(index: u32) -> Value {
    json!({
        "value": 1,
        "pk": [index + 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        "rho": [index + 1, index + 101, 3, 4],
        "rcm": [index + 201, index + 301, 7, 8],
    })
}

fn one_payout() -> gram_pow::CoinbaseOutputV1 {
    payout_obj(0)
}

fn start(
    config: StratumConfig,
    backend: &Arc<MockBackend>,
    clock: &Arc<ManualClock>,
) -> (StratumServerHandle, SocketAddr) {
    let server = StratumServer::bind(config, backend.clone(), clock.clone()).expect("bind stratum");
    let addr = server.local_addr().expect("stratum local addr");
    let handle = server.run().expect("run stratum");
    (handle, addr)
}

struct Client {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
}

impl Client {
    fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).expect("connect stratum");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let writer = stream.try_clone().expect("clone stream");
        Self {
            reader: BufReader::new(stream),
            writer,
        }
    }

    fn send(&mut self, value: Value) {
        let mut line = serde_json::to_vec(&value).expect("serialize");
        line.push(b'\n');
        self.writer.write_all(&line).expect("write line");
        self.writer.flush().expect("flush");
    }

    fn send_raw(&mut self, bytes: &[u8]) {
        self.writer.write_all(bytes).expect("write raw");
        self.writer.flush().expect("flush");
    }

    fn recv(&mut self) -> Value {
        let mut line = String::new();
        let read = self.reader.read_line(&mut line).expect("read line");
        assert!(read > 0, "server closed before sending a line");
        serde_json::from_str(&line).expect("JSON line")
    }

    fn subscribe(&mut self, id: u64) -> String {
        self.send(json!({"id": id, "method": "mining.subscribe", "params": []}));
        let response = self.recv();
        assert_eq!(response["id"], id);
        assert!(response["result"].is_array(), "subscribe result: {response}");
        let notification = self.recv();
        assert_eq!(notification["method"], "mining.notify");
        assert_eq!(notification["id"], Value::Null);
        let params = notification["params"].as_array().expect("notify params");
        assert_eq!(params.len(), 9);
        params[0].as_str().expect("job id").to_string()
    }
}

fn small_target() -> [u8; 32] {
    // 1 as a little-endian 256-bit integer: a valid, extremely hard target.
    let mut target = [0u8; 32];
    target[0] = 1;
    target
}

#[test]
fn stratum_config_policy_and_payout_range() {
    let clock = Arc::new(ManualClock::new(1000));
    let backend = Arc::new(MockBackend::new());

    let empty = StratumConfig::loopback(0, Vec::new());
    assert!(matches!(empty.validate(), Err(ConfigError::InvalidPayouts(_))));

    let mut non_loopback = StratumConfig::loopback(0, Vec::new());
    non_loopback.bind_addr = "0.0.0.0:3333".parse().unwrap();
    non_loopback.payouts = vec![gram_pow::CoinbaseOutputV1 {
        value: 1,
        pk: [1u32; 12],
        rho: [2u32; 4],
        rcm: [3u32; 4],
    }];
    assert!(matches!(
        non_loopback.validate(),
        Err(ConfigError::NonLoopbackWithoutOptIn(_))
    ));
    non_loopback.allow_non_loopback = true;
    assert!(matches!(
        non_loopback.validate(),
        Err(ConfigError::NonLoopbackWithoutToken(_))
    ));
    non_loopback.bearer_token = Some(Arc::new(BearerToken::generate().unwrap()));
    assert!(non_loopback.validate().is_ok());

    // 129 payouts are rejected by config validation as well as the RPC parser.
    let too_many = vec![gram_pow::CoinbaseOutputV1 {
        value: 1,
        pk: [1u32; 12],
        rho: [2u32; 4],
        rcm: [3u32; 4],
    }; 129];
    let invalid = StratumConfig::loopback(0, too_many);
    assert!(invalid.validate().is_err());
    let mut invalid_multiplier = StratumConfig::loopback(
        0,
        vec![gram_pow::CoinbaseOutputV1 {
            value: 1,
            pk: [1u32; 12],
            rho: [2u32; 4],
            rcm: [3u32; 4],
        }],
    );
    invalid_multiplier.share_target_multiplier = 0;
    assert!(invalid_multiplier.validate().is_err());

    // A valid loopback config binds and shuts down cleanly.
    let config = StratumConfig::loopback(
        0,
        vec![gram_pow::CoinbaseOutputV1 {
            value: 1,
            pk: [1u32; 12],
            rho: [2u32; 4],
            rcm: [3u32; 4],
        }],
    );
    let (handle, _) = start(config, &backend, &clock);
    handle.shutdown().expect("shutdown");
}

#[test]
fn stratum_stale_expired_and_superseded_shares_are_rejected() {
    let backend = Arc::new(MockBackend::new());
    let clock = Arc::new(ManualClock::new(1000));
    let mut config = StratumConfig::loopback(0, vec![one_payout()]);
    config.job_max_age_secs = 10;
    config.share_target_multiplier = 1;
    let (handle, addr) = start(config, &backend, &clock);
    let mut client = Client::connect(addr);

    let job_id = client.subscribe(1);
    assert_eq!(target_hex(&share_target(&gram_pow::MAX_TARGET, 1).unwrap()), target_hex(&gram_pow::MAX_TARGET));

    // After the job's freshness window, the share is stale before any PoW work.
    clock.advance(11);
    client.send(json!({
        "id": 2,
        "method": "mining.submit",
        "params": {"job_id": job_id, "nonce": "0"},
    }));
    let stale = client.recv();
    assert_eq!(stale["id"], 2);
    assert_eq!(stale["error"]["code"], ERR_STALE_JOB);
    assert!(stale["error"]["message"].as_str().unwrap().contains("stale"));
    assert_eq!(handle.accepted_shares(), 0);

    // `mining.getjob` rotates to a new fresh job; the old job id stays stale.
    client.send(json!({"id": 3, "method": "mining.getjob", "params": []}));
    let fresh = client.recv();
    assert_eq!(fresh["id"], 3);
    let new_job_id = fresh["result"]["job_id"].as_str().unwrap().to_string();
    assert_ne!(new_job_id, job_id);
    assert_eq!(fresh["result"]["payout_count"], 1);
    client.send(json!({
        "id": 4,
        "method": "mining.submit",
        "params": [job_id, "0"],
    }));
    let superseded = client.recv();
    assert_eq!(superseded["error"]["code"], ERR_STALE_JOB);

    // A tip change makes the still-current job stale (parent mismatch).
    let template = backend
        .get_block_template(&[gram_pow::CoinbaseOutputV1 {
            value: 1,
            pk: [1u32; 12],
            rho: [2u32; 4],
            rcm: [3u32; 4],
        }])
        .unwrap();
    let raw = patch_block_skeleton(&template.block_skeleton, 0, None).unwrap();
    backend.submit_block(&raw).unwrap();
    client.send(json!({
        "id": 5,
        "method": "mining.submit",
        "params": {"job_id": new_job_id, "nonce": "0"},
    }));
    let tip_changed = client.recv();
    assert_eq!(tip_changed["id"], 5);
    assert_eq!(tip_changed["error"]["code"], ERR_STALE_JOB);
    assert_eq!(handle.accepted_shares(), 0);

    handle.shutdown().expect("shutdown");
}

#[test]
fn stratum_invalid_low_difficulty_share_is_rejected_via_frozen_pow() {
    let backend = Arc::new(MockBackend::new());
    backend.set_next_target(small_target());
    let clock = Arc::new(ManualClock::new(1000));
    let mut config = StratumConfig::loopback(0, vec![one_payout()]);
    config.share_target_multiplier = 1;
    let (handle, addr) = start(config, &backend, &clock);
    let mut client = Client::connect(addr);

    client.send(json!({"id": 1, "method": "mining.subscribe", "params": []}));
    let response = client.recv();
    assert_eq!(response["id"], 1);
    let notification = client.recv();
    let params = notification["params"].as_array().unwrap();
    let job_id = params[0].as_str().unwrap().to_string();
    assert_eq!(params[3], "0000000000000000000000000000000000000000000000000000000000000001");
    assert_eq!(params[4], "0000000000000000000000000000000000000000000000000000000000000001");
    assert_eq!(params[7], 1);
    let header_hex = params[2].as_str().unwrap();
    assert_eq!(header_hex.len(), 316 * 2);

    // Any realistic nonce cannot meet a target of 1; the server must reject it
    // through the frozen gram-pow Argon2d tag, not accept it as a share.
    client.send(json!({
        "id": 2,
        "method": "mining.submit",
        "params": {"job_id": job_id, "nonce": "0"},
    }));
    let rejected = client.recv();
    assert_eq!(rejected["id"], 2);
    assert_eq!(rejected["error"]["code"], ERR_LOW_DIFFICULTY);
    assert!(rejected["error"]["message"]
        .as_str()
        .unwrap()
        .contains("invalid share"));
    assert_eq!(rejected["error"]["data"]["reason"], "low_difficulty");
    assert!(rejected["error"]["data"]["pow_tag"].as_str().unwrap().len() == 64);
    assert_eq!(handle.accepted_shares(), 0);
    assert_eq!(handle.blocks_found(), 0);

    handle.shutdown().expect("shutdown");
}

#[test]
fn stratum_invalid_nonce_twice_is_not_accepted_and_not_duplicate() {
    let backend = Arc::new(MockBackend::new());
    backend.set_next_target(small_target());
    let clock = Arc::new(ManualClock::new(1000));
    let mut config = StratumConfig::loopback(0, vec![one_payout()]);
    config.share_target_multiplier = 1;
    let (handle, addr) = start(config, &backend, &clock);
    let mut client = Client::connect(addr);
    client.send(json!({"id": 1, "method": "mining.subscribe", "params": []}));
    let response = client.recv();
    assert_eq!(response["id"], 1);
    let notification = client.recv();
    let job_id = notification["params"][0].as_str().unwrap().to_string();

    let submit = |nonce: &str| {
        json!({
            "id": 2,
            "method": "mining.submit",
            "params": {"job_id": job_id, "nonce": nonce},
        })
    };
    // R2-MEDIUM-2: a low-difficulty share is never inserted into
    // accepted_nonces, so the exact same invalid nonce may be submitted again
    // and must produce LowDifficulty again (not Duplicate), with zero accepted.
    for _ in 0..2 {
        client.send(submit("0"));
        let response = client.recv();
        assert_eq!(response["error"]["code"], ERR_LOW_DIFFICULTY);
        assert_eq!(handle.accepted_shares(), 0);
    }
    client.send(submit("2"));
    let distinct = client.recv();
    assert_eq!(distinct["error"]["code"], ERR_LOW_DIFFICULTY);
    assert_eq!(handle.accepted_shares(), 0);
    handle.shutdown().expect("shutdown");
}

/// Deterministic MockBackend job (one_payout, default target MAX_TARGET) has a
/// known valid nonce 1180, precomputed with the frozen `gram_pow::Header::pow_tag`
/// (Argon2d). Nonces 0..=129 were separately verified invalid for this exact
/// mock template, so the valid-share tests below are deterministic.
const VALID_SHARE_NONCE: u64 = 1180;

fn submit_number(client: &mut Client, id: u64, job_id: &str, nonce: u64) -> Value {
    client.send(json!({
        "id": id,
        "method": "mining.submit",
        "params": {"job_id": job_id, "nonce": nonce},
    }));
    client.recv()
}

#[test]
fn stratum_valid_share_is_accepted_once_and_duplicate_replay_rejected() {
    let backend = Arc::new(MockBackend::new());
    let clock = Arc::new(ManualClock::new(1000));
    let config = StratumConfig::loopback(0, vec![one_payout()]);
    let (handle, addr) = start(config, &backend, &clock);
    let mut client = Client::connect(addr);
    client.send(json!({"id": 1, "method": "mining.subscribe", "params": []}));
    let response = client.recv();
    assert_eq!(response["id"], 1);
    let notification = client.recv();
    let job_id = notification["params"][0].as_str().unwrap().to_string();

    // An invalid nonce does not pollute accepted_nonces.
    let invalid = submit_number(&mut client, 2, &job_id, 0);
    assert_eq!(invalid["error"]["code"], ERR_LOW_DIFFICULTY);
    assert_eq!(handle.accepted_shares(), 0);

    // A share that meets the frozen Argon2d share target is accepted once.
    let accepted = submit_number(&mut client, 3, &job_id, VALID_SHARE_NONCE);
    assert_eq!(accepted["id"], 3);
    assert!(accepted.get("error").is_none() || accepted["error"].is_null());
    assert_eq!(accepted["result"]["accepted"], true);
    assert_eq!(accepted["result"]["share_target_met"], true);
    assert_eq!(handle.accepted_shares(), 1);

    // Replaying the accepted (job_id, nonce) is a Duplicate, not another
    // accepted share. (The valid share may also have met the network target
    // and moved the mock tip; duplicate bookkeeping happens before tip/target.)
    let replay = submit_number(&mut client, 4, &job_id, VALID_SHARE_NONCE);
    assert_eq!(replay["error"]["code"], ERR_DUPLICATE_SHARE);
    assert_eq!(replay["error"]["data"]["reason"], "duplicate");
    assert_eq!(handle.accepted_shares(), 1);

    handle.shutdown().expect("shutdown");
}

#[test]
fn stratum_flood_100_invalid_shares_then_valid_share_succeeds() {
    let backend = Arc::new(MockBackend::new());
    let clock = Arc::new(ManualClock::new(1000));
    let mut config = StratumConfig::loopback(0, vec![one_payout()]);
    // Allow 101 submits + subscribe without hitting the per-connection buckets;
    // the point of the test is the accepted/in-flight nonce accounting, not rate.
    config.request_rate_burst = 256;
    config.request_rate_refill_per_sec = 1;
    config.share_rate_burst = 256;
    config.share_rate_refill_per_sec = 1;
    let (handle, addr) = start(config, &backend, &clock);
    let mut client = Client::connect(addr);
    client.send(json!({"id": 1, "method": "mining.subscribe", "params": []}));
    let response = client.recv();
    assert_eq!(response["id"], 1);
    let notification = client.recv();
    let job_id = notification["params"][0].as_str().unwrap().to_string();

    // 100 distinct invalid nonces: each is LowDifficulty, never accepted, and
    // never fills accepted_nonces or leaks an in-flight marker.
    for nonce in 0u64..100 {
        let response = submit_number(&mut client, 10 + nonce, &job_id, nonce);
        assert_eq!(
            response["error"]["code"], ERR_LOW_DIFFICULTY,
            "nonce {nonce}: {response}"
        );
        assert_eq!(handle.accepted_shares(), 0);
    }
    // The deterministic valid nonce still succeeds after the invalid flood.
    let accepted = submit_number(&mut client, 200, &job_id, VALID_SHARE_NONCE);
    assert_eq!(accepted["result"]["accepted"], true);
    assert_eq!(handle.accepted_shares(), 1);
    handle.shutdown().expect("shutdown");
}

#[test]
fn stratum_rate_limits_bounded_lines_and_requests() {
    let backend = Arc::new(MockBackend::new());
    let clock = Arc::new(ManualClock::new(1000));
    let mut config = StratumConfig::loopback(0, vec![one_payout()]);
    config.request_rate_burst = 1;
    config.request_rate_refill_per_sec = 1;
    config.share_rate_burst = 1;
    config.share_rate_refill_per_sec = 1;
    config.max_line_bytes = 512;
    let (handle, addr) = start(config, &backend, &clock);
    let mut client = Client::connect(addr);

    // subscribe consumes the only request token.
    let _job_id = client.subscribe(1);
    client.send(json!({"id": 2, "method": "mining.getjob", "params": []}));
    let limited = client.recv();
    assert_eq!(limited["error"]["code"], ERR_RATE_LIMITED);

    // Refill after one second, then get a fresh job.
    clock.advance(1);
    client.send(json!({"id": 3, "method": "mining.getjob", "params": []}));
    let allowed = client.recv();
    assert_eq!(allowed["id"], 3);
    assert!(allowed["result"]["job_id"].is_string());

    // Share bucket: one submit allowed, the immediate next is rate limited.
    let job_id2 = allowed["result"]["job_id"].as_str().unwrap().to_string();
    client.send(json!({
        "id": 4,
        "method": "mining.submit",
        "params": {"job_id": job_id2.clone(), "nonce": "1"},
    }));
    let _first_submit = client.recv();
    client.send(json!({
        "id": 5,
        "method": "mining.submit",
        "params": {"job_id": job_id2, "nonce": "2"},
    }));
    let share_limited = client.recv();
    assert_eq!(share_limited["error"]["code"], ERR_RATE_LIMITED);
    assert_eq!(handle.accepted_shares(), 0);

    // An unterminated line above max_line_bytes is answered then disconnected.
    let mut oversized = Client::connect(addr);
    oversized.send_raw(&vec![b'x'; 600]);
    let reply = oversized.recv();
    assert!(reply["error"]["code"].is_i64());

    handle.shutdown().expect("shutdown");
}

#[test]
fn stratum_bearer_auth_and_payouts_1_to_128() {
    let backend = Arc::new(MockBackend::new());
    let clock = Arc::new(ManualClock::new(1000));
    let secret = b"stratumbearer0123456789abcdef0123456789";
    assert!(secret.len() >= 32);
    let token = BearerToken::from_bytes(secret.to_vec()).unwrap();
    let mut config = StratumConfig::loopback(0, vec![one_payout()]);
    config.bearer_token = Some(Arc::new(token));
    let (handle, addr) = start(config, &backend, &clock);
    let mut client = Client::connect(addr);

    // HIGH-6: before authorization every method except mining.authorize is
    // rejected, including subscribe, getjob, submit and payout queries/sets.
    let rejected_before_auth = [
        json!({"id": 1, "method": "mining.subscribe", "params": []}),
        json!({"id": 2, "method": "mining.getjob", "params": []}),
        json!({"id": 3, "method": "mining.submit", "params": {"job_id": "0", "nonce": "0"}}),
        json!({"id": 4, "method": "p2pool.get_payouts", "params": []}),
        json!({"id": 5, "method": "p2pool.set_payouts", "params": [[]]}),
        json!({"id": 6, "method": "no.such.method", "params": []}),
    ];
    for request in rejected_before_auth {
        let id = request["id"].clone();
        client.send(request);
        let response = client.recv();
        assert_eq!(response["id"], id);
        assert_eq!(response["error"]["code"], ERR_UNAUTHORIZED, "id={id}: {response}");
        // No subscribe notification / result was sent before authorization.
    }

    // Wrong password -> result false, still unauthorized.
    client.send(json!({"id": 7, "method": "mining.authorize", "params": ["miner", "wrong"]}));
    let denied = client.recv();
    assert_eq!(denied["result"], false);
    client.send(json!({"id": 8, "method": "mining.getjob", "params": []}));
    assert_eq!(client.recv()["error"]["code"], ERR_UNAUTHORIZED);

    // Correct password -> a token, then subscribe/getjob succeed.
    let password = String::from_utf8(secret.to_vec()).unwrap();
    client.send(json!({"id": 9, "method": "mining.authorize", "params": ["miner", password]}));
    let granted = client.recv();
    assert_eq!(granted["result"], true);
    client.send(json!({"id": 10, "method": "mining.subscribe", "params": []}));
    let response = client.recv();
    assert_eq!(response["id"], 10);
    assert!(response["result"].is_array());
    let notification = client.recv();
    assert_eq!(notification["method"], "mining.notify");
    client.send(json!({"id": 11, "method": "mining.getjob", "params": []}));
    let job = client.recv();
    assert!(job["result"]["job_id"].is_string());

    // p2pool payout builder: 1..=128 accepted; 0/129 rejected.
    let many: Vec<Value> = (0..128).map(payout).collect();
    client.send(json!({"id": 12, "method": "p2pool.set_payouts", "params": [many]}));
    let set = client.recv();
    assert_eq!(set["id"], 12);
    assert_eq!(set["result"], true);
    client.send(json!({"id": 13, "method": "p2pool.get_payouts", "params": []}));
    let listed = client.recv();
    assert_eq!(listed["result"].as_array().unwrap().len(), 128);
    client.send(json!({"id": 14, "method": "mining.getjob", "params": []}));
    let big_job = client.recv();
    assert_eq!(big_job["result"]["payout_count"], 128);

    client.send(json!({"id": 15, "method": "p2pool.set_payouts", "params": [[]]}));
    let empty = client.recv();
    assert_eq!(empty["error"]["code"], ERR_INVALID_PARAMS);
    let too_many: Vec<Value> = (0..129).map(payout).collect();
    client.send(json!({"id": 16, "method": "p2pool.set_payouts", "params": {"payouts": too_many}}));
    let too_many = client.recv();
    assert_eq!(too_many["error"]["code"], ERR_INVALID_PARAMS);
    // The previously installed 128-payout set is unchanged.
    client.send(json!({"id": 17, "method": "p2pool.get_payouts", "params": []}));
    assert_eq!(client.recv()["result"].as_array().unwrap().len(), 128);

    handle.shutdown().expect("shutdown");
}

#[test]
fn stratum_rejects_malformed_json_and_unknown_method_without_panicking() {
    let backend = Arc::new(MockBackend::new());
    let clock = Arc::new(ManualClock::new(1000));
    let config = StratumConfig::loopback(0, vec![one_payout()]);
    let (handle, addr) = start(config, &backend, &clock);
    let mut client = Client::connect(addr);

    client.send_raw(b"{broken\n");
    let parse = client.recv();
    assert_eq!(parse["error"]["code"], -32700);
    assert_eq!(parse["id"], Value::Null);

    client.send(json!({"id": 1, "method": "no.such.method", "params": []}));
    let unknown = client.recv();
    assert_eq!(unknown["error"]["code"], -32601);

    client.send(json!({"id": 2, "method": "mining.getjob"}));
    let not_subscribed = client.recv();
    assert_eq!(not_subscribed["error"]["code"], -32600);

    client.send(json!({"id": 3, "method": "mining.subscribe", "params": []}));
    let response = client.recv();
    assert_eq!(response["id"], 3);
    let notify = client.recv();
    assert_eq!(notify["method"], "mining.notify");
    // The connection is still healthy after errors.
    client.send(json!({"id": 4, "method": "mining.suggest_difficulty", "params": [1]}));
    assert_eq!(client.recv()["result"], true);

    handle.shutdown().expect("shutdown");
}

// Ensures the RPC error type remains inspectable from tests without any
// logging helper that might print a token.
#[test]
fn stratum_error_display_is_bounded() {
    let error = RpcError::rejected("x".repeat(100));
    let display = format!("{error}");
    assert!(display.contains("RPC error"));
    let long_method = "m".repeat(200);
    let display = format!("{}", RpcError::method_not_found(&long_method));
    assert!(display.len() < 160);
}

#[test]
fn mock_clock_is_visible_as_rpc_clock() {
    let clock = Arc::new(ManualClock::new(5));
    let trait_object: Arc<dyn RpcClock> = clock.clone();
    assert_eq!(trait_object.now_secs(), 5);
    clock.advance(2);
    assert_eq!(trait_object.now_secs(), 7);
}

#[allow(dead_code)]
fn _keep_encode_hex_used(bytes: &[u8]) -> String {
    encode_hex(bytes)
}

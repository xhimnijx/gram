use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use gram_pow::MAX_TARGET;
use gram_rpc::client::{ClientError, RpcClient};
use gram_rpc::mock::{peer_with_stem_owner, MockBackend};
use gram_rpc::util::{constant_time_eq, encode_hex};
use gram_rpc::wire::{patch_block_skeleton, HEADER_NONCE_OFFSET};
use gram_rpc::{
    BearerToken, ConfigError, MempoolStats, PruneInfo, RpcConfig, RpcServer, RpcServerHandle,
    ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND, ERR_PRUNED, ERR_REJECTED, ERR_UNAUTHORIZED,
};
use serde_json::{json, Value};

fn start(config: RpcConfig, backend: &Arc<MockBackend>) -> (RpcServerHandle, SocketAddr) {
    let server = RpcServer::bind(config, backend.clone()).expect("bind mock server");
    let addr = server.local_addr().expect("local addr");
    let handle = server.run().expect("run mock server");
    (handle, addr)
}

fn raw_exchange(addr: SocketAddr, request: &[u8]) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    if let Err(error) = stream.write_all(request) {
        // An early 413/431 rejection closes the socket before a large request
        // body is consumed; the peer may see RST during the write. The response
        // is still readable below.
        if error.kind() != std::io::ErrorKind::ConnectionReset
            && error.kind() != std::io::ErrorKind::BrokenPipe
        {
            panic!("write request: {error}");
        }
    }
    let mut response = Vec::new();
    if let Err(error) = stream.read_to_end(&mut response) {
        if error.kind() != std::io::ErrorKind::ConnectionReset {
            panic!("read response: {error}");
        }
    }
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response header terminator");
    let head = String::from_utf8_lossy(&response[..split]).into_owned();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|text| text.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head, response[split + 4..].to_vec())
}

fn post_raw(addr: SocketAddr, body: &[u8], extra_headers: &str) -> (u16, String, Vec<u8>) {
    let request = format!(
        "POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n",
        body.len(),
        extra_headers
    );
    let mut bytes = request.into_bytes();
    bytes.extend_from_slice(body);
    raw_exchange(addr, &bytes)
}

fn call_ok(client: &mut RpcClient, method: &str, params: Value) -> Value {
    client
        .call(method, params)
        .unwrap_or_else(|error| panic!("{method} failed: {error}"))
}

fn payout(index: u32) -> Value {
    // Each payout has distinct rho/rcm so the public-only commitments differ.
    json!({
        "value": 1,
        "pk": [index + 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
        "rho": [index + 1, index + 101, 3, 4],
        "rcm": [index + 201, index + 301, 7, 8],
    })
}

#[test]
fn config_loopback_token_and_bind_policy() {
    let default = RpcConfig::default();
    assert!(default.bind_addr.ip().is_loopback());
    assert!(default.validate().is_ok());
    assert_eq!(default.max_body_bytes, 64 * 1024);
    assert_eq!(default.max_submit_block_bytes, 16 * 1024 * 1024);

    let mut non_loopback = RpcConfig::default();
    non_loopback.bind_addr = "0.0.0.0:8545".parse().unwrap();
    assert!(matches!(
        non_loopback.validate(),
        Err(ConfigError::NonLoopbackWithoutOptIn(_))
    ));

    non_loopback.allow_non_loopback = true;
    assert!(matches!(
        non_loopback.validate(),
        Err(ConfigError::NonLoopbackWithoutToken(_))
    ));
    let token = BearerToken::from_bytes([0x41u8; 32]).expect("32 byte token");
    non_loopback.bearer_token = Some(Arc::new(token));
    assert!(non_loopback.validate().is_ok());

    // A token shorter than 32 bytes is never accepted.
    assert!(BearerToken::from_bytes([0u8; 31]).is_err());
    assert!(matches!(
        BearerToken::from_bytes([0u8; 31]),
        Err(ConfigError::TokenLength { actual: 31, .. })
    ));
}

#[test]
fn generated_token_is_csprng_and_redacted() {
    let first = BearerToken::generate().expect("CSPRNG token");
    let second = BearerToken::generate().expect("CSPRNG token");
    // 32 random bytes hex-encoded for an ASCII-safe Authorization header.
    assert_eq!(first.len(), 64);
    assert_eq!(second.len(), 64);
    assert_eq!(first.len(), second.len());
    let debug = format!("{first:?}");
    assert!(debug.contains("REDACTED"));
    assert!(!debug.is_empty());
    // from_bytes keeps an exact secret, verify is exact and length-safe.
    let exact = BearerToken::from_bytes(vec![0x33u8; 40]).unwrap();
    assert!(exact.verify(&[0x33u8; 40]));
    assert!(!exact.verify(&[0x33u8; 39]));
    assert!(!exact.verify(&[0x34u8; 40]));
}

#[test]
fn constant_time_equality_matches_semantics() {
    assert!(constant_time_eq(b"abcdef", b"abcdef"));
    assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
    assert!(!constant_time_eq(b"abcdef", b"abcde"));
    assert!(!constant_time_eq(b"", b"a"));
    assert!(constant_time_eq(b"", b""));
}

#[test]
fn loopback_info_peerinfo_mempool_and_header_queries() {
    let backend = Arc::new(MockBackend::new().with_peer(peer_with_stem_owner(7, true)));
    let mut stats = MempoolStats::default();
    stats.accepted = 3;
    stats.pending = 1;
    stats.orphans = 2;
    stats.accepted_bytes = 4096;
    stats.total_fees = 42;
    stats.min_fee = 1;
    stats.max_transactions = 64;
    stats.max_bytes = 64 * 1024 * 1024;
    backend.set_mempool_stats(stats.clone());
    let (handle, addr) = start(RpcConfig::loopback(0), &backend);
    let mut client = RpcClient::new(addr);

    let info = call_ok(&mut client, "getblockchaininfo", json!([]));
    assert_eq!(info["pool"], "pool_v1");
    assert_eq!(info["blocks"], 0);
    assert_eq!(info["tip"]["height"], 0);
    assert_eq!(info["prune"]["mode"], "archive");
    assert_eq!(info["prune"]["pruned_below"], 0);
    assert_eq!(info["pruned_below"], 0);
    assert_eq!(info["target"], gram_rpc::target::target_hex(&MAX_TARGET));
    assert_eq!(info["supply"]["total_supply_atoms"], 0);

    let peers = call_ok(&mut client, "getpeerinfo", json!([]));
    let peers_text = peers.to_string().to_ascii_lowercase();
    assert_eq!(peers.as_array().unwrap().len(), 1);
    assert_eq!(peers[0]["id"], 7);
    assert_eq!(peers[0]["direction"], "outbound");
    assert!(peers[0].get("stem_owner").is_none());
    assert!(!peers_text.contains("stem"));
    assert!(!peers_text.contains("stem_owner"));

    let mempool = call_ok(&mut client, "getmempoolinfo", json!([]));
    assert_eq!(mempool["size"], 3);
    assert_eq!(mempool["pending"], 1);
    assert_eq!(mempool["orphans"], 2);
    assert_eq!(mempool["bytes"], 4096);
    assert_eq!(mempool["total_fees_atoms"], 42);
    assert_eq!(mempool["min_fee_atoms"], 1);

    let header = call_ok(&mut client, "getblockheader", json!([0]));
    assert_eq!(header["height"], 0);
    assert_eq!(header["version"], 1);
    assert_eq!(header["header_hex"].as_str().unwrap().len(), 316 * 2);
    let raw_header = call_ok(&mut client, "getblockheader", json!({"block": 0, "verbose": false}));
    assert_eq!(raw_header.as_str().unwrap().len(), 316 * 2);

    let genesis_hex = call_ok(&mut client, "getblock", json!([0, 0]));
    assert_eq!(genesis_hex.as_str().unwrap().len(), 316 * 2);
    let genesis = call_ok(&mut client, "getblock", json!([0, 1]));
    assert_eq!(genesis["height"], 0);
    assert_eq!(genesis["stripped"], false);
    assert_eq!(genesis["proofs_present"], true);
    assert_eq!(genesis["txids"].as_array().unwrap().len(), 0);

    let path = call_ok(&mut client, "getcommitmentpath", json!([0]));
    assert_eq!(path["index"], 0);
    assert_eq!(path["path"].as_array().unwrap().len(), 32);
    assert_eq!(path["leaf"].as_str().unwrap().len(), 96);
    assert_eq!(path["root"].as_str().unwrap().len(), 96);
    assert_eq!(path["position_bits"].as_array().unwrap().len(), 32);
    let missing = client.call("getcommitmentpath", json!([999])).unwrap_err();
    match missing {
        ClientError::Rpc(error) => assert_eq!(error.code, -8),
        other => panic!("unexpected error: {other}"),
    }

    let anchors = call_ok(&mut client, "getanchorroots", json!([]));
    assert_eq!(anchors["tip_height"], 0);
    assert_eq!(anchors["roots"].as_array().unwrap().len(), 1);
    assert_eq!(anchors["roots"][0]["height"], 0);
    let anchors_small = call_ok(&mut client, "getanchorroots", json!([0, 1]));
    assert_eq!(anchors_small["roots"].as_array().unwrap().len(), 1);
    let bad_count = client.call("getanchorroots", json!([0, 0])).unwrap_err();
    assert!(matches!(bad_count, ClientError::Rpc(error) if error.code == ERR_INVALID_PARAMS));

    // Unknown method and malformed params are clean JSON-RPC errors.
    let unknown = client.call("no_such_method", json!([])).unwrap_err();
    assert!(matches!(unknown, ClientError::Rpc(error) if error.code == ERR_METHOD_NOT_FOUND));
    let bad = client.call("getblock", json!([-1, 1])).unwrap_err();
    assert!(matches!(bad, ClientError::Rpc(error) if error.code == ERR_INVALID_PARAMS));
    let garbage_selector = client.call("getblock", json!(["not-a-block", 1])).unwrap_err();
    assert!(matches!(garbage_selector, ClientError::Rpc(error) if error.code == ERR_INVALID_PARAMS));

    handle.shutdown().expect("clean shutdown");
}

#[test]
fn bearer_auth_is_required_and_constant_time_checked() {
    let secret = b"0123456789abcdef0123456789abcdef";
    let token = BearerToken::from_bytes(secret.to_vec()).unwrap();
    assert!(token.verify(secret));
    assert!(!token.verify(b"0123456789abcdef0123456789abcdeX"));
    assert!(!token.verify(b"short"));
    let debug = format!("{token:?}");
    assert!(!debug.contains("0123456789abcdef"));

    let backend = Arc::new(MockBackend::new());
    let mut config = RpcConfig::loopback(0);
    config.bearer_token = Some(Arc::new(token));
    let (handle, addr) = start(config.clone(), &backend);

    // Raw HTTP without Authorization: 401 and a WWW-Authenticate challenge.
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"getblockchaininfo","params":[]}"#;
    let (status, head, payload) = post_raw(addr, body, "");
    assert_eq!(status, 401);
    assert!(head.to_ascii_lowercase().contains("www-authenticate: bearer"));
    let error: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(error["error"]["code"], ERR_UNAUTHORIZED);
    assert!(!head.contains("0123456789abcdef"));

    // Wrong bearer token: 401.
    let (status, _, _) = post_raw(addr, body, "Authorization: Bearer wrong\r\n");
    assert_eq!(status, 401);
    // Correct bearer token: 200.
    let (status, _, payload) = post_raw(
        addr,
        body,
        "Authorization: Bearer 0123456789abcdef0123456789abcdef\r\n",
    );
    assert_eq!(status, 200);
    let response: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(response["result"]["pool"], "pool_v1");

    // Typed client without token/wrong token sees Rpc error; with token works.
    let mut anonymous = RpcClient::new(addr);
    assert!(matches!(
        anonymous.call("getmempoolinfo", json!([])),
        Err(ClientError::Rpc(error)) if error.code == ERR_UNAUTHORIZED
    ));
    let mut wrong = RpcClient::new(addr).with_token(Arc::new(
        BearerToken::from_bytes(vec![0x58u8; 32]).unwrap(),
    ));
    assert!(matches!(
        wrong.call("getmempoolinfo", json!([])),
        Err(ClientError::Rpc(error)) if error.code == ERR_UNAUTHORIZED
    ));
    let mut authorized = RpcClient::new(addr).with_token(config.bearer_token.clone().unwrap());
    assert_eq!(call_ok(&mut authorized, "getmempoolinfo", json!([]))["loaded"], true);

    handle.shutdown().expect("clean shutdown");
}

#[test]
fn oversized_bodies_and_http_smuggling_edges_are_rejected() {
    let backend = Arc::new(MockBackend::new());
    let (handle, addr) = start(RpcConfig::loopback(0), &backend);

    // 70 KiB of valid JSON exceeds the ordinary 64 KiB default body limit.
    let mut body = br#"{"jsonrpc":"2.0","id":1,"method":"getblockchaininfo","params":["#.to_vec();
    body.extend(std::iter::repeat(b' ').take(70 * 1024));
    body.extend_from_slice(b"]}");
    let (status, _, _) = post_raw(addr, &body, "");
    assert_eq!(status, 413);

    // Declared submitblock body above the hard 16 MiB ceiling is rejected
    // before any body is read.
    let head = "POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 16777217\r\nConnection: close\r\n\r\n";
    let (status, _, _) = raw_exchange(addr, head.as_bytes());
    assert_eq!(status, 413);

    // Transfer-Encoding is never accepted (no chunked/request-smuggling path).
    let chunked = b"POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n";
    let (status, _, _) = raw_exchange(addr, chunked);
    assert_eq!(status, 501);

    // Duplicate Content-Length -> 400.
    let duplicate = b"POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 3\r\nConnection: close\r\n\r\n{}";
    let (status, _, _) = raw_exchange(addr, duplicate);
    assert_eq!(status, 400);

    // Missing Host on HTTP/1.1, GET, wrong Content-Type, missing length.
    let no_host = b"POST /rpc HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    assert_eq!(raw_exchange(addr, no_host).0, 400);
    let get = b"GET /rpc HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    assert_eq!(raw_exchange(addr, get).0, 405);
    let wrong_type = b"POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    assert_eq!(raw_exchange(addr, wrong_type).0, 415);
    let no_length = b"POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n";
    assert_eq!(raw_exchange(addr, no_length).0, 411);

    // The server remains healthy after all rejected requests.
    let mut client = RpcClient::new(addr);
    assert_eq!(call_ok(&mut client, "getblockchaininfo", json!([]))["blocks"], 0);
    handle.shutdown().expect("clean shutdown");
}

#[test]
fn malformed_json_batches_notifications_and_requests() {
    let backend = Arc::new(MockBackend::new());
    let (handle, addr) = start(RpcConfig::loopback(0), &backend);

    // Broken JSON -> HTTP 200 JSON-RPC parse error, id null.
    let (status, _, payload) = post_raw(addr, b"{not json", "");
    assert_eq!(status, 200);
    let value: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(value["error"]["code"], -32700);
    assert!(value["id"].is_null());

    // Deep nesting is rejected before serde recursion.
    let deep = format!("{}{}", "[".repeat(300), "]".repeat(300));
    let (status, _, payload) = post_raw(addr, deep.as_bytes(), "");
    assert_eq!(status, 200);
    let value: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(value["error"]["code"], -32600);

    // Empty batch and oversize batch.
    let (_, _, payload) = post_raw(addr, b"[]", "");
    let value: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(value["error"]["code"], -32600);
    let mut batch = Vec::from("[");
    for index in 0..17 {
        if index > 0 {
            batch.push(b',');
        }
        batch.extend_from_slice(
            br#"{"jsonrpc":"2.0","id":1,"method":"getmempoolinfo","params":[]}"#,
        );
    }
    batch.push(b']');
    let (_, _, payload) = post_raw(addr, &batch, "");
    let value: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(value["error"]["code"], -32600);

    // Invalid request variants.
    let invalid_cases: Vec<&[u8]> = vec![
        br#"{"jsonrpc":"1.0","id":1,"method":"getmempoolinfo","params":[]}"#,
        br#"{"id":1,"method":"getmempoolinfo","params":[]}"#,
        br#"{"jsonrpc":"2.0","id":1,"method":7,"params":[]}"#,
        br#"{"jsonrpc":"2.0","id":1,"method":"getmempoolinfo","params":"x"}"#,
        br#"{"jsonrpc":"2.0","id":{},"method":"getmempoolinfo","params":[]}"#,
    ];
    for bad in invalid_cases {
        let (status, _, payload) = post_raw(addr, bad, "");
        assert_eq!(status, 200);
        let value: Value = serde_json::from_slice(&payload).unwrap();
        let code = value["error"]["code"].as_i64().unwrap();
        assert!(code == -32600 || code == -32602, "unexpected code {code}: {value}");
    }

    // Valid batch with a notification: only requests with ids get responses.
    let batch = br#"[
        {"jsonrpc":"2.0","id":1,"method":"getmempoolinfo","params":[]},
        {"jsonrpc":"2.0","method":"getmempoolinfo","params":[]},
        {"jsonrpc":"2.0","id":"two","method":"getblockchaininfo","params":[]},
        {"jsonrpc":"2.0","id":3,"method":"doesnotexist","params":[]}
    ]"#;
    let (status, _, payload) = post_raw(addr, batch, "");
    assert_eq!(status, 200);
    let value: Value = serde_json::from_slice(&payload).unwrap();
    let responses = value.as_array().unwrap();
    assert_eq!(responses.len(), 3);
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[0]["result"]["loaded"], true);
    assert_eq!(responses[1]["id"], "two");
    assert_eq!(responses[1]["result"]["pool"], "pool_v1");
    assert_eq!(responses[2]["error"]["code"], ERR_METHOD_NOT_FOUND);

    // A single request with no id is a notification -> 204, empty body.
    let notification = br#"{"jsonrpc":"2.0","method":"getmempoolinfo","params":[]}"#;
    let (status, _, payload) = post_raw(addr, notification, "");
    assert_eq!(status, 204);
    assert!(payload.is_empty());

    // HTTP keep-alive: two sequential requests on one connection.
    let first = br#"{"jsonrpc":"2.0","id":1,"method":"getmempoolinfo","params":[]}"#;
    let second = br#"{"jsonrpc":"2.0","id":2,"method":"getblockchaininfo","params":[]}"#;
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut pipeline = Vec::new();
    let bodies: [&[u8]; 2] = [first, second];
    for (index, body) in bodies.iter().enumerate() {
        pipeline.extend_from_slice(
            format!(
                "POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
                body.len(),
                if index == 0 { "keep-alive" } else { "close" }
            )
            .as_bytes(),
        );
        pipeline.extend_from_slice(body);
    }
    stream.write_all(&pipeline).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response);
    assert_eq!(text.matches("HTTP/1.1 200 OK").count(), 2);
    assert!(text.contains("\"id\":1") && text.contains("\"id\":2"));

    handle.shutdown().expect("clean shutdown");
}

#[test]
fn request_timeout_applies_to_slow_partial_request() {
    let backend = Arc::new(MockBackend::new());
    let mut config = RpcConfig::loopback(0);
    config.read_timeout = Duration::from_millis(100);
    config.request_timeout = Duration::from_millis(350);
    config.keep_alive_timeout = Duration::from_millis(100);
    let (handle, addr) = start(config, &backend);
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(b"POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n")
        .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 408"), "unexpected reply: {text:?}");
    handle.shutdown().expect("clean shutdown");
}

#[test]
fn template_with_128_payouts_and_submit_roundtrip() {
    let backend = Arc::new(MockBackend::new());
    let (handle, addr) = start(RpcConfig::loopback(0), &backend);
    let mut client = RpcClient::new(addr);

    let payouts: Vec<Value> = (0..128).map(payout).collect();
    let template = call_ok(&mut client, "getblocktemplate", json!([payouts]));
    assert_eq!(template["height"], 1);
    assert_eq!(template["coinbase"]["output_count"], 128);
    assert_eq!(template["coinbase"]["outputs"].as_array().unwrap().len(), 128);
    assert_eq!(template["regular_count"], 0);
    assert_eq!(template["max_regular_txs"], 16);
    assert_eq!(template["max_block_bytes"], 8 * 1024 * 1024);
    assert_eq!(template["limits"]["max_regular_txs"], 16);
    assert_eq!(template["limits"]["max_block_bytes"], 8 * 1024 * 1024);
    assert_eq!(template["nonce_offset"], HEADER_NONCE_OFFSET);
    assert_eq!(template["mutable"], json!(["nonce"]));
    let skeleton_hex = template["block_skeleton_hex"].as_str().unwrap();
    let skeleton = gram_rpc::util::decode_hex(skeleton_hex).unwrap();
    assert!(skeleton.len() <= 8 * 1024 * 1024);
    assert!(skeleton.len() > 11_000, "128-output coinbase should be > 11 KiB");

    // Invalid payout counts and over-cap values are rejected as params errors.
    let empty = client.call("getblocktemplate", json!([[]])).unwrap_err();
    assert!(matches!(empty, ClientError::Rpc(error) if error.code == ERR_INVALID_PARAMS));
    let too_many: Vec<Value> = (0..129).map(payout).collect();
    let too_many = client
        .call("getblocktemplate", json!([too_many]))
        .unwrap_err();
    assert!(matches!(too_many, ClientError::Rpc(error) if error.code == ERR_INVALID_PARAMS));
    let mut over = payout(0);
    over["value"] = json!(6_000_000_000u64);
    let over = client
        .call("getblocktemplate", json!([[over]]))
        .unwrap_err();
    assert!(matches!(over, ClientError::Rpc(error) if error.code == ERR_INVALID_PARAMS));
    let bad_pk = json!({"value": 1, "pk": [1,2,3], "rho": [1,2,3,4], "rcm": [1,2,3,4]});
    let bad_pk = client
        .call("getblocktemplate", json!([[bad_pk]]))
        .unwrap_err();
    assert!(matches!(bad_pk, ClientError::Rpc(error) if error.code == ERR_INVALID_PARAMS));

    // Mine by changing only the nonce, then submit the canonical block bytes.
    let patched = patch_block_skeleton(&skeleton, 42, None).unwrap();
    assert_eq!(&patched[..HEADER_NONCE_OFFSET], &skeleton[..HEADER_NONCE_OFFSET]);
    assert_eq!(
        &patched[HEADER_NONCE_OFFSET + 8..],
        &skeleton[HEADER_NONCE_OFFSET + 8..]
    );
    assert_eq!(
        u64::from_le_bytes(patched[HEADER_NONCE_OFFSET..HEADER_NONCE_OFFSET + 8].try_into().unwrap()),
        42
    );
    let submitted = call_ok(&mut client, "submitblock", json!([encode_hex(&patched)]));
    assert_eq!(submitted["accepted"], true);
    assert_eq!(submitted["height"], 1);
    assert_eq!(submitted["compact_relay"], true);
    assert_eq!(backend.submit_calls().len(), 1);
    assert_eq!(backend.submit_calls()[0], patched);
    assert_eq!(backend.tip_height(), 1);

    let info = call_ok(&mut client, "getblockchaininfo", json!([]));
    assert_eq!(info["blocks"], 1);
    assert_eq!(info["tip"]["height"], 1);
    let header = call_ok(&mut client, "getblockheader", json!(["1"]));
    assert_eq!(header["height"], 1);
    // The block id binds the full header including the patched nonce.
    assert_eq!(submitted["block_id"], header["block_id"]);
    assert_ne!(submitted["block_id"], template["header"]["block_id"]);
    let block = call_ok(&mut client, "getblock", json!([1, 1]));
    assert_eq!(block["height"], 1);
    assert_eq!(block["coinbase"]["output_count"], 128);
    let raw = call_ok(&mut client, "getblock", json!([1, 0]));
    assert_eq!(raw.as_str().unwrap(), encode_hex(&patched));

    // Duplicate/stale height is rejected by the backend with a bounded error.
    let reject = client
        .call("submitblock", json!([encode_hex(&patched)]))
        .unwrap_err();
    assert!(matches!(reject, ClientError::Rpc(error) if error.code == ERR_REJECTED));

    // The template at height 2 now carries the new parent.
    let template2 = call_ok(&mut client, "getblocktemplate", json!({"payouts": [payout(0)]}));
    assert_eq!(template2["height"], 2);
    assert_eq!(template2["header"]["height"], 2);
    assert_eq!(template2["regular_count"], 0);

    handle.shutdown().expect("clean shutdown");
}

#[test]
fn stripped_blocks_ranges_and_explicit_prune_policy() {
    let backend = Arc::new(MockBackend::new());
    let (handle, addr) = start(RpcConfig::loopback(0), &backend);
    let mut client = RpcClient::new(addr);

    // Archive serves proof-free blocks and bounded ranges.
    let stripped = call_ok(&mut client, "getstrippedblock", json!([0]));
    assert_eq!(stripped["stripped"], true);
    assert_eq!(stripped["proofs_omitted"], true);
    assert_eq!(stripped["height"], 0);
    assert!(stripped["transactions"].as_array().unwrap().is_empty());
    assert!(stripped.get("proof").is_none());
    let range = call_ok(&mut client, "getstrippedblockrange", json!([0, 16]));
    assert_eq!(range["mode"], "archive");
    assert_eq!(range["count"], 1);
    assert_eq!(range["next_height"], Value::Null);
    let bad = client
        .call("getstrippedblockrange", json!([0, 65]))
        .unwrap_err();
    assert!(matches!(bad, ClientError::Rpc(error) if error.code == ERR_INVALID_PARAMS));
    let zero = client
        .call("getstrippedblockrange", json!([0, 0]))
        .unwrap_err();
    assert!(matches!(zero, ClientError::Rpc(error) if error.code == ERR_INVALID_PARAMS));

    // Consensus prune mode explicitly rejects the privacy-sync surface.
    backend.set_prune(PruneInfo::consensus(2000, 2000));
    let consensus_info = call_ok(&mut client, "getblockchaininfo", json!([]));
    assert_eq!(consensus_info["prune"]["mode"], "consensus");
    assert_eq!(consensus_info["prune"]["pruned_below"], 2000);
    assert_eq!(consensus_info["prune"]["stripped_history"], false);
    let pruned = client.call("getstrippedblock", json!([0])).unwrap_err();
    match pruned {
        ClientError::Rpc(error) => {
            assert_eq!(error.code, ERR_PRUNED);
            assert_eq!(error.data.as_ref().unwrap()["reason"], "pruned");
            assert_eq!(error.data.as_ref().unwrap()["mode"], "consensus");
        }
        other => panic!("unexpected: {other}"),
    }
    let pruned_range = client
        .call("getstrippedblockrange", json!([0, 2]))
        .unwrap_err();
    assert!(matches!(pruned_range, ClientError::Rpc(error) if error.code == ERR_PRUNED));
    let pruned_raw = client.call("getblock", json!([0, 0])).unwrap_err();
    assert!(matches!(pruned_raw, ClientError::Rpc(error) if error.code == ERR_PRUNED));

    // Proofs mode retains stripped history but full proof data below the floor
    // is explicitly pruned for verbosity 2.
    backend.set_prune(PruneInfo::proofs(2000, 2000));
    let stripped_again = call_ok(&mut client, "getstrippedblock", json!([0]));
    assert_eq!(stripped_again["stripped"], true);
    let no_proofs = client.call("getblock", json!([0, 2])).unwrap_err();
    assert!(matches!(no_proofs, ClientError::Rpc(error) if error.code == ERR_PRUNED));
    let header_still = call_ok(&mut client, "getblockheader", json!([0]));
    assert_eq!(header_still["height"], 0);
    let archive_again = PruneInfo::archive();
    backend.set_prune(archive_again);

    // A two-block range after a submitted template.
    let template = call_ok(&mut client, "getblocktemplate", json!([[payout(0)]]));
    let skeleton = gram_rpc::util::decode_hex(template["block_skeleton_hex"].as_str().unwrap()).unwrap();
    let mined = patch_block_skeleton(&skeleton, 7, None).unwrap();
    call_ok(&mut client, "submitblock", json!([encode_hex(&mined)]));
    let range = call_ok(&mut client, "getstrippedblockrange", json!({"start_height": 0, "count": 16}));
    assert_eq!(range["count"], 2);
    assert_eq!(range["blocks"][1]["height"], 1);
    assert_eq!(range["blocks"][1]["coinbase"]["output_count"], 1);
    assert_eq!(range["next_height"], Value::Null);

    handle.shutdown().expect("clean shutdown");
}

#[test]
fn sendrawtransaction_uses_large_limit_and_reports_dandelion_stem() {
    let backend = Arc::new(MockBackend::new());
    let (handle, addr) = start(RpcConfig::loopback(0), &backend);
    let mut client = RpcClient::new(addr);

    let raw = vec![0xabu8; 100_000];
    let result = call_ok(&mut client, "sendrawtransaction", json!([encode_hex(&raw)]));
    assert_eq!(result["status"], "accepted");
    assert_eq!(result["relay"], "stem");
    assert_eq!(result["txid"].as_str().unwrap().len(), 128);
    assert_eq!(backend.send_raw_calls(), vec![raw]);

    backend.set_send_status(gram_rpc::TxStatus::Queued);
    let queued = call_ok(&mut client, "sendrawtransaction", json!([encode_hex(&[1u8; 8])]));
    assert_eq!(queued["status"], "queued");
    assert_eq!(queued["relay"], "none");

    // More than 64 KiB is fine for sendrawtransaction (a proof is >500 KiB).
    let big = vec![0x5au8; 300_000];
    let big_result = call_ok(&mut client, "sendrawtransaction", json!([encode_hex(&big)]));
    assert_eq!(big_result["status"], "queued");
    assert_eq!(backend.send_raw_calls().last().unwrap(), &big);

    // A body above the sendrawtransaction hard 1 MiB limit is rejected from the
    // first 8 KiB without the rest of the declared body being sent or read.
    let mut prefix = br#"{"jsonrpc":"2.0","id":1,"method":"sendrawtransaction","params":["#.to_vec();
    prefix.resize(8 * 1024, b'0');
    let mut request = format!(
        "POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2500000\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    request.extend_from_slice(&prefix);
    let (status, _, _) = raw_exchange(addr, &request);
    assert_eq!(status, 413);

    handle.shutdown().expect("clean shutdown");
}

#[test]
fn shutdown_stops_listener_and_drop_is_graceful() {
    let backend = Arc::new(MockBackend::new());
    let (handle, addr) = start(RpcConfig::loopback(0), &backend);
    let mut client = RpcClient::new(addr);
    assert!(client.call("getblockchaininfo", json!([])).is_ok());
    handle.shutdown().expect("server threads join");
    // After shutdown the listener is closed; a fresh connection fails quickly.
    client = client.with_timeout(Duration::from_millis(300));
    assert!(client.call("getblockchaininfo", json!([])).is_err());
}

#[test]
fn submitblock_limit_is_hard_capped_by_config_validation() {
    let mut config = RpcConfig::loopback(0);
    config.max_submit_block_bytes = 16 * 1024 * 1024 + 1;
    assert!(config.validate().is_err());
    config.max_submit_block_bytes = 0;
    assert!(config.validate().is_err());
    let mut config = RpcConfig::loopback(0);
    config.max_send_raw_transaction_bytes = 1024 * 1024 + 1;
    assert!(config.validate().is_err());
    config.max_send_raw_transaction_bytes = 0;
    assert!(config.validate().is_err());
    config.max_send_raw_transaction_bytes = 1024 * 1024 + 1;
    let backend = Arc::new(MockBackend::new());
    let error = RpcServer::bind(config, backend).err().unwrap();
    assert!(matches!(error, gram_rpc::error::ServerError::Config(_)));
}

fn raw_large_request(addr: SocketAddr, declared_len: usize, prefix: &[u8]) -> (u16, String, Vec<u8>) {
    let head = format!(
        "POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {declared_len}\r\nConnection: close\r\n\r\n"
    );
    let mut request = head.into_bytes();
    request.extend_from_slice(prefix);
    raw_exchange(addr, &request)
}

#[test]
fn streaming_lexer_top_level_only_rejects_pad_abuse_early() {
    let backend = Arc::new(MockBackend::new());
    let (handle, addr) = start(RpcConfig::loopback(0), &backend);

    // The nested params object contains a fake "method":"submitblock"; only the
    // depth-1 method (getblockchaininfo) counts, so the ordinary 64 KiB cap
    // applies and the connection is rejected 413 after only this short prefix.
    let prefix = br#"{"jsonrpc":"2.0","id":1,"params":[{"method":"submitblock"}],"method":"getblockchaininfo","padding":["#;
    let (status, _, _) = raw_large_request(addr, 2_200_000, prefix);
    assert_eq!(status, 413);

    // Same shape with the top-level method first: reject before reading the
    // declared 2 MiB padding.
    let prefix = br#"{"jsonrpc":"2.0","id":1,"method":"getblockchaininfo","params":["#;
    let (status, _, _) = raw_large_request(addr, 2_200_000, prefix);
    assert_eq!(status, 413);

    // Unknown depth-1 keys are rejected immediately as a bad request.
    let prefix = br#"{"jsonrpc":"2.0","id":1,"extra":"#;
    let (status, _, _) = raw_large_request(addr, 200_000, prefix);
    assert_eq!(status, 400);

    // Leading whitespace beyond 64 KiB before the root object is rejected.
    let spaces = vec![b' '; 65_600];
    let (status, _, _) = raw_large_request(addr, 65_700, &spaces);
    assert_eq!(status, 400);

    // The server remains healthy after all early lexer rejections.
    let mut client = RpcClient::new(addr);
    assert_eq!(call_ok(&mut client, "getblockchaininfo", json!([]))["blocks"], 0);
    handle.shutdown().expect("clean shutdown");
}

#[test]
fn streaming_lexer_accepts_params_before_method_and_leading_spaces() {
    let backend = Arc::new(MockBackend::new());
    let (handle, addr) = start(RpcConfig::loopback(0), &backend);

    // Valid large sendrawtransaction body where ~70 KiB of params precedes the
    // top-level method key. Before the method is seen the lexer buffers up to
    // 1 MiB; after confirming sendrawtransaction the 1 MiB cap applies.
    let mut body = br#"{"jsonrpc":"2.0","id":1,"params":["#.to_vec();
    body.extend(std::iter::repeat(b' ').take(70_000));
    body.extend_from_slice(br#""00"],"method":"sendrawtransaction"}"#);
    assert!(body.len() > 64 * 1024);
    let (status, _, payload) = post_raw(addr, &body, "");
    assert_eq!(status, 200);
    let response: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(response["result"]["status"], "accepted");
    assert_eq!(response["result"]["relay"], "stem");

    // Valid >64 KiB submitblock body with 10 KiB leading JSON whitespace.
    let mut body = vec![b' '; 10_000];
    body.extend_from_slice(
        format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"submitblock\",\"params\":[\"{}\"]}}",
            "00".repeat(70_000)
        )
        .as_bytes(),
    );
    assert!(body.len() > 64 * 1024);
    let (status, _, payload) = post_raw(addr, &body, "");
    assert_eq!(status, 200);
    let response: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(response["error"]["code"], ERR_REJECTED);

    handle.shutdown().expect("clean shutdown");
}

#[test]
fn r3_info1_whitespace_before_colons_over_64k_sendrawtransaction_succeeds() {
    let backend = Arc::new(MockBackend::new());
    let (handle, addr) = start(RpcConfig::loopback(0), &backend);
    // >64 KiB body so the streaming depth-aware lexer is active. Whitespace is
    // legal JSON in every position around ":" and between keys/tokens.
    let raw = vec![0x77u8; 45_000];
    let body = format!(
        "{{ \"jsonrpc\" : \"2.0\" , \"id\" : 1 , \"params\" : [ \"{}\" ] , \"method\" : \"sendrawtransaction\" }}",
        encode_hex(&raw)
    );
    assert!(body.len() > 64 * 1024);
    let (status, _, payload) = post_raw(addr, body.as_bytes(), "");
    assert_eq!(status, 200);
    let response: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(response["result"]["status"], "accepted");
    assert_eq!(response["result"]["relay"], "stem");
    assert_eq!(backend.send_raw_calls(), vec![raw]);
    handle.shutdown().expect("clean shutdown");
}

#[test]
fn large_body_budget_returns_503_when_exhausted_and_recovers() {
    use std::io::Write;
    let backend = Arc::new(MockBackend::new());
    let (handle, addr) = start(RpcConfig::loopback(0), &backend);
    let sixteen_mib = 16 * 1024 * 1024usize;
    let prefix = br#"{"jsonrpc":"2.0","id":1,"method":"submitblock","params":["00"]}"#;
    let head = format!(
        "POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {sixteen_mib}\r\nConnection: close\r\n\r\n"
    );

    let mut first = TcpStream::connect(addr).unwrap();
    let mut second = TcpStream::connect(addr).unwrap();
    first.write_all(head.as_bytes()).unwrap();
    first.write_all(prefix).unwrap();
    first.flush().unwrap();
    second.write_all(head.as_bytes()).unwrap();
    second.write_all(prefix).unwrap();
    second.flush().unwrap();
    // Let both connections acquire their 16 MiB RAII budget permits and block
    // reading their declared remaining bodies.
    std::thread::sleep(Duration::from_millis(500));
    // A third >64 KiB request exceeds the global 32 MiB budget -> 503.
    let (status, _, _) = raw_large_request(addr, sixteen_mib, prefix);
    assert_eq!(status, 503);

    // Closing the two stalled connections releases both permits; normal and
    // large requests work again.
    drop(first);
    drop(second);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut client = RpcClient::new(addr);
    loop {
        if client.call("getblockchaininfo", json!([])).is_ok() {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "budget permit was not released");
        std::thread::sleep(Duration::from_millis(50));
    }
    // A 100 KiB sendrawtransaction can acquire budget again after release.
    let raw = vec![0x11u8; 50_000];
    let result = call_ok(&mut client, "sendrawtransaction", json!([encode_hex(&raw)]));
    assert_eq!(result["status"], "accepted");
    handle.shutdown().expect("clean shutdown");
}

fn post_raw_with_host(
    addr: SocketAddr,
    body: &[u8],
    host: &str,
    extra_headers: &str,
) -> (u16, String, Vec<u8>) {
    let request = format!(
        "POST /rpc HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra_headers}\r\n",
        body.len()
    );
    let mut bytes = request.into_bytes();
    bytes.extend_from_slice(body);
    raw_exchange(addr, &bytes)
}

#[test]
fn host_origin_and_referer_are_strictly_allowlisted() {
    use gram_rpc::config::host_header_allowed;

    let backend = Arc::new(MockBackend::new());
    let (handle, addr) = start(RpcConfig::loopback(0), &backend);
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"getblockchaininfo","params":[]}"#;
    let port = addr.port();

    // Only loopback hostnames (with an absent or matching local port) pass.
    for bad_host in [
        "evil.example".to_string(),
        format!("evil.example:{port}"),
        format!("127.0.0.1:{}", port.wrapping_add(1).max(1)),
        format!("localhost.evil.example:{port}"),
        "localhost:99999".to_string(),
        "127.0.0.1:".to_string(),
    ] {
        let (status, _, _) = post_raw_with_host(addr, body, &bad_host, "");
        assert_eq!(status, 403, "Host should be rejected: {bad_host}");
    }
    for good_host in [
        "localhost".to_string(),
        format!("localhost:{port}"),
        format!("127.0.0.1:{port}"),
        "127.0.0.1".to_string(),
        "[::1]".to_string(),
        format!("[::1]:{port}"),
    ] {
        let (status, _, payload) = post_raw_with_host(addr, body, &good_host, "");
        assert_eq!(status, 200, "Host should be allowed: {good_host}");
        let response: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(response["result"]["pool"], "pool_v1");
    }

    // Any Origin is rejected, even a loopback-looking one.
    let origins = vec![
        "http://evil.example".to_string(),
        "null".to_string(),
        format!("http://localhost:{port}"),
    ];
    for origin in origins {
        let (status, _, _) = post_raw_with_host(
            addr,
            body,
            "localhost",
            &format!("Origin: {origin}\r\n"),
        );
        assert_eq!(status, 403, "Origin should be rejected: {origin}");
    }

    // Referer host must be in the same exact allowlist.
    for referer in [
        "http://evil.example/".to_string(),
        "http://localhost.evil.example/".to_string(),
        "http://user@localhost/".to_string(),
        "not-a-url".to_string(),
        format!("http://localhost:{}/", port.wrapping_add(1).max(1)),
    ] {
        let (status, _, _) = post_raw_with_host(
            addr,
            body,
            "localhost",
            &format!("Referer: {referer}\r\n"),
        );
        assert_eq!(status, 403, "Referer should be rejected: {referer}");
    }
    for referer in [
        "http://localhost/".to_string(),
        format!("http://localhost:{port}/rpc"),
        format!("https://127.0.0.1:{port}/"),
        format!("http://[::1]:{port}/"),
    ] {
        let (status, _, _) = post_raw_with_host(
            addr,
            body,
            "localhost",
            &format!("Referer: {referer}\r\n"),
        );
        assert_eq!(status, 200, "Referer should be allowed: {referer}");
    }

    // Explicit non-loopback bind: only the bind IP or allowed_hosts pass.
    let mut config = RpcConfig::loopback(0);
    config.bind_addr = "0.0.0.0:8545".parse().unwrap();
    config.allow_non_loopback = true;
    config.bearer_token = Some(Arc::new(BearerToken::generate().unwrap()));
    assert!(config.validate().is_ok());
    assert!(!host_header_allowed(&config, "localhost"));
    assert!(!host_header_allowed(&config, "127.0.0.1"));
    assert!(!host_header_allowed(&config, "[::1]"));
    assert!(host_header_allowed(&config, "0.0.0.0:8545"));
    config.allowed_hosts = vec!["node.example:8545".into()];
    assert!(config.validate().is_ok());
    assert!(host_header_allowed(&config, "node.example:8545"));
    assert!(!host_header_allowed(&config, "node.example"));
    assert!(!host_header_allowed(&config, "node.example:8546"));
    config.allowed_hosts = vec!["bad host".into()];
    assert!(config.validate().is_err());

    handle.shutdown().expect("clean shutdown");
}

#[test]
fn header_terminator_beyond_limit_is_rejected_431() {
    let backend = Arc::new(MockBackend::new());
    let (handle, addr) = start(RpcConfig::loopback(0), &backend);
    let request = format!(
        "POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nX-Pad: {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
        "a".repeat(17_000)
    );
    let (status, _, _) = raw_exchange(addr, request.as_bytes());
    assert_eq!(status, 431);
    // The server is still healthy after rejecting the over-limit header.
    let mut client = RpcClient::new(addr);
    assert_eq!(call_ok(&mut client, "getblockchaininfo", json!([]))["blocks"], 0);
    handle.shutdown().expect("clean shutdown");
}

#[test]
fn large_body_method_sniff_rejects_before_reading_rest_and_allows_submitblock() {
    let backend = Arc::new(MockBackend::new());
    let (handle, addr) = start(RpcConfig::loopback(0), &backend);

    // An unrecognized method above 64 KiB is rejected immediately after at
    // most 8 KiB are inspected; the rest of the declared body is never sent.
    let mut prefix = br#"{"jsonrpc":"2.0","id":1,"method":"getmempoolinfo","params":["#.to_vec();
    prefix.resize(8 * 1024, b' ');
    let mut request = format!(
        "POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 1000000\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    request.extend_from_slice(&prefix);
    let (status, _, _) = raw_exchange(addr, &request);
    assert_eq!(status, 413);

    // A recognized sendrawtransaction body above its hard 1 MiB limit is also
    // rejected from the first 8 KiB, without consuming the remaining body.
    let mut prefix = br#"{"jsonrpc":"2.0","id":1,"method":"sendrawtransaction","params":["#.to_vec();
    prefix.resize(8 * 1024, b' ');
    let mut request = format!(
        "POST /rpc HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2000000\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    request.extend_from_slice(&prefix);
    let (status, _, _) = raw_exchange(addr, &request);
    assert_eq!(status, 413);

    // A >64 KiB submitblock body is allowed through HTTP (up to 16 MiB) and
    // reaches the backend; this invalid block is rejected by consensus decode,
    // not by the HTTP body limit.
    let body = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"submitblock\",\"params\":[\"{}\"]}}",
        "00".repeat(40_000)
    );
    assert!(body.len() > 64 * 1024);
    let (status, _, payload) = post_raw(addr, body.as_bytes(), "");
    assert_eq!(status, 200);
    let response: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(response["error"]["code"], ERR_REJECTED);

    // A valid >64 KiB sendrawtransaction body still reaches the mock backend.
    let raw = vec![0x42u8; 40_000];
    let mut client = RpcClient::new(addr);
    let result = call_ok(&mut client, "sendrawtransaction", json!([encode_hex(&raw)]));
    assert_eq!(result["status"], "accepted");
    handle.shutdown().expect("clean shutdown");
}

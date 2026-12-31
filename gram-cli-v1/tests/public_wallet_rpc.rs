//! Phase V1-7a public wallet RPC gateway integration tests.
//!
//! Covers the read-only gateway against a real SkipPow `NodeV1` (including a
//! compiled-CLI `wallet init` + `wallet sync --rpc <gateway>` run), a counting
//! spy backend for the allowlist, HTTP/scan-count limits, token buckets,
//! optional public bearer authentication, `X-Forwarded-For` handling, backend
//! transport failures, and the opt-in node CLI flags.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gram_cli_v1::public_rpc::{
    PublicWalletRpcConfig, PublicWalletRpcHandle, PublicWalletRpcToken, PUBLIC_BACKEND_RESPONSE_BYTES,
    PUBLIC_MAX_BODY_BYTES, PUBLIC_MAX_HEADER_BYTES, PUBLIC_MAX_SENDRAWTRANSACTION_BODY_BYTES,
};
use gram_node_v1::{NodeV1, NodeV1Config};
use gram_pow::{subsidy_atoms, tx_merkle_root, CoinbaseOutputV1, CoinbaseV1, Header, MAX_TARGET};
use gram_rpc::client::{ClientError, RpcClient};
use gram_rpc::config::{BearerToken, RpcConfig};
use gram_rpc::mock::MockBackend;
use gram_rpc::{
    AnchorRootsData, BlockData, BlockSelector, BlockchainInfo, BlockTemplateData,
    CommitmentPathData, MempoolStats, PeerView, RpcBackend, RpcError, RpcServer, SendRawTxResult,
    StrippedRangeData, SubmitBlockResult,
};
use gram_storage::{BlockTemplate, PruneMode, Storage, ValidationMode};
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
            "gram-v17a-{label}-{}-{nanos}-{id}",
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

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_gram-cli-v1")
}

fn output_text(output: &Output) -> String {
    format!(
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

// ---------------------------------------------------------------------------
// Real NodeV1 with a two-block SkipPow chain (genesis + block 1)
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
        .expect("initialize SkipPow genesis");
    storage
}

fn connect_block1(storage: &mut Storage) {
    let coinbase = CoinbaseV1 {
        version: 1,
        height: 1,
        subsidy: subsidy_atoms(1),
        fees_total: 0,
        outputs: vec![CoinbaseOutputV1 {
            value: 1,
            pk: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
            rho: [1, 101, 3, 4],
            rcm: [201, 301, 7, 8],
        }],
    };
    let body = storage
        .seal_next_block(BlockTemplate {
            timestamp: 1_800_000_120,
            nonce: 0,
            coinbase,
            transactions: Vec::new(),
        })
        .expect("seal block 1");
    storage.connect_block(&body).expect("connect block 1");
}

struct RealNode {
    node: NodeV1,
    admin_token: Arc<BearerToken>,
    rpc_addr: SocketAddr,
}

impl RealNode {
    fn start(dir: &Path, g: [u8; 64]) -> Self {
        let db_path = dir.join("node.redb");
        let mut storage = open_skip_pow(&db_path, g);
        connect_block1(&mut storage);
        let admin_token = Arc::new(BearerToken::generate().expect("generate admin token"));
        let mut config = NodeV1Config::new("gram-v1-public-rpc-test", g, &db_path);
        config.rpc = RpcConfig::loopback(0);
        config.rpc.bearer_token = Some(admin_token.clone());
        config.allow_test_storage = true;
        // p2p and stratum stay None (defaults).
        let mut node = NodeV1::from_storage(
            config,
            storage,
            Arc::new(gram_rpc::ManualClock::new(1_900_000_000)),
        )
        .expect("build real NodeV1");
        node.start().expect("start real NodeV1 RPC");
        let rpc_addr = node.local_rpc_addr().expect("node RPC listener");
        Self {
            node,
            admin_token,
            rpc_addr,
        }
    }
}

// ---------------------------------------------------------------------------
// Counting spy backend in front of gram-rpc's MockBackend
// ---------------------------------------------------------------------------

struct CountingBackend {
    inner: Arc<MockBackend>,
    calls: Arc<AtomicUsize>,
}

impl CountingBackend {
    fn hit(&self) {
        self.calls.fetch_add(1, Ordering::SeqCst);
    }
}

impl RpcBackend for CountingBackend {
    fn get_blockchain_info(&self) -> Result<BlockchainInfo, RpcError> {
        self.hit();
        self.inner.get_blockchain_info()
    }

    fn get_peer_info(&self) -> Result<Vec<PeerView>, RpcError> {
        self.hit();
        self.inner.get_peer_info()
    }

    fn get_mempool_info(&self) -> Result<MempoolStats, RpcError> {
        self.hit();
        self.inner.get_mempool_info()
    }

    fn get_header(&self, selector: BlockSelector) -> Result<Header, RpcError> {
        self.hit();
        self.inner.get_header(selector)
    }

    fn get_block_data(&self, selector: BlockSelector) -> Result<BlockData, RpcError> {
        self.hit();
        self.inner.get_block_data(selector)
    }

    fn get_block_raw(&self, selector: BlockSelector) -> Result<Vec<u8>, RpcError> {
        self.hit();
        self.inner.get_block_raw(selector)
    }

    fn send_raw_transaction(&self, raw: &[u8]) -> Result<SendRawTxResult, RpcError> {
        self.hit();
        self.inner.send_raw_transaction(raw)
    }

    fn get_stripped_block(&self, selector: BlockSelector) -> Result<BlockData, RpcError> {
        self.hit();
        self.inner.get_stripped_block(selector)
    }

    fn get_stripped_block_range(
        &self,
        start_height: u64,
        count: u32,
    ) -> Result<StrippedRangeData, RpcError> {
        self.hit();
        self.inner.get_stripped_block_range(start_height, count)
    }

    fn get_commitment_path(&self, index: u64) -> Result<CommitmentPathData, RpcError> {
        self.hit();
        self.inner.get_commitment_path(index)
    }

    fn get_anchor_roots(
        &self,
        from_height: Option<u64>,
        count: Option<u32>,
    ) -> Result<AnchorRootsData, RpcError> {
        self.hit();
        self.inner.get_anchor_roots(from_height, count)
    }

    fn get_block_template(
        &self,
        payouts: &[CoinbaseOutputV1],
    ) -> Result<BlockTemplateData, RpcError> {
        self.hit();
        self.inner.get_block_template(payouts)
    }

    fn submit_block(&self, raw: &[u8]) -> Result<SubmitBlockResult, RpcError> {
        self.hit();
        self.inner.submit_block(raw)
    }
}

struct SpyBackend {
    addr: SocketAddr,
    calls: Arc<AtomicUsize>,
    _server: gram_rpc::http::RpcServerHandle,
}

impl SpyBackend {
    fn start(admin_token: Arc<BearerToken>) -> Self {
        let calls = Arc::new(AtomicUsize::new(0));
        let backend: Arc<dyn RpcBackend> = Arc::new(CountingBackend {
            inner: Arc::new(MockBackend::new()),
            calls: calls.clone(),
        });
        let mut config = RpcConfig::loopback(0);
        config.bearer_token = Some(admin_token);
        let server = RpcServer::bind(config, backend).expect("bind spy RPC");
        let handle = server.run().expect("run spy RPC");
        let addr = handle.local_addr();
        Self {
            addr,
            calls,
            _server: handle,
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

// ---------------------------------------------------------------------------
// Raw HTTP client helpers
// ---------------------------------------------------------------------------

struct RawResponse {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl RawResponse {
    fn parse(raw: Vec<u8>) -> Self {
        let header_end = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap_or_else(|| {
                panic!(
                    "response has no header terminator: {:?}",
                    String::from_utf8_lossy(&raw)
                )
            });
        let head = String::from_utf8(raw[..header_end].to_vec()).expect("response head is UTF-8");
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|text| text.parse::<u16>().ok())
            .expect("response status");
        Self {
            status,
            head,
            body: raw[header_end + 4..].to_vec(),
        }
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|error| {
            panic!(
                "response body is not JSON ({error}): {}",
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|line| {
            let (header_name, value) = line.split_once(':')?;
            if header_name.trim().eq_ignore_ascii_case(name) {
                Some(value.trim().to_string())
            } else {
                None
            }
        })
    }
}

fn send_raw(addr: SocketAddr, request: &[u8]) -> RawResponse {
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect to gateway");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(20)))
        .expect("set write timeout");
    // The gateway may reject an oversized request from its headers alone and
    // close while the client is still writing; keep reading for the response.
    let _ = stream.write_all(request);
    let _ = stream.flush();
    let mut response = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => response.extend_from_slice(&chunk[..read]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => panic!("read HTTP response: {error}"),
        }
    }
    RawResponse::parse(response)
}

fn build_post(
    addr: SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    declared_length: Option<u64>,
) -> Vec<u8> {
    let length = declared_length.unwrap_or(body.len() as u64);
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {length}\r\nConnection: close\r\n"
    )
    .into_bytes();
    for (name, value) in headers {
        request.extend_from_slice(name.as_bytes());
        request.extend_from_slice(b": ");
        request.extend_from_slice(value.as_bytes());
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    request.extend_from_slice(body);
    request
}

fn rpc_body(id: Value, method: &str, params: Option<Value>) -> Vec<u8> {
    let mut object = serde_json::Map::new();
    object.insert("jsonrpc".into(), json!("2.0"));
    object.insert("id".into(), id);
    object.insert("method".into(), json!(method));
    if let Some(params) = params {
        object.insert("params".into(), params);
    }
    serde_json::to_vec(&Value::Object(object)).expect("serialize JSON-RPC request")
}

fn post_body(addr: SocketAddr, body: &[u8]) -> RawResponse {
    send_raw(addr, &build_post(addr, "/rpc", &[], body, None))
}

fn post_rpc(
    addr: SocketAddr,
    headers: &[(&str, &str)],
    id: Value,
    method: &str,
    params: Option<Value>,
) -> RawResponse {
    let body = rpc_body(id, method, params);
    send_raw(addr, &build_post(addr, "/rpc", headers, &body, None))
}

fn assert_rpc_error(response: &RawResponse, status: u16, code: i64) -> Value {
    assert_eq!(
        response.status,
        status,
        "unexpected HTTP status; response head: {} body: {}",
        response.head,
        String::from_utf8_lossy(&response.body)
    );
    let body = response.json();
    assert_eq!(body["jsonrpc"], "2.0", "body: {body}");
    assert_eq!(
        body["error"]["code"].as_i64(),
        Some(code),
        "unexpected JSON-RPC error: {body}"
    );
    body
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn public_wallet_rpc_gateway_serves_allowlisted_reads_and_cli_wallet_sync() {
    let temp = TempDir::new("reads");
    let g = [0x61u8; 64];
    let real = RealNode::start(temp.path(), g);
    let admin = real.admin_token.clone();
    let node_addr = real.rpc_addr;
    let mut gateway = PublicWalletRpcHandle::start(PublicWalletRpcConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        node_addr,
        admin,
    ))
    .expect("start public gateway");
    let gateway_addr = gateway.local_addr();

    // The operator RPC really requires the internal bearer token, so a direct
    // tokenless call fails.
    let mut direct = RpcClient::new(node_addr);
    match direct
        .call("getblockchaininfo", json!([]))
        .expect_err("direct admin RPC must require the internal token")
    {
        ClientError::Rpc(error) => assert_eq!(error.code, -32001, "direct error: {error}"),
        other => panic!("unexpected direct RPC error: {other}"),
    }

    // A client that knows no admin token reads the allowlisted wallet surface
    // through the gateway.
    let mut public = RpcClient::new(gateway_addr);
    let info = public
        .call("getblockchaininfo", json!([]))
        .expect("getblockchaininfo via gateway");
    assert_eq!(info["chain"], "gram-v1-public-rpc-test", "info: {info}");
    assert_eq!(info["blocks"], 1, "info: {info}");
    assert_eq!(
        info["best_block_hash"].as_str().map(str::len),
        Some(128),
        "info: {info}"
    );

    let mempool = public
        .call("getmempoolinfo", json!([]))
        .expect("getmempoolinfo via gateway");
    assert_eq!(mempool["loaded"], true, "mempool: {mempool}");
    assert_eq!(mempool["size"], 0, "mempool: {mempool}");

    let header = public
        .call("getblockheader", json!([1]))
        .expect("getblockheader via gateway");
    assert_eq!(header["height"], 1, "header: {header}");

    let full = public
        .call("getblock", json!([1]))
        .expect("getblock via gateway");
    assert_eq!(full["height"], 1, "block: {full}");

    let stripped = public
        .call("getstrippedblock", json!([1]))
        .expect("getstrippedblock via gateway");
    assert_eq!(stripped["height"], 1, "stripped: {stripped}");

    let range = public
        .call("getstrippedblockrange", json!([0, 2]))
        .expect("getstrippedblockrange via gateway");
    let blocks = range["blocks"].as_array().expect("range blocks array");
    assert_eq!(blocks.len(), 2, "range: {range}");
    assert_eq!(blocks[0]["height"], 0, "range: {range}");
    assert_eq!(blocks[1]["height"], 1, "range: {range}");
    assert_eq!(range["count"], 2, "range: {range}");

    // A one-block chain has not matured its coinbase outputs into commitment
    // leaves yet, so getcommitmentpath(0) is a backend JSON-RPC error (-8).
    // The gateway forwards it and maps it to an error envelope (successful
    // commitment-path reads are exercised against the seeded spy backend in
    // the allowlist test below).
    match public.call("getcommitmentpath", json!([0])) {
        Ok(path) => assert_eq!(path["index"], 0, "commitment path: {path}"),
        Err(ClientError::Rpc(error)) => {
            assert_eq!(error.code, -8, "commitment path error: {error}");
        }
        Err(other) => panic!("unexpected getcommitmentpath error: {other}"),
    }

    let roots = public
        .call("getanchorroots", json!([0, 10]))
        .expect("getanchorroots via gateway");
    assert!(roots["roots"].is_array(), "roots: {roots}");

    // A malformed transaction is still forwarded: the node's JSON-RPC error is
    // returned as an error envelope with the caller's id preserved.
    let bad_send = post_rpc(
        gateway_addr,
        &[],
        json!("send-error"),
        "sendrawtransaction",
        Some(json!(["00"])),
    );
    assert_eq!(
        bad_send.status,
        200,
        "backend JSON-RPC errors use HTTP 200: {}",
        String::from_utf8_lossy(&bad_send.body)
    );
    let bad_send_value = bad_send.json();
    let backend_code = bad_send_value["error"]["code"]
        .as_i64()
        .unwrap_or_else(|| panic!("backend sendrawtransaction error expected: {bad_send_value}"));
    assert_ne!(
        backend_code, -32601,
        "sendrawtransaction is allowlisted: {bad_send_value}"
    );
    assert_eq!(bad_send_value["id"], "send-error");
    assert_eq!(bad_send.header("connection").as_deref(), Some("close"));

    // The actual compiled CLI wallet client syncs over the public gateway
    // without any admin token.
    let wallet = temp.path().join("wallet.redb");
    let password = temp.path().join("password.txt");
    std::fs::write(&password, "public-gateway-wallet-password\n").expect("write password file");
    let init = Command::new(binary())
        .args([
            "wallet",
            "init",
            "--wallet",
            wallet.to_str().unwrap(),
            "--password-file",
            password.to_str().unwrap(),
            "--chain-id",
            &hex::encode(g),
            "--address-network",
            "regtest",
        ])
        .output()
        .expect("run wallet init");
    assert!(
        init.status.success(),
        "wallet init failed: stderr={}",
        String::from_utf8_lossy(&init.stderr)
    );

    let sync = Command::new(binary())
        .args([
            "wallet",
            "sync",
            "--wallet",
            wallet.to_str().unwrap(),
            "--password-file",
            password.to_str().unwrap(),
            "--rpc",
            &gateway_addr.to_string(),
        ])
        .output()
        .expect("run wallet sync");
    let sync_text = output_text(&sync);
    assert!(
        sync.status.success(),
        "wallet sync through public gateway failed: {sync_text}"
    );
    let stdout = String::from_utf8_lossy(&sync.stdout);
    assert!(
        stdout.contains("scanned_blocks: 2"),
        "wallet sync must scan genesis + block 1 via getstrippedblockrange: {sync_text}"
    );
    assert!(
        stdout.contains("tip: Some(1)"),
        "wallet tip must reach block 1: {sync_text}"
    );

    gateway.shutdown();
    real.node.shutdown().expect("shutdown real node");
}

#[test]
fn public_wallet_rpc_gateway_denies_non_allowlisted_methods_before_backend() {
    let admin = Arc::new(BearerToken::generate().expect("admin token"));
    let spy = SpyBackend::start(admin.clone());
    // The spy backend itself requires the admin token.
    let mut direct = RpcClient::new(spy.addr);
    match direct
        .call("getblockchaininfo", json!([]))
        .expect_err("spy backend must require the admin token")
    {
        ClientError::Rpc(error) => assert_eq!(error.code, -32001),
        other => panic!("unexpected spy error: {other}"),
    }
    let mut gateway = PublicWalletRpcHandle::start(PublicWalletRpcConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        spy.addr,
        admin,
    ))
    .expect("start gateway");
    let addr = gateway.local_addr();

    for method in [
        "getpeerinfo",
        "getblocktemplate",
        "submitblock",
        "getblockchaininfo_extra",
        "GETBLOCKCHAININFO",
        "unknown",
    ] {
        let response = post_rpc(addr, &[], json!("deny-1"), method, Some(json!([])));
        let body = assert_rpc_error(&response, 403, -32601);
        assert_eq!(body["id"], "deny-1", "method {method}: {body}");
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("method not found"),
            "method {method}: {body}"
        );
    }
    assert_eq!(
        spy.calls(),
        0,
        "non-allowlisted methods must never reach the backend"
    );

    // An allowlisted call with the internal admin token used by the gateway
    // succeeds; the spy's token-protected RpcServer is the proof.
    let ok = post_rpc(
        addr,
        &[],
        json!("ok-1"),
        "getblockchaininfo",
        Some(json!([])),
    );
    assert_eq!(ok.status, 200, "body: {}", String::from_utf8_lossy(&ok.body));
    let body = ok.json();
    assert_eq!(body["id"], "ok-1");
    assert_eq!(body["result"]["chain"], "gram-mock-regtest");
    assert_eq!(spy.calls(), 1);

    // Object-form params reach the backend and the client id is preserved.
    let object_call = post_rpc(
        addr,
        &[],
        json!(4242),
        "getstrippedblockrange",
        Some(json!({"start_height": 0, "count": 1})),
    );
    assert_eq!(object_call.status, 200);
    let body = object_call.json();
    assert_eq!(body["id"], 4242);
    assert_eq!(body["result"]["count"], 1, "range: {body}");
    assert_eq!(spy.calls(), 2);

    // Omitted params are forwarded as an empty parameter array.
    let omitted_params = send_raw(addr, &build_post(addr, "/rpc", &[], &rpc_body(json!(7), "getblockchaininfo", None), None));
    assert_eq!(omitted_params.status, 200);
    assert_eq!(omitted_params.json()["id"], 7);
    assert_eq!(spy.calls(), 3);

    // Backend JSON-RPC errors (not transport failures) are HTTP 200 with the
    // same error code/message/data and the caller's id.
    let backend_error = post_rpc(
        addr,
        &[],
        json!("deep-index"),
        "getcommitmentpath",
        Some(json!([999_999])),
    );
    let body = assert_rpc_error(&backend_error, 200, -8);
    assert_eq!(body["id"], "deep-index");
    assert!(body["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("out of range"));
    assert_eq!(spy.calls(), 4);

    let allowed_commitment = post_rpc(
        addr,
        &[],
        json!("index-0"),
        "getcommitmentpath",
        Some(json!([0])),
    );
    assert_eq!(allowed_commitment.status, 200);
    assert_eq!(allowed_commitment.json()["result"]["index"], 0);
    assert_eq!(spy.calls(), 5);

    gateway.shutdown();
    drop(spy);
}

#[test]
fn public_wallet_rpc_gateway_enforces_http_body_batch_header_and_scan_limits() {
    let admin = Arc::new(BearerToken::generate().expect("admin token"));
    let spy = SpyBackend::start(admin.clone());
    let mut gateway = PublicWalletRpcHandle::start(PublicWalletRpcConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        spy.addr,
        admin,
    ))
    .expect("start gateway");
    let addr = gateway.local_addr();

    // Body cap: a declared length above 512 KiB, but at/below the
    // sendrawtransaction hard ceiling, is rejected promptly as undetermined
    // when no method prefix arrives (no body bytes need to be sent).
    let oversized_head = format!(
        "POST /rpc HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        PUBLIC_MAX_BODY_BYTES + 1
    );
    let response = send_raw(addr, oversized_head.as_bytes());
    let body = assert_rpc_error(&response, 413, -32013);
    assert_eq!(body["id"], Value::Null);

    // JSON-RPC batch arrays are rejected (HTTP 400, -32600), never executed.
    let batch = json!([{"jsonrpc": "2.0", "id": 1, "method": "getblockchaininfo", "params": []}]);
    let response = post_body(addr, &serde_json::to_vec(&batch).unwrap());
    let body = assert_rpc_error(&response, 400, -32600);
    assert_eq!(body["id"], Value::Null);
    let empty_batch = post_body(addr, b"[]");
    assert_rpc_error(&empty_batch, 400, -32600);

    // Malformed JSON is a parse error and not forwarded.
    let invalid = post_body(addr, b"not-json");
    assert_rpc_error(&invalid, 400, -32700);

    // Scan counts above 500 are rejected in both array and object forms for
    // both range methods, before any backend call.
    let rejected_scan_cases = [
        ("getstrippedblockrange", json!([0, 501])),
        ("getstrippedblockrange", json!({"start_height": 0, "count": 501})),
        ("getstrippedblockrange", json!([0, "501"])),
        ("getanchorroots", json!([0, 501])),
        ("getanchorroots", json!({"from_height": 0, "count": 501})),
    ];
    for (method, params) in rejected_scan_cases {
        let response = post_rpc(addr, &[], json!("scan-501"), method, Some(params));
        let body = assert_rpc_error(&response, 400, -32602);
        assert_eq!(body["id"], "scan-501", "method {method}: {body}");
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("500"),
            "method {method}: {body}"
        );
    }
    assert_eq!(spy.calls(), 0, "rejected requests reached the backend");

    // Counts at the gateway's ceiling are forwarded. (The backend keeps its
    // own tighter per-method limits; getanchorroots accepts 500.)
    let roots = post_rpc(
        addr,
        &[],
        json!("roots-500"),
        "getanchorroots",
        Some(json!([0, 500])),
    );
    assert_eq!(roots.status, 200, "body: {}", String::from_utf8_lossy(&roots.body));
    assert!(roots.json()["result"]["roots"].is_array());
    let range = post_rpc(
        addr,
        &[],
        json!("range-64"),
        "getstrippedblockrange",
        Some(json!([0, 64])),
    );
    assert_eq!(range.status, 200, "body: {}", String::from_utf8_lossy(&range.body));
    let object = post_rpc(
        addr,
        &[],
        json!("range-object"),
        "getstrippedblockrange",
        Some(json!({"start_height": 0, "count": 1})),
    );
    assert_eq!(object.status, 200);
    let no_count = post_rpc(
        addr,
        &[],
        json!("range-default"),
        "getstrippedblockrange",
        Some(json!([0])),
    );
    assert_eq!(no_count.status, 200);
    // getanchorroots with no count is accepted and bounded to 500 by the
    // gateway (the backend's default would be the 2,000-root anchor window).
    let no_count_roots = send_raw(
        addr,
        &build_post(addr, "/rpc", &[], &rpc_body(json!("roots-default"), "getanchorroots", None), None),
    );
    assert_eq!(
        no_count_roots.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&no_count_roots.body)
    );
    let null_count_roots = post_rpc(
        addr,
        &[],
        json!("roots-null"),
        "getanchorroots",
        Some(json!([null, null])),
    );
    assert_eq!(null_count_roots.status, 200);
    assert_eq!(spy.calls(), 6);

    // HTTP framing: POST only, / or /rpc only, bounded headers, close.
    let get = send_raw(
        addr,
        format!("GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    assert_rpc_error(&get, 405, -32600);
    assert!(
        get.header("allow").as_deref().unwrap_or("").contains("POST"),
        "405 must advertise Allow: POST: {}",
        get.head
    );
    let wrong_path = send_raw(
        addr,
        &build_post(addr, "/admin", &[], b"{}", None),
    );
    assert_rpc_error(&wrong_path, 404, -32600);
    let query_path = send_raw(
        addr,
        &build_post(addr, "/rpc?x=1", &[], b"{}", None),
    );
    assert_rpc_error(&query_path, 404, -32600);

    let missing_length = send_raw(
        addr,
        format!("POST /rpc HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\r\n")
            .as_bytes(),
    );
    assert_rpc_error(&missing_length, 411, -32600);

    let huge_header = format!(
        "POST /rpc HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: 0\r\nX-Pad: {}\r\n\r\n",
        "a".repeat(PUBLIC_MAX_HEADER_BYTES + 1024)
    );
    let header_limited = send_raw(addr, huge_header.as_bytes());
    assert_rpc_error(&header_limited, 431, -32013);

    // GET/path/header framing failures do not reach the backend either.
    assert_eq!(spy.calls(), 6);

    gateway.shutdown();
    drop(spy);
}

#[test]
fn public_wallet_rpc_gateway_allows_only_large_sendrawtransaction_bodies() {
    let admin = Arc::new(BearerToken::generate().expect("admin token"));
    let spy = SpyBackend::start(admin.clone());
    let mut gateway = PublicWalletRpcHandle::start(PublicWalletRpcConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        spy.addr,
        admin,
    ))
    .expect("start gateway");
    let addr = gateway.local_addr();

    // A regular method with an actual body above 512 KiB is rejected from the
    // bounded prefix; the backend must never see it.
    let large_read = rpc_body(
        json!("large-read"),
        "getblockchaininfo",
        Some(json!(["p".repeat(PUBLIC_MAX_BODY_BYTES + 64 * 1024)])),
    );
    assert!(large_read.len() > PUBLIC_MAX_BODY_BYTES);
    let response = send_raw(addr, &build_post(addr, "/rpc", &[], &large_read, None));
    let body = assert_rpc_error(&response, 413, -32013);
    assert_eq!(body["id"], Value::Null);
    assert_eq!(spy.calls(), 0, "oversized read reached the backend");

    // sendrawtransaction above 512 KiB is forwarded up to the bounded hard
    // ceiling. A real Plonky3 proof needs ~650 KiB of JSON, so this must work.
    let large_send = rpc_body(
        json!("large-send"),
        "sendrawtransaction",
        Some(json!(["aa".repeat(300_000)])),
    );
    assert!(large_send.len() > PUBLIC_MAX_BODY_BYTES);
    assert!(large_send.len() <= PUBLIC_MAX_SENDRAWTRANSACTION_BODY_BYTES);
    let response = send_raw(addr, &build_post(addr, "/rpc", &[], &large_send, None));
    assert_eq!(
        response.status,
        200,
        "large send rejected: {}",
        String::from_utf8_lossy(&response.body)
    );
    let body = response.json();
    assert_eq!(body["id"], "large-send");
    assert!(
        body["result"]["txid"].as_str().is_some(),
        "large send result: {body}"
    );
    assert_eq!(spy.calls(), 1);

    // The method must be identifiable within the bounded prefix. A method
    // that only appears after >512 KiB of parameters is undetermined and
    // rejected without reading the rest of the body.
    let late_method = format!(
        r#"{{"jsonrpc":"2.0","id":"late-method","params":["{}"],"method":"sendrawtransaction"}}"#,
        "aa".repeat(300_000)
    );
    assert!(late_method.len() > PUBLIC_MAX_BODY_BYTES);
    let response = send_raw(
        addr,
        &build_post(addr, "/rpc", &[], late_method.as_bytes(), None),
    );
    assert_rpc_error(&response, 413, -32013);
    assert_eq!(spy.calls(), 1, "late-method request reached the backend");

    // Duplicate keys: the prefix says sendrawtransaction but the fully parsed
    // (last-wins) method is getpeerinfo. The post-parse defense rejects it.
    let duplicate_method = format!(
        r#"{{"jsonrpc":"2.0","id":"duplicate-method","method":"sendrawtransaction","params":["{}"],"method":"getpeerinfo"}}"#,
        "aa".repeat(300_000)
    );
    assert!(duplicate_method.len() > PUBLIC_MAX_BODY_BYTES);
    let response = send_raw(
        addr,
        &build_post(addr, "/rpc", &[], duplicate_method.as_bytes(), None),
    );
    let body = assert_rpc_error(&response, 413, -32013);
    assert_eq!(body["id"], "duplicate-method");
    assert_eq!(
        spy.calls(),
        1,
        "duplicate-method request reached the backend"
    );

    // Header-only oversized requests: one just above the regular cap must be
    // rejected promptly by the sniff grace (not wait for the 10 s total
    // deadline); one above the hard ceiling is rejected from headers alone.
    let started = Instant::now();
    let header_only = format!(
        "POST /rpc HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        PUBLIC_MAX_BODY_BYTES + 1
    );
    let response = send_raw(addr, header_only.as_bytes());
    assert_rpc_error(&response, 413, -32013);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "header-only oversized request waited too long: {:?}",
        started.elapsed()
    );

    let over_hard_ceiling = format!(
        "POST /rpc HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        PUBLIC_MAX_SENDRAWTRANSACTION_BODY_BYTES + 1
    );
    let response = send_raw(addr, over_hard_ceiling.as_bytes());
    let body = assert_rpc_error(&response, 413, -32013);
    assert_eq!(body["id"], Value::Null);
    assert_eq!(spy.calls(), 1);

    gateway.shutdown();
    drop(spy);
}

#[test]
fn public_wallet_rpc_gateway_enforces_separate_read_and_send_rate_buckets() {
    let admin = Arc::new(BearerToken::generate().expect("admin token"));
    let spy = SpyBackend::start(admin.clone());
    let mut gateway = PublicWalletRpcHandle::start(PublicWalletRpcConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        spy.addr,
        admin,
    ))
    .expect("start gateway");
    let addr = gateway.local_addr();

    // Send bucket: burst 5, refill 1/sec. The first five sends pass; a 429 is
    // observed shortly after even though the read bucket has barely been used.
    let send_body = rpc_body(json!(1), "sendrawtransaction", Some(json!(["00"])));
    let mut send_successes = 0usize;
    for _ in 0..5 {
        let response = send_raw(addr, &build_post(addr, "/rpc", &[], &send_body, None));
        assert_eq!(
            response.status,
            200,
            "send burst member failed: {}",
            String::from_utf8_lossy(&response.body)
        );
        send_successes += 1;
    }
    let mut saw_send_429 = false;
    for _ in 0..10 {
        let response = send_raw(addr, &build_post(addr, "/rpc", &[], &send_body, None));
        if response.status == 429 {
            let body = assert_rpc_error(&response, 429, -32029);
            assert_eq!(body["id"], 1);
            assert!(response.header("retry-after").is_some());
            saw_send_429 = true;
            break;
        }
        assert_eq!(response.status, 200);
        send_successes += 1;
    }
    assert!(saw_send_429, "sendrawtransaction burst was never rate-limited");

    // Separate buckets: the read bucket is still usable after the send burst
    // (and its exhaustion) even though both come from the same IP.
    let read_after_send = post_rpc(
        addr,
        &[],
        json!("read-after-send"),
        "getblockchaininfo",
        Some(json!([])),
    );
    assert_eq!(
        read_after_send.status,
        200,
        "read bucket must be independent of the send bucket: {}",
        String::from_utf8_lossy(&read_after_send.body)
    );
    let read_after_send_backend = 1usize;

    // Read bucket: burst 60 / refill 20/sec. Keep reading until the 61st+
    // request is limited (loop generously to absorb refill timing).
    let mut read_successes = 0usize;
    let mut saw_read_429 = false;
    for _ in 0..240 {
        let response = post_rpc(
            addr,
            &[],
            json!("read-burst"),
            "getblockchaininfo",
            Some(json!([])),
        );
        if response.status == 200 {
            read_successes += 1;
        } else if response.status == 429 {
            let body = assert_rpc_error(&response, 429, -32029);
            assert_eq!(body["id"], "read-burst");
            saw_read_429 = true;
            break;
        } else {
            panic!(
                "unexpected status {}: {}",
                response.status,
                String::from_utf8_lossy(&response.body)
            );
        }
    }
    assert!(saw_read_429, "read burst was never rate-limited");
    assert!(
        read_successes >= 59,
        "read burst allowed only {read_successes} requests (expected at least 59 after the initial one)"
    );
    let expected_backend_calls = send_successes + read_after_send_backend + read_successes;
    assert!(
        spy.calls() == expected_backend_calls,
        "only backend-reaching 200 responses may call the backend: spy.calls()={}, send_successes={send_successes}, read_after_send={read_after_send_backend}, read_successes={read_successes}",
        spy.calls()
    );

    gateway.shutdown();
    drop(spy);
}

#[test]
fn public_wallet_rpc_gateway_optional_public_token_requires_exact_bearer_and_forwards_admin_token() {
    let admin = Arc::new(BearerToken::generate().expect("admin token"));
    let spy = SpyBackend::start(admin.clone());
    let public_secret = "public-rpc-test-token-0123456789abcdef0123456789abcdef";
    let public_token =
        PublicWalletRpcToken::from_bytes(public_secret.as_bytes()).expect("valid public token");
    let config = PublicWalletRpcConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        spy.addr,
        admin,
    )
    .with_public_token(Some(Arc::new(public_token)));
    let mut gateway = PublicWalletRpcHandle::start(config).expect("start gateway");
    let addr = gateway.local_addr();

    // Missing bearer token -> 401.
    let missing = post_rpc(
        addr,
        &[],
        json!("auth-1"),
        "getblockchaininfo",
        Some(json!([])),
    );
    let body = assert_rpc_error(&missing, 401, -32001);
    assert_eq!(body["id"], "auth-1");
    assert_eq!(
        missing.header("www-authenticate").as_deref(),
        Some("Bearer")
    );
    assert_eq!(spy.calls(), 0);

    // Wrong token and wrong scheme -> 401, never forwarded.
    let wrong = format!("Bearer {public_secret}-wrong");
    let wrong_response = post_rpc(
        addr,
        &[("Authorization", wrong.as_str())],
        json!("auth-2"),
        "getblockchaininfo",
        Some(json!([])),
    );
    assert_rpc_error(&wrong_response, 401, -32001);
    assert_eq!(spy.calls(), 0);
    let basic = format!("Basic {public_secret}");
    let basic_response = post_rpc(
        addr,
        &[("Authorization", basic.as_str())],
        json!("auth-3"),
        "getblockchaininfo",
        Some(json!([])),
    );
    assert_rpc_error(&basic_response, 401, -32001);

    // The allowlist is independent of authentication: an admin method still
    // gets 403 -32601 and never reaches the backend.
    let forbidden = post_rpc(
        addr,
        &[("Authorization", &format!("Bearer {public_secret}"))],
        json!("auth-4"),
        "getpeerinfo",
        Some(json!([])),
    );
    assert_rpc_error(&forbidden, 403, -32601);
    assert_eq!(spy.calls(), 0);

    // Valid public token -> the backend is called. The spy RPC server also
    // requires the internal admin token, so success proves the gateway
    // forwarded using the admin token without exposing it to the caller.
    let auth = format!("Bearer {public_secret}");
    let valid = post_rpc(
        addr,
        &[("Authorization", auth.as_str())],
        json!("auth-ok"),
        "getblockchaininfo",
        Some(json!([])),
    );
    assert_eq!(
        valid.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&valid.body)
    );
    let body = valid.json();
    assert_eq!(body["id"], "auth-ok");
    assert_eq!(body["result"]["chain"], "gram-mock-regtest");
    assert_eq!(spy.calls(), 1);
    let response_text = String::from_utf8_lossy(&valid.body);
    assert!(!response_text.contains(public_secret), "public token echoed");
    assert!(!response_text.contains("REDACTED"), "debug text leaked");

    // The public token is not the admin token: it cannot call the node RPC
    // directly as admin either (sanity: different credential).
    let mut direct = RpcClient::new(spy.addr).with_token(Arc::new(
        BearerToken::from_bytes(public_secret.as_bytes()).expect("valid bearer length"),
    ));
    match direct
        .call("getblockchaininfo", json!([]))
        .expect_err("public token must not authenticate the admin RPC")
    {
        ClientError::Rpc(error) => assert_eq!(error.code, -32001),
        other => panic!("unexpected direct error: {other}"),
    }

    gateway.shutdown();
    drop(spy);
}

#[test]
fn public_wallet_rpc_gateway_trust_forwarded_for_controls_rate_limit_identity() {
    let admin = Arc::new(BearerToken::generate().expect("admin token"));
    let spy = SpyBackend::start(admin.clone());

    // trust_forwarded_for=false (default): rotating X-Forwarded-For must NOT
    // bypass the socket-peer bucket.
    let mut untrusted = PublicWalletRpcHandle::start(PublicWalletRpcConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        spy.addr,
        admin.clone(),
    ))
    .expect("start untrusted-XFF gateway");
    let untrusted_addr = untrusted.local_addr();
    let mut untrusted_limited = false;
    for index in 0..240u32 {
        let xff = format!("198.51.{}.{}", 100 + (index / 200), 1 + (index % 200));
        let response = post_rpc(
            untrusted_addr,
            &[("X-Forwarded-For", xff.as_str())],
            json!(index),
            "getblockchaininfo",
            Some(json!([])),
        );
        if response.status == 429 {
            untrusted_limited = true;
            break;
        }
        assert_eq!(
            response.status,
            200,
            "unexpected status: {}",
            String::from_utf8_lossy(&response.body)
        );
    }
    assert!(
        untrusted_limited,
        "rotating X-Forwarded-For bypassed the peer-IP bucket with trust_forwarded_for=false"
    );
    untrusted.shutdown();

    // trust_forwarded_for=true: the leftmost valid XFF entry is the rate-limit
    // identity, so exhausting one XFF address leaves another unaffected.
    let mut trusted = PublicWalletRpcHandle::start(
        PublicWalletRpcConfig::new("127.0.0.1:0".parse().unwrap(), spy.addr, admin)
            .with_trust_forwarded_for(true),
    )
    .expect("start trusted-XFF gateway");
    let trusted_addr = trusted.local_addr();
    let mut trusted_limited = false;
    for _ in 0..240 {
        let response = post_rpc(
            trusted_addr,
            &[("X-Forwarded-For", "203.0.113.10, 198.51.100.7")],
            json!("xff-burst"),
            "getblockchaininfo",
            Some(json!([])),
        );
        if response.status == 429 {
            trusted_limited = true;
            break;
        }
        assert_eq!(response.status, 200);
    }
    assert!(trusted_limited, "trusted XFF bucket was never exhausted");

    // A different leftmost address has its own fresh bucket.
    let fresh = post_rpc(
        trusted_addr,
        &[("X-Forwarded-For", "203.0.113.11, 198.51.100.7")],
        json!("xff-fresh"),
        "getblockchaininfo",
        Some(json!([])),
    );
    assert_eq!(
        fresh.status,
        200,
        "fresh XFF identity must not share the exhausted bucket: {}",
        String::from_utf8_lossy(&fresh.body)
    );

    // No XFF header falls back to the socket peer address, also a fresh bucket.
    let peer = post_rpc(
        trusted_addr,
        &[],
        json!("xff-peer"),
        "getblockchaininfo",
        Some(json!([])),
    );
    assert_eq!(peer.status, 200);

    trusted.shutdown();
    drop(spy);
}

#[test]
fn public_wallet_rpc_gateway_maps_backend_transport_and_oversized_response_to_502() {
    // A closed loopback port produces a transport failure (502), not an RPC
    // error or a leaked internal message.
    let closed_listener = TcpListener::bind("127.0.0.1:0").expect("bind temp listener");
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    let admin = Arc::new(BearerToken::generate().expect("admin token"));
    let mut closed_gateway = PublicWalletRpcHandle::start(PublicWalletRpcConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        closed_addr,
        admin.clone(),
    ))
    .expect("start gateway with closed backend");
    let closed_response = post_rpc(
        closed_gateway.local_addr(),
        &[],
        json!("closed-port"),
        "getblockchaininfo",
        Some(json!([])),
    );
    let body = assert_rpc_error(&closed_response, 502, -32000);
    assert_eq!(body["id"], "closed-port");
    assert_eq!(
        closed_response.header("connection").as_deref(),
        Some("close")
    );
    closed_gateway.shutdown();

    // A backend response above the 8 MiB cap is a transport/protocol failure
    // mapped to 502. The one-shot backend below replies with an oversized
    // JSON-RPC success body.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind oversized backend");
    let oversized_addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let Ok((mut stream, _peer)) = listener.accept() else {
            return;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let mut request = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            if let Some(position) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                break position;
            }
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(read) => request.extend_from_slice(&chunk[..read]),
            }
        };
        let head = String::from_utf8_lossy(&request[..header_end]).to_string();
        let declared = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.trim().eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        let mut received = request.len().saturating_sub(header_end + 4);
        while received < declared {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(read) => received += read,
            }
        }
        let padding = vec![b'x'; PUBLIC_BACKEND_RESPONSE_BYTES];
        let mut body = Vec::with_capacity(padding.len() + 64);
        body.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"");
        body.extend_from_slice(&padding);
        body.extend_from_slice(b"\"}");
        let response_head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(response_head.as_bytes());
        let _ = stream.write_all(&body);
        let _ = stream.flush();
    });

    let mut oversized_gateway = PublicWalletRpcHandle::start(PublicWalletRpcConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        oversized_addr,
        admin,
    ))
    .expect("start gateway with oversized backend");
    let oversized_response = post_rpc(
        oversized_gateway.local_addr(),
        &[],
        json!("oversized"),
        "getblockchaininfo",
        Some(json!([])),
    );
    let body = assert_rpc_error(&oversized_response, 502, -32000);
    assert_eq!(body["id"], "oversized");
    assert_eq!(
        oversized_response.header("connection").as_deref(),
        Some("close")
    );
    oversized_gateway.shutdown();
    let _ = server.join();
}

#[test]
fn public_wallet_rpc_gateway_read_deadline_bounds_slow_headers_and_bodies() {
    let admin = Arc::new(BearerToken::generate().expect("admin token"));
    let spy = SpyBackend::start(admin.clone());
    let mut config = PublicWalletRpcConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        spy.addr,
        admin,
    );
    config.read_timeout = Duration::from_millis(250);
    let mut gateway = PublicWalletRpcHandle::start(config).expect("start gateway");
    let addr = gateway.local_addr();

    // A client that sends only part of the header block is cut off at the
    // shared read deadline with a 408 rather than being held open.
    let partial_headers = format!(
        "POST /rpc HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n"
    );
    let header_timeout = send_raw(addr, partial_headers.as_bytes());
    let body = assert_rpc_error(&header_timeout, 408, -32013);
    assert_eq!(body["id"], Value::Null);

    // The same deadline covers the request body after complete headers.
    let body_request = build_post(addr, "/rpc", &[], b"x", Some(10));
    let body_timeout = send_raw(addr, &body_request);
    let body = assert_rpc_error(&body_timeout, 408, -32013);
    assert_eq!(body["id"], Value::Null);

    assert_eq!(
        spy.calls(),
        0,
        "timed-out requests must not reach the backend"
    );
    assert_eq!(
        header_timeout.header("connection").as_deref(),
        Some("close")
    );
    assert_eq!(
        body_timeout.header("connection").as_deref(),
        Some("close")
    );

    gateway.shutdown();
    drop(spy);
}

#[test]
fn public_wallet_rpc_node_flags_are_opt_in_and_require_loopback_admin_rpc() {
    let temp = TempDir::new("cli-flags");
    let chain_id = "61".repeat(64);
    let db = temp.path().join("node.redb");
    let token_file = temp.path().join("public-token.txt");
    let valid_token = "p".repeat(64);
    std::fs::write(&token_file, format!("{valid_token}\n")).expect("write public token");
    let short_token_file = temp.path().join("short-token.txt");
    std::fs::write(&short_token_file, "too-short\n").expect("write short public token");

    let base = vec![
        "node".to_string(),
        "--db".into(),
        db.to_string_lossy().into_owned(),
        "--chain-id".into(),
        chain_id,
    ];

    // Public token options require an explicit public bind.
    let mut args = base.clone();
    args.extend([
        "--public-wallet-rpc-token-file".to_string(),
        token_file.to_string_lossy().into_owned(),
    ]);
    let output = Command::new(binary()).args(&args).output().expect("run node");
    assert_eq!(output.status.code(), Some(2), "{}", output_text(&output));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("require --public-wallet-rpc-bind"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains(&valid_token), "token leaked in stderr");

    // trust-forwarded-for also requires an explicit public bind.
    let mut args = base.clone();
    args.push("--public-wallet-rpc-trust-forwarded-for".to_string());
    let output = Command::new(binary()).args(&args).output().expect("run node");
    assert_eq!(output.status.code(), Some(2), "{}", output_text(&output));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("public-wallet-rpc-bind"),
        "{}",
        output_text(&output)
    );

    // A public gateway requires the admin RPC to be loopback.
    let admin_token_file = temp.path().join("admin-token.txt");
    let admin_secret = "a".repeat(64);
    std::fs::write(&admin_token_file, format!("{admin_secret}\n")).expect("write admin token");
    let mut args = base.clone();
    args.extend([
        "--rpc-bind".to_string(),
        "0.0.0.0:18545".to_string(),
        "--allow-non-loopback-rpc".to_string(),
        "--rpc-token-file".to_string(),
        admin_token_file.to_string_lossy().into_owned(),
        "--public-wallet-rpc-bind".to_string(),
        "127.0.0.1:0".to_string(),
    ]);
    let output = Command::new(binary()).args(&args).output().expect("run node");
    assert_eq!(output.status.code(), Some(2), "{}", output_text(&output));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--public-wallet-rpc-bind requires --rpc-bind to be a loopback address"),
        "stderr: {stderr}"
    );

    // The independent public token length is checked before any node work.
    let mut args = base.clone();
    args.extend([
        "--rpc-bind".to_string(),
        "127.0.0.1:0".to_string(),
        "--public-wallet-rpc-bind".to_string(),
        "127.0.0.1:0".to_string(),
        "--public-wallet-rpc-token-file".to_string(),
        short_token_file.to_string_lossy().into_owned(),
    ]);
    let output = Command::new(binary()).args(&args).output().expect("run node");
    assert_eq!(output.status.code(), Some(2), "{}", output_text(&output));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("32..=1024 bytes"), "stderr: {stderr}");

    // The public token must be distinct from the internal admin token.
    let mut args = base.clone();
    args.extend([
        "--rpc-bind".to_string(),
        "127.0.0.1:0".to_string(),
        "--rpc-token-file".to_string(),
        admin_token_file.to_string_lossy().into_owned(),
        "--public-wallet-rpc-bind".to_string(),
        "127.0.0.1:0".to_string(),
        "--public-wallet-rpc-token-file".to_string(),
        admin_token_file.to_string_lossy().into_owned(),
    ]);
    let output = Command::new(binary()).args(&args).output().expect("run node");
    assert_eq!(output.status.code(), Some(2), "{}", output_text(&output));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("distinct"),
        "equal public/admin tokens must be rejected: {stderr}"
    );
    assert!(
        !stderr.contains(&admin_secret),
        "admin token leaked in stderr: {stderr}"
    );

    // Help documents the flags and the plain-HTTP/TLS deployment warning.
    let help = Command::new(binary())
        .args(["node", "--help"])
        .output()
        .expect("run node --help");
    assert!(help.status.success(), "{}", output_text(&help));
    let text = String::from_utf8_lossy(&help.stdout);
    for needle in [
        "--public-wallet-rpc-bind",
        "--public-wallet-rpc-token-file",
        "--public-wallet-rpc-token-stdin",
        "--public-wallet-rpc-trust-forwarded-for",
        "Caddy",
        "Nginx",
        "Cloudflare",
        "Tailscale",
    ] {
        assert!(text.contains(needle), "node help is missing {needle}: {text}");
    }
    assert!(!text.contains(&valid_token));
    assert!(std::fs::metadata(&db).is_err(), "error paths must not open storage");
}

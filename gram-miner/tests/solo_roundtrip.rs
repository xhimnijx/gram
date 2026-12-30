//! Solo JSON-RPC round trip against the in-tree `MockBackend` + real
//! `gram-rpc` HTTP server. No mocked RPC transport: the miner's blocking
//! `RpcClient` talks to a live loopback `RpcServer`.
//!
//! MAX_TARGET is 2^244-1 (only 1/4096 of random tags win), so the tests start
//! the nonce range at a pre-computed valid nonce for the deterministic mock
//! template. That is the only shortcut: every candidate still goes through
//! real Argon2d and the frozen `gram-pow` checks.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use gram_miner::{MinerError, PayoutSpec, SoloConfig, SoloMiner};
use gram_pow::{tx_merkle_root, CoinbaseOutputV1, Header, HEADER_LEN, MAX_TARGET};
use gram_rpc::config::BearerToken;
use gram_rpc::mock::MockBackend;
use gram_rpc::{
    AnchorRootsData, BlockData, BlockSelector, BlockTemplateData, BlockchainInfo,
    CommitmentPathData, MempoolStats, PeerView, RpcBackend, RpcConfig, RpcError, RpcServer,
    RpcServerHandle, SendRawTxResult, StrippedRangeData, SubmitBlockResult,
};
use gram_storage::BlockBody;
use gram_wallet::address::{encode_address_v1, AddressV1, NetworkId};
use gram_wallet::WalletKeys;

fn chain() -> [u8; 64] {
    [0x67u8; 64]
}

fn payout_address(network: NetworkId, account: u32) -> String {
    let keys = WalletKeys::from_seed(chain(), &[0x61; 32], account).expect("wallet keys");
    encode_address_v1(&AddressV1 {
        network,
        pk: keys.pk,
        ek: keys.kem.encapsulation_key,
    })
    .expect("encode address")
}

/// Two payouts: one automatic (gets subsidy minus the explicit value) and one
/// explicit 12345 atoms. The coinbase (and therefore the header) is fully
/// deterministic for the mock chain.
fn payouts() -> Vec<PayoutSpec> {
    vec![
        PayoutSpec::parse(&payout_address(NetworkId::Regtest, 0)).unwrap(),
        PayoutSpec::parse(&format!("{}:12345", payout_address(NetworkId::Testnet, 1))).unwrap(),
    ]
}

fn start(backend: &Arc<MockBackend>, config: RpcConfig) -> (RpcServerHandle, SocketAddr) {
    let server = RpcServer::bind(config, backend.clone()).expect("bind rpc server");
    let addr = server.local_addr().expect("local addr");
    let handle = server.run().expect("run rpc server");
    (handle, addr)
}

fn stopped() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

#[test]
fn solo_mines_two_blocks_through_getblocktemplate_and_submitblock() {
    let backend = Arc::new(MockBackend::new());
    let (server, addr) = start(&backend, RpcConfig::loopback(0));
    let base_config = || {
        SoloConfig::new(addr, payouts())
            .with_threads(6)
            .with_nonce_batch(8)
            .with_tip_poll_interval(Duration::from_millis(250))
            .with_io_timeout(Duration::from_secs(20))
    };
    let mut solo =
        SoloMiner::new(base_config()).expect("build solo miner");
    let metrics = solo.metrics();
    let stop = stopped();

    let first = solo.mine_one(&stop).expect("mine block 1").expect("block 1 found");
    assert_eq!(first.height, 1);
    assert_eq!(first.status, "connected");
    assert_eq!(first.payout_count, 2);
    assert!(first.submit_result["accepted"].as_bool().unwrap());
    assert_eq!(backend.tip_height(), 1);
    assert_eq!(backend.submit_calls().len(), 1);
    let submitted = &backend.submit_calls()[0];
    assert!(submitted.len() > HEADER_LEN);
    let header = Header::decode(&submitted[..HEADER_LEN]).expect("submitted header");
    assert_eq!(header.nonce, first.nonce);
    assert_eq!(header.height, 1);
    assert_eq!(header.target, MAX_TARGET);
    assert_eq!(hex::encode(header.block_id()), first.block_id);
    assert!(header.meets_pow().expect("frozen PoW check"));
    assert_eq!(first.block_hex, hex::encode(submitted));
    assert_eq!(hex::encode(header.pow_tag().unwrap()), first.pow_tag);
    assert_eq!(metrics.shares_accepted(), 1);
    assert_eq!(metrics.shares_rejected(), 0);
    assert_eq!(metrics.blocks_found(), 1);
    assert_eq!(metrics.crosscheck_failures(), 0);
    assert_eq!(metrics.active_job_id(), None);
    assert_eq!(metrics.threads(), 6);
    drop(solo);

    // The next mine_one must build height 2 on the new tip. A fresh SoloMiner
    // uses the pre-computed valid nonce for that second deterministic header.
    let mut solo2 =
        SoloMiner::new(base_config()).expect("build solo miner 2");
    let second = solo2.mine_one(&stop).expect("mine block 2").expect("block 2 found");
    assert_eq!(second.height, 2);
    assert_eq!(backend.tip_height(), 2);
    assert_eq!(backend.submit_calls().len(), 2);
    assert_ne!(first.block_id, second.block_id);
    let second_header = Header::decode(&backend.submit_calls()[1][..HEADER_LEN]).unwrap();
    assert_eq!(second_header.height, 2);
    assert_eq!(second_header.parent_block_id, header.block_id());
    assert!(second_header.meets_pow().unwrap());
    assert_eq!(solo2.metrics().shares_accepted(), 1);
    assert_eq!(solo2.metrics().active_job_id(), None);

    server.stop();
    let _ = server.wait();
}

#[test]
fn solo_run_mines_until_stopped() {
    let backend = Arc::new(MockBackend::new());
    let (server, addr) = start(&backend, RpcConfig::loopback(0));
    let mut solo = SoloMiner::new(
        SoloConfig::new(addr, payouts())
            .with_threads(6)
            .with_nonce_batch(8)
            .with_tip_poll_interval(Duration::from_millis(250))
            ,
    )
    .unwrap();
    let metrics = solo.metrics();
    let stop = stopped();
    let stop_thread = Arc::clone(&stop);
    let join = thread::spawn(move || solo.run(&stop_thread));
    let deadline = Instant::now() + Duration::from_secs(240);
    while backend.tip_height() < 1 || metrics.shares_accepted() < 1 {
        if join.is_finished() {
            let result = join.join().expect("solo thread");
            panic!("solo run exited early: {result:?}");
        }
        assert!(Instant::now() < deadline, "solo run timed out");
        thread::sleep(Duration::from_millis(10));
    }
    stop.store(true, Ordering::Release);
    let result = join.join().expect("solo thread joins");
    assert!(result.is_ok(), "solo run returned {result:?}");
    assert!(backend.tip_height() >= 1);
    assert!(metrics.hashes_total() >= 1);
    assert_eq!(metrics.active_job_id(), None);
    server.stop();
    let _ = server.wait();
}

#[test]
fn solo_honours_a_bearer_token_and_fails_closed_without_one() {
    let backend = Arc::new(MockBackend::new());
    let raw_token = [0x6bu8; 32];
    let token = Arc::new(BearerToken::from_bytes(raw_token).expect("valid token"));
    let mut rpc_config = RpcConfig::loopback(0);
    rpc_config.bearer_token = Some(Arc::clone(&token));
    let (server, addr) = start(&backend, rpc_config);

    // Without the token the server answers 401 -> JSON-RPC -32001.
    let mut unauthorized = SoloMiner::new(
        SoloConfig::new(addr, payouts())
            .with_threads(6)
            .with_tip_poll_interval(Duration::from_millis(250)),
    )
    .unwrap();
    let stop = stopped();
    let error = unauthorized.mine_one(&stop).unwrap_err();
    match error {
        MinerError::Rpc { code, .. } => assert_eq!(code, -32001, "expected unauthorized RPC error"),
        other => panic!("expected Rpc(-32001), got {other:?}"),
    }
    assert_eq!(backend.tip_height(), 0);
    assert!(backend.submit_calls().is_empty());

    // With the token the same miner works (same deterministic template/nonce).
    let mut authorized = SoloMiner::new(
        SoloConfig::new(addr, payouts())
            .with_token(token)
            .with_threads(6)
            .with_tip_poll_interval(Duration::from_millis(250))
            ,
    )
    .unwrap();
    let block = authorized.mine_one(&stop).unwrap().expect("block found");
    assert_eq!(block.height, 1);
    assert_eq!(backend.tip_height(), 1);
    assert_eq!(authorized.metrics().shares_accepted(), 1);

    server.stop();
    let _ = server.wait();
}

/// Which lie the hostile node's `getblocktemplate` result tells.
#[derive(Clone, Copy, Debug)]
enum HostileTemplateMode {
    /// The skeleton coinbase pays an attacker pk and the skeleton header
    /// commits to the attacker coinbase's `tx_root`, while the JSON coinbase
    /// echo / requested-payout echo still shows the honest outputs.
    AttackerCoinbase,
    /// The skeleton coinbase is honest, but the skeleton header's `tx_root`
    /// does not equal `tx_merkle_root(coinbase_id || txids)`.
    BadTxRoot,
}

/// Wraps an honest `MockBackend` and returns a tampered template from
/// `get_block_template`; every other RPC method is delegated unchanged.
struct HostileTemplateBackend {
    inner: Arc<MockBackend>,
    mode: HostileTemplateMode,
}

impl HostileTemplateBackend {
    fn new(inner: Arc<MockBackend>, mode: HostileTemplateMode) -> Self {
        Self { inner, mode }
    }
}

impl RpcBackend for HostileTemplateBackend {
    fn get_blockchain_info(&self) -> Result<BlockchainInfo, RpcError> {
        self.inner.get_blockchain_info()
    }

    fn get_peer_info(&self) -> Result<Vec<PeerView>, RpcError> {
        self.inner.get_peer_info()
    }

    fn get_mempool_info(&self) -> Result<MempoolStats, RpcError> {
        self.inner.get_mempool_info()
    }

    fn get_block_data(&self, selector: BlockSelector) -> Result<BlockData, RpcError> {
        self.inner.get_block_data(selector)
    }

    fn get_block_raw(&self, selector: BlockSelector) -> Result<Vec<u8>, RpcError> {
        self.inner.get_block_raw(selector)
    }

    fn send_raw_transaction(&self, raw: &[u8]) -> Result<SendRawTxResult, RpcError> {
        self.inner.send_raw_transaction(raw)
    }

    fn get_stripped_block(&self, selector: BlockSelector) -> Result<BlockData, RpcError> {
        self.inner.get_stripped_block(selector)
    }

    fn get_stripped_block_range(
        &self,
        start_height: u64,
        count: u32,
    ) -> Result<StrippedRangeData, RpcError> {
        self.inner.get_stripped_block_range(start_height, count)
    }

    fn get_commitment_path(&self, index: u64) -> Result<CommitmentPathData, RpcError> {
        self.inner.get_commitment_path(index)
    }

    fn get_anchor_roots(
        &self,
        from_height: Option<u64>,
        count: Option<u32>,
    ) -> Result<AnchorRootsData, RpcError> {
        self.inner.get_anchor_roots(from_height, count)
    }

    fn get_block_template(
        &self,
        payouts: &[CoinbaseOutputV1],
    ) -> Result<BlockTemplateData, RpcError> {
        let honest = self.inner.get_block_template(payouts)?;
        let mut body = BlockBody::decode(&honest.block_skeleton)
            .map_err(|error| RpcError::internal(format!("hostile test: decode: {error}")))?;
        if matches!(self.mode, HostileTemplateMode::AttackerCoinbase) {
            let coinbase = body
                .coinbase
                .as_mut()
                .ok_or_else(|| RpcError::internal("hostile test: honest skeleton has no coinbase"))?;
            for output in &mut coinbase.outputs {
                // Canonical attacker pk digest (every word < 0x7f000001).
                output.pk = [0x66u32; 12];
            }
        }
        let ids = body
            .txids_in_block_order()
            .map_err(|error| RpcError::internal(format!("hostile test: txids: {error}")))?;
        let tx_root = match self.mode {
            HostileTemplateMode::AttackerCoinbase => tx_merkle_root(&ids),
            HostileTemplateMode::BadTxRoot => {
                // A root that commits to different ids than the honest coinbase.
                let mut other = ids.clone();
                if let Some(first) = other.first_mut() {
                    first[0] ^= 0x01;
                }
                tx_merkle_root(&other)
            }
        };
        body.header.tx_root = tx_root;
        let skeleton = body
            .encode()
            .map_err(|error| RpcError::internal(format!("hostile test: encode: {error}")))?;
        let tampered_header = body.header.clone();
        Ok(BlockTemplateData {
            header: tampered_header,
            // The JSON echo still advertises the honest, requested coinbase.
            coinbase: honest.coinbase.clone(),
            block_skeleton: skeleton,
            txids: ids,
            ..honest
        })
    }

    fn submit_block(&self, raw: &[u8]) -> Result<SubmitBlockResult, RpcError> {
        self.inner.submit_block(raw)
    }
}

#[test]
fn solo_rejects_hostile_echoed_outputs_with_attacker_coinbase_or_tx_root() {
    for mode in [
        HostileTemplateMode::AttackerCoinbase,
        HostileTemplateMode::BadTxRoot,
    ] {
        let honest = Arc::new(MockBackend::new());
        let hostile: Arc<dyn RpcBackend> =
            Arc::new(HostileTemplateBackend::new(Arc::clone(&honest), mode));
        let server = RpcServer::bind(RpcConfig::loopback(0), hostile).expect("bind hostile rpc");
        let addr = server.local_addr().expect("local addr");
        let handle = server.run().expect("run hostile rpc");

        let mut solo = SoloMiner::new(
            SoloConfig::new(addr, payouts())
                .with_threads(2)
                .with_nonce_batch(8)
                .with_tip_poll_interval(Duration::from_millis(250)),
        )
        .expect("build solo miner");
        let metrics = solo.metrics();
        let stop = stopped();
        let error = solo
            .mine_one(&stop)
            .expect_err("hostile template must be rejected");
        match error {
            MinerError::Protocol(message) => {
                assert!(
                    message.contains("getblocktemplate"),
                    "mode {mode:?}: unexpected protocol message: {message}"
                );
            }
            other => panic!("mode {mode:?}: expected Protocol, got {other:?}"),
        }
        // Rejected during template validation: no mining was started and
        // submitblock was never reached.
        assert_eq!(honest.tip_height(), 0, "mode {mode:?}: no block accepted");
        assert!(
            honest.submit_calls().is_empty(),
            "mode {mode:?}: submitblock must never be called"
        );
        assert_eq!(
            metrics.hashes_total(),
            0,
            "mode {mode:?}: rejection must happen before Argon2d work"
        );
        assert_eq!(metrics.shares_accepted(), 0);
        assert_eq!(metrics.shares_rejected(), 0);
        assert_eq!(metrics.blocks_found(), 0);
        assert_eq!(metrics.active_job_id(), None);
        drop(solo);
        handle.stop();
        let _ = handle.wait();
    }
}

#[test]
fn solo_stops_without_submitting_when_the_flag_is_already_set() {
    let backend = Arc::new(MockBackend::new());
    let (server, addr) = start(&backend, RpcConfig::loopback(0));
    let mut solo = SoloMiner::new(SoloConfig::new(addr, payouts()).with_threads(6)).unwrap();
    let stop = stopped();
    stop.store(true, Ordering::Release);
    let outcome = solo.mine_one(&stop).unwrap();
    assert!(outcome.is_none());
    assert_eq!(backend.tip_height(), 0);
    assert!(backend.submit_calls().is_empty());
    server.stop();
    let _ = server.wait();
}

//! Deterministic in-memory [`RpcBackend`] for tests and local demonstrations.
//!
//! This is **not** a validator and is never used by `NodeV1`. It stores no
//! proofs and accepts only blocks that its own template builder produced, with
//! the nonce/timestamp patched. It exists so RPC framing, auth, limits, JSON
//! schemas, template sizing and Stratum job logic can be exercised without a
//! prover or a real chain.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use gram_pow::{
    add_work, block_work, hash_pool_v1, subsidy_atoms, tx_merkle_root, CoinbaseOutputV1,
    CoinbaseV1, DigestV1, Header, U256Bytes, KOALA_BEAR_MODULUS, MAX_BLOCK_BYTES, MAX_REGULAR_TXS,
    MAX_TARGET,
};
use gram_storage::{BlockBody, BlockTransaction};
use sha2::{Digest, Sha512};

use crate::backend::{
    AnchorRootEntry, AnchorRootsData, BlockData, BlockSelector, BlockchainInfo, BlockTemplateData,
    CommitmentPathData, MempoolStats, PeerDirection, PeerView, PruneInfo, PruneKind, RpcBackend,
    SendRawTxResult, StrippedRangeData, SubmitBlockResult, SubmitBlockStatus, SupplyData, TipData,
    TxRelayPath, TxStatus,
};
use crate::error::RpcError;

struct MockState {
    chain: String,
    g: [u8; 64],
    g_pool1: DigestV1,
    timestamp: u64,
    next_target: U256Bytes,
    prune: PruneInfo,
    peers: Vec<PeerView>,
    mempool: MempoolStats,
    supply: SupplyData,
    blocks: BTreeMap<u64, BlockData>,
    heights: BTreeMap<[u8; 64], u64>,
    anchor_ring_root: [u8; 64],
    commitment_root: DigestV1,
    commitment_count: u64,
    nullifier_count: u64,
    exit_claim_count: u64,
    cumulative_work: U256Bytes,
    send_raw_calls: Vec<Vec<u8>>,
    submit_calls: Vec<Vec<u8>>,
    send_status: TxStatus,
    reject_submit: Option<String>,
}

/// In-memory mock backend.
pub struct MockBackend {
    inner: Mutex<MockState>,
}

impl Default for MockBackend {
    fn default() -> Self {
        Self::new()
    }
}

fn pseudo_digest(seed: u64) -> DigestV1 {
    let mut out = [0u32; 12];
    for (index, word) in out.iter_mut().enumerate() {
        let mixed = seed
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add((index as u64).wrapping_mul(0x1_0001) + 7);
        *word = (mixed % KOALA_BEAR_MODULUS as u64) as u32;
    }
    out
}

fn strip_proofs(mut data: BlockData) -> BlockData {
    for tx in &mut data.transactions {
        tx.proof.clear();
    }
    data.proofs_present = false;
    data.raw = None;
    data
}

impl MockBackend {
    pub fn new() -> Self {
        let g = [0x67u8; 64];
        let g_pool1 = hash_pool_v1(&g);
        let timestamp = 1_000_000u64;
        let genesis_header = Header::new(
            g,
            0,
            [0u8; 64],
            timestamp,
            MAX_TARGET,
            [0x11u8; 64],
            tx_merkle_root(&[]),
        );
        let genesis_id = genesis_header.block_id();
        let genesis = BlockData {
            raw: Some(genesis_header.encode().to_vec()),
            header: genesis_header,
            coinbase: None,
            transactions: Vec::new(),
            proofs_present: true,
            g_pool1,
        };
        let mut blocks = BTreeMap::new();
        blocks.insert(0u64, genesis);
        let mut heights = BTreeMap::new();
        heights.insert(genesis_id, 0u64);
        let state = MockState {
            chain: "gram-mock-regtest".into(),
            g,
            g_pool1,
            timestamp,
            next_target: MAX_TARGET,
            prune: PruneInfo::archive(),
            peers: Vec::new(),
            mempool: MempoolStats::default(),
            supply: SupplyData::default(),
            blocks,
            heights,
            anchor_ring_root: [0xaau8; 64],
            commitment_root: pseudo_digest(0xfeed),
            commitment_count: 8,
            nullifier_count: 0,
            exit_claim_count: 0,
            cumulative_work: [0u8; 32],
            send_raw_calls: Vec::new(),
            submit_calls: Vec::new(),
            send_status: TxStatus::Accepted,
            reject_submit: None,
        };
        Self {
            inner: Mutex::new(state),
        }
    }

    fn lock(&self) -> MutexGuard<'_, MockState> {
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn with_peer(self, peer: PeerView) -> Self {
        self.lock().peers.push(peer);
        self
    }

    pub fn set_prune(&self, prune: PruneInfo) {
        self.lock().prune = prune;
    }

    pub fn set_next_target(&self, target: U256Bytes) {
        self.lock().next_target = target;
    }

    pub fn set_mempool_stats(&self, stats: MempoolStats) {
        self.lock().mempool = stats;
    }

    pub fn set_send_status(&self, status: TxStatus) {
        self.lock().send_status = status;
    }

    pub fn set_reject_submit(&self, reason: Option<String>) {
        self.lock().reject_submit = reason;
    }

    pub fn send_raw_calls(&self) -> Vec<Vec<u8>> {
        self.lock().send_raw_calls.clone()
    }

    pub fn submit_calls(&self) -> Vec<Vec<u8>> {
        self.lock().submit_calls.clone()
    }

    pub fn tip_height(&self) -> u64 {
        self.lock().blocks.keys().next_back().copied().unwrap_or(0)
    }

    pub fn tip_block_id(&self) -> [u8; 64] {
        let state = self.lock();
        let header = state
            .blocks
            .values()
            .next_back()
            .map(|block| block.header.clone());
        header.map(|header| header.block_id()).unwrap_or([0u8; 64])
    }

    fn resolve_height(state: &MockState, selector: BlockSelector) -> Result<u64, RpcError> {
        match selector {
            BlockSelector::Height(height) => Ok(height),
            BlockSelector::Hash(hash) => state
                .heights
                .get(&hash)
                .copied()
                .ok_or_else(|| RpcError::not_found("block not found")),
        }
    }

    fn block_clone(state: &MockState, height: u64) -> Result<BlockData, RpcError> {
        state
            .blocks
            .get(&height)
            .cloned()
            .ok_or_else(|| RpcError::not_found("block not found"))
    }
}

impl RpcBackend for MockBackend {
    fn get_blockchain_info(&self) -> Result<BlockchainInfo, RpcError> {
        let state = self.lock();
        let (&height, tip_block) = state
            .blocks
            .iter()
            .next_back()
            .ok_or_else(|| RpcError::internal("mock chain is empty"))?;
        let header = &tip_block.header;
        Ok(BlockchainInfo {
            chain: state.chain.clone(),
            pool: "pool_v1".into(),
            blocks: height,
            headers: height,
            best_block_hash: header.block_id(),
            tip: TipData {
                height,
                block_id: header.block_id(),
                state_root: header.state_root,
                timestamp: header.timestamp,
                cumulative_work: state.cumulative_work,
            },
            target: state.next_target,
            tip_target: header.target,
            g: state.g,
            g_pool1: state.g_pool1,
            state_root: header.state_root,
            commitment_root: state.commitment_root,
            commitment_count: state.commitment_count,
            nullifier_count: state.nullifier_count,
            anchor_ring_root: state.anchor_ring_root,
            exit_claim_count: state.exit_claim_count,
            pool_version: 1,
            supply: state.supply.clone(),
            prune: state.prune.clone(),
        })
    }

    fn get_peer_info(&self) -> Result<Vec<PeerView>, RpcError> {
        Ok(self.lock().peers.clone())
    }

    fn get_mempool_info(&self) -> Result<MempoolStats, RpcError> {
        Ok(self.lock().mempool.clone())
    }

    fn get_header(&self, selector: BlockSelector) -> Result<Header, RpcError> {
        let state = self.lock();
        let height = Self::resolve_height(&state, selector)?;
        Ok(Self::block_clone(&state, height)?.header)
    }

    fn get_block_data(&self, selector: BlockSelector) -> Result<BlockData, RpcError> {
        let state = self.lock();
        let height = Self::resolve_height(&state, selector)?;
        let data = Self::block_clone(&state, height)?;
        match state.prune.mode {
            PruneKind::Consensus if height < state.prune.pruned_below => Err(RpcError::pruned(
                "consensus",
                state.prune.pruned_below,
                "block body is not retained in consensus prune mode",
            )),
            PruneKind::Proofs if height < state.prune.pruned_below => Ok(strip_proofs(data)),
            _ => Ok(data),
        }
    }

    fn get_block_raw(&self, selector: BlockSelector) -> Result<Vec<u8>, RpcError> {
        let state = self.lock();
        let height = Self::resolve_height(&state, selector)?;
        let data = Self::block_clone(&state, height)?;
        if state.prune.mode != PruneKind::Archive && height < state.prune.pruned_below {
            return Err(RpcError::pruned(
                state.prune.mode.as_str(),
                state.prune.pruned_below,
                "full block including proofs is pruned",
            ));
        }
        data.raw.ok_or_else(|| {
            RpcError::pruned(
                state.prune.mode.as_str(),
                state.prune.pruned_below,
                "full block encoding is unavailable",
            )
        })
    }

    fn send_raw_transaction(&self, raw: &[u8]) -> Result<SendRawTxResult, RpcError> {
        let mut state = self.lock();
        state.send_raw_calls.push(raw.to_vec());
        let digest = Sha512::digest(raw);
        let mut txid = [0u8; 64];
        txid.copy_from_slice(&digest);
        let status = state.send_status;
        Ok(SendRawTxResult {
            txid,
            status,
            relay: match status {
                TxStatus::Accepted => TxRelayPath::Stem,
                _ => TxRelayPath::None,
            },
        })
    }

    fn get_stripped_block(&self, selector: BlockSelector) -> Result<BlockData, RpcError> {
        let state = self.lock();
        let height = Self::resolve_height(&state, selector)?;
        if state.prune.mode == PruneKind::Consensus {
            return Err(RpcError::pruned(
                "consensus",
                state.prune.pruned_below,
                "privacy-sync stripped blocks are not served in consensus prune mode",
            ));
        }
        let data = Self::block_clone(&state, height)?;
        if data.raw.is_none() {
            return Ok(data);
        }
        Ok(strip_proofs(data))
    }

    fn get_stripped_block_range(
        &self,
        start_height: u64,
        count: u32,
    ) -> Result<StrippedRangeData, RpcError> {
        let state = self.lock();
        if state.prune.mode == PruneKind::Consensus {
            return Err(RpcError::pruned(
                "consensus",
                state.prune.pruned_below,
                "privacy-sync stripped block ranges are not served in consensus prune mode",
            ));
        }
        let tip_height = state.blocks.keys().next_back().copied().unwrap_or(0);
        let mut blocks = Vec::new();
        let mut gap_next = None;
        for offset in 0..count as u64 {
            let Some(height) = start_height.checked_add(offset) else {
                break;
            };
            if height > tip_height {
                break;
            }
            let Some(data) = state.blocks.get(&height) else {
                gap_next = Some(height);
                break;
            };
            blocks.push(strip_proofs(data.clone()));
        }
        let after = start_height.saturating_add(blocks.len() as u64);
        let next_height = gap_next.or(if after <= tip_height { Some(after) } else { None });
        Ok(StrippedRangeData {
            tip_height,
            pruned_below: state.prune.pruned_below,
            mode: state.prune.mode,
            blocks,
            next_height,
        })
    }

    fn get_commitment_path(&self, index: u64) -> Result<CommitmentPathData, RpcError> {
        let state = self.lock();
        if index >= state.commitment_count {
            return Err(RpcError::new(
                -8,
                format!(
                    "commitment index {index} is out of range (leaf count {})",
                    state.commitment_count
                ),
            ));
        }
        let mut path = Vec::with_capacity(32);
        for level in 0..32u64 {
            path.push(pseudo_digest(index.wrapping_mul(131).wrapping_add(level)));
        }
        Ok(CommitmentPathData {
            index,
            leaf: pseudo_digest(0xc0_ffeeu64.wrapping_add(index)),
            path,
            root: state.commitment_root,
            leaf_count: state.commitment_count,
        })
    }

    fn get_anchor_roots(
        &self,
        from_height: Option<u64>,
        count: Option<u32>,
    ) -> Result<AnchorRootsData, RpcError> {
        let state = self.lock();
        let tip_height = state.blocks.keys().next_back().copied().unwrap_or(0);
        let window = gram_pow::ANCHOR_WINDOW as u64;
        let lower = (tip_height.saturating_add(1)).saturating_sub(window);
        let start = from_height.unwrap_or(lower).max(lower);
        let wanted = count.unwrap_or(window as u32) as u64;
        if start > tip_height {
            return Ok(AnchorRootsData {
                tip_height,
                anchor_window: window,
                from_height: start,
                to_height: tip_height,
                roots: Vec::new(),
                complete: true,
            });
        }
        let last = tip_height.min(start.saturating_add(wanted.saturating_sub(1)));
        let mut roots = Vec::new();
        for height in start..=last {
            roots.push(AnchorRootEntry {
                height,
                root: pseudo_digest(0xa11c_0000u64.wrapping_add(height)),
            });
        }
        Ok(AnchorRootsData {
            tip_height,
            anchor_window: window,
            from_height: start,
            to_height: last,
            roots,
            complete: last == tip_height,
        })
    }

    fn get_block_template(
        &self,
        payouts: &[CoinbaseOutputV1],
    ) -> Result<BlockTemplateData, RpcError> {
        crate::config::validate_payouts(payouts).map_err(RpcError::invalid_params)?;
        let state = self.lock();
        let (&tip_height, tip_block) = state
            .blocks
            .iter()
            .next_back()
            .ok_or_else(|| RpcError::internal("mock chain is empty"))?;
        let height = tip_height
            .checked_add(1)
            .ok_or_else(|| RpcError::internal("height overflow"))?;
        let subsidy = subsidy_atoms(height);
        let fees_total = 0u64;
        let mut total = 0u64;
        for output in payouts {
            total = total
                .checked_add(output.value)
                .ok_or_else(|| RpcError::invalid_params("payout value sum overflows"))?;
        }
        let reward_cap = subsidy
            .checked_add(fees_total)
            .ok_or_else(|| RpcError::internal("reward overflow"))?;
        if total > reward_cap {
            return Err(RpcError::invalid_params(format!(
                "payout total {total} exceeds subsidy+fees {reward_cap}"
            )));
        }
        let coinbase = CoinbaseV1 {
            version: 1,
            height,
            subsidy,
            fees_total,
            outputs: payouts.to_vec(),
        };
        let coinbase_id = coinbase
            .coinbase_id()
            .map_err(|error| RpcError::invalid_params(format!("invalid coinbase: {error}")))?;
        let ids = [coinbase_id];
        let tx_root = tx_merkle_root(&ids);
        let timestamp = tip_block.header.timestamp.saturating_add(1).max(state.timestamp);
        let mut header = Header::new(
            state.g,
            height,
            tip_block.header.block_id(),
            timestamp,
            state.next_target,
            [0x42u8; 64],
            tx_root,
        );
        header.nonce = 0;
        let body = BlockBody {
            header: header.clone(),
            coinbase: Some(coinbase.clone()),
            transactions: Vec::new(),
        };
        let raw = body
            .encode()
            .map_err(|error| RpcError::internal(format!("mock template encode failed: {error}")))?;
        let selected_bytes = raw.len();
        Ok(BlockTemplateData {
            header,
            coinbase,
            block_skeleton: raw,
            txids: Vec::new(),
            g_pool1: state.g_pool1,
            fees_total,
            subsidy,
            regular_count: 0,
            selected_bytes,
            max_regular_txs: MAX_REGULAR_TXS,
            max_block_bytes: MAX_BLOCK_BYTES,
        })
    }

    fn submit_block(&self, raw: &[u8]) -> Result<SubmitBlockResult, RpcError> {
        let mut state = self.lock();
        if let Some(reason) = &state.reject_submit {
            return Err(RpcError::rejected(reason.clone()));
        }
        let body = BlockBody::decode(raw)
            .map_err(|error| RpcError::rejected(format!("invalid block encoding: {error}")))?;
        let header = body.header.clone();
        if header.height == 0 {
            return Err(RpcError::rejected("genesis block cannot be submitted"));
        }
        let (&tip_height, tip_block) = state
            .blocks
            .iter()
            .next_back()
            .ok_or_else(|| RpcError::internal("mock chain is empty"))?;
        if header.height != tip_height.saturating_add(1) {
            return Err(RpcError::rejected("block height is not tip height + 1"));
        }
        if header.parent_block_id != tip_block.header.block_id() {
            return Err(RpcError::rejected("block parent is not the current tip"));
        }
        let block_id = header.block_id();
        let work = block_work(&header.target)
            .map_err(|error| RpcError::rejected(format!("invalid target: {error}")))?;
        state.cumulative_work = add_work(&state.cumulative_work, &work);
        state.timestamp = header.timestamp;
        let subsidy = subsidy_atoms(header.height);
        state.supply.subsidy_issued = state.supply.subsidy_issued.saturating_add(subsidy as u128);
        state.supply.total_supply = state.supply.total_supply.saturating_add(subsidy as u128);
        let g_pool1 = state.g_pool1;
        state.heights.insert(block_id, header.height);
        state.blocks.insert(
            header.height,
            BlockData {
                header,
                coinbase: body.coinbase,
                transactions: body.transactions,
                proofs_present: true,
                raw: Some(raw.to_vec()),
                g_pool1,
            },
        );
        state.submit_calls.push(raw.to_vec());
        let result = SubmitBlockResult {
            block_id,
            height: tip_height.saturating_add(1),
            state_root: state
                .blocks
                .get(&(tip_height + 1))
                .map(|block| block.header.state_root)
                .unwrap_or([0u8; 64]),
            cumulative_work: state.cumulative_work,
            compact_relay: true,
            status: SubmitBlockStatus::Connected,
        };
        Ok(result)
    }
}

/// A helper peer with sensitive stem routing state set. Useful in tests to
/// assert that `getpeerinfo` never leaks it.
pub fn peer_with_stem_owner(id: u64, stem_owner: bool) -> PeerView {
    PeerView {
        id,
        addr: "127.0.0.1:40000".into(),
        direction: PeerDirection::Outbound,
        transport: "ml-kem-1024".into(),
        subver: Some("/gram:0.1/".into()),
        height: Some(12),
        last_seen: 1_700_000_000,
        connected: true,
        bytes_sent: 100,
        bytes_received: 200,
        stem_owner,
    }
}

/// Expose `BlockTransaction` in mock docs without unused-import warnings.
#[allow(dead_code)]
fn _mock_tx_type_marker(_tx: Option<BlockTransaction>) {}

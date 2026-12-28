//! RPC backend boundary.
//!
//! The server never reaches into storage, mempool or networking directly. A node
//! (see `gram-node`'s `v1_node` module) implements [`RpcBackend`] over those
//! subsystems; unit tests use [`crate::mock::MockBackend`]. Every method is
//! synchronous and `&self`; the implementation owns any locking it needs.

use gram_pow::{CoinbaseOutputV1, CoinbaseV1, DigestV1, Header, U256Bytes};
use gram_storage::BlockTransaction;
use serde::{Deserialize, Serialize};

use crate::error::RpcError;

/// A 64-byte chain hash / block id.
pub type Hash = [u8; 64];

/// A canonical block identifier: full block id or canonical height.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockSelector {
    Hash(Hash),
    Height(u64),
}

/// Which part of a block's data a node retains.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PruneKind {
    Archive,
    Proofs,
    Consensus,
}

impl PruneKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Archive => "archive",
            Self::Proofs => "proofs",
            Self::Consensus => "consensus",
        }
    }
}

/// Public prune status. `pruned_below` is the storage floor: every canonical
/// block body/proof at height `< pruned_below` is pruned. `full_blocks_from`
/// is the oldest height whose full body (including proofs) is retained.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneInfo {
    pub mode: PruneKind,
    pub keep_blocks: Option<u64>,
    pub pruned_below: u64,
    /// True when proof-stripped history is retained for all heights (Archive
    /// and Proofs). Consensus never advertises stripped history.
    pub stripped_history: bool,
    pub full_blocks_from: u64,
}

impl PruneInfo {
    pub fn archive() -> Self {
        Self {
            mode: PruneKind::Archive,
            keep_blocks: None,
            pruned_below: 0,
            stripped_history: true,
            full_blocks_from: 0,
        }
    }

    pub fn proofs(keep_blocks: u64, pruned_below: u64) -> Self {
        Self {
            mode: PruneKind::Proofs,
            keep_blocks: Some(keep_blocks),
            pruned_below,
            stripped_history: true,
            full_blocks_from: pruned_below,
        }
    }

    pub fn consensus(keep_blocks: u64, pruned_below: u64) -> Self {
        Self {
            mode: PruneKind::Consensus,
            keep_blocks: Some(keep_blocks),
            pruned_below,
            stripped_history: false,
            full_blocks_from: pruned_below,
        }
    }
}

/// Tip summary used by `getblockchaininfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TipData {
    pub height: u64,
    pub block_id: Hash,
    pub state_root: Hash,
    pub timestamp: u64,
    /// Cumulative chain work as a little-endian 256-bit integer.
    pub cumulative_work: U256Bytes,
}

/// Supply accounting in atoms (1 GRAM = 100,000,000 atoms).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SupplyData {
    pub subsidy_issued: u128,
    pub coinbase_value: u128,
    pub fees_charged: u128,
    pub fees_reminted: u128,
    pub exit_claims: u128,
    pub burned: u128,
    pub active_and_immature_pool_value: u128,
    pub total_supply: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockchainInfo {
    /// Network label (e.g. `gram-mainnet-v0`).
    pub chain: String,
    /// Always `pool_v1` for this node.
    pub pool: String,
    pub blocks: u64,
    pub headers: u64,
    pub best_block_hash: Hash,
    pub tip: TipData,
    /// Target for the next block (little-endian wire encoding).
    pub target: U256Bytes,
    /// Target of the current tip header.
    pub tip_target: U256Bytes,
    pub g: Hash,
    pub g_pool1: DigestV1,
    pub state_root: Hash,
    pub commitment_root: DigestV1,
    pub commitment_count: u64,
    pub nullifier_count: u64,
    pub anchor_ring_root: Hash,
    pub exit_claim_count: u64,
    pub pool_version: u8,
    pub supply: SupplyData,
    pub prune: PruneInfo,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerDirection {
    Inbound,
    Outbound,
}

/// A peer snapshot. `stem_owner` is internal routing state and is **never**
/// serialized: the `getpeerinfo` formatter only emits `PeerInfoPublic`-shaped
/// fields and the serializer for this type is intentionally not derived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerView {
    pub id: u64,
    pub addr: String,
    pub direction: PeerDirection,
    pub transport: String,
    pub subver: Option<String>,
    pub height: Option<u64>,
    pub last_seen: u64,
    pub connected: bool,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    /// Sensitive Dandelion++ stem routing state. Never expose through RPC.
    pub stem_owner: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MempoolStats {
    pub accepted: usize,
    pub pending: usize,
    pub queued: usize,
    pub in_flight: usize,
    pub orphans: usize,
    pub receipts: usize,
    pub tracked_peers: usize,
    pub accepted_bytes: usize,
    pub pending_bytes: usize,
    pub max_transactions: usize,
    pub max_bytes: usize,
    pub total_fees: u128,
    pub min_fee: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TxStatus {
    Accepted,
    Queued,
    Duplicate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TxRelayPath {
    Stem,
    Fluff,
    None,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendRawTxResult {
    pub txid: Hash,
    pub status: TxStatus,
    pub relay: TxRelayPath,
}

/// How a `submitblock` candidate was classified by the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SubmitBlockStatus {
    /// Extended the canonical tip.
    Connected,
    /// Triggered a strictly-better-chain reorg and is the new canonical tip.
    Reorged,
    /// Valid side-chain block stored for a future heavier-work switch.
    SideChain,
    /// Valid block whose parent is not known yet; stored as an orphan.
    Orphan,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitBlockResult {
    pub block_id: Hash,
    pub height: u64,
    pub state_root: Hash,
    pub cumulative_work: U256Bytes,
    pub compact_relay: bool,
    pub status: SubmitBlockStatus,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockTemplateData {
    /// Header skeleton with `nonce = 0` and the real target/roots/tx_root.
    pub header: Header,
    pub coinbase: CoinbaseV1,
    /// Complete canonical `BlockBody` encoding with nonce zero. A miner only
    /// changes the header nonce (bytes `180..188`) and submits these bytes.
    pub block_skeleton: Vec<u8>,
    pub txids: Vec<Hash>,
    pub g_pool1: DigestV1,
    pub fees_total: u64,
    pub subsidy: u64,
    pub regular_count: usize,
    pub selected_bytes: usize,
    pub max_regular_txs: usize,
    pub max_block_bytes: usize,
}

/// A decoded block body. `proofs_present` is false for a proof-stripped body;
/// `raw` is present only for a complete canonical `BlockBody` encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockData {
    pub header: Header,
    pub coinbase: Option<CoinbaseV1>,
    pub transactions: Vec<BlockTransaction>,
    pub proofs_present: bool,
    pub raw: Option<Vec<u8>>,
    pub g_pool1: DigestV1,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrippedRangeData {
    pub tip_height: u64,
    pub pruned_below: u64,
    pub mode: PruneKind,
    pub blocks: Vec<BlockData>,
    /// Height of the next unreturned block, if any.
    pub next_height: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitmentPathData {
    pub index: u64,
    pub leaf: DigestV1,
    pub path: Vec<DigestV1>,
    pub root: DigestV1,
    pub leaf_count: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorRootEntry {
    pub height: u64,
    pub root: DigestV1,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorRootsData {
    pub tip_height: u64,
    pub anchor_window: u64,
    pub from_height: u64,
    pub to_height: u64,
    pub roots: Vec<AnchorRootEntry>,
    pub complete: bool,
}

/// The complete RPC surface. All methods return bounded errors; they must not
/// panic on untrusted arguments (the HTTP layer additionally catches panics).
pub trait RpcBackend: Send + Sync {
    fn get_blockchain_info(&self) -> Result<BlockchainInfo, RpcError>;
    fn get_peer_info(&self) -> Result<Vec<PeerView>, RpcError>;
    fn get_mempool_info(&self) -> Result<MempoolStats, RpcError>;

    /// Header-only lookup used by `getblockheader`. Headers survive every
    /// prune mode, so this must succeed even where the body is pruned. The
    /// default delegates to `get_block_data`; nodes with pruned bodies override
    /// it using their header index.
    fn get_header(&self, selector: BlockSelector) -> Result<Header, RpcError> {
        self.get_block_data(selector).map(|data| data.header)
    }

    /// Full or proof-stripped block for `getblock` verbosity 1/2. Implementations
    /// return `Pruned` when no body is retained. For Consensus-pruned heights
    /// this is `Pruned`; for Proofs-pruned heights a stripped body is returned.
    fn get_block_data(&self, selector: BlockSelector) -> Result<BlockData, RpcError>;

    /// Canonical `BlockBody` bytes for `getblock` verbosity 0. `Pruned` when the
    /// full body (including proofs) is not retained.
    fn get_block_raw(&self, selector: BlockSelector) -> Result<Vec<u8>, RpcError>;

    /// Admit a canonical raw transaction and relay it on the Dandelion stem.
    fn send_raw_transaction(&self, raw: &[u8]) -> Result<SendRawTxResult, RpcError>;

    /// Light-wallet/privacy sync: header, coinbase and regular transaction
    /// statements/ciphertexts **without proofs**. Consensus mode explicitly
    /// rejects this privacy-sync surface with `Pruned`.
    fn get_stripped_block(&self, selector: BlockSelector) -> Result<BlockData, RpcError>;

    /// Bounded range form. `count` is validated by the RPC layer to `1..=64`.
    fn get_stripped_block_range(
        &self,
        start_height: u64,
        count: u32,
    ) -> Result<StrippedRangeData, RpcError>;

    fn get_commitment_path(&self, index: u64) -> Result<CommitmentPathData, RpcError>;

    /// Current anchor window roots. `from_height == None` means the oldest
    /// height in the window; `count == None` means the whole window (bounded to
    /// `gram_pow::ANCHOR_WINDOW`).
    fn get_anchor_roots(
        &self,
        from_height: Option<u64>,
        count: Option<u32>,
    ) -> Result<AnchorRootsData, RpcError>;

    /// Build a canonical next-block template from 1..=128 payout outputs,
    /// selecting at most 16 accepted mempool transactions within 8 MiB.
    fn get_block_template(
        &self,
        payouts: &[CoinbaseOutputV1],
    ) -> Result<BlockTemplateData, RpcError>;

    /// Strictly validate and connect one canonical block, then announce it on
    /// the compact-relay path. Never on partial state.
    fn submit_block(&self, raw: &[u8]) -> Result<SubmitBlockResult, RpcError>;
}

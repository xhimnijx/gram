//! Versioned redb schema.  Table names carry `/v1/`; all values are canonical
//! binary owned by `gram-storage` and are never human-readable JSON.

use redb::TableDefinition;

pub type BytesTable = TableDefinition<'static, &'static [u8], &'static [u8]>;

pub const TABLE_META: BytesTable = TableDefinition::new("gram/v2/meta");
pub const TABLE_HEADERS: BytesTable = TableDefinition::new("gram/v2/headers");
pub const TABLE_BLOCKS: BytesTable = TableDefinition::new("gram/v2/blocks");
pub const TABLE_WORK: BytesTable = TableDefinition::new("gram/v2/cumulative_work");
pub const TABLE_COMMITMENT_LEAVES: BytesTable = TableDefinition::new("gram/v2/commitment_leaves");
pub const TABLE_COMMITMENT_NODES: BytesTable = TableDefinition::new("gram/v2/commitment_nodes");
pub const TABLE_COMMITMENT_FRONTIER: BytesTable =
    TableDefinition::new("gram/v2/commitment_frontier");
pub const TABLE_COMMITMENT_INDEX: BytesTable = TableDefinition::new("gram/v2/commitment_index");
pub const TABLE_NULLIFIERS: BytesTable = TableDefinition::new("gram/v2/nullifiers");
pub const TABLE_SMT_NODES: BytesTable = TableDefinition::new("gram/v2/smt_nodes");
pub const TABLE_ANCHORS: BytesTable = TableDefinition::new("gram/v2/anchors");
pub const TABLE_IMMATURE: BytesTable = TableDefinition::new("gram/v2/immature");
pub const TABLE_EXIT_CLAIMS: BytesTable = TableDefinition::new("gram/v2/exit_claims");
pub const TABLE_VERIFIED_PROOFS: BytesTable =
    TableDefinition::new("gram/v2/verified_proofs");
pub const TABLE_UNDO: BytesTable = TableDefinition::new("gram/v2/undo");
pub const TABLE_REORG_JOURNAL: BytesTable = TableDefinition::new("gram/v2/reorg_journal");
/// V1-5 additive tables.  Existing rows/encodings are unchanged.
pub const TABLE_BLOCKS_STRIPPED: BytesTable = TableDefinition::new("gram/v2/blocks_stripped");
pub const TABLE_IMMATURE_INDEX: BytesTable = TableDefinition::new("gram/v2/immature_index");
pub const TABLE_CONFIRMED_TXIDS: BytesTable = TableDefinition::new("gram/v2/confirmed_txids");
pub const TABLE_CANONICAL_HEIGHT: BytesTable = TableDefinition::new("gram/v2/canonical_height");

/// Numeric ids are used inside `Pending`/`BeforeImage`; they are a stable part
/// of the undo format (changing them is a schema version bump).
pub const ID_META: u8 = 0;
pub const ID_COMMITMENT_LEAVES: u8 = 1;
pub const ID_COMMITMENT_NODES: u8 = 2;
pub const ID_COMMITMENT_FRONTIER: u8 = 3;
pub const ID_COMMITMENT_INDEX: u8 = 4;
pub const ID_NULLIFIERS: u8 = 5;
pub const ID_SMT_NODES: u8 = 6;
pub const ID_ANCHORS: u8 = 7;
pub const ID_IMMATURE: u8 = 8;
pub const ID_EXIT_CLAIMS: u8 = 9;
pub const ID_HEADERS: u8 = 10;
pub const ID_BLOCKS: u8 = 11;
pub const ID_WORK: u8 = 12;
pub const ID_VERIFIED_PROOFS: u8 = 13;
pub const ID_UNDO: u8 = 14;
pub const ID_REORG_JOURNAL: u8 = 15;
pub const ID_IMMATURE_INDEX: u8 = 16;
pub const ID_CONFIRMED_TXIDS: u8 = 17;
pub const ID_CANONICAL_HEIGHT: u8 = 18;
pub const ID_BLOCKS_STRIPPED: u8 = 19;

pub const ALL_TABLES: [BytesTable; 20] = [
    TABLE_META,
    TABLE_HEADERS,
    TABLE_BLOCKS,
    TABLE_WORK,
    TABLE_COMMITMENT_LEAVES,
    TABLE_COMMITMENT_NODES,
    TABLE_COMMITMENT_FRONTIER,
    TABLE_COMMITMENT_INDEX,
    TABLE_NULLIFIERS,
    TABLE_SMT_NODES,
    TABLE_ANCHORS,
    TABLE_IMMATURE,
    TABLE_EXIT_CLAIMS,
    TABLE_VERIFIED_PROOFS,
    TABLE_UNDO,
    TABLE_REORG_JOURNAL,
    TABLE_BLOCKS_STRIPPED,
    TABLE_IMMATURE_INDEX,
    TABLE_CONFIRMED_TXIDS,
    TABLE_CANONICAL_HEIGHT,
];

pub fn table_for_id(id: u8) -> Option<BytesTable> {
    match id {
        ID_META => Some(TABLE_META),
        ID_COMMITMENT_LEAVES => Some(TABLE_COMMITMENT_LEAVES),
        ID_COMMITMENT_NODES => Some(TABLE_COMMITMENT_NODES),
        ID_COMMITMENT_FRONTIER => Some(TABLE_COMMITMENT_FRONTIER),
        ID_COMMITMENT_INDEX => Some(TABLE_COMMITMENT_INDEX),
        ID_NULLIFIERS => Some(TABLE_NULLIFIERS),
        ID_SMT_NODES => Some(TABLE_SMT_NODES),
        ID_ANCHORS => Some(TABLE_ANCHORS),
        ID_IMMATURE => Some(TABLE_IMMATURE),
        ID_EXIT_CLAIMS => Some(TABLE_EXIT_CLAIMS),
        ID_HEADERS => Some(TABLE_HEADERS),
        ID_BLOCKS => Some(TABLE_BLOCKS),
        ID_WORK => Some(TABLE_WORK),
        ID_VERIFIED_PROOFS => Some(TABLE_VERIFIED_PROOFS),
        ID_UNDO => Some(TABLE_UNDO),
        ID_REORG_JOURNAL => Some(TABLE_REORG_JOURNAL),
        ID_IMMATURE_INDEX => Some(TABLE_IMMATURE_INDEX),
        ID_CONFIRMED_TXIDS => Some(TABLE_CONFIRMED_TXIDS),
        ID_CANONICAL_HEIGHT => Some(TABLE_CANONICAL_HEIGHT),
        ID_BLOCKS_STRIPPED => Some(TABLE_BLOCKS_STRIPPED),
        _ => None,
    }
}

/// True for tables whose rows participate in undo before-images.  Persistent
/// chain data (headers/blocks/work/proofs/undo/journal) deliberately persists
/// disconnected branch data.
pub fn is_state_table(id: u8) -> bool {
    id <= ID_EXIT_CLAIMS || matches!(id, ID_IMMATURE_INDEX | ID_CONFIRMED_TXIDS | ID_CANONICAL_HEIGHT)
}

// Meta keys.  The values are canonical little-endian/binary blobs.
pub const M_SCHEMA_VERSION: &[u8] = b"schema.version";
pub const M_NETWORK_G: &[u8] = b"network.g";
pub const M_EMPTY_STATE_ROOT: &[u8] = b"empty_state_root";
pub const M_GENESIS_ID: &[u8] = b"genesis.id";
pub const M_GENESIS_TIME: &[u8] = b"genesis.time";
pub const M_GENESIS_NONCE: &[u8] = b"genesis.nonce";
pub const M_TIP_HEIGHT: &[u8] = b"tip.height";
pub const M_TIP_ID: &[u8] = b"tip.id";
pub const M_TIP_STATE_ROOT: &[u8] = b"tip.state_root";
pub const M_TIP_WORK: &[u8] = b"tip.work";
pub const M_BLOCK1_TIMESTAMP: &[u8] = b"block1.timestamp";
/// Human-readable cause of the target validation failure while a poison-abort
/// journal is active.  Cleared in the same transaction as the journal.
pub const M_REORG_ABORT_REASON: &[u8] = b"reorg.abort_reason";
pub const M_COMMITMENT_COUNT: &[u8] = b"commitment.count";
pub const M_COMMITMENT_FRONTIER: &[u8] = b"commitment.frontier";
pub const M_COMMITMENT_ROOT: &[u8] = b"commitment.root";
pub const M_NULLIFIER_ROOT: &[u8] = b"nullifier.root";
pub const M_NULLIFIER_ROOT_REF: &[u8] = b"nullifier.rootref";
pub const M_NULLIFIER_COUNT: &[u8] = b"nullifier.count";
pub const M_ANCHOR_RING_ROOT: &[u8] = b"anchor.ring_root";
pub const M_IMMATURE_ROOT: &[u8] = b"immature.root";
pub const M_EXIT_LEDGER_ROOT: &[u8] = b"exit.ledger_root";
pub const M_EXIT_CLAIM_COUNT: &[u8] = b"exit.claim_count";
pub const M_EXIT_FRONTIER: &[u8] = b"exit.frontier";
pub const M_SUPPLY_SUBSIDY_ISSUED: &[u8] = b"supply.subsidy_issued";
pub const M_SUPPLY_COINBASE_VALUE: &[u8] = b"supply.coinbase_value";
pub const M_SUPPLY_FEES_CHARGED: &[u8] = b"supply.fees_charged";
pub const M_SUPPLY_FEES_REMINTED: &[u8] = b"supply.fees_reminted";
pub const M_SUPPLY_EXIT_CLAIMS: &[u8] = b"supply.exit_claims";
pub const M_SUPPLY_BURNED: &[u8] = b"supply.burned";
pub const M_POOL_VERSION: &[u8] = b"pool.version";
pub const M_PRUNE_MODE: &[u8] = b"prune.mode";
pub const M_PRUNED_BELOW: &[u8] = b"pruned_below";

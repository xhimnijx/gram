//! Canonical binary types owned by `gram-storage`.
//!
//! Every integer in a structure encoding is little-endian unless the structure
//! comment says otherwise.  Hash/domain formulas that mention a big-endian
//! depth or index keep that order explicitly.

use gram_note::note_commitment;
use gram_pow::{
    CoinbaseV1, ExitOpening, Header, CIPHERTEXT_LEN, COINBASE_V1_LEN, HEADER_LEN,
    MAX_BLOCK_BYTES, MAX_REGULAR_TXS,
};
use gram_tx::Transaction;
use gram_types::Hash;
use sha2::{Digest, Sha512};

use crate::StorageError;

pub type U256Bytes = [u8; 32];

pub const STORAGE_FORMAT_VERSION: u32 = 1;
pub const RECORD_VERSION: u8 = 1;
const UNDO_MAGIC: &[u8; 8] = b"GRAMUNDO";
const JOURNAL_MAGIC: &[u8; 8] = b"GRAMJRNL";

pub(crate) fn codec<T>(message: impl Into<String>) -> Result<T, StorageError> {
    Err(StorageError::Codec(message.into()))
}

pub(crate) struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub(crate) fn take(&mut self, count: usize) -> Result<&'a [u8], StorageError> {
        if count > self.remaining() {
            return codec("truncated canonical encoding");
        }
        let out = &self.data[self.pos..self.pos + count];
        self.pos += count;
        Ok(out)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, StorageError> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, StorageError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, StorageError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, StorageError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    pub(crate) fn hash(&mut self) -> Result<Hash, StorageError> {
        Ok(self.take(64)?.try_into().unwrap())
    }

    pub(crate) fn bytes(&mut self) -> Result<Vec<u8>, StorageError> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    /// Read a `u32` vector count and reject it before the caller reserves a
    /// buffer when the remaining payload cannot possibly hold that many
    /// minimum-size elements.  This prevents a corrupt undo payload from
    /// requesting a multi-gigabyte allocation before the bounds check fails.
    pub(crate) fn bounded_count(
        &mut self,
        min_bytes_per_element: usize,
        what: &str,
    ) -> Result<usize, StorageError> {
        let count = self.u32()? as usize;
        let remaining = self.remaining();
        if min_bytes_per_element == 0 || count > remaining / min_bytes_per_element {
            return codec(format!(
                "{what} count {count} cannot fit in the remaining {remaining} payload bytes"
            ));
        }
        Ok(count)
    }

    pub(crate) fn finish(&self) -> Result<(), StorageError> {
        if self.remaining() != 0 {
            return codec("trailing bytes in canonical encoding");
        }
        Ok(())
    }
}

pub(crate) fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

pub(crate) fn put_opt_bytes(out: &mut Vec<u8>, value: &Option<Vec<u8>>) {
    match value {
        None => out.push(0),
        Some(bytes) => {
            out.push(1);
            put_bytes(out, bytes);
        }
    }
}

pub(crate) fn get_opt_bytes(r: &mut Reader<'_>) -> Result<Option<Vec<u8>>, StorageError> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(r.bytes()?)),
        _ => codec("invalid option tag"),
    }
}

/// SHA-512 tag over `magic || version || payload_len || payload`.
pub(crate) fn seal_record(magic: &[u8; 8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 1 + 4 + payload.len() + 64);
    out.extend_from_slice(magic);
    out.push(RECORD_VERSION);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    let tag = Sha512::digest(&out);
    out.extend_from_slice(&tag);
    out
}

pub(crate) fn open_record<'a>(
    bytes: &'a [u8],
    magic: &[u8; 8],
) -> Result<&'a [u8], StorageError> {
    if bytes.len() < 8 + 1 + 4 + 64 {
        return codec("sealed record too short");
    }
    if &bytes[..8] != magic {
        return codec("sealed record magic mismatch");
    }
    if bytes[8] != RECORD_VERSION {
        return codec("unsupported sealed record version");
    }
    let payload_len = u32::from_le_bytes(bytes[9..13].try_into().unwrap()) as usize;
    let expected_len = 13usize
        .checked_add(payload_len)
        .and_then(|v| v.checked_add(64))
        .ok_or_else(|| StorageError::Codec("sealed length overflow".into()))?;
    if bytes.len() != expected_len {
        return codec("sealed record length mismatch");
    }
    let tag_at = 13 + payload_len;
    let expected = Sha512::digest(&bytes[..tag_at]);
    if expected.as_slice() != &bytes[tag_at..] {
        return codec("sealed record SHA-512 checksum mismatch");
    }
    Ok(&bytes[13..tag_at])
}

// ---------------------------------------------------------------------------
// Transactions and blocks
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TxKind {
    Normal = 0,
    TurnstileExit = 1,
}

impl TxKind {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Normal),
            1 => Some(Self::TurnstileExit),
            _ => None,
        }
    }
}

/// One regular transaction plus the protocol-selected kind/openings.  `Normal`
/// carries no openings; `TurnstileExit` always carries the two public openings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockTransaction {
    pub tx: Transaction,
    pub kind: TxKind,
    pub exit_openings: Option<[ExitOpening; 2]>,
}

impl BlockTransaction {
    pub fn normal(tx: Transaction) -> Self {
        Self {
            tx,
            kind: TxKind::Normal,
            exit_openings: None,
        }
    }

    pub fn turnstile_exit(tx: Transaction, openings: [ExitOpening; 2]) -> Self {
        Self {
            tx,
            kind: TxKind::TurnstileExit,
            exit_openings: Some(openings),
        }
    }

    /// Canonical storage record: `kind || tx.encode() || [openings]`.
    fn encode_record(&self) -> Result<Vec<u8>, StorageError> {
        let mut out = Vec::with_capacity(1 + gram_tx::TX_FIXED_OVERHEAD + 4 + self.tx.proof.len() + 272);
        out.push(self.kind as u8);
        out.extend_from_slice(&self.tx.encode());
        match (self.kind, &self.exit_openings) {
            (TxKind::Normal, None) => {}
            (TxKind::TurnstileExit, Some(openings)) => {
                out.extend_from_slice(&gram_pow::encode_exit_openings(openings));
            }
            _ => return codec("transaction kind and openings are inconsistent"),
        }
        Ok(out)
    }

    fn decode_record(record: &[u8]) -> Result<Self, StorageError> {
        if record.is_empty() {
            return codec("empty transaction record");
        }
        let kind = TxKind::from_u8(record[0])
            .ok_or_else(|| StorageError::Codec("unknown transaction kind".into()))?;
        match kind {
            TxKind::Normal => {
                if record.len() < 2 {
                    return codec("truncated Normal transaction");
                }
                let tx = Transaction::decode(&record[1..])
                    .map_err(|error| StorageError::Codec(format!("transaction decode: {error}")))?;
                Ok(Self::normal(tx))
            }
            TxKind::TurnstileExit => {
                if record.len() < 1 + 272 {
                    return codec("truncated TurnstileExit transaction");
                }
                let split = record.len() - 272;
                let tx = Transaction::decode(&record[1..split])
                    .map_err(|error| StorageError::Codec(format!("transaction decode: {error}")))?;
                let openings = gram_pow::decode_exit_openings(&record[split..])
                    .map_err(|error| StorageError::Codec(format!("exit openings: {error}")))?;
                Ok(Self::turnstile_exit(tx, openings))
            }
        }
    }
}

/// The canonical block as stored by this crate.  A genesis block is exactly its
/// 316-byte header.  For height > 0 the storage encoding is
/// `header || coinbase || tx_count:u8 || (record_len:u32 || record)[tx_count]`.
/// The record framing is storage-local because the A2 wire format for the
/// kind/openings extension is not fixed by the frozen statement or guest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockBody {
    pub header: Header,
    pub coinbase: Option<CoinbaseV1>,
    pub transactions: Vec<BlockTransaction>,
}

impl BlockBody {
    pub fn genesis(header: Header) -> Self {
        Self {
            header,
            coinbase: None,
            transactions: Vec::new(),
        }
    }

    pub fn regular_txids(&self) -> Vec<Hash> {
        self.transactions.iter().map(|tx| tx.tx.txid()).collect()
    }

    /// IDs in the exact tx-Merkle leaf order: coinbase first, then regular txs.
    pub fn txids_in_block_order(&self) -> Vec<Hash> {
        let mut ids = Vec::with_capacity(self.transactions.len() + 1);
        if let Some(coinbase) = &self.coinbase {
            ids.push(coinbase.coinbase_id());
        }
        ids.extend(self.regular_txids());
        ids
    }

    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        if self.header.height == 0 {
            if self.coinbase.is_some() || !self.transactions.is_empty() {
                return codec("genesis body must contain only the header");
            }
            return Ok(self.header.encode().to_vec());
        }
        if self.coinbase.is_none() {
            return codec("non-genesis block is missing its coinbase");
        }
        if self.transactions.len() > MAX_REGULAR_TXS {
            return codec("too many regular transactions");
        }
        let mut out = Vec::new();
        out.extend_from_slice(&self.header.encode());
        out.extend_from_slice(&self.coinbase.as_ref().unwrap().encode());
        out.push(self.transactions.len() as u8);
        for tx in &self.transactions {
            let record = tx.encode_record()?;
            out.extend_from_slice(&(record.len() as u32).to_le_bytes());
            out.extend_from_slice(&record);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() > MAX_BLOCK_BYTES {
            return codec(format!(
                "block body is {} bytes, above MAX_BLOCK_BYTES ({MAX_BLOCK_BYTES})",
                bytes.len()
            ));
        }
        if bytes.len() == HEADER_LEN {
            let header = Header::decode(bytes)
                .map_err(|error| StorageError::Codec(format!("header decode: {error}")))?;
            if header.height != 0 {
                return codec("non-genesis block has no coinbase");
            }
            return Ok(Self::genesis(header));
        }
        let fixed = HEADER_LEN + COINBASE_V1_LEN + 1;
        if bytes.len() < fixed {
            return codec("truncated block body");
        }
        let header = Header::decode(&bytes[..HEADER_LEN])
            .map_err(|error| StorageError::Codec(format!("header decode: {error}")))?;
        if header.height == 0 {
            return codec("genesis body must be exactly its header");
        }
        let coinbase = CoinbaseV1::decode(&bytes[HEADER_LEN..HEADER_LEN + COINBASE_V1_LEN])
            .map_err(|error| StorageError::Codec(format!("coinbase decode: {error}")))?;
        let tx_count = bytes[HEADER_LEN + COINBASE_V1_LEN] as usize;
        if tx_count > MAX_REGULAR_TXS {
            return codec("too many regular transactions");
        }
        let mut reader = Reader::new(&bytes[fixed..]);
        let mut transactions = Vec::with_capacity(tx_count);
        for _ in 0..tx_count {
            let record_len = reader.u32()? as usize;
            let record = reader.take(record_len)?;
            transactions.push(BlockTransaction::decode_record(record)?);
        }
        reader.finish()?;
        Ok(Self {
            header,
            coinbase: Some(coinbase),
            transactions,
        })
    }
}

// ---------------------------------------------------------------------------
// Supply and public state
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SupplyCounters {
    pub subsidy_issued: u128,
    pub coinbase_value: u128,
    pub fees_charged: u128,
    pub fees_reminted: u128,
    pub exit_claims: u128,
    pub burned: u128,
}

impl SupplyCounters {
    pub const ENCODED_LEN: usize = 6 * 16;

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..16].copy_from_slice(&self.subsidy_issued.to_le_bytes());
        out[16..32].copy_from_slice(&self.coinbase_value.to_le_bytes());
        out[32..48].copy_from_slice(&self.fees_charged.to_le_bytes());
        out[48..64].copy_from_slice(&self.fees_reminted.to_le_bytes());
        out[64..80].copy_from_slice(&self.exit_claims.to_le_bytes());
        out[80..96].copy_from_slice(&self.burned.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() != Self::ENCODED_LEN {
            return codec("supply counters have wrong length");
        }
        Ok(Self {
            subsidy_issued: u128::from_le_bytes(bytes[0..16].try_into().unwrap()),
            coinbase_value: u128::from_le_bytes(bytes[16..32].try_into().unwrap()),
            fees_charged: u128::from_le_bytes(bytes[32..48].try_into().unwrap()),
            fees_reminted: u128::from_le_bytes(bytes[48..64].try_into().unwrap()),
            exit_claims: u128::from_le_bytes(bytes[64..80].try_into().unwrap()),
            burned: u128::from_le_bytes(bytes[80..96].try_into().unwrap()),
        })
    }

    pub fn active_and_immature_pool_value(&self) -> Option<u128> {
        self.coinbase_value
            .checked_sub(self.fees_charged)?
            .checked_sub(self.exit_claims)
    }

    pub fn total_supply(&self, pool_value: u128) -> Option<u128> {
        pool_value
            .checked_add(self.exit_claims)?
            .checked_add(self.burned)
    }

    /// Checked-arithmetic conservation law of spec section 4.5.  `burned` is
    /// structurally zero in pool_v0; the field is retained for a future rule.
    pub fn check_invariant(&self) -> Result<u128, StorageError> {
        if self.burned != 0 {
            return Err(StorageError::SupplyInvariant(
                "burned must be zero in pool_v0".into(),
            ));
        }
        if self.fees_reminted != self.fees_charged {
            return Err(StorageError::SupplyInvariant(
                "fees_reminted != fees_charged".into(),
            ));
        }
        let pool = self
            .active_and_immature_pool_value()
            .ok_or_else(|| StorageError::SupplyInvariant("negative pool value".into()))?;
        let total = self
            .total_supply(pool)
            .ok_or_else(|| StorageError::SupplyInvariant("total supply overflow".into()))?;
        if total != self.subsidy_issued {
            return Err(StorageError::SupplyInvariant(format!(
                "total supply {total} != subsidy issued {}",
                self.subsidy_issued
            )));
        }
        let entered = self
            .subsidy_issued
            .checked_add(self.fees_reminted)
            .ok_or_else(|| StorageError::SupplyInvariant("entered overflow".into()))?;
        if self.coinbase_value != entered {
            return Err(StorageError::SupplyInvariant(
                "coinbase_value != subsidy_issued + fees_reminted".into(),
            ));
        }
        if self.exit_claims > self.subsidy_issued {
            return Err(StorageError::SupplyInvariant(
                "exit claims exceed issued supply".into(),
            ));
        }
        Ok(pool)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tip {
    pub height: u64,
    pub block_id: Hash,
    pub state_root: Hash,
    pub cumulative_work: U256Bytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateInfo {
    pub height: u64,
    pub tip_block_id: Hash,
    pub state_root: Hash,
    pub cumulative_work: U256Bytes,
    pub commitment_root: Hash,
    pub commitment_leaf_count: u64,
    pub nullifier_root: Hash,
    pub nullifier_count: u64,
    pub nullifier_smt_nodes: u64,
    pub anchor_ring_root: Hash,
    pub immature_queue_root: Hash,
    pub exit_ledger_root: Hash,
    pub exit_claim_count: u64,
    pub pool_version: u8,
    pub supply: SupplyCounters,
    pub active_and_immature_pool_value: u128,
    pub total_supply: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitClaim {
    pub txid: Hash,
    pub height: u64,
    pub v0: u64,
    pub v1: u64,
    pub exit_value: u64,
    pub openings_digest: Hash,
    pub nf0: Hash,
    pub nf1: Hash,
}

impl ExitClaim {
    pub const EMPTY_LEN: usize = 1 + 64 + 32 + 3 * 64;

    pub fn from_openings(
        txid: Hash,
        height: u64,
        openings: &[ExitOpening; 2],
        exit_value: u64,
        nf0: Hash,
        nf1: Hash,
    ) -> Self {
        Self {
            txid,
            height,
            v0: openings[0].value,
            v1: openings[1].value,
            exit_value,
            openings_digest: gram_pow::exit_openings_digest(openings),
            nf0,
            nf1,
        }
    }

    /// `version=1 || txid || height || v0 || v1 || exit_value || digest || nf0 || nf1`.
    /// This exact encoding is also the preimage of the exit-ledger leaf.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::EMPTY_LEN);
        out.push(1u8);
        out.extend_from_slice(&self.txid);
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.v0.to_le_bytes());
        out.extend_from_slice(&self.v1.to_le_bytes());
        out.extend_from_slice(&self.exit_value.to_le_bytes());
        out.extend_from_slice(&self.openings_digest);
        out.extend_from_slice(&self.nf0);
        out.extend_from_slice(&self.nf1);
        debug_assert_eq!(out.len(), Self::EMPTY_LEN);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() != Self::EMPTY_LEN || bytes[0] != 1 {
            return codec("invalid canonical ExitClaim");
        }
        let mut r = Reader::new(&bytes[1..]);
        let claim = Self {
            txid: r.hash()?,
            height: r.u64()?,
            v0: r.u64()?,
            v1: r.u64()?,
            exit_value: r.u64()?,
            openings_digest: r.hash()?,
            nf0: r.hash()?,
            nf1: r.hash()?,
        };
        r.finish()?;
        Ok(claim)
    }
}

// ---------------------------------------------------------------------------
// Reorg journal
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ReorgPhase {
    Disconnecting = 0,
    Connecting = 1,
    /// A target block failed deterministic contextual validation after zero
    /// or more target blocks were already attached.  Roll the partial target
    /// back one committed block at a time until the common ancestor is reached.
    AbortDisconnecting = 2,
    /// Reattach the original persisted canonical branch from the common
    /// ancestor back to `from_tip` after the poisoned target was unwound.
    AbortReattaching = 3,
}

impl ReorgPhase {
    fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Disconnecting),
            1 => Some(Self::Connecting),
            2 => Some(Self::AbortDisconnecting),
            3 => Some(Self::AbortReattaching),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReorgJournal {
    /// Tip when the reorg was first planned.
    pub from_tip: Hash,
    /// Final tip of the selected branch.
    pub target_tip: Hash,
    /// Canonical ancestor to restore before attaching the target branch.
    pub common_ancestor: Hash,
    /// Last fully applied tip (a cursor into the rollback/attach plan).
    pub cursor: Hash,
    pub phase: ReorgPhase,
}

impl ReorgJournal {
    pub fn encode_checked(&self) -> Vec<u8> {
        let mut payload = Vec::with_capacity(4 * 64 + 1);
        payload.extend_from_slice(&self.from_tip);
        payload.extend_from_slice(&self.target_tip);
        payload.extend_from_slice(&self.common_ancestor);
        payload.extend_from_slice(&self.cursor);
        payload.push(self.phase as u8);
        seal_record(JOURNAL_MAGIC, &payload)
    }

    pub fn decode_checked(bytes: &[u8]) -> Result<Self, StorageError> {
        let payload = open_record(bytes, JOURNAL_MAGIC)
            .map_err(|error| StorageError::CorruptJournal(error.to_string()))?;
        let mut r = Reader::new(payload);
        let journal = Self {
            from_tip: r.hash()?,
            target_tip: r.hash()?,
            common_ancestor: r.hash()?,
            cursor: r.hash()?,
            phase: ReorgPhase::from_u8(r.u8()?)
                .ok_or_else(|| StorageError::CorruptJournal("unknown phase".into()))?,
        };
        r.finish()
            .map_err(|error| StorageError::CorruptJournal(error.to_string()))?;
        Ok(journal)
    }
}

// ---------------------------------------------------------------------------
// Undo block
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawBefore {
    pub key: Vec<u8>,
    pub prior: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorSlotBefore {
    pub slot: u16,
    pub prior: Option<Hash>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImmatureBucketBefore {
    pub bucket: u8,
    pub prior: Option<[Hash; 2]>,
}

/// One before-image of a state table row.  `table` is the numeric schema table
/// id from `schema` (only state tables 0..=9 occur here).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BeforeImage {
    pub table: u8,
    pub key: Vec<u8>,
    pub prior: Option<Vec<u8>>,
}

/// Everything needed to revert one block without replay and without consulting
/// the block body.  `state_before` is a full row-level before-image of every
/// state-table write in the block; the structured fields mirror the audit
/// requirements of spec section 5.4.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndoBlock {
    pub block_id: Hash,
    pub block_height: u64,
    pub prior_tip: Hash,
    pub prior_height: u64,
    pub prior_cumulative_work: U256Bytes,
    pub prior_state_root: Hash,
    pub prior_commitment_leaf_count: u64,
    pub prior_commitment_frontier: [Hash; 32],
    pub prior_commitment_root: Hash,
    pub prior_nullifier_root: Hash,
    pub prior_nullifier_root_ref: Vec<u8>,
    pub nullifiers_added: Vec<Hash>,
    pub nullifier_nodes_before: Vec<RawBefore>,
    pub prior_anchor_ring_root: Hash,
    pub anchor_slots_before: Vec<AnchorSlotBefore>,
    pub prior_immature_root: Hash,
    pub immature_buckets_before: Vec<ImmatureBucketBefore>,
    pub prior_exit_ledger_root: Hash,
    pub prior_exit_claim_count: u64,
    pub prior_exit_frontier: [Hash; 32],
    pub exit_claims_added: Vec<Hash>,
    pub prior_supply: SupplyCounters,
    pub prior_pool_version: u8,
    pub activated_leaves: Vec<Hash>,
    pub state_before: Vec<BeforeImage>,
}

impl UndoBlock {
    fn encode_payload(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.block_id);
        out.extend_from_slice(&self.block_height.to_le_bytes());
        out.extend_from_slice(&self.prior_tip);
        out.extend_from_slice(&self.prior_height.to_le_bytes());
        out.extend_from_slice(&self.prior_cumulative_work);
        out.extend_from_slice(&self.prior_state_root);
        out.extend_from_slice(&self.prior_commitment_leaf_count.to_le_bytes());
        for hash in &self.prior_commitment_frontier {
            out.extend_from_slice(hash);
        }
        out.extend_from_slice(&self.prior_commitment_root);
        out.extend_from_slice(&self.prior_nullifier_root);
        put_bytes(&mut out, &self.prior_nullifier_root_ref);

        out.extend_from_slice(&(self.nullifiers_added.len() as u32).to_le_bytes());
        for hash in &self.nullifiers_added {
            out.extend_from_slice(hash);
        }
        out.extend_from_slice(&(self.nullifier_nodes_before.len() as u32).to_le_bytes());
        for item in &self.nullifier_nodes_before {
            put_bytes(&mut out, &item.key);
            put_opt_bytes(&mut out, &item.prior);
        }

        out.extend_from_slice(&self.prior_anchor_ring_root);
        out.extend_from_slice(&(self.anchor_slots_before.len() as u32).to_le_bytes());
        for item in &self.anchor_slots_before {
            out.extend_from_slice(&item.slot.to_le_bytes());
            match item.prior {
                None => out.push(0),
                Some(hash) => {
                    out.push(1);
                    out.extend_from_slice(&hash);
                }
            }
        }
        out.extend_from_slice(&self.prior_immature_root);
        out.extend_from_slice(&(self.immature_buckets_before.len() as u32).to_le_bytes());
        for item in &self.immature_buckets_before {
            out.push(item.bucket);
            match item.prior {
                None => out.push(0),
                Some(hashes) => {
                    out.push(1);
                    out.extend_from_slice(&hashes[0]);
                    out.extend_from_slice(&hashes[1]);
                }
            }
        }

        out.extend_from_slice(&self.prior_exit_ledger_root);
        out.extend_from_slice(&self.prior_exit_claim_count.to_le_bytes());
        for hash in &self.prior_exit_frontier {
            out.extend_from_slice(hash);
        }
        out.extend_from_slice(&(self.exit_claims_added.len() as u32).to_le_bytes());
        for hash in &self.exit_claims_added {
            out.extend_from_slice(hash);
        }
        out.extend_from_slice(&self.prior_supply.encode());
        out.push(self.prior_pool_version);

        out.extend_from_slice(&(self.activated_leaves.len() as u32).to_le_bytes());
        for hash in &self.activated_leaves {
            out.extend_from_slice(hash);
        }

        out.extend_from_slice(&(self.state_before.len() as u32).to_le_bytes());
        for item in &self.state_before {
            out.push(item.table);
            put_bytes(&mut out, &item.key);
            put_opt_bytes(&mut out, &item.prior);
        }
        out
    }

    fn decode_payload(payload: &[u8]) -> Result<Self, StorageError> {
        let mut r = Reader::new(payload);
        let block_id = r.hash()?;
        let block_height = r.u64()?;
        let prior_tip = r.hash()?;
        let prior_height = r.u64()?;
        let prior_cumulative_work: U256Bytes = r.take(32)?.try_into().unwrap();
        let prior_state_root = r.hash()?;
        let prior_commitment_leaf_count = r.u64()?;
        let mut prior_commitment_frontier = [[0u8; 64]; 32];
        for hash in &mut prior_commitment_frontier {
            *hash = r.hash()?;
        }
        let prior_commitment_root = r.hash()?;
        let prior_nullifier_root = r.hash()?;
        let prior_nullifier_root_ref = r.bytes()?;

        let nullifier_count = r.bounded_count(64, "nullifiers_added")?;
        let mut nullifiers_added = Vec::with_capacity(nullifier_count);
        for _ in 0..nullifier_count {
            nullifiers_added.push(r.hash()?);
        }
        let node_count = r.bounded_count(5, "nullifier_nodes_before")?;
        let mut nullifier_nodes_before = Vec::with_capacity(node_count);
        for _ in 0..node_count {
            nullifier_nodes_before.push(RawBefore {
                key: r.bytes()?,
                prior: get_opt_bytes(&mut r)?,
            });
        }

        let prior_anchor_ring_root = r.hash()?;
        let anchor_count = r.bounded_count(3, "anchor_slots_before")?;
        let mut anchor_slots_before = Vec::with_capacity(anchor_count);
        for _ in 0..anchor_count {
            let slot = r.u16()?;
            let prior = match r.u8()? {
                0 => None,
                1 => Some(r.hash()?),
                _ => return codec("invalid anchor before-image tag"),
            };
            anchor_slots_before.push(AnchorSlotBefore { slot, prior });
        }
        let prior_immature_root = r.hash()?;
        let immature_count = r.bounded_count(2, "immature_buckets_before")?;
        let mut immature_buckets_before = Vec::with_capacity(immature_count);
        for _ in 0..immature_count {
            let bucket = r.u8()?;
            let prior = match r.u8()? {
                0 => None,
                1 => Some([r.hash()?, r.hash()?]),
                _ => return codec("invalid immature before-image tag"),
            };
            immature_buckets_before.push(ImmatureBucketBefore { bucket, prior });
        }

        let prior_exit_ledger_root = r.hash()?;
        let prior_exit_claim_count = r.u64()?;
        let mut prior_exit_frontier = [[0u8; 64]; 32];
        for hash in &mut prior_exit_frontier {
            *hash = r.hash()?;
        }
        let exit_count = r.bounded_count(64, "exit_claims_added")?;
        let mut exit_claims_added = Vec::with_capacity(exit_count);
        for _ in 0..exit_count {
            exit_claims_added.push(r.hash()?);
        }
        let prior_supply = SupplyCounters::decode(r.take(SupplyCounters::ENCODED_LEN)?)?;
        let prior_pool_version = r.u8()?;

        let activated_count = r.bounded_count(64, "activated_leaves")?;
        let mut activated_leaves = Vec::with_capacity(activated_count);
        for _ in 0..activated_count {
            activated_leaves.push(r.hash()?);
        }

        let before_count = r.bounded_count(6, "state_before")?;
        let mut state_before = Vec::with_capacity(before_count);
        for _ in 0..before_count {
            state_before.push(BeforeImage {
                table: r.u8()?,
                key: r.bytes()?,
                prior: get_opt_bytes(&mut r)?,
            });
        }
        r.finish()?;
        Ok(Self {
            block_id,
            block_height,
            prior_tip,
            prior_height,
            prior_cumulative_work,
            prior_state_root,
            prior_commitment_leaf_count,
            prior_commitment_frontier,
            prior_commitment_root,
            prior_nullifier_root,
            prior_nullifier_root_ref,
            nullifiers_added,
            nullifier_nodes_before,
            prior_anchor_ring_root,
            anchor_slots_before,
            prior_immature_root,
            immature_buckets_before,
            prior_exit_ledger_root,
            prior_exit_claim_count,
            prior_exit_frontier,
            exit_claims_added,
            prior_supply,
            prior_pool_version,
            activated_leaves,
            state_before,
        })
    }

    /// Length-prefixed SHA-512-tagged canonical encoding.
    pub fn encode_checked(&self) -> Vec<u8> {
        seal_record(UNDO_MAGIC, &self.encode_payload())
    }

    /// Strictly decode and verify the integrity tag.  Any mismatch is
    /// `CorruptUndo`; callers must not guess or partially apply the result.
    pub fn decode_checked(bytes: &[u8]) -> Result<Self, StorageError> {
        let payload = open_record(bytes, UNDO_MAGIC).map_err(|error| {
            StorageError::CorruptUndo(format!("undo integrity check failed: {error}"))
        })?;
        Self::decode_payload(payload).map_err(|error| {
            StorageError::CorruptUndo(format!("undo payload decode failed: {error}"))
        })
    }
}

/// Deterministic coinbase helper used by tests and miners: recomputes both
/// commitments for the two public openings.  Values are supplied by the caller.
pub fn coinbase_output_for(
    g_pool0: &Hash,
    value: u64,
    address: &Hash,
    rho: &[u8; 32],
    rcm: &[u8; 32],
    ciphertext: [u8; CIPHERTEXT_LEN],
) -> gram_pow::CoinbaseOutput {
    let commitment = note_commitment(g_pool0, 0, 0, value, address, rho, rcm);
    gram_pow::CoinbaseOutput {
        value,
        address: *address,
        rho: *rho,
        rcm: *rcm,
        commitment,
        ciphertext,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gram_pow::MAX_BLOCK_BYTES;

    fn minimal_undo() -> UndoBlock {
        UndoBlock {
            block_id: [1u8; 64],
            block_height: 1,
            prior_tip: [2u8; 64],
            prior_height: 0,
            prior_cumulative_work: [0u8; 32],
            prior_state_root: [3u8; 64],
            prior_commitment_leaf_count: 0,
            prior_commitment_frontier: [[0u8; 64]; 32],
            prior_commitment_root: [4u8; 64],
            prior_nullifier_root: [5u8; 64],
            prior_nullifier_root_ref: Vec::new(),
            nullifiers_added: Vec::new(),
            nullifier_nodes_before: Vec::new(),
            prior_anchor_ring_root: [6u8; 64],
            anchor_slots_before: Vec::new(),
            prior_immature_root: [7u8; 64],
            immature_buckets_before: Vec::new(),
            prior_exit_ledger_root: [8u8; 64],
            prior_exit_claim_count: 0,
            prior_exit_frontier: [[0u8; 64]; 32],
            exit_claims_added: Vec::new(),
            prior_supply: SupplyCounters::default(),
            prior_pool_version: 0,
            activated_leaves: Vec::new(),
            state_before: Vec::new(),
        }
    }

    #[test]
    fn block_body_decode_rejects_input_above_max_block_bytes() {
        let oversized = vec![0u8; MAX_BLOCK_BYTES + 1];
        let err = BlockBody::decode(&oversized).unwrap_err();
        assert!(
            matches!(&err, StorageError::Codec(message) if message.contains("MAX_BLOCK_BYTES")),
            "{err:?}"
        );
    }

    #[test]
    fn undo_decode_rejects_every_hostile_vector_count_before_allocation() {
        let payload = minimal_undo().encode_payload();
        assert_eq!(payload.len(), 4801);
        // Offsets of each u32 count in the canonical payload for the minimal
        // undo above.  A huge count must fail against the remaining bytes
        // before Vec::with_capacity is called.
        let counts = [
            ("nullifiers_added", 2428usize, 64usize),
            ("nullifier_nodes_before", 2432, 5),
            ("anchor_slots_before", 2500, 3),
            ("immature_buckets_before", 2568, 2),
            ("exit_claims_added", 4692, 64),
            ("activated_leaves", 4793, 64),
            ("state_before", 4797, 6),
        ];
        for (label, offset, min_bytes) in counts {
            let remaining = payload.len() - (offset + 4);
            let boundary = (remaining / min_bytes + 1) as u32;
            for count in [u32::MAX, boundary] {
                let mut hostile = payload.clone();
                hostile[offset..offset + 4].copy_from_slice(&count.to_le_bytes());
                let sealed = seal_record(UNDO_MAGIC, &hostile);
                let err = UndoBlock::decode_checked(&sealed).unwrap_err();
                assert!(
                    matches!(&err, StorageError::CorruptUndo(message) if message.contains("cannot fit")),
                    "{label} count {count}: {err:?}"
                );
            }
        }
    }
}

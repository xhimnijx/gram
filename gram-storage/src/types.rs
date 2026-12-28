//! Canonical binary types owned by `gram-storage` for `pool_v1` (schema v2).
//!
//! Integers are little-endian unless a hash/key formula says otherwise.  A
//! `DigestV1` is 12 canonical KoalaBear words and is stored raw as 48 bytes;
//! every decode validates each word `< p`.

use gram_circuit_v1::proof::ProofV1;
use gram_circuit_v1::types::{StatementV1, MAX_PROOF_V1_BYTES, STATEMENT_V1_BYTES};
use gram_pow::{
    classify_tx_kind_v1, CoinbaseV1, CiphertextV1, DigestV1, ExitOpeningV1, Header, PowError,
    TxKindV1, CT_V1_LEN, MAX_BLOCK_BYTES, MAX_REGULAR_TXS,
};
use gram_types::Hash;
use sha2::{Digest, Sha512};

use crate::StorageError;

pub type U256Bytes = [u8; 32];

pub const STORAGE_FORMAT_VERSION: u32 = 2;
pub const RECORD_VERSION: u8 = 2;
const UNDO_MAGIC: &[u8; 8] = b"GRAMUND2";
const JOURNAL_MAGIC: &[u8; 8] = b"GRAMJRN2";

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

    pub(crate) fn digest(&mut self) -> Result<DigestV1, StorageError> {
        let bytes = self.take(48)?;
        gram_pow::decode_digest_v1(bytes).map_err(|error| StorageError::Codec(error.to_string()))
    }

    pub(crate) fn bytes(&mut self) -> Result<Vec<u8>, StorageError> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    /// Read a u32 vector count and reject it before any caller reserves memory
    /// when the remaining payload cannot hold that many minimum-size elements.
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

pub(crate) fn put_digest(out: &mut Vec<u8>, digest: &DigestV1) -> Result<(), StorageError> {
    out.extend_from_slice(
        &gram_pow::encode_digest_v1(digest).map_err(|error| StorageError::Codec(error.to_string()))?,
    );
    Ok(())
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
// pool_v1 transactions and blocks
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

/// One regular `pool_v1` transaction.  The statement is the canonical 345-byte
/// `StatementV1`; ciphertexts are full fixed 1,852-byte slots; `proof` is the
/// canonical `ProofV1` encoding (decode-validated, <= 524,288 bytes).
/// TurnstileExit additionally carries its two public 88-byte openings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockTransaction {
    pub statement: StatementV1,
    pub ct0: CiphertextV1,
    pub ct1: CiphertextV1,
    pub proof: Vec<u8>,
    pub exit_openings: Option<[ExitOpeningV1; 2]>,
}

impl BlockTransaction {
    /// Classify by the ciphertext layout.  `Invalid` is rejected.
    pub fn kind(&self) -> Result<TxKind, StorageError> {
        match classify_tx_kind_v1(&self.ct0, &self.ct1) {
            TxKindV1::Normal => Ok(TxKind::Normal),
            TxKindV1::TurnstileExit => Ok(TxKind::TurnstileExit),
            TxKindV1::Invalid => Err(StorageError::InvalidBlock(
                "ciphertext layout is neither Normal nor TurnstileExit".into(),
            )),
        }
    }

    pub fn statement_bytes(&self) -> Result<[u8; STATEMENT_V1_BYTES], StorageError> {
        self.statement
            .to_bytes()
            .map_err(|error| StorageError::InvalidBlock(format!("invalid statement: {error}")))
    }

    /// Proof-independent effect ID.  It binds the complete canonical statement
    /// and both full ciphertexts; changing proof bytes (same statement/witness
    /// re-proved) does not change the txid.
    pub fn txid(&self) -> Result<Hash, StorageError> {
        let statement = self.statement_bytes()?;
        let mut preimage = Vec::with_capacity(STATEMENT_V1_BYTES + 2 * CT_V1_LEN);
        preimage.extend_from_slice(&statement);
        preimage.extend_from_slice(&self.ct0);
        preimage.extend_from_slice(&self.ct1);
        Ok(gram_types::hash_tagged("gram/v1/txid", &[&preimage]))
    }

    pub fn proof_v1(&self) -> Result<ProofV1, StorageError> {
        if self.proof.len() > MAX_PROOF_V1_BYTES {
            return Err(StorageError::Codec(format!(
                "proof is {} bytes, above MAX_PROOF_V1_BYTES ({MAX_PROOF_V1_BYTES})",
                self.proof.len()
            )));
        }
        ProofV1::decode(&self.proof)
            .map_err(|error| StorageError::Codec(format!("ProofV1 decode: {error}")))
    }

    /// Canonical storage record:
    /// `statement(345) || ct0(1852) || ct1(1852) || exit_flag:u8 ||
    ///  [exit_openings(176)] || proof_len:u32 || proof`.
    pub fn encode_record(&self) -> Result<Vec<u8>, StorageError> {
        let statement = self.statement_bytes()?;
        let kind = self.kind()?;
        let mut out = Vec::with_capacity(
            STATEMENT_V1_BYTES + 2 * CT_V1_LEN + 1 + 176 + 4 + self.proof.len(),
        );
        out.extend_from_slice(&statement);
        out.extend_from_slice(&self.ct0);
        out.extend_from_slice(&self.ct1);
        match (kind, &self.exit_openings) {
            (TxKind::Normal, None) => out.push(0),
            (TxKind::TurnstileExit, Some(openings)) => {
                out.push(1);
                out.extend_from_slice(
                    &gram_pow::encode_exit_openings_v1(openings).map_err(|error| {
                        StorageError::Codec(format!("exit openings: {error}"))
                    })?,
                );
            }
            _ => {
                return codec("transaction kind and public exit openings are inconsistent");
            }
        }
        if self.proof.len() > MAX_PROOF_V1_BYTES {
            return codec("proof exceeds MAX_PROOF_V1_BYTES");
        }
        out.extend_from_slice(&(self.proof.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.proof);
        Ok(out)
    }

    pub fn decode_record(record: &[u8]) -> Result<Self, StorageError> {
        Self::decode_record_inner(record, false)
    }

    fn decode_record_inner(record: &[u8], allow_stripped: bool) -> Result<Self, StorageError> {
        const FIXED: usize = STATEMENT_V1_BYTES + 2 * CT_V1_LEN;
        if record.len() < FIXED + 1 + 4 {
            return codec("truncated transaction record");
        }
        let statement = StatementV1::from_bytes(&record[..STATEMENT_V1_BYTES])
            .map_err(|error| StorageError::Codec(format!("statement decode: {error}")))?;
        let mut ct0 = [0u8; CT_V1_LEN];
        ct0.copy_from_slice(&record[STATEMENT_V1_BYTES..STATEMENT_V1_BYTES + CT_V1_LEN]);
        let mut ct1 = [0u8; CT_V1_LEN];
        ct1.copy_from_slice(
            &record[STATEMENT_V1_BYTES + CT_V1_LEN..STATEMENT_V1_BYTES + 2 * CT_V1_LEN],
        );
        let kind = match classify_tx_kind_v1(&ct0, &ct1) {
            TxKindV1::Normal => TxKind::Normal,
            TxKindV1::TurnstileExit => TxKind::TurnstileExit,
            TxKindV1::Invalid => return codec("invalid pool_v1 ciphertext layout"),
        };
        let mut at = FIXED;
        let exit_flag = record[at];
        at += 1;
        let exit_openings = match (kind, exit_flag) {
            (TxKind::Normal, 0) => None,
            (TxKind::TurnstileExit, 1) => {
                if record.len() < at + 176 + 4 {
                    return codec("truncated TurnstileExit openings");
                }
                let openings = gram_pow::decode_exit_openings_v1(&record[at..at + 176])
                    .map_err(|error| StorageError::Codec(format!("exit openings: {error}")))?;
                at += 176;
                Some(openings)
            }
            _ => return codec("exit opening flag does not match ciphertext kind"),
        };
        if record.len() < at + 4 {
            return codec("truncated proof length");
        }
        let proof_len =
            u32::from_le_bytes(record[at..at + 4].try_into().unwrap()) as usize;
        at += 4;
        if proof_len > MAX_PROOF_V1_BYTES {
            return codec("proof length exceeds MAX_PROOF_V1_BYTES");
        }
        if record.len() != at.checked_add(proof_len).ok_or_else(|| {
            StorageError::Codec("proof length overflow".into())
        })? {
            return codec("proof length does not match record remainder");
        }
        let proof = record[at..at + proof_len].to_vec();
        // Decode-validate the canonical ProofV1 shape before any block can be
        // stored.  Verification repeats this in the real verifier.  V1-5
        // proof-stripped rows (allow_stripped) carry a zero-length proof and
        // retain every other field exactly.
        if !(allow_stripped && proof.is_empty()) {
            ProofV1::decode(&proof)
                .map_err(|error| StorageError::Codec(format!("ProofV1 decode: {error}")))?;
        }
        Ok(Self {
            statement,
            ct0,
            ct1,
            proof,
            exit_openings,
        })
    }
}

/// Canonical storage block body.  A genesis block is exactly its 316-byte
/// header.  Otherwise:
/// `header || coinbase.encode() || tx_count:u8 || (record_len:u32 || record)*`.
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

    /// V1-5 pruned representation: identical header, coinbase, statements,
    /// ciphertexts and public exit openings; every regular `proof` is empty.
    pub fn with_proofs_stripped(&self) -> Self {
        let mut body = self.clone();
        for tx in &mut body.transactions {
            tx.proof.clear();
        }
        body
    }

    pub fn regular_txids(&self) -> Result<Vec<Hash>, StorageError> {
        self.transactions.iter().map(|tx| tx.txid()).collect()
    }

    pub fn txids_in_block_order(&self) -> Result<Vec<Hash>, StorageError> {
        let mut ids = Vec::with_capacity(self.transactions.len() + 1);
        if let Some(coinbase) = &self.coinbase {
            ids.push(
                coinbase
                    .coinbase_id()
                    .map_err(|error| StorageError::Codec(format!("coinbase id: {error}")))?,
            );
        }
        ids.extend(self.regular_txids()?);
        Ok(ids)
    }

    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        if self.header.height == 0 {
            if self.coinbase.is_some() || !self.transactions.is_empty() {
                return codec("genesis body must contain only the header");
            }
            return Ok(self.header.encode().to_vec());
        }
        let coinbase = self
            .coinbase
            .as_ref()
            .ok_or_else(|| StorageError::Codec("non-genesis block is missing its coinbase".into()))?;
        if self.transactions.len() > MAX_REGULAR_TXS {
            return codec("too many regular transactions");
        }
        let cb = coinbase
            .encode()
            .map_err(|error| StorageError::Codec(format!("coinbase encode: {error}")))?;
        let mut out = Vec::new();
        out.extend_from_slice(&self.header.encode());
        out.extend_from_slice(&cb);
        out.push(self.transactions.len() as u8);
        for tx in &self.transactions {
            let record = tx.encode_record()?;
            out.extend_from_slice(&(record.len() as u32).to_le_bytes());
            out.extend_from_slice(&record);
        }
        if out.len() > MAX_BLOCK_BYTES {
            return Err(StorageError::Codec(format!(
                "block body is {} bytes, above MAX_BLOCK_BYTES ({MAX_BLOCK_BYTES})",
                out.len()
            )));
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        Self::decode_inner(bytes, false)
    }

    /// Decode the V1-5 proof-stripped row format.  Empty proofs are accepted;
    /// any non-empty proof is still canonical `ProofV1`-decoded.
    pub fn decode_stripped(bytes: &[u8]) -> Result<Self, StorageError> {
        Self::decode_inner(bytes, true)
    }

    fn decode_inner(bytes: &[u8], allow_stripped: bool) -> Result<Self, StorageError> {
        if bytes.len() > MAX_BLOCK_BYTES {
            return Err(StorageError::Codec(format!(
                "block body is {} bytes, above MAX_BLOCK_BYTES ({MAX_BLOCK_BYTES})",
                bytes.len()
            )));
        }
        if bytes.len() == 316 {
            let header = Header::decode(bytes)
                .map_err(|error| StorageError::Codec(format!("header decode: {error}")))?;
            if header.height != 0 {
                return codec("non-genesis block has no coinbase");
            }
            return Ok(Self::genesis(header));
        }
        // header || coinbase fixed prefix (26 bytes incl. count) || tx_count
        const FIXED: usize = 316 + 26 + 1;
        if bytes.len() < FIXED {
            return codec("truncated block body");
        }
        let header = Header::decode(&bytes[..316])
            .map_err(|error| StorageError::Codec(format!("header decode: {error}")))?;
        if header.height == 0 {
            return codec("genesis body must be exactly its header");
        }
        let count = bytes[316 + 25] as usize;
        if !(1..=128).contains(&count) {
            return codec("coinbase output count outside 1..=128");
        }
        let cb_len = 26 + count * 88;
        if bytes.len() < 316 + cb_len + 1 {
            return codec("truncated coinbase or tx count");
        }
        let coinbase = CoinbaseV1::decode(&bytes[316..316 + cb_len])
            .map_err(|error| StorageError::Codec(format!("coinbase decode: {error}")))?;
        let mut at = 316 + cb_len;
        let tx_count = bytes[at] as usize;
        at += 1;
        if tx_count > MAX_REGULAR_TXS {
            return codec("too many regular transactions");
        }
        let mut transactions = Vec::with_capacity(tx_count);
        for _ in 0..tx_count {
            if bytes.len() < at + 4 {
                return codec("truncated transaction record length");
            }
            let record_len = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            at += 4;
            if record_len > bytes.len() - at {
                return codec("transaction record length exceeds block body");
            }
            let record = &bytes[at..at + record_len];
            transactions.push(if allow_stripped {
                BlockTransaction::decode_record_inner(record, true)?
            } else {
                BlockTransaction::decode_record(record)?
            });
            at += record_len;
        }
        if at != bytes.len() {
            return codec("trailing bytes after block body");
        }
        Ok(Self {
            header,
            coinbase: Some(coinbase),
            transactions,
        })
    }
}

// ---------------------------------------------------------------------------
// Public supply and state
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SupplyCounters {
    pub subsidy_issued: u128,
    /// Actual minted value credited by `gram_pow::validate_coinbase`.
    pub coinbase_value: u128,
    pub fees_charged: u128,
    pub fees_reminted: u128,
    pub exit_claims: u128,
    /// pool_v1: cumulative unclaimed/burned entitlement
    /// `sum(subsidy + fees - actual_minted)`.  `fees_reminted == fees_charged`
    /// is the public fee accounting; the unminted remainder is tracked here.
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

    /// pool_v1 conservation:
    /// `fees_reminted == fees_charged`;
    /// `pool = coinbase_value - fees_charged - exit_claims >= 0`;
    /// `total = pool + exit_claims + burned == subsidy_issued`;
    /// `coinbase_value + burned == subsidy_issued + fees_reminted`.
    /// `burned` is the cumulative unminted/unclaimed entitlement
    /// `sum(subsidy + fees - actual_minted)`.
    pub fn check_invariant(&self) -> Result<u128, StorageError> {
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
            .coinbase_value
            .checked_add(self.burned)
            .ok_or_else(|| StorageError::SupplyInvariant("entitlement overflow".into()))?;
        let entitled = self
            .subsidy_issued
            .checked_add(self.fees_reminted)
            .ok_or_else(|| StorageError::SupplyInvariant("entitled overflow".into()))?;
        if entered != entitled {
            return Err(StorageError::SupplyInvariant(
                "coinbase_value + burned != subsidy_issued + fees_reminted".into(),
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
    pub commitment_root: DigestV1,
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
    pub openings_digest: DigestV1,
    pub nf0: DigestV1,
    pub nf1: DigestV1,
}

impl ExitClaim {
    pub const EMPTY_LEN: usize = 1 + 64 + 32 + 3 * 48;

    pub fn from_openings(
        g_pool1: &DigestV1,
        txid: Hash,
        height: u64,
        openings: &[ExitOpeningV1; 2],
        exit_value: u64,
        nf0: DigestV1,
        nf1: DigestV1,
    ) -> Result<Self, StorageError> {
        let openings_digest = gram_pow::exit_openings_digest_v1(g_pool1, openings)
            .map_err(|error| StorageError::Codec(format!("exit openings digest: {error}")))?;
        Ok(Self {
            txid,
            height,
            v0: openings[0].value,
            v1: openings[1].value,
            exit_value,
            openings_digest,
            nf0,
            nf1,
        })
    }

    /// `version=1 || txid || height || v0 || v1 || exit_value ||
    ///  opening_digest(48) || nf0(48) || nf1(48)` (241 bytes).
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut out = Vec::with_capacity(Self::EMPTY_LEN);
        out.push(1u8);
        out.extend_from_slice(&self.txid);
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.v0.to_le_bytes());
        out.extend_from_slice(&self.v1.to_le_bytes());
        out.extend_from_slice(&self.exit_value.to_le_bytes());
        put_digest(&mut out, &self.openings_digest)?;
        put_digest(&mut out, &self.nf0)?;
        put_digest(&mut out, &self.nf1)?;
        debug_assert_eq!(out.len(), Self::EMPTY_LEN);
        Ok(out)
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
            openings_digest: r.digest()?,
            nf0: r.digest()?,
            nf1: r.digest()?,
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
    AbortDisconnecting = 2,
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
    pub from_tip: Hash,
    pub target_tip: Hash,
    pub common_ancestor: Hash,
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
    pub prior: Option<DigestV1>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImmatureBucketBefore {
    pub bucket: u8,
    pub prior: Option<Vec<DigestV1>>,
}

/// One before-image of a state table row.  `table` is the numeric schema id
/// from `schema` (state tables 0..=9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BeforeImage {
    pub table: u8,
    pub key: Vec<u8>,
    pub prior: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndoBlock {
    pub block_id: Hash,
    pub block_height: u64,
    pub prior_tip: Hash,
    pub prior_height: u64,
    pub prior_cumulative_work: U256Bytes,
    pub prior_state_root: Hash,
    pub prior_commitment_leaf_count: u64,
    pub prior_commitment_frontier: [DigestV1; 32],
    pub prior_commitment_root: DigestV1,
    pub prior_nullifier_root: Hash,
    pub prior_nullifier_root_ref: Vec<u8>,
    pub nullifiers_added: Vec<DigestV1>,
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
    pub activated_leaves: Vec<DigestV1>,
    pub state_before: Vec<BeforeImage>,
}

impl UndoBlock {
    fn encode_payload(&self) -> Result<Vec<u8>, StorageError> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.block_id);
        out.extend_from_slice(&self.block_height.to_le_bytes());
        out.extend_from_slice(&self.prior_tip);
        out.extend_from_slice(&self.prior_height.to_le_bytes());
        out.extend_from_slice(&self.prior_cumulative_work);
        out.extend_from_slice(&self.prior_state_root);
        out.extend_from_slice(&self.prior_commitment_leaf_count.to_le_bytes());
        for digest in &self.prior_commitment_frontier {
            put_digest(&mut out, digest)?;
        }
        put_digest(&mut out, &self.prior_commitment_root)?;
        out.extend_from_slice(&self.prior_nullifier_root);
        put_bytes(&mut out, &self.prior_nullifier_root_ref);

        out.extend_from_slice(&(self.nullifiers_added.len() as u32).to_le_bytes());
        for digest in &self.nullifiers_added {
            put_digest(&mut out, digest)?;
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
            match &item.prior {
                None => out.push(0),
                Some(digest) => {
                    out.push(1);
                    put_digest(&mut out, digest)?;
                }
            }
        }
        out.extend_from_slice(&self.prior_immature_root);
        out.extend_from_slice(&(self.immature_buckets_before.len() as u32).to_le_bytes());
        for item in &self.immature_buckets_before {
            out.push(item.bucket);
            match &item.prior {
                None => out.push(0),
                Some(digests) => {
                    out.push(1);
                    out.extend_from_slice(&(digests.len() as u32).to_le_bytes());
                    for digest in digests {
                        put_digest(&mut out, digest)?;
                    }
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
        for digest in &self.activated_leaves {
            put_digest(&mut out, digest)?;
        }

        out.extend_from_slice(&(self.state_before.len() as u32).to_le_bytes());
        for item in &self.state_before {
            out.push(item.table);
            put_bytes(&mut out, &item.key);
            put_opt_bytes(&mut out, &item.prior);
        }
        Ok(out)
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
        let mut prior_commitment_frontier = [[0u32; 12]; 32];
        for digest in &mut prior_commitment_frontier {
            *digest = r.digest()?;
        }
        let prior_commitment_root = r.digest()?;
        let prior_nullifier_root = r.hash()?;
        let prior_nullifier_root_ref = r.bytes()?;

        let nullifier_count = r.bounded_count(48, "nullifiers_added")?;
        let mut nullifiers_added = Vec::with_capacity(nullifier_count);
        for _ in 0..nullifier_count {
            nullifiers_added.push(r.digest()?);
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
                1 => Some(r.digest()?),
                _ => return codec("invalid anchor before-image tag"),
            };
            anchor_slots_before.push(AnchorSlotBefore { slot, prior });
        }
        let prior_immature_root = r.hash()?;
        let immature_count = r.bounded_count(3, "immature_buckets_before")?;
        let mut immature_buckets_before = Vec::with_capacity(immature_count);
        for _ in 0..immature_count {
            let bucket = r.u8()?;
            let prior = match r.u8()? {
                0 => None,
                1 => {
                    // bounded by the remaining bytes; a bucket is 1..=128
                    // digests, requiring at least one 48-byte digest.
                    let count = r.bounded_count(48, "immature bucket digests")?;
                    if count == 0 || count > 128 {
                        return codec("invalid immature bucket digest count");
                    }
                    let mut digests = Vec::with_capacity(count);
                    for _ in 0..count {
                        digests.push(r.digest()?);
                    }
                    Some(digests)
                }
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

        let activated_count = r.bounded_count(48, "activated_leaves")?;
        let mut activated_leaves = Vec::with_capacity(activated_count);
        for _ in 0..activated_count {
            activated_leaves.push(r.digest()?);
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

    pub fn encode_checked(&self) -> Vec<u8> {
        // Encoding only fails if an internal digest is non-canonical; all
        // stored/computed digests are canonical.  `seal_record` itself is
        // infallible and checksummed.
        let payload = self
            .encode_payload()
            .expect("undo digests are canonical by construction");
        seal_record(UNDO_MAGIC, &payload)
    }

    pub fn decode_checked(bytes: &[u8]) -> Result<Self, StorageError> {
        let payload = open_record(bytes, UNDO_MAGIC).map_err(|error| {
            StorageError::CorruptUndo(format!("undo integrity check failed: {error}"))
        })?;
        Self::decode_payload(payload).map_err(|error| {
            StorageError::CorruptUndo(format!("undo payload decode failed: {error}"))
        })
    }
}

/// The commitment of a public `CoinbaseOutputV1` under `g_pool1`.
pub fn coinbase_output_commitment_v1(
    g_pool1: &DigestV1,
    output: &gram_pow::CoinbaseOutputV1,
) -> Result<DigestV1, StorageError> {
    gram_pow::note_commitment_v1(g_pool1, output.value, &output.pk, &output.rho, &output.rcm)
        .map_err(|error: PowError| StorageError::Codec(format!("coinbase commitment: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_undo() -> UndoBlock {
        UndoBlock {
            block_id: [1u8; 64],
            block_height: 1,
            prior_tip: [2u8; 64],
            prior_height: 0,
            prior_cumulative_work: [0u8; 32],
            prior_state_root: [3u8; 64],
            prior_commitment_leaf_count: 0,
            prior_commitment_frontier: [[0u32; 12]; 32],
            prior_commitment_root: [0u32; 12],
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
            prior_pool_version: 1,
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
        let payload = minimal_undo().encode_payload().unwrap();
        assert_eq!(payload.len(), 4273);
        let counts = [
            ("nullifiers_added", 1900usize, 48usize),
            ("nullifier_nodes_before", 1904, 5),
            ("anchor_slots_before", 1972, 3),
            ("immature_buckets_before", 2040, 3),
            ("exit_claims_added", 4164, 64),
            ("activated_leaves", 4265, 48),
            ("state_before", 4269, 6),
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

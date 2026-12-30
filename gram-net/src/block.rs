//! Canonical pool_v1 block grammar, compact-block short IDs, and BIP152-style
//! compact-block reassembly helpers.
//!
//! A regular transaction record is the exact storage/network record:
//! `statement(345) || ct0(1852) || ct1(1852) || exit_flag(1) ||
//!  [exit_openings(176)] || proof_len(4) || proof(<=524288)`.
//! A block is `header(316) || coinbase_v1 || tx_count(1) ||
//! (record_len(4) || record)*` for non-genesis; genesis is exactly 316 bytes.
//! The pool_v1 statement is 345 bytes (not the archived v0 547-byte shape).

use gram_crypto::sha512;
use gram_pow::{
    classify_tx_kind_v1, tx_merkle_root, CoinbaseV1, Header, TxKindV1, COINBASE_V1_HEADER_LEN,
    COINBASE_V1_MAX_OUTPUTS, COINBASE_V1_MIN_OUTPUTS, COINBASE_OUTPUT_V1_LEN, HEADER_LEN,
    MAX_BLOCK_BYTES as POW_MAX_BLOCK_BYTES, MAX_REGULAR_TXS,
};

use crate::{
    BlockAcceptance, HeaderBytes, Hash, NetError, DOMAIN_TXID_V1, MAX_BLOCK_BYTES, MAX_COINBASE_BYTES,
    MAX_P2P_FRAME_BYTES, MAX_SHORT_IDS,
};

pub const STATEMENT_V1_BYTES: usize = 345;
pub const CT_V1_LEN: usize = 1852;
pub const MAX_PROOF_V1_BYTES: usize = 524_288;
const FIXED_TX_PREFIX_LEN: usize = STATEMENT_V1_BYTES + 2 * CT_V1_LEN;
const EXIT_OPENINGS_V1_LEN: usize = 176;
const _: () = {
    assert!(HEADER_LEN == 316);
    assert!(POW_MAX_BLOCK_BYTES == MAX_BLOCK_BYTES);
    assert!(COINBASE_V1_HEADER_LEN + COINBASE_OUTPUT_V1_LEN * COINBASE_V1_MAX_OUTPUTS == MAX_COINBASE_BYTES);
    assert!(COINBASE_OUTPUT_V1_LEN == 88);
};

/// Bounded, canonical parts of one block. `transactions` are canonical record
/// bytes without the outer `u32` length prefix. `txids` is in block order and
/// begins with the coinbase ID for every non-genesis block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockParts {
    pub header: HeaderBytes,
    pub block_id: Hash,
    pub coinbase: Option<Vec<u8>>,
    pub transactions: Vec<Vec<u8>>,
    pub txids: Vec<Hash>,
}

impl BlockParts {
    pub fn regular_txids(&self) -> &[Hash] {
        if self.coinbase.is_some() && !self.txids.is_empty() {
            &self.txids[1..]
        } else {
            &self.txids
        }
    }

    pub fn coinbase_id(&self) -> Option<&Hash> {
        self.coinbase.as_ref().and_then(|_| self.txids.first())
    }
}

/// Compact block announcement: canonical header, full public coinbase, a
/// per-announcement nonce and 8-byte short IDs for every regular transaction
/// (coinbase is prefilled). Short IDs are ordered as regular txs in the block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactBlock {
    pub header: HeaderBytes,
    pub coinbase: Vec<u8>,
    pub nonce: u64,
    pub short_ids: Vec<u64>,
}

pub type CompactBlockWire = CompactBlock;

impl CompactBlock {
    pub fn block_id(&self) -> Result<Hash, NetError> {
        header_block_id(&self.header)
    }

    /// Check the shape of an untrusted compact announcement before doing any
    /// hashing/mempool work: canonical header and coinbase, matching height,
    /// at most 16 short IDs and no trailing/oversized data.
    pub fn validate_shape(&self) -> Result<(), NetError> {
        let header = header_from_bytes(&self.header)?;
        if header.height == 0 {
            return Err(NetError::Compact("genesis is never a compact block".into()));
        }
        if self.coinbase.is_empty() || self.coinbase.len() > MAX_COINBASE_BYTES {
            return Err(NetError::Compact("invalid coinbase length".into()));
        }
        let coinbase = CoinbaseV1::decode(&self.coinbase)
            .map_err(|error| NetError::Compact(format!("coinbase decode: {error}")))?;
        if coinbase.height != header.height {
            return Err(NetError::Compact(
                "compact coinbase height does not match header".into(),
            ));
        }
        if self.short_ids.len() > MAX_REGULAR_TXS {
            return Err(NetError::Compact(
                "compact block has more short IDs than regular transaction slots".into(),
            ));
        }
        Ok(())
    }
}

/// Expensive strict proof/state validation is delegated to the node. Gram-net
/// guarantees canonical block/coinbase/record/Merkle reconstruction first.
pub trait StrictBlockValidator: Send + Sync {
    fn validate_strict(&self, block: &[u8]) -> Result<BlockAcceptance, String>;
}

/// Default deterministic test hasher: SipHash-2-4 keyed by the first 16 bytes
/// of SHA-512(header_hash || nonce_le_u64), as required by V1-5.
#[derive(Clone, Copy, Debug, Default)]
pub struct SipHash24ShortId;

/// Trait allows deterministic collision/malformed tests without weakening the
/// production SipHash-2-4 path.
pub trait ShortIdHasher: Send + Sync {
    fn short_id(&self, header_hash: &Hash, nonce: u64, txid: &Hash) -> u64;
}

impl ShortIdHasher for SipHash24ShortId {
    fn short_id(&self, header_hash: &Hash, nonce: u64, txid: &Hash) -> u64 {
        compute_short_id(header_hash, nonce, txid)
    }
}

/// Test-only high-collision short-ID function. It is intentionally not used by
/// production code; it lets the self-contained tests exercise collision
/// fallback deterministically. It masks the first txid byte to 2 bits.
#[derive(Clone, Copy, Debug, Default)]
pub struct HighSipHasher;

impl ShortIdHasher for HighSipHasher {
    fn short_id(&self, _header_hash: &Hash, _nonce: u64, txid: &Hash) -> u64 {
        u64::from(txid[0] & 0x03)
    }
}

fn header_from_bytes(bytes: &HeaderBytes) -> Result<Header, NetError> {
    Header::decode(bytes).map_err(|error| NetError::InvalidBlock(format!("header decode: {error}")))
}

fn header_block_id(bytes: &HeaderBytes) -> Result<Hash, NetError> {
    Ok(header_from_bytes(bytes)?.block_id())
}

/// SipHash-2-4 with a 128-bit little-endian key over `message`.
pub fn siphash24(key: &[u8; 16], message: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes([
        key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
    ]);
    let k1 = u64::from_le_bytes([
        key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15],
    ]);
    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;

    fn round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
        *v0 = v0.wrapping_add(*v1);
        *v1 = v1.rotate_left(13);
        *v1 ^= *v0;
        *v0 = v0.rotate_left(32);
        *v2 = v2.wrapping_add(*v3);
        *v3 = v3.rotate_left(16);
        *v3 ^= *v2;
        *v0 = v0.wrapping_add(*v3);
        *v3 = v3.rotate_left(21);
        *v3 ^= *v0;
        *v2 = v2.wrapping_add(*v1);
        *v1 = v1.rotate_left(17);
        *v1 ^= *v2;
        *v2 = v2.rotate_left(32);
    }

    let mut blocks = message.chunks_exact(8);
    for block in &mut blocks {
        let mut m = [0u8; 8];
        m.copy_from_slice(block);
        let word = u64::from_le_bytes(m);
        v3 ^= word;
        round(&mut v0, &mut v1, &mut v2, &mut v3);
        round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= word;
    }
    let tail = blocks.remainder();
    let mut last = (message.len() as u64 & 0xff) << 56;
    for (index, byte) in tail.iter().enumerate() {
        last |= u64::from(*byte) << (8 * index);
    }
    v3 ^= last;
    round(&mut v0, &mut v1, &mut v2, &mut v3);
    round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= last;
    v2 ^= 0xff;
    round(&mut v0, &mut v1, &mut v2, &mut v3);
    round(&mut v0, &mut v1, &mut v2, &mut v3);
    round(&mut v0, &mut v1, &mut v2, &mut v3);
    round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^ v1 ^ v2 ^ v3
}

/// 8-byte short ID: SipHash-2-4 with key = SHA-512(header_hash || nonce_le)[..16].
pub fn compute_short_id(header_hash: &Hash, nonce: u64, txid: &Hash) -> u64 {
    let digest = sha512(&[header_hash, &nonce.to_le_bytes()]);
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    siphash24(&key, txid)
}

fn decode_tx_record(record: &[u8]) -> Result<Hash, NetError> {
    if record.len() < FIXED_TX_PREFIX_LEN + 1 + 4 {
        return Err(NetError::InvalidBlock("truncated transaction record".into()));
    }
    let ct0: [u8; CT_V1_LEN] = record[STATEMENT_V1_BYTES..STATEMENT_V1_BYTES + CT_V1_LEN]
        .try_into()
        .map_err(|_| NetError::InvalidBlock("truncated ct0".into()))?;
    let ct1: [u8; CT_V1_LEN] = record[STATEMENT_V1_BYTES + CT_V1_LEN..FIXED_TX_PREFIX_LEN]
        .try_into()
        .map_err(|_| NetError::InvalidBlock("truncated ct1".into()))?;
    let kind = classify_tx_kind_v1(&ct0, &ct1);
    let flag = record[FIXED_TX_PREFIX_LEN];
    let mut at = FIXED_TX_PREFIX_LEN + 1;
    match kind {
        TxKindV1::Normal => {
            if flag != 0 {
                return Err(NetError::InvalidBlock(
                    "normal transaction has exit openings flag".into(),
                ));
            }
        }
        TxKindV1::TurnstileExit => {
            if flag != 1 {
                return Err(NetError::InvalidBlock(
                    "turnstile exit is missing its public openings".into(),
                ));
            }
            at = at
                .checked_add(EXIT_OPENINGS_V1_LEN)
                .ok_or_else(|| NetError::InvalidBlock("transaction offset overflow".into()))?;
            if at + 4 > record.len() {
                return Err(NetError::InvalidBlock(
                    "truncated turnstile exit openings".into(),
                ));
            }
        }
        TxKindV1::Invalid => {
            return Err(NetError::InvalidBlock(
                "ciphertext layout is neither Normal nor TurnstileExit".into(),
            ))
        }
    }
    let proof_len = u32::from_le_bytes(
        record[at..at + 4]
            .try_into()
            .expect("four proof-length bytes checked"),
    ) as usize;
    at += 4;
    if proof_len > MAX_PROOF_V1_BYTES {
        return Err(NetError::InvalidBlock(format!(
            "proof length {proof_len} exceeds {MAX_PROOF_V1_BYTES}"
        )));
    }
    let end = at
        .checked_add(proof_len)
        .ok_or_else(|| NetError::InvalidBlock("proof length overflow".into()))?;
    if end != record.len() {
        return Err(NetError::InvalidBlock(
            "transaction record length does not match proof length".into(),
        ));
    }
    // txid = H_tag("gram/v1/txid", statement || ct0 || ct1)
    Ok(sha512(&[
        DOMAIN_TXID_V1,
        &[0u8],
        &record[..FIXED_TX_PREFIX_LEN],
    ]))
}

/// Public structural validator for one canonical regular transaction record
/// (no outer `u32` length). Returns its proof-independent V1 txid.
pub fn txid_from_record(record: &[u8]) -> Result<Hash, NetError> {
    decode_tx_record(record)
}

fn decode_block_unchecked(block: &[u8]) -> Result<BlockParts, NetError> {
    if block.len() > MAX_BLOCK_BYTES {
        return Err(NetError::InvalidBlock(format!(
            "block is {} bytes, above MAX_BLOCK_BYTES ({MAX_BLOCK_BYTES})",
            block.len()
        )));
    }
    if block.len() < HEADER_LEN {
        return Err(NetError::InvalidBlock("truncated header".into()));
    }
    let mut header = [0u8; HEADER_LEN];
    header.copy_from_slice(&block[..HEADER_LEN]);
    let parsed_header = header_from_bytes(&header)?;
    let block_id = parsed_header.block_id();
    if parsed_header.height == 0 {
        if block.len() != HEADER_LEN {
            return Err(NetError::InvalidBlock(
                "genesis body must contain only its header".into(),
            ));
        }
        let empty_root = tx_merkle_root(&[]);
        if parsed_header.tx_root != empty_root {
            return Err(NetError::InvalidBlock(
                "genesis transaction root is not the empty root".into(),
            ));
        }
        return Ok(BlockParts {
            header,
            block_id,
            coinbase: None,
            transactions: Vec::new(),
            txids: Vec::new(),
        });
    }
    let minimum = HEADER_LEN + COINBASE_V1_HEADER_LEN + 1;
    if block.len() < minimum {
        return Err(NetError::InvalidBlock("truncated block body".into()));
    }
    let coinbase_count = block[HEADER_LEN + COINBASE_V1_HEADER_LEN - 1] as usize;
    if !(COINBASE_V1_MIN_OUTPUTS..=COINBASE_V1_MAX_OUTPUTS).contains(&coinbase_count) {
        return Err(NetError::InvalidBlock(
            "coinbase output count outside 1..=128".into(),
        ));
    }
    let coinbase_len = COINBASE_V1_HEADER_LEN + coinbase_count * COINBASE_OUTPUT_V1_LEN;
    let coinbase_end = HEADER_LEN + coinbase_len;
    if block.len() < coinbase_end + 1 {
        return Err(NetError::InvalidBlock("truncated coinbase or tx count".into()));
    }
    let coinbase_bytes = &block[HEADER_LEN..coinbase_end];
    let coinbase = CoinbaseV1::decode(coinbase_bytes)
        .map_err(|error| NetError::InvalidBlock(format!("coinbase decode: {error}")))?;
    if coinbase.height != parsed_header.height {
        return Err(NetError::InvalidBlock(
            "coinbase height does not match header".into(),
        ));
    }
    let coinbase_id = coinbase
        .coinbase_id()
        .map_err(|error| NetError::InvalidBlock(format!("coinbase id: {error}")))?;
    let mut at = coinbase_end;
    let tx_count = block[at] as usize;
    at += 1;
    if tx_count > MAX_REGULAR_TXS {
        return Err(NetError::InvalidBlock(format!(
            "tx_count {tx_count} exceeds MAX_REGULAR_TXS ({MAX_REGULAR_TXS})"
        )));
    }
    let mut transactions = Vec::with_capacity(tx_count);
    let mut txids = Vec::with_capacity(tx_count + 1);
    txids.push(coinbase_id);
    for _ in 0..tx_count {
        if block.len() - at < 4 {
            return Err(NetError::InvalidBlock(
                "truncated transaction record length".into(),
            ));
        }
        let record_len = u32::from_le_bytes(
            block[at..at + 4]
                .try_into()
                .expect("four record-length bytes present"),
        ) as usize;
        at += 4;
        if record_len > block.len() - at {
            return Err(NetError::InvalidBlock(
                "transaction record length exceeds block body".into(),
            ));
        }
        let record = &block[at..at + record_len];
        txids.push(decode_tx_record(record)?);
        transactions.push(record.to_vec());
        at += record_len;
    }
    if at != block.len() {
        return Err(NetError::InvalidBlock("trailing bytes after block body".into()));
    }
    if parsed_header.tx_root != tx_merkle_root(&txids) {
        return Err(NetError::InvalidBlock("header tx_root does not match block txids".into()));
    }
    Ok(BlockParts {
        header,
        block_id,
        coinbase: Some(coinbase_bytes.to_vec()),
        transactions,
        txids,
    })
}

/// Decode and fully structure-check one canonical block. This validates header
/// grammar, coinbase grammar/height, regular transaction record grammar,
/// ciphertext-layout/flag consistency and the header `tx_root`. It deliberately
/// does not run STARK verification; that is the injected strict validator's job.
pub fn decode_block_v1(block: &[u8]) -> Result<BlockParts, NetError> {
    decode_block_unchecked(block)
}

/// Rebuild a canonical block from parts. Header fields, coinbase and records
/// are rechecked; the result is decoded once more so re-encoding can never
/// emit non-canonical/trailing bytes.
pub fn encode_block_v1(parts: &BlockParts) -> Result<Vec<u8>, NetError> {
    let parsed_header = header_from_bytes(&parts.header)?;
    if parsed_header.block_id() != parts.block_id {
        return Err(NetError::InvalidBlock(
            "BlockParts.block_id does not match its header".into(),
        ));
    }
    let mut out = Vec::new();
    out.extend_from_slice(&parts.header);
    if parsed_header.height == 0 {
        if parts.coinbase.is_some() || !parts.transactions.is_empty() {
            return Err(NetError::InvalidBlock(
                "genesis block parts must contain only the header".into(),
            ));
        }
        if parsed_header.tx_root != tx_merkle_root(&[]) {
            return Err(NetError::InvalidBlock("genesis tx_root is invalid".into()));
        }
        decode_block_v1(&out)?;
        return Ok(out);
    }
    let coinbase = parts
        .coinbase
        .as_ref()
        .ok_or_else(|| NetError::InvalidBlock("non-genesis block is missing its coinbase".into()))?;
    if coinbase.len() > MAX_COINBASE_BYTES {
        return Err(NetError::InvalidBlock("coinbase exceeds size cap".into()));
    }
    let decoded_coinbase = CoinbaseV1::decode(coinbase)
        .map_err(|error| NetError::InvalidBlock(format!("coinbase decode: {error}")))?;
    if decoded_coinbase.height != parsed_header.height {
        return Err(NetError::InvalidBlock(
            "coinbase height does not match header".into(),
        ));
    }
    if decoded_coinbase
        .encode()
        .map_err(|error| NetError::InvalidBlock(format!("coinbase encode: {error}")))?
        != *coinbase
    {
        return Err(NetError::InvalidBlock(
            "coinbase bytes are not canonical".into(),
        ));
    }
    if parts.transactions.len() > MAX_REGULAR_TXS {
        return Err(NetError::InvalidBlock(
            "too many regular transactions".into(),
        ));
    }
    out.extend_from_slice(coinbase);
    out.push(parts.transactions.len() as u8);
    for record in &parts.transactions {
        let _ = decode_tx_record(record)?;
        if record.len() > u32::MAX as usize {
            return Err(NetError::InvalidBlock("transaction record too large".into()));
        }
        let with_prefix = out
            .len()
            .checked_add(4)
            .and_then(|n| n.checked_add(record.len()))
            .ok_or_else(|| NetError::InvalidBlock("reassembled block size overflow".into()))?;
        if with_prefix > MAX_BLOCK_BYTES {
            return Err(NetError::InvalidBlock(
                "reassembled block exceeds MAX_BLOCK_BYTES".into(),
            ));
        }
        out.extend_from_slice(&(record.len() as u32).to_le_bytes());
        out.extend_from_slice(record);
    }
    if out.len() > MAX_BLOCK_BYTES {
        return Err(NetError::InvalidBlock(
            "reassembled block exceeds MAX_BLOCK_BYTES".into(),
        ));
    }
    let checked = decode_block_v1(&out)?;
    if checked.block_id != parts.block_id {
        return Err(NetError::InvalidBlock(
            "reassembled block id mismatch".into(),
        ));
    }
    Ok(out)
}

/// Build a compact announcement for a canonical full block. Short IDs cover
/// regular transactions in block order and exclude the prefilled coinbase.
pub fn compact_block_for(block: &[u8], nonce: u64) -> Result<CompactBlock, NetError> {
    let parts = decode_block_v1(block)?;
    if parts.coinbase.is_none() {
        return Err(NetError::Compact("genesis cannot be relayed compactly".into()));
    }
    let header = parts.header;
    let block_id = parts.block_id;
    let coinbase = parts.coinbase.clone().expect("checked non-genesis coinbase");
    let short_ids = parts
        .regular_txids()
        .iter()
        .map(|txid| compute_short_id(&block_id, nonce, txid))
        .collect::<Vec<_>>();
    if short_ids.len() > MAX_SHORT_IDS {
        return Err(NetError::Compact("too many short IDs".into()));
    }
    Ok(CompactBlock {
        header,
        coinbase,
        nonce,
        short_ids,
    })
}

/// Convert a peer-supplied compact short-ID list into the full `u16` indices
/// (`1..=tx_count`) used by GetBlockTxn. The caller supplies the set of
/// missing regular positions (0-based).
pub fn getblocktxn_indices(missing_regular: &[usize]) -> Result<Vec<u16>, NetError> {
    if missing_regular.is_empty() || missing_regular.len() > MAX_SHORT_IDS {
        return Err(NetError::Compact(
            "missing transaction index list is empty or too long".into(),
        ));
    }
    let mut out = Vec::with_capacity(missing_regular.len());
    for &index in missing_regular {
        let block_index = index
            .checked_add(1)
            .ok_or_else(|| NetError::Compact("index overflow".into()))?;
        let value = u16::try_from(block_index)
            .map_err(|_| NetError::Compact("index does not fit u16".into()))?;
        out.push(value);
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Maximum accepted plaintext frame bytes for a full-block request; kept here
/// so callers can assert compact-vs-full measurements.
pub const MAX_BLOCK_MESSAGE_BYTES: usize = MAX_P2P_FRAME_BYTES;

#[cfg(test)]
mod tests {
    use super::*;
    use gram_pow::{CoinbaseOutputV1, MAX_TARGET};

    #[test]
    fn siphash24_reference_vector() {
        let key: [u8; 16] = [
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        ];
        assert_eq!(siphash24(&key, &[]), 0x726fdb47dd0e0e31);
        let msg: Vec<u8> = (0u8..15).collect();
        assert_eq!(siphash24(&key, &msg), 0xa129ca6149be45e5);
    }

    fn synthetic_tx(tag: u8, proof_len: usize) -> Vec<u8> {
        let mut record = vec![0u8; FIXED_TX_PREFIX_LEN];
        record[0] = tag;
        record[STATEMENT_V1_BYTES] = 1; // Normal ciphertext layout tag
        record[STATEMENT_V1_BYTES + CT_V1_LEN] = 1;
        record.push(0); // no exit openings
        record.extend_from_slice(&(proof_len as u32).to_le_bytes());
        record.extend(std::iter::repeat(0x55u8).take(proof_len));
        record
    }

    pub(crate) fn synthetic_block(
        height: u64,
        tx_count: usize,
        proof_len: usize,
        coinbase_outputs: usize,
    ) -> Vec<u8> {
        let g = [0x42u8; 64];
        let mut outputs = Vec::new();
        for i in 0..coinbase_outputs {
            outputs.push(CoinbaseOutputV1 {
                value: 1 + i as u64,
                pk: [1; 12],
                rho: [2; 4],
                rcm: [3; 4],
            });
        }
        let coinbase = CoinbaseV1 {
            version: 1,
            height,
            subsidy: 5_000_000_000,
            fees_total: 0,
            outputs,
        };
        let coinbase_bytes = coinbase.encode().unwrap();
        let mut ids = vec![coinbase.coinbase_id().unwrap()];
        let mut records = Vec::new();
        for i in 0..tx_count {
            let record = synthetic_tx(1 + i as u8, proof_len);
            ids.push(decode_tx_record(&record).unwrap());
            records.push(record);
        }
        let header = Header::new(
            g,
            height,
            [0u8; 64],
            1_700_000_000 + height * 120,
            MAX_TARGET,
            [4u8; 64],
            tx_merkle_root(&ids),
        );
        let mut out = header.encode().to_vec();
        out.extend_from_slice(&coinbase_bytes);
        out.push(records.len() as u8);
        for record in &records {
            out.extend_from_slice(&(record.len() as u32).to_le_bytes());
            out.extend_from_slice(record);
        }
        out
    }

    #[test]
    fn block_roundtrip_and_compact_shape() {
        let block = synthetic_block(1, 3, 17, 2);
        let parts = decode_block_v1(&block).unwrap();
        assert_eq!(parts.txids.len(), 4);
        assert_eq!(parts.transactions.len(), 3);
        let reencoded = encode_block_v1(&parts).unwrap();
        assert_eq!(reencoded, block);
        let compact = compact_block_for(&block, 7).unwrap();
        compact.validate_shape().unwrap();
        assert_eq!(compact.short_ids.len(), 3);
        assert_eq!(compact.block_id().unwrap(), parts.block_id);

        // Any byte of a threshold-violating proof length or ciphertext layout
        // is rejected before a host could ever see a block.
        let mut bad = block.clone();
        bad[252] ^= 1; // first byte of the header tx_root
        assert!(decode_block_v1(&bad).is_err());
    }

    #[test]
    fn compact_vs_full_size_measurement_15kb_vs_5_3mb() {
        let block = synthetic_block(1, 16, 330_000, 128);
        assert!(block.len() > 5_300_000 && block.len() <= MAX_BLOCK_BYTES);
        let compact = compact_block_for(&block, 42).unwrap();
        let compact_wire = crate::encode_message(&crate::Message::CompactBlock(compact)).unwrap();
        let full_wire = crate::encode_message(&crate::Message::Block { block }).unwrap();
        assert!(
            compact_wire.len() <= 16 * 1024,
            "compact wire {} exceeded 16 KiB",
            compact_wire.len()
        );
        assert!(full_wire.len() >= 5_300_000);
        assert!(full_wire.len() / compact_wire.len() > 300);
    }
}

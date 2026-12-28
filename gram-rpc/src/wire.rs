//! Canonical `pool_v1` raw-transaction wire codec and block-skeleton helpers.
//!
//! The canonical transaction record is exactly the storage block record:
//!
//! ```text
//! statement(345) || ct0(1852) || ct1(1852) || exit_flag(1)
//!   || [exit_openings(176) if TurnstileExit]
//!   || proof_len(u32 LE) || proof(proof_len)
//! ```
//!
//! A bare record is accepted, as is the block framing `record_len(u32 LE) ||
//! record`. No other prefix is accepted. This is a *codec*: consensus checks
//! (ct binding, anchor, nullifier uniqueness, proof verification) remain the
//! responsibility of storage/mempool.

use gram_circuit_v1::{ProofV1, StatementV1, MAX_PROOF_V1_BYTES, STATEMENT_V1_BYTES};
use gram_pow::{
    classify_tx_kind_v1, decode_exit_openings_v1, encode_exit_openings_v1, Header, TxKindV1,
    CT_V1_LEN, EXIT_OPENINGS_V1_LEN, HEADER_LEN, MAX_BLOCK_BYTES,
};
use gram_storage::{BlockTransaction, TxKind};

use crate::error::RpcError;

/// `statement || ct0 || ct1 || exit_flag || proof_len` without optional fields.
pub const TX_RECORD_FIXED_BYTES: usize = STATEMENT_V1_BYTES + 2 * CT_V1_LEN + 1 + 4;
/// Maximum canonical transaction record size.
pub const MAX_RAW_TX_BYTES: usize = TX_RECORD_FIXED_BYTES + EXIT_OPENINGS_V1_LEN + MAX_PROOF_V1_BYTES;
/// Maximum accepted raw transaction including the optional 4-byte block frame.
pub const MAX_RAW_TX_FRAME_BYTES: usize = MAX_RAW_TX_BYTES + 4;

/// Header offsets in the canonical header / block skeleton.
pub const HEADER_NONCE_OFFSET: usize = 180;
pub const HEADER_TIMESTAMP_OFFSET: usize = 140;
pub const HEADER_LENGTH: usize = HEADER_LEN;

fn decode_hex_input(raw: &[u8]) -> Result<BlockTransaction, RpcError> {
    decode_raw_transaction_record(raw)
}

/// Decode one canonical raw transaction record (without the block's u32 length
/// prefix). Rejects wrong kinds, trailing bytes, huge proof lengths and
/// non-canonical ProofV1 structure before any proof work is queued.
pub fn decode_raw_transaction_record(record: &[u8]) -> Result<BlockTransaction, RpcError> {
    if record.len() > MAX_RAW_TX_BYTES {
        return Err(RpcError::invalid_params(format!(
            "transaction is {} bytes, above the {} byte limit",
            record.len(),
            MAX_RAW_TX_BYTES
        )));
    }
    if record.len() < TX_RECORD_FIXED_BYTES {
        return Err(RpcError::decode("truncated transaction record"));
    }
    let statement = StatementV1::from_bytes(&record[..STATEMENT_V1_BYTES])
        .map_err(|error| RpcError::decode(format!("invalid statement: {error}")))?;
    let mut ct0 = [0u8; CT_V1_LEN];
    ct0.copy_from_slice(&record[STATEMENT_V1_BYTES..STATEMENT_V1_BYTES + CT_V1_LEN]);
    let mut ct1 = [0u8; CT_V1_LEN];
    ct1.copy_from_slice(
        &record[STATEMENT_V1_BYTES + CT_V1_LEN..STATEMENT_V1_BYTES + 2 * CT_V1_LEN],
    );
    let kind = classify_tx_kind_v1(&ct0, &ct1);
    let mut at = STATEMENT_V1_BYTES + 2 * CT_V1_LEN;
    let exit_flag = record[at];
    at += 1;
    let exit_openings = match (kind, exit_flag) {
        (TxKindV1::Normal, 0) => None,
        (TxKindV1::TurnstileExit, 1) => {
            if record.len() < at + EXIT_OPENINGS_V1_LEN + 4 {
                return Err(RpcError::decode("truncated TurnstileExit openings"));
            }
            let openings =
                decode_exit_openings_v1(&record[at..at + EXIT_OPENINGS_V1_LEN])
                    .map_err(|error| RpcError::decode(format!("exit openings: {error}")))?;
            at += EXIT_OPENINGS_V1_LEN;
            Some(openings)
        }
        (TxKindV1::Invalid, _) => return Err(RpcError::decode("invalid pool_v1 ciphertext layout")),
        _ => {
            return Err(RpcError::decode(
                "exit opening flag does not match ciphertext kind",
            ))
        }
    };
    if record.len() < at + 4 {
        return Err(RpcError::decode("truncated proof length"));
    }
    let proof_len =
        u32::from_le_bytes(record[at..at + 4].try_into().unwrap()) as usize;
    at += 4;
    if proof_len > MAX_PROOF_V1_BYTES {
        return Err(RpcError::decode("proof length exceeds MAX_PROOF_V1_BYTES"));
    }
    let end = at
        .checked_add(proof_len)
        .ok_or_else(|| RpcError::decode("proof length overflow"))?;
    if record.len() != end {
        return Err(RpcError::decode(
            "proof length does not match the record length (trailing or truncated bytes)",
        ));
    }
    let proof = record[at..end].to_vec();
    ProofV1::decode(&proof).map_err(|error| RpcError::decode(format!("invalid ProofV1: {error}")))?;
    Ok(BlockTransaction {
        statement,
        ct0,
        ct1,
        proof,
        exit_openings,
    })
}

/// Decode either a bare canonical record or `record_len(u32 LE) || record`.
pub fn decode_raw_transaction(raw: &[u8]) -> Result<BlockTransaction, RpcError> {
    if raw.len() > MAX_RAW_TX_FRAME_BYTES {
        return Err(RpcError::invalid_params(format!(
            "transaction frame is {} bytes, above the {} byte limit",
            raw.len(),
            MAX_RAW_TX_FRAME_BYTES
        )));
    }
    if raw.len() >= TX_RECORD_FIXED_BYTES + 4 {
        let declared = u32::from_le_bytes(raw[..4].try_into().unwrap()) as usize;
        if declared == raw.len() - 4 {
            return decode_hex_input(&raw[4..]);
        }
    }
    decode_hex_input(raw)
}

/// Encode one transaction as a bare canonical record (no block length prefix).
pub fn encode_raw_transaction(tx: &BlockTransaction) -> Result<Vec<u8>, RpcError> {
    if tx.proof.len() > MAX_PROOF_V1_BYTES {
        return Err(RpcError::invalid_params("proof exceeds MAX_PROOF_V1_BYTES"));
    }
    let statement = tx
        .statement
        .to_bytes()
        .map_err(|error| RpcError::invalid_params(format!("invalid statement: {error}")))?;
    let mut out = Vec::with_capacity(
        TX_RECORD_FIXED_BYTES + EXIT_OPENINGS_V1_LEN + tx.proof.len(),
    );
    out.extend_from_slice(&statement);
    out.extend_from_slice(&tx.ct0);
    out.extend_from_slice(&tx.ct1);
    match (tx.kind().ok(), &tx.exit_openings) {
        (Some(TxKind::Normal), None) => out.push(0),
        (Some(TxKind::TurnstileExit), Some(openings)) => {
            out.push(1);
            let encoded = encode_exit_openings_v1(openings)
                .map_err(|error| RpcError::invalid_params(format!("exit openings: {error}")))?;
            out.extend_from_slice(&encoded);
        }
        _ => {
            return Err(RpcError::invalid_params(
                "transaction kind and exit openings are inconsistent",
            ))
        }
    }
    out.extend_from_slice(&(tx.proof.len() as u32).to_le_bytes());
    out.extend_from_slice(&tx.proof);
    Ok(out)
}

/// Replace the header nonce (and optional timestamp) in a canonical block
/// skeleton produced by `getblocktemplate`. The rest of the bytes are copied
/// unchanged. This is the only mutation a miner performs before `submitblock`.
pub fn patch_block_skeleton(
    skeleton: &[u8],
    nonce: u64,
    timestamp: Option<u64>,
) -> Result<Vec<u8>, RpcError> {
    if skeleton.len() < HEADER_LEN || skeleton.len() > MAX_BLOCK_BYTES {
        return Err(RpcError::invalid_params("invalid block skeleton length"));
    }
    // Validate the fixed header before patching mutable fields.
    Header::decode(&skeleton[..HEADER_LEN])
        .map_err(|error| RpcError::invalid_params(format!("invalid header skeleton: {error}")))?;
    let mut out = skeleton.to_vec();
    out[HEADER_NONCE_OFFSET..HEADER_NONCE_OFFSET + 8].copy_from_slice(&nonce.to_le_bytes());
    if let Some(timestamp) = timestamp {
        out[HEADER_TIMESTAMP_OFFSET..HEADER_TIMESTAMP_OFFSET + 8]
            .copy_from_slice(&timestamp.to_le_bytes());
    }
    Ok(out)
}

/// Convenience: `getblock` verbosity-0 hex of a full block, or an explicit
/// pruned error when the backend does not retain it.
pub fn raw_block_hex(raw: &[u8]) -> String {
    crate::util::encode_hex(raw)
}

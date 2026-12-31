//! Stripped-range parsing/application, sync cursor/progress and memo recovery.
//!
//! The parser mirrors `gram-cli-v1`'s `rpcclient` adapters: the exact
//! `getstrippedblockrange` result schema is converted into canonical
//! `gram_storage::BlockBody` values and handed to `PowWallet::scan_block`,
//! which owns rollback/reorg semantics and staged persistence.

use std::collections::HashMap;

use gram_circuit_v1::types::StatementV1;
use gram_crypto::{aes256_gcm_decrypt, ml_kem};
use gram_pow::{
    encode_digest_v1, note_aead_aad_v1, note_commitment_v1, CoinbaseV1, DigestV1, ExitOpeningV1,
    Header, CT_V1_AEAD_RANGE, CT_V1_KEM_LEN, CT_V1_KEM_RANGE, CT_V1_LEN,
};
use gram_wallet::field_to_digest_v1;
use gram_storage::{BlockBody, BlockTransaction};
use gram_wallet::aead_key_nonce_v1;
use gram_wallet::memo::{decode_note_plaintext_with_memo_v1, MemoV1};
use gram_wallet::pow::{PowWalletError, RealSpendProverV1};
use gram_wallet::{ScanTelemetry, WalletKeys};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::util::{
    atom_u64, decode_digest_hex, map_wallet_error, words4_from_json,
};
use crate::wallet_state::{WalletState, SYNC_MAX_BATCH};
use crate::{MobileWalletError, SyncCursor, SyncProgress};

fn invalid_input(message: impl Into<String>) -> MobileWalletError {
    MobileWalletError::InvalidInput {
        message: message.into(),
    }
}

fn decode_fixed<const N: usize>(text: &str, field: &str) -> Result<[u8; N], MobileWalletError> {
    let bytes = hex::decode(text.trim()).map_err(|_| {
        invalid_input(format!("stripped block field {field} is not hexadecimal"))
    })?;
    if bytes.len() != N {
        return Err(invalid_input(format!(
            "stripped block field {field} must be {N} bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_exit_openings(value: &Value) -> Result<[ExitOpeningV1; 2], MobileWalletError> {
    let array = value
        .as_array()
        .ok_or_else(|| invalid_input("exit_openings must be an array"))?;
    if array.len() != 2 {
        return Err(invalid_input("exit_openings must contain two entries"));
    }
    let parse_one = |entry: &Value| -> Result<ExitOpeningV1, MobileWalletError> {
        let object = entry
            .as_object()
            .ok_or_else(|| invalid_input("exit opening must be an object"))?;
        let value = object
            .get("value")
            .and_then(Value::as_u64)
            .ok_or_else(|| invalid_input("exit opening is missing value"))?;
        let pk = decode_digest_hex(
            object
                .get("pk")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid_input("exit opening is missing pk"))?,
        )?;
        let rho = words4_from_json(
            object
                .get("rho")
                .ok_or_else(|| invalid_input("exit opening is missing rho"))?,
        )?;
        let rcm = words4_from_json(
            object
                .get("rcm")
                .ok_or_else(|| invalid_input("exit opening is missing rcm"))?,
        )?;
        Ok(ExitOpeningV1 {
            value,
            pk,
            rho,
            rcm,
        })
    };
    Ok([parse_one(&array[0])?, parse_one(&array[1])?])
}

fn parse_transaction(value: &Value) -> Result<BlockTransaction, MobileWalletError> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid_input("stripped transaction must be an object"))?;
    let statement_hex = object
        .get("statement_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_input("stripped transaction is missing statement_hex"))?;
    let statement_bytes = hex::decode(statement_hex)
        .map_err(|_| invalid_input("statement_hex is not hexadecimal"))?;
    let statement = StatementV1::from_bytes(&statement_bytes)
        .map_err(|_| invalid_input("invalid transaction statement"))?;
    let ct0 = decode_fixed::<CT_V1_LEN>(
        object
            .get("ct0")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid_input("stripped transaction is missing ct0"))?,
        "ct0",
    )?;
    let ct1 = decode_fixed::<CT_V1_LEN>(
        object
            .get("ct1")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid_input("stripped transaction is missing ct1"))?,
        "ct1",
    )?;
    let exit_openings = match object.get("exit_openings") {
        None | Some(Value::Null) => None,
        Some(value) => Some(parse_exit_openings(value)?),
    };
    let proof = match object.get("proof") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(text)) => hex::decode(text)
            .map_err(|_| invalid_input("stripped transaction proof is not hexadecimal"))?,
        Some(_) => return Err(invalid_input("stripped transaction proof must be hex")),
    };
    Ok(BlockTransaction {
        statement,
        ct0,
        ct1,
        proof,
        exit_openings,
    })
}

fn parse_stripped_block(value: &Value) -> Result<BlockBody, MobileWalletError> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid_input("stripped block entry must be an object"))?;
    let height = object
        .get("height")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid_input("stripped block is missing integer height"))?;
    let header_hex = object
        .get("header")
        .and_then(|header| header.get("header_hex"))
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_input("stripped block is missing header.header_hex"))?;
    let header_bytes = hex::decode(header_hex)
        .map_err(|_| invalid_input("stripped block header_hex is not hexadecimal"))?;
    let header = Header::decode(&header_bytes)
        .map_err(|_| invalid_input("stripped block header_hex is not a canonical header"))?;
    if header.height != height {
        return Err(invalid_input(
            "stripped block height differs from its header",
        ));
    }
    let coinbase = match object.get("coinbase") {
        None | Some(Value::Null) => None,
        Some(coinbase) => {
            let encoded = coinbase
                .get("coinbase_hex")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid_input("stripped block coinbase is missing coinbase_hex"))?;
            let bytes = hex::decode(encoded)
                .map_err(|_| invalid_input("stripped block coinbase_hex is not hexadecimal"))?;
            Some(
                CoinbaseV1::decode(&bytes)
                    .map_err(|_| invalid_input("stripped block coinbase is invalid"))?,
            )
        }
    };
    let mut transactions = Vec::new();
    match object.get("transactions") {
        None | Some(Value::Null) => {}
        Some(Value::Array(entries)) => {
            transactions.reserve(entries.len());
            for entry in entries {
                transactions.push(parse_transaction(entry)?);
            }
        }
        Some(_) => return Err(invalid_input("stripped block transactions must be an array")),
    }
    Ok(BlockBody {
        header,
        coinbase,
        transactions,
    })
}

struct ParsedRange {
    first_height: u64,
    blocks: Vec<BlockBody>,
    next_height: Option<u64>,
}

fn parse_stripped_range(json: &str) -> Result<ParsedRange, MobileWalletError> {
    let value: Value =
        serde_json::from_str(json).map_err(|_| invalid_input("stripped range is not valid JSON"))?;
    let object = value
        .as_object()
        .ok_or_else(|| invalid_input("stripped range must be a JSON object"))?;
    let entries = object
        .get("blocks")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid_input("stripped range has no blocks array"))?;
    if entries.is_empty() {
        return Err(invalid_input("stripped range is empty"));
    }
    if let Some(count) = object.get("count") {
        let count = count
            .as_u64()
            .ok_or_else(|| invalid_input("stripped range count must be an integer"))?;
        if count != entries.len() as u64 {
            return Err(invalid_input("stripped range count does not match its blocks"));
        }
    }
    let next_height = match object.get("next_height") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_u64()
                .ok_or_else(|| invalid_input("stripped range next_height must be an integer"))?,
        ),
    };
    let tip_height = match object.get("tip_height") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_u64()
                .ok_or_else(|| invalid_input("stripped range tip_height must be an integer"))?,
        ),
    };
    let mut blocks = Vec::with_capacity(entries.len());
    for entry in entries {
        blocks.push(parse_stripped_block(entry)?);
    }
    let first_height = blocks[0].header.height;
    let mut previous_id: Option<[u8; 64]> = None;
    for (index, block) in blocks.iter().enumerate() {
        let expected_height = first_height
            .checked_add(index as u64)
            .ok_or_else(|| invalid_input("stripped range height overflow"))?;
        if block.header.height != expected_height {
            return Err(invalid_input(
                "stripped range heights are not contiguous",
            ));
        }
        if let Some(previous) = previous_id {
            if block.header.parent_block_id != previous {
                return Err(invalid_input(
                    "stripped range parent linkage is inconsistent",
                ));
            }
        }
        previous_id = Some(block.header.block_id());
    }
    let last_height = blocks[blocks.len() - 1].header.height;
    if let Some(tip_height) = tip_height {
        if last_height > tip_height {
            return Err(invalid_input(
                "stripped range contains a block above its reported tip",
            ));
        }
    }
    if let Some(next_height) = next_height {
        let expected_next = first_height
            .checked_add(blocks.len() as u64)
            .ok_or_else(|| invalid_input("stripped range next_height overflow"))?;
        if next_height != expected_next {
            return Err(invalid_input(
                "stripped range next_height does not equal start + block count",
            ));
        }
    }
    Ok(ParsedRange {
        first_height,
        blocks,
        next_height,
    })
}

/// Decrypt one normal ciphertext with the wallet's key and return
/// `(commitment, memo_bytes)` when it belongs to this key and the opening
/// matches `expected_commitment`. This uses the frozen core crypto helpers
/// (ML-KEM-1024 decapsulation, AEAD key/nonce derivation, note AAD, AES-GCM,
/// memo-aware plaintext decode) and recomputes the note commitment.
pub(crate) fn decrypt_note_memo(
    keys: &WalletKeys,
    g_pool1: &DigestV1,
    ciphertext: &[u8; CT_V1_LEN],
    expected_commitment: &DigestV1,
) -> Option<(DigestV1, Vec<u8>)> {
    if ciphertext[0] != 1 {
        return None;
    }
    let mut kem_ct = [0u8; CT_V1_KEM_LEN];
    kem_ct.copy_from_slice(&ciphertext[CT_V1_KEM_RANGE]);
    let shared_secret = Zeroizing::new(ml_kem::decapsulate(
        &keys.kem.decapsulation_key,
        &kem_ct,
    )
    .ok()?);
    let g_bytes = encode_digest_v1(g_pool1).ok()?;
    let (key, nonce) = aead_key_nonce_v1(&shared_secret, &g_bytes);
    let key = Zeroizing::new(key);
    let nonce = Zeroizing::new(nonce);
    let aad = note_aead_aad_v1(&g_bytes, ciphertext);
    let plaintext = Zeroizing::new(
        aes256_gcm_decrypt(&key, &nonce, &ciphertext[CT_V1_AEAD_RANGE], &aad).ok()?,
    );
    let (value, rho, rcm, memo) = decode_note_plaintext_with_memo_v1(&plaintext).ok()?;
    let commitment = note_commitment_v1(g_pool1, value, &keys.pk, &rho, &rcm).ok()?;
    if commitment != *expected_commitment {
        return None;
    }
    let memo_bytes = match memo {
        MemoV1::Empty => Vec::new(),
        MemoV1::Utf8(text) => text.into_bytes(),
        MemoV1::Outgoing(record) => record.memo,
    };
    Some((commitment, memo_bytes))
}

fn capture_block_memos(state: &mut WalletState, body: &BlockBody) {
    let g_pool1 = state.wallet.g_pool1();
    let key_count = state.wallet.subaddress_keys_len();
    let mut found: Vec<(DigestV1, Vec<u8>)> = Vec::new();
    let mut outgoing_found: Vec<([u8; 64], crate::wallet_state::OutgoingHistoryExtra)> = Vec::new();
    for tx in &body.transactions {
        for (index, ciphertext) in [&tx.ct0, &tx.ct1].iter().enumerate() {
            let expected = field_to_digest_v1(&tx.statement.cm_out[index]);
            for key_index in 0..key_count {
                let Some(keys) = state.wallet.subaddress_key(key_index) else {
                    continue;
                };
                if let Some(result) = decrypt_note_memo(keys, &g_pool1, ciphertext, &expected) {
                    found.push(result);
                    break;
                }
            }
        }
        if let Ok(txid) = tx.txid() {
            let expected_change = field_to_digest_v1(&tx.statement.cm_out[1]);
            for key_index in 0..key_count {
                let Some(keys) = state.wallet.subaddress_key(key_index) else {
                    continue;
                };
                let mut telemetry = ScanTelemetry::default();
                if let Ok(scanned) =
                    keys.scan_output_v1(&expected_change, &tx.ct1, &mut telemetry)
                {
                    if let Some(record) = scanned.outgoing {
                        outgoing_found.push((
                            txid,
                            crate::wallet_state::OutgoingHistoryExtra {
                                height: body.header.height,
                                amount: record.value,
                                fee: tx.statement.fee,
                                memo: record.memo,
                            },
                        ));
                        break;
                    }
                }
            }
        }
    }
    for (commitment, memo) in found {
        state.incoming_memos.insert(commitment, memo);
    }
    for (txid, extra) in outgoing_found {
        state.outgoing_extras.insert(txid, extra);
    }
}

pub(crate) fn next_sync_cursor(state: &WalletState) -> Result<SyncCursor, MobileWalletError> {
    let next_height = match state.wallet.tip_height() {
        Some(height) => height.checked_add(1).ok_or_else(|| MobileWalletError::Wallet {
            message: "wallet tip height overflow".into(),
        })?,
        None => 0,
    };
    Ok(SyncCursor {
        next_height,
        max_batch: SYNC_MAX_BATCH,
        last_block_hash: state.wallet.tip_block_id().map(hex::encode),
    })
}

pub(crate) fn apply_stripped_block_range(
    state: &mut WalletState,
    json: &str,
) -> Result<SyncProgress, MobileWalletError> {
    let parsed = parse_stripped_range(json)?;
    if parsed.first_height == 0 && state.wallet.tip_height().is_some() {
        // The core would also reject a second different genesis; fail before
        // touching any state.
        let genesis_id = parsed.blocks[0].header.block_id();
        if state.wallet.scanned_height(0).map(|scanned| scanned.block_id) != Some(genesis_id) {
            return Err(map_wallet_error(PowWalletError::InvalidBlock(
                "a different genesis block was already scanned".into(),
            )));
        }
    }
    for block in &parsed.blocks {
        if block.header.g != state.chain_id {
            return Err(invalid_input("stripped block chain id does not match this wallet"));
        }
    }
    let mut blocks_applied = 0u64;
    let mut reorged = false;
    let mut rollback_height: Option<u64> = None;
    for block in &parsed.blocks {
        match state.wallet.scan_block(block, &RealSpendProverV1) {
            Ok(outcome) => {
                if !outcome.already_known {
                    // This block is now on the wallet's canonical path; drop
                    // outgoing history extras at this height or above that
                    // belonged to a replaced branch.
                    state
                        .outgoing_extras
                        .retain(|_, extra| extra.height < block.header.height);
                    blocks_applied = blocks_applied
                        .checked_add(1)
                        .ok_or_else(|| MobileWalletError::Internal {
                            message: "blocks_applied overflow".into(),
                        })?;
                }
                if let Some(info) = outcome.reorg {
                    reorged = true;
                    rollback_height = Some(info.common_ancestor_height);
                }
                capture_block_memos(state, block);
            }
            Err(PowWalletError::MissingAncestor { have, .. }) => {
                // The block's parent is above the wallet tip: this is a gap in
                // the supplied range, not a locatable fork. A retry from the
                // current tip cannot bridge it, so ask for a conservative
                // full resync instead of implying tip+1 is enough.
                let _ = have;
                return Err(MobileWalletError::ReorgDetected {
                    rollback_height: 0,
                });
            }
            Err(PowWalletError::UnknownParent(_)) | Err(PowWalletError::NoTip) => {
                // We cannot locate the common ancestor from this range; the
                // only conservative rollback instruction is a full resync.
                return Err(MobileWalletError::ReorgDetected { rollback_height: 0 });
            }
            Err(other) => return Err(map_wallet_error(other)),
        }
    }
    let _ = parsed.next_height;
    let spendable_atoms = atom_u64(state.wallet.balances().spendable, "spendable balance")?;
    Ok(SyncProgress {
        synced_height: state.wallet.tip_height().unwrap_or(0),
        blocks_applied,
        last_block_hash: state.wallet.tip_block_id().map(hex::encode),
        spendable_atoms,
        reorged,
        rollback_height,
    })
}

/// Parsed `getanchorroots` result: node tip height and the root committed at
/// that height.
pub(crate) struct AnchorTip {
    pub(crate) tip_height: u64,
    pub(crate) root: DigestV1,
}

pub(crate) fn parse_anchor_roots(json: &str) -> Result<AnchorTip, MobileWalletError> {
    let value: Value =
        serde_json::from_str(json).map_err(|_| invalid_input("anchor roots result is not JSON"))?;
    let object = value
        .as_object()
        .ok_or_else(|| invalid_input("anchor roots result must be an object"))?;
    let tip_height = object
        .get("tip_height")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid_input("anchor roots result is missing tip_height"))?;
    let roots = object
        .get("roots")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid_input("anchor roots result is missing roots"))?;
    for entry in roots {
        if entry.get("height").and_then(Value::as_u64) != Some(tip_height) {
            continue;
        }
        let root_text = entry
            .get("root")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid_input("anchor root entry is missing root"))?;
        let root = decode_digest_hex(root_text)?;
        return Ok(AnchorTip { tip_height, root });
    }
    Err(invalid_input(
        "anchor roots result does not include the node tip root",
    ))
}

/// Parse a `getcommitmentpath` result. The caller validates it against its
/// own wallet witness and plan anchor.
pub(crate) struct CommitmentPathResult {
    pub(crate) index: u64,
    pub(crate) leaf: DigestV1,
    pub(crate) path: [DigestV1; 32],
    pub(crate) root: DigestV1,
    pub(crate) position_bits: [bool; 32],
}

pub(crate) fn parse_commitment_path(value: &Value) -> Result<CommitmentPathResult, MobileWalletError> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid_input("commitment path result must be an object"))?;
    let index = object
        .get("index")
        .and_then(Value::as_u64)
        .ok_or_else(|| invalid_input("commitment path result is missing index"))?;
    let leaf = decode_digest_hex(
        object
            .get("leaf")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid_input("commitment path result is missing leaf"))?,
    )?;
    let root = decode_digest_hex(
        object
            .get("root")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid_input("commitment path result is missing root"))?,
    )?;
    let entries = object
        .get("path")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid_input("commitment path result is missing path"))?;
    if entries.len() != 32 {
        return Err(invalid_input("commitment path result must contain 32 siblings"));
    }
    let mut path = [DigestV1::default(); 32];
    for (level, entry) in entries.iter().enumerate() {
        let text = entry
            .as_str()
            .ok_or_else(|| invalid_input("commitment path sibling must be hex"))?;
        path[level] = decode_digest_hex(text)?;
    }
    let bits = object
        .get("position_bits")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid_input("commitment path result is missing position_bits"))?;
    if bits.len() != 32 {
        return Err(invalid_input("commitment path result must contain 32 position bits"));
    }
    let mut position_bits = [false; 32];
    for (level, bit) in bits.iter().enumerate() {
        position_bits[level] = match bit.as_u64() {
            Some(0) => false,
            Some(1) => true,
            _ => return Err(invalid_input("position_bits entries must be 0 or 1")),
        };
    }
    Ok(CommitmentPathResult {
        index,
        leaf,
        path,
        root,
        position_bits,
    })
}

/// Parse the caller-supplied `getcommitmentpath` RPC result strings (one JSON
/// object per input, in plan order) into an index-keyed map. Duplicate indices
/// are rejected.
pub(crate) fn parse_commitment_paths(
    results: &[String],
) -> Result<HashMap<u64, CommitmentPathResult>, MobileWalletError> {
    if results.is_empty() {
        return Err(invalid_input("commitment paths result is empty"));
    }
    let mut out = HashMap::new();
    for text in results {
        let value: Value = serde_json::from_str(text)
            .map_err(|_| invalid_input("commitment path result is not valid JSON"))?;
        let parsed = parse_commitment_path(&value)?;
        if out.insert(parsed.index, parsed).is_some() {
            return Err(invalid_input("duplicate commitment path index"));
        }
    }
    Ok(out)
}

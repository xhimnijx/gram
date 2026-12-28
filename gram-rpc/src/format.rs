//! Canonical JSON views of blocks, transactions and node status.
//!
//! Every byte-valued field is lower-case hexadecimal. Digests use their
//! canonical 48-byte little-endian word encoding. Targets are shown both in
//! conventional big-endian `target` form and as the raw little-endian
//! `target_le` wire form; `header_hex` is always authoritative.

use gram_pow::{CoinbaseV1, DigestV1, Header};
use gram_storage::{coinbase_output_commitment_v1, BlockTransaction, TxKind};
use serde_json::{json, Map, Value};

use crate::backend::{
    AnchorRootsData, BlockData, BlockchainInfo, BlockTemplateData, CommitmentPathData,
    MempoolStats, PeerView, PruneInfo, SendRawTxResult, StrippedRangeData, SubmitBlockResult,
    SupplyData, TipData,
};
use crate::error::RpcError;
use crate::target::{target_hex, target_le_hex};
use crate::util::{digest_hex, encode_hex, json_u128};

pub fn hash_hex(hash: &[u8; 64]) -> String {
    encode_hex(hash)
}

pub fn prune_json(prune: &PruneInfo) -> Value {
    json!({
        "mode": prune.mode.as_str(),
        "keep_blocks": prune.keep_blocks,
        "pruned_below": prune.pruned_below,
        "stripped_history": prune.stripped_history,
        "full_blocks_from": prune.full_blocks_from,
    })
}

pub fn tip_json(tip: &TipData) -> Value {
    json!({
        "height": tip.height,
        "block_id": hash_hex(&tip.block_id),
        "state_root": hash_hex(&tip.state_root),
        "timestamp": tip.timestamp,
        "cumulative_work": target_hex(&tip.cumulative_work),
    })
}

pub fn supply_json(supply: &SupplyData) -> Value {
    json!({
        "subsidy_issued_atoms": json_u128(supply.subsidy_issued),
        "coinbase_value_atoms": json_u128(supply.coinbase_value),
        "fees_charged_atoms": json_u128(supply.fees_charged),
        "fees_reminted_atoms": json_u128(supply.fees_reminted),
        "exit_claims_atoms": json_u128(supply.exit_claims),
        "burned_atoms": json_u128(supply.burned),
        "active_and_immature_pool_value_atoms": json_u128(supply.active_and_immature_pool_value),
        "total_supply_atoms": json_u128(supply.total_supply),
        "unit": "atoms",
    })
}

/// Complete header view including the exact 316-byte wire encoding.
pub fn header_json(header: &Header) -> Value {
    json!({
        "block_id": hash_hex(&header.block_id()),
        "version": header.version,
        "chain_id": hash_hex(&header.g),
        "height": header.height,
        "parent_block_id": hash_hex(&header.parent_block_id),
        "timestamp": header.timestamp,
        "target": target_hex(&header.target),
        "target_le": target_le_hex(&header.target),
        "nonce": header.nonce,
        "state_root": hash_hex(&header.state_root),
        "tx_root": hash_hex(&header.tx_root),
        "header_hex": encode_hex(&header.encode()),
    })
}

pub fn blockchain_info_json(info: &BlockchainInfo) -> Value {
    json!({
        "chain": info.chain,
        "pool": info.pool,
        "pool_version": info.pool_version,
        "blocks": info.blocks,
        "headers": info.headers,
        "best_block_hash": hash_hex(&info.best_block_hash),
        "tip": tip_json(&info.tip),
        "target": target_hex(&info.target),
        "target_le": target_le_hex(&info.target),
        "tip_target": target_hex(&info.tip_target),
        "chain_id": hash_hex(&info.g),
        "g_pool1": digest_hex(&info.g_pool1),
        "state_root": hash_hex(&info.state_root),
        "commitment_root": digest_hex(&info.commitment_root),
        "commitment_count": info.commitment_count,
        "nullifier_count": info.nullifier_count,
        "anchor_ring_root": hash_hex(&info.anchor_ring_root),
        "exit_claim_count": info.exit_claim_count,
        "supply": supply_json(&info.supply),
        "prune": prune_json(&info.prune),
        "pruned_below": info.prune.pruned_below,
    })
}

/// Public peer view. `stem_owner` is deliberately absent from this function:
/// it is never sent on any RPC response.
pub fn peers_json(peers: &[PeerView]) -> Value {
    let mut out = Vec::with_capacity(peers.len());
    for peer in peers {
        out.push(json!({
            "id": peer.id,
            "addr": peer.addr,
            "direction": match peer.direction {
                crate::backend::PeerDirection::Inbound => "inbound",
                crate::backend::PeerDirection::Outbound => "outbound",
            },
            "transport": peer.transport,
            "subver": peer.subver,
            "height": peer.height,
            "last_seen": peer.last_seen,
            "connected": peer.connected,
            "bytes_sent": peer.bytes_sent,
            "bytes_received": peer.bytes_received,
        }));
    }
    Value::Array(out)
}

pub fn mempool_info_json(stats: &MempoolStats) -> Value {
    json!({
        "loaded": true,
        "size": stats.accepted,
        "pending": stats.pending,
        "queued": stats.queued,
        "in_flight": stats.in_flight,
        "orphans": stats.orphans,
        "receipts": stats.receipts,
        "tracked_peers": stats.tracked_peers,
        "bytes": stats.accepted_bytes,
        "pending_bytes": stats.pending_bytes,
        "max_transactions": stats.max_transactions,
        "max_bytes": stats.max_bytes,
        "total_fees_atoms": json_u128(stats.total_fees),
        "min_fee_atoms": stats.min_fee,
    })
}

/// Public coinbase view: every output includes its recomputed commitment.
pub fn coinbase_json(coinbase: &CoinbaseV1, g_pool1: &DigestV1) -> Result<Value, RpcError> {
    let mut outputs = Vec::with_capacity(coinbase.outputs.len());
    for output in &coinbase.outputs {
        let commitment = coinbase_output_commitment_v1(g_pool1, output).map_err(|error| {
            RpcError::internal(format!("coinbase commitment could not be derived: {error}"))
        })?;
        outputs.push(json!({
            "value": output.value,
            "pk": digest_hex(&output.pk),
            "rho": output.rho,
            "rcm": output.rcm,
            "commitment": digest_hex(&commitment),
        }));
    }
    let encoded = coinbase
        .encode()
        .map_err(|error| RpcError::internal(format!("coinbase encode failed: {error}")))?;
    let coinbase_id = coinbase
        .coinbase_id()
        .map_err(|error| RpcError::internal(format!("coinbase id failed: {error}")))?;
    Ok(json!({
        "version": coinbase.version,
        "height": coinbase.height,
        "subsidy": coinbase.subsidy,
        "fees_total": coinbase.fees_total,
        "output_count": coinbase.outputs.len(),
        "outputs": outputs,
        "coinbase_id": hash_hex(&coinbase_id),
        "coinbase_hex": encode_hex(&encoded),
    }))
}

fn statement_digest_hex(statement: &[u8; 345], range: std::ops::Range<usize>) -> String {
    encode_hex(&statement[range])
}

fn words4_json(words: &[u32; 4]) -> Value {
    Value::Array(words.iter().map(|word| Value::from(*word)).collect())
}

fn exit_openings_json(openings: &[gram_pow::ExitOpeningV1; 2]) -> Value {
    Value::Array(
        openings
            .iter()
            .map(|opening| {
                json!({
                    "value": opening.value,
                    "pk": digest_hex(&opening.pk),
                    "rho": words4_json(&opening.rho),
                    "rcm": words4_json(&opening.rcm),
                })
            })
            .collect(),
    )
}

/// Full transaction view. `include_proof` adds the canonical `proof` hex; it
/// is false on the privacy-sync (`getstrippedblock`) surface.
pub fn tx_json(tx: &BlockTransaction, include_proof: bool) -> Result<Value, RpcError> {
    let statement = tx
        .statement_bytes()
        .map_err(|error| RpcError::internal(format!("stored statement is invalid: {error}")))?;
    let kind = tx
        .kind()
        .map_err(|error| RpcError::internal(format!("stored transaction kind is invalid: {error}")))?;
    let kind_name = match kind {
        TxKind::Normal => "normal",
        TxKind::TurnstileExit => "turnstile_exit",
    };
    let mut object = Map::new();
    object.insert("txid".into(), Value::from(hash_hex(&tx.txid().map_err(
        |error| RpcError::internal(format!("txid failed: {error}")),
    )?)));
    object.insert("kind".into(), Value::from(kind_name));
    object.insert("fee".into(), Value::from(tx.statement.fee));
    object.insert("statement_hex".into(), Value::from(encode_hex(&statement)));
    object.insert(
        "g_pool1".into(),
        Value::from(statement_digest_hex(&statement, 1..49)),
    );
    object.insert(
        "anchor_root".into(),
        Value::from(statement_digest_hex(&statement, 49..97)),
    );
    object.insert(
        "nullifiers".into(),
        json!([
            statement_digest_hex(&statement, 97..145),
            statement_digest_hex(&statement, 145..193),
        ]),
    );
    object.insert(
        "output_commitments".into(),
        json!([
            statement_digest_hex(&statement, 193..241),
            statement_digest_hex(&statement, 241..289),
        ]),
    );
    object.insert(
        "ct_binding_digest".into(),
        Value::from(statement_digest_hex(&statement, 297..345)),
    );
    object.insert("ct0".into(), Value::from(encode_hex(&tx.ct0)));
    object.insert("ct1".into(), Value::from(encode_hex(&tx.ct1)));
    object.insert("proof_len".into(), Value::from(tx.proof.len()));
    match &tx.exit_openings {
        Some(openings) => {
            object.insert("exit_openings".into(), exit_openings_json(openings));
        }
        None => {
            object.insert("exit_openings".into(), Value::Null);
        }
    }
    if include_proof {
        object.insert("proof".into(), Value::from(encode_hex(&tx.proof)));
    }
    Ok(Value::Object(object))
}

fn block_txids(data: &BlockData) -> Result<Vec<String>, RpcError> {
    let mut ids = Vec::with_capacity(data.transactions.len() + 1);
    if let Some(coinbase) = &data.coinbase {
        ids.push(hash_hex(&coinbase.coinbase_id().map_err(|error| {
            RpcError::internal(format!("coinbase id failed: {error}"))
        })?));
    }
    for tx in &data.transactions {
        ids.push(hash_hex(
            &tx.txid()
                .map_err(|error| RpcError::internal(format!("txid failed: {error}")))?,
        ));
    }
    Ok(ids)
}

/// `getblock` verbose result. `verbosity` is 1 (txids) or 2 (full tx objects
/// with proofs). Verbosity 0 is handled by the RPC layer as raw hex.
pub fn block_json(data: &BlockData, verbosity: u8) -> Result<Value, RpcError> {
    if verbosity != 1 && verbosity != 2 {
        return Err(RpcError::invalid_params("verbosity must be 0, 1 or 2"));
    }
    let txids = block_txids(data)?;
    let coinbase = match &data.coinbase {
        Some(coinbase) => coinbase_json(coinbase, &data.g_pool1)?,
        None => Value::Null,
    };
    // `txids` always includes the coinbase id first; `transactions` contains
    // regular transactions only (coinbase is its own member).
    let regular_ids: Vec<&String> = txids
        .iter()
        .skip(usize::from(data.coinbase.is_some()))
        .collect();
    let transactions: Vec<Value> = if verbosity == 1 {
        regular_ids
            .iter()
            .map(|id| Value::from((*id).clone()))
            .collect()
    } else {
        let mut out = Vec::with_capacity(data.transactions.len());
        for tx in &data.transactions {
            out.push(tx_json(tx, true)?);
        }
        out
    };
    let mut object = Map::new();
    object.insert(
        "block_id".into(),
        Value::from(hash_hex(&data.header.block_id())),
    );
    object.insert("height".into(), Value::from(data.header.height));
    object.insert("verbose".into(), Value::from(verbosity));
    object.insert("proofs_present".into(), Value::from(data.proofs_present));
    object.insert("stripped".into(), Value::from(false));
    object.insert("size".into(), data.raw.as_ref().map_or(Value::Null, |raw| Value::from(raw.len())));
    object.insert("header".into(), header_json(&data.header));
    object.insert("txids".into(), json!(txids));
    object.insert("coinbase".into(), coinbase);
    object.insert("transactions".into(), Value::Array(transactions));
    Ok(Value::Object(object))
}

/// Proof-free light-wallet sync view. Never contains a `proof` field.
pub fn stripped_block_json(data: &BlockData) -> Result<Value, RpcError> {
    let txids = block_txids(data)?;
    let coinbase = match &data.coinbase {
        Some(coinbase) => coinbase_json(coinbase, &data.g_pool1)?,
        None => Value::Null,
    };
    let mut transactions = Vec::with_capacity(data.transactions.len());
    for tx in &data.transactions {
        transactions.push(tx_json(tx, false)?);
    }
    let mut object = Map::new();
    object.insert("stripped".into(), Value::from(true));
    object.insert("proofs_omitted".into(), Value::from(true));
    object.insert(
        "block_id".into(),
        Value::from(hash_hex(&data.header.block_id())),
    );
    object.insert("height".into(), Value::from(data.header.height));
    object.insert("header".into(), header_json(&data.header));
    object.insert("txids".into(), json!(txids));
    object.insert("coinbase".into(), coinbase);
    object.insert("transactions".into(), Value::Array(transactions));
    object.insert("g_pool1".into(), Value::from(digest_hex(&data.g_pool1)));
    Ok(Value::Object(object))
}

pub fn stripped_range_json(range: &StrippedRangeData) -> Result<Value, RpcError> {
    let mut blocks = Vec::with_capacity(range.blocks.len());
    for block in &range.blocks {
        blocks.push(stripped_block_json(block)?);
    }
    Ok(json!({
        "mode": range.mode.as_str(),
        "pruned_below": range.pruned_below,
        "tip_height": range.tip_height,
        "next_height": range.next_height,
        "count": blocks.len(),
        "blocks": blocks,
    }))
}

pub fn commitment_path_json(path: &CommitmentPathData) -> Value {
    let bits: Vec<u8> = (0..32u32).map(|level| ((path.index >> level) & 1) as u8).collect();
    json!({
        "index": path.index,
        "leaf": digest_hex(&path.leaf),
        "path": path.path.iter().map(digest_hex).collect::<Vec<_>>(),
        "root": digest_hex(&path.root),
        "leaf_count": path.leaf_count,
        "position_bits": bits,
        "note": "path[level] is the sibling at level; bit 0 is the leaf direction (little-endian index).",
    })
}

pub fn anchor_roots_json(data: &AnchorRootsData) -> Value {
    let roots: Vec<Value> = data
        .roots
        .iter()
        .map(|entry| json!({"height": entry.height, "root": digest_hex(&entry.root)}))
        .collect();
    json!({
        "tip_height": data.tip_height,
        "anchor_window": data.anchor_window,
        "from_height": data.from_height,
        "to_height": data.to_height,
        "complete": data.complete,
        "roots": roots,
    })
}

pub fn template_json(template: &BlockTemplateData) -> Result<Value, RpcError> {
    let coinbase = coinbase_json(&template.coinbase, &template.g_pool1)?;
    let coinbase_id = template
        .coinbase
        .coinbase_id()
        .map_err(|error| RpcError::internal(format!("coinbase id failed: {error}")))?;
    let header_hex = encode_hex(&template.header.encode());
    Ok(json!({
        "height": template.header.height,
        "parent_block_id": hash_hex(&template.header.parent_block_id),
        "timestamp": template.header.timestamp,
        "target": target_hex(&template.header.target),
        "target_le": target_le_hex(&template.header.target),
        "state_root": hash_hex(&template.header.state_root),
        "tx_root": hash_hex(&template.header.tx_root),
        "header": header_json(&template.header),
        "header_hex": header_hex,
        "header_length": crate::wire::HEADER_LENGTH,
        "nonce_offset": crate::wire::HEADER_NONCE_OFFSET,
        "mutable": ["nonce"],
        "block_skeleton_hex": encode_hex(&template.block_skeleton),
        "coinbase_id": hash_hex(&coinbase_id),
        "coinbase": coinbase,
        "coinbase_hex": encode_hex(&template.coinbase.encode().map_err(|error| {
            RpcError::internal(format!("coinbase encode failed: {error}"))
        })?),
        "txids": template.txids.iter().map(hash_hex).collect::<Vec<_>>(),
        "transactions": template.txids.iter().map(hash_hex).collect::<Vec<_>>(),
        "regular_count": template.regular_count,
        "fees_total": template.fees_total,
        "subsidy": template.subsidy,
        "selected_bytes": template.selected_bytes,
        "max_regular_txs": template.max_regular_txs,
        "max_block_bytes": template.max_block_bytes,
        "limits": {
            "max_regular_txs": template.max_regular_txs,
            "max_block_bytes": template.max_block_bytes,
        },
        "g_pool1": digest_hex(&template.g_pool1),
    }))
}

pub fn submit_block_json(result: &SubmitBlockResult) -> Value {
    json!({
        "accepted": true,
        "status": result.status,
        "reorged": matches!(result.status, crate::backend::SubmitBlockStatus::Reorged),
        "block_id": hash_hex(&result.block_id),
        "height": result.height,
        "state_root": hash_hex(&result.state_root),
        "cumulative_work": target_hex(&result.cumulative_work),
        "compact_relay": result.compact_relay,
    })
}

pub fn send_raw_json(result: &SendRawTxResult) -> Value {
    json!({
        "txid": hash_hex(&result.txid),
        "status": result.status,
        "relay": result.relay,
    })
}

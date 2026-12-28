//! Strict JSON-RPC 2.0 framing and method dispatch.
//!
//! Only JSON-RPC 2.0 request objects are accepted (`jsonrpc` must be exactly
//! `"2.0"`, `method` a non-empty string, `params` an array/object when
//! present). Batches are bounded by `RpcConfig::max_batch`; notifications are
//! executed without a response. Application errors stay inside the `error`
//! envelope while transport-level conditions (auth, body size, HTTP syntax)
//! are handled by the HTTP layer.

use gram_pow::CoinbaseOutputV1;
use serde_json::{json, Map, Value};

use crate::backend::{BlockSelector, RpcBackend};
use crate::config::RpcConfig;
use crate::error::{RpcError, ERR_PARSE_ERROR};
use crate::format;
use crate::util::{
    decode_hex_array, decode_hex_with, encode_hex, parse_digest_value, parse_u64_value,
    parse_words4_value,
};
use crate::wire;

/// Maximum nodes visited while scanning JSON nesting depth is bounded by the
/// input length; no allocation is performed here.
pub fn json_depth_exceeds(bytes: &[u8], max_depth: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// Parse one JSON body after rejecting over-deep nesting.
pub fn parse_body(body: &[u8], max_depth: usize) -> Result<Value, RpcError> {
    if json_depth_exceeds(body, max_depth) {
        return Err(RpcError::invalid_request("JSON nesting limit exceeded"));
    }
    serde_json::from_slice::<Value>(body)
        .map_err(|error| RpcError::parse_error(format!("invalid JSON: {error}")))
}

/// The effective request-body limit for a parsed value. Only a single
/// `submitblock` / `sendrawtransaction` request gets its larger limit; batches
/// and all other methods use the ordinary limit.
pub fn allowed_body_bytes(value: &Value, config: &RpcConfig) -> usize {
    if let Value::Object(object) = value {
        if let Some(Value::String(method)) = object.get("method") {
            return match method.as_str() {
                "submitblock" => config.max_submit_block_bytes,
                "sendrawtransaction" => config.max_send_raw_transaction_bytes,
                _ => config.max_body_bytes,
            };
        }
    }
    config.max_body_bytes
}

fn error_response(id: Value, error: RpcError) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": error.to_json(),
    })
}

fn success_response(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn valid_id(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.len() <= 128,
        Value::Number(number) => number.is_i64() || number.is_u64(),
        _ => false,
    }
}

/// Handle a parsed request or batch. Returns `None` when every item is a
/// notification (the HTTP layer then sends an empty 200 response).
pub fn handle_value(
    backend: &dyn RpcBackend,
    value: Value,
    config: &RpcConfig,
) -> Option<Value> {
    match value {
        Value::Array(items) => {
            if items.is_empty() || items.len() > config.max_batch {
                return Some(error_response(
                    Value::Null,
                    RpcError::invalid_request(format!(
                        "batch must contain 1..={} requests",
                        config.max_batch
                    )),
                ));
            }
            let mut responses = Vec::new();
            for item in items {
                if let Some(response) = dispatch_one(backend, item) {
                    responses.push(response);
                }
            }
            if responses.is_empty() {
                None
            } else {
                Some(Value::Array(responses))
            }
        }
        other => dispatch_one(backend, other),
    }
}

fn dispatch_one(backend: &dyn RpcBackend, value: Value) -> Option<Value> {
    let Some(object) = value.as_object() else {
        return Some(error_response(
            Value::Null,
            RpcError::invalid_request("request must be a JSON object"),
        ));
    };
    let id_present = object.contains_key("id");
    let id = object.get("id").cloned().unwrap_or(Value::Null);
    if let Some(candidate) = object.get("id") {
        if !valid_id(candidate) {
            return Some(error_response(
                Value::Null,
                RpcError::invalid_request("id must be a string, integer or null"),
            ));
        }
    }
    // Strict top-level member allowlist. Unknown top-level keys are rejected
    // for every body (the streaming large-body lexer does this even earlier,
    // before reading a 2 MiB padding value).
    for key in object.keys() {
        if !matches!(key.as_str(), "jsonrpc" | "id" | "method" | "params") {
            return Some(error_response(
                Value::Null,
                RpcError::invalid_request("unknown top-level JSON-RPC member"),
            ));
        }
    }
    let jsonrpc_ok = matches!(object.get("jsonrpc"), Some(Value::String(v)) if v == "2.0");
    if !jsonrpc_ok {
        return Some(error_response(
            id,
            RpcError::invalid_request("jsonrpc must be \"2.0\""),
        ));
    }
    let method = match object.get("method") {
        Some(Value::String(method)) if !method.is_empty() && method.len() <= 64 => method.as_str(),
        _ => {
            return Some(error_response(
                id,
                RpcError::invalid_request("method must be a non-empty string of at most 64 bytes"),
            ))
        }
    };
    let params = match object.get("params") {
        None => Params::None,
        Some(Value::Array(array)) => Params::Array(array),
        Some(Value::Object(map)) => Params::Object(map),
        Some(_) => {
            return Some(error_response(
                id,
                RpcError::invalid_params("params must be an array or object when present"),
            ))
        }
    };
    let outcome = call_method(backend, method, &params);
    if !id_present {
        // Valid notification: execute, never respond.
        return None;
    }
    Some(match outcome {
        Ok(result) => success_response(id, result),
        Err(error) => error_response(id, error),
    })
}

enum Params<'a> {
    None,
    Array(&'a [Value]),
    Object(&'a Map<String, Value>),
}

fn no_params(params: &Params<'_>) -> Result<(), RpcError> {
    match params {
        Params::None => Ok(()),
        Params::Array(array) if array.is_empty() => Ok(()),
        Params::Object(map) if map.is_empty() => Ok(()),
        _ => Err(RpcError::invalid_params("this method takes no parameters")),
    }
}

fn check_keys(map: &Map<String, Value>, allowed: &[&str]) -> Result<(), RpcError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(RpcError::invalid_params(format!(
                "unknown parameter: {}",
                short_key(key)
            )));
        }
    }
    Ok(())
}

fn short_key(key: &str) -> String {
    if key.len() <= 40 {
        key.to_string()
    } else {
        "parameter name too long".to_string()
    }
}

fn parse_bool(value: &Value) -> Result<bool, RpcError> {
    value
        .as_bool()
        .ok_or_else(|| RpcError::invalid_params("expected a boolean"))
}

fn parse_verbosity(value: &Value) -> Result<u8, RpcError> {
    match value {
        Value::Bool(verbose) => Ok(u8::from(*verbose)),
        Value::Number(number) => match number.as_u64() {
            Some(0) => Ok(0),
            Some(1) => Ok(1),
            Some(2) => Ok(2),
            _ => Err(RpcError::invalid_params("verbosity must be 0, 1 or 2")),
        },
        _ => Err(RpcError::invalid_params("verbosity must be 0, 1, 2 or a boolean")),
    }
}

/// Parse a block selector: 128 hexadecimal characters (optionally `0x`) for a
/// block id, a decimal string, or a non-negative integer for a height.
pub fn parse_block_selector(value: &Value) -> Result<BlockSelector, RpcError> {
    match value {
        Value::Number(number) => number
            .as_u64()
            .map(BlockSelector::Height)
            .ok_or_else(|| RpcError::invalid_params("block height must be an unsigned integer")),
        Value::String(text) => {
            let hex_part = text
                .strip_prefix("0x")
                .or_else(|| text.strip_prefix("0X"))
                .unwrap_or(text);
            if hex_part.len() == 128 && hex_part.is_ascii() && hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                let bytes = decode_hex_array::<64>(hex_part)?;
                return Ok(BlockSelector::Hash(bytes));
            }
            if !text.is_empty()
                && text.len() <= 20
                && text.bytes().all(|b| b.is_ascii_digit())
            {
                return text
                    .parse::<u64>()
                    .map(BlockSelector::Height)
                    .map_err(|_| RpcError::invalid_params("invalid block height"));
            }
            Err(RpcError::invalid_params(
                "block must be a 128-hex block id or a decimal height",
            ))
        }
        _ => Err(RpcError::invalid_params(
            "block must be a 128-hex block id, decimal height string or integer",
        )),
    }
}

fn selector_from_object(map: &Map<String, Value>) -> Result<BlockSelector, RpcError> {
    match (map.get("block"), map.get("hash")) {
        (Some(value), None) | (None, Some(value)) => parse_block_selector(value),
        (Some(_), Some(_)) => Err(RpcError::invalid_params(
            "specify only one of block/hash",
        )),
        (None, None) => Err(RpcError::invalid_params("missing block selector")),
    }
}

fn parse_optional_nullable<T>(
    map: &Map<String, Value>,
    key: &str,
    parse: impl Fn(&Value) -> Result<T, RpcError>,
) -> Result<Option<T>, RpcError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => Ok(Some(parse(value)?)),
    }
}

fn parse_count_u64(value: &Value, max: u64, name: &str) -> Result<u32, RpcError> {
    let raw = parse_u64_value(value)?;
    if raw == 0 || raw > max {
        return Err(RpcError::invalid_params(format!(
            "{name} must be in 1..={max}"
        )));
    }
    u32::try_from(raw).map_err(|_| RpcError::invalid_params(format!("{name} is too large")))
}

fn parse_payout(value: &Value) -> Result<CoinbaseOutputV1, RpcError> {
    let object = value
        .as_object()
        .ok_or_else(|| RpcError::invalid_params("each payout must be an object"))?;
    check_keys(object, &["value", "pk", "rho", "rcm"])?;
    let value = object
        .get("value")
        .ok_or_else(|| RpcError::invalid_params("payout is missing value"))?
        .as_u64()
        .ok_or_else(|| RpcError::invalid_params("payout value must be an unsigned integer"))?;
    if value == 0 {
        return Err(RpcError::invalid_params("payout value must be >= 1"));
    }
    let pk = parse_digest_value(
        object
            .get("pk")
            .ok_or_else(|| RpcError::invalid_params("payout is missing pk"))?,
    )?;
    let rho = parse_words4_value(
        object
            .get("rho")
            .ok_or_else(|| RpcError::invalid_params("payout is missing rho"))?,
    )?;
    let rcm = parse_words4_value(
        object
            .get("rcm")
            .ok_or_else(|| RpcError::invalid_params("payout is missing rcm"))?,
    )?;
    Ok(CoinbaseOutputV1 {
        value,
        pk,
        rho,
        rcm,
    })
}

/// Parse a 1..=128 payout array. This is shared by `getblocktemplate` and the
/// Stratum/P2Pool payout-set method.
pub fn parse_payouts(value: &Value) -> Result<Vec<CoinbaseOutputV1>, RpcError> {
    let array = value
        .as_array()
        .ok_or_else(|| RpcError::invalid_params("payouts must be an array"))?;
    if array.is_empty() || array.len() > gram_pow::COINBASE_V1_MAX_OUTPUTS {
        return Err(RpcError::invalid_params(format!(
            "payout count must be 1..={}",
            gram_pow::COINBASE_V1_MAX_OUTPUTS
        )));
    }
    let mut out = Vec::with_capacity(array.len());
    for item in array {
        out.push(parse_payout(item)?);
    }
    Ok(out)
}

fn pruned_from_backend(backend: &dyn RpcBackend, detail: &str) -> RpcError {
    match backend.get_blockchain_info() {
        Ok(info) => RpcError::pruned(info.prune.mode.as_str(), info.prune.pruned_below, detail),
        Err(_) => RpcError::pruned("unknown", 0, detail),
    }
}

fn call_method(
    backend: &dyn RpcBackend,
    method: &str,
    params: &Params<'_>,
) -> Result<Value, RpcError> {
    match method {
        "getblockchaininfo" => {
            no_params(params)?;
            let info = backend.get_blockchain_info()?;
            Ok(format::blockchain_info_json(&info))
        }
        "getpeerinfo" => {
            no_params(params)?;
            let peers = backend.get_peer_info()?;
            Ok(format::peers_json(&peers))
        }
        "getmempoolinfo" => {
            no_params(params)?;
            let stats = backend.get_mempool_info()?;
            Ok(format::mempool_info_json(&stats))
        }
        "getblockheader" => {
            let (selector, verbose) = match params {
                Params::Array(array) => {
                    if array.is_empty() || array.len() > 2 {
                        return Err(RpcError::invalid_params(
                            "getblockheader expects [block, verbose?]",
                        ));
                    }
                    let selector = parse_block_selector(&array[0])?;
                    let verbose = match array.get(1) {
                        Some(value) => parse_bool(value)?,
                        None => true,
                    };
                    (selector, verbose)
                }
                Params::Object(map) => {
                    check_keys(map, &["block", "hash", "verbose"])?;
                    let selector = selector_from_object(map)?;
                    let verbose = match map.get("verbose") {
                        Some(value) => parse_bool(value)?,
                        None => true,
                    };
                    (selector, verbose)
                }
                Params::None => {
                    return Err(RpcError::invalid_params(
                        "getblockheader expects a block selector",
                    ))
                }
            };
            let header = backend.get_header(selector)?;
            if verbose {
                Ok(format::header_json(&header))
            } else {
                Ok(Value::from(encode_hex(&header.encode())))
            }
        }
        "getblock" => {
            let (selector, verbosity) = match params {
                Params::Array(array) => {
                    if array.is_empty() || array.len() > 2 {
                        return Err(RpcError::invalid_params(
                            "getblock expects [block, verbosity?]",
                        ));
                    }
                    let selector = parse_block_selector(&array[0])?;
                    let verbosity = match array.get(1) {
                        Some(value) => parse_verbosity(value)?,
                        None => 1,
                    };
                    (selector, verbosity)
                }
                Params::Object(map) => {
                    check_keys(map, &["block", "hash", "verbosity"])?;
                    let selector = selector_from_object(map)?;
                    let verbosity = match map.get("verbosity") {
                        Some(value) => parse_verbosity(value)?,
                        None => 1,
                    };
                    (selector, verbosity)
                }
                Params::None => {
                    return Err(RpcError::invalid_params("getblock expects a block selector"))
                }
            };
            match verbosity {
                0 => {
                    let raw = backend.get_block_raw(selector)?;
                    Ok(Value::from(encode_hex(&raw)))
                }
                1 | 2 => {
                    let data = backend.get_block_data(selector)?;
                    if verbosity == 2 && !data.proofs_present {
                        return Err(pruned_from_backend(
                            backend,
                            "proof data is not retained for this block",
                        ));
                    }
                    format::block_json(&data, verbosity)
                }
                _ => Err(RpcError::invalid_params("verbosity must be 0, 1 or 2")),
            }
        }
        "sendrawtransaction" => {
            let raw_value = match params {
                Params::Array(array) if array.len() == 1 => &array[0],
                Params::Object(map) => {
                    check_keys(map, &["raw"])?;
                    map.get("raw")
                        .ok_or_else(|| RpcError::invalid_params("missing raw transaction"))?
                }
                _ => {
                    return Err(RpcError::invalid_params(
                        "sendrawtransaction expects [raw_hex]",
                    ))
                }
            };
            let text = raw_value
                .as_str()
                .ok_or_else(|| RpcError::invalid_params("raw transaction must be a hex string"))?;
            if text.len() > wire::MAX_RAW_TX_FRAME_BYTES.saturating_mul(2).saturating_add(2) {
                return Err(RpcError::invalid_params("raw transaction exceeds maximum size"));
            }
            let raw = decode_hex_with(text, true)?;
            if raw.is_empty() {
                return Err(RpcError::invalid_params("raw transaction is empty"));
            }
            if raw.len() > wire::MAX_RAW_TX_FRAME_BYTES {
                return Err(RpcError::invalid_params(format!(
                    "raw transaction is {} bytes, above the {} byte limit",
                    raw.len(),
                    wire::MAX_RAW_TX_FRAME_BYTES
                )));
            }
            let result = backend.send_raw_transaction(&raw)?;
            Ok(format::send_raw_json(&result))
        }
        "getstrippedblock" => {
            let selector = match params {
                Params::Array(array) if array.len() == 1 => parse_block_selector(&array[0])?,
                Params::Object(map) => {
                    check_keys(map, &["block", "hash"])?;
                    selector_from_object(map)?
                }
                _ => {
                    return Err(RpcError::invalid_params(
                        "getstrippedblock expects [block]",
                    ))
                }
            };
            let data = backend.get_stripped_block(selector)?;
            format::stripped_block_json(&data)
        }
        "getstrippedblockrange" => {
            let (start_height, count) = match params {
                Params::Array(array) => {
                    if array.is_empty() || array.len() > 2 {
                        return Err(RpcError::invalid_params(
                            "getstrippedblockrange expects [start_height, count?]",
                        ));
                    }
                    let start = parse_u64_value(&array[0])?;
                    let count = match array.get(1) {
                        Some(value) => parse_count_u64(value, MAX_STRIPPED_RANGE as u64, "count")?,
                        None => DEFAULT_STRIPPED_RANGE,
                    };
                    (start, count)
                }
                Params::Object(map) => {
                    check_keys(map, &["start_height", "from_height", "count"])?;
                    let start = match (map.get("start_height"), map.get("from_height")) {
                        (Some(value), None) | (None, Some(value)) => parse_u64_value(value)?,
                        (Some(_), Some(_)) => {
                            return Err(RpcError::invalid_params(
                                "specify only one of start_height/from_height",
                            ))
                        }
                        (None, None) => {
                            return Err(RpcError::invalid_params("missing start_height"))
                        }
                    };
                    let count = match map.get("count") {
                        Some(value) => parse_count_u64(value, MAX_STRIPPED_RANGE as u64, "count")?,
                        None => DEFAULT_STRIPPED_RANGE,
                    };
                    (start, count)
                }
                Params::None => {
                    return Err(RpcError::invalid_params(
                        "getstrippedblockrange expects a start height",
                    ))
                }
            };
            let range = backend.get_stripped_block_range(start_height, count)?;
            format::stripped_range_json(&range)
        }
        "getcommitmentpath" => {
            let index = match params {
                Params::Array(array) if array.len() == 1 => parse_u64_value(&array[0])?,
                Params::Object(map) => {
                    check_keys(map, &["index"])?;
                    parse_u64_value(
                        map.get("index")
                            .ok_or_else(|| RpcError::invalid_params("missing index"))?,
                    )?
                }
                _ => {
                    return Err(RpcError::invalid_params(
                        "getcommitmentpath expects [index]",
                    ))
                }
            };
            let path = backend.get_commitment_path(index)?;
            Ok(format::commitment_path_json(&path))
        }
        "getanchorroots" => {
            let (from_height, count) = match params {
                Params::None => (None, None),
                Params::Array(array) => {
                    if array.len() > 2 {
                        return Err(RpcError::invalid_params(
                            "getanchorroots expects [from_height?, count?]",
                        ));
                    }
                    let from = match array.first() {
                        Some(Value::Null) | None => None,
                        Some(value) => Some(parse_u64_value(value)?),
                    };
                    let count = match array.get(1) {
                        Some(Value::Null) | None => None,
                        Some(value) => Some(parse_count_u64(value, MAX_ANCHOR_ROOTS, "count")?),
                    };
                    (from, count)
                }
                Params::Object(map) => {
                    check_keys(map, &["from_height", "count"])?;
                    let from = parse_optional_nullable(map, "from_height", parse_u64_value)?;
                    let count = parse_optional_nullable(map, "count", |value| {
                        parse_count_u64(value, MAX_ANCHOR_ROOTS, "count")
                    })?;
                    (from, count)
                }
            };
            let roots = backend.get_anchor_roots(from_height, count)?;
            Ok(format::anchor_roots_json(&roots))
        }
        "getblocktemplate" => {
            let payouts_value = match params {
                Params::Array(array) if array.len() == 1 => &array[0],
                Params::Object(map) => {
                    check_keys(map, &["payouts", "outputs"])?;
                    match (map.get("payouts"), map.get("outputs")) {
                        (Some(value), None) | (None, Some(value)) => value,
                        (Some(_), Some(_)) => {
                            return Err(RpcError::invalid_params(
                                "specify only one of payouts/outputs",
                            ))
                        }
                        (None, None) => {
                            return Err(RpcError::invalid_params("missing payouts"))
                        }
                    }
                }
                _ => {
                    return Err(RpcError::invalid_params(
                        "getblocktemplate expects {\"payouts\":[...]}",
                    ))
                }
            };
            let payouts = parse_payouts(payouts_value)?;
            let template = backend.get_block_template(&payouts)?;
            format::template_json(&template)
        }
        "submitblock" => {
            let block_value = match params {
                Params::Array(array) if array.len() == 1 => &array[0],
                Params::Object(map) => {
                    check_keys(map, &["block"])?;
                    map.get("block")
                        .ok_or_else(|| RpcError::invalid_params("missing block"))?
                }
                _ => {
                    return Err(RpcError::invalid_params(
                        "submitblock expects [block_hex]",
                    ))
                }
            };
            let text = block_value
                .as_str()
                .ok_or_else(|| RpcError::invalid_params("block must be a hex string"))?;
            if text.len() > gram_pow::MAX_BLOCK_BYTES.saturating_mul(2).saturating_add(2) {
                return Err(RpcError::invalid_params("block exceeds MAX_BLOCK_BYTES"));
            }
            let raw = decode_hex_with(text, true)?;
            if raw.is_empty() || raw.len() > gram_pow::MAX_BLOCK_BYTES {
                return Err(RpcError::invalid_params(format!(
                    "block must be 1..={} bytes",
                    gram_pow::MAX_BLOCK_BYTES
                )));
            }
            let result = backend.submit_block(&raw)?;
            Ok(format::submit_block_json(&result))
        }
        other => Err(RpcError::method_not_found(other)),
    }
}

/// Largest range accepted by `getstrippedblockrange`.
pub const MAX_STRIPPED_RANGE: u32 = 64;
/// Default range length when `count` is omitted.
pub const DEFAULT_STRIPPED_RANGE: u32 = 16;
/// Largest `count` accepted by `getanchorroots` (the full anchor window).
pub const MAX_ANCHOR_ROOTS: u64 = gram_pow::ANCHOR_WINDOW as u64;

/// Only used by unit tests to assert parse errors carry the right code.
pub fn is_parse_error(error: &RpcError) -> bool {
    error.code == ERR_PARSE_ERROR
}

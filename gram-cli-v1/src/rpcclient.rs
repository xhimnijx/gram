#![forbid(unsafe_code)]
//! Typed-ish access to the frozen `gram-rpc` client plus reconstruction of
//! canonical `BlockBody` values from the proof-free light-wallet JSON feed.

use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;

use gram_circuit_v1::types::StatementV1;
use gram_pow::{CoinbaseV1, ExitOpeningV1, Header};
use gram_rpc::client::RpcClient;
use gram_rpc::config::BearerToken;
use gram_storage::{BlockBody, BlockTransaction};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::args::Args;
use crate::error::CliError;
use crate::genesis::decode_digest_hex;
use crate::secret::read_secret;

pub fn parse_rpc_addr(text: &str) -> Result<SocketAddr, CliError> {
    let trimmed = text.trim();
    let without_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    if trimmed.starts_with("https://") {
        return Err(CliError::usage(
            "RPC is plain loopback HTTP only; https is not supported by gram-rpc",
        ));
    }
    let authority = without_scheme.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(CliError::usage("empty RPC address"));
    }
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let mut resolved = authority
        .to_socket_addrs()
        .map_err(|_| CliError::usage("RPC address must be host:port or ip:port"))?;
    resolved
        .next()
        .ok_or_else(|| CliError::usage("RPC address did not resolve"))
}

pub fn connect_with_token(rpc: &str, token: Option<&[u8]>) -> Result<RpcClient, CliError> {
    let addr = parse_rpc_addr(rpc)?;
    let mut client = RpcClient::new(addr);
    if let Some(bytes) = token {
        let bearer = BearerToken::from_bytes(bytes)
            .map_err(|_| CliError::runtime("RPC token must be 32..=1024 bytes"))?;
        client = client.with_token(Arc::new(bearer));
    }
    Ok(client)
}

/// Read the token source (if any) and connect. A missing explicit source
/// falls back to the `GRAM_RPC_TOKEN` environment variable when set.
pub fn connect_from_args(
    args: &Args,
) -> Result<(RpcClient, SocketAddr), CliError> {
    let rpc = args
        .opt("rpc")
        .or_else(|| args.opt("rpc-url"))
        .unwrap_or("127.0.0.1:8545");
    let explicit = read_secret(
        args,
        "token-source",
        "token-file",
        "token-env",
        "token-stdin",
        "RPC token",
        None,
    )?;
    let fallback = if explicit.is_some() {
        None
    } else {
        std::env::var_os("GRAM_RPC_TOKEN").map(|value| {
            Zeroizing::new(value.to_string_lossy().into_owned().into_bytes())
        })
    };
    let token = explicit.as_ref().or(fallback.as_ref());
    let addr = parse_rpc_addr(rpc)?;
    let client = connect_with_token(rpc, token.map(|value| value.as_slice()))?;
    Ok((client, addr))
}

pub fn call(client: &mut RpcClient, method: &str, params: Value) -> Result<Value, CliError> {
    client
        .call(method, params)
        .map_err(|error| CliError::runtime(format!("RPC {method} failed: {error}")))
}

pub fn blockchain_info(client: &mut RpcClient) -> Result<Value, CliError> {
    call(client, "getblockchaininfo", json!([]))
}

pub fn mempool_info(client: &mut RpcClient) -> Result<Value, CliError> {
    call(client, "getmempoolinfo", json!([]))
}

pub fn peer_info(client: &mut RpcClient) -> Result<Value, CliError> {
    call(client, "getpeerinfo", json!([]))
}

pub fn stripped_range(
    client: &mut RpcClient,
    start_height: u64,
    count: u32,
) -> Result<Value, CliError> {
    call(client, "getstrippedblockrange", json!([start_height, count]))
}

pub fn field_u64(value: &Value, field: &str) -> Result<u64, CliError> {
    value
        .get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| CliError::runtime(format!("RPC response is missing integer '{field}'")))
}

pub fn field_str<'a>(value: &'a Value, field: &str) -> Result<&'a str, CliError> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| CliError::runtime(format!("RPC response is missing string '{field}'")))
}

fn hex_fixed<const N: usize>(name: &str, value: &str) -> Result<[u8; N], CliError> {
    let bytes = hex::decode(value)
        .map_err(|_| CliError::runtime(format!("{name} is not hexadecimal")))?;
    if bytes.len() != N {
        return Err(CliError::runtime(format!(
            "{name} must be {N} bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn words4(value: &Value, name: &str) -> Result<[u32; 4], CliError> {
    let array = value
        .as_array()
        .ok_or_else(|| CliError::runtime(format!("{name} must be a 4-word array")))?;
    if array.len() != 4 {
        return Err(CliError::runtime(format!("{name} must contain 4 words")));
    }
    let mut out = [0u32; 4];
    for (index, entry) in array.iter().enumerate() {
        out[index] = entry
            .as_u64()
            .and_then(|word| u32::try_from(word).ok())
            .ok_or_else(|| CliError::runtime(format!("{name}[{index}] is not a u32")))?;
    }
    Ok(out)
}

pub fn exit_openings_from_json(value: &Value) -> Result<[ExitOpeningV1; 2], CliError> {
    let array = value
        .as_array()
        .ok_or_else(|| CliError::runtime("exit_openings must be an array"))?;
    if array.len() != 2 {
        return Err(CliError::runtime("exit_openings must contain two entries"));
    }
    let parse = |entry: &Value| -> Result<ExitOpeningV1, CliError> {
        let pk = decode_digest_hex(
            entry
                .get("pk")
                .and_then(Value::as_str)
                .ok_or_else(|| CliError::runtime("exit opening missing pk"))?,
        )
        .map_err(|error| CliError::runtime(format!("exit opening pk: {error}")))?;
        Ok(ExitOpeningV1 {
            value: entry
                .get("value")
                .and_then(Value::as_u64)
                .ok_or_else(|| CliError::runtime("exit opening missing value"))?,
            pk,
            rho: words4(
                entry
                    .get("rho")
                    .ok_or_else(|| CliError::runtime("exit opening missing rho"))?,
                "rho",
            )?,
            rcm: words4(
                entry
                    .get("rcm")
                    .ok_or_else(|| CliError::runtime("exit opening missing rcm"))?,
                "rcm",
            )?,
        })
    };
    Ok([parse(&array[0])?, parse(&array[1])?])
}

/// Rebuild one `BlockTransaction` from a `tx_json` view. Works for both the
/// stripped feed and full `getblock` verbosity-2 views.
pub fn transaction_from_json(value: &Value) -> Result<BlockTransaction, CliError> {
    let statement_hex = field_str(value, "statement_hex")?;
    let statement_bytes = hex::decode(statement_hex)
        .map_err(|_| CliError::runtime("statement_hex is not hexadecimal"))?;
    let statement = StatementV1::from_bytes(&statement_bytes)
        .map_err(|error| CliError::runtime(format!("invalid transaction statement: {error}")))?;
    let ct0 = hex_fixed::<1852>("ct0", field_str(value, "ct0")?)?;
    let ct1 = hex_fixed::<1852>("ct1", field_str(value, "ct1")?)?;
    let exit_openings = match value.get("exit_openings") {
        None | Some(Value::Null) => None,
        Some(openings) => Some(exit_openings_from_json(openings)?),
    };
    let proof = match value.get("proof") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(text)) => hex::decode(text)
            .map_err(|_| CliError::runtime("transaction proof is not hexadecimal"))?,
        Some(_) => return Err(CliError::runtime("transaction proof must be a hex string")),
    };
    Ok(BlockTransaction {
        statement,
        ct0,
        ct1,
        proof,
        exit_openings,
    })
}

/// Rebuild a canonical block body from a proof-free `getstrippedblock*` JSON
/// block. Proof bytes are empty, exactly as the light-wallet feed permits.
pub fn block_from_stripped_json(value: &Value) -> Result<BlockBody, CliError> {
    let header_hex = value
        .get("header")
        .and_then(|header| header.get("header_hex"))
        .and_then(Value::as_str)
        .ok_or_else(|| CliError::runtime("stripped block JSON is missing header.header_hex"))?;
    let header = Header::decode(
        &hex::decode(header_hex).map_err(|_| CliError::runtime("header_hex is not hex"))?,
    )
    .map_err(|error| CliError::runtime(format!("stripped block header decode: {error}")))?;
    if let Some(expected) = value.get("height").and_then(Value::as_u64) {
        if header.height != expected {
            return Err(CliError::runtime(
                "stripped block height differs from its header",
            ));
        }
    }
    let coinbase = match value.get("coinbase") {
        None | Some(Value::Null) => None,
        Some(coinbase) => {
            let encoded = coinbase
                .get("coinbase_hex")
                .and_then(Value::as_str)
                .ok_or_else(|| CliError::runtime("stripped block coinbase is missing coinbase_hex"))?;
            Some(
                CoinbaseV1::decode(
                    &hex::decode(encoded)
                        .map_err(|_| CliError::runtime("coinbase_hex is not hex"))?,
                )
                .map_err(|error| CliError::runtime(format!("coinbase decode: {error}")))?,
            )
        }
    };
    let mut transactions = Vec::new();
    if let Some(array) = value.get("transactions").and_then(Value::as_array) {
        transactions.reserve(array.len());
        for entry in array {
            transactions.push(transaction_from_json(entry)?);
        }
    }
    Ok(BlockBody {
        header,
        coinbase,
        transactions,
    })
}

pub fn txid_hex(tx: &BlockTransaction) -> Result<String, CliError> {
    Ok(hex::encode(
        tx.txid()
            .map_err(|error| CliError::runtime(format!("transaction id: {error}")))?,
    ))
}

pub fn decode_txid(text: &str) -> Result<[u8; 64], CliError> {
    let text = text.trim().strip_prefix("0x").unwrap_or(text.trim());
    if text.len() != 128 {
        return Err(CliError::usage("txid must be exactly 128 hexadecimal characters"));
    }
    let bytes = hex::decode(text).map_err(|_| CliError::usage("txid is not hexadecimal"))?;
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn encode_raw_tx(tx: &BlockTransaction) -> Result<Vec<u8>, CliError> {
    gram_rpc::wire::encode_raw_transaction(tx)
        .map_err(|error| CliError::runtime(format!("transaction encode: {error}")))
}

pub fn broadcast_raw(
    client: &mut RpcClient,
    raw: &[u8],
) -> Result<Value, CliError> {
    call(client, "sendrawtransaction", json!([hex::encode(raw)]))
}

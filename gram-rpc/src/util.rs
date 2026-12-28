//! Small helpers: canonical hex, digest encoding and constant-time comparison.

use gram_pow::{DigestV1, DIGEST_V1_BYTES};

use crate::error::RpcError;

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Lowercase hexadecimal. Never panics.
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Decode an even-length ASCII hexadecimal string. A leading `0x` is accepted
/// only when `allow_prefix` is true. The input length is bounded by the caller.
pub fn decode_hex_with(bytes: &str, allow_prefix: bool) -> Result<Vec<u8>, RpcError> {
    let text = if allow_prefix {
        bytes.strip_prefix("0x").or_else(|| bytes.strip_prefix("0X")).unwrap_or(bytes)
    } else {
        bytes
    };
    if text.len() % 2 != 0 {
        return Err(RpcError::invalid_params("hex string must have an even length"));
    }
    if !text.is_ascii() {
        return Err(RpcError::invalid_params("hex string must be ASCII"));
    }
    let raw = text.as_bytes();
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks_exact(2) {
        let high = hex_nibble(pair[0])
            .ok_or_else(|| RpcError::invalid_params("invalid hexadecimal character"))?;
        let low = hex_nibble(pair[1])
            .ok_or_else(|| RpcError::invalid_params("invalid hexadecimal character"))?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

/// Decode strict hexadecimal (no prefix).
pub fn decode_hex(bytes: &str) -> Result<Vec<u8>, RpcError> {
    decode_hex_with(bytes, false)
}

/// Decode a fixed-size byte array from hex.
pub fn decode_hex_array<const N: usize>(bytes: &str) -> Result<[u8; N], RpcError> {
    let raw = decode_hex_with(bytes, true)?;
    if raw.len() != N {
        return Err(RpcError::invalid_params(format!(
            "expected {} hex bytes, got {}",
            N,
            raw.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Encode a `DigestV1` as its canonical 48-byte little-endian representation.
pub fn digest_bytes(digest: &DigestV1) -> [u8; DIGEST_V1_BYTES] {
    let mut out = [0u8; DIGEST_V1_BYTES];
    for (index, word) in digest.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Canonical lower-case hex of a 12-word digest.
pub fn digest_hex(digest: &DigestV1) -> String {
    encode_hex(&digest_bytes(digest))
}

/// Constant-time byte-string comparison.
///
/// Uses `subtle::ConstantTimeEq`; length differences always compare false and
/// do not cause an early exit in the byte loop.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    bool::from(left.ct_eq(right))
}

/// Decode a canonical 12-word digest from 96 hex chars or a JSON array of 12
/// canonical `u32` words. Invalid encodings are parameter errors.
pub fn parse_digest_value(value: &serde_json::Value) -> Result<DigestV1, RpcError> {
    match value {
        serde_json::Value::String(text) => {
            let raw = decode_hex_with(text, true)?;
            if raw.len() != DIGEST_V1_BYTES {
                return Err(RpcError::invalid_params(format!(
                    "digest must encode {} bytes, got {}",
                    DIGEST_V1_BYTES,
                    raw.len()
                )));
            }
            gram_pow::decode_digest_v1(&raw)
                .map_err(|error| RpcError::invalid_params(format!("non-canonical digest: {error}")))
        }
        serde_json::Value::Array(items) => {
            if items.len() != 12 {
                return Err(RpcError::invalid_params("digest array must have 12 words"));
            }
            let mut out = [0u32; 12];
            for (index, item) in items.iter().enumerate() {
                let word = item
                    .as_u64()
                    .ok_or_else(|| RpcError::invalid_params("digest word must be an unsigned integer"))?;
                if word > u32::MAX as u64 {
                    return Err(RpcError::invalid_params("digest word exceeds u32"));
                }
                if !gram_pow::is_canonical_word_v1(word as u32) {
                    return Err(RpcError::invalid_params("non-canonical field word"));
                }
                out[index] = word as u32;
            }
            Ok(out)
        }
        _ => Err(RpcError::invalid_params(
            "digest must be a hex string or a 12-word array",
        )),
    }
}

/// Decode canonical `[u32; 4]` from a JSON array of exactly four words.
pub fn parse_words4_value(value: &serde_json::Value) -> Result<[u32; 4], RpcError> {
    let items = value
        .as_array()
        .ok_or_else(|| RpcError::invalid_params("field must be an array of 4 words"))?;
    if items.len() != 4 {
        return Err(RpcError::invalid_params("field array must have exactly 4 words"));
    }
    let mut out = [0u32; 4];
    for (index, item) in items.iter().enumerate() {
        let word = item
            .as_u64()
            .ok_or_else(|| RpcError::invalid_params("field word must be an unsigned integer"))?;
        if word > u32::MAX as u64 {
            return Err(RpcError::invalid_params("field word exceeds u32"));
        }
        if !gram_pow::is_canonical_word_v1(word as u32) {
            return Err(RpcError::invalid_params("non-canonical field word"));
        }
        out[index] = word as u32;
    }
    Ok(out)
}

/// Parse a `u64` JSON integer or a decimal string.
pub fn parse_u64_value(value: &serde_json::Value) -> Result<u64, RpcError> {
    match value {
        serde_json::Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| RpcError::invalid_params("expected an unsigned integer")),
        serde_json::Value::String(text) if !text.is_empty() && text.len() <= 20 => text
            .parse::<u64>()
            .map_err(|_| RpcError::invalid_params("expected an unsigned integer")),
        _ => Err(RpcError::invalid_params("expected an unsigned integer")),
    }
}

/// Encode a `u128` as a JSON integer when it fits a `u64`, otherwise a decimal
/// string. JSON has no portable 128-bit integer.
pub fn json_u128(value: u128) -> serde_json::Value {
    if let Ok(small) = u64::try_from(value) {
        serde_json::Value::from(small)
    } else {
        serde_json::Value::from(value.to_string())
    }
}

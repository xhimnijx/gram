//! Small shared helpers for digest/word parsing, network names and safe atom
//! conversion.

use std::fmt::Display;

use gram_pow::{decode_digest_v1, DigestV1};
use gram_wallet::address::NetworkId;
use serde_json::Value;

use crate::MobileWalletError;

pub(crate) fn parse_network(network: &str) -> Result<NetworkId, MobileWalletError> {
    match network {
        "mainnet" => Ok(NetworkId::Mainnet),
        "testnet" => Ok(NetworkId::Testnet),
        "regtest" => Ok(NetworkId::Regtest),
        _ => Err(MobileWalletError::InvalidInput {
            message: "network must be mainnet, testnet or regtest".into(),
        }),
    }
}

pub(crate) fn network_name(network: NetworkId) -> &'static str {
    match network {
        NetworkId::Mainnet => "mainnet",
        NetworkId::Testnet => "testnet",
        NetworkId::Regtest => "regtest",
    }
}

/// Convert a wide atom amount into the FFI's u64 field. Never truncates.
pub(crate) fn atom_u64(value: u128, what: &str) -> Result<u64, MobileWalletError> {
    u64::try_from(value).map_err(|_| MobileWalletError::Wallet {
        message: format!("{what} exceeds the u64 atom range"),
    })
}

pub(crate) fn decode_hash_hex(text: &str) -> Result<[u8; 64], MobileWalletError> {
    let trimmed = text.trim();
    let trimmed = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    let bytes = hex::decode(trimmed).map_err(|_| MobileWalletError::InvalidInput {
        message: "hash is not hexadecimal".into(),
    })?;
    if bytes.len() != 64 {
        return Err(MobileWalletError::InvalidInput {
            message: "hash must be 64 bytes (128 hexadecimal characters)".into(),
        });
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub(crate) fn decode_digest_hex(text: &str) -> Result<DigestV1, MobileWalletError> {
    let trimmed = text.trim();
    let trimmed = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    let bytes = hex::decode(trimmed).map_err(|_| MobileWalletError::InvalidInput {
        message: "digest is not hexadecimal".into(),
    })?;
    if bytes.len() != 48 {
        return Err(MobileWalletError::InvalidInput {
            message: "digest must be 48 bytes (96 hexadecimal characters)".into(),
        });
    }
    decode_digest_v1(&bytes).map_err(|_| MobileWalletError::InvalidInput {
        message: "digest contains a non-canonical field word".into(),
    })
}

pub(crate) fn words4_from_json(value: &Value) -> Result<[u32; 4], MobileWalletError> {
    let array = value.as_array().ok_or_else(|| MobileWalletError::InvalidInput {
        message: "expected a four-word array".into(),
    })?;
    if array.len() != 4 {
        return Err(MobileWalletError::InvalidInput {
            message: "expected a four-word array".into(),
        });
    }
    let mut out = [0u32; 4];
    for (index, entry) in array.iter().enumerate() {
        out[index] = entry
            .as_u64()
            .and_then(|word| u32::try_from(word).ok())
            .ok_or_else(|| MobileWalletError::InvalidInput {
                message: "word is not a u32".into(),
            })?;
    }
    Ok(out)
}

pub(crate) fn map_wallet_error<E: Display>(error: E) -> MobileWalletError {
    MobileWalletError::Wallet {
        message: error.to_string(),
    }
}

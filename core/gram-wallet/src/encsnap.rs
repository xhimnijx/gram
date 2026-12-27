//! Phase V1-4 password-encrypted snapshot envelope.
//!
//! Unencrypted header (49 bytes, used verbatim as AES-GCM AAD):
//! magic "GRAMWLT1" (8) || version 1 (1) || salt (16) || m_kib u32 || t u32
//! || p u32 || nonce (12). Ciphertext follows the header.

use gram_crypto::{aes256_gcm_decrypt, aes256_gcm_encrypt, os_random};
use zeroize::Zeroizing;

use crate::mnemonic::{argon2_params_allowed_v1, argon2id_hash_v1, Argon2ParamsV1};
use crate::WalletError;

pub const SNAPSHOT_MAGIC_V1: &[u8; 8] = b"GRAMWLT1";
pub const SNAPSHOT_VERSION_V1: u8 = 1;
pub const SNAPSHOT_SALT_LEN_V1: usize = 16;
pub const SNAPSHOT_NONCE_LEN_V1: usize = 12;
pub const SNAPSHOT_HEADER_LEN_V1: usize = 8 + 1 + 16 + 4 + 4 + 4 + 12; // 49

fn header_params_v1(header: &[u8]) -> Result<Argon2ParamsV1, WalletError> {
    if header.len() < SNAPSHOT_HEADER_LEN_V1 {
        return Err(WalletError::CorruptState);
    }
    if &header[..8] != SNAPSHOT_MAGIC_V1 || header[8] != SNAPSHOT_VERSION_V1 {
        return Err(WalletError::CorruptState);
    }
    let m_kib = u32::from_le_bytes(header[25..29].try_into().unwrap());
    let t = u32::from_le_bytes(header[29..33].try_into().unwrap());
    let p = u32::from_le_bytes(header[33..37].try_into().unwrap());
    if m_kib > 1_048_576 || t > 16 || p > 16 {
        return Err(WalletError::CorruptState);
    }
    let params = Argon2ParamsV1 { m_kib, t, p };
    if !argon2_params_allowed_v1(params) {
        return Err(WalletError::CorruptState);
    }
    Ok(params)
}

pub fn seal_encrypted_snapshot_v1(
    password: &[u8],
    canonical_state: &[u8],
    params: Argon2ParamsV1,
) -> Result<Vec<u8>, WalletError> {
    if !argon2_params_allowed_v1(params) {
        return Err(WalletError::InvalidParams);
    }
    let salt = os_random::<SNAPSHOT_SALT_LEN_V1>()?;
    let nonce = os_random::<SNAPSHOT_NONCE_LEN_V1>()?;
    let mut header = [0u8; SNAPSHOT_HEADER_LEN_V1];
    header[..8].copy_from_slice(SNAPSHOT_MAGIC_V1);
    header[8] = SNAPSHOT_VERSION_V1;
    header[9..25].copy_from_slice(&salt);
    header[25..29].copy_from_slice(&params.m_kib.to_le_bytes());
    header[29..33].copy_from_slice(&params.t.to_le_bytes());
    header[33..37].copy_from_slice(&params.p.to_le_bytes());
    header[37..49].copy_from_slice(&nonce);
    let key = Zeroizing::new(*argon2id_hash_v1(password, &salt, params)?);
    let ciphertext = aes256_gcm_encrypt(&key, &nonce, canonical_state, &header)?;
    let mut out = Vec::with_capacity(SNAPSHOT_HEADER_LEN_V1 + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn open_encrypted_snapshot_v1(
    password: &[u8],
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WalletError> {
    if envelope.len() < SNAPSHOT_HEADER_LEN_V1 + 16 {
        return Err(WalletError::CorruptState);
    }
    let header = &envelope[..SNAPSHOT_HEADER_LEN_V1];
    let params = header_params_v1(header)?;
    let salt: [u8; SNAPSHOT_SALT_LEN_V1] = header[9..25].try_into().unwrap();
    let nonce: [u8; SNAPSHOT_NONCE_LEN_V1] = header[37..49].try_into().unwrap();
    let key = Zeroizing::new(*argon2id_hash_v1(password, &salt, params).map_err(|_| {
        WalletError::DecryptionFailed
    })?);
    match aes256_gcm_decrypt(&key, &nonce, &envelope[SNAPSHOT_HEADER_LEN_V1..], header) {
        Ok(plaintext) => Ok(Zeroizing::new(plaintext)),
        Err(_) => Err(WalletError::DecryptionFailed),
    }
}

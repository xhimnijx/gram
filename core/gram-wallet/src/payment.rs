//! Phase V1-4 portable PaymentProofV1 (canonical binary + hex/base64 text).

use gram_crypto::aes256_gcm_decrypt;
use gram_pow::{
    classify_tx_kind_v1, decode_digest_v1, encode_digest_v1, note_aead_aad_v1,
    note_commitment_v1, validate_normal_ciphertext_v1, view_tag_v1, DigestV1, TxKindV1,
    CT_V1_AEAD_RANGE, DIGEST_V1_BYTES,
};
use gram_storage::{BlockTransaction, TxKind};
use gram_types::Hash;
use zeroize::Zeroizing;

use crate::memo::{decode_note_plaintext_with_memo_v1, MemoV1};
use crate::{aead_key_nonce_v1, digest_to_field_v1, field_to_digest_v1, WalletError};

pub const PAYMENT_PROOF_MAGIC_V1: &[u8; 8] = b"GRAMPAY1";
pub const PAYMENT_PROOF_LEN_V1: usize = 8 + 48 + 64 + 1 + 48 + 8 + 16 + 16 + 32; // 241

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentProofV1 {
    pub g_pool1: DigestV1,
    pub txid: Hash,
    pub output_index: u8,
    pub recipient_pk: DigestV1,
    pub value: u64,
    pub rho: [u32; 4],
    pub rcm: [u32; 4],
    pub shared_secret: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPaymentV1 {
    pub value: u64,
    pub memo: Vec<u8>,
}

fn canonical_words(words: &[u32; 4]) -> bool {
    words.iter().all(|word| *word < gram_pow::KOALA_BEAR_MODULUS)
}

fn put_words(out: &mut Vec<u8>, words: &[u32; 4]) {
    for word in words {
        out.extend_from_slice(&word.to_le_bytes());
    }
}

fn read_words(bytes: &[u8]) -> Result<[u32; 4], WalletError> {
    if bytes.len() != 16 {
        return Err(WalletError::InvalidPaymentProof);
    }
    let mut words = [0u32; 4];
    for (index, word) in words.iter_mut().enumerate() {
        *word = u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap());
    }
    if !canonical_words(&words) {
        return Err(WalletError::InvalidPaymentProof);
    }
    Ok(words)
}

impl PaymentProofV1 {
    pub fn new(
        g_pool1: &DigestV1,
        txid: &Hash,
        output_index: u8,
        recipient_pk: &DigestV1,
        value: u64,
        rho: [u32; 4],
        rcm: [u32; 4],
        shared_secret: [u8; 32],
    ) -> Result<Self, WalletError> {
        if output_index > 1 || value == 0 || !canonical_words(&rho) || !canonical_words(&rcm) {
            return Err(WalletError::InvalidPaymentProof);
        }
        encode_digest_v1(g_pool1).map_err(|_| WalletError::InvalidPaymentProof)?;
        encode_digest_v1(recipient_pk).map_err(|_| WalletError::InvalidPaymentProof)?;
        Ok(Self {
            g_pool1: *g_pool1,
            txid: *txid,
            output_index,
            recipient_pk: *recipient_pk,
            value,
            rho,
            rcm,
            shared_secret,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, WalletError> {
        if self.output_index > 1 || self.value == 0 || !canonical_words(&self.rho) || !canonical_words(&self.rcm) {
            return Err(WalletError::InvalidPaymentProof);
        }
        let g = encode_digest_v1(&self.g_pool1).map_err(|_| WalletError::InvalidPaymentProof)?;
        let pk = encode_digest_v1(&self.recipient_pk).map_err(|_| WalletError::InvalidPaymentProof)?;
        let mut out = Vec::with_capacity(PAYMENT_PROOF_LEN_V1);
        out.extend_from_slice(PAYMENT_PROOF_MAGIC_V1);
        out.extend_from_slice(&g);
        out.extend_from_slice(&self.txid);
        out.push(self.output_index);
        out.extend_from_slice(&pk);
        out.extend_from_slice(&self.value.to_le_bytes());
        put_words(&mut out, &self.rho);
        put_words(&mut out, &self.rcm);
        out.extend_from_slice(&self.shared_secret);
        debug_assert_eq!(out.len(), PAYMENT_PROOF_LEN_V1);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WalletError> {
        if bytes.len() != PAYMENT_PROOF_LEN_V1 || &bytes[..8] != PAYMENT_PROOF_MAGIC_V1 {
            return Err(WalletError::InvalidPaymentProof);
        }
        let mut at = 8usize;
        let g_pool1 = decode_digest_v1(&bytes[at..at + DIGEST_V1_BYTES])
            .map_err(|_| WalletError::InvalidPaymentProof)?;
        at += DIGEST_V1_BYTES;
        let mut txid = [0u8; 64];
        txid.copy_from_slice(&bytes[at..at + 64]);
        at += 64;
        let output_index = bytes[at];
        at += 1;
        let recipient_pk = decode_digest_v1(&bytes[at..at + DIGEST_V1_BYTES])
            .map_err(|_| WalletError::InvalidPaymentProof)?;
        at += DIGEST_V1_BYTES;
        let value = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        at += 8;
        let rho = read_words(&bytes[at..at + 16])?;
        at += 16;
        let rcm = read_words(&bytes[at..at + 16])?;
        at += 16;
        let mut shared_secret = [0u8; 32];
        shared_secret.copy_from_slice(&bytes[at..at + 32]);
        at += 32;
        if at != bytes.len() || output_index > 1 || value == 0 {
            return Err(WalletError::InvalidPaymentProof);
        }
        Ok(Self {
            g_pool1,
            txid,
            output_index,
            recipient_pk,
            value,
            rho,
            rcm,
            shared_secret,
        })
    }

    pub fn to_hex(&self) -> Result<String, WalletError> {
        let bytes = self.encode()?;
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push_str(&format!("{byte:02x}"));
        }
        Ok(out)
    }

    pub fn from_hex(text: &str) -> Result<Self, WalletError> {
        let bytes = hex_decode(text)?;
        Self::decode(&bytes)
    }

    pub fn to_base64(&self) -> Result<String, WalletError> {
        let bytes = self.encode()?;
        Ok(base64_encode(&bytes))
    }

    pub fn from_base64(text: &str) -> Result<Self, WalletError> {
        let bytes = base64_decode(text)?;
        Self::decode(&bytes)
    }

    pub fn parse_text(text: &str) -> Result<Self, WalletError> {
        let trimmed = text.trim();
        if let Ok(proof) = Self::from_hex(trimmed) {
            return Ok(proof);
        }
        Self::from_base64(trimmed)
    }
}

pub fn hex_decode(text: &str) -> Result<Vec<u8>, WalletError> {
    if text.len() % 2 != 0 || !text.is_ascii() {
        return Err(WalletError::InvalidPaymentProof);
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let digit = |byte: u8| -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    };
    for pair in bytes.chunks(2) {
        let high = digit(pair[0]).ok_or(WalletError::InvalidPaymentProof)?;
        let low = digit(pair[1]).ok_or(WalletError::InvalidPaymentProof)?;
        out.push((high << 4) | low);
    }
    Ok(out)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(B64[(b0 >> 2) as usize] as char);
        out.push(B64[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[(b2 & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn base64_decode(text: &str) -> Result<Vec<u8>, WalletError> {
    if text.len() % 4 != 0 || !text.is_ascii() {
        return Err(WalletError::InvalidPaymentProof);
    }
    let bytes = text.as_bytes();
    let value = |byte: u8| -> Option<u8> {
        B64.iter().position(|candidate| *candidate == byte).map(|i| i as u8)
    };
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    for (chunk_index, chunk) in bytes.chunks(4).enumerate() {
        let last = chunk_index + 1 == bytes.len() / 4;
        let pad = chunk.iter().filter(|byte| **byte == b'=').count();
        if pad > 2 || (!last && pad > 0) {
            return Err(WalletError::InvalidPaymentProof);
        }
        if pad > 0 && !chunk[4 - pad..].iter().all(|byte| *byte == b'=') {
            return Err(WalletError::InvalidPaymentProof);
        }
        let a = value(chunk[0]).ok_or(WalletError::InvalidPaymentProof)?;
        let b = value(chunk[1]).ok_or(WalletError::InvalidPaymentProof)?;
        let c = if pad >= 2 { 0 } else { value(chunk[2]).ok_or(WalletError::InvalidPaymentProof)? };
        let d = if pad >= 1 { 0 } else { value(chunk[3]).ok_or(WalletError::InvalidPaymentProof)? };
        out.push((a << 2) | (b >> 4));
        if pad < 2 {
            out.push((b << 4) | (c >> 2));
        }
        if pad < 1 {
            out.push((c << 6) | d);
        }
    }
    Ok(out)
}

pub fn export_payment_proof_v1(
    g_pool1: &DigestV1,
    txid: &Hash,
    output_index: u8,
    recipient_pk: &DigestV1,
    value: u64,
    rho: [u32; 4],
    rcm: [u32; 4],
    shared_secret: [u8; 32],
) -> Result<PaymentProofV1, WalletError> {
    PaymentProofV1::new(
        g_pool1,
        txid,
        output_index,
        recipient_pk,
        value,
        rho,
        rcm,
        shared_secret,
    )
}

/// Hardened portable proof verification against the full canonical tx.
/// Normal-only; binds statement g/commitment/ct, txid, recipient, value floor,
/// view tag, AEAD AAD/plaintext opening and memo (Outgoing memo rejected).
pub fn verify_payment_proof_v1(
    proof: &PaymentProofV1,
    tx: &BlockTransaction,
    expected_g_pool1: &DigestV1,
    expected_recipient_pk: &DigestV1,
    min_value: u64,
) -> Result<VerifiedPaymentV1, WalletError> {
    if proof.g_pool1 != *expected_g_pool1
        || proof.recipient_pk != *expected_recipient_pk
        || proof.output_index > 1
        || min_value < 1
        || proof.value < min_value
        || !canonical_words(&proof.rho)
        || !canonical_words(&proof.rcm)
    {
        return Err(WalletError::InvalidPaymentProof);
    }
    encode_digest_v1(&proof.recipient_pk).map_err(|_| WalletError::InvalidPaymentProof)?;
    encode_digest_v1(expected_g_pool1).map_err(|_| WalletError::InvalidPaymentProof)?;
    let g_expected = digest_to_field_v1(expected_g_pool1)
        .map_err(|_| WalletError::InvalidPaymentProof)?;
    if tx.statement.g_pool1 != g_expected {
        return Err(WalletError::InvalidPaymentProof);
    }
    if tx
        .txid()
        .map_err(|_| WalletError::InvalidPaymentProof)?
        != proof.txid
    {
        return Err(WalletError::InvalidPaymentProof);
    }
    if tx.kind().map_err(|_| WalletError::InvalidPaymentProof)? != TxKind::Normal
        || classify_tx_kind_v1(&tx.ct0, &tx.ct1) != TxKindV1::Normal
        || tx.exit_openings.is_some()
    {
        return Err(WalletError::InvalidPaymentProof);
    }
    validate_normal_ciphertext_v1(&tx.ct0).map_err(|_| WalletError::InvalidPaymentProof)?;
    validate_normal_ciphertext_v1(&tx.ct1).map_err(|_| WalletError::InvalidPaymentProof)?;
    let idx = proof.output_index as usize;
    let expected_cm = field_to_digest_v1(&tx.statement.cm_out[idx]);
    let ciphertext = if idx == 0 { &tx.ct0 } else { &tx.ct1 };
    let expected_commitment = note_commitment_v1(
        expected_g_pool1,
        proof.value,
        expected_recipient_pk,
        &proof.rho,
        &proof.rcm,
    )
    .map_err(|_| WalletError::InvalidPaymentProof)?;
    if expected_commitment != expected_cm {
        return Err(WalletError::InvalidPaymentProof);
    }
    let g_bytes = encode_digest_v1(expected_g_pool1).map_err(|_| WalletError::InvalidPaymentProof)?;
    if ciphertext[0] != 1 || ciphertext[1] != view_tag_v1(&proof.shared_secret, &g_bytes) {
        return Err(WalletError::InvalidPaymentProof);
    }
    let (key, nonce) = aead_key_nonce_v1(&proof.shared_secret, &g_bytes);
    let key = Zeroizing::new(key);
    let nonce = Zeroizing::new(nonce);
    let aad = note_aead_aad_v1(&g_bytes, ciphertext);
    let plaintext = Zeroizing::new(
        aes256_gcm_decrypt(&key, &nonce, &ciphertext[CT_V1_AEAD_RANGE], &aad)
            .map_err(|_| WalletError::InvalidPaymentProof)?,
    );
    let (value, rho, rcm, memo) =
        decode_note_plaintext_with_memo_v1(&plaintext).map_err(|_| WalletError::InvalidPaymentProof)?;
    if value != proof.value || rho != proof.rho || rcm != proof.rcm {
        return Err(WalletError::InvalidPaymentProof);
    }
    let memo_bytes = match memo {
        MemoV1::Empty => Vec::new(),
        MemoV1::Utf8(text) => text.into_bytes(),
        MemoV1::Outgoing(_) => return Err(WalletError::InvalidPaymentProof),
    };
    Ok(VerifiedPaymentV1 {
        value,
        memo: memo_bytes,
    })
}

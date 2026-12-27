//! Phase V1-4 226-byte memo region (plaintext offsets 40..266).
//!
//! type 0x00: empty, all remaining bytes zero
//! type 0x01: len(1..224) || UTF-8 || zero padding
//! type 0x02: outgoing record: pk[48] || value[8] || rho[16] || rcm[16]
//!             || sent_shared_secret[32] || memo_len[1] || memo[<=104] || zeros

use gram_pow::{decode_digest_v1, encode_digest_v1, note_plaintext_v1, DigestV1, KOALA_BEAR_MODULUS};
use crate::WalletError;

pub const MEMO_REGION_OFFSET_V1: usize = 40;
pub const MEMO_REGION_LEN_V1: usize = 226;
pub const MEMO_TYPE_EMPTY_V1: u8 = 0x00;
pub const MEMO_TYPE_UTF8_V1: u8 = 0x01;
pub const MEMO_TYPE_OUTGOING_V1: u8 = 0x02;
pub const MEMO_MAX_UTF8_LEN_V1: usize = 224;
pub const MEMO_MAX_OUTGOING_LEN_V1: usize = 104;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutgoingRecordV1 {
    pub pk: DigestV1,
    pub value: u64,
    pub rho: [u32; 4],
    pub rcm: [u32; 4],
    pub sent_shared_secret: [u8; 32],
    pub memo: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutgoingPaymentRecord {
    pub commitment: DigestV1,
    pub pk: DigestV1,
    pub value: u64,
    pub rho: [u32; 4],
    pub rcm: [u32; 4],
    pub sent_shared_secret: [u8; 32],
    pub memo: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MemoV1 {
    Empty,
    Utf8(String),
    Outgoing(OutgoingRecordV1),
}

fn words_canonical(words: &[u32; 4]) -> bool {
    words.iter().all(|word| *word < KOALA_BEAR_MODULUS)
}

fn words_bytes(words: &[u32; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (index, word) in words.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn reads_words(bytes: &[u8]) -> Result<[u32; 4], WalletError> {
    let mut words = [0u32; 4];
    for (index, word) in words.iter_mut().enumerate() {
        *word = u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap());
    }
    if !words_canonical(&words) {
        return Err(WalletError::InvalidMemo);
    }
    Ok(words)
}

pub fn encode_memo_region_v1(memo: &MemoV1) -> Result<[u8; MEMO_REGION_LEN_V1], WalletError> {
    let mut region = [0u8; MEMO_REGION_LEN_V1];
    match memo {
        MemoV1::Empty => region[0] = MEMO_TYPE_EMPTY_V1,
        MemoV1::Utf8(text) => {
            let bytes = text.as_bytes();
            if bytes.is_empty() || bytes.len() > MEMO_MAX_UTF8_LEN_V1 {
                return Err(WalletError::InvalidMemo);
            }
            region[0] = MEMO_TYPE_UTF8_V1;
            region[1] = bytes.len() as u8;
            region[2..2 + bytes.len()].copy_from_slice(bytes);
        }
        MemoV1::Outgoing(record) => {
            if record.value == 0
                || record.memo.len() > MEMO_MAX_OUTGOING_LEN_V1
                || !words_canonical(&record.rho)
                || !words_canonical(&record.rcm)
            {
                return Err(WalletError::InvalidMemo);
            }
            region[0] = MEMO_TYPE_OUTGOING_V1;
            let pk = encode_digest_v1(&record.pk).map_err(|_| WalletError::InvalidMemo)?;
            region[1..49].copy_from_slice(&pk);
            region[49..57].copy_from_slice(&record.value.to_le_bytes());
            region[57..73].copy_from_slice(&words_bytes(&record.rho));
            region[73..89].copy_from_slice(&words_bytes(&record.rcm));
            region[89..121].copy_from_slice(&record.sent_shared_secret);
            region[121] = record.memo.len() as u8;
            region[122..122 + record.memo.len()].copy_from_slice(&record.memo);
        }
    }
    Ok(region)
}

pub fn decode_memo_region_v1(region: &[u8]) -> Result<MemoV1, WalletError> {
    if region.len() != MEMO_REGION_LEN_V1 {
        return Err(WalletError::InvalidMemo);
    }
    match region[0] {
        MEMO_TYPE_EMPTY_V1 => {
            if region[1..].iter().any(|byte| *byte != 0) {
                return Err(WalletError::InvalidMemo);
            }
            Ok(MemoV1::Empty)
        }
        MEMO_TYPE_UTF8_V1 => {
            let len = region[1] as usize;
            if len == 0 || len > MEMO_MAX_UTF8_LEN_V1 {
                return Err(WalletError::InvalidMemo);
            }
            let text = std::str::from_utf8(&region[2..2 + len])
                .map_err(|_| WalletError::InvalidMemo)?
                .to_string();
            if region[2 + len..].iter().any(|byte| *byte != 0) {
                return Err(WalletError::InvalidMemo);
            }
            Ok(MemoV1::Utf8(text))
        }
        MEMO_TYPE_OUTGOING_V1 => {
            let pk = decode_digest_v1(&region[1..49]).map_err(|_| WalletError::InvalidMemo)?;
            let value = u64::from_le_bytes(region[49..57].try_into().unwrap());
            let rho = reads_words(&region[57..73])?;
            let rcm = reads_words(&region[73..89])?;
            let mut sent_shared_secret = [0u8; 32];
            sent_shared_secret.copy_from_slice(&region[89..121]);
            let len = region[121] as usize;
            if len > MEMO_MAX_OUTGOING_LEN_V1 || value == 0 {
                return Err(WalletError::InvalidMemo);
            }
            let memo = region[122..122 + len].to_vec();
            if region[122 + len..].iter().any(|byte| *byte != 0) {
                return Err(WalletError::InvalidMemo);
            }
            Ok(MemoV1::Outgoing(OutgoingRecordV1 {
                pk,
                value,
                rho,
                rcm,
                sent_shared_secret,
                memo,
            }))
        }
        _ => Err(WalletError::InvalidMemo),
    }
}

/// Encode the full 266-byte note plaintext with an explicit memo. Value zero
/// is permitted only for a type-02 outgoing-record/self-change output.
pub fn encode_note_plaintext_with_memo_v1(
    value: u64,
    rho: &[u32; 4],
    rcm: &[u32; 4],
    memo: &MemoV1,
) -> Result<[u8; 266], WalletError> {
    if !words_canonical(rho) || !words_canonical(rcm) {
        return Err(WalletError::InvalidMemo);
    }
    if value == 0 && !matches!(memo, MemoV1::Outgoing(_)) {
        return Err(WalletError::InvalidNoteValue);
    }
    let mut out = [0u8; 266];
    out[0..8].copy_from_slice(&value.to_le_bytes());
    out[8..24].copy_from_slice(&words_bytes(rho));
    out[24..40].copy_from_slice(&words_bytes(rcm));
    out[MEMO_REGION_OFFSET_V1..].copy_from_slice(&encode_memo_region_v1(memo)?);
    // Type-00 without memo must remain byte-identical to gram_pow::note_plaintext_v1.
    if let MemoV1::Empty = memo {
        let canonical = note_plaintext_v1(value, rho, rcm).map_err(|_| WalletError::InvalidMemo)?;
        if canonical != out {
            return Err(WalletError::InvalidMemo);
        }
    }
    Ok(out)
}

/// Decode a plaintext allowing value zero only when its memo is type 02.
pub fn decode_note_plaintext_with_memo_v1(
    plaintext: &[u8],
) -> Result<(u64, [u32; 4], [u32; 4], MemoV1), WalletError> {
    if plaintext.len() != 266 {
        return Err(WalletError::InvalidMemo);
    }
    let value = u64::from_le_bytes(plaintext[0..8].try_into().unwrap());
    let rho = reads_words(&plaintext[8..24])?;
    let rcm = reads_words(&plaintext[24..40])?;
    let memo = decode_memo_region_v1(&plaintext[MEMO_REGION_OFFSET_V1..])?;
    if value == 0 && !matches!(memo, MemoV1::Outgoing(_)) {
        return Err(WalletError::InvalidNoteValue);
    }
    Ok((value, rho, rcm, memo))
}

/// Helper used by sender-side tests: derive the 32-byte `sent_shared_secret`
/// from a KEM ciphertext fixture's secret. The memo record stores this value
/// so the sender can later export a PaymentProof.
pub fn outgoing_record_from_parts(
    pk: DigestV1,
    value: u64,
    rho: [u32; 4],
    rcm: [u32; 4],
    sent_shared_secret: [u8; 32],
    memo: &[u8],
) -> Result<OutgoingRecordV1, WalletError> {
    if value == 0 || memo.len() > MEMO_MAX_OUTGOING_LEN_V1 || !words_canonical(&rho) || !words_canonical(&rcm) {
        return Err(WalletError::InvalidMemo);
    }
    Ok(OutgoingRecordV1 {
        pk,
        value,
        rho,
        rcm,
        sent_shared_secret,
        memo: memo.to_vec(),
    })
}

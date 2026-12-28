//! Phase V1-4 226-byte memo region (plaintext offsets 40..266).
//!
//! type 0x00: empty, all remaining bytes zero
//! type 0x01: len(1..224) || UTF-8 || zero padding
//! type 0x02: outgoing/self-change record:
//!   recipient_pk[48] || sent_value[8] || sent_rho[16] || sent_rcm[16]
//!   || sent_shared_secret[32] || ovk_mac[16] || memo_len[1] || memo[<=88] || zeros

use gram_crypto::aes256_gcm_decrypt;
use gram_pow::{
    decode_digest_v1, encode_digest_v1, note_aead_aad_v1, note_commitment_v1,
    note_plaintext_v1, view_tag_v1, DigestV1, KOALA_BEAR_MODULUS, CT_V1_AEAD_RANGE,
};
use gram_storage::BlockTransaction;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{aead_key_nonce_v1, field_to_digest_v1, WalletError};

pub const MEMO_REGION_OFFSET_V1: usize = 40;
pub const MEMO_REGION_LEN_V1: usize = 226;
pub const MEMO_TYPE_EMPTY_V1: u8 = 0x00;
pub const MEMO_TYPE_UTF8_V1: u8 = 0x01;
pub const MEMO_TYPE_OUTGOING_V1: u8 = 0x02;
pub const MEMO_MAX_UTF8_LEN_V1: usize = 224;
pub const MEMO_MAX_OUTGOING_LEN_V1: usize = 88;
pub const OVK_MAC_DOMAIN_V1: &[u8] = b"gram/v1/ovk-mac";
pub const OVK_MAC_LEN_V1: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutgoingRecordV1 {
    pub pk: DigestV1,
    pub value: u64,
    pub rho: [u32; 4],
    pub rcm: [u32; 4],
    pub sent_shared_secret: [u8; 32],
    pub ovk_mac: [u8; OVK_MAC_LEN_V1],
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
    pub ovk_mac: [u8; OVK_MAC_LEN_V1],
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

pub(crate) fn words_bytes(words: &[u32; 4]) -> [u8; 16] {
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

/// Compute the private-ovk MAC for the new memo02 record layout.
pub fn compute_outgoing_record_mac_v1(
    g_pool1: &DigestV1,
    ovk: &[u8; 32],
    self_rho: &[u32; 4],
    self_rcm: &[u32; 4],
    record: &OutgoingRecordV1,
) -> Result<[u8; OVK_MAC_LEN_V1], WalletError> {
    let g_bytes = encode_digest_v1(g_pool1).map_err(|_| WalletError::InvalidMemo)?;
    let pk_bytes = encode_digest_v1(&record.pk).map_err(|_| WalletError::InvalidMemo)?;
    if !words_canonical(self_rho)
        || !words_canonical(self_rcm)
        || !words_canonical(&record.rho)
        || !words_canonical(&record.rcm)
        || record.value == 0
        || record.memo.len() > MEMO_MAX_OUTGOING_LEN_V1
        || std::str::from_utf8(&record.memo).is_err()
    {
        return Err(WalletError::InvalidMemo);
    }
    let digest = gram_crypto::sha512(&[
        OVK_MAC_DOMAIN_V1,
        ovk,
        &g_bytes,
        &words_bytes(self_rho),
        &words_bytes(self_rcm),
        &pk_bytes,
        &record.value.to_le_bytes(),
        &words_bytes(&record.rho),
        &words_bytes(&record.rcm),
        &record.sent_shared_secret,
        &[record.memo.len() as u8],
        &record.memo,
    ]);
    let mut mac = [0u8; OVK_MAC_LEN_V1];
    mac.copy_from_slice(&digest[..OVK_MAC_LEN_V1]);
    Ok(mac)
}

/// Build a canonical new-layout outgoing record and attach its private ovk MAC.
pub fn make_outgoing_record_v1(
    g_pool1: &DigestV1,
    ovk: &[u8; 32],
    self_rho: &[u32; 4],
    self_rcm: &[u32; 4],
    pk: &DigestV1,
    value: u64,
    rho: &[u32; 4],
    rcm: &[u32; 4],
    sent_shared_secret: &[u8; 32],
    memo: &[u8],
) -> Result<OutgoingRecordV1, WalletError> {
    if value == 0
        || !words_canonical(self_rho)
        || !words_canonical(self_rcm)
        || !words_canonical(rho)
        || !words_canonical(rcm)
        || memo.len() > MEMO_MAX_OUTGOING_LEN_V1
        || std::str::from_utf8(memo).is_err()
    {
        return Err(WalletError::InvalidMemo);
    }
    encode_digest_v1(pk).map_err(|_| WalletError::InvalidMemo)?;
    let mut record = OutgoingRecordV1 {
        pk: *pk,
        value,
        rho: *rho,
        rcm: *rcm,
        sent_shared_secret: *sent_shared_secret,
        ovk_mac: [0u8; OVK_MAC_LEN_V1],
        memo: memo.to_vec(),
    };
    record.ovk_mac = compute_outgoing_record_mac_v1(g_pool1, ovk, self_rho, self_rcm, &record)?;
    Ok(record)
}

pub fn verify_outgoing_record_mac_v1(
    g_pool1: &DigestV1,
    ovk: &[u8; 32],
    self_rho: &[u32; 4],
    self_rcm: &[u32; 4],
    record: &OutgoingRecordV1,
) -> Result<(), WalletError> {
    let expected = compute_outgoing_record_mac_v1(g_pool1, ovk, self_rho, self_rcm, record)?;
    if bool::from(expected.ct_eq(&record.ovk_mac)) {
        Ok(())
    } else {
        Err(WalletError::NotMine)
    }
}

/// Authenticate a memo02 record and bind it to the sibling recipient output of
/// the same canonical Normal transaction (commitment, view tag, AEAD AAD,
/// plaintext value/rho/rcm/recipient and exact memo equality).
pub fn verify_outgoing_record_against_tx_v1(
    g_pool1: &DigestV1,
    ovk: &[u8; 32],
    self_rho: &[u32; 4],
    self_rcm: &[u32; 4],
    record: &OutgoingPaymentRecord,
    change_output_index: u8,
    tx: &BlockTransaction,
) -> Result<(), WalletError> {
    if change_output_index > 1 {
        return Err(WalletError::NotMine);
    }
    let record_full = OutgoingRecordV1 {
        pk: record.pk,
        value: record.value,
        rho: record.rho,
        rcm: record.rcm,
        sent_shared_secret: record.sent_shared_secret,
        ovk_mac: record.ovk_mac,
        memo: record.memo.clone(),
    };
    verify_outgoing_record_mac_v1(g_pool1, ovk, self_rho, self_rcm, &record_full)?;
    let sibling = 1usize - change_output_index as usize;
    let expected_cm = field_to_digest_v1(&tx.statement.cm_out[sibling]);
    let ct = if sibling == 0 { &tx.ct0 } else { &tx.ct1 };
    if ct[0] != 1 {
        return Err(WalletError::NotMine);
    }
    let g_bytes = encode_digest_v1(g_pool1).map_err(|_| WalletError::NotMine)?;
    if ct[1] != view_tag_v1(&record.sent_shared_secret, &g_bytes) {
        return Err(WalletError::NotMine);
    }
    let (key, nonce) = aead_key_nonce_v1(&record.sent_shared_secret, &g_bytes);
    let key = Zeroizing::new(key);
    let nonce = Zeroizing::new(nonce);
    let aad = note_aead_aad_v1(&g_bytes, ct);
    let plaintext = Zeroizing::new(
        aes256_gcm_decrypt(&key, &nonce, &ct[CT_V1_AEAD_RANGE], &aad)
            .map_err(|_| WalletError::NotMine)?,
    );
    let (value, rho, rcm, memo) =
        decode_note_plaintext_with_memo_v1(&plaintext).map_err(|_| WalletError::NotMine)?;
    if value != record.value || rho != record.rho || rcm != record.rcm {
        return Err(WalletError::NotMine);
    }
    let cm = note_commitment_v1(g_pool1, value, &record.pk, &rho, &rcm)
        .map_err(|_| WalletError::NotMine)?;
    if cm != expected_cm {
        return Err(WalletError::NotMine);
    }
    let memo_matches = match memo {
        MemoV1::Empty => record.memo.is_empty(),
        MemoV1::Utf8(text) => text.as_bytes() == record.memo.as_slice(),
        MemoV1::Outgoing(_) => false,
    };
    if !memo_matches {
        return Err(WalletError::NotMine);
    }
    Ok(())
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
                || std::str::from_utf8(&record.memo).is_err()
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
            region[121..137].copy_from_slice(&record.ovk_mac);
            region[137] = record.memo.len() as u8;
            region[138..138 + record.memo.len()].copy_from_slice(&record.memo);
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
            let mut ovk_mac = [0u8; OVK_MAC_LEN_V1];
            ovk_mac.copy_from_slice(&region[121..137]);
            let len = region[137] as usize;
            if len > MEMO_MAX_OUTGOING_LEN_V1 || value == 0 {
                return Err(WalletError::InvalidMemo);
            }
            let memo = region[138..138 + len].to_vec();
            if std::str::from_utf8(&memo).is_err()
                || region[138 + len..].iter().any(|byte| *byte != 0)
            {
                return Err(WalletError::InvalidMemo);
            }
            Ok(MemoV1::Outgoing(OutgoingRecordV1 {
                pk,
                value,
                rho,
                rcm,
                sent_shared_secret,
                ovk_mac,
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

/// Explicit value-zero, Memo-Empty self output used only by consolidation
/// change (never by `encrypt_note_v1`, which rejects zero).
pub fn encode_zero_value_self_plaintext_v1(
    rho: &[u32; 4],
    rcm: &[u32; 4],
) -> Result<[u8; 266], WalletError> {
    if !words_canonical(rho) || !words_canonical(rcm) {
        return Err(WalletError::InvalidMemo);
    }
    let mut out = [0u8; 266];
    out[8..24].copy_from_slice(&words_bytes(rho));
    out[24..40].copy_from_slice(&words_bytes(rcm));
    out[MEMO_REGION_OFFSET_V1..].copy_from_slice(&encode_memo_region_v1(&MemoV1::Empty)?);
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

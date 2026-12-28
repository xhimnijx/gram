#![forbid(unsafe_code)]

//! `pool_v1` wallet primitives: canonical 4-word identities, ML-KEM-1024 +
//! AES-256-GCM normal ciphertexts (`ct_v1`), view-tag fast scanning and fresh
//! zero-value dummy inputs.  No proving backend and no classical PK code.

use std::fmt;

use gram_circuit_v1::native::{hash_addr_v1, hash_nf_v1};
use gram_circuit_v1::types::Val;
use gram_crypto::ml_kem::{self, MlKemKeyPair};
use gram_crypto::{
    aes256_gcm_decrypt, aes256_gcm_encrypt, hkdf_sha512, os_random, sha512, CryptoError,
    AES_256_KEY_LEN, AES_GCM_NONCE_LEN, ML_KEM_1024_KEYGEN_SEED_LEN, ML_KEM_1024_PUBLIC_KEY_LEN,
};
use gram_pow::{
    encode_digest_v1, hash_pool_v1, note_aead_aad_v1, note_commitment_v1, note_plaintext_v1,
    normal_ct_v1, verify_view_tag_v1, view_tag_v1, CiphertextV1, DigestV1, CT_V1_AEAD_RANGE,
    CT_V1_KEM_LEN, CT_V1_KEM_RANGE, CT_V1_LEN, DIGEST_V1_BYTES, DIGEST_V1_WORDS,
    KOALA_BEAR_MODULUS, NOTE_PLAINTEXT_V1_LEN,
};
use gram_types::Hash;
use p3_field::PrimeField32;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::memo::{
    decode_note_plaintext_with_memo_v1, encode_note_plaintext_with_memo_v1, MemoV1,
    OutgoingPaymentRecord, OutgoingRecordV1, verify_outgoing_record_mac_v1,
};

pub mod pow;
pub mod address;
pub mod coinselect;
pub mod cold;
pub mod encsnap;
pub mod mnemonic;
pub mod memo;
pub mod payment;

pub use pow::{
    Checkpoint, DropReasonKind, ExitRecord, NoteOrigin, NoteStatus, PendingOutgoing, PendingStatus,
    PowWallet, PowWalletError, RealSpendProverV1, ReorgInfo, ScanOutcome, ScannedHeight,
    SpendInputV1, SpendWitnessV1, TxProveRequestV1, TxProver, TxWitnessInputV1,
    WalletBalances, WalletEvent, WalletNote,
};

pub const NOTE_AEAD_KEY_DOMAIN_V1: &[u8] = b"gram/v1/wallet/aead-key";
pub const NOTE_AEAD_NONCE_DOMAIN_V1: &[u8] = b"gram/v1/wallet/aead-nonce";
pub const INFO_SK_V1: &[u8] = b"gram/v1/wallet/sk";
pub const INFO_KEM_SEED_V1: &[u8] = b"gram/v1/wallet/kem-seed";
pub const NOTE_PADDING_V1: usize = NOTE_PLAINTEXT_V1_LEN - 40;
pub const NOTE_VALUE_RANGE_V1: std::ops::Range<usize> = 0..8;
pub const NOTE_RHO_RANGE_V1: std::ops::Range<usize> = 8..24;
pub const NOTE_RCM_RANGE_V1: std::ops::Range<usize> = 24..40;
pub const NOTE_PADDING_RANGE_V1: std::ops::Range<usize> = 40..NOTE_PLAINTEXT_V1_LEN;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WalletError {
    Random,
    Crypto(CryptoError),
    InvalidDigest,
    InvalidAddressBundle,
    InvalidCiphertext,
    InvalidPlaintext,
    InvalidNoteValue,
    InvalidPadding,
    NonCanonicalWord,
    NotMine,
    CommitmentMismatch,
    ContextMismatch,
    InvalidMnemonic,
    InvalidParams,
    InvalidAddress,
    InvalidMemo,
    DecryptionFailed,
    CorruptState,
    InvalidPaymentProof,
    InvalidColdBundle,
    ColdSignRejected(String),
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for WalletError {}

impl From<CryptoError> for WalletError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

/// `DigestV1 -> [Val; 12]`, checking canonical words.
pub fn digest_to_field_v1(digest: &DigestV1) -> Result<[Val; DIGEST_V1_WORDS], WalletError> {
    if digest.iter().any(|word| *word >= KOALA_BEAR_MODULUS) {
        return Err(WalletError::InvalidDigest);
    }
    Ok(std::array::from_fn(|index| Val::new(digest[index])))
}

pub fn field_to_digest_v1(field: &[Val; DIGEST_V1_WORDS]) -> DigestV1 {
    std::array::from_fn(|index| field[index].as_canonical_u32())
}

pub fn words_to_field_v1(words: &[u32; 4]) -> Result<[Val; 4], WalletError> {
    if words.iter().any(|word| *word >= KOALA_BEAR_MODULUS) {
        return Err(WalletError::NonCanonicalWord);
    }
    Ok(std::array::from_fn(|index| Val::new(words[index])))
}

fn words_from_bytes_v1(bytes: &[u8; 16]) -> [u32; 4] {
    std::array::from_fn(|index| {
        let raw = u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap());
        raw % KOALA_BEAR_MODULUS
    })
}

pub fn canonical_words_v1(bytes: &[u8; 16]) -> [u32; 4] {
    words_from_bytes_v1(bytes)
}

pub fn value_limbs_v1(value: u64) -> [Val; 4] {
    std::array::from_fn(|index| Val::new(((value >> (16 * index)) & 0xffff) as u32))
}

/// Domain-separated AEAD key and nonce for `ct_v1`:
/// `key = SHA512("gram/v1/wallet/aead-key" || ss || gbytes)[0..32]`,
/// `nonce = SHA512("gram/v1/wallet/aead-nonce" || ss || gbytes)[0..12]`.
pub fn aead_key_nonce_v1(
    shared_secret: &[u8; 32],
    g_pool1_bytes: &[u8; DIGEST_V1_BYTES],
) -> ([u8; AES_256_KEY_LEN], [u8; AES_GCM_NONCE_LEN]) {
    let key_material = sha512(&[NOTE_AEAD_KEY_DOMAIN_V1, shared_secret, g_pool1_bytes]);
    let nonce_material = sha512(&[NOTE_AEAD_NONCE_DOMAIN_V1, shared_secret, g_pool1_bytes]);
    let mut key = [0u8; AES_256_KEY_LEN];
    key.copy_from_slice(&key_material[..AES_256_KEY_LEN]);
    let mut nonce = [0u8; AES_GCM_NONCE_LEN];
    nonce.copy_from_slice(&nonce_material[..AES_GCM_NONCE_LEN]);
    (key, nonce)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScanTelemetry {
    /// Normal outputs passed to the scanner.
    pub normal_outputs: u64,
    /// ML-KEM-1024 decapsulations attempted.
    pub kem_decaps: u64,
    /// Decapsulations whose recomputed view tag matched.
    pub view_tag_hits: u64,
    /// AEAD decryptions attempted (only after a view-tag hit).
    pub aead_decrypts: u64,
    /// Fully validated, owned Normal notes (value>=1, canonical plaintext and
    /// commitment recomputation all passed).
    pub plaintext_notes: u64,
    /// Coinbase public outputs inspected.
    pub coinbase_outputs: u64,
}

impl ScanTelemetry {
    pub fn add(&mut self, other: &Self) {
        self.normal_outputs += other.normal_outputs;
        self.kem_decaps += other.kem_decaps;
        self.view_tag_hits += other.view_tag_hits;
        self.aead_decrypts += other.aead_decrypts;
        self.plaintext_notes += other.plaintext_notes;
        self.coinbase_outputs += other.coinbase_outputs;
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressBundle {
    /// `pk = hash_addr_v1(g_pool1, sk)`.
    pub pk: DigestV1,
    /// ML-KEM-1024 encapsulation key for `ct_v1` normal outputs.
    pub ek_kem: [u8; ML_KEM_1024_PUBLIC_KEY_LEN],
}

impl AddressBundle {
    pub fn validate(&self, g_pool1: &DigestV1) -> Result<(), WalletError> {
        encode_digest_v1(g_pool1).map_err(|_| WalletError::InvalidDigest)?;
        encode_digest_v1(&self.pk).map_err(|_| WalletError::InvalidAddressBundle)?;
        Ok(())
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct WalletKeys {
    pub g_chain: Hash,
    pub g_pool1: DigestV1,
    /// Canonical four-word identity secret: every word is < KoalaBear p.
    pub sk: [u32; 4],
    /// `pk = hash_addr_v1(g_pool1, sk)`.
    pub pk: DigestV1,
    /// Per-wallet ML-KEM-1024 keypair used for `ct_v1` encapsulation.
    pub kem: MlKemKeyPair,
    /// Private outgoing-view key authenticating memo02 records; never part of
    /// the public address.
    pub ovk: [u8; 32],
}

impl fmt::Debug for WalletKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WalletKeys")
            .field("g_chain", &self.g_chain)
            .field("g_pool1", &self.g_pool1)
            .field("pk", &self.pk)
            .field("sk", &"<redacted>")
            .field("kem", &"<redacted>")
            .field("ovk", &"<redacted>")
            .finish()
    }
}

impl WalletKeys {
    /// Derive the canonical identity and ML-KEM keypair deterministically from
    /// a seed. `sk` is four independent canonical KoalaBear words; `pk` is the
    /// frozen `hash_addr_v1(g_pool1, sk)` value.
    pub fn from_seed(
        g_chain: Hash,
        seed: &[u8; 32],
        account: u32,
    ) -> Result<Self, WalletError> {
        let g_pool1 = hash_pool_v1(&g_chain);
        let g_bytes = encode_digest_v1(&g_pool1).map_err(|_| WalletError::InvalidDigest)?;
        let mut sk_info = Vec::with_capacity(INFO_SK_V1.len() + 48 + 4);
        sk_info.extend_from_slice(INFO_SK_V1);
        sk_info.extend_from_slice(&g_bytes);
        sk_info.extend_from_slice(&account.to_le_bytes());
        let mut sk_bytes = Zeroizing::new([0u8; 16]);
        hkdf_sha512(seed, &g_bytes, &sk_info, &mut sk_bytes[..])?;
        let sk = words_from_bytes_v1(&sk_bytes);

        let mut kem_info = Vec::with_capacity(INFO_KEM_SEED_V1.len() + 48 + 4);
        kem_info.extend_from_slice(INFO_KEM_SEED_V1);
        kem_info.extend_from_slice(&g_bytes);
        kem_info.extend_from_slice(&account.to_le_bytes());
        let mut kem_seed = Zeroizing::new([0u8; ML_KEM_1024_KEYGEN_SEED_LEN]);
        hkdf_sha512(seed, &g_bytes, &kem_info, &mut kem_seed[..])?;
        let kem = ml_kem::generate_key_pair(&kem_seed);

        let g_field = digest_to_field_v1(&g_pool1)?;
        let sk_field = words_to_field_v1(&sk)?;
        let pk = field_to_digest_v1(&hash_addr_v1(&g_field, &sk_field));
        let ovk = *crate::mnemonic::ovk_from_seed_v1(seed);
        Ok(Self {
            g_chain,
            g_pool1,
            sk,
            pk,
            kem,
            ovk,
        })
    }

    pub fn bundle(&self) -> AddressBundle {
        AddressBundle {
            pk: self.pk,
            ek_kem: self.kem.encapsulation_key,
        }
    }

    pub fn address(&self) -> DigestV1 {
        self.pk
    }

    /// Return the value-zero dummy note commitment/nullifier for a supplied
    /// fresh nonce-like opening. This is the same relation a real prover uses
    /// for `is_dummy=1`; the caller is responsible for fresh randomness.
    pub fn dummy_input_from(
        &self,
        rho: [u32; 4],
        rcm: [u32; 4],
    ) -> Result<DummyInputV1, WalletError> {
        let g_field = digest_to_field_v1(&self.g_pool1)?;
        let sk_field = words_to_field_v1(&self.sk)?;
        let rho_field = words_to_field_v1(&rho)?;
        let _ = words_to_field_v1(&rcm)?;
        let commitment = note_commitment_v1(&self.g_pool1, 0, &self.pk, &rho, &rcm)
            .map_err(|_| WalletError::InvalidDigest)?;
        let nullifier = field_to_digest_v1(&hash_nf_v1(&g_field, &sk_field, &rho_field));
        Ok(DummyInputV1 {
            sk: self.sk,
            pk: self.pk,
            rho,
            rcm,
            value: 0,
            commitment,
            nullifier,
        })
    }

    fn decrypt_output_plaintext(
        &self,
        ciphertext: &CiphertextV1,
        telemetry: &mut ScanTelemetry,
    ) -> Result<Zeroizing<Vec<u8>>, WalletError> {
        telemetry.normal_outputs += 1;
        let tag = gram_pow::normal_view_tag_v1(ciphertext)
            .map_err(|_| WalletError::InvalidCiphertext)?;
        let mut kem_ct = [0u8; CT_V1_KEM_LEN];
        kem_ct.copy_from_slice(&ciphertext[CT_V1_KEM_RANGE]);
        telemetry.kem_decaps += 1;
        let shared_secret = match ml_kem::decapsulate(&self.kem.decapsulation_key, &kem_ct) {
            Ok(secret) => Zeroizing::new(secret),
            Err(_) => return Err(WalletError::NotMine),
        };
        let g_bytes = match encode_digest_v1(&self.g_pool1) {
            Ok(bytes) => bytes,
            Err(_) => return Err(WalletError::NotMine),
        };
        if !verify_view_tag_v1(tag, &shared_secret, &g_bytes) {
            return Err(WalletError::NotMine);
        }
        telemetry.view_tag_hits += 1;
        let (key, nonce) = aead_key_nonce_v1(&shared_secret, &g_bytes);
        let key = Zeroizing::new(key);
        let nonce = Zeroizing::new(nonce);
        let aad = note_aead_aad_v1(&g_bytes, ciphertext);
        telemetry.aead_decrypts += 1;
        let plaintext = match aes256_gcm_decrypt(
            &key,
            &nonce,
            &ciphertext[CT_V1_AEAD_RANGE],
            &aad,
        ) {
            Ok(plaintext) => Zeroizing::new(plaintext),
            Err(_) => return Err(WalletError::NotMine),
        };
        Ok(plaintext)
    }

    /// V1-4 output scan: a positive-value note is spendable credit (all valid
    /// memo kinds); a value-zero type-02 outgoing/self-change output is never
    /// credited and yields only an `OutgoingPaymentRecord`. Every
    /// post-decapsulation failure is uniform `NotMine`.
    pub fn scan_output_v1(
        &self,
        expected_commitment: &DigestV1,
        ciphertext: &CiphertextV1,
        telemetry: &mut ScanTelemetry,
    ) -> Result<ScannedOutputV1, WalletError> {
        let plaintext = self.decrypt_output_plaintext(ciphertext, telemetry)?;
        let (value, rho, rcm, memo) = match decode_note_plaintext_with_memo_v1(&plaintext) {
            Ok(opened) => opened,
            Err(_) => return Err(WalletError::NotMine),
        };
        let commitment = match note_commitment_v1(&self.g_pool1, value, &self.pk, &rho, &rcm) {
            Ok(commitment) => commitment,
            Err(_) => return Err(WalletError::NotMine),
        };
        if commitment != *expected_commitment {
            return Err(WalletError::NotMine);
        }
        let outgoing = match &memo {
            MemoV1::Outgoing(record) => {
                // R2-HIGH-1: an unauthenticated memo02 record may not enter
                // outgoing history, but a positively-valued note committed to
                // pk is still a legitimate incoming note and must be credited.
                if verify_outgoing_record_mac_v1(&self.g_pool1, &self.ovk, &rho, &rcm, record)
                    .is_ok()
                {
                    Some(OutgoingPaymentRecord {
                        commitment,
                        pk: record.pk,
                        value: record.value,
                        rho: record.rho,
                        rcm: record.rcm,
                        sent_shared_secret: record.sent_shared_secret,
                        ovk_mac: record.ovk_mac,
                        memo: record.memo.clone(),
                    })
                } else {
                    None
                }
            }
            _ => None,
        };
        if value == 0 {
            if outgoing.is_some() {
                return Ok(ScannedOutputV1 {
                    spendable: None,
                    outgoing,
                    self_rho: rho,
                    self_rcm: rcm,
                });
            }
            return Err(WalletError::NotMine);
        }
        let g_field = match digest_to_field_v1(&self.g_pool1) {
            Ok(field) => field,
            Err(_) => return Err(WalletError::NotMine),
        };
        let sk_field = match words_to_field_v1(&self.sk) {
            Ok(field) => field,
            Err(_) => return Err(WalletError::NotMine),
        };
        let rho_field = match words_to_field_v1(&rho) {
            Ok(field) => field,
            Err(_) => return Err(WalletError::NotMine),
        };
        let nullifier = field_to_digest_v1(&hash_nf_v1(&g_field, &sk_field, &rho_field));
        telemetry.plaintext_notes += 1;
        Ok(ScannedOutputV1 {
            spendable: Some(ScannedNote {
                value,
                pk: self.pk,
                rho,
                rcm,
                commitment,
                nullifier,
            }),
            outgoing,
            self_rho: rho,
            self_rcm: rcm,
        })
    }

    /// Existing strict spend-credit scan: valid positive-value notes with any
    /// canonical memo are returned; value-zero outputs (including type-02
    /// outgoing records) are `NotMine`.
    pub fn scan_normal(
        &self,
        expected_commitment: &DigestV1,
        ciphertext: &CiphertextV1,
        telemetry: &mut ScanTelemetry,
    ) -> Result<ScannedNote, WalletError> {
        let output = self.scan_output_v1(expected_commitment, ciphertext, telemetry)?;
        output.spendable.ok_or(WalletError::NotMine)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedOutputV1 {
    pub spendable: Option<ScannedNote>,
    pub outgoing: Option<OutgoingPaymentRecord>,
    /// Opening of the scanned self output (needed for memo02 ovk MAC checks).
    pub self_rho: [u32; 4],
    pub self_rcm: [u32; 4],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedNote {
    pub value: u64,
    pub pk: DigestV1,
    pub rho: [u32; 4],
    pub rcm: [u32; 4],
    pub commitment: DigestV1,
    pub nullifier: DigestV1,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DummyInputV1 {
    pub sk: [u32; 4],
    pub pk: DigestV1,
    pub rho: [u32; 4],
    pub rcm: [u32; 4],
    pub value: u64,
    pub commitment: DigestV1,
    pub nullifier: DigestV1,
}

/// Fresh zero-value dummy input with fresh canonical sk/rho/rcm (and thus a
/// fresh nullifier). The dummy is never inserted into the commitment tree; the
/// circuit skips the membership check for `is_dummy=1` but still enforces every
/// opening hash and value-zero.
pub fn fresh_dummy_input_v1(g_chain: Hash) -> Result<DummyInputV1, WalletError> {
    let g_pool1 = hash_pool_v1(&g_chain);
    let random = os_random::<48>()?;
    let sk = words_from_bytes_v1(random[0..16].try_into().unwrap());
    let rho = words_from_bytes_v1(random[16..32].try_into().unwrap());
    let rcm = words_from_bytes_v1(random[32..48].try_into().unwrap());
    let g_field = digest_to_field_v1(&g_pool1)?;
    let sk_field = words_to_field_v1(&sk)?;
    let rho_field = words_to_field_v1(&rho)?;
    let _ = words_to_field_v1(&rcm)?;
    let pk = field_to_digest_v1(&hash_addr_v1(&g_field, &sk_field));
    let commitment = note_commitment_v1(&g_pool1, 0, &pk, &rho, &rcm)
        .map_err(|_| WalletError::InvalidDigest)?;
    let nullifier = field_to_digest_v1(&hash_nf_v1(&g_field, &sk_field, &rho_field));
    Ok(DummyInputV1 {
        sk,
        pk,
        rho,
        rcm,
        value: 0,
        commitment,
        nullifier,
    })
}

/// Parse and enforce the exact 266-byte plaintext:
/// `value u64 LE (>=1) || rho[4] canonical || rcm[4] canonical || 226 zeros`.
pub fn decode_note_plaintext_v1(
    plaintext: &[u8],
) -> Result<(u64, [u32; 4], [u32; 4]), WalletError> {
    if plaintext.len() != NOTE_PLAINTEXT_V1_LEN {
        return Err(WalletError::InvalidPlaintext);
    }
    let value = u64::from_le_bytes(plaintext[NOTE_VALUE_RANGE_V1].try_into().unwrap());
    if value == 0 {
        return Err(WalletError::InvalidNoteValue);
    }
    let rho = parse_words4_v1(&plaintext[NOTE_RHO_RANGE_V1])?;
    let rcm = parse_words4_v1(&plaintext[NOTE_RCM_RANGE_V1])?;
    if plaintext[NOTE_PADDING_RANGE_V1]
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err(WalletError::InvalidPadding);
    }
    let canonical = note_plaintext_v1(value, &rho, &rcm)
        .map_err(|_| WalletError::InvalidPlaintext)?;
    if canonical.as_slice() != plaintext {
        return Err(WalletError::InvalidPlaintext);
    }
    Ok((value, rho, rcm))
}

fn parse_words4_v1(bytes: &[u8]) -> Result<[u32; 4], WalletError> {
    if bytes.len() != 16 {
        return Err(WalletError::InvalidPlaintext);
    }
    let mut words = [0u32; 4];
    for (index, word) in words.iter_mut().enumerate() {
        *word = u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap());
        if *word >= KOALA_BEAR_MODULUS {
            return Err(WalletError::NonCanonicalWord);
        }
    }
    Ok(words)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedNoteV1 {
    pub commitment: DigestV1,
    pub ciphertext: CiphertextV1,
    pub view_tag: u8,
}

/// Deterministic test/benchmark helper; production uses `encrypt_note_v1`.
pub fn encrypt_note_v1_with_randomness(
    g_pool1: &DigestV1,
    recipient: &AddressBundle,
    value: u64,
    rho: &[u32; 4],
    rcm: &[u32; 4],
    encapsulation_seed: &[u8; 32],
) -> Result<EncryptedNoteV1, WalletError> {
    if value == 0 {
        return Err(WalletError::InvalidNoteValue);
    }
    recipient.validate(g_pool1)?;
    let g_bytes = encode_digest_v1(g_pool1).map_err(|_| WalletError::InvalidDigest)?;
    let plaintext = Zeroizing::new(
        note_plaintext_v1(value, rho, rcm).map_err(|_| WalletError::InvalidPlaintext)?,
    );
    let commitment = note_commitment_v1(g_pool1, value, &recipient.pk, rho, rcm)
        .map_err(|_| WalletError::InvalidDigest)?;
    let (kem_ct, shared_secret) = ml_kem::encapsulate(&recipient.ek_kem, encapsulation_seed)?;
    let shared_secret = Zeroizing::new(shared_secret);
    let tag = view_tag_v1(&shared_secret, &g_bytes);
    let empty_aead = [0u8; CT_V1_LEN - CT_V1_AEAD_RANGE.start];
    let base = normal_ct_v1(tag, &kem_ct, &empty_aead);
    let aad = note_aead_aad_v1(&g_bytes, &base);
    let (key, nonce) = aead_key_nonce_v1(&shared_secret, &g_bytes);
    let key = Zeroizing::new(key);
    let nonce = Zeroizing::new(nonce);
    let aead = aes256_gcm_encrypt(&key, &nonce, &plaintext[..], &aad)?;
    let mut aead_bytes = [0u8; CT_V1_LEN - CT_V1_AEAD_RANGE.start];
    if aead.len() != aead_bytes.len() {
        return Err(WalletError::InvalidCiphertext);
    }
    aead_bytes.copy_from_slice(&aead);
    let ciphertext = normal_ct_v1(tag, &kem_ct, &aead_bytes);
    Ok(EncryptedNoteV1 {
        commitment,
        ciphertext,
        view_tag: tag,
    })
}

/// Production Normal `ct_v1` encryption with fresh OS encapsulation randomness.
pub fn encrypt_note_v1(
    g_pool1: &DigestV1,
    recipient: &AddressBundle,
    value: u64,
    rho: &[u32; 4],
    rcm: &[u32; 4],
) -> Result<EncryptedNoteV1, WalletError> {
    if value == 0 {
        return Err(WalletError::InvalidNoteValue);
    }
    let seed = Zeroizing::new(os_random::<32>()?);
    encrypt_note_v1_with_randomness(g_pool1, recipient, value, rho, rcm, &seed)
}

/// V1-4 memo-aware encryption (deterministic seed helper for tests), also
/// returning the encapsulated shared secret for cold-change memo02 records.
pub fn encrypt_note_v1_with_memo_with_seed_and_secret(
    g_pool1: &DigestV1,
    recipient: &AddressBundle,
    value: u64,
    rho: &[u32; 4],
    rcm: &[u32; 4],
    memo: &MemoV1,
    encapsulation_seed: &[u8; 32],
) -> Result<(EncryptedNoteV1, Zeroizing<[u8; 32]>), WalletError> {
    recipient.validate(g_pool1)?;
    let g_bytes = encode_digest_v1(g_pool1).map_err(|_| WalletError::InvalidDigest)?;
    let plaintext = Zeroizing::new(
        encode_note_plaintext_with_memo_v1(value, rho, rcm, memo)?,
    );
    let commitment = note_commitment_v1(g_pool1, value, &recipient.pk, rho, rcm)
        .map_err(|_| WalletError::InvalidDigest)?;
    let (kem_ct, shared_secret) = ml_kem::encapsulate(&recipient.ek_kem, encapsulation_seed)?;
    let shared_secret = Zeroizing::new(shared_secret);
    let tag = view_tag_v1(&shared_secret, &g_bytes);
    let empty_aead = [0u8; CT_V1_LEN - CT_V1_AEAD_RANGE.start];
    let base = normal_ct_v1(tag, &kem_ct, &empty_aead);
    let aad = note_aead_aad_v1(&g_bytes, &base);
    let (key, nonce) = aead_key_nonce_v1(&shared_secret, &g_bytes);
    let key = Zeroizing::new(key);
    let nonce = Zeroizing::new(nonce);
    let aead = aes256_gcm_encrypt(&key, &nonce, &plaintext[..], &aad)?;
    let mut aead_bytes = [0u8; CT_V1_LEN - CT_V1_AEAD_RANGE.start];
    if aead.len() != aead_bytes.len() {
        return Err(WalletError::InvalidCiphertext);
    }
    aead_bytes.copy_from_slice(&aead);
    let ciphertext = normal_ct_v1(tag, &kem_ct, &aead_bytes);
    Ok((
        EncryptedNoteV1 {
            commitment,
            ciphertext,
            view_tag: tag,
        },
        shared_secret,
    ))
}

/// V1-4 memo-aware deterministic encryption wrapper (callers that do not need
/// the shared secret).
pub fn encrypt_note_v1_with_memo_with_seed(
    g_pool1: &DigestV1,
    recipient: &AddressBundle,
    value: u64,
    rho: &[u32; 4],
    rcm: &[u32; 4],
    memo: &MemoV1,
    encapsulation_seed: &[u8; 32],
) -> Result<EncryptedNoteV1, WalletError> {
    encrypt_note_v1_with_memo_with_seed_and_secret(
        g_pool1,
        recipient,
        value,
        rho,
        rcm,
        memo,
        encapsulation_seed,
    )
    .map(|(encrypted, _)| encrypted)
}

/// Production memo-aware encryption with fresh OS encapsulation randomness.
/// Value zero is permitted only for type-02 outgoing/self-change outputs.
pub fn encrypt_note_v1_with_memo(
    g_pool1: &DigestV1,
    recipient: &AddressBundle,
    value: u64,
    rho: &[u32; 4],
    rcm: &[u32; 4],
    memo: &MemoV1,
) -> Result<EncryptedNoteV1, WalletError> {
    let seed = Zeroizing::new(os_random::<32>()?);
    encrypt_note_v1_with_memo_with_seed(g_pool1, recipient, value, rho, rcm, memo, &seed)
}

/// Explicit sender change output: commitment to the sender's own pk/ek, with a
/// type-02 outgoing record. `change_value` may be zero (no spendable credit);
/// the memo record still carries the real sent recipient opening, value,
/// shared secret and memo bytes.
pub fn encrypt_outgoing_record_output_v1(
    g_pool1: &DigestV1,
    self_bundle: &AddressBundle,
    change_value: u64,
    change_rho: &[u32; 4],
    change_rcm: &[u32; 4],
    record: &OutgoingRecordV1,
) -> Result<EncryptedNoteV1, WalletError> {
    let memo = MemoV1::Outgoing(record.clone());
    encrypt_note_v1_with_memo(
        g_pool1,
        self_bundle,
        change_value,
        change_rho,
        change_rcm,
        &memo,
    )
}

/// Explicit value-zero self output with Memo Empty for consolidation change.
/// It is intentionally not accepted by `encrypt_note_v1` (which still rejects
/// value zero); scanning recognizes it as invalid/zero and never credits it.
pub fn encrypt_zero_value_self_output_v1(
    g_pool1: &DigestV1,
    self_bundle: &AddressBundle,
    rho: &[u32; 4],
    rcm: &[u32; 4],
) -> Result<EncryptedNoteV1, WalletError> {
    self_bundle.validate(g_pool1)?;
    let g_bytes = encode_digest_v1(g_pool1).map_err(|_| WalletError::InvalidDigest)?;
    let plaintext = Zeroizing::new(
        crate::memo::encode_zero_value_self_plaintext_v1(rho, rcm)?,
    );
    let commitment = note_commitment_v1(g_pool1, 0, &self_bundle.pk, rho, rcm)
        .map_err(|_| WalletError::InvalidDigest)?;
    let seed = Zeroizing::new(os_random::<32>()?);
    let (kem_ct, shared_secret) = ml_kem::encapsulate(&self_bundle.ek_kem, &seed)?;
    let shared_secret = Zeroizing::new(shared_secret);
    let tag = view_tag_v1(&shared_secret, &g_bytes);
    let empty_aead = [0u8; CT_V1_LEN - CT_V1_AEAD_RANGE.start];
    let base = normal_ct_v1(tag, &kem_ct, &empty_aead);
    let aad = note_aead_aad_v1(&g_bytes, &base);
    let (key, nonce) = aead_key_nonce_v1(&shared_secret, &g_bytes);
    let key = Zeroizing::new(key);
    let nonce = Zeroizing::new(nonce);
    let aead = aes256_gcm_encrypt(&key, &nonce, &plaintext[..], &aad)?;
    let mut aead_bytes = [0u8; CT_V1_LEN - CT_V1_AEAD_RANGE.start];
    if aead.len() != aead_bytes.len() {
        return Err(WalletError::InvalidCiphertext);
    }
    aead_bytes.copy_from_slice(&aead);
    let ciphertext = normal_ct_v1(tag, &kem_ct, &aead_bytes);
    Ok(EncryptedNoteV1 {
        commitment,
        ciphertext,
        view_tag: tag,
    })
}

/// Convenience helper: recompute a note commitment and map errors.
pub fn commit_note_v1(
    g_pool1: &DigestV1,
    value: u64,
    pk: &DigestV1,
    rho: &[u32; 4],
    rcm: &[u32; 4],
) -> Result<DigestV1, WalletError> {
    note_commitment_v1(g_pool1, value, pk, rho, rcm).map_err(|_| WalletError::InvalidDigest)
}

/// Nullifier for a note opening, directly from the frozen native relation.
pub fn nullifier_v1(
    g_pool1: &DigestV1,
    sk: &[u32; 4],
    rho: &[u32; 4],
) -> Result<DigestV1, WalletError> {
    Ok(field_to_digest_v1(&hash_nf_v1(
        &digest_to_field_v1(g_pool1)?,
        &words_to_field_v1(sk)?,
        &words_to_field_v1(rho)?,
    )))
}

/// Address derivation helper: `hash_addr_v1(g_pool1, sk)`.
pub fn address_from_sk_v1(
    g_pool1: &DigestV1,
    sk: &[u32; 4],
) -> Result<DigestV1, WalletError> {
    Ok(field_to_digest_v1(&hash_addr_v1(
        &digest_to_field_v1(g_pool1)?,
        &words_to_field_v1(sk)?,
    )))
}

/// Witness path root using the exact frozen Poseidon1 leaf/node hashes.
/// `leaf_index` bits are little-endian bottom-up as in `compute_merkle_root_v1`.
pub fn path_root_v1(
    g_pool1: &DigestV1,
    commitment: &DigestV1,
    leaf_index: u32,
    path: &[DigestV1; 32],
) -> Result<DigestV1, WalletError> {
    let g = digest_to_field_v1(g_pool1)?;
    let mut current = hash_note_v1_leaf(&g, commitment)?;
    for level in 0..32usize {
        let sibling = digest_to_field_v1(&path[level])?;
        let (left, right) = if ((leaf_index >> level) & 1) == 0 {
            (current, sibling)
        } else {
            (sibling, current)
        };
        current = gram_circuit_v1::native::hash_node_v1(&g, level as u32, &left, &right);
    }
    Ok(field_to_digest_v1(&current))
}

fn hash_note_v1_leaf(
    g_field: &[Val; 12],
    commitment: &DigestV1,
) -> Result<[Val; 12], WalletError> {
    Ok(gram_circuit_v1::native::hash_leaf_v1(
        g_field,
        &digest_to_field_v1(commitment)?,
    ))
}

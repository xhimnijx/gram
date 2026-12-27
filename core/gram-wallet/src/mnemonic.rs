//! Phase V1-4 wallet identity: BIP39 English mnemonics (24/25 words),
//! birthday week, Argon2id passphrase/master key, deterministic subaddresses
//! and a secret-free full view key.

use argon2::{Algorithm, Argon2, Params, Version};
use gram_circuit_v1::native::hash_addr_v1;
use gram_crypto::ml_kem::{self, MlKemKeyPair};
use gram_crypto::sha512;
use gram_crypto::{ML_KEM_1024_PRIVATE_KEY_LEN, ML_KEM_1024_PUBLIC_KEY_LEN};
use gram_pow::DigestV1;
use gram_types::Hash;
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    digest_to_field_v1, field_to_digest_v1, words_to_field_v1, WalletError, WalletKeys,
};

pub const WORDLIST_LEN: usize = 2048;
pub const WORDLIST_SHA256_V1: &str =
    "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";
pub const MNEMONIC_PASSPHRASE_SALT_V1: &[u8] = b"gram/v1/mnemonic-passphrase";
pub const SUBADDR_SK_DOMAIN_V1: &[u8] = b"gram/v1/subaddr-sk";
pub const SUBADDR_KEM_DOMAIN_V1: &[u8] = b"gram/v1/subaddr-kem";
pub const DEFAULT_GAP_V1: u32 = 1;
pub const MAX_GAP_V1: u32 = 64;
pub const BIRTHDAY_WEEK_BLOCKS: u64 = 5040;

const WORDLIST_TEXT: &str = include_str!("bip39-english.txt");

pub fn bip39_english_words() -> Vec<&'static str> {
    let words: Vec<&'static str> = WORDLIST_TEXT.lines().collect();
    assert_eq!(words.len(), WORDLIST_LEN, "embedded BIP39 wordlist must be 2048 words");
    words
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ParsedMnemonicV1 {
    pub entropy: [u8; 32],
    pub birthday_week: u16,
    /// `week * 5040`; for a 24-word mnemonic this is derived from the
    /// explicit birthday height argument.
    pub birthday_height: u64,
    pub word_count: u8,
}

impl std::fmt::Debug for ParsedMnemonicV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedMnemonicV1")
            .field("entropy", &"<redacted>")
            .field("birthday_week", &self.birthday_week)
            .field("birthday_height", &self.birthday_height)
            .field("word_count", &self.word_count)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2ParamsV1 {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

/// Production mnemonic/snapshot parameters: 64 MiB, 3 passes, 1 lane.
pub const ARGON2_PRODUCTION_V1: Argon2ParamsV1 = Argon2ParamsV1 {
    m_kib: 65_536,
    t: 3,
    p: 1,
};

/// Fast test/benchmark parameters. Compiled only under cfg(test) or the
/// opt-in `test-utils` feature; never selectable in a production build.
#[cfg(any(test, feature = "test-utils"))]
pub const ARGON2_FAST_V1: Argon2ParamsV1 = Argon2ParamsV1 {
    m_kib: 64,
    t: 1,
    p: 1,
};

pub fn argon2_params_allowed_v1(params: Argon2ParamsV1) -> bool {
    if params.m_kib == 0
        || params.t == 0
        || params.p == 0
        || params.m_kib > 262_144
        || params.t > 8
        || params.p > 4
    {
        return false;
    }
    let production = params.m_kib >= 65_536 && params.t >= 3 && params.p >= 1;
    if production {
        return true;
    }
    #[cfg(any(test, feature = "test-utils"))]
    {
        true
    }
    #[cfg(not(any(test, feature = "test-utils")))]
    {
        false
    }
}

pub fn birthday_week_from_height_v1(height: u64) -> u16 {
    (height / BIRTHDAY_WEEK_BLOCKS).min(2047) as u16
}

pub fn birthday_height_from_week_v1(week: u16) -> u64 {
    (week.min(2047) as u64) * BIRTHDAY_WEEK_BLOCKS
}

fn bytes_to_bits_v1(bytes: &[u8]) -> Vec<bool> {
    let mut bits = Vec::with_capacity(bytes.len() * 8);
    for byte in bytes {
        for shift in (0..8).rev() {
            bits.push(((byte >> shift) & 1) != 0);
        }
    }
    bits
}

fn bits_to_bytes_v1(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; (bits.len() + 7) / 8];
    for (index, bit) in bits.iter().enumerate() {
        if *bit {
            out[index / 8] |= 1 << (7 - (index % 8));
        }
    }
    out
}

fn bits_to_words_v1(bits: &[bool]) -> Vec<u16> {
    debug_assert_eq!(bits.len() % 11, 0);
    bits.chunks(11)
        .map(|chunk| {
            let mut value = 0u16;
            for bit in chunk {
                value = (value << 1) | u16::from(*bit);
            }
            value
        })
        .collect()
}

fn words_to_bits_v1(words: &[u16]) -> Vec<bool> {
    let mut bits = Vec::with_capacity(words.len() * 11);
    for word in words {
        for shift in (0..11).rev() {
            bits.push(((word >> shift) & 1) != 0);
        }
    }
    bits
}

fn u16_to_11_bits_v1(value: u16) -> Vec<bool> {
    (0..11).rev().map(|shift| ((value >> shift) & 1) != 0).collect()
}

fn checksum_bits_v1(preimage_bits: &[bool]) -> [bool; 8] {
    let hash = Sha256::digest(bits_to_bytes_v1(preimage_bits));
    std::array::from_fn(|index| ((hash[index / 8] >> (7 - (index % 8))) & 1) != 0)
}

fn bits_from_byte_slice_v1(bytes: &[u8; 32]) -> Vec<bool> {
    bytes_to_bits_v1(bytes)
}

fn parse_words_v1(phrase: &str) -> Result<Vec<u16>, WalletError> {
    let words = bip39_english_words();
    let mut indices = Vec::new();
    for token in phrase.split_whitespace() {
        if token != token.to_ascii_lowercase() {
            return Err(WalletError::InvalidMnemonic);
        }
        let index = words
            .binary_search(&token)
            .map_err(|_| WalletError::InvalidMnemonic)?;
        indices.push(index as u16);
    }
    Ok(indices)
}

pub fn mnemonic_from_entropy_24_v1(entropy: &[u8; 32]) -> String {
    let words = bip39_english_words();
    let entropy_bits = bits_from_byte_slice_v1(entropy);
    let mut bits = entropy_bits.clone();
    bits.extend_from_slice(&checksum_bits_v1(&entropy_bits));
    bits_to_words_v1(&bits)
        .into_iter()
        .map(|index| words[index as usize])
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn mnemonic_from_entropy_25_v1(entropy: &[u8; 32], birthday_week: u16) -> Result<String, WalletError> {
    if birthday_week > 2047 {
        return Err(WalletError::InvalidMnemonic);
    }
    let words = bip39_english_words();
    let entropy_bits = bits_from_byte_slice_v1(entropy);
    let mut preimage = entropy_bits.clone();
    preimage.extend_from_slice(&u16_to_11_bits_v1(birthday_week));
    let checksum = checksum_bits_v1(&preimage);
    let mut bits = preimage;
    bits.extend_from_slice(&checksum);
    Ok(bits_to_words_v1(&bits)
        .into_iter()
        .map(|index| words[index as usize])
        .collect::<Vec<_>>()
        .join(" "))
}

pub fn parse_mnemonic_24_v1(phrase: &str, birthday_height: u64) -> Result<ParsedMnemonicV1, WalletError> {
    let indices = parse_words_v1(phrase)?;
    if indices.len() != 24 {
        return Err(WalletError::InvalidMnemonic);
    }
    let bits = words_to_bits_v1(&indices);
    let entropy_bits = &bits[..256];
    let entropy: [u8; 32] = bits_to_bytes_v1(entropy_bits).try_into().map_err(|_| WalletError::InvalidMnemonic)?;
    let expected = checksum_bits_v1(entropy_bits);
    if bits[256..264] != expected {
        return Err(WalletError::InvalidMnemonic);
    }
    let week = birthday_week_from_height_v1(birthday_height);
    Ok(ParsedMnemonicV1 {
        entropy,
        birthday_week: week,
        birthday_height: birthday_height_from_week_v1(week),
        word_count: 24,
    })
}

pub fn parse_mnemonic_25_v1(phrase: &str) -> Result<ParsedMnemonicV1, WalletError> {
    let indices = parse_words_v1(phrase)?;
    if indices.len() != 25 {
        return Err(WalletError::InvalidMnemonic);
    }
    let bits = words_to_bits_v1(&indices);
    let entropy_bits = &bits[..256];
    let week_bits = &bits[256..267];
    let mut week = 0u16;
    for bit in week_bits {
        week = (week << 1) | u16::from(*bit);
    }
    if week > 2047 {
        return Err(WalletError::InvalidMnemonic);
    }
    let entropy: [u8; 32] = bits_to_bytes_v1(entropy_bits).try_into().map_err(|_| WalletError::InvalidMnemonic)?;
    let expected = checksum_bits_v1(&bits[..267]);
    if bits[267..275] != expected {
        return Err(WalletError::InvalidMnemonic);
    }
    Ok(ParsedMnemonicV1 {
        entropy,
        birthday_week: week,
        birthday_height: birthday_height_from_week_v1(week),
        word_count: 25,
    })
}

/// Parse either 24 words (with an explicit birthday height) or 25 words.
pub fn parse_mnemonic_v1(phrase: &str, birthday_height_for_24: Option<u64>) -> Result<ParsedMnemonicV1, WalletError> {
    let count = phrase.split_whitespace().count();
    match count {
        25 => parse_mnemonic_25_v1(phrase),
        24 => {
            let height = birthday_height_for_24.ok_or(WalletError::InvalidMnemonic)?;
            parse_mnemonic_24_v1(phrase, height)
        }
        _ => Err(WalletError::InvalidMnemonic),
    }
}

pub fn argon2id_hash_v1(
    password: &[u8],
    salt: &[u8],
    params: Argon2ParamsV1,
) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    if !argon2_params_allowed_v1(params) {
        return Err(WalletError::InvalidParams);
    }
    let argon_params = Params::new(params.m_kib, params.t, params.p, Some(32))
        .map_err(|_| WalletError::InvalidParams)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut output = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password, salt, &mut output[..])
        .map_err(|_| WalletError::InvalidParams)?;
    Ok(output)
}

fn parse_mnemonic_for_master_v1(phrase: &str) -> Result<ParsedMnemonicV1, WalletError> {
    // Birthday is not part of the canonical master preimage; 24-word parsing
    // only needs a dummy height because entropy/checksum are independent of it.
    match phrase.split_whitespace().count() {
        24 => parse_mnemonic_24_v1(phrase, 0),
        25 => parse_mnemonic_25_v1(phrase),
        _ => Err(WalletError::InvalidMnemonic),
    }
}

/// `master_key = Argon2id(parsed_entropy32 || 0x00 || passphrase,
/// salt = "gram/v1/mnemonic-passphrase", m,t,p, 32 bytes)`.
/// Parsing/validation happens first; whitespace variants and equivalent
/// 24/25-word encodings of the same entropy derive the identical master key.
pub fn master_key_v1(
    mnemonic: &str,
    passphrase: &str,
    params: Argon2ParamsV1,
) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    let parsed = parse_mnemonic_for_master_v1(mnemonic)?;
    let mut password = Zeroizing::new(Vec::with_capacity(33 + passphrase.len()));
    password.extend_from_slice(&parsed.entropy);
    password.push(0);
    password.extend_from_slice(passphrase.as_bytes());
    argon2id_hash_v1(&password, MNEMONIC_PASSPHRASE_SALT_V1, params)
}

#[cfg(any(test, feature = "test-utils"))]
pub fn master_key_fast_v1(mnemonic: &str, passphrase: &str) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    master_key_v1(mnemonic, passphrase, ARGON2_FAST_V1)
}

/// Private outgoing-view key: `SHA512("gram/v1/ovk" || master || accountLE)[..32]`.
pub fn ovk_from_master_v1(master: &[u8; 32], account: u32) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha512::new();
    hasher.update(b"gram/v1/ovk");
    hasher.update(master);
    hasher.update(account.to_le_bytes());
    let mut finalize = hasher.finalize();
    let mut digest = Zeroizing::new([0u8; 64]);
    digest.copy_from_slice(finalize.as_slice());
    finalize.as_mut_slice().zeroize();
    let mut ovk = Zeroizing::new([0u8; 32]);
    ovk.copy_from_slice(&digest[..32]);
    ovk
}

/// Legacy seed-derived private ovk: `SHA512("gram/v1/ovk-seed" || seed)[..32]`.
pub fn ovk_from_seed_v1(seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha512::new();
    hasher.update(b"gram/v1/ovk-seed");
    hasher.update(seed);
    let mut finalize = hasher.finalize();
    let mut digest = Zeroizing::new([0u8; 64]);
    digest.copy_from_slice(finalize.as_slice());
    finalize.as_mut_slice().zeroize();
    let mut ovk = Zeroizing::new([0u8; 32]);
    ovk.copy_from_slice(&digest[..32]);
    ovk
}

fn validate_words_v1(words: &[u32; 4]) -> Result<(), WalletError> {
    if words.iter().any(|word| *word >= gram_pow::KOALA_BEAR_MODULUS) {
        return Err(WalletError::NonCanonicalWord);
    }
    Ok(())
}

/// Rejection-sampled 4-word subaddress secret. Each SHA-512 block supplies
/// 16 candidate u32 words; the whole block is rejected if any word is
/// `>= 0x7F000001`, and only an all-canonical block contributes the first 4.
pub fn derive_subaddress_sk_v1(
    master: &[u8; 32],
    account: u32,
    idx: u32,
) -> Result<Zeroizing<[u32; 4]>, WalletError> {
    let mut counter = 0u32;
    loop {
        let mut hasher = Sha512::new();
        hasher.update(SUBADDR_SK_DOMAIN_V1);
        hasher.update(master);
        hasher.update(account.to_le_bytes());
        hasher.update(idx.to_le_bytes());
        hasher.update(counter.to_le_bytes());
        let mut finalize = hasher.finalize();
        let mut digest = Zeroizing::new([0u8; 64]);
        digest.copy_from_slice(finalize.as_slice());
        finalize.as_mut_slice().zeroize();
        let mut words = [0u32; 4];
        let mut ok = true;
        for (index, word) in words.iter_mut().enumerate() {
            let value = u32::from_le_bytes(digest[index * 4..index * 4 + 4].try_into().unwrap());
            if value >= gram_pow::KOALA_BEAR_MODULUS {
                ok = false;
            }
            *word = value;
        }
        if ok {
            return Ok(Zeroizing::new(words));
        }
        counter = counter.checked_add(1).ok_or(WalletError::InvalidParams)?;
    }
}

fn derive_kem_pair_v1(
    master: &[u8; 32],
    account: u32,
    idx: u32,
) -> Result<MlKemKeyPair, WalletError> {
    let kem_seed = Zeroizing::new(sha512(&[
        SUBADDR_KEM_DOMAIN_V1,
        &master[..],
        &account.to_le_bytes()[..],
        &idx.to_le_bytes()[..],
    ]));
    Ok(ml_kem::generate_key_pair(&kem_seed))
}

fn derive_pk_v1(g_pool1: &DigestV1, sk: &[u32; 4]) -> Result<DigestV1, WalletError> {
    Ok(field_to_digest_v1(&hash_addr_v1(
        &digest_to_field_v1(g_pool1)?,
        &words_to_field_v1(sk)?,
    )))
}

/// Public watch-only address material: no spending secret is present.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ViewAddressV1 {
    pub idx: u32,
    pub pk: DigestV1,
    pub ek: [u8; ML_KEM_1024_PUBLIC_KEY_LEN],
    pub dk: [u8; ML_KEM_1024_PRIVATE_KEY_LEN],
}

impl std::fmt::Debug for ViewAddressV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ViewAddressV1")
            .field("idx", &self.idx)
            .field("pk", &self.pk)
            .field("ek", &self.ek)
            .field("dk", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SubaddressSecretV1 {
    pub idx: u32,
    pub sk: [u32; 4],
    pub pk: DigestV1,
    #[zeroize(skip)]
    pub kem: Option<MlKemKeyPair>,
}

impl std::fmt::Debug for SubaddressSecretV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubaddressSecretV1")
            .field("idx", &self.idx)
            .field("sk", &"<redacted>")
            .field("pk", &self.pk)
            .field("kem", &"<redacted>")
            .finish()
    }
}

pub fn derive_subaddress_v1(
    master: &[u8; 32],
    g_pool1: &DigestV1,
    account: u32,
    idx: u32,
) -> Result<SubaddressSecretV1, WalletError> {
    let sk = derive_subaddress_sk_v1(master, account, idx)?;
    validate_words_v1(&sk)?;
    let pk = derive_pk_v1(g_pool1, &sk)?;
    let kem = derive_kem_pair_v1(master, account, idx)?;
    Ok(SubaddressSecretV1 {
        idx,
        sk: *sk,
        pk,
        kem: Some(kem),
    })
}

/// Build the existing `WalletKeys` identity for one subaddress index. The
/// master-derived `sk`, `pk` and ML-KEM keypair are installed verbatim; the
/// legacy seed-based constructor remains available for existing callers.
pub fn wallet_keys_from_master_v1(
    master: &[u8; 32],
    g_chain: Hash,
    account: u32,
    idx: u32,
) -> Result<WalletKeys, WalletError> {
    let g_pool1 = gram_pow::hash_pool_v1(&g_chain);
    let derived = derive_subaddress_v1(master, &g_pool1, account, idx)?;
    let ovk = ovk_from_master_v1(master, account);
    let kem = derived
        .kem
        .clone()
        .ok_or(WalletError::InvalidParams)?;
    Ok(WalletKeys {
        g_chain,
        g_pool1,
        sk: derived.sk,
        pk: derived.pk,
        kem,
        ovk: *ovk,
    })
}

/// Read-only full view key. It contains no `sk`; the per-index ML-KEM
/// decapsulation keys are the only private material and are zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct FullViewKeyV1 {
    pub g_pool1: DigestV1,
    /// Private outgoing-view key used to authenticate memo02 self-change records.
    pub ovk: [u8; 32],
    pub birthday_week: u16,
    pub account: u32,
    pub gap: u32,
    pub addresses: Vec<ViewAddressV1>,
}

impl std::fmt::Debug for FullViewKeyV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FullViewKeyV1")
            .field("g_pool1", &self.g_pool1)
            .field("ovk", &"<redacted>")
            .field("birthday_week", &self.birthday_week)
            .field("account", &self.account)
            .field("gap", &self.gap)
            .field("addresses", &self.addresses.len())
            .finish()
    }
}

impl FullViewKeyV1 {
    pub fn from_master_v1(
        master: &[u8; 32],
        g_pool1: &DigestV1,
        birthday_week: u16,
        account: u32,
        gap: u32,
    ) -> Result<Self, WalletError> {
        if birthday_week > 2047 || gap == 0 || gap > MAX_GAP_V1 {
            return Err(WalletError::InvalidParams);
        }
        let mut addresses = Vec::with_capacity(gap as usize);
        let ovk = ovk_from_master_v1(master, account);
        for idx in 0..gap {
            let derived = derive_subaddress_v1(master, g_pool1, account, idx)?;
            let kem = derived
                .kem
                .clone()
                .ok_or(WalletError::InvalidParams)?;
            addresses.push(ViewAddressV1 {
                idx,
                pk: derived.pk,
                ek: kem.encapsulation_key,
                dk: kem.decapsulation_key,
            });
        }
        Ok(Self {
            g_pool1: *g_pool1,
            ovk: *ovk,
            birthday_week,
            account,
            gap,
            addresses,
        })
    }

    /// Derive additional addresses up to `MAX_GAP_V1` (64) without ever
    /// materializing a spending key.
    pub fn expand_gap_v1(
        &mut self,
        master: &[u8; 32],
        new_gap: u32,
    ) -> Result<(), WalletError> {
        if new_gap < self.gap || new_gap == 0 || new_gap > MAX_GAP_V1 {
            return Err(WalletError::InvalidParams);
        }
        while (self.addresses.len() as u32) < new_gap {
            let idx = self.addresses.len() as u32;
            let derived = derive_subaddress_v1(master, &self.g_pool1, self.account, idx)?;
            let kem = derived
                .kem
                .clone()
                .ok_or(WalletError::InvalidParams)?;
            self.addresses.push(ViewAddressV1 {
                idx,
                pk: derived.pk,
                ek: kem.encapsulation_key,
                dk: kem.decapsulation_key,
            });
        }
        self.gap = new_gap;
        Ok(())
    }

    pub fn address(&self, idx: u32) -> Option<&ViewAddressV1> {
        self.addresses.iter().find(|address| address.idx == idx)
    }

    pub fn contains_pk(&self, pk: &DigestV1) -> Option<u32> {
        self.addresses
            .iter()
            .find(|address| address.pk == *pk)
            .map(|address| address.idx)
    }
}

/// `from_mnemonic` convenience: 25-word phrases carry their birthday week;
/// 24-word phrases require an explicit birthday height. `None` chooses the
/// production Argon2id profile; fast params are only available behind
/// cfg(test)/`test-utils` through `master_key_fast_v1`.
pub fn full_view_key_from_mnemonic_v1(
    phrase: &str,
    passphrase: &str,
    birthday_height_for_24: Option<u64>,
    g_pool1: &DigestV1,
    account: u32,
    gap: u32,
) -> Result<FullViewKeyV1, WalletError> {
    let parsed = parse_mnemonic_v1(phrase, birthday_height_for_24)?;
    let master = master_key_v1(phrase, passphrase, ARGON2_PRODUCTION_V1)?;
    FullViewKeyV1::from_master_v1(
        &master,
        g_pool1,
        parsed.birthday_week,
        account,
        gap,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_bip39_english_wordlist_sha256_is_exact() {
        let digest = Sha256::digest(WORDLIST_TEXT.as_bytes());
        let hex = digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(hex, WORDLIST_SHA256_V1);
        assert_eq!(bip39_english_words().len(), 2048);
    }
}

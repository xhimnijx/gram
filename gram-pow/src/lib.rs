#![forbid(unsafe_code)]
//! Gram PoW consensus primitives: canonical 316-byte headers, Argon2d PoW,
//! Block-1-anchored integer ASERT, work, emission and the transaction Merkle
//! root, together with the Phase V1-2 `pool_v1` public coinbase, ciphertext
//! layout and TurnstileExit helpers. This crate is pure Rust, keeps
//! `#![forbid(unsafe_code)]`, and adds no signature or classical-PK dependency.

use std::fmt;

use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
use gram_circuit_v1::native::{
    ct_binding_digest_v1 as native_ct_binding_digest_v1, hash_note_v1,
    hash_pool_v1 as native_hash_pool_v1, sponge_v1,
};
use gram_circuit_v1::types::Val;
use gram_types::{hash_tagged, Hash};
use num_bigint::BigUint;
use p3_field::PrimeField32;
use sha2::{Digest as _, Sha512};
use subtle::{Choice, ConstantTimeEq};

pub type U256Bytes = [u8; 32];
pub type CiphertextV1 = [u8; CT_V1_LEN];
/// Compatibility alias for callers that used the pre-V1-2 ciphertext name.
pub type CiphertextBytes = CiphertextV1;
/// A canonical 12-element KoalaBear digest, serialized as 12 little-endian
/// `u32` words. Every word must be strictly below [`KOALA_BEAR_MODULUS`].
pub type DigestV1 = [u32; DIGEST_V1_WORDS];
/// Four canonical KoalaBear words (`rho` or `rcm`).
pub type Words4V1 = [u32; 4];

pub const HEADER_VERSION: u32 = 1;
pub const HEADER_LEN: usize = 316;
pub const BLOCK_ID_DOMAIN: &str = "gram/v0/block-id";
pub const CHAIN_ID_DOMAIN: &str = "gram/v0/chain-id";
pub const GENESIS_TIME_PLACEHOLDER: u64 = 1_798_761_600;
pub const GENESIS_NETWORK_NAME: &str = "gram-mainnet-v0";
pub const TARGET_SPACING: u64 = 120;
pub const TARGET_SPACING_I128: i128 = 120;
pub const ASERT_HALF_LIFE: i128 = 172_800;
pub const ASERT_HALFLIFE_ERA1_SECS: i64 = 14_400;
pub const ASERT_HALFLIFE_ERA2_SECS: i64 = 172_800;
pub const ASERT_ERA2_ANCHOR_HEIGHT: u64 = 1_051_200;
pub const ASERT_Q: i128 = 1 << 32;
pub const ASERT_A1: u128 = 2_986_841_303;
pub const ASERT_A2: u128 = 974_731_910;
pub const ASERT_A3: u128 = 332_319_709;
pub const MAX_BLOCK_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_REGULAR_TXS: usize = 16;
pub const HALVING_INTERVAL: u64 = 1_051_200;
pub const INITIAL_SUBSIDY_ATOMS: u64 = 5_000_000_000;
pub const TAIL_SUBSIDY_ATOMS: u64 = 78_125_000;
pub const ATOMS_PER_GRAM: u64 = 100_000_000;
pub const MATURITY_BLOCKS: u64 = 100;
pub const ANCHOR_WINDOW: usize = 2000;
// These two names are retained from the archived v0 consensus layer. They are
// not the pool_v1 wire sizes (pool_v1 uses gram-circuit-v1's 345-byte
// StatementV1 and ProofV1 <= 524288 bytes).
pub const STATEMENT_BYTES: usize = 547;
pub const CANONICAL_PROOF_BYTES: usize = 223_007;

// ---------------------------------------------------------------------------
// Phase V1-2: pool_v1 native field encodings
// ---------------------------------------------------------------------------

/// KoalaBear prime modulus, `2^31 - 2^24 + 1`.
pub const KOALA_BEAR_MODULUS: u32 = 0x7f00_0001;
pub const DIGEST_V1_WORDS: usize = 12;
pub const DIGEST_V1_BYTES: usize = DIGEST_V1_WORDS * 4;
pub const WORDS4_V1_BYTES: usize = 16;

// ---------------------------------------------------------------------------
// Phase V1-2: canonical `pool_v1` ciphertext (ct) layout
// ---------------------------------------------------------------------------

pub const CT_V1_LEN: usize = 1852;
/// Compatibility alias: pool_v1 ciphertexts keep the 1,852-byte arity.
pub const CIPHERTEXT_LEN: usize = CT_V1_LEN;
pub const CT_V1_VERSION: u8 = 0x01;
/// Byte 0 is the version; byte 1 is the view tag for Normal ciphertexts.
pub const CT_V1_VIEW_TAG_OFFSET: usize = 1;
pub const CT_V1_KEM_RANGE: std::ops::Range<usize> = 2..1570;
pub const CT_V1_KEM_LEN: usize = 1568;
pub const CT_V1_AEAD_RANGE: std::ops::Range<usize> = 1570..1852;
pub const CT_V1_AEAD_LEN: usize = 282;
pub const NOTE_AEAD_TAG_LEN: usize = 16;
pub const NOTE_PLAINTEXT_V1_LEN: usize = 266;
pub const NOTE_VALUE_RANGE_V1: std::ops::Range<usize> = 0..8;
pub const NOTE_RHO_RANGE_V1: std::ops::Range<usize> = 8..24;
pub const NOTE_RCM_RANGE_V1: std::ops::Range<usize> = 24..40;
pub const NOTE_PLAINTEXT_PADDING_LEN: usize = 226;
pub const VIEW_TAG_DOMAIN_V1: &[u8] = b"gram/v1/view-tag";
pub const NOTE_AEAD_DOMAIN_V1: &[u8] = b"gram/v1/note-aead";
pub const NOTE_AEAD_AAD_V1_LEN: usize = 17 + DIGEST_V1_BYTES + 1570;

// A V1-2 choice (not part of the frozen V1-1 domain table): the exit opening
// digest uses the next Poseidon1 sponge domain and the same field layout as a
// note opening. See `exit_openings_digest_v1` and docs/PHASE_V1_2_REPORT.md.
pub const H_EXIT_V1: u32 = 0x1008;

/// New 16-byte TurnstileExit magic, deliberately distinct from the archived
/// `GRAM/V0/EXIT\0\0\0\0` marker.
pub const EXIT_CT_MAGIC_V1: [u8; 16] = *b"GRAMEXIT/V1\x00\x00\x00\x00\x00";
/// Compatibility name for the current (V1-2) TurnstileExit magic.
pub const EXIT_CT_MAGIC: [u8; 16] = EXIT_CT_MAGIC_V1;
/// `ct0[0..16] = magic`, `ct0[16..64] = opening digest`, `ct0[64..1852] = 0`.
pub const EXIT_CT_OPENING_DIGEST_RANGE: std::ops::Range<usize> = 16..64;
pub const EXIT_CT_ZERO_TAIL_RANGE: std::ops::Range<usize> = 64..CT_V1_LEN;
pub const EXIT_OPENING_V1_LEN: usize = 8 + DIGEST_V1_BYTES + 2 * WORDS4_V1_BYTES;
pub const EXIT_OPENINGS_V1_LEN: usize = 2 * EXIT_OPENING_V1_LEN;

// ---------------------------------------------------------------------------
// Phase V1-2: pool_v1 public coinbase
// ---------------------------------------------------------------------------

pub const COINBASE_V1_VERSION: u8 = 1;
pub const COINBASE_V1_MIN_OUTPUTS: usize = 1;
pub const COINBASE_V1_MAX_OUTPUTS: usize = 128;
pub const COINBASE_OUTPUT_V1_LEN: usize = 8 + DIGEST_V1_BYTES + 2 * WORDS4_V1_BYTES;
pub const COINBASE_V1_HEADER_LEN: usize = 1 + 8 + 8 + 8 + 1;
pub const COINBASE_V1_MIN_LEN: usize =
    COINBASE_V1_HEADER_LEN + COINBASE_V1_MIN_OUTPUTS * COINBASE_OUTPUT_V1_LEN;
pub const COINBASE_V1_MAX_LEN: usize =
    COINBASE_V1_HEADER_LEN + COINBASE_V1_MAX_OUTPUTS * COINBASE_OUTPUT_V1_LEN;
pub const COINBASE_ID_DOMAIN_V1: &str = "gram/v1/coinbase-id";

pub const FUTURE_RELAY_SECONDS: u64 = 600;
pub const FUTURE_MAX_LOCAL_SECONDS: u64 = 7_200;
pub const GENESIS_TIME: u64 = GENESIS_TIME_PLACEHOLDER;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PowError {
    WrongHeaderLength(usize),
    WrongVersion(u32),
    InvalidTarget,
    HeightZero,
    NetworkNameTooLong(usize),
    ChainIdMismatch,
    InvalidGenesis(&'static str),
    InvalidBlock1Timestamp,
    InvalidCoinbase(&'static str),
    NonCanonicalWordV1(u32),
    WrongDigestV1Length(usize),
    WrongWords4V1Length(usize),
    InvalidExitOpening(&'static str),
    InvalidExitCiphertext(&'static str),
    InvalidExitOpeningCount,
    Argon2(argon2::Error),
}

impl fmt::Display for PowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for PowError {}

impl From<argon2::Error> for PowError {
    fn from(value: argon2::Error) -> Self {
        Self::Argon2(value)
    }
}

fn h_tag_bytes(tag: &str, parts: &[&[u8]]) -> Hash {
    hash_tagged(tag, parts)
}

fn bytes32(value: BigUint) -> U256Bytes {
    let raw = value.to_bytes_le();
    assert!(raw.len() <= 32, "integer exceeds u256");
    let mut out = [0u8; 32];
    out[..raw.len()].copy_from_slice(&raw);
    out
}

fn big(value: &U256Bytes) -> BigUint {
    BigUint::from_bytes_le(value)
}

fn u256_max() -> BigUint {
    (BigUint::from(1u8) << 256u32) - BigUint::from(1u8)
}

/// `2^244 - 1`, with the top 12 bits zero.
pub const MAX_TARGET: U256Bytes = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x0f, 0x00,
];

pub fn target_is_valid(target: &U256Bytes) -> bool {
    let t = big(target);
    t > BigUint::from(0u8) && t <= big(&MAX_TARGET)
}

/// SHA-512 (not tagged) chain ID. Validator keys are deliberately absent.
pub fn derive_chain_id(
    network_name: &str,
    genesis_time: u64,
    genesis_seed: &[u8; 32],
) -> Result<Hash, PowError> {
    if network_name.len() > u16::MAX as usize {
        return Err(PowError::NetworkNameTooLong(network_name.len()));
    }
    let mut h = Sha512::new();
    h.update(CHAIN_ID_DOMAIN.as_bytes());
    h.update([0u8]);
    h.update((network_name.len() as u16).to_le_bytes());
    h.update(network_name.as_bytes());
    h.update(genesis_time.to_le_bytes());
    h.update(genesis_seed);
    Ok(h.finalize().into())
}

pub fn mainnet_genesis_seed() -> [u8; 32] {
    let digest = Sha512::digest(b"gram/v0/genesis-seed/mainnet");
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

pub fn mainnet_chain_id(genesis_time: u64) -> Result<Hash, PowError> {
    derive_chain_id(GENESIS_NETWORK_NAME, genesis_time, &mainnet_genesis_seed())
}

/// The Phase 3/4 guest is unchanged: its `g` parameter is this pool context.
pub fn pool_context(chain_id: &Hash, pool_id: u8) -> Hash {
    h_tag_bytes("gram/v0/pool-context", &[chain_id, &[pool_id]])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: u32,
    pub g: Hash,
    pub height: u64,
    pub parent_block_id: Hash,
    pub timestamp: u64,
    pub target: U256Bytes,
    pub nonce: u64,
    pub state_root: Hash,
    pub tx_root: Hash,
}

impl Header {
    pub fn new(
        g: Hash,
        height: u64,
        parent_block_id: Hash,
        timestamp: u64,
        target: U256Bytes,
        state_root: Hash,
        tx_root: Hash,
    ) -> Self {
        Self {
            version: HEADER_VERSION,
            g,
            height,
            parent_block_id,
            timestamp,
            target,
            nonce: 0,
            state_root,
            tx_root,
        }
    }

    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        let mut at = 0usize;
        macro_rules! put {
            ($bytes:expr) => {{
                let b = $bytes;
                out[at..at + b.len()].copy_from_slice(&b);
                at += b.len();
            }};
        }
        put!(self.version.to_le_bytes());
        put!(self.g);
        put!(self.height.to_le_bytes());
        put!(self.parent_block_id);
        put!(self.timestamp.to_le_bytes());
        put!(self.target);
        put!(self.nonce.to_le_bytes());
        put!(self.state_root);
        put!(self.tx_root);
        debug_assert_eq!(at, HEADER_LEN);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PowError> {
        if bytes.len() != HEADER_LEN {
            return Err(PowError::WrongHeaderLength(bytes.len()));
        }
        let mut at = 0usize;
        macro_rules! take {
            ($n:expr) => {{
                let mut out = [0u8; $n];
                out.copy_from_slice(&bytes[at..at + $n]);
                at += $n;
                out
            }};
        }
        let version = u32::from_le_bytes(take!(4));
        let g = take!(64);
        let height = u64::from_le_bytes(take!(8));
        let parent_block_id = take!(64);
        let timestamp = u64::from_le_bytes(take!(8));
        let target = take!(32);
        let nonce = u64::from_le_bytes(take!(8));
        let state_root = take!(64);
        let tx_root = take!(64);
        debug_assert_eq!(at, HEADER_LEN);
        if version != HEADER_VERSION {
            return Err(PowError::WrongVersion(version));
        }
        Ok(Self {
            version,
            g,
            height,
            parent_block_id,
            timestamp,
            target,
            nonce,
            state_root,
            tx_root,
        })
    }

    pub fn block_id(&self) -> Hash {
        h_tag_bytes(BLOCK_ID_DOMAIN, &[&self.encode()])
    }

    /// The header is the Argon2d password; no serde framing or extra fields.
    pub fn pow_tag(&self) -> Result<[u8; 32], PowError> {
        if self.version != HEADER_VERSION {
            return Err(PowError::WrongVersion(self.version));
        }
        if !target_is_valid(&self.target) {
            return Err(PowError::InvalidTarget);
        }
        argon2d_profile(&self.encode(), &self.g)
    }

    pub fn meets_pow(&self) -> Result<bool, PowError> {
        if !target_is_valid(&self.target) {
            return Err(PowError::InvalidTarget);
        }
        let tag = self.pow_tag()?;
        Ok(big(&tag) <= big(&self.target))
    }
}

/// Validate the fixed genesis header. Every non-PoW field is checked before
/// the relatively expensive Argon2d call.
pub fn validate_genesis_header_with_time(
    header: &Header,
    expected_g: &Hash,
    expected_empty_state_root: &Hash,
    genesis_time: u64,
    expected_genesis_nonce: u64,
) -> Result<(), PowError> {
    if header.version != HEADER_VERSION {
        return Err(PowError::WrongVersion(header.version));
    }
    if header.height != 0 {
        return Err(PowError::InvalidGenesis("height"));
    }
    if &header.g != expected_g {
        return Err(PowError::InvalidGenesis("chain id"));
    }
    if header.parent_block_id != [0u8; 64] {
        return Err(PowError::InvalidGenesis("parent"));
    }
    if header.timestamp != genesis_time {
        return Err(PowError::InvalidGenesis("timestamp"));
    }
    if header.target != MAX_TARGET {
        return Err(PowError::InvalidGenesis("target"));
    }
    if &header.state_root != expected_empty_state_root {
        return Err(PowError::InvalidGenesis("state root"));
    }
    if header.tx_root != tx_merkle_root(&[]) {
        return Err(PowError::InvalidGenesis("tx root"));
    }
    if header.nonce != expected_genesis_nonce {
        return Err(PowError::InvalidGenesis("non-minimal nonce"));
    }
    match header.meets_pow()? {
        true => Ok(()),
        false => Err(PowError::InvalidGenesis("proof of work")),
    }
}

/// Deterministic genesis builder: start at nonce zero and return the least
/// u64 nonce satisfying the mandatory genesis target. This is intentionally
/// not called by ordinary unit tests (it performs full PoW).
pub fn validate_genesis_header(
    header: &Header,
    expected_g: &Hash,
    expected_empty_state_root: &Hash,
    expected_genesis_nonce: u64,
) -> Result<(), PowError> {
    validate_genesis_header_with_time(
        header,
        expected_g,
        expected_empty_state_root,
        GENESIS_TIME,
        expected_genesis_nonce,
    )
}

pub fn mine_genesis_header_with_time(
    g: Hash,
    expected_empty_state_root: Hash,
    genesis_time: u64,
) -> Result<Header, PowError> {
    let mut header = Header::new(
        g,
        0,
        [0u8; 64],
        genesis_time,
        MAX_TARGET,
        expected_empty_state_root,
        tx_merkle_root(&[]),
    );
    let target = big(&MAX_TARGET);
    for nonce in 0..=u64::MAX {
        header.nonce = nonce;
        if big(&header.pow_tag()?) <= target {
            return Ok(header);
        }
    }
    Err(PowError::InvalidGenesis("nonce space exhausted"))
}

pub fn mine_genesis_header(
    g: Hash,
    expected_empty_state_root: Hash,
) -> Result<Header, PowError> {
    mine_genesis_header_with_time(g, expected_empty_state_root, GENESIS_TIME)
}

pub fn pow_salt(g: &Hash) -> [u8; 32] {
    let digest = h_tag_bytes("gram/v0/pow/salt", &[g]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

pub fn pow_ad(g: &Hash) -> [u8; 32] {
    let digest = h_tag_bytes("gram/v0/pow/ad", &[g]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

fn argon2d_raw(
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    output_len: usize,
) -> Result<Vec<u8>, PowError> {
    let params = ParamsBuilder::new()
        .m_cost(m_cost)
        .t_cost(t_cost)
        .p_cost(p_cost)
        .data(AssociatedData::new(ad)?)
        .output_len(output_len)
        .build()?;
    let argon = Argon2::new_with_secret(secret, Algorithm::Argon2d, Version::V0x13, params)?;
    let mut out = vec![0u8; output_len];
    argon.hash_password_into(password, salt, &mut out)?;
    Ok(out)
}

/// Normative Gram profile: Argon2d v1.3, 8,192 KiB, one pass, one lane,
/// 32-byte tag, no secret, salt/ad derived from the chain ID.
pub fn argon2d_profile(header: &[u8; HEADER_LEN], g: &Hash) -> Result<[u8; 32], PowError> {
    let version = u32::from_le_bytes(header[..4].try_into().unwrap());
    if version != HEADER_VERSION {
        return Err(PowError::WrongVersion(version));
    }
    if &header[4..68] != g {
        return Err(PowError::ChainIdMismatch);
    }
    let salt = pow_salt(g);
    let ad = pow_ad(g);
    let out = argon2d_raw(header, &salt, &[], &ad, 8192, 1, 1, 32)?;
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&out);
    Ok(tag)
}

fn floor_div_i128(numerator: i128, positive_denominator: i128) -> i128 {
    numerator.div_euclid(positive_denominator)
}

/// Era-1 exact integer ASERT anchored at Block 1 with 4-hour half-life.
/// Block 1 and nonnegative drift use MAX_TARGET.
pub fn asert_target(
    block_height: u64,
    parent_timestamp: u64,
    block1_timestamp: u64,
) -> Result<U256Bytes, PowError> {
    if block_height == 0 { return Err(PowError::HeightZero); }
    if block_height <= 2 { return Ok(MAX_TARGET); }
    // Era 1 anchors on Block 1 itself, so elapsed blocks after the anchor is h-2.
    asert_target_from_anchor(block_height, parent_timestamp, 2, block1_timestamp, &MAX_TARGET, ASERT_HALFLIFE_ERA1_SECS)
}

/// Generalized exact-integer ASERT from an arbitrary ancestor anchor.
pub fn asert_target_from_anchor(
    block_height: u64,
    parent_timestamp: u64,
    anchor_height: u64,
    anchor_parent_timestamp: u64,
    anchor_target: &U256Bytes,
    half_life_secs: i64,
) -> Result<U256Bytes, PowError> {
    if block_height == 0 { return Err(PowError::HeightZero); }
    if block_height == 1 { return Ok(MAX_TARGET); }
    if half_life_secs <= 0 || anchor_parent_timestamp == 0 { return Err(PowError::InvalidBlock1Timestamp); }
    if block_height <= anchor_height { return Err(PowError::InvalidBlock1Timestamp); }
    let parent = parent_timestamp as i128;
    let anchor_time = anchor_parent_timestamp as i128;
    let elapsed_blocks = (block_height - anchor_height) as i128;
    let d = parent.checked_sub(anchor_time)
        .and_then(|x| x.checked_sub(elapsed_blocks.checked_mul(TARGET_SPACING_I128)?))
        .ok_or(PowError::InvalidBlock1Timestamp)?;
    if d == 0 {
        return Ok(bytes32(big(anchor_target).min(big(&MAX_TARGET)).max(BigUint::from(1u8))));
    }
    let e = d.checked_mul(ASERT_Q).ok_or(PowError::InvalidBlock1Timestamp)?;
    let half = half_life_secs as i128;
    let e = floor_div_i128(e, half).clamp(-244i128 * ASERT_Q, 244i128 * ASERT_Q);
    let n = floor_div_i128(e, ASERT_Q);
    let f = e.rem_euclid(ASERT_Q) as u64;
    let f = BigUint::from(f);
    let mut numerator = BigUint::from(1u8) << 128u32;
    numerator += BigUint::from(ASERT_A1) * &f * (BigUint::from(1u8) << 64u32);
    numerator += BigUint::from(ASERT_A2) * &f * &f * (BigUint::from(1u8) << 32u32);
    numerator += BigUint::from(ASERT_A3) * &f * &f * &f;
    let p = numerator >> 96u32;
    let anchor_big = big(anchor_target);
    let max = big(&MAX_TARGET);
    let candidate = if n >= 244 {
        max.clone()
    } else if n >= 32 {
        (anchor_big * p) << u32::try_from(n - 32).map_err(|_| PowError::InvalidBlock1Timestamp)?
    } else if n >= 0 {
        (anchor_big * p) >> u32::try_from(32 - n).map_err(|_| PowError::InvalidBlock1Timestamp)?
    } else {
        let shift = u32::try_from(-n).map_err(|_| PowError::InvalidBlock1Timestamp)?;
        (anchor_big * p) >> (32u32 + shift)
    };
    let candidate = candidate.min(max).max(BigUint::from(1u8));
    Ok(bytes32(candidate))
}

/// Work per header: floor(2^256 / (target + 1)).
pub fn block_work(target: &U256Bytes) -> Result<U256Bytes, PowError> {
    if !target_is_valid(target) { return Err(PowError::InvalidTarget); }
    let numerator = BigUint::from(1u8) << 256u32;
    Ok(bytes32(numerator / (big(target) + 1u8)))
}

/// Header-only cumulative work uses a saturating u256 accumulator.
pub fn add_work(total: &U256Bytes, delta: &U256Bytes) -> U256Bytes {
    let sum = big(total) + big(delta);
    let max = u256_max();
    bytes32(if sum > max { max } else { sum })
}

pub fn better_work(work_a: &U256Bytes, id_a: &Hash, work_b: &U256Bytes, id_b: &Hash) -> bool {
    let a = big(work_a); let b = big(work_b);
    a > b || (a == b && id_a < id_b)
}

/// Median of the previous up-to-11 timestamps; upper median for a short list.
pub fn median_time_past(previous: &[u64]) -> Option<u64> {
    if previous.is_empty() || previous.len() > 11 { return None; }
    let mut values = previous.to_vec(); values.sort_unstable();
    Some(values[values.len() / 2])
}

/// The only deterministic timestamp bound is strict `timestamp > MTP`.
pub fn validate_mtp(timestamp: u64, previous: &[u64]) -> bool {
    median_time_past(previous).is_some_and(|mtp| timestamp > mtp)
}

/// Local wall-clock only; never MTP and never used by ASERT.
pub fn validate_local_future(timestamp: u64, adjusted_now: u64, relay: bool) -> bool {
    let allowance = if relay {
        FUTURE_RELAY_SECONDS
    } else {
        FUTURE_MAX_LOCAL_SECONDS
    };
    timestamp <= adjusted_now.saturating_add(allowance)
}

/// Atoms at height h. Genesis height 0 has no subsidy.
pub fn subsidy_atoms(height: u64) -> u64 {
    if height == 0 {
        return 0;
    }
    let era = ((height - 1) / HALVING_INTERVAL).min(6) as u32;
    INITIAL_SUBSIDY_ATOMS >> era
}

pub fn cumulative_pretail_atoms() -> u128 {
    let mut total = 0u128;
    for era in 0..6u32 {
        total += HALVING_INTERVAL as u128 * (INITIAL_SUBSIDY_ATOMS as u128 >> era);
    }
    total
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoinbaseOutputV1 {
    pub value: u64,
    pub pk: DigestV1,
    pub rho: [u32; 4],
    pub rcm: [u32; 4],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoinbaseV1 {
    pub version: u8,
    pub height: u64,
    pub subsidy: u64,
    pub fees_total: u64,
    pub outputs: Vec<CoinbaseOutputV1>,
}

// ---------------------------------------------------------------------------
// pool_v1 canonical words, digests and frozen-native hashing wrappers
// ---------------------------------------------------------------------------

pub fn is_canonical_word_v1(word: u32) -> bool {
    word < KOALA_BEAR_MODULUS
}

fn validate_digest_v1(digest: &DigestV1) -> Result<(), PowError> {
    for &word in digest {
        if !is_canonical_word_v1(word) {
            return Err(PowError::NonCanonicalWordV1(word));
        }
    }
    Ok(())
}

fn validate_words4_v1(words: &[u32; 4]) -> Result<(), PowError> {
    for &word in words {
        if !is_canonical_word_v1(word) {
            return Err(PowError::NonCanonicalWordV1(word));
        }
    }
    Ok(())
}

/// Encode a 12-word digest as its canonical 48-byte little-endian encoding.
pub fn encode_digest_v1(digest: &DigestV1) -> Result<[u8; DIGEST_V1_BYTES], PowError> {
    let mut out = [0u8; DIGEST_V1_BYTES];
    for (index, &word) in digest.iter().enumerate() {
        if !is_canonical_word_v1(word) {
            return Err(PowError::NonCanonicalWordV1(word));
        }
        out[4 * index..4 * index + 4].copy_from_slice(&word.to_le_bytes());
    }
    Ok(out)
}

/// Decode exactly 48 bytes into a canonical 12-word digest.
pub fn decode_digest_v1(bytes: &[u8]) -> Result<DigestV1, PowError> {
    if bytes.len() != DIGEST_V1_BYTES {
        return Err(PowError::WrongDigestV1Length(bytes.len()));
    }
    let mut out = [0u32; DIGEST_V1_WORDS];
    for (index, word) in out.iter_mut().enumerate() {
        let value = u32::from_le_bytes(
            bytes[4 * index..4 * index + 4]
                .try_into()
                .expect("digest length checked"),
        );
        if !is_canonical_word_v1(value) {
            return Err(PowError::NonCanonicalWordV1(value));
        }
        *word = value;
    }
    Ok(out)
}

/// Encode four canonical words (rho or rcm) as 16 little-endian bytes.
pub fn encode_words4_v1(words: &[u32; 4]) -> Result<[u8; WORDS4_V1_BYTES], PowError> {
    let mut out = [0u8; WORDS4_V1_BYTES];
    for (index, &word) in words.iter().enumerate() {
        if !is_canonical_word_v1(word) {
            return Err(PowError::NonCanonicalWordV1(word));
        }
        out[4 * index..4 * index + 4].copy_from_slice(&word.to_le_bytes());
    }
    Ok(out)
}

/// Decode exactly 16 bytes into four canonical words.
pub fn decode_words4_v1(bytes: &[u8]) -> Result<[u32; 4], PowError> {
    if bytes.len() != WORDS4_V1_BYTES {
        return Err(PowError::WrongWords4V1Length(bytes.len()));
    }
    let mut out = [0u32; 4];
    for (index, word) in out.iter_mut().enumerate() {
        let value = u32::from_le_bytes(
            bytes[4 * index..4 * index + 4]
                .try_into()
                .expect("word count checked"),
        );
        if !is_canonical_word_v1(value) {
            return Err(PowError::NonCanonicalWordV1(value));
        }
        *word = value;
    }
    Ok(out)
}

fn digest_v1_to_field(digest: &DigestV1) -> [Val; DIGEST_V1_WORDS] {
    core::array::from_fn(|index| Val::new(digest[index]))
}

fn field_digest_to_v1(digest: &[Val; DIGEST_V1_WORDS]) -> DigestV1 {
    core::array::from_fn(|index| digest[index].as_canonical_u32())
}

fn words4_v1_to_field(words: &[u32; 4]) -> [Val; 4] {
    core::array::from_fn(|index| Val::new(words[index]))
}

fn value_limbs_v1(value: u64) -> [Val; 4] {
    core::array::from_fn(|index| Val::new(((value >> (16 * index)) & 0xffff) as u32))
}

/// `g_pool1 = H_POOL(g_chain[64] || 1)` as the canonical 12-word digest.
pub fn hash_pool_v1(g_chain: &[u8; 64]) -> DigestV1 {
    field_digest_to_v1(&native_hash_pool_v1(g_chain))
}

/// `H_NOTE(g_pool1, value_limbs, pk, rho, rcm)` in canonical digest form.
///
/// `value` is represented as four 16-bit little-endian limbs, exactly as the
/// frozen gram-circuit-v1 native relation and AIR use it. All field words are
/// checked to be canonical. This is the sole pool_v1 coinbase commitment
/// derivation; it is not the archived v0 `note_commitment` function.
pub fn note_commitment_v1(
    g_pool1: &DigestV1,
    value: u64,
    pk: &DigestV1,
    rho: &[u32; 4],
    rcm: &[u32; 4],
) -> Result<DigestV1, PowError> {
    validate_digest_v1(g_pool1)?;
    validate_digest_v1(pk)?;
    validate_words4_v1(rho)?;
    validate_words4_v1(rcm)?;
    let commitment = hash_note_v1(
        &digest_v1_to_field(g_pool1),
        &value_limbs_v1(value),
        &digest_v1_to_field(pk),
        &words4_v1_to_field(rho),
        &words4_v1_to_field(rcm),
    );
    Ok(field_digest_to_v1(&commitment))
}

/// `ct_binding_digest = H_CT(g_pool1, ct0, ct1)` via the frozen native API,
/// returned as the canonical 12-word digest. This is the digest that must be
/// placed in a pool_v1 `StatementV1.ct_binding_digest`.
pub fn ct_binding_digest_v1(
    g_pool1: &DigestV1,
    ct0: &CiphertextV1,
    ct1: &CiphertextV1,
) -> Result<DigestV1, PowError> {
    validate_digest_v1(g_pool1)?;
    let digest = native_ct_binding_digest_v1(&digest_v1_to_field(g_pool1), ct0, ct1);
    Ok(field_digest_to_v1(&digest))
}

// ---------------------------------------------------------------------------
// pool_v1 ciphertext layout: view tag, AEAD inputs and kind classification
// ---------------------------------------------------------------------------

/// First byte of `SHA-512("gram/v1/view-tag" || ss[32] || g_pool1_bytes[48])`.
pub fn view_tag_v1(ss: &[u8; 32], g_pool1_bytes: &[u8; DIGEST_V1_BYTES]) -> u8 {
    let mut hasher = Sha512::new();
    hasher.update(VIEW_TAG_DOMAIN_V1);
    hasher.update(ss);
    hasher.update(g_pool1_bytes);
    hasher.finalize()[0]
}

/// Constant-time comparison of a supplied view tag with the recomputed tag.
pub fn verify_view_tag_v1(
    view_tag: u8,
    ss: &[u8; 32],
    g_pool1_bytes: &[u8; DIGEST_V1_BYTES],
) -> bool {
    view_tag.ct_eq(&view_tag_v1(ss, g_pool1_bytes)).into()
}

/// Pack a Normal `pool_v1` ciphertext: `version(1) || view_tag(1) || KEM(1568)
/// || AEAD(282)`. Byte 0 is `0x01`, byte 1 is the view tag and `kem`/`aead` are
/// the raw 1568-byte KEM ciphertext and 266+16-byte AEAD ciphertext/tag.
pub fn normal_ct_v1(
    view_tag: u8,
    kem: &[u8; CT_V1_KEM_LEN],
    aead: &[u8; CT_V1_AEAD_LEN],
) -> CiphertextV1 {
    let mut ct = [0u8; CT_V1_LEN];
    ct[0] = CT_V1_VERSION;
    ct[CT_V1_VIEW_TAG_OFFSET] = view_tag;
    ct[CT_V1_KEM_RANGE].copy_from_slice(kem);
    ct[CT_V1_AEAD_RANGE].copy_from_slice(aead);
    ct
}

/// Validate a Normal ciphertext's version byte and return its view tag from
/// `ct[1]`.
pub fn normal_view_tag_v1(ct: &CiphertextV1) -> Result<u8, PowError> {
    if !bool::from(ct[0].ct_eq(&CT_V1_VERSION)) {
        return Err(PowError::InvalidExitCiphertext(
            "normal ciphertext version is not 1",
        ));
    }
    Ok(ct[CT_V1_VIEW_TAG_OFFSET])
}

/// Validate a Normal ciphertext's version byte. KEM/AEAD bytes and the view
/// tag are otherwise opaque here; the caller verifies the view tag from the
/// shared secret and authenticates the AEAD ciphertext.
pub fn validate_normal_ciphertext_v1(ct: &CiphertextV1) -> Result<(), PowError> {
    normal_view_tag_v1(ct).map(|_| ())
}

/// Build the 266-byte AEAD plaintext: `value(8 LE) || rho(16 LE) || rcm(16 LE)
/// || 226 zero bytes`. rho/rcm words must be canonical KoalaBear words.
pub fn note_plaintext_v1(
    value: u64,
    rho: &[u32; 4],
    rcm: &[u32; 4],
) -> Result<[u8; NOTE_PLAINTEXT_V1_LEN], PowError> {
    let rho_bytes = encode_words4_v1(rho)?;
    let rcm_bytes = encode_words4_v1(rcm)?;
    let mut plaintext = [0u8; NOTE_PLAINTEXT_V1_LEN];
    plaintext[NOTE_VALUE_RANGE_V1].copy_from_slice(&value.to_le_bytes());
    plaintext[NOTE_RHO_RANGE_V1].copy_from_slice(&rho_bytes);
    plaintext[NOTE_RCM_RANGE_V1].copy_from_slice(&rcm_bytes);
    Ok(plaintext)
}

/// AEAD associated data: `"gram/v1/note-aead" || g_pool1_bytes[48] ||
/// ct[0..1570]` (version, view tag and KEM ciphertext). The returned array is
/// 1,635 bytes. `g_pool1_bytes` is the canonical 48-byte digest encoding.
pub fn note_aead_aad_v1(
    g_pool1_bytes: &[u8; DIGEST_V1_BYTES],
    ct: &CiphertextV1,
) -> [u8; NOTE_AEAD_AAD_V1_LEN] {
    let mut aad = [0u8; NOTE_AEAD_AAD_V1_LEN];
    let mut at = 0usize;
    aad[at..at + NOTE_AEAD_DOMAIN_V1.len()].copy_from_slice(NOTE_AEAD_DOMAIN_V1);
    at += NOTE_AEAD_DOMAIN_V1.len();
    aad[at..at + DIGEST_V1_BYTES].copy_from_slice(g_pool1_bytes);
    at += DIGEST_V1_BYTES;
    aad[at..].copy_from_slice(&ct[..CT_V1_AEAD_RANGE.start]);
    aad
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxKindV1 {
    Normal,
    TurnstileExit,
    Invalid,
}

/// Classify the ciphertext pair's public layout, inspecting every byte needed
/// for the decision without data-dependent early exit.
///
/// * `Normal`: byte 0 of both ciphertexts is `0x01`.
/// * `TurnstileExit`: `ct0 = magic(16) || opening_digest(48) || zeros(1788)` and
///   `ct1` is all zero.
/// * `Invalid`: everything else.
///
/// This is a layout classifier, not opening validation: callers must recompute
/// `exit_openings_digest_v1` and the two `note_commitment_v1` values (or call
/// `validate_turnstile_exit_v1`). The digest bytes in `ct0[16..64]` may be any
/// value for classification; an all-zero digest fails full validation because
/// it cannot equal a recomputed opening digest with meaningful probability.
pub fn classify_tx_kind_v1(ct0: &CiphertextV1, ct1: &CiphertextV1) -> TxKindV1 {
    let normal = ct0[0].ct_eq(&CT_V1_VERSION) & ct1[0].ct_eq(&CT_V1_VERSION);
    let mut exit = Choice::from(1u8);
    for (byte, magic) in ct0[..EXIT_CT_MAGIC_V1.len()]
        .iter()
        .zip(EXIT_CT_MAGIC_V1.iter())
    {
        exit = exit & byte.ct_eq(magic);
    }
    for byte in &ct0[EXIT_CT_ZERO_TAIL_RANGE.start..] {
        exit = exit & byte.ct_eq(&0u8);
    }
    for byte in ct1.iter() {
        exit = exit & byte.ct_eq(&0u8);
    }
    if bool::from(exit) {
        TxKindV1::TurnstileExit
    } else if bool::from(normal) {
        TxKindV1::Normal
    } else {
        TxKindV1::Invalid
    }
}

// ---------------------------------------------------------------------------
// TurnstileExit public openings (V1-2, not a frozen V1-1 domain)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitOpeningV1 {
    pub value: u64,
    pub pk: DigestV1,
    pub rho: [u32; 4],
    pub rcm: [u32; 4],
}

impl ExitOpeningV1 {
    fn validate(&self) -> Result<(), PowError> {
        validate_digest_v1(&self.pk)?;
        validate_words4_v1(&self.rho)?;
        validate_words4_v1(&self.rcm)?;
        Ok(())
    }

    /// Canonical 88-byte record: `value(8 LE) || pk(48 LE canonical words) ||
    /// rho(16 LE) || rcm(16 LE)`.
    pub fn encode(&self) -> Result<[u8; EXIT_OPENING_V1_LEN], PowError> {
        self.validate()?;
        let mut out = [0u8; EXIT_OPENING_V1_LEN];
        out[..8].copy_from_slice(&self.value.to_le_bytes());
        out[8..56].copy_from_slice(&encode_digest_v1(&self.pk)?);
        out[56..72].copy_from_slice(&encode_words4_v1(&self.rho)?);
        out[72..88].copy_from_slice(&encode_words4_v1(&self.rcm)?);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PowError> {
        if bytes.len() != EXIT_OPENING_V1_LEN {
            return Err(PowError::InvalidExitOpening("canonical length"));
        }
        let value = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        let pk = decode_digest_v1(&bytes[8..56])?;
        let rho = decode_words4_v1(&bytes[56..72])?;
        let rcm = decode_words4_v1(&bytes[72..88])?;
        Ok(Self {
            value,
            pk,
            rho,
            rcm,
        })
    }
}

/// Canonical two-opening encoding, each record exactly 88 bytes (176 total).
pub fn encode_exit_openings_v1(
    openings: &[ExitOpeningV1; 2],
) -> Result<[u8; EXIT_OPENINGS_V1_LEN], PowError> {
    let mut out = [0u8; EXIT_OPENINGS_V1_LEN];
    out[..EXIT_OPENING_V1_LEN].copy_from_slice(&openings[0].encode()?);
    out[EXIT_OPENING_V1_LEN..].copy_from_slice(&openings[1].encode()?);
    Ok(out)
}

pub fn decode_exit_openings_v1(bytes: &[u8]) -> Result<[ExitOpeningV1; 2], PowError> {
    if bytes.len() != EXIT_OPENINGS_V1_LEN {
        return Err(PowError::InvalidExitOpeningCount);
    }
    Ok([
        ExitOpeningV1::decode(&bytes[..EXIT_OPENING_V1_LEN])?,
        ExitOpeningV1::decode(&bytes[EXIT_OPENING_V1_LEN..])?,
    ])
}

/// V1-2 TurnstileExit opening digest:
/// `sponge_v1(0x1008, g_pool1[12] || opening0_fields[24] || opening1_fields[24])`
/// where each opening's fields are `value_limbs[4] || pk[12] || rho[4] ||
/// rcm[4]` (value as four 16-bit limbs). The domain and layout are a Phase
/// V1-2 choice; they are not part of the frozen V1-1 hash table.
pub fn exit_openings_digest_v1(
    g_pool1: &DigestV1,
    openings: &[ExitOpeningV1; 2],
) -> Result<DigestV1, PowError> {
    validate_digest_v1(g_pool1)?;
    let mut elements = Vec::with_capacity(12 + 2 * (4 + 12 + 4 + 4));
    elements.extend_from_slice(&digest_v1_to_field(g_pool1));
    for opening in openings {
        opening.validate()?;
        elements.extend_from_slice(&value_limbs_v1(opening.value));
        elements.extend_from_slice(&digest_v1_to_field(&opening.pk));
        elements.extend_from_slice(&words4_v1_to_field(&opening.rho));
        elements.extend_from_slice(&words4_v1_to_field(&opening.rcm));
    }
    debug_assert_eq!(elements.len(), 60);
    Ok(field_digest_to_v1(&sponge_v1(H_EXIT_V1, &elements)))
}

/// Build `ct0` for TurnstileExit: `magic(16) || opening_digest(48) ||
/// zero_tail(1788)`. `ct1` must be the all-zero 1,852-byte array.
pub fn turnstile_exit_ciphertext_v1(
    g_pool1: &DigestV1,
    openings: &[ExitOpeningV1; 2],
) -> Result<CiphertextV1, PowError> {
    let digest = exit_openings_digest_v1(g_pool1, openings)?;
    let digest_bytes = encode_digest_v1(&digest)?;
    let mut ct = [0u8; CT_V1_LEN];
    ct[..EXIT_CT_MAGIC_V1.len()].copy_from_slice(&EXIT_CT_MAGIC_V1);
    ct[EXIT_CT_OPENING_DIGEST_RANGE].copy_from_slice(&digest_bytes);
    Ok(ct)
}

/// Full pool_v1 TurnstileExit check. Recomputes both note commitments from the
/// public openings using frozen `hash_note_v1`, enforces distinct commitments,
/// validates the exact exit ciphertext layout (output0 magic/digest/zero tail
/// and zero output1), binds `g_pool1`, and returns the positive checked sum of
/// the two exit values. Value zero is allowed for one opening only if the
/// other is positive.
pub fn validate_turnstile_exit_v1(
    g_pool1: &DigestV1,
    expected_commitments: &[DigestV1; 2],
    openings: &[ExitOpeningV1; 2],
    output0_ct: &CiphertextV1,
    output1_ct: &CiphertextV1,
) -> Result<u64, PowError> {
    validate_digest_v1(g_pool1)?;
    if expected_commitments[0] == expected_commitments[1] {
        return Err(PowError::InvalidExitCiphertext(
            "duplicate exit commitments",
        ));
    }
    if classify_tx_kind_v1(output0_ct, output1_ct) != TxKindV1::TurnstileExit {
        return Err(PowError::InvalidExitCiphertext(
            "not a TurnstileExit ciphertext layout",
        ));
    }
    let digest = exit_openings_digest_v1(g_pool1, openings)?;
    let digest_bytes = encode_digest_v1(&digest)?;
    if output0_ct[EXIT_CT_OPENING_DIGEST_RANGE] != digest_bytes {
        return Err(PowError::InvalidExitCiphertext("openings digest mismatch"));
    }
    let mut total = 0u64;
    for (index, opening) in openings.iter().enumerate() {
        let commitment = note_commitment_v1(
            g_pool1,
            opening.value,
            &opening.pk,
            &opening.rho,
            &opening.rcm,
        )
        .map_err(|_| PowError::InvalidExitOpening("non-canonical opening field word"))?;
        if commitment != expected_commitments[index] {
            return Err(PowError::InvalidExitCiphertext(
                "commitment does not match public opening",
            ));
        }
        total = total
            .checked_add(opening.value)
            .ok_or(PowError::InvalidExitCiphertext("exit value overflow"))?;
    }
    if total == 0 {
        return Err(PowError::InvalidExitCiphertext(
            "exit values must have positive sum",
        ));
    }
    Ok(total)
}

// ---------------------------------------------------------------------------
// Canonical bounded public coinbase
// ---------------------------------------------------------------------------

impl CoinbaseV1 {
    /// Canonical variable-length encoding:
    /// `version(1) || height(8) || subsidy(8) || fees_total(8) || count(1) ||
    /// count * [value(8) || pk(48) || rho(16) || rcm(16)]`.
    /// The count byte is bounded to `1..=128`, every value is at least one,
    /// and every field word must be canonical.
    pub fn encode(&self) -> Result<Vec<u8>, PowError> {
        if self.version != COINBASE_V1_VERSION {
            return Err(PowError::InvalidCoinbase("version"));
        }
        let count = self.outputs.len();
        if count < COINBASE_V1_MIN_OUTPUTS || count > COINBASE_V1_MAX_OUTPUTS {
            return Err(PowError::InvalidCoinbase("output count"));
        }
        let mut out =
            Vec::with_capacity(COINBASE_V1_HEADER_LEN + count * COINBASE_OUTPUT_V1_LEN);
        out.push(self.version);
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.subsidy.to_le_bytes());
        out.extend_from_slice(&self.fees_total.to_le_bytes());
        out.push(count as u8);
        for output in &self.outputs {
            if output.value == 0 {
                return Err(PowError::InvalidCoinbase("zero output value"));
            }
            out.extend_from_slice(&output.value.to_le_bytes());
            out.extend_from_slice(
                &encode_digest_v1(&output.pk)
                    .map_err(|_| PowError::InvalidCoinbase("non-canonical output field word"))?,
            );
            out.extend_from_slice(
                &encode_words4_v1(&output.rho)
                    .map_err(|_| PowError::InvalidCoinbase("non-canonical output field word"))?,
            );
            out.extend_from_slice(
                &encode_words4_v1(&output.rcm)
                    .map_err(|_| PowError::InvalidCoinbase("non-canonical output field word"))?,
            );
        }
        debug_assert_eq!(
            out.len(),
            COINBASE_V1_HEADER_LEN + count * COINBASE_OUTPUT_V1_LEN
        );
        Ok(out)
    }

    /// Decode exactly one canonical, structurally valid coinbase. The output
    /// count is bounded before allocation; trailing or truncated bytes, a
    /// non-canonical field word, count 0/129 and a zero value are rejected.
    pub fn decode(bytes: &[u8]) -> Result<Self, PowError> {
        if bytes.len() < COINBASE_V1_HEADER_LEN {
            return Err(PowError::InvalidCoinbase("canonical length"));
        }
        let version = bytes[0];
        if version != COINBASE_V1_VERSION {
            return Err(PowError::InvalidCoinbase("version"));
        }
        let height = u64::from_le_bytes(bytes[1..9].try_into().unwrap());
        let subsidy = u64::from_le_bytes(bytes[9..17].try_into().unwrap());
        let fees_total = u64::from_le_bytes(bytes[17..25].try_into().unwrap());
        let count = bytes[25] as usize;
        if count < COINBASE_V1_MIN_OUTPUTS || count > COINBASE_V1_MAX_OUTPUTS {
            return Err(PowError::InvalidCoinbase("output count"));
        }
        let expected_len = COINBASE_V1_HEADER_LEN + count * COINBASE_OUTPUT_V1_LEN;
        if bytes.len() != expected_len {
            return Err(PowError::InvalidCoinbase("canonical length"));
        }
        let mut outputs = Vec::with_capacity(count);
        let mut at = COINBASE_V1_HEADER_LEN;
        for _ in 0..count {
            let value = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
            at += 8;
            if value == 0 {
                return Err(PowError::InvalidCoinbase("zero output value"));
            }
            let pk = decode_digest_v1(&bytes[at..at + DIGEST_V1_BYTES])
                .map_err(|_| PowError::InvalidCoinbase("non-canonical output field word"))?;
            at += DIGEST_V1_BYTES;
            let rho = decode_words4_v1(&bytes[at..at + WORDS4_V1_BYTES])
                .map_err(|_| PowError::InvalidCoinbase("non-canonical output field word"))?;
            at += WORDS4_V1_BYTES;
            let rcm = decode_words4_v1(&bytes[at..at + WORDS4_V1_BYTES])
                .map_err(|_| PowError::InvalidCoinbase("non-canonical output field word"))?;
            at += WORDS4_V1_BYTES;
            outputs.push(CoinbaseOutputV1 {
                value,
                pk,
                rho,
                rcm,
            });
        }
        debug_assert_eq!(at, expected_len);
        Ok(Self {
            version,
            height,
            subsidy,
            fees_total,
            outputs,
        })
    }

    /// `H_tag("gram/v1/coinbase-id", encode(self))`. The ID is defined only for
    /// a structurally valid canonical coinbase (see [`Self::encode`]).
    pub fn coinbase_id(&self) -> Result<Hash, PowError> {
        let encoded = self.encode()?;
        Ok(h_tag_bytes(COINBASE_ID_DOMAIN_V1, &[&encoded]))
    }
}

/// Validate a `pool_v1` public coinbase and return its actual minted value.
///
/// The returned sum is the only value that may be credited for this coinbase.
/// It is checked to satisfy `1 <= sum <= subsidy_atoms(height) + block_fees`,
/// so the protocol explicitly permits under-minting (unallocated reward and
/// fees are not created). The caller remains responsible for supply accounting
/// using this returned actual sum. There is no exact-equality requirement.
///
/// Every output is public-only (`pk`, `rho`, `rcm`, `value`); its commitment is
/// derived with frozen `hash_note_v1(g_pool1, value_limbs, pk, rho, rcm)`.
/// All field words must be canonical and all derived commitments must be
/// pairwise distinct (O(n^2) for the bounded 1..=128 outputs).
pub fn validate_coinbase(
    coinbase: &CoinbaseV1,
    g_pool1: &DigestV1,
    header_height: u64,
    block_fees: u64,
) -> Result<u64, PowError> {
    if header_height == 0 {
        return Err(PowError::HeightZero);
    }
    if coinbase.version != COINBASE_V1_VERSION {
        return Err(PowError::InvalidCoinbase("version"));
    }
    if coinbase.height != header_height {
        return Err(PowError::InvalidCoinbase("height"));
    }
    let expected_subsidy = subsidy_atoms(header_height);
    if coinbase.subsidy != expected_subsidy {
        return Err(PowError::InvalidCoinbase("subsidy"));
    }
    if coinbase.fees_total != block_fees {
        return Err(PowError::InvalidCoinbase("fees_total"));
    }
    let reward_cap = expected_subsidy
        .checked_add(block_fees)
        .ok_or(PowError::InvalidCoinbase("reward overflow"))?;
    if reward_cap == 0 {
        return Err(PowError::InvalidCoinbase("non-positive total reward"));
    }
    validate_digest_v1(g_pool1).map_err(|_| PowError::InvalidCoinbase("non-canonical g_pool1"))?;
    let count = coinbase.outputs.len();
    if count < COINBASE_V1_MIN_OUTPUTS || count > COINBASE_V1_MAX_OUTPUTS {
        return Err(PowError::InvalidCoinbase("output count"));
    }
    let mut total = 0u64;
    let mut commitments: Vec<DigestV1> = Vec::with_capacity(count);
    for output in &coinbase.outputs {
        if output.value == 0 {
            return Err(PowError::InvalidCoinbase("zero output value"));
        }
        let commitment = note_commitment_v1(
            g_pool1,
            output.value,
            &output.pk,
            &output.rho,
            &output.rcm,
        )
        .map_err(|_| PowError::InvalidCoinbase("non-canonical output field word"))?;
        if commitments.contains(&commitment) {
            return Err(PowError::InvalidCoinbase("duplicate output commitment"));
        }
        commitments.push(commitment);
        total = total
            .checked_add(output.value)
            .ok_or(PowError::InvalidCoinbase("value overflow"))?;
    }
    if total > reward_cap {
        return Err(PowError::InvalidCoinbase("values exceed reward"));
    }
    Ok(total)
}

/// RFC-6962-style split Merkle tree over already domain-separated tx leaves.
pub fn tx_merkle_root(ids_in_block_order: &[Hash]) -> Hash {
    if ids_in_block_order.is_empty() {
        return h_tag_bytes("gram/v0/tx-empty", &[]);
    }
    fn leaf(id: &Hash) -> Hash {
        h_tag_bytes("gram/v0/tx-leaf", &[id])
    }
    fn root(leaves: &[Hash]) -> Hash {
        if leaves.len() == 1 {
            return leaves[0];
        }
        let split = leaves.len().next_power_of_two() >> 1;
        let left = root(&leaves[..split]);
        let right = root(&leaves[split..]);
        h_tag_bytes("gram/v0/tx-node", &[&left, &right])
    }
    let leaves: Vec<Hash> = ids_in_block_order.iter().map(leaf).collect();
    root(&leaves)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g() -> Hash {
        h_tag_bytes("gram/test/pow", &[b"phase-a1"])
    }

    #[test]
    fn rfc9106_argon2d_v13_official_kat() {
        let password = [0x01u8; 32];
        let salt = [0x02u8; 16];
        let secret = [0x03u8; 8];
        let ad = [0x04u8; 12];
        let tag = argon2d_raw(&password, &salt, &secret, &ad, 32, 3, 4, 32).unwrap();
        let expected =
            hex::decode("512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb").unwrap();
        assert_eq!(tag, expected);
    }

    #[test]
    fn header_is_exactly_316_bytes_and_roundtrips() {
        let h = Header::new(g(), 7, [1u8; 64], 1_800_000_000, MAX_TARGET, [2u8; 64], [3u8; 64]);
        let encoded = h.encode();
        assert_eq!(encoded.len(), HEADER_LEN);
        assert_eq!(Header::decode(&encoded).unwrap(), h);
        assert_eq!(
            Header::decode(&encoded[..HEADER_LEN - 1]).unwrap_err(),
            PowError::WrongHeaderLength(HEADER_LEN - 1)
        );
    }

    #[test]
    fn normative_argon2d_profile_is_deterministic_and_g_domain_bound() {
        let h = Header::new(g(), 1, [0u8; 64], 1_800_000_000, MAX_TARGET, [2u8; 64], [3u8; 64]);
        let a = h.pow_tag().unwrap();
        let b = h.pow_tag().unwrap();
        assert_eq!(a, b);
        let mut other_g = h.clone();
        other_g.g[0] ^= 1;
        // The salt and AD both derive from g, so the same header bytes under a
        // different chain ID must not share a proof-of-work tag.
        assert_ne!(a, other_g.pow_tag().unwrap());
        let mut wrong_g = g();
        wrong_g[0] ^= 1;
        assert_eq!(argon2d_profile(&h.encode(), &wrong_g), Err(PowError::ChainIdMismatch));
        let mut raw_wrong_version = h.encode();
        raw_wrong_version[0] = 2;
        assert_eq!(argon2d_profile(&raw_wrong_version, &g()), Err(PowError::WrongVersion(2)));
        let mut wrong_version = h.clone();
        wrong_version.version = 2;
        assert_eq!(wrong_version.pow_tag(), Err(PowError::WrongVersion(2)));
        assert_eq!(wrong_version.meets_pow(), Err(PowError::WrongVersion(2)));
    }

    #[test]
    fn chain_id_has_no_validator_inputs_and_pool_context_is_distinct() {
        let seed = mainnet_genesis_seed();
        let a = derive_chain_id(GENESIS_NETWORK_NAME, GENESIS_TIME_PLACEHOLDER, &seed).unwrap();
        let b = derive_chain_id(GENESIS_NETWORK_NAME, GENESIS_TIME_PLACEHOLDER + 1, &seed).unwrap();
        assert_ne!(a, b);
        assert_ne!(pool_context(&a, 0), pool_context(&a, 1));
        assert_ne!(pool_context(&a, 0), a);
        let too_long = "x".repeat(u16::MAX as usize + 1);
        assert_eq!(
            derive_chain_id(&too_long, GENESIS_TIME_PLACEHOLDER, &seed),
            Err(PowError::NetworkNameTooLong(too_long.len()))
        );
    }

    #[test]
    fn asert_rev1_vectors_and_block1_anchor() {
        let max = big(&MAX_TARGET);
        let t1 = 1_800_000_000u64;
        for (d, want) in [
            (0i128, "000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            (-43_200, "0001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            (-86_400, "00003fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            (-172_800, "000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            (-259_200, "00000003ffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            (-345_600, "000000000fffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            (43_200, "000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        ] {
            let h = 1_000u64;
            let parent = (t1 as i128 + (h as i128 - 2) * 120 + d) as u64;
            assert_eq!(
                format!("{:064x}", big(&asert_target(h, parent, t1).unwrap())),
                want,
                "D={d}"
            );
        }
        assert_eq!(asert_target(1, 42, t1).unwrap(), MAX_TARGET);
        // A launch one day late does not create free max-target blocks:
        // only the parent timestamp relative to the actual Block 1 matters.
        assert_eq!(asert_target(100, t1 + 99 * 120, t1).unwrap(), MAX_TARGET);
        assert!(big(&asert_target(98, t1 + 97 * 120 - 86_400, t1).unwrap()) < max);
    }

    #[test]
    fn mtp_is_not_a_future_cap_and_local_time_is_wall_clock_only() {
        let prev: Vec<u64> = (0..11).map(|i| 1_000 + i * 120).collect();
        let mtp = median_time_past(&prev).unwrap();
        assert_eq!(mtp, 1_600);
        // Even lengths use sorted[len/2], matching Bitcoin Core upper median.
        assert_eq!(median_time_past(&[10, 40, 20, 30]), Some(30));
        assert_eq!(median_time_past(&[10, 20, 30, 40, 50, 60]), Some(40));
        assert!(validate_mtp(1_601, &prev));
        assert!(!validate_mtp(1_600, &prev));
        // An on-time block is far above MTP+600 and still deterministic-valid.
        assert!(validate_mtp(mtp + 720, &prev));
        assert!(validate_local_future(mtp + 720, mtp + 720, true));
        assert!(validate_local_future(1_600 + 600, 1_600, true));
        assert!(!validate_local_future(1_600 + 601, 1_600, true));
        assert!(validate_local_future(1_600 + 7_200, 1_600, false));
        assert!(!validate_local_future(1_600 + 7_201, 1_600, false));
    }

    #[test]
    fn work_is_floor_and_accumulator_saturates() {
        assert_eq!(block_work(&MAX_TARGET).unwrap()[..2], [0x00, 0x10]);
        let one = [1u8; 32];
        let total = add_work(&u256_max_bytes(), &one);
        assert_eq!(total, [0xffu8; 32]);
        assert!(better_work(&[2u8; 32], &[9; 64], &[1u8; 32], &[0; 64]));
        assert!(better_work(&[1u8; 32], &[1; 64], &[1u8; 32], &[2; 64]));
    }

    #[test]
    fn emission_and_tail_are_exact() {
        assert_eq!(subsidy_atoms(0), 0);
        assert_eq!(subsidy_atoms(1), 5_000_000_000);
        assert_eq!(subsidy_atoms(HALVING_INTERVAL), 5_000_000_000);
        assert_eq!(subsidy_atoms(HALVING_INTERVAL + 1), 2_500_000_000);
        assert_eq!(subsidy_atoms(6 * HALVING_INTERVAL), 156_250_000);
        assert_eq!(subsidy_atoms(6 * HALVING_INTERVAL + 1), TAIL_SUBSIDY_ATOMS);
        assert_eq!(subsidy_atoms(u64::MAX), TAIL_SUBSIDY_ATOMS);
        assert_eq!(cumulative_pretail_atoms(), 103_477_500u128 * ATOMS_PER_GRAM as u128);
    }

    fn pool1_digest() -> DigestV1 {
        hash_pool_v1(&[0x5a; 64])
    }

    fn digest_seed(seed: u32) -> DigestV1 {
        core::array::from_fn(|i| {
            (seed
                .wrapping_mul(131)
                .wrapping_add(i as u32 * 29 + 7))
                % KOALA_BEAR_MODULUS
        })
    }

    fn word4_seed(seed: u32) -> [u32; 4] {
        core::array::from_fn(|i| {
            (seed
                .wrapping_mul(97)
                .wrapping_add(i as u32 * 13 + 1))
                % KOALA_BEAR_MODULUS
        })
    }

    fn coinbase_output(value: u64, seed: u32) -> CoinbaseOutputV1 {
        CoinbaseOutputV1 {
            value,
            pk: digest_seed(seed + 1_000),
            rho: word4_seed(seed + 2_000),
            rcm: word4_seed(seed + 3_000),
        }
    }

    fn coinbase_with_count(count: usize, total: u64) -> CoinbaseV1 {
        assert!((1..=128).contains(&count));
        let base = total / count as u64;
        let mut remaining = total;
        let mut outputs = Vec::with_capacity(count);
        for index in 0..count {
            let value = if index + 1 == count { remaining } else { base };
            remaining -= value;
            outputs.push(coinbase_output(value, index as u32 + 1));
        }
        assert_eq!(remaining, 0);
        CoinbaseV1 {
            version: 1,
            height: 1,
            subsidy: subsidy_atoms(1),
            fees_total: 0,
            outputs,
        }
    }

    fn output_offsets(count: usize) -> Vec<usize> {
        (0..count)
            .map(|index| COINBASE_V1_HEADER_LEN + index * COINBASE_OUTPUT_V1_LEN)
            .collect()
    }

    #[test]
    fn v1_2_regression_constants_are_pinned() {
        assert_eq!(MAX_REGULAR_TXS, 16);
        assert_eq!(MAX_BLOCK_BYTES, 8 * 1024 * 1024);
        assert_eq!(CT_V1_LEN, 1852);
        assert_eq!(CT_V1_KEM_RANGE, 2..1570);
        assert_eq!(CT_V1_AEAD_RANGE, 1570..1852);
        assert_eq!(CT_V1_KEM_LEN, 1568);
        assert_eq!(CT_V1_AEAD_LEN, 282);
        assert_eq!(NOTE_PLAINTEXT_V1_LEN, 266);
        assert_eq!(NOTE_AEAD_TAG_LEN, 16);
        assert_eq!(NOTE_AEAD_AAD_V1_LEN, 1635);
        assert_eq!(COINBASE_OUTPUT_V1_LEN, 88);
        assert_eq!(COINBASE_V1_HEADER_LEN, 26);
        assert_eq!(COINBASE_V1_MIN_LEN, 114);
        assert_eq!(COINBASE_V1_MAX_LEN, 11_290);
        assert_eq!(EXIT_OPENING_V1_LEN, 88);
        assert_eq!(EXIT_OPENINGS_V1_LEN, 176);
        assert_eq!(EXIT_CT_MAGIC_V1, *b"GRAMEXIT/V1\x00\x00\x00\x00\x00");
        assert_eq!(EXIT_CT_MAGIC, EXIT_CT_MAGIC_V1);
        assert_eq!(H_EXIT_V1, 0x1008);
    }

    #[test]
    fn pool_v1_digest_and_word_codecs_are_canonical_little_endian() {
        let digest: DigestV1 = core::array::from_fn(|i| {
            (i as u32 * 0x0102_0304 + 17) % KOALA_BEAR_MODULUS
        });
        let encoded = encode_digest_v1(&digest).unwrap();
        for (index, word) in digest.iter().enumerate() {
            assert_eq!(&encoded[4 * index..4 * index + 4], &word.to_le_bytes());
        }
        assert_eq!(decode_digest_v1(&encoded).unwrap(), digest);
        assert_eq!(
            decode_digest_v1(&encoded[..DIGEST_V1_BYTES - 1]),
            Err(PowError::WrongDigestV1Length(DIGEST_V1_BYTES - 1))
        );
        let mut too_long = encoded.to_vec();
        too_long.push(0);
        assert_eq!(
            decode_digest_v1(&too_long),
            Err(PowError::WrongDigestV1Length(DIGEST_V1_BYTES + 1))
        );
        for bad in [KOALA_BEAR_MODULUS, u32::MAX] {
            let mut invalid = digest;
            invalid[5] = bad;
            assert_eq!(
                encode_digest_v1(&invalid),
                Err(PowError::NonCanonicalWordV1(bad))
            );
            let mut invalid_bytes = encoded;
            invalid_bytes[20..24].copy_from_slice(&bad.to_le_bytes());
            assert_eq!(
                decode_digest_v1(&invalid_bytes),
                Err(PowError::NonCanonicalWordV1(bad))
            );
        }
        assert_eq!(encode_digest_v1(&[0u32; 12]).unwrap(), [0u8; 48]);

        let words = [1u32, 0x0102_0304, KOALA_BEAR_MODULUS - 1, 0x7f00_0000];
        let encoded_words = encode_words4_v1(&words).unwrap();
        for (index, word) in words.iter().enumerate() {
            assert_eq!(
                &encoded_words[4 * index..4 * index + 4],
                &word.to_le_bytes()
            );
        }
        assert_eq!(decode_words4_v1(&encoded_words).unwrap(), words);
        assert_eq!(
            decode_words4_v1(&encoded_words[..15]),
            Err(PowError::WrongWords4V1Length(15))
        );
        let mut bad_words = words;
        bad_words[2] = KOALA_BEAR_MODULUS;
        assert_eq!(
            encode_words4_v1(&bad_words),
            Err(PowError::NonCanonicalWordV1(KOALA_BEAR_MODULUS))
        );
        let mut bad_word_bytes = encoded_words;
        bad_word_bytes[8..12].copy_from_slice(&KOALA_BEAR_MODULUS.to_le_bytes());
        assert_eq!(
            decode_words4_v1(&bad_word_bytes),
            Err(PowError::NonCanonicalWordV1(KOALA_BEAR_MODULUS))
        );
        assert!(!is_canonical_word_v1(KOALA_BEAR_MODULUS));
        assert!(is_canonical_word_v1(KOALA_BEAR_MODULUS - 1));
    }

    #[test]
    fn pool_v1_native_hash_wrappers_match_frozen_hash_note_v1() {
        let chain = [0x5a; 64];
        let native_pool = gram_circuit_v1::native::hash_pool_v1(&chain);
        let g = hash_pool_v1(&chain);
        assert_eq!(
            g,
            core::array::from_fn(|i| native_pool[i].as_canonical_u32())
        );
        assert_ne!(g, hash_pool_v1(&[0x5b; 64]));

        let pk = digest_seed(7);
        let rho = word4_seed(8);
        let rcm = word4_seed(9);
        let value = 0x1122_3344_5566_7788u64;
        let got = note_commitment_v1(&g, value, &pk, &rho, &rcm).unwrap();
        let expected = hash_note_v1(
            &digest_v1_to_field(&g),
            &value_limbs_v1(value),
            &digest_v1_to_field(&pk),
            &words4_v1_to_field(&rho),
            &words4_v1_to_field(&rcm),
        );
        assert_eq!(got, field_digest_to_v1(&expected));
        assert_ne!(
            got,
            note_commitment_v1(&g, value + 1, &pk, &rho, &rcm).unwrap()
        );
        assert_ne!(
            got,
            note_commitment_v1(&g, value, &digest_seed(77), &rho, &rcm).unwrap()
        );
        assert_ne!(
            got,
            note_commitment_v1(&g, value, &pk, &word4_seed(88), &rcm).unwrap()
        );
        assert_ne!(
            got,
            note_commitment_v1(&g, value, &pk, &rho, &word4_seed(99)).unwrap()
        );
        assert_ne!(
            got,
            note_commitment_v1(&digest_seed(111), value, &pk, &rho, &rcm).unwrap()
        );

        let mut bad_g = g;
        bad_g[3] = KOALA_BEAR_MODULUS;
        assert_eq!(
            note_commitment_v1(&bad_g, value, &pk, &rho, &rcm),
            Err(PowError::NonCanonicalWordV1(KOALA_BEAR_MODULUS))
        );
        let mut bad_words = rho;
        bad_words[0] = KOALA_BEAR_MODULUS;
        assert_eq!(
            note_commitment_v1(&g, value, &pk, &bad_words, &rcm),
            Err(PowError::NonCanonicalWordV1(KOALA_BEAR_MODULUS))
        );

        let ct0 = normal_ct_v1(3, &[1u8; CT_V1_KEM_LEN], &[2u8; CT_V1_AEAD_LEN]);
        let ct1 = normal_ct_v1(4, &[5u8; CT_V1_KEM_LEN], &[6u8; CT_V1_AEAD_LEN]);
        let native_ct = gram_circuit_v1::native::ct_binding_digest_v1(
            &digest_v1_to_field(&g),
            &ct0,
            &ct1,
        );
        let ct_digest = ct_binding_digest_v1(&g, &ct0, &ct1).unwrap();
        assert_eq!(ct_digest, field_digest_to_v1(&native_ct));
        assert_ne!(ct_digest, ct_binding_digest_v1(&g, &ct1, &ct0).unwrap());
        assert_ne!(
            ct_digest,
            ct_binding_digest_v1(&digest_seed(111), &ct0, &ct1).unwrap()
        );
        assert_eq!(
            ct_binding_digest_v1(&bad_g, &ct0, &ct1),
            Err(PowError::NonCanonicalWordV1(KOALA_BEAR_MODULUS))
        );
    }

    #[test]
    fn coinbase_v1_accepts_counts_1_2_64_128_and_roundtrips_canonical_codec() {
        let g = pool1_digest();
        for count in [1usize, 2, 64, 128] {
            let cb = coinbase_with_count(count, subsidy_atoms(1));
            let actual = validate_coinbase(&cb, &g, 1, 0).unwrap();
            assert_eq!(actual, subsidy_atoms(1), "count {count}");
            let encoded = cb.encode().unwrap();
            assert_eq!(
                encoded.len(),
                COINBASE_V1_HEADER_LEN + count * COINBASE_OUTPUT_V1_LEN
            );
            assert_eq!(encoded[25], count as u8);
            assert_eq!(CoinbaseV1::decode(&encoded).unwrap(), cb);
            let id = cb.coinbase_id().unwrap();
            assert_eq!(
                id,
                h_tag_bytes(COINBASE_ID_DOMAIN_V1, &[&encoded]),
                "coinbase id domain/encoding"
            );
            assert_eq!(id, cb.coinbase_id().unwrap());
            assert_ne!(id, h_tag_bytes("gram/v0/coinbase-id", &[&encoded]));
            assert!(encoded[..25].iter().any(|byte| *byte != 0));
        }
    }

    #[test]
    fn coinbase_v1_rejects_bad_counts_values_duplicates_overflow_and_overmint() {
        let g = pool1_digest();
        let one = coinbase_with_count(1, subsidy_atoms(1));

        let zero_count = CoinbaseV1 {
            outputs: Vec::new(),
            ..one.clone()
        };
        assert!(matches!(
            zero_count.encode(),
            Err(PowError::InvalidCoinbase("output count"))
        ));
        assert!(matches!(
            validate_coinbase(&zero_count, &g, 1, 0),
            Err(PowError::InvalidCoinbase("output count"))
        ));
        let mut zero_count_bytes = one.encode().unwrap();
        zero_count_bytes[25] = 0;
        assert!(matches!(
            CoinbaseV1::decode(&zero_count_bytes),
            Err(PowError::InvalidCoinbase("output count"))
        ));

        let many = coinbase_with_count(128, subsidy_atoms(1));
        let mut too_many = many.clone();
        too_many.outputs.push(too_many.outputs[0].clone());
        assert!(matches!(
            validate_coinbase(&too_many, &g, 1, 0),
            Err(PowError::InvalidCoinbase("output count"))
        ));
        assert!(matches!(
            too_many.encode(),
            Err(PowError::InvalidCoinbase("output count"))
        ));
        let mut too_many_bytes = many.encode().unwrap();
        too_many_bytes[25] = 129;
        assert!(matches!(
            CoinbaseV1::decode(&too_many_bytes),
            Err(PowError::InvalidCoinbase("output count"))
        ));

        let mut zero_value = one.clone();
        zero_value.outputs[0].value = 0;
        assert!(matches!(
            zero_value.encode(),
            Err(PowError::InvalidCoinbase("zero output value"))
        ));
        assert!(matches!(
            validate_coinbase(&zero_value, &g, 1, 0),
            Err(PowError::InvalidCoinbase("zero output value"))
        ));
        let mut zero_value_bytes = one.encode().unwrap();
        zero_value_bytes[26..34].fill(0);
        assert!(matches!(
            CoinbaseV1::decode(&zero_value_bytes),
            Err(PowError::InvalidCoinbase("zero output value"))
        ));

        let mut duplicate = coinbase_with_count(2, subsidy_atoms(1));
        duplicate.outputs[1] = duplicate.outputs[0].clone();
        assert!(matches!(
            validate_coinbase(&duplicate, &g, 1, 0),
            Err(PowError::InvalidCoinbase("duplicate output commitment"))
        ));

        let mut overflow = coinbase_with_count(2, subsidy_atoms(1));
        overflow.outputs[0].value = u64::MAX;
        overflow.outputs[1].value = 1;
        assert!(matches!(
            validate_coinbase(&overflow, &g, 1, 0),
            Err(PowError::InvalidCoinbase("value overflow"))
        ));

        let mut over = coinbase_with_count(1, subsidy_atoms(1) + 1);
        over.outputs[0].value = subsidy_atoms(1) + 1;
        assert!(matches!(
            validate_coinbase(&over, &g, 1, 0),
            Err(PowError::InvalidCoinbase("values exceed reward"))
        ));
    }

    #[test]
    fn coinbase_v1_allows_under_mint_and_checks_header_and_reward_bounds() {
        let g = pool1_digest();
        let mut under = coinbase_with_count(1, subsidy_atoms(1));
        under.outputs[0].value = 1;
        assert_eq!(validate_coinbase(&under, &g, 1, 0).unwrap(), 1);
        let mut two_under = coinbase_with_count(2, subsidy_atoms(1));
        two_under.outputs[0].value = 1;
        two_under.outputs[1].value = 2;
        assert_eq!(validate_coinbase(&two_under, &g, 1, 0).unwrap(), 3);

        let mut fees = coinbase_with_count(1, subsidy_atoms(1) + 17);
        fees.fees_total = 17;
        fees.outputs[0].value = subsidy_atoms(1) + 17;
        assert_eq!(
            validate_coinbase(&fees, &g, 1, 17).unwrap(),
            subsidy_atoms(1) + 17
        );
        fees.outputs[0].value = subsidy_atoms(1) + 18;
        assert!(matches!(
            validate_coinbase(&fees, &g, 1, 17),
            Err(PowError::InvalidCoinbase("values exceed reward"))
        ));

        assert_eq!(validate_coinbase(&under, &g, 0, 0), Err(PowError::HeightZero));
        let mut bad = under.clone();
        bad.version = 2;
        assert!(matches!(
            validate_coinbase(&bad, &g, 1, 0),
            Err(PowError::InvalidCoinbase("version"))
        ));
        bad = under.clone();
        bad.height = 2;
        assert!(matches!(
            validate_coinbase(&bad, &g, 1, 0),
            Err(PowError::InvalidCoinbase("height"))
        ));
        bad = under.clone();
        bad.subsidy += 1;
        assert!(matches!(
            validate_coinbase(&bad, &g, 1, 0),
            Err(PowError::InvalidCoinbase("subsidy"))
        ));
        bad = under.clone();
        bad.fees_total = 1;
        assert!(matches!(
            validate_coinbase(&bad, &g, 1, 0),
            Err(PowError::InvalidCoinbase("fees_total"))
        ));
    }

    #[test]
    fn coinbase_v1_rejects_noncanonical_words_and_noncanonical_encodings() {
        let g = pool1_digest();
        let cb = coinbase_with_count(2, subsidy_atoms(1));
        let encoded = cb.encode().unwrap();
        let offsets = output_offsets(2);

        for word_offset in [offsets[0] + 8, offsets[0] + 56, offsets[0] + 72] {
            let mut bad = encoded.clone();
            bad[word_offset..word_offset + 4].copy_from_slice(&KOALA_BEAR_MODULUS.to_le_bytes());
            assert!(matches!(
                CoinbaseV1::decode(&bad),
                Err(PowError::InvalidCoinbase("non-canonical output field word"))
            ));
        }
        let mut bad_version = encoded.clone();
        bad_version[0] = 2;
        assert!(matches!(
            CoinbaseV1::decode(&bad_version),
            Err(PowError::InvalidCoinbase("version"))
        ));
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(matches!(
            CoinbaseV1::decode(&trailing),
            Err(PowError::InvalidCoinbase("canonical length"))
        ));
        assert!(matches!(
            CoinbaseV1::decode(&encoded[..encoded.len() - 1]),
            Err(PowError::InvalidCoinbase("canonical length"))
        ));
        assert!(matches!(
            CoinbaseV1::decode(&encoded[..COINBASE_V1_HEADER_LEN - 1]),
            Err(PowError::InvalidCoinbase("canonical length"))
        ));
        let mut count_mismatch = encoded.clone();
        count_mismatch[25] = 1;
        assert!(matches!(
            CoinbaseV1::decode(&count_mismatch),
            Err(PowError::InvalidCoinbase("canonical length"))
        ));

        let mut bad_g = g;
        bad_g[4] = KOALA_BEAR_MODULUS;
        assert!(matches!(
            validate_coinbase(&cb, &bad_g, 1, 0),
            Err(PowError::InvalidCoinbase("non-canonical g_pool1"))
        ));
        let mut bad_output = cb.clone();
        bad_output.outputs[1].pk[6] = KOALA_BEAR_MODULUS;
        assert!(matches!(
            validate_coinbase(&bad_output, &g, 1, 0),
            Err(PowError::InvalidCoinbase("non-canonical output field word"))
        ));
        assert!(matches!(
            bad_output.encode(),
            Err(PowError::InvalidCoinbase("non-canonical output field word"))
        ));
        bad_output = cb.clone();
        bad_output.outputs[0].rho[2] = KOALA_BEAR_MODULUS;
        assert!(matches!(
            validate_coinbase(&bad_output, &g, 1, 0),
            Err(PowError::InvalidCoinbase("non-canonical output field word"))
        ));
        bad_output = cb.clone();
        bad_output.outputs[1].rcm[0] = u32::MAX;
        assert!(matches!(
            validate_coinbase(&bad_output, &g, 1, 0),
            Err(PowError::InvalidCoinbase("non-canonical output field word"))
        ));
    }

    #[test]
    fn ciphertext_v1_view_tag_aead_helpers_and_classification_are_exact() {
        let g = pool1_digest();
        let g_bytes = encode_digest_v1(&g).unwrap();
        let ss = [0x24u8; 32];
        let tag = view_tag_v1(&ss, &g_bytes);
        let expected_tag = <Sha512 as sha2::Digest>::digest(
            [&b"gram/v1/view-tag"[..], &ss[..], &g_bytes[..]].concat(),
        )[0];
        assert_eq!(tag, expected_tag);
        assert_ne!(tag, view_tag_v1(&[0x25u8; 32], &g_bytes));
        assert_ne!(tag, view_tag_v1(&ss, &encode_digest_v1(&digest_seed(5)).unwrap()));
        assert!(verify_view_tag_v1(tag, &ss, &g_bytes));
        assert!(!verify_view_tag_v1(tag ^ 1, &ss, &g_bytes));

        let kem: [u8; CT_V1_KEM_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(7));
        let aead: [u8; CT_V1_AEAD_LEN] = core::array::from_fn(|i| (i as u8).wrapping_mul(41).wrapping_add(3));
        let ct = normal_ct_v1(tag, &kem, &aead);
        assert_eq!(ct.len(), CT_V1_LEN);
        assert_eq!(ct[0], CT_V1_VERSION);
        assert_eq!(ct[CT_V1_VIEW_TAG_OFFSET], tag);
        assert_eq!(&ct[CT_V1_KEM_RANGE], &kem);
        assert_eq!(&ct[CT_V1_AEAD_RANGE], &aead);
        assert_eq!(normal_view_tag_v1(&ct).unwrap(), tag);
        assert_eq!(validate_normal_ciphertext_v1(&ct), Ok(()));

        let aad = note_aead_aad_v1(&g_bytes, &ct);
        assert_eq!(aad.len(), NOTE_AEAD_AAD_V1_LEN);
        assert_eq!(&aad[..17], b"gram/v1/note-aead");
        assert_eq!(&aad[17..65], &g_bytes);
        assert_eq!(&aad[65..], &ct[..1570]);
        let mut reordered = Vec::new();
        reordered.extend_from_slice(&ct[..1570]);
        reordered.extend_from_slice(&g_bytes);
        reordered.extend_from_slice(b"gram/v1/note-aead");
        assert_ne!(aad.as_slice(), reordered.as_slice());

        let rho = word4_seed(111);
        let rcm = word4_seed(222);
        let value = 0x0102_0304_0506_0708u64;
        let plaintext = note_plaintext_v1(value, &rho, &rcm).unwrap();
        assert_eq!(plaintext.len(), NOTE_PLAINTEXT_V1_LEN);
        assert_eq!(&plaintext[NOTE_VALUE_RANGE_V1], &value.to_le_bytes());
        let rho_bytes = encode_words4_v1(&rho).unwrap();
        let rcm_bytes = encode_words4_v1(&rcm).unwrap();
        assert_eq!(&plaintext[NOTE_RHO_RANGE_V1], &rho_bytes);
        assert_eq!(&plaintext[NOTE_RCM_RANGE_V1], &rcm_bytes);
        assert!(plaintext[40..].iter().all(|byte| *byte == 0));
        let zero_value = note_plaintext_v1(0, &rho, &rcm).unwrap();
        assert!(zero_value[..8].iter().all(|byte| *byte == 0));
        let mut bad_rho = rho;
        bad_rho[1] = KOALA_BEAR_MODULUS;
        assert_eq!(
            note_plaintext_v1(value, &bad_rho, &rcm),
            Err(PowError::NonCanonicalWordV1(KOALA_BEAR_MODULUS))
        );

        let ct1 = normal_ct_v1(tag ^ 1, &kem, &aead);
        assert_eq!(classify_tx_kind_v1(&ct, &ct1), TxKindV1::Normal);
        let mut bad_first = ct;
        bad_first[0] = 0;
        assert_eq!(classify_tx_kind_v1(&bad_first, &ct1), TxKindV1::Invalid);
        let mut bad_second = ct1;
        bad_second[0] = 2;
        assert_eq!(classify_tx_kind_v1(&ct, &bad_second), TxKindV1::Invalid);
        assert_eq!(
            validate_normal_ciphertext_v1(&bad_first),
            Err(PowError::InvalidExitCiphertext(
                "normal ciphertext version is not 1"
            ))
        );

        let zero = [0u8; CT_V1_LEN];
        let mut exit = zero;
        exit[..16].copy_from_slice(&EXIT_CT_MAGIC_V1);
        exit[16..64].copy_from_slice(&[0xab; 48]);
        assert_eq!(classify_tx_kind_v1(&exit, &zero), TxKindV1::TurnstileExit);
        assert_eq!(classify_tx_kind_v1(&exit, &ct1), TxKindV1::Invalid);
        assert_eq!(classify_tx_kind_v1(&zero, &zero), TxKindV1::Invalid);
        let mut nonzero_ct1 = zero;
        nonzero_ct1[CT_V1_LEN - 1] = 1;
        assert_eq!(classify_tx_kind_v1(&exit, &nonzero_ct1), TxKindV1::Invalid);
        for position in [64, 65, 1_000, CT_V1_LEN - 1] {
            let mut bad = exit;
            bad[position] = 1;
            assert_eq!(
                classify_tx_kind_v1(&bad, &zero),
                TxKindV1::Invalid,
                "mutating ct0[{position}]"
            );
        }
        for position in [0, 15, 64, 1_000, CT_V1_LEN - 1] {
            let mut bad = exit;
            bad[position] ^= 1;
            assert_eq!(
                classify_tx_kind_v1(&bad, &zero),
                TxKindV1::Invalid,
                "flipping magic/tail byte {position}"
            );
        }
        let mut different_digest = exit;
        different_digest[16] ^= 1;
        assert_eq!(
            classify_tx_kind_v1(&different_digest, &zero),
            TxKindV1::TurnstileExit
        );
        let mut old_exit = exit;
        old_exit[..16].copy_from_slice(b"GRAM/V0/EXIT\x00\x00\x00\x00");
        assert_eq!(classify_tx_kind_v1(&old_exit, &zero), TxKindV1::Invalid);
    }

    fn exit_openings_for_tests() -> [ExitOpeningV1; 2] {
        [
            ExitOpeningV1 {
                value: 7,
                pk: digest_seed(11),
                rho: word4_seed(12),
                rcm: word4_seed(13),
            },
            ExitOpeningV1 {
                value: 9,
                pk: digest_seed(21),
                rho: word4_seed(22),
                rcm: word4_seed(23),
            },
        ]
    }

    #[test]
    fn exit_openings_v1_digest_codec_and_turnstile_validation() {
        let g = pool1_digest();
        let openings = exit_openings_for_tests();
        let commitments: [DigestV1; 2] = core::array::from_fn(|index| {
            note_commitment_v1(
                &g,
                openings[index].value,
                &openings[index].pk,
                &openings[index].rho,
                &openings[index].rcm,
            )
            .unwrap()
        });
        assert_ne!(commitments[0], commitments[1]);

        let digest = exit_openings_digest_v1(&g, &openings).unwrap();
        let mut elements = Vec::new();
        elements.extend_from_slice(&digest_v1_to_field(&g));
        for opening in &openings {
            elements.extend_from_slice(&value_limbs_v1(opening.value));
            elements.extend_from_slice(&digest_v1_to_field(&opening.pk));
            elements.extend_from_slice(&words4_v1_to_field(&opening.rho));
            elements.extend_from_slice(&words4_v1_to_field(&opening.rcm));
        }
        assert_eq!(elements.len(), 60);
        assert_eq!(
            digest,
            field_digest_to_v1(&sponge_v1(H_EXIT_V1, &elements))
        );
        assert_ne!(
            digest,
            exit_openings_digest_v1(&digest_seed(999), &openings).unwrap()
        );

        let ct0 = turnstile_exit_ciphertext_v1(&g, &openings).unwrap();
        let zero = [0u8; CT_V1_LEN];
        assert_eq!(&ct0[..16], &EXIT_CT_MAGIC_V1);
        assert_eq!(&ct0[16..64], &encode_digest_v1(&digest).unwrap());
        assert!(ct0[64..].iter().all(|byte| *byte == 0));
        assert_eq!(classify_tx_kind_v1(&ct0, &zero), TxKindV1::TurnstileExit);
        assert_eq!(
            validate_turnstile_exit_v1(&g, &commitments, &openings, &ct0, &zero).unwrap(),
            16
        );

        let mut changed_commitments = commitments;
        changed_commitments[1][0] ^= 1;
        assert!(matches!(
            validate_turnstile_exit_v1(&g, &changed_commitments, &openings, &ct0, &zero),
            Err(PowError::InvalidExitCiphertext(_))
        ));
        let mut duplicate_commitments = commitments;
        duplicate_commitments[1] = duplicate_commitments[0];
        assert!(matches!(
            validate_turnstile_exit_v1(&g, &duplicate_commitments, &openings, &ct0, &zero),
            Err(PowError::InvalidExitCiphertext("duplicate exit commitments"))
        ));
        let mut bad_ct1 = zero;
        bad_ct1[CT_V1_LEN - 1] = 1;
        assert!(matches!(
            validate_turnstile_exit_v1(&g, &commitments, &openings, &ct0, &bad_ct1),
            Err(PowError::InvalidExitCiphertext(_))
        ));
        let mut bad_ct0 = ct0;
        bad_ct0[CT_V1_LEN - 1] = 1;
        assert!(matches!(
            validate_turnstile_exit_v1(&g, &commitments, &openings, &bad_ct0, &zero),
            Err(PowError::InvalidExitCiphertext(_))
        ));
        let old_magic = b"GRAM/V0/EXIT\x00\x00\x00\x00";
        let mut old_ct0 = ct0;
        old_ct0[..16].copy_from_slice(old_magic);
        assert!(matches!(
            validate_turnstile_exit_v1(&g, &commitments, &openings, &old_ct0, &zero),
            Err(PowError::InvalidExitCiphertext(_))
        ));

        let mut changed_opening = openings.clone();
        changed_opening[0].value += 1;
        let changed_ct0 = turnstile_exit_ciphertext_v1(&g, &changed_opening).unwrap();
        assert_ne!(changed_ct0, ct0);
        assert!(matches!(
            validate_turnstile_exit_v1(&g, &commitments, &changed_opening, &changed_ct0, &zero),
            Err(PowError::InvalidExitCiphertext(_))
        ));
        assert!(matches!(
            validate_turnstile_exit_v1(&g, &commitments, &changed_opening, &ct0, &zero),
            Err(PowError::InvalidExitCiphertext(_))
        ));

        let mut zero_openings = openings.clone();
        zero_openings[0].value = 0;
        zero_openings[1].value = 0;
        let zero_commitments: [DigestV1; 2] = core::array::from_fn(|index| {
            note_commitment_v1(
                &g,
                zero_openings[index].value,
                &zero_openings[index].pk,
                &zero_openings[index].rho,
                &zero_openings[index].rcm,
            )
            .unwrap()
        });
        let zero_ct0 = turnstile_exit_ciphertext_v1(&g, &zero_openings).unwrap();
        assert!(matches!(
            validate_turnstile_exit_v1(&g, &zero_commitments, &zero_openings, &zero_ct0, &zero),
            Err(PowError::InvalidExitCiphertext(_))
        ));

        let mut duplicate_openings = openings.clone();
        duplicate_openings[1] = duplicate_openings[0].clone();
        let duplicate_ct0 = turnstile_exit_ciphertext_v1(&g, &duplicate_openings).unwrap();
        let duplicate_commitments: [DigestV1; 2] = core::array::from_fn(|index| {
            note_commitment_v1(
                &g,
                duplicate_openings[index].value,
                &duplicate_openings[index].pk,
                &duplicate_openings[index].rho,
                &duplicate_openings[index].rcm,
            )
            .unwrap()
        });
        assert!(matches!(
            validate_turnstile_exit_v1(
                &g,
                &duplicate_commitments,
                &duplicate_openings,
                &duplicate_ct0,
                &zero
            ),
            Err(PowError::InvalidExitCiphertext("duplicate exit commitments"))
        ));

        let encoded = encode_exit_openings_v1(&openings).unwrap();
        assert_eq!(encoded.len(), EXIT_OPENINGS_V1_LEN);
        assert_eq!(encoded.len(), 176);
        assert_eq!(decode_exit_openings_v1(&encoded).unwrap(), openings);
        assert_eq!(
            ExitOpeningV1::decode(&encoded[..EXIT_OPENING_V1_LEN]).unwrap(),
            openings[0]
        );
        assert_eq!(
            decode_exit_openings_v1(&encoded[..encoded.len() - 1]),
            Err(PowError::InvalidExitOpeningCount)
        );
        let mut trailing = encoded.to_vec();
        trailing.push(0);
        assert_eq!(
            decode_exit_openings_v1(&trailing),
            Err(PowError::InvalidExitOpeningCount)
        );
        let mut bad_opening = ExitOpeningV1::encode(&openings[0]).unwrap();
        bad_opening[8..12].copy_from_slice(&KOALA_BEAR_MODULUS.to_le_bytes());
        assert_eq!(
            ExitOpeningV1::decode(&bad_opening),
            Err(PowError::NonCanonicalWordV1(KOALA_BEAR_MODULUS))
        );
        let mut bad_opening_struct = openings[0].clone();
        bad_opening_struct.rho[3] = KOALA_BEAR_MODULUS;
        assert_eq!(
            bad_opening_struct.encode(),
            Err(PowError::NonCanonicalWordV1(KOALA_BEAR_MODULUS))
        );
    }
    #[test]
    fn genesis_validator_and_builder_have_pinned_fields() {
        let empty: Hash = [9u8; 64];
        let header = Header::new(g(), 0, [0u8; 64], GENESIS_TIME, MAX_TARGET, empty, tx_merkle_root(&[]));
        // Invalid fields are rejected before Argon2d is called.
        let mut bad = header.clone();
        bad.version = 2;
        assert_eq!(validate_genesis_header(&bad, &g(), &empty, 0), Err(PowError::WrongVersion(2)));
        let mut bad = header.clone();
        bad.height = 1;
        assert_eq!(validate_genesis_header(&bad, &g(), &empty, 0), Err(PowError::InvalidGenesis("height")));
        let mut bad = header.clone();
        bad.g[0] ^= 1;
        assert_eq!(validate_genesis_header(&bad, &g(), &empty, 0), Err(PowError::InvalidGenesis("chain id")));
        let mut bad = header.clone();
        bad.parent_block_id[0] = 1;
        assert_eq!(validate_genesis_header(&bad, &g(), &empty, 0), Err(PowError::InvalidGenesis("parent")));
        let mut bad = header.clone();
        bad.timestamp += 1;
        assert_eq!(validate_genesis_header(&bad, &g(), &empty, 0), Err(PowError::InvalidGenesis("timestamp")));
        let mut bad = header.clone();
        bad.target[0] ^= 1;
        assert_eq!(validate_genesis_header(&bad, &g(), &empty, 0), Err(PowError::InvalidGenesis("target")));
        let mut bad = header.clone();
        bad.state_root[0] ^= 1;
        assert_eq!(validate_genesis_header(&bad, &g(), &empty, 0), Err(PowError::InvalidGenesis("state root")));
        let mut bad = header;
        bad.tx_root[0] ^= 1;
        assert_eq!(validate_genesis_header(&bad, &g(), &empty, 0), Err(PowError::InvalidGenesis("tx root")));
        let good_fields = Header::new(g(), 0, [0u8; 64], GENESIS_TIME, MAX_TARGET, empty, tx_merkle_root(&[]));
        assert_eq!(validate_genesis_header(&good_fields, &g(), &empty, 7), Err(PowError::InvalidGenesis("non-minimal nonce")));
        // Testnet timestamps are a parameter, not the mainnet placeholder.
        let custom = GENESIS_TIME + 123;
        let testnet = Header::new(g(), 0, [0u8; 64], custom, MAX_TARGET, empty, tx_merkle_root(&[]));
        assert_eq!(
            validate_genesis_header_with_time(&testnet, &g(), &empty, custom, 1),
            Err(PowError::InvalidGenesis("non-minimal nonce"))
        );
        // Builder returns a header with every fixed field; mining itself is a
        // native-hardware benchmark gate, not a default VM unit test.
        let built = Header::new(g(), 0, [0u8; 64], GENESIS_TIME, MAX_TARGET, empty, tx_merkle_root(&[]));
        assert_eq!(built.nonce, 0);
        assert_eq!(built.timestamp, GENESIS_TIME);
    }

    #[test]
    fn tx_root_domains_and_empty_are_deterministic() {
        let a = tx_merkle_root(&[]);
        let b = tx_merkle_root(&[[1; 64]]);
        let c = tx_merkle_root(&[[1; 64], [2; 64]]);
        assert_ne!(a, b);
        assert_ne!(b, c);
        assert_eq!(c, tx_merkle_root(&[[1; 64], [2; 64]]));
    }

    #[test]
    fn tx_root_matches_independent_nonrecursive_reference_for_0_through_16_leaves() {
        fn reference(ids: &[Hash]) -> Hash {
            if ids.is_empty() {
                return h_tag_bytes("gram/v0/tx-empty", &[]);
            }
            let mut level: Vec<Hash> = ids
                .iter()
                .map(|id| h_tag_bytes("gram/v0/tx-leaf", &[id]))
                .collect();
            while level.len() > 1 {
                let mut next = Vec::with_capacity(level.len().div_ceil(2));
                let mut i = 0;
                while i + 1 < level.len() {
                    next.push(h_tag_bytes("gram/v0/tx-node", &[&level[i], &level[i + 1]]));
                    i += 2;
                }
                if i < level.len() {
                    next.push(level[i]);
                }
                level = next;
            }
            level[0]
        }
        for n in 0..=16usize {
            let ids: Vec<Hash> = (0..n).map(|i| [i as u8; 64]).collect();
            assert_eq!(tx_merkle_root(&ids), reference(&ids), "n={n}");
        }
    }

    fn u256_max_bytes() -> U256Bytes {
        [0xff; 32]
    }
}


#[cfg(test)]
mod era_asert_tests {
    use super::*;
    fn half_max() -> U256Bytes { bytes32(big(&MAX_TARGET) >> 1u32) }
    fn at(height:u64,parent:u64,anchor:u64,anchor_time:u64,target:&U256Bytes,hl:i64)->U256Bytes {
        asert_target_from_anchor(height,parent,anchor,anchor_time,target,hl).unwrap()
    }
    #[test]
    fn era1_half_life_14_400_doubles_and_halves() {
        let base=half_max();
        let t=10_000_000u64;
        let up=at(101,t+120+14_400,100,t,&base,ASERT_HALFLIFE_ERA1_SECS);
        let down=at(101,t+120-14_400,100,t,&base,ASERT_HALFLIFE_ERA1_SECS);
        assert!(big(&up) > big(&base));
        assert!(big(&down) < big(&base));
    }
    #[test]
    fn boundary_continuity_and_era2_halflife() {
        let base=half_max();
        let t=10_000_000u64;
        let h=ASERT_ERA2_ANCHOR_HEIGHT;
        let first=at(h+1,t+120,h,t,&base,ASERT_HALFLIFE_ERA2_SECS);
        assert_eq!(first, base, "block 1051200 on schedule => D==0");
        let next=at(h+2,t+240,h,t,&base,ASERT_HALFLIFE_ERA2_SECS);
        assert_eq!(next, base);
        let shortly_delayed=at(h+1,t+120+ASERT_HALFLIFE_ERA1_SECS as u64,h,t,&base,ASERT_HALFLIFE_ERA2_SECS);
        let delayed=at(h+1,t+120+ASERT_HALFLIFE_ERA2_SECS as u64,h,t,&base,ASERT_HALFLIFE_ERA2_SECS);
        assert!(big(&shortly_delayed) > big(&base) && big(&shortly_delayed) < big(&MAX_TARGET));
        assert!(big(&delayed) > big(&shortly_delayed));
    }
    #[test]
    fn fork_anchor_targets_are_independent() {
        let a=half_max();
        let mut b=a; b[0]^=0xff;
        let t=10_000_000u64;
        assert_ne!(at(101,t+120,100,t,&a,ASERT_HALFLIFE_ERA1_SECS), at(101,t+120,100,t,&b,ASERT_HALFLIFE_ERA1_SECS));
    }
    #[test]
    fn height_zero_and_n32_cliff_are_fixed() {
        assert_eq!(asert_target(0, 0, 0), Err(PowError::HeightZero));
        let anchor=bytes32(BigUint::from(1u8) << 180u32);
        let t=10_000_000u64;
        let d31=32u64*172_800-1;
        let d32=32u64*172_800;
        let before=at(101,t+120+d31,100,t,&anchor,ASERT_HALFLIFE_ERA2_SECS);
        let after=at(101,t+120+d32,100,t,&anchor,ASERT_HALFLIFE_ERA2_SECS);
        assert!(big(&after) > big(&before));
        assert!(big(&after) < big(&MAX_TARGET));
        let far=at(101,t+120+64*172_800,100,t,&anchor,ASERT_HALFLIFE_ERA2_SECS);
        assert_eq!(far, MAX_TARGET);
    }

    #[test]
    fn extreme_pause_and_negative_delta_saturate_cleanly() {
        let base=half_max(); let t=10_000_000u64;
        let paused=at(101,t+120+315_360_000,100,t,&base,ASERT_HALFLIFE_ERA1_SECS);
        assert_eq!(paused, MAX_TARGET);
        let negative=at(101,t.saturating_sub(315_360_000),100,t,&base,ASERT_HALFLIFE_ERA1_SECS);
        assert!(negative.iter().any(|b| *b != 0));
        assert!(big(&negative) < big(&base));
    }
}

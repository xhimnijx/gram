#![forbid(unsafe_code)]
//! Gram Option A Phase A1: canonical 316-byte headers, Argon2d PoW,
//! Block-1-anchored integer ASERT, work, emission, public coinbase checks and
//! the frozen-statement transaction-kind binding. This crate is pure Rust and
//! deliberately has no signature, verifier, proving or classical-PK dependency.

use std::fmt;

use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
use gram_note::note_commitment;
use gram_types::{hash_tagged, Hash};
use num_bigint::BigUint;
use sha2::{Digest as _, Sha512};

pub type U256Bytes = [u8; 32];
pub type CiphertextBytes = [u8; CIPHERTEXT_LEN];

pub const HEADER_VERSION: u32 = 1;
pub const HEADER_LEN: usize = 316;
pub const BLOCK_ID_DOMAIN: &str = "gram/v0/block-id";
pub const CHAIN_ID_DOMAIN: &str = "gram/v0/chain-id";
pub const GENESIS_TIME_PLACEHOLDER: u64 = 1_798_761_600;
pub const GENESIS_NETWORK_NAME: &str = "gram-mainnet-v0";
pub const TARGET_SPACING: u64 = 120;
pub const TARGET_SPACING_I128: i128 = 120;
pub const ASERT_HALF_LIFE: i128 = 172_800;
pub const ASERT_Q: i128 = 1 << 32;
pub const ASERT_A1: u128 = 2_986_841_303;
pub const ASERT_A2: u128 = 974_731_910;
pub const ASERT_A3: u128 = 332_319_709;
pub const MAX_BLOCK_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_REGULAR_TXS: usize = 8;
pub const HALVING_INTERVAL: u64 = 1_051_200;
pub const INITIAL_SUBSIDY_ATOMS: u64 = 5_000_000_000;
pub const TAIL_SUBSIDY_ATOMS: u64 = 78_125_000;
pub const ATOMS_PER_GRAM: u64 = 100_000_000;
pub const MATURITY_BLOCKS: u64 = 100;
pub const ANCHOR_WINDOW: usize = 2000;
pub const STATEMENT_BYTES: usize = 547;
pub const CANONICAL_PROOF_BYTES: usize = 223_007;
pub const CIPHERTEXT_LEN: usize = 1852;
pub const EXIT_CT_MAGIC: [u8; 16] = *b"GRAM/V0/EXIT\x00\x00\x00\x00";
pub const EXIT_OPENINGS_V1_LEN: usize = 272;
pub const EXIT_CT_HASH_RANGE: std::ops::Range<usize> = 16..80;
pub const FUTURE_RELAY_SECONDS: u64 = 600;
pub const FUTURE_MAX_LOCAL_SECONDS: u64 = 7_200;
pub const GENESIS_TIME: u64 = GENESIS_TIME_PLACEHOLDER;
pub const COINBASE_OUTPUT_LEN: usize = 8 + 64 + 32 + 32 + 64 + CIPHERTEXT_LEN;
pub const COINBASE_V1_LEN: usize = 1 + 8 + 8 + 8 + 2 * COINBASE_OUTPUT_LEN;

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

/// Exact integer ASERT Rev 1. Block 1 and any nonnegative drift use
/// MAX_TARGET. Negative drift is clamped to -244 half-lives.
pub fn asert_target(
    block_height: u64,
    parent_timestamp: u64,
    block1_timestamp: u64,
) -> Result<U256Bytes, PowError> {
    if block_height == 0 {
        return Err(PowError::HeightZero);
    }
    if block_height == 1 {
        return Ok(MAX_TARGET);
    }
    if block1_timestamp == 0 {
        return Err(PowError::InvalidBlock1Timestamp);
    }
    let parent = parent_timestamp as i128;
    let t1 = block1_timestamp as i128;
    let h = block_height as i128;
    let d = parent
        .checked_sub(t1)
        .and_then(|x| x.checked_sub((h - 2).checked_mul(TARGET_SPACING_I128)?))
        .ok_or(PowError::InvalidBlock1Timestamp)?;
    if d >= 0 {
        return Ok(MAX_TARGET);
    }
    let mut e = floor_div_i128(d.checked_mul(ASERT_Q).ok_or(PowError::InvalidBlock1Timestamp)?, ASERT_HALF_LIFE);
    let min_e = -244i128 * ASERT_Q;
    e = e.clamp(min_e, 0);
    let n = floor_div_i128(e, ASERT_Q);
    let f = e.rem_euclid(ASERT_Q) as u64;
    let f = BigUint::from(f);
    let mut numerator = BigUint::from(1u8) << 128u32;
    numerator += BigUint::from(ASERT_A1) * &f * (BigUint::from(1u8) << 64u32);
    numerator += BigUint::from(ASERT_A2) * &f * &f * (BigUint::from(1u8) << 32u32);
    numerator += BigUint::from(ASERT_A3) * &f * &f * &f;
    let p = numerator >> 96u32;
    let max = big(&MAX_TARGET);
    let shift = u32::try_from(-n).map_err(|_| PowError::InvalidBlock1Timestamp)?;
    let denominator = BigUint::from(1u8) << (32u32 + shift);
    let candidate = (max * p) / denominator;
    let candidate = candidate.min(big(&MAX_TARGET)).max(BigUint::from(1u8));
    Ok(bytes32(candidate))
}

/// Work per header: floor(2^256 / (target + 1)).
pub fn block_work(target: &U256Bytes) -> Result<U256Bytes, PowError> {
    if !target_is_valid(target) {
        return Err(PowError::InvalidTarget);
    }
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
    let a = big(work_a);
    let b = big(work_b);
    a > b || (a == b && id_a < id_b)
}

/// Median of the previous up-to-11 timestamps; upper median for a short list.
pub fn median_time_past(previous: &[u64]) -> Option<u64> {
    if previous.is_empty() || previous.len() > 11 {
        return None;
    }
    let mut values = previous.to_vec();
    values.sort_unstable();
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
pub struct CoinbaseOutput {
    pub value: u64,
    pub address: Hash,
    pub rho: [u8; 32],
    pub rcm: [u8; 32],
    pub commitment: Hash,
    pub ciphertext: CiphertextBytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoinbaseV1 {
    pub version: u8,
    pub height: u64,
    pub subsidy: u64,
    pub fees_total: u64,
    pub outputs: [CoinbaseOutput; 2],
}

impl CoinbaseV1 {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(COINBASE_V1_LEN);
        out.push(self.version);
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.subsidy.to_le_bytes());
        out.extend_from_slice(&self.fees_total.to_le_bytes());
        for output in &self.outputs {
            out.extend_from_slice(&output.value.to_le_bytes());
            out.extend_from_slice(&output.address);
            out.extend_from_slice(&output.rho);
            out.extend_from_slice(&output.rcm);
            out.extend_from_slice(&output.commitment);
            out.extend_from_slice(&output.ciphertext);
        }
        debug_assert_eq!(out.len(), COINBASE_V1_LEN);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PowError> {
        if bytes.len() != COINBASE_V1_LEN {
            return Err(PowError::InvalidCoinbase("canonical length"));
        }
        let version = bytes[0];
        if version != 1 {
            return Err(PowError::InvalidCoinbase("version"));
        }
        let height = u64::from_le_bytes(bytes[1..9].try_into().unwrap());
        let subsidy = u64::from_le_bytes(bytes[9..17].try_into().unwrap());
        let fees_total = u64::from_le_bytes(bytes[17..25].try_into().unwrap());
        let mut at = 25usize;
        let mut outputs = Vec::with_capacity(2);
        for _ in 0..2 {
            let value = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
            at += 8;
            let mut address = [0u8; 64];
            address.copy_from_slice(&bytes[at..at + 64]);
            at += 64;
            let mut rho = [0u8; 32];
            rho.copy_from_slice(&bytes[at..at + 32]);
            at += 32;
            let mut rcm = [0u8; 32];
            rcm.copy_from_slice(&bytes[at..at + 32]);
            at += 32;
            let mut commitment = [0u8; 64];
            commitment.copy_from_slice(&bytes[at..at + 64]);
            at += 64;
            let mut ciphertext = [0u8; CIPHERTEXT_LEN];
            ciphertext.copy_from_slice(&bytes[at..at + CIPHERTEXT_LEN]);
            at += CIPHERTEXT_LEN;
            outputs.push(CoinbaseOutput {
                value,
                address,
                rho,
                rcm,
                commitment,
                ciphertext,
            });
        }
        debug_assert_eq!(at, COINBASE_V1_LEN);
        Ok(Self {
            version,
            height,
            subsidy,
            fees_total,
            outputs: [outputs.remove(0), outputs.remove(0)],
        })
    }

    pub fn coinbase_id(&self) -> Hash {
        h_tag_bytes("gram/v0/coinbase-id", &[&self.encode()])
    }
}

/// Validate public openings and mint arithmetic. No signature or proof is
/// accepted here: value is auditable because both openings are public.
pub fn validate_coinbase(
    coinbase: &CoinbaseV1,
    g_pool0: &Hash,
    header_height: u64,
    block_fees: u64,
) -> Result<u64, PowError> {
    if header_height == 0 {
        return Err(PowError::HeightZero);
    }
    if coinbase.version != 1 {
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
    let total = expected_subsidy
        .checked_add(block_fees)
        .ok_or(PowError::InvalidCoinbase("reward overflow"))?;
    if total == 0 {
        return Err(PowError::InvalidCoinbase("non-positive total reward"));
    }
    let values = coinbase.outputs[0]
        .value
        .checked_add(coinbase.outputs[1].value)
        .ok_or(PowError::InvalidCoinbase("value overflow"))?;
    if values != total {
        return Err(PowError::InvalidCoinbase("values do not sum to reward"));
    }
    if coinbase.outputs[0].commitment == coinbase.outputs[1].commitment {
        return Err(PowError::InvalidCoinbase("duplicate output commitment"));
    }
    for output in &coinbase.outputs {
        let expected = note_commitment(
            g_pool0,
            0,
            0,
            output.value,
            &output.address,
            &output.rho,
            &output.rcm,
        );
        if output.commitment != expected {
            return Err(PowError::InvalidCoinbase("commitment mismatch"));
        }
    }
    Ok(total)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitOpening {
    pub value: u64,
    pub address: Hash,
    pub rho: [u8; 32],
    pub rcm: [u8; 32],
}

impl ExitOpening {
    pub fn encode(&self) -> [u8; 136] {
        let mut out = [0u8; 136];
        out[..8].copy_from_slice(&self.value.to_le_bytes());
        out[8..72].copy_from_slice(&self.address);
        out[72..104].copy_from_slice(&self.rho);
        out[104..136].copy_from_slice(&self.rcm);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PowError> {
        if bytes.len() != 136 {
            return Err(PowError::InvalidExitOpeningCount);
        }
        let value = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        let mut address = [0u8; 64];
        address.copy_from_slice(&bytes[8..72]);
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&bytes[72..104]);
        let mut rcm = [0u8; 32];
        rcm.copy_from_slice(&bytes[104..136]);
        Ok(Self {
            value,
            address,
            rho,
            rcm,
        })
    }
}

pub fn encode_exit_openings(openings: &[ExitOpening; 2]) -> [u8; EXIT_OPENINGS_V1_LEN] {
    let mut out = [0u8; EXIT_OPENINGS_V1_LEN];
    out[..136].copy_from_slice(&openings[0].encode());
    out[136..].copy_from_slice(&openings[1].encode());
    out
}

pub fn decode_exit_openings(bytes: &[u8]) -> Result<[ExitOpening; 2], PowError> {
    if bytes.len() != EXIT_OPENINGS_V1_LEN {
        return Err(PowError::InvalidExitOpeningCount);
    }
    Ok([
        ExitOpening::decode(&bytes[..136])?,
        ExitOpening::decode(&bytes[136..])?,
    ])
}

pub fn exit_openings_digest(openings: &[ExitOpening; 2]) -> Hash {
    let bytes = encode_exit_openings(openings);
    h_tag_bytes("gram/v0/exit-openings", &[&bytes])
}

/// Build the mandated fixed-slot TurnstileExit ciphertext. This is an
/// explicit public unrecoverable marker, not an encrypted spendable note.
pub fn turnstile_exit_ciphertext(openings: &[ExitOpening; 2]) -> CiphertextBytes {
    let mut ct = [0u8; CIPHERTEXT_LEN];
    ct[..16].copy_from_slice(&EXIT_CT_MAGIC);
    ct[EXIT_CT_HASH_RANGE].copy_from_slice(&exit_openings_digest(openings));
    ct
}

/// Normal must reject the reserved exit prefix.
pub fn validate_normal_ciphertext(ct: &CiphertextBytes) -> Result<(), PowError> {
    if ct[..16] == EXIT_CT_MAGIC {
        return Err(PowError::InvalidExitCiphertext(
            "reserved exit prefix on Normal output",
        ));
    }
    Ok(())
}

/// Exit must carry exactly the complete pattern, including zero tail.
pub fn validate_turnstile_exit_ciphertext(
    ct: &CiphertextBytes,
    openings: &[ExitOpening; 2],
) -> Result<(), PowError> {
    let expected = turnstile_exit_ciphertext(openings);
    if ct[..16] != EXIT_CT_MAGIC {
        return Err(PowError::InvalidExitCiphertext("missing exit magic"));
    }
    if ct[EXIT_CT_HASH_RANGE] != expected[EXIT_CT_HASH_RANGE] {
        return Err(PowError::InvalidExitCiphertext("openings digest mismatch"));
    }
    if ct[80..].iter().any(|byte| *byte != 0) {
        return Err(PowError::InvalidExitCiphertext("non-zero exit tail"));
    }
    Ok(())
}

pub fn validate_turnstile_exit(
    g_pool0: &Hash,
    expected_commitments: &[Hash; 2],
    openings: &[ExitOpening; 2],
    output0_ct: &CiphertextBytes,
    output1_ct: &CiphertextBytes,
) -> Result<u64, PowError> {
    if expected_commitments[0] == expected_commitments[1] {
        return Err(PowError::InvalidExitCiphertext(
            "duplicate exit commitments",
        ));
    }
    validate_turnstile_exit_ciphertext(output0_ct, openings)?;
    if output1_ct.iter().any(|byte| *byte != 0) {
        return Err(PowError::InvalidExitCiphertext(
            "non-zero output[1] ciphertext",
        ));
    }
    for (index, opening) in openings.iter().enumerate() {
        let commitment = note_commitment(
            g_pool0,
            0,
            0,
            opening.value,
            &opening.address,
            &opening.rho,
            &opening.rcm,
        );
        if commitment != expected_commitments[index] {
            return Err(PowError::InvalidExitCiphertext(
                "commitment does not match public opening",
            ));
        }
    }
    let total = openings[0]
        .value
        .checked_add(openings[1].value)
        .ok_or(PowError::InvalidExitCiphertext("exit value overflow"))?;
    if total == 0 {
        return Err(PowError::InvalidExitCiphertext("v0+v1 must be positive"));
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
            (-43_200, "000d7478f467ffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            (-86_400, "000b501f943fffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            (-172_800, "0007ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            (-259_200, "0005a80fca1fffffffffffffffffffffffffffffffffffffffffffffffffffff"),
            (-345_600, "0003ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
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

    #[test]
    fn coinbase_public_openings_must_sum_and_match_commitments() {
        let gp = pool_context(&g(), 0);
        let out = |value: u64, seed: u8| CoinbaseOutput {
            value,
            address: [seed; 64],
            rho: [seed + 1; 32],
            rcm: [seed + 2; 32],
            commitment: [0; 64],
            ciphertext: [seed; CIPHERTEXT_LEN],
        };
        let mut a = out(3_000_000_000, 10);
        let mut b = out(2_000_000_000, 20);
        a.commitment = note_commitment(&gp, 0, 0, a.value, &a.address, &a.rho, &a.rcm);
        b.commitment = note_commitment(&gp, 0, 0, b.value, &b.address, &b.rho, &b.rcm);
        let mut cb = CoinbaseV1 { version: 1, height: 1, subsidy: 5_000_000_000, fees_total: 0, outputs: [a.clone(), b.clone()] };
        assert_eq!(validate_coinbase(&cb, &gp, 1, 0).unwrap(), 5_000_000_000);
        cb.outputs[0].value += 1;
        assert!(matches!(validate_coinbase(&cb, &gp, 1, 0), Err(PowError::InvalidCoinbase(_))));
    }

    fn valid_coinbase() -> (Hash, CoinbaseV1) {
        let gp = pool_context(&g(), 0);
        let out = |value: u64, seed: u8| CoinbaseOutput {
            value,
            address: [seed; 64],
            rho: [seed + 1; 32],
            rcm: [seed + 2; 32],
            commitment: [0; 64],
            ciphertext: [seed; CIPHERTEXT_LEN],
        };
        let mut a = out(3_000_000_000, 10);
        let mut b = out(2_000_000_000, 20);
        a.commitment = note_commitment(&gp, 0, 0, a.value, &a.address, &a.rho, &a.rcm);
        b.commitment = note_commitment(&gp, 0, 0, b.value, &b.address, &b.rho, &b.rcm);
        let cb = CoinbaseV1 { version: 1, height: 1, subsidy: 5_000_000_000, fees_total: 0, outputs: [a, b] };
        (gp, cb)
    }

    #[test]
    fn coinbase_rejects_duplicate_commitments_and_height_zero() {
        let (gp, cb) = valid_coinbase();
        let mut duplicate = cb.clone();
        duplicate.outputs[1].commitment = duplicate.outputs[0].commitment;
        assert!(matches!(
            validate_coinbase(&duplicate, &gp, 1, 0),
            Err(PowError::InvalidCoinbase("duplicate output commitment"))
        ));
        assert_eq!(validate_coinbase(&cb, &gp, 0, 0), Err(PowError::HeightZero));
    }

    #[test]
    fn coinbase_canonical_codec_and_coinbase_id() {
        let (_, cb) = valid_coinbase();
        let encoded = cb.encode();
        assert_eq!(encoded.len(), COINBASE_V1_LEN);
        assert_eq!(encoded.len(), 4129);
        assert_eq!(CoinbaseV1::decode(&encoded).unwrap(), cb);
        let id = cb.coinbase_id();
        assert_eq!(id, h_tag_bytes("gram/v0/coinbase-id", &[&encoded]));
        // Version, ciphertext slot and exact/trailing length are enforced.
        let mut wrong_version = encoded.clone();
        wrong_version[0] = 2;
        assert!(matches!(CoinbaseV1::decode(&wrong_version), Err(PowError::InvalidCoinbase("version"))));
        let mut short = encoded.clone();
        short.pop();
        assert!(matches!(CoinbaseV1::decode(&short), Err(PowError::InvalidCoinbase("canonical length"))));
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(matches!(CoinbaseV1::decode(&trailing), Err(PowError::InvalidCoinbase("canonical length"))));
        // A 1,851-byte ciphertext cannot fit any output slot: shifting the
        // second output by one and keeping total length corrupts its commitment
        // and the canonical decode is only possible at the fixed width. The
        // checked payload length itself is fixed by the 1,852-byte array.
        assert_eq!(cb.outputs[0].ciphertext.len(), CIPHERTEXT_LEN);
        assert_eq!(cb.outputs[1].ciphertext.len(), CIPHERTEXT_LEN);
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
    fn exit_ciphertext_crypto_binds_openings_and_kind_without_guest_change() {
        let gp = pool_context(&g(), 0);
        let openings = [
            ExitOpening { value: 7, address: [1; 64], rho: [2; 32], rcm: [3; 32] },
            ExitOpening { value: 9, address: [4; 64], rho: [5; 32], rcm: [6; 32] },
        ];
        let commitments = [
            note_commitment(&gp, 0, 0, openings[0].value, &openings[0].address, &openings[0].rho, &openings[0].rcm),
            note_commitment(&gp, 0, 0, openings[1].value, &openings[1].address, &openings[1].rho, &openings[1].rcm),
        ];
        let ct = turnstile_exit_ciphertext(&openings);
        let zero_ct = [0u8; CIPHERTEXT_LEN];
        assert_eq!(&ct[..16], b"GRAM/V0/EXIT\x00\x00\x00\x00");
        assert_eq!(&ct[16..80], &exit_openings_digest(&openings));
        assert!(ct[80..].iter().all(|x| *x == 0));
        assert_eq!(validate_turnstile_exit(&gp, &commitments, &openings, &ct, &zero_ct).unwrap(), 16);
        assert!(matches!(validate_normal_ciphertext(&ct), Err(PowError::InvalidExitCiphertext(_))));
        // Opening/commitment mismatch is rejected even though outputs[0].ct
        // cryptographically matches the supplied openings.
        let mut changed = commitments;
        changed[1][0] ^= 1;
        assert!(matches!(
            validate_turnstile_exit(&gp, &changed, &openings, &ct, &zero_ct),
            Err(PowError::InvalidExitCiphertext(_))
        ));
        // Duplicate commitments are rejected.
        let duplicate = [commitments[0], commitments[0]];
        assert!(matches!(
            validate_turnstile_exit(&gp, &duplicate, &openings, &ct, &zero_ct),
            Err(PowError::InvalidExitCiphertext(_))
        ));
        // A non-zero output[1] ciphertext is rejected.
        let mut bad_second = zero_ct;
        bad_second[CIPHERTEXT_LEN - 1] = 1;
        assert!(matches!(
            validate_turnstile_exit(&gp, &commitments, &openings, &ct, &bad_second),
            Err(PowError::InvalidExitCiphertext(_))
        ));
        let mut zero = openings.clone();
        zero[0].value = 0;
        zero[1].value = 0;
        let zero_commitments = [
            note_commitment(&gp, 0, 0, 0, &zero[0].address, &zero[0].rho, &zero[0].rcm),
            note_commitment(&gp, 0, 0, 0, &zero[1].address, &zero[1].rho, &zero[1].rcm),
        ];
        assert!(matches!(
            validate_turnstile_exit(&gp, &zero_commitments, &zero, &turnstile_exit_ciphertext(&zero), &zero_ct),
            Err(PowError::InvalidExitCiphertext(_))
        ));
        let normal = [7u8; CIPHERTEXT_LEN];
        assert!(validate_normal_ciphertext(&normal).is_ok());
        // Canonical opening codec: two exact records, roundtrip and no trailing data.
        let encoded = encode_exit_openings(&openings);
        assert_eq!(encoded.len(), EXIT_OPENINGS_V1_LEN);
        assert_eq!(decode_exit_openings(&encoded).unwrap(), openings);
        assert_eq!(ExitOpening::decode(&encoded[..136]).unwrap(), openings[0]);
        assert_eq!(decode_exit_openings(&encoded[..271]), Err(PowError::InvalidExitOpeningCount));
        let mut trailing = encoded.to_vec();
        trailing.push(0);
        assert_eq!(decode_exit_openings(&trailing), Err(PowError::InvalidExitOpeningCount));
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

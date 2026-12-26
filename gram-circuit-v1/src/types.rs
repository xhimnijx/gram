//! Canonical `StatementV1`, its public-value vector, and proof wire constants.

use core::fmt;

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;

pub type Val = KoalaBear;

pub const STATEMENT_V1_BYTES: usize = 345;
pub const PUBLIC_VALUES: usize = 88;
pub const DIGEST_ELEMS: usize = 12;
pub const FEE_MAX: u64 = 0xffff_ffff;

pub const PROOF_MAGIC: [u8; 8] = *b"GRAMV1P\0";
pub const PROOF_VERSION: u8 = 1;
/// Raised from the draft spec's 262144 to 524288 after measuring p3-0.8's
/// pruned multi-openings: 40 queries against this trace depth need ~4000
/// 64-byte Merkle digests, so a full 64-byte SHA-512 proof cannot fit in
/// 262144 bytes. See docs/PHASE_V1_1_REPORT.md.
pub const MAX_PROOF_V1_BYTES: usize = 524_288;

/// Public values layout (88 field elements).
pub const PV_GP: usize = 0;
pub const PV_ANCHOR: usize = 12;
pub const PV_NF0: usize = 24;
pub const PV_NF1: usize = 36;
pub const PV_CMOUT0: usize = 48;
pub const PV_CMOUT1: usize = 60;
pub const PV_CT_DIGEST: usize = 72;
pub const PV_FEE: usize = 84;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatementError {
    WrongLength(usize),
    WrongVersion(u8),
    NonCanonicalWord { offset: usize, word: u32 },
    FeeOutOfRange(u64),
    NullifiersEqual,
    CommitmentsEqual,
}

impl fmt::Display for StatementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StatementError::WrongLength(n) => write!(f, "statement must be 345 bytes, got {n}"),
            StatementError::WrongVersion(v) => write!(f, "statement version must be 1, got {v}"),
            StatementError::NonCanonicalWord { offset, word } => {
                write!(f, "noncanonical field word {word:#010x} at byte offset {offset}")
            }
            StatementError::FeeOutOfRange(v) => write!(f, "fee {v} outside [1, 2^32-1]"),
            StatementError::NullifiersEqual => write!(f, "nf_0 == nf_1"),
            StatementError::CommitmentsEqual => write!(f, "cm_out_0 == cm_out_1"),
        }
    }
}

impl std::error::Error for StatementError {}

/// Canonical `pool_v1` statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementV1 {
    pub g_pool1: [Val; DIGEST_ELEMS],
    pub anchor_root: [Val; DIGEST_ELEMS],
    pub nf: [[Val; DIGEST_ELEMS]; 2],
    pub cm_out: [[Val; DIGEST_ELEMS]; 2],
    pub fee: u64,
    pub ct_binding_digest: [Val; DIGEST_ELEMS],
}

pub fn is_canonical_word(word: u32) -> bool {
    word < Val::ORDER_U32
}

/// Parse a 48-byte canonical digest (12 little-endian u32 words, each < p).
pub fn digest_from_bytes(bytes: &[u8], offset: usize) -> Result<[Val; DIGEST_ELEMS], StatementError> {
    let mut out = [Val::ZERO; DIGEST_ELEMS];
    for i in 0..DIGEST_ELEMS {
        let word = u32::from_le_bytes(bytes[offset + 4 * i..offset + 4 * i + 4].try_into().unwrap());
        if word >= Val::ORDER_U32 {
            return Err(StatementError::NonCanonicalWord {
                offset: offset + 4 * i,
                word,
            });
        }
        out[i] = Val::new(word);
    }
    Ok(out)
}

impl StatementV1 {
    /// Check every statement invariant (fields are canonical by construction).
    pub fn validate(&self) -> Result<(), StatementError> {
        if self.fee == 0 || self.fee > FEE_MAX {
            return Err(StatementError::FeeOutOfRange(self.fee));
        }
        if self.nf[0] == self.nf[1] {
            return Err(StatementError::NullifiersEqual);
        }
        if self.cm_out[0] == self.cm_out[1] {
            return Err(StatementError::CommitmentsEqual);
        }
        Ok(())
    }

    /// Canonical 345-byte encoding. Fails only if an invariant is violated.
    pub fn to_bytes(&self) -> Result<[u8; STATEMENT_V1_BYTES], StatementError> {
        self.validate()?;
        let mut out = [0u8; STATEMENT_V1_BYTES];
        out[0] = 1;
        let mut offset = 1;
        let put_digest = |digest: &[Val; DIGEST_ELEMS], out: &mut [u8], offset: &mut usize| {
            for word in digest {
                out[*offset..*offset + 4].copy_from_slice(&word.as_canonical_u32().to_le_bytes());
                *offset += 4;
            }
        };
        put_digest(&self.g_pool1, &mut out, &mut offset);
        put_digest(&self.anchor_root, &mut out, &mut offset);
        put_digest(&self.nf[0], &mut out, &mut offset);
        put_digest(&self.nf[1], &mut out, &mut offset);
        put_digest(&self.cm_out[0], &mut out, &mut offset);
        put_digest(&self.cm_out[1], &mut out, &mut offset);
        out[offset..offset + 8].copy_from_slice(&self.fee.to_le_bytes());
        offset += 8;
        put_digest(&self.ct_binding_digest, &mut out, &mut offset);
        debug_assert_eq!(offset, STATEMENT_V1_BYTES);
        Ok(out)
    }

    /// Decode and validate a canonical 345-byte statement.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StatementError> {
        if bytes.len() != STATEMENT_V1_BYTES {
            return Err(StatementError::WrongLength(bytes.len()));
        }
        if bytes[0] != 1 {
            return Err(StatementError::WrongVersion(bytes[0]));
        }
        let g_pool1 = digest_from_bytes(bytes, 1)?;
        let anchor_root = digest_from_bytes(bytes, 49)?;
        let nf0 = digest_from_bytes(bytes, 97)?;
        let nf1 = digest_from_bytes(bytes, 145)?;
        let cm0 = digest_from_bytes(bytes, 193)?;
        let cm1 = digest_from_bytes(bytes, 241)?;
        let fee = u64::from_le_bytes(bytes[289..297].try_into().unwrap());
        let ct_digest = digest_from_bytes(bytes, 297)?;
        let statement = Self {
            g_pool1,
            anchor_root,
            nf: [nf0, nf1],
            cm_out: [cm0, cm1],
            fee,
            ct_binding_digest: ct_digest,
        };
        statement.validate()?;
        Ok(statement)
    }

    /// Exact 88-element AIR public-value vector.
    pub fn public_values(&self) -> [Val; PUBLIC_VALUES] {
        let mut pv = [Val::ZERO; PUBLIC_VALUES];
        pv[PV_GP..PV_GP + 12].copy_from_slice(&self.g_pool1);
        pv[PV_ANCHOR..PV_ANCHOR + 12].copy_from_slice(&self.anchor_root);
        pv[PV_NF0..PV_NF0 + 12].copy_from_slice(&self.nf[0]);
        pv[PV_NF1..PV_NF1 + 12].copy_from_slice(&self.nf[1]);
        pv[PV_CMOUT0..PV_CMOUT0 + 12].copy_from_slice(&self.cm_out[0]);
        pv[PV_CMOUT1..PV_CMOUT1 + 12].copy_from_slice(&self.cm_out[1]);
        pv[PV_CT_DIGEST..PV_CT_DIGEST + 12].copy_from_slice(&self.ct_binding_digest);
        for k in 0..4 {
            pv[PV_FEE + k] = Val::new(((self.fee >> (16 * k)) & 0xffff) as u32);
        }
        pv
    }
}

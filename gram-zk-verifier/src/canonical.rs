//! Gram canonical succinct-proof wire format v1.
//!
//! The consensus proof path uses only this self-contained fixed-width binary
//! encoding. It never decodes `bincode`, CBOR, JSON or MessagePack, and it
//! carries no unauthenticated `ReceiptMetadata`.
//!
//! # Exact layout (all integers are little-endian)
//!
//! | Offset | Size | Field |
//! |---:|---:|---|
//! | 0 | 8 | magic, ASCII `GRAMZKP\0` |
//! | 8 | 1 | canonical format version = `1` |
//! | 9 | 1 | hash profile = `1` (RISC Zero v3.2.0 Poseidon2/BabyBear succinct) |
//! | 10 | 4 | seal word count = `55667` |
//! | 14 | `seal_word_count * 4` | STARK seal words, each `u32` little-endian |
//! | 222682 | 32 | recursion control ID, eight `u32` little-endian |
//! | 222714 | 32 | successful-claim SHA-256 digest, eight `u32` little-endian |
//! | 222746 | 4 | control-inclusion leaf index (`u32` little-endian, `< 256`) |
//! | 222750 | 1 | control-inclusion proof depth = `8` |
//! | 222751 | 256 | eight control-inclusion sibling digests, 8×`u32` each |
//! | 223007 | 0 | end of proof; any additional byte is a decode error |
//!
//! The proof deliberately does **not** carry a journal, statement, image ID,
//! hash-suite string, verifier-parameters digest, full receipt claim, or
//! metadata. The caller supplies the trusted image ID and the complete
//! canonical statement bytes; the adapter computes the exact `Halted(0)` claim
//! digest and requires the sealed claim digest to equal it. The hash suite and
//! verifier parameters are fixed by the format version and profile byte.

use risc0_zkp::{core::digest::Digest, verify::VerificationError};

use crate::claim::expected_claim_digest;
use crate::merkle::{MerkleProof, ALLOWED_CODE_MERKLE_DEPTH};
use crate::succinct::{verify_pinned_succinct, EXPECTED_SEAL_WORDS};

/// Eight-byte domain-separation magic for the Gram canonical proof format.
pub const CANONICAL_PROOF_MAGIC: [u8; 8] = *b"GRAMZKP\0";

/// Current canonical proof format version.
pub const CANONICAL_FORMAT_VERSION: u8 = 1;

/// Hash-profile ID for the RISC Zero v3.2.0 Poseidon2-over-BabyBear succinct
/// verifier profile documented in `docs/TIER_T_POSEIDON2_MANIFEST.md`.
pub const HASH_PROFILE_POSEIDON2_BABYBEAR_V320: u8 = 1;

/// Consensus decoder ceiling for a canonical proof.
///
/// The v1 proof is fixed at 223,007 bytes, leaving ample room below this
/// 512 KiB ceiling for any future explicitly versioned proof profile.
pub const MAX_CANONICAL_PROOF_BYTES: usize = 512 * 1024;

/// Exact size of a v1 canonical proof: **223,007 bytes**.
pub const CANONICAL_PROOF_BYTES: usize = 8
    + 1
    + 1
    + 4
    + EXPECTED_SEAL_WORDS * 4
    + 8 * 4
    + 8 * 4
    + 4
    + 1
    + ALLOWED_CODE_MERKLE_DEPTH * (8 * 4);

/// Stable errors at the `ProofVerifier` boundary.
#[derive(Debug)]
pub enum VerifierError {
    /// The fixed proof magic did not match.
    InvalidMagic,
    /// The canonical format version is not supported by this binary.
    UnsupportedFormatVersion { found: u8 },
    /// The hash profile is not the pinned Poseidon2 Tier-T profile.
    UnsupportedHashProfile { found: u8 },
    /// The supplied byte slice exceeds the 512 KiB consensus ceiling.
    ProofTooLarge { actual: usize, max: usize },
    /// The complete encoded proof length is not exactly `CANONICAL_PROOF_BYTES`.
    /// This rejects both truncation and any trailing bytes.
    InvalidCanonicalLength { expected: usize, actual: usize },
    /// The encoded seal length is not the one allowed by this profile.
    NonCanonicalSealWordCount { expected: usize, found: usize },
    /// The encoded control-inclusion proof depth is not the one allowed by the
    /// fixed-depth allowed-control tree.
    NonCanonicalControlProofDepth { expected: usize, found: usize },
    /// The control-inclusion leaf index uses bits outside the fixed-depth path.
    ControlProofIndexOutOfRange { index: u32, depth: usize },
    /// A Poseidon2/BabyBear digest word is not a reduced field element.
    NonCanonicalFieldElement { digest: &'static str, word_index: usize },
    /// The authenticated claim digest does not equal the exact successful
    /// claim for the trusted image ID and canonical statement bytes.
    ClaimDigestMismatch { expected: Digest, received: Digest },
    /// The pinned RISC Zero STARK/control/claim verifier rejected the proof.
    Proof(VerificationError),
}

impl From<VerificationError> for VerifierError {
    fn from(error: VerificationError) -> Self {
        Self::Proof(error)
    }
}

impl core::fmt::Display for VerifierError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "invalid Gram canonical proof magic"),
            Self::UnsupportedFormatVersion { found } => write!(
                f,
                "unsupported canonical proof format version {found}; supported version is {CANONICAL_FORMAT_VERSION}"
            ),
            Self::UnsupportedHashProfile { found } => write!(
                f,
                "unsupported hash profile {found}; only Poseidon2 BabyBear RISC Zero v3.2.0 is supported"
            ),
            Self::ProofTooLarge { actual, max } => write!(
                f,
                "canonical proof is {actual} bytes, exceeding the {max}-byte ceiling"
            ),
            Self::InvalidCanonicalLength { expected, actual } => write!(
                f,
                "canonical proof must be exactly {expected} bytes, got {actual}"
            ),
            Self::NonCanonicalSealWordCount { expected, found } => write!(
                f,
                "non-canonical seal word count {found}; expected {expected}"
            ),
            Self::NonCanonicalControlProofDepth { expected, found } => write!(
                f,
                "non-canonical control inclusion depth {found}; expected {expected}"
            ),
            Self::ControlProofIndexOutOfRange { index, depth } => write!(
                f,
                "control inclusion index {index} is outside the fixed depth-{depth} tree"
            ),
            Self::NonCanonicalFieldElement { digest, word_index } => write!(
                f,
                "{digest} word {word_index} is not a reduced BabyBear field element"
            ),
            Self::ClaimDigestMismatch { expected, received } => write!(
                f,
                "claim digest mismatch: expected {expected}, received {received}"
            ),
            Self::Proof(error) => write!(f, "proof verification failed: {error}"),
        }
    }
}

impl std::error::Error for VerifierError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Proof(error) => Some(error),
            _ => None,
        }
    }
}

/// In-memory canonical proof. Only the authenticated proof material is carried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalProof {
    /// Fixed-length STARK seal, exactly `EXPECTED_SEAL_WORDS` u32 words.
    pub seal: Box<[u32]>,
    /// Recursion program control ID authenticated by the seal's code root.
    pub control_id: Digest,
    /// SHA-256 digest of the successful `ReceiptClaim` authenticated by the
    /// seal's second output slot. Bound to the caller's image ID and statement
    /// bytes by `verify`.
    pub claim_digest: Digest,
    /// Fixed-depth inclusion proof of `control_id` in the allowed-control tree.
    pub control_inclusion_proof: MerkleProof,
}

impl CanonicalProof {
    /// Enforce every length and range invariant required by the v1 wire format.
    fn validate_shape(&self) -> Result<(), VerifierError> {
        if self.seal.len() != EXPECTED_SEAL_WORDS {
            return Err(VerifierError::NonCanonicalSealWordCount {
                expected: EXPECTED_SEAL_WORDS,
                found: self.seal.len(),
            });
        }
        if self.control_inclusion_proof.digests.len() != ALLOWED_CODE_MERKLE_DEPTH {
            return Err(VerifierError::NonCanonicalControlProofDepth {
                expected: ALLOWED_CODE_MERKLE_DEPTH,
                found: self.control_inclusion_proof.digests.len(),
            });
        }
        if self.control_inclusion_proof.index >= (1u32 << ALLOWED_CODE_MERKLE_DEPTH) {
            return Err(VerifierError::ControlProofIndexOutOfRange {
                index: self.control_inclusion_proof.index,
                depth: ALLOWED_CODE_MERKLE_DEPTH,
            });
        }
        validate_field_digest("control_id", &self.control_id)?;
        for digest in &self.control_inclusion_proof.digests {
            validate_field_digest("control proof digest", digest)?;
        }
        Ok(())
    }

    /// Encode the unique canonical byte representation of this proof.
    ///
    /// The method is total only for well-shaped values; it returns a
    /// `VerifierError` if a public field was changed to a non-canonical length
    /// or index.
    pub fn encode(&self) -> Result<Vec<u8>, VerifierError> {
        self.validate_shape()?;

        let mut out = Vec::with_capacity(CANONICAL_PROOF_BYTES);
        out.extend_from_slice(&CANONICAL_PROOF_MAGIC);
        out.push(CANONICAL_FORMAT_VERSION);
        out.push(HASH_PROFILE_POSEIDON2_BABYBEAR_V320);
        out.extend_from_slice(&(self.seal.len() as u32).to_le_bytes());
        for word in self.seal.iter() {
            out.extend_from_slice(&word.to_le_bytes());
        }
        push_digest(&mut out, &self.control_id);
        push_digest(&mut out, &self.claim_digest);
        out.extend_from_slice(&self.control_inclusion_proof.index.to_le_bytes());
        out.push(self.control_inclusion_proof.digests.len() as u8);
        for digest in &self.control_inclusion_proof.digests {
            push_digest(&mut out, digest);
        }

        debug_assert_eq!(out.len(), CANONICAL_PROOF_BYTES);
        Ok(out)
    }

    /// Strictly decode exactly one v1 canonical proof and reject any other
    /// length, version, profile, seal count, proof depth, index or trailing byte.
    pub fn decode(bytes: &[u8]) -> Result<Self, VerifierError> {
        if bytes.len() > MAX_CANONICAL_PROOF_BYTES {
            return Err(VerifierError::ProofTooLarge {
                actual: bytes.len(),
                max: MAX_CANONICAL_PROOF_BYTES,
            });
        }
        if bytes.len() != CANONICAL_PROOF_BYTES {
            return Err(VerifierError::InvalidCanonicalLength {
                expected: CANONICAL_PROOF_BYTES,
                actual: bytes.len(),
            });
        }

        let mut reader = Reader::new(bytes);
        let magic = reader.take(8)?;
        if magic != CANONICAL_PROOF_MAGIC {
            return Err(VerifierError::InvalidMagic);
        }

        let version = reader.u8()?;
        if version != CANONICAL_FORMAT_VERSION {
            return Err(VerifierError::UnsupportedFormatVersion { found: version });
        }
        let profile = reader.u8()?;
        if profile != HASH_PROFILE_POSEIDON2_BABYBEAR_V320 {
            return Err(VerifierError::UnsupportedHashProfile { found: profile });
        }

        let seal_words = reader.u32()? as usize;
        if seal_words != EXPECTED_SEAL_WORDS {
            return Err(VerifierError::NonCanonicalSealWordCount {
                expected: EXPECTED_SEAL_WORDS,
                found: seal_words,
            });
        }
        let mut seal = Vec::with_capacity(EXPECTED_SEAL_WORDS);
        for _ in 0..EXPECTED_SEAL_WORDS {
            seal.push(reader.u32()?);
        }

        let control_id = reader.digest()?;
        validate_field_digest("control_id", &control_id)?;
        let claim_digest = reader.digest()?;
        let index = reader.u32()?;
        let depth = reader.u8()? as usize;
        if depth != ALLOWED_CODE_MERKLE_DEPTH {
            return Err(VerifierError::NonCanonicalControlProofDepth {
                expected: ALLOWED_CODE_MERKLE_DEPTH,
                found: depth,
            });
        }
        let mut digests = Vec::with_capacity(ALLOWED_CODE_MERKLE_DEPTH);
        for _ in 0..ALLOWED_CODE_MERKLE_DEPTH {
            let digest = reader.digest()?;
            validate_field_digest("control proof digest", &digest)?;
            digests.push(digest);
        }

        if reader.remaining() != 0 {
            return Err(VerifierError::InvalidCanonicalLength {
                expected: CANONICAL_PROOF_BYTES,
                actual: bytes.len(),
            });
        }
        if index >= (1u32 << depth) {
            return Err(VerifierError::ControlProofIndexOutOfRange { index, depth });
        }

        Ok(Self {
            seal: seal.into_boxed_slice(),
            control_id,
            claim_digest,
            control_inclusion_proof: MerkleProof { index, digests },
        })
    }

    /// Verify this proof against the trusted image ID and complete canonical
    /// statement bytes. `canonical_statement` is treated as the exact journal:
    /// no parsing, trimming, prefixing or re-framing is performed here.
    pub fn verify(
        &self,
        expected_image_id: [u32; 8],
        canonical_statement: &[u8],
    ) -> Result<(), VerifierError> {
        self.validate_shape()?;
        let expected = expected_claim_digest(expected_image_id, canonical_statement);
        if self.claim_digest != expected {
            return Err(VerifierError::ClaimDigestMismatch {
                expected,
                received: self.claim_digest,
            });
        }

        verify_pinned_succinct(
            &self.seal,
            &self.control_id,
            &self.claim_digest,
            &self.control_inclusion_proof,
        )?;
        Ok(())
    }
}

fn validate_field_digest(kind: &'static str, digest: &Digest) -> Result<(), VerifierError> {
    for (word_index, word) in digest.as_words().iter().enumerate() {
        if *word >= 0x7800_0001 {
            return Err(VerifierError::NonCanonicalFieldElement {
                digest: kind,
                word_index,
            });
        }
    }
    Ok(())
}

/// ProofVerifier-boundary adapter for Track A.
///
/// - `expected_image_id` is the trusted guest image ID as its eight RISC Zero
///   digest words (the same order used by `Digest::new`/upstream ImageID).
/// - `canonical_statement` is hashed byte-for-byte. It deliberately has no
///   hard-coded length or version tag here, so Track A's finalized
///   `gram/v0/statement` layout can be passed directly after its own strict
///   framing validation.
/// - `canonical_proof` is exactly one v1 canonical proof, with no trailing
///   bytes. No bincode/CBOR/serde codec is involved.
pub fn verify_canonical(
    expected_image_id: [u32; 8],
    canonical_statement: &[u8],
    canonical_proof: &[u8],
) -> Result<(), VerifierError> {
    let proof = CanonicalProof::decode(canonical_proof)?;
    proof.verify(expected_image_id, canonical_statement)
}

fn push_digest(out: &mut Vec<u8>, digest: &Digest) {
    for word in digest.as_words() {
        out.extend_from_slice(&word.to_le_bytes());
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], VerifierError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(VerifierError::InvalidCanonicalLength {
                expected: CANONICAL_PROOF_BYTES,
                actual: self.bytes.len(),
            })?;
        let out = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, VerifierError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, VerifierError> {
        let mut word = [0u8; 4];
        word.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(word))
    }

    fn digest(&mut self) -> Result<Digest, VerifierError> {
        let mut words = [0u32; 8];
        for word in &mut words {
            *word = self.u32()?;
        }
        Ok(Digest::new(words))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_proof_size_is_exactly_223007_bytes() {
        assert_eq!(CANONICAL_PROOF_BYTES, 223_007);
        assert!(CANONICAL_PROOF_BYTES < MAX_CANONICAL_PROOF_BYTES);
    }

    #[test]
    fn empty_input_is_rejected_as_wrong_canonical_length() {
        assert!(matches!(
            CanonicalProof::decode(&[]),
            Err(VerifierError::InvalidCanonicalLength {
                expected: 223_007,
                actual: 0
            })
        ));
    }

    fn proof_shell() -> Vec<u8> {
        let mut bytes = vec![0u8; CANONICAL_PROOF_BYTES];
        bytes[..8].copy_from_slice(&CANONICAL_PROOF_MAGIC);
        bytes[8] = CANONICAL_FORMAT_VERSION;
        bytes[9] = HASH_PROFILE_POSEIDON2_BABYBEAR_V320;
        bytes[10..14].copy_from_slice(&(EXPECTED_SEAL_WORDS as u32).to_le_bytes());
        let proof_offset = 14 + EXPECTED_SEAL_WORDS * 4;
        bytes[proof_offset + 64 + 4] = ALLOWED_CODE_MERKLE_DEPTH as u8;
        bytes
    }

    #[test]
    fn unreduced_control_id_and_siblings_are_rejected_before_stark_verify() {
        let proof_offset = 14 + EXPECTED_SEAL_WORDS * 4;
        let mut bytes = proof_shell();
        bytes[proof_offset..proof_offset + 4].copy_from_slice(&0x7800_0001u32.to_le_bytes());
        assert!(matches!(
            CanonicalProof::decode(&bytes),
            Err(VerifierError::NonCanonicalFieldElement { digest: "control_id", .. })
        ));

        let digest_offset = proof_offset + 64 + 4 + 1;
        let mut bytes = proof_shell();
        bytes[digest_offset..digest_offset + 4].copy_from_slice(&0x7800_0001u32.to_le_bytes());
        assert!(matches!(
            CanonicalProof::decode(&bytes),
            Err(VerifierError::NonCanonicalFieldElement { digest: "control proof digest", .. })
        ));
    }

    #[test]
    fn in_memory_unreduced_fields_are_rejected_by_validate_shape() {
        let bad = Digest::new([0x7800_0001, 0, 0, 0, 0, 0, 0, 0]);
        let good = Digest::new([0; 8]);
        let proof = CanonicalProof {
            seal: vec![0u32; EXPECTED_SEAL_WORDS].into_boxed_slice(),
            control_id: bad,
            claim_digest: good,
            control_inclusion_proof: MerkleProof {
                index: 0,
                digests: vec![good; ALLOWED_CODE_MERKLE_DEPTH],
            },
        };
        assert!(matches!(proof.validate_shape(), Err(VerifierError::NonCanonicalFieldElement { .. })));
    }
}

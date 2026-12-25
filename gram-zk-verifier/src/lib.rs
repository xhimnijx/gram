//! Hardened standalone verifier for the Gram Tier-T research proof profile.
//!
//! The consensus entry point is [`verify_canonical`]. It verifies one
//! self-contained canonical proof against:
//!
//! - the caller's trusted RISC Zero guest image ID (`[u32; 8]`), and
//! - the complete canonical statement bytes, which are bound byte-for-byte as
//!   the journal.
//!
//! The proof format is a fixed-width binary grammar defined in `canonical.rs`.
//! No bincode, CBOR, JSON, MessagePack, `ReceiptMetadata`, or caller-selected
//! hash suite participates in consensus verification.
//!
//! This crate directly uses `risc0-zkp`, `risc0-circuit-recursion`, and
//! `risc0-binfmt`; it does not depend on `risc0-zkvm`, `risc0-groth16`,
//! `ark-*`, `rzup`, or `rsa`.

mod canonical;
mod claim;
mod merkle;
mod succinct;

pub use canonical::{
    verify_canonical, CanonicalProof, VerifierError, CANONICAL_FORMAT_VERSION,
    CANONICAL_PROOF_BYTES, CANONICAL_PROOF_MAGIC, HASH_PROFILE_POSEIDON2_BABYBEAR_V320,
    MAX_CANONICAL_PROOF_BYTES,
};
pub use claim::expected_claim_digest;
pub use merkle::{MerkleProof, ALLOWED_CODE_MERKLE_DEPTH};
pub use succinct::{
    expected_verifier_parameters_digest, SuccinctReceiptVerifierParameters, EXPECTED_SEAL_WORDS,
    RECURSION_PO2,
};

pub use risc0_circuit_recursion::control_id::ALLOWED_CONTROL_ROOT;
pub use risc0_zkp::core::digest::Digest;

/// SHA-256 of arbitrary statement/journal bytes using the same RISC Zero SHA
/// implementation as `ReceiptClaim` journal hashing.
pub fn journal_digest(statement: &[u8]) -> Digest {
    use risc0_zkp::core::hash::sha::{Impl, Sha256};
    *Impl::hash_bytes(statement)
}

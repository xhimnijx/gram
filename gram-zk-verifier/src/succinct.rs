// Derived from RISC Zero `risc0-zkvm` v3.2.0 `src/receipt/succinct.rs`.
// Copyright 2026 RISC Zero, Inc. Licensed under Apache-2.0.
//
// This is a verifier-only port. It uses `risc0-circuit-recursion` (circuit
// metadata/control IDs), `risc0-zkp` (FRI/STARK verification), and
// `risc0-binfmt` (claim transcript helpers) directly. It does not depend on
// `risc0-zkvm`, `risc0-groth16`, `ark-*`, or `rzup`.

use std::collections::VecDeque;

use risc0_binfmt::{read_sha_halfs, tagged_struct, Digestible};
use risc0_circuit_recursion::{control_id::ALLOWED_CONTROL_ROOT, CircuitImpl, CIRCUIT};
use risc0_core::field::baby_bear::BabyBearElem;
use risc0_zkp::{
    adapter::{CircuitInfo, ProtocolInfo, PROOF_SYSTEM_INFO},
    core::{
        digest::Digest,
        hash::{poseidon2::Poseidon2HashSuite, sha::Sha256},
    },
    verify::VerificationError,
};

use crate::merkle::{MerkleProof, ALLOWED_CODE_MERKLE_DEPTH};

/// Every recursion program uses a fixed 2^18-row trace.
pub const RECURSION_PO2: usize = 18;

/// The exact number of `u32` words in a RISC Zero v3.2.0 Poseidon2 succinct
/// recursion seal at `RECURSION_PO2 = 18` with the default 50 FRI queries.
///
/// This is fixed by the pinned circuit/hash suite and is enforced by Gram's
/// canonical proof codec. The value matches both public v3.2.0 vectors.
pub const EXPECTED_SEAL_WORDS: usize = 55_667;

/// The pinned default succinct verifier parameters from RISC Zero v3.2.0.
///
/// `control_root` is the precomputed Poseidon2 root over the default allowed
/// recursion-program set (po2 max 22). `SuccinctReceiptVerifierParameters::default()`
/// upstream uses exactly this value and `inner_control_root: None`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuccinctReceiptVerifierParameters {
    pub control_root: Digest,
    pub inner_control_root: Option<Digest>,
    pub proof_system_info: ProtocolInfo,
    pub circuit_info: ProtocolInfo,
}

impl SuccinctReceiptVerifierParameters {
    /// Parameters for the default v3.2.0 succinct verifier.
    pub fn pinned() -> Self {
        Self {
            control_root: ALLOWED_CONTROL_ROOT,
            inner_control_root: None,
            proof_system_info: PROOF_SYSTEM_INFO,
            circuit_info: CircuitImpl::CIRCUIT_INFO,
        }
    }
}

impl Digestible for SuccinctReceiptVerifierParameters {
    fn digest<S: Sha256>(&self) -> Digest {
        tagged_struct::<S>(
            "risc0.SuccinctReceiptVerifierParameters",
            &[
                self.control_root,
                self.inner_control_root.unwrap_or(self.control_root),
                *S::hash_bytes(&self.proof_system_info.0),
                *S::hash_bytes(&self.circuit_info.0),
            ],
            &[],
        )
    }
}

/// SHA-256 fingerprint of the pinned verifier parameters. This value is fixed
/// for the canonical format version/hash-profile ID and is not carried on the
/// wire or selected from receipt metadata.
pub fn expected_verifier_parameters_digest() -> Digest {
    use risc0_zkp::core::hash::sha::Impl;
    SuccinctReceiptVerifierParameters::pinned().digest::<Impl>()
}

/// Verify the three sealed succinct-receipt fields and their control inclusion
/// path against compile-time pinned RISC Zero v3.2.0 Poseidon2 parameters.
///
/// The wire/decoder layer must already have checked the exact fixed lengths.
/// This function repeats the structural checks defensively so an in-memory
/// `CanonicalProof` cannot bypass them by mutating public fields.
pub(crate) fn verify_pinned_succinct(
    seal: &[u32],
    declared_control_id: &Digest,
    declared_claim_digest: &Digest,
    control_inclusion_proof: &MerkleProof,
) -> Result<(), VerificationError> {
    if seal.len() != EXPECTED_SEAL_WORDS
        || control_inclusion_proof.digests.len() != ALLOWED_CODE_MERKLE_DEPTH
        || control_inclusion_proof.index >= (1u32 << ALLOWED_CODE_MERKLE_DEPTH)
    {
        return Err(VerificationError::ReceiptFormatError);
    }

    let params = SuccinctReceiptVerifierParameters::pinned();

    // The default v3.2.0 succinct prover emits exactly this suite. There is no
    // caller-selectable hash suite and no `hashfn` string in Gram's wire proof.
    let suite = Poseidon2HashSuite::new_suite();

    let check_code = |po2: u32, control_id: &Digest| -> Result<(), VerificationError> {
        // Recursion programs have a fixed trace size. A different po2 is not
        // the pinned recursion circuit.
        if po2 as usize != RECURSION_PO2 {
            return Err(VerificationError::InvalidProof);
        }

        // Bind the control ID decoded from the verified seal to the proof's
        // declared control ID.
        if control_id != declared_control_id {
            return Err(VerificationError::ControlVerificationError {
                control_id: *control_id,
            });
        }

        // The control ID must be a leaf of the allowed-control tree whose root
        // is pinned in the verifier parameters.
        if !control_inclusion_proof.verify(control_id, &params.control_root, &suite) {
            return Err(VerificationError::ControlVerificationError {
                control_id: *control_id,
            });
        }
        Ok(())
    };

    // FRI/STARK verification over the recursion circuit. This authenticates
    // the output globals (control root and claim digest) extracted below.
    risc0_zkp::verify::verify(&CIRCUIT, &suite, seal, check_code)?;

    // Extract the output globals from the authenticated seal.
    let output_elems: &[BabyBearElem] =
        bytemuck::checked::cast_slice(&seal[..CircuitImpl::OUTPUT_SIZE]);
    let mut seal_claim: VecDeque<u32> = output_elems.iter().map(|elem| elem.as_u32()).collect();

    // The recursion program output slot is 16 words. Poseidon2 digests use
    // 8 field elements padded at odd positions to fill that slot.
    let control_root: Digest = seal_claim
        .drain(0..16)
        .enumerate()
        .filter_map(|(i, word)| (i & 1 == 0).then_some(word))
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| VerificationError::ReceiptFormatError)?;

    if control_root != params.inner_control_root.unwrap_or(params.control_root) {
        return Err(VerificationError::ControlVerificationError {
            control_id: control_root,
        });
    }

    // The authenticated SHA-256 output digest must equal the declared claim
    // digest. The outer adapter separately binds that digest to the trusted
    // image ID and the caller's complete canonical statement bytes.
    let output_hash =
        read_sha_halfs(&mut seal_claim).map_err(|_| VerificationError::ReceiptFormatError)?;
    if output_hash != *declared_claim_digest {
        return Err(VerificationError::JournalDigestMismatch);
    }

    Ok(())
}

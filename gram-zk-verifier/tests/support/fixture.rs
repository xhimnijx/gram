//! Fixture-only CBOR reader for the public zkVerify RISC Zero v3.2.0 vectors.
//!
//! This module deliberately lives under `tests/`, not `src/`. The production
//! consensus path only accepts the fixed-width Gram canonical proof format.

use gram_zk_verifier::{
    expected_claim_digest, expected_verifier_parameters_digest, CanonicalProof, Digest,
    MerkleProof, ALLOWED_CODE_MERKLE_DEPTH, EXPECTED_SEAL_WORDS,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct FixtureReceipt {
    inner: FixtureInnerReceipt,
    journal: FixtureJournal,
}

#[derive(Deserialize)]
enum FixtureInnerReceipt {
    Succinct(FixtureSuccinctReceipt),
}

#[derive(Deserialize)]
struct FixtureSuccinctReceipt {
    seal: Vec<u32>,
    control_id: Digest,
    // The production verifier recomputes the exact successful claim digest
    // from the trusted image ID and statement bytes. The fixture claim is not
    // trusted or ingested by any consensus code path.
    #[serde(rename = "claim")]
    _claim: serde::de::IgnoredAny,
    hashfn: String,
    verifier_parameters: Digest,
    control_inclusion_proof: FixtureMerkleProof,
}

#[derive(Deserialize)]
struct FixtureJournal {
    bytes: Vec<u8>,
}

#[derive(Deserialize)]
struct FixtureMerkleProof {
    index: u32,
    digests: Vec<Digest>,
}

/// Public zkVerify image ID / RISC Zero verification key, eight little-endian
/// words. Same value as `d415...adfa` in the fixture README.
pub const ZKVERIFY_V3_2_0_IMAGE_ID: [u32; 8] = [
    3_180_991_956,
    521_108_631,
    3_053_741_078,
    4_159_630_217,
    2_406_751_594,
    2_933_448_115,
    1_432_281_871,
    4_205_670_294,
];

pub const ZKVERIFY_V3_2_0_IMAGE_ID_HEX: &str =
    "d4159abd977c0f1f166404b689ebeef76a1d748fb3ddd8ae0fe35e55966fadfa";

/// Decoded genuine public fixture plus its converted canonical Gram proof.
pub struct FixtureProof {
    pub canonical: CanonicalProof,
    pub canonical_bytes: Vec<u8>,
    pub statement: Vec<u8>,
}

/// Decode one public `InnerReceipt::Succinct` CBOR fixture, validate its
/// unauthenticated profile envelope, and convert its authenticated proof
/// material into the Gram canonical v1 proof.
pub fn load_zkverify_fixture(cbor_bytes: &[u8]) -> FixtureProof {
    let receipt: FixtureReceipt =
        ciborium::from_reader(cbor_bytes).expect("decode genuine CBOR fixture");
    let FixtureInnerReceipt::Succinct(inner) = receipt.inner;

    assert_eq!(inner.hashfn, "poseidon2");
    assert_eq!(
        inner.verifier_parameters,
        expected_verifier_parameters_digest(),
        "fixture must use the pinned default v3.2.0 succinct verifier parameters"
    );
    assert_eq!(inner.seal.len(), EXPECTED_SEAL_WORDS);
    assert_eq!(
        inner.control_inclusion_proof.digests.len(),
        ALLOWED_CODE_MERKLE_DEPTH
    );
    assert!(inner.control_inclusion_proof.index < (1 << ALLOWED_CODE_MERKLE_DEPTH));

    let statement = receipt.journal.bytes;
    let claim_digest = expected_claim_digest(ZKVERIFY_V3_2_0_IMAGE_ID, &statement);
    let canonical = CanonicalProof {
        seal: inner.seal.into_boxed_slice(),
        control_id: inner.control_id,
        claim_digest,
        control_inclusion_proof: MerkleProof {
            index: inner.control_inclusion_proof.index,
            digests: inner.control_inclusion_proof.digests,
        },
    };
    let canonical_bytes = canonical
        .encode()
        .expect("fixture converts to canonical proof");
    FixtureProof {
        canonical,
        canonical_bytes,
        statement,
    }
}

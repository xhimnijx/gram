mod support;

use gram_zk_verifier::{
    expected_claim_digest, expected_verifier_parameters_digest, verify_canonical, CanonicalProof,
    VerifierError, ALLOWED_CONTROL_ROOT, CANONICAL_FORMAT_VERSION, CANONICAL_PROOF_BYTES,
    CANONICAL_PROOF_MAGIC, EXPECTED_SEAL_WORDS, HASH_PROFILE_POSEIDON2_BABYBEAR_V320,
    MAX_CANONICAL_PROOF_BYTES,
};
use support::fixture::{
    load_zkverify_fixture, FixtureProof, ZKVERIFY_V3_2_0_IMAGE_ID, ZKVERIFY_V3_2_0_IMAGE_ID_HEX,
};

const FIXTURE_SUCCINCT_16: &[u8] = include_bytes!("fixtures/zkverify-3.2.0-succinct_16.cbor");
const FIXTURE_SUCCINCT_22: &[u8] = include_bytes!("fixtures/zkverify-3.2.0-succinct_22.cbor");

const VERSION_OFFSET: usize = 8;
const PROFILE_OFFSET: usize = 9;
const SEAL_WORD_COUNT_OFFSET: usize = 10;
const SEAL_OFFSET: usize = 14;
const SEAL_BYTES: usize = EXPECTED_SEAL_WORDS * 4;
const CONTROL_ID_OFFSET: usize = SEAL_OFFSET + SEAL_BYTES;
const CLAIM_DIGEST_OFFSET: usize = CONTROL_ID_OFFSET + 32;
const CONTROL_PROOF_INDEX_OFFSET: usize = CLAIM_DIGEST_OFFSET + 32;
const CONTROL_PROOF_DEPTH_OFFSET: usize = CONTROL_PROOF_INDEX_OFFSET + 4;
const CONTROL_PROOF_DIGESTS_OFFSET: usize = CONTROL_PROOF_DEPTH_OFFSET + 1;

fn fixture_16() -> FixtureProof {
    load_zkverify_fixture(FIXTURE_SUCCINCT_16)
}

fn set_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn assert_rejected_for_mutation(position: usize, expected_proof: &[u8], statement: &[u8]) {
    let mut mutated = expected_proof.to_vec();
    mutated[position] ^= 0x01;
    let result = verify_canonical(ZKVERIFY_V3_2_0_IMAGE_ID, statement, &mutated);
    assert!(
        result.is_err(),
        "mutation at canonical byte {position} was unexpectedly accepted"
    );
}

#[test]
fn pinned_profile_constants_match_upstream_and_canonical_spec() {
    assert_eq!(CANONICAL_PROOF_BYTES, 223_007);
    assert_eq!(MAX_CANONICAL_PROOF_BYTES, 524_288);
    assert_eq!(CANONICAL_FORMAT_VERSION, 1);
    assert_eq!(HASH_PROFILE_POSEIDON2_BABYBEAR_V320, 1);
    assert_eq!(&CANONICAL_PROOF_MAGIC, b"GRAMZKP\0");
    assert_eq!(EXPECTED_SEAL_WORDS, 55_667);
    assert_eq!(CONTROL_PROOF_DIGESTS_OFFSET + 8 * 32, CANONICAL_PROOF_BYTES);
    assert_eq!(
        expected_verifier_parameters_digest().to_string(),
        "d6f799c1857ba2e9471f6eaae59ddea2e2763c2cc9489429ae4ef10b073dd5c2"
    );
    assert_eq!(
        ALLOWED_CONTROL_ROOT.to_string(),
        "361e9e5b78c94f38bce5bb51b4c8c0464ade2e6b1a57500bb857a33443d0d775"
    );
    assert_eq!(
        ZKVERIFY_V3_2_0_IMAGE_ID_HEX,
        "d4159abd977c0f1f166404b689ebeef76a1d748fb3ddd8ae0fe35e55966fadfa"
    );
}

#[test]
fn both_genuine_v3_2_0_fixtures_convert_and_verify_as_canonical_proofs() {
    for (label, raw, expected_statement) in [
        (
            "succinct_16",
            FIXTURE_SUCCINCT_16,
            &[0x3f, 0x40, 0, 0, 0, 0, 0, 0][..],
        ),
        (
            "succinct_22",
            FIXTURE_SUCCINCT_22,
            &[0x27, 0x00, 0x3c, 0, 0, 0, 0, 0][..],
        ),
    ] {
        let fixture = load_zkverify_fixture(raw);
        assert_eq!(fixture.statement, expected_statement, "{label}");
        assert_eq!(fixture.canonical.seal.len(), EXPECTED_SEAL_WORDS, "{label}");
        assert_eq!(
            fixture.canonical_bytes.len(),
            CANONICAL_PROOF_BYTES,
            "{label}"
        );
        assert_eq!(
            CanonicalProof::decode(&fixture.canonical_bytes).unwrap(),
            fixture.canonical,
            "{label}"
        );
        verify_canonical(
            ZKVERIFY_V3_2_0_IMAGE_ID,
            &fixture.statement,
            &fixture.canonical_bytes,
        )
        .unwrap_or_else(|error| panic!("{label}: {error:?}: {error}"));
        fixture
            .canonical
            .verify(ZKVERIFY_V3_2_0_IMAGE_ID, &fixture.statement)
            .unwrap_or_else(|error| panic!("{label} in-memory verify: {error:?}: {error}"));
    }
}

#[test]
fn canonical_wire_layout_is_exactly_the_documented_grammar() {
    let fixture = fixture_16();
    let bytes = &fixture.canonical_bytes;
    assert_eq!(bytes.len(), 223_007);
    assert_eq!(&bytes[0..8], b"GRAMZKP\0");
    assert_eq!(bytes[VERSION_OFFSET], 1);
    assert_eq!(bytes[PROFILE_OFFSET], 1);
    assert_eq!(
        u32::from_le_bytes(
            bytes[SEAL_WORD_COUNT_OFFSET..SEAL_WORD_COUNT_OFFSET + 4]
                .try_into()
                .unwrap()
        ),
        55_667
    );
    assert_eq!(
        &bytes[SEAL_OFFSET..SEAL_OFFSET + 4],
        &fixture.canonical.seal[0].to_le_bytes()
    );
    assert_eq!(
        &bytes[SEAL_OFFSET + SEAL_BYTES - 4..SEAL_OFFSET + SEAL_BYTES],
        &fixture.canonical.seal[EXPECTED_SEAL_WORDS - 1].to_le_bytes()
    );
    assert_eq!(
        &bytes[CONTROL_ID_OFFSET..CONTROL_ID_OFFSET + 32],
        fixture.canonical.control_id.as_bytes()
    );
    assert_eq!(
        &bytes[CLAIM_DIGEST_OFFSET..CLAIM_DIGEST_OFFSET + 32],
        fixture.canonical.claim_digest.as_bytes()
    );
    assert_eq!(
        u32::from_le_bytes(
            bytes[CONTROL_PROOF_INDEX_OFFSET..CONTROL_PROOF_INDEX_OFFSET + 4]
                .try_into()
                .unwrap()
        ),
        fixture.canonical.control_inclusion_proof.index
    );
    assert_eq!(bytes[CONTROL_PROOF_DEPTH_OFFSET], 8);
    assert_eq!(
        &bytes[CONTROL_PROOF_DIGESTS_OFFSET..CANONICAL_PROOF_BYTES],
        {
            let mut encoded = Vec::new();
            for digest in &fixture.canonical.control_inclusion_proof.digests {
                encoded.extend_from_slice(digest.as_bytes());
            }
            encoded
        }
        .as_slice()
    );
    // Re-encoding the decoded value must be byte-for-byte deterministic.
    assert_eq!(fixture.canonical.encode().unwrap(), *bytes);
}

#[test]
fn genuine_fixtures_report_exact_canonical_size() {
    use risc0_zkp::core::hash::sha::{Impl, Sha256};
    for (label, raw) in [
        ("zkverify-v3.2.0-succinct_16", FIXTURE_SUCCINCT_16),
        ("zkverify-v3.2.0-succinct_22", FIXTURE_SUCCINCT_22),
    ] {
        let fixture = load_zkverify_fixture(raw);
        let digest = Impl::hash_bytes(&fixture.canonical_bytes);
        println!(
            "fixture={label} cbor_bytes={} canonical_bytes={} canonical_sha256={} statement_bytes={} image_id_hex={}",
            raw.len(),
            fixture.canonical_bytes.len(),
            digest,
            fixture.statement.len(),
            ZKVERIFY_V3_2_0_IMAGE_ID_HEX,
        );
    }
}

#[test]
fn wrong_image_and_statement_bytes_are_rejected_by_claim_binding() {
    let fixture = fixture_16();

    let mut wrong_image = ZKVERIFY_V3_2_0_IMAGE_ID;
    wrong_image[0] ^= 1;
    assert!(matches!(
        verify_canonical(wrong_image, &fixture.statement, &fixture.canonical_bytes),
        Err(VerifierError::ClaimDigestMismatch { .. })
    ));

    let mut changed_statement = fixture.statement.clone();
    changed_statement[0] ^= 1;
    assert!(matches!(
        verify_canonical(
            ZKVERIFY_V3_2_0_IMAGE_ID,
            &changed_statement,
            &fixture.canonical_bytes
        ),
        Err(VerifierError::ClaimDigestMismatch { .. })
    ));

    let mut appended_statement = fixture.statement.clone();
    appended_statement.push(0);
    assert!(matches!(
        verify_canonical(
            ZKVERIFY_V3_2_0_IMAGE_ID,
            &appended_statement,
            &fixture.canonical_bytes
        ),
        Err(VerifierError::ClaimDigestMismatch { .. })
    ));

    assert_ne!(
        expected_claim_digest(ZKVERIFY_V3_2_0_IMAGE_ID, &fixture.statement),
        expected_claim_digest(ZKVERIFY_V3_2_0_IMAGE_ID, &changed_statement)
    );
}

#[test]
fn canonical_decoder_rejects_raw_fixture_codec_bytes() {
    // The public CBOR file is 278,927 bytes; it must never be accepted as a
    // canonical proof even though it is below the 512 KiB ceiling.
    assert!(matches!(
        verify_canonical(
            ZKVERIFY_V3_2_0_IMAGE_ID,
            &[0x3f, 0x40, 0, 0, 0, 0, 0, 0],
            FIXTURE_SUCCINCT_16
        ),
        Err(VerifierError::InvalidCanonicalLength {
            expected: 223_007,
            actual: 278_927
        })
    ));
}

#[test]
fn mutating_every_header_or_tail_byte_is_rejected() {
    let fixture = fixture_16();
    let mut checked = 0usize;

    // Header and fixed-length/version/profile/seal-length fields.
    for position in 0..SEAL_OFFSET {
        assert_rejected_for_mutation(position, &fixture.canonical_bytes, &fixture.statement);
        checked += 1;
    }
    // Control ID, claim digest, inclusion index, depth, all 256 sibling bytes.
    for position in CONTROL_ID_OFFSET..CANONICAL_PROOF_BYTES {
        assert_rejected_for_mutation(position, &fixture.canonical_bytes, &fixture.statement);
        checked += 1;
    }

    assert_eq!(
        checked,
        SEAL_OFFSET + (CANONICAL_PROOF_BYTES - CONTROL_ID_OFFSET)
    );
    assert_eq!(checked, 339);
}

#[test]
fn representative_seal_word_mutations_are_rejected_by_stark_verification() {
    let fixture = fixture_16();
    let mut positions = vec![
        SEAL_OFFSET,
        SEAL_OFFSET + 1,
        SEAL_OFFSET + SEAL_BYTES - 1,
        SEAL_OFFSET + SEAL_BYTES - 2,
    ];
    // Deterministic spread across the whole seal. Every sampled mutation stays
    // structurally valid, so this exercises the actual STARK/control binding
    // rather than only the fixed-width decoder.
    for i in 0..32usize {
        let offset = (i * SEAL_BYTES) / 32 + 17;
        assert!(offset < SEAL_BYTES);
        positions.push(SEAL_OFFSET + offset);
    }
    positions.sort_unstable();
    positions.dedup();
    assert!(positions.len() >= 32);

    for position in positions {
        let mut mutated = fixture.canonical_bytes.clone();
        mutated[position] ^= 0x01;
        let error = verify_canonical(ZKVERIFY_V3_2_0_IMAGE_ID, &fixture.statement, &mutated)
            .expect_err("mutated seal word must not verify");
        assert!(
            matches!(error, VerifierError::Proof(_)),
            "canonical byte {position}: expected proof error, got {error:?}"
        );
    }
}

#[test]
fn noncanonical_lengths_versions_profiles_and_indices_are_rejected() {
    let fixture = fixture_16();
    let base = &fixture.canonical_bytes;
    let statement = &fixture.statement;

    for actual in [0usize, 1, 13, 14, 223_006] {
        let bytes = vec![0u8; actual];
        assert!(matches!(
            verify_canonical(ZKVERIFY_V3_2_0_IMAGE_ID, statement, &bytes),
            Err(VerifierError::InvalidCanonicalLength {
                expected: 223_007,
                actual: got
            }) if got == actual
        ));
    }

    let mut trailing = base.clone();
    trailing.push(0);
    assert!(matches!(
        verify_canonical(ZKVERIFY_V3_2_0_IMAGE_ID, statement, &trailing),
        Err(VerifierError::InvalidCanonicalLength {
            expected: 223_007,
            actual: 223_008
        })
    ));

    for extra in [1usize, 16, 4096] {
        let mut trailing = base.clone();
        trailing.resize(base.len() + extra, 0xa5);
        assert!(matches!(
            verify_canonical(ZKVERIFY_V3_2_0_IMAGE_ID, statement, &trailing),
            Err(VerifierError::InvalidCanonicalLength { .. })
        ));
    }

    let oversized = vec![0u8; MAX_CANONICAL_PROOF_BYTES + 1];
    assert!(matches!(
        verify_canonical(ZKVERIFY_V3_2_0_IMAGE_ID, statement, &oversized),
        Err(VerifierError::ProofTooLarge {
            actual: 524_289,
            max: 524_288
        })
    ));

    for position in 0..8 {
        let mut bytes = base.clone();
        bytes[position] ^= 0x80;
        assert!(matches!(
            CanonicalProof::decode(&bytes),
            Err(VerifierError::InvalidMagic)
        ));
    }

    let mut wrong_version = base.clone();
    wrong_version[VERSION_OFFSET] = 2;
    assert!(matches!(
        CanonicalProof::decode(&wrong_version),
        Err(VerifierError::UnsupportedFormatVersion { found: 2 })
    ));

    let mut wrong_profile = base.clone();
    wrong_profile[PROFILE_OFFSET] = 2;
    assert!(matches!(
        CanonicalProof::decode(&wrong_profile),
        Err(VerifierError::UnsupportedHashProfile { found: 2 })
    ));

    for found in [0u32, 55_666, 55_668, u32::MAX] {
        let mut bytes = base.clone();
        set_u32(&mut bytes, SEAL_WORD_COUNT_OFFSET, found);
        assert!(matches!(
            CanonicalProof::decode(&bytes),
            Err(VerifierError::NonCanonicalSealWordCount { expected: 55_667, found: got })
                if got as u32 == found
        ));
    }

    for found in [0u8, 7, 9, 255] {
        let mut bytes = base.clone();
        bytes[CONTROL_PROOF_DEPTH_OFFSET] = found;
        assert!(matches!(
            CanonicalProof::decode(&bytes),
            Err(VerifierError::NonCanonicalControlProofDepth { expected: 8, found: got })
                if got == found as usize
        ));
    }

    for index in [256u32, 257, 0xffff_ffff] {
        let mut bytes = base.clone();
        set_u32(&mut bytes, CONTROL_PROOF_INDEX_OFFSET, index);
        assert!(matches!(
            CanonicalProof::decode(&bytes),
            Err(VerifierError::ControlProofIndexOutOfRange { index: got, depth: 8 })
                if got == index
        ));
    }
}

#[test]
fn in_memory_public_field_shape_changes_cannot_bypass_validation() {
    let fixture = fixture_16();

    let mut bad_seal = fixture.canonical.clone();
    bad_seal.seal = vec![0u32; EXPECTED_SEAL_WORDS - 1].into_boxed_slice();
    assert!(matches!(
        bad_seal.verify(ZKVERIFY_V3_2_0_IMAGE_ID, &fixture.statement),
        Err(VerifierError::NonCanonicalSealWordCount {
            expected: 55_667,
            found: 55_666
        })
    ));
    assert!(matches!(
        bad_seal.encode(),
        Err(VerifierError::NonCanonicalSealWordCount { .. })
    ));

    let mut bad_depth = fixture.canonical.clone();
    bad_depth.control_inclusion_proof.digests.pop();
    assert!(matches!(
        bad_depth.verify(ZKVERIFY_V3_2_0_IMAGE_ID, &fixture.statement),
        Err(VerifierError::NonCanonicalControlProofDepth {
            expected: 8,
            found: 7
        })
    ));
    assert!(matches!(
        bad_depth.encode(),
        Err(VerifierError::NonCanonicalControlProofDepth { .. })
    ));

    let mut bad_index = fixture.canonical.clone();
    bad_index.control_inclusion_proof.index = 256;
    assert!(matches!(
        bad_index.verify(ZKVERIFY_V3_2_0_IMAGE_ID, &fixture.statement),
        Err(VerifierError::ControlProofIndexOutOfRange {
            index: 256,
            depth: 8
        })
    ));
    assert!(matches!(
        bad_index.encode(),
        Err(VerifierError::ControlProofIndexOutOfRange { .. })
    ));
}

//! Production hiding PCS configuration.
//!
//! `HidingFriPcs` wraps the trace/quotient MMCS and the FRI folding MMCS.
//! Both are hiding Merkle-tree commitments: the input MMCS is a
//! `MerkleTreeHidingMmcs<KoalaBear, u64, Sha512Hash, ..., StdRng, 2, 8, 4>`
//! and the FRI folding MMCS is `ExtensionMmcs<KoalaBear, Challenge, _>` over
//! a second, independently OS-seeded instance of that same hiding MMCS.
//! `HidingFriPcs` itself does not enforce that either MMCS hides, so the
//! constructor below checks the concrete MMCS types at runtime (TypeId) and
//! every FRI parameter is a frozen constant of this module.

use core::any::TypeId;

use p3_commit::{ExtensionMmcs, Pcs, UnivariateStarkPcs};
use p3_dft::Radix2Dit;
use p3_field::extension::BinomialExtensionField;
use p3_field::BasedVectorSpace;
use p3_fri::{FriParameters, HidingFriPcs};
use p3_koala_bear::KoalaBear;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::CompressionFunctionFromHasher;
use p3_uni_stark::StarkConfig;
use rand::rngs::{StdRng, SysRng};
use rand::SeedableRng;

use crate::hash::{new_statement_challenger, Sha512Hash, SpendChallenger, DIGEST_ELEMS};

pub type Val = KoalaBear;
pub type Challenge = BinomialExtensionField<Val, 4>;

/// Number of random codewords added to each private committed matrix.
pub const NUM_RANDOM_CODEWORDS: usize = 4;
pub const LOG_BLOWUP: usize = 3;
pub const LOG_FINAL_POLY_LEN: usize = 0;
pub const MAX_LOG_ARITY: usize = 1;
pub const NUM_QUERIES: usize = 40;
pub const BATCH_PROOF_OF_WORK_BITS: usize = 20;
pub const COMMIT_PROOF_OF_WORK_BITS: usize = 20;
pub const QUERY_PROOF_OF_WORK_BITS: usize = 20;

/// Salt elements for the base-field hiding MMCS: 4 x 31 = 124 bits.
pub const SALT_ELEMS: usize = 4;
/// Merkle cap heights are 0 (one root digest) for both MMCSes. With 40
/// queries, a higher cap adds more commitment digests than it saves in
/// pruned multi-opening paths for these tree depths.
pub const CAP_HEIGHT_INPUT: usize = 0;
pub const CAP_HEIGHT_FRI: usize = 0;

pub type SpendCompress = CompressionFunctionFromHasher<Sha512Hash, 2, DIGEST_ELEMS>;
pub type ValMmcs = MerkleTreeHidingMmcs<
    Val,
    u64,
    Sha512Hash,
    SpendCompress,
    StdRng,
    2,
    DIGEST_ELEMS,
    SALT_ELEMS,
>;
pub type FriMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
pub type Dft = Radix2Dit<Val>;
/// The production hiding PCS (kept private; constructed only via checked helpers).
pub(crate) type SpendPcs = HidingFriPcs<Val, Dft, ValMmcs, FriMmcs, StdRng>;
pub type SpendConfig = StarkConfig<SpendPcs, Challenge, SpendChallenger>;
pub type PcsProof = <SpendPcs as Pcs<Challenge, SpendChallenger>>::Proof;
pub type PcsCommitment = <SpendPcs as Pcs<Challenge, SpendChallenger>>::Commitment;
pub type PcsProverData = <SpendPcs as Pcs<Challenge, SpendChallenger>>::ProverData;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidingConfigFingerprint {
    pub num_random_codewords: usize,
    pub log_blowup: usize,
    pub log_final_poly_len: usize,
    pub max_log_arity: usize,
    pub num_queries: usize,
    pub batch_pow_bits: usize,
    pub commit_pow_bits: usize,
    pub query_pow_bits: usize,
    pub salt_elems: usize,
    pub cap_height_input: usize,
    pub cap_height_fri: usize,
    /// Base-field leaf hash of the input trace/quotient MMCS.
    pub input_mmcs_is_hiding_merkle_tree: bool,
    /// FRI folding MMCS is an extension lift of a hiding Merkle tree.
    pub fri_mmcs_is_hiding_merkle_tree: bool,
}

pub const FINGERPRINT: HidingConfigFingerprint = HidingConfigFingerprint {
    num_random_codewords: NUM_RANDOM_CODEWORDS,
    log_blowup: LOG_BLOWUP,
    log_final_poly_len: LOG_FINAL_POLY_LEN,
    max_log_arity: MAX_LOG_ARITY,
    num_queries: NUM_QUERIES,
    batch_pow_bits: BATCH_PROOF_OF_WORK_BITS,
    commit_pow_bits: COMMIT_PROOF_OF_WORK_BITS,
    query_pow_bits: QUERY_PROOF_OF_WORK_BITS,
    salt_elems: SALT_ELEMS,
    cap_height_input: CAP_HEIGHT_INPUT,
    cap_height_fri: CAP_HEIGHT_FRI,
    input_mmcs_is_hiding_merkle_tree: true,
    fri_mmcs_is_hiding_merkle_tree: true,
};

fn os_rng() -> StdRng {
    StdRng::try_from_rng(&mut SysRng).expect("OS CSPRNG must seed the proving RNG")
}

type ExpectedValMmcs = MerkleTreeHidingMmcs<
    Val,
    u64,
    Sha512Hash,
    SpendCompress,
    StdRng,
    2,
    DIGEST_ELEMS,
    SALT_ELEMS,
>;

/// Runtime assertion that the concrete generic arguments really are hiding
/// Merkle-tree MMCS types and that every frozen parameter matches. Upstream
/// `HidingFriPcs` does not enforce that either MMCS hides; this check fails
/// closed if the production aliases ever change to a non-hiding MMCS.
pub fn assert_hiding_configuration() {
    assert_eq!(
        TypeId::of::<ValMmcs>(),
        TypeId::of::<ExpectedValMmcs>(),
        "input MMCS must be MerkleTreeHidingMmcs"
    );
    assert_eq!(
        TypeId::of::<ValMmcs>(),
        TypeId::of::<<FriMmcs as ExtensionMmcsMarker>::Inner>(),
        "FRI folding MMCS must wrap the same hiding Merkle-tree MMCS"
    );
    assert_eq!(
        TypeId::of::<SpendPcs>(),
        TypeId::of::<HidingFriPcs<Val, Dft, ExpectedValMmcs, ExtensionMmcs<Val, Challenge, ExpectedValMmcs>, StdRng>>(),
        "PCS must be HidingFriPcs over the hiding MMCSes"
    );
    assert_eq!(NUM_RANDOM_CODEWORDS, 4);
    assert!(NUM_RANDOM_CODEWORDS >= <Challenge as BasedVectorSpace<Val>>::DIMENSION);
    assert_eq!(LOG_BLOWUP, 3);
    assert_eq!(LOG_FINAL_POLY_LEN, 0);
    assert_eq!(MAX_LOG_ARITY, 1);
    assert_eq!(NUM_QUERIES, 40);
    assert_eq!(BATCH_PROOF_OF_WORK_BITS, 20);
    assert_eq!(COMMIT_PROOF_OF_WORK_BITS, 20);
    assert_eq!(QUERY_PROOF_OF_WORK_BITS, 20);
    assert_eq!(SALT_ELEMS, 4);
    assert!(FINGERPRINT == HidingConfigFingerprint {
        num_random_codewords: NUM_RANDOM_CODEWORDS,
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: LOG_FINAL_POLY_LEN,
        max_log_arity: MAX_LOG_ARITY,
        num_queries: NUM_QUERIES,
        batch_pow_bits: BATCH_PROOF_OF_WORK_BITS,
        commit_pow_bits: COMMIT_PROOF_OF_WORK_BITS,
        query_pow_bits: QUERY_PROOF_OF_WORK_BITS,
        salt_elems: SALT_ELEMS,
        cap_height_input: CAP_HEIGHT_INPUT,
        cap_height_fri: CAP_HEIGHT_FRI,
        input_mmcs_is_hiding_merkle_tree: true,
        fri_mmcs_is_hiding_merkle_tree: true,
    });
}

/// Local marker used only to name the FRI MMCS's inner MMCS type in the
/// runtime TypeId assertion above (avoids exposing private fields).
pub trait ExtensionMmcsMarker {
    type Inner;
}

impl<F, EF, Inner: 'static> ExtensionMmcsMarker for ExtensionMmcs<F, EF, Inner> {
    type Inner = Inner;
}

/// Build a fresh production PCS. Each call draws fresh OS CSPRNG seeds for
/// the hiding wrapper and both hiding MMCS instances; no state is cloned or
/// reused across proofs.
pub fn fresh_pcs() -> SpendPcs {
    crate::security::assert_security_floor();
    assert_hiding_configuration();
    let input_mmcs = ValMmcs::new(
        Sha512Hash,
        SpendCompress::new(Sha512Hash),
        CAP_HEIGHT_INPUT,
        os_rng(),
    );
    let fri_inner_mmcs = ValMmcs::new(
        Sha512Hash,
        SpendCompress::new(Sha512Hash),
        CAP_HEIGHT_FRI,
        os_rng(),
    );
    let fri_mmcs = ExtensionMmcs::new(fri_inner_mmcs);
    let params = FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: LOG_FINAL_POLY_LEN,
        max_log_arity: MAX_LOG_ARITY,
        num_queries: NUM_QUERIES,
        batch_proof_of_work_bits: BATCH_PROOF_OF_WORK_BITS,
        commit_proof_of_work_bits: COMMIT_PROOF_OF_WORK_BITS,
        query_proof_of_work_bits: QUERY_PROOF_OF_WORK_BITS,
        mmcs: fri_mmcs,
    };
    HidingFriPcs::new(Dft::default(), input_mmcs, params, NUM_RANDOM_CODEWORDS, os_rng())
}

pub fn fresh_config(statement_bytes: &[u8]) -> SpendConfig {
    let pcs = fresh_pcs();
    assert!(<SpendPcs as UnivariateStarkPcs<Challenge, SpendChallenger>>::ZK);
    StarkConfig::new(pcs, new_statement_challenger(statement_bytes))
}

// ---------------------------------------------------------------------------
// Minimal real HidingFriPcs vertical slice test (developed first; expanded
// by the production AIR in later modules).
// ---------------------------------------------------------------------------

#[cfg(test)]
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
#[cfg(test)]
use p3_field::PrimeCharacteristicRing;
#[cfg(test)]
use p3_matrix::dense::RowMajorMatrix;
#[cfg(test)]
use p3_uni_stark::{prove, verify};

#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub struct SliceAir;

#[cfg(test)]
impl BaseAir<Val> for SliceAir {
    fn width(&self) -> usize {
        2
    }
    fn num_public_values(&self) -> usize {
        1
    }
}

#[cfg(test)]
impl<AB: AirBuilder<F = Val>> Air<AB> for SliceAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let x = local[0];
        let y = local[1];
        let xn = next[0];
        let yn = next[1];
        // x_{i+1} = x_i^3; y_i constant across the trace.
        builder.when_transition().assert_eq(xn, x * x * x);
        builder.when_transition().assert_eq(yn, y);
        let pv0 = builder.public_values()[0];
        builder.when_first_row().assert_eq(x, pv0);
    }
}

#[cfg(test)]
pub fn prove_slice_for_tests(statement_bytes: &[u8]) -> p3_uni_stark::Proof<SpendConfig> {
    let config = fresh_config(statement_bytes);
    let air = SliceAir;
    let log_h = 7;
    let mut trace = RowMajorMatrix::new(vec![Val::ZERO; 2 << log_h], 2);
    let mut x = Val::from_u32(3);
    for r in 0..(1usize << log_h) {
        trace.values[2 * r] = x;
        trace.values[2 * r + 1] = Val::from_u32(7);
        x = x * x * x;
    }
    let pv = [Val::from_u32(3)];
    prove(&config, &air, trace, &pv).expect("slice proof")
}

#[cfg(test)]
pub fn verify_slice_for_tests(
    statement_bytes: &[u8],
    proof: &p3_uni_stark::Proof<SpendConfig>,
) -> Result<(), String> {
    let config = fresh_config(statement_bytes);
    let pv = [Val::from_u32(3)];
    verify(&config, &SliceAir, proof, &pv).map_err(|e| format!("{e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hiding_slice_real_prove_and_verify() {
        let statement = b"slice-statement-domain-test";
        let proof = prove_slice_for_tests(statement);
        verify_slice_for_tests(statement, &proof).expect("valid slice proof must verify");
        let other = b"another-statement-domain-test";
        assert!(verify_slice_for_tests(other, &proof).is_err());
    }
}

//! `p3-security` soundness breakdown for the frozen production configuration.

use std::sync::OnceLock;

use p3_air::symbolic::AirLayout;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::PrimeCharacteristicRing;
use p3_security::fri::FriRegime;
use p3_security::grinding::GrindingSites;
use p3_security::shape::{InstanceShape, StarkAirParams};
use p3_security::stark::{conjectured_security_report, proven_security_report};
use p3_uni_stark::{ConjecturedSecurity, OpeningShape, ProvenSecurity, StarkSecurityParams};

use crate::circuit::{SpendAir, NUM_PERIODIC, TRACE_HEIGHT, TRACE_LOG_HEIGHT, WIDTH};
use crate::hash::Challenge;
use crate::pcs::{
    Val, BATCH_PROOF_OF_WORK_BITS, COMMIT_PROOF_OF_WORK_BITS, LOG_BLOWUP, LOG_FINAL_POLY_LEN,
    MAX_LOG_ARITY, NUM_QUERIES, NUM_RANDOM_CODEWORDS, QUERY_PROOF_OF_WORK_BITS,
};
use crate::proof::EXPECTED_DEGREE_BITS;
use crate::types::PUBLIC_VALUES;

/// Collision resistance of the full 512-bit SHA-512 Merkle digest
/// (classical, bits). BHT quantum collision capacity is ~170 bits.
pub const OUTER_COLLISION_RESISTANCE_BITS: usize = 256;
/// log2 of the quartic extension field size (4 x 31).
pub const CHALLENGE_MODULUS_BITS: usize = 124;

#[derive(Clone, Debug)]
pub struct TermView {
    pub label: &'static str,
    pub component: Option<&'static str>,
    pub bits: f64,
}

#[derive(Clone, Debug)]
pub struct SecurityBreakdown {
    pub num_constraints: usize,
    pub max_constraint_degree: usize,
    pub num_quotient_chunks: usize,
    pub num_batched_functions: usize,
    pub conjectured_bits: usize,
    pub conjectured_terms: Vec<TermView>,
    pub proven_unique_decoding_bits: usize,
    pub proven_list_decoding_bits: usize,
    pub proven_bits: usize,
    pub proven_udr_terms: Vec<TermView>,
    pub proven_ldr_terms: Vec<TermView>,
}

fn term_views(report: &p3_security::RegimeReport) -> Vec<TermView> {
    report
        .terms()
        .iter()
        .map(|t| TermView {
            label: t.label,
            component: t.component,
            bits: t.bits.bits(),
        })
        .collect()
}

const fn fri_regime() -> FriRegime {
    FriRegime {
        log_blowup: LOG_BLOWUP,
        num_queries: NUM_QUERIES,
        log_final_poly_len: LOG_FINAL_POLY_LEN,
        max_log_arity: MAX_LOG_ARITY,
        commit_pow_bits: COMMIT_PROOF_OF_WORK_BITS,
        query_pow_bits: QUERY_PROOF_OF_WORK_BITS,
    }
}

const fn grinding_sites() -> GrindingSites {
    GrindingSites {
        out_of_domain: 0,
        batch_combination: BATCH_PROOF_OF_WORK_BITS,
        lookup_challenge: 0,
    }
}

/// Run the full p3-security conjectured and proven-regime analysis for the
/// frozen `pool_v1` AIR/PCS configuration.
pub fn security_report() -> SecurityBreakdown {
    let air = SpendAir::new();
    let layout = AirLayout {
        preprocessed_width: 0,
        main_width: WIDTH,
        num_public_values: PUBLIC_VALUES,
        num_periodic_columns: NUM_PERIODIC,
        ..Default::default()
    };
    let domain = TwoAdicMultiplicativeCoset::<Val>::new(Val::ONE, TRACE_LOG_HEIGHT).unwrap();
    let params = StarkSecurityParams::from_air::<Val, Challenge, SpendAir>(
        fri_regime(),
        &air,
        layout,
        domain,
        CHALLENGE_MODULUS_BITS,
        OUTER_COLLISION_RESISTANCE_BITS,
        2,
        OpeningShape::hiding(NUM_RANDOM_CODEWORDS),
        grinding_sites(),
    );
    debug_assert_eq!(1usize << TRACE_LOG_HEIGHT, TRACE_HEIGHT);
    let conjectured = ConjecturedSecurity::compute_from_params(&params, EXPECTED_DEGREE_BITS);
    let proven = ProvenSecurity::compute_from_proof(EXPECTED_DEGREE_BITS, &params);
    let air_shape = StarkAirParams {
        num_constraints: params.num_constraints,
        max_constraint_degree: params.air_max_constraint_degree,
        num_quotient_chunks: params.num_quotient_chunks,
        max_combo: params.max_combo,
    };
    let instance = InstanceShape {
        log_trace_length: EXPECTED_DEGREE_BITS,
        modulus_bits: CHALLENGE_MODULUS_BITS,
        collision_resistance: OUTER_COLLISION_RESISTANCE_BITS,
        num_batched_functions: params.num_batched_functions,
    };
    let creport =
        conjectured_security_report(&fri_regime(), &air_shape, &instance, &[], &grinding_sites());
    let preport =
        proven_security_report(&fri_regime(), &air_shape, &instance, &[], &grinding_sites());
    SecurityBreakdown {
        num_constraints: params.num_constraints,
        max_constraint_degree: params.air_max_constraint_degree,
        num_quotient_chunks: params.num_quotient_chunks,
        num_batched_functions: params.num_batched_functions,
        conjectured_bits: conjectured.security_bits,
        conjectured_terms: term_views(&creport),
        proven_unique_decoding_bits: proven.unique_decoding_bits,
        proven_list_decoding_bits: proven.list_decoding_bits,
        proven_bits: proven.security_bits(),
        proven_udr_terms: term_views(&preport.udr),
        proven_ldr_terms: preport.ldr.as_ref().map(term_views).unwrap_or_default(),
    }
}

/// The implementation rejects a configuration whose conjectured total is
/// below 100 bits. Cached after the first successful check.
pub(crate) fn assert_security_floor() {
    static CHECKED: OnceLock<usize> = OnceLock::new();
    let bits = *CHECKED.get_or_init(|| {
        let report = security_report();
        assert!(
            report.conjectured_bits >= 100,
            "pool_v1 configuration rejected: conjectured security {} bits < 100",
            report.conjectured_bits
        );
        report.conjectured_bits
    });
    let _ = bits;
}

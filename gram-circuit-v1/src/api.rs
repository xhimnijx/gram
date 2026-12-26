//! Public prover/verifier API for `pool_v1`.

use core::fmt;
use std::panic::AssertUnwindSafe;

use p3_uni_stark::{prove, verify};

use crate::circuit::{generate_trace_v1, SpendAir};
use crate::native::{relation_v1, RelationError, WitnessV1};
use crate::pcs::fresh_config;
use crate::proof::ProofV1;
use crate::types::{StatementError, StatementV1};

#[derive(Debug)]
pub enum ProveError {
    Statement(StatementError),
    Relation(RelationError),
    Prover(String),
}

impl fmt::Display for ProveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProveError::Statement(e) => write!(f, "invalid statement: {e}"),
            ProveError::Relation(e) => write!(f, "witness does not satisfy relation_v1: {e}"),
            ProveError::Prover(e) => write!(f, "prover failed: {e}"),
        }
    }
}
impl std::error::Error for ProveError {}

#[derive(Debug)]
pub enum VerifyError {
    Statement(StatementError),
    StatementEncode,
    Proof(String),
    VerifierPanic,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::Statement(e) => write!(f, "invalid statement: {e}"),
            VerifyError::StatementEncode => write!(f, "statement failed canonical encoding"),
            VerifyError::Proof(e) => write!(f, "proof rejected: {e}"),
            VerifyError::VerifierPanic => write!(f, "proof rejected: verifier panicked"),
        }
    }
}
impl std::error::Error for VerifyError {}

/// Prove a `pool_v1` spend. The native relation is evaluated first; an
/// invalid witness is rejected before any trace or proof is produced. A fresh
/// OS-seeded hiding PCS/challenger is built for every proof.
pub fn prove_spend_v1(
    statement: &StatementV1,
    witness: &WitnessV1,
) -> Result<ProofV1, ProveError> {
    statement.validate().map_err(ProveError::Statement)?;
    relation_v1(statement, witness).map_err(ProveError::Relation)?;
    let statement_bytes = statement.to_bytes().map_err(ProveError::Statement)?;
    let config = fresh_config(&statement_bytes);
    let air = SpendAir::new();
    let trace = generate_trace_v1(statement, witness);
    let pv = statement.public_values();
    let proof = prove(&config, &air, trace, &pv).map_err(|e| ProveError::Prover(format!("{e:?}")))?;
    Ok(ProofV1::from_p3(proof))
}

/// Verify a `pool_v1` spend: validate the statement and its invariants,
/// recompute the exact 88-element public-value vector, rebuild the SHA-512
/// Fiat-Shamir config with the canonical statement bytes absorbed first, and
/// run real Plonky3 verification. Verifier panics are converted to errors.
pub fn verify_spend_v1(statement: &StatementV1, proof: &ProofV1) -> Result<(), VerifyError> {
    statement.validate().map_err(VerifyError::Statement)?;
    let statement_bytes = statement.to_bytes().map_err(|_| VerifyError::StatementEncode)?;
    let config = fresh_config(&statement_bytes);
    let air = SpendAir::new();
    let pv = statement.public_values();
    let inner = proof.inner();
    match std::panic::catch_unwind(AssertUnwindSafe(|| verify(&config, &air, inner, &pv))) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(VerifyError::Proof(format!("{e:?}"))),
        Err(_) => Err(VerifyError::VerifierPanic),
    }
}

/// Test-only: prove a trace generated from a (possibly hostile) witness
/// without the native relation pre-check, then wrap it as `ProofV1`.
/// Used to check that the AIR itself rejects invalid witnesses.
#[cfg(test)]
pub(crate) fn prove_unchecked_for_test(
    statement: &StatementV1,
    witness: &WitnessV1,
) -> Result<ProofV1, ProveError> {
    let statement_bytes = statement.to_bytes().map_err(ProveError::Statement)?;
    let config = fresh_config(&statement_bytes);
    let air = SpendAir::new();
    let trace = generate_trace_v1(statement, witness);
    let pv = statement.public_values();
    let proof = prove(&config, &air, trace, &pv).map_err(|e| ProveError::Prover(format!("{e:?}")))?;
    Ok(ProofV1::from_p3(proof))
}

#![forbid(unsafe_code)]
//! `gram-circuit-v1`: the `pool_v1` hiding STARK circuit.
//!
//! This crate contains one auditable AIR over KoalaBear, a native differential
//! relation evaluator, canonical `StatementV1` / `ProofV1` encodings, and the
//! production `HidingFriPcs` prover/verifier configuration.

pub mod api;
pub mod circuit;
pub mod hash;
pub mod native;
pub mod pcs;
pub mod proof;
pub mod security;
pub mod types;
#[cfg(test)]
mod tests_v1;

pub use api::{prove_spend_v1, verify_spend_v1, ProveError, VerifyError};
pub use proof::{ProofError, ProofV1};
pub use types::{
    StatementError, StatementV1, MAX_PROOF_V1_BYTES, PUBLIC_VALUES, STATEMENT_V1_BYTES,
};
pub use pcs::{verify_slice_for_tests, prove_slice_for_tests};

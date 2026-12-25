// Derived from RISC Zero `risc0-zkvm` v3.2.0:
//   src/claim/receipt.rs, src/claim/maybe_pruned.rs
// Copyright 2025-2026 RISC Zero, Inc. Licensed under Apache-2.0.
//
// This file contains only the typed SHA-256 claim digest logic needed to bind
// a Gram statement to a RISC Zero v3.2.0 execution receipt. It is not a receipt
// wire codec: the consensus proof format is defined in `canonical.rs`.

use risc0_binfmt::{tagged_list, tagged_struct, Digestible, ExitCode, SystemState};
use risc0_zkp::core::{
    digest::Digest,
    hash::sha::{Impl, Sha256},
};

/// Either a source value or a hash digest of that value (upstream `MaybePruned`).
#[derive(Clone, Debug, PartialEq, Eq)]
enum MaybePruned<T> {
    Value(T),
    Pruned(Digest),
}

impl<T> From<T> for MaybePruned<T> {
    fn from(value: T) -> Self {
        Self::Value(value)
    }
}

impl<T: Digestible> Digestible for MaybePruned<T> {
    fn digest<S: Sha256>(&self) -> Digest {
        match self {
            Self::Value(value) => value.digest::<S>(),
            Self::Pruned(digest) => *digest,
        }
    }
}

/// Deliberately uninhabited, matching upstream `Unknown`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Unknown {}

impl Digestible for Unknown {
    fn digest<S: Sha256>(&self) -> Digest {
        match *self {}
    }
}

/// Reserved, currently uninhabited input field in a receipt claim.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Input {
    #[allow(dead_code)]
    x: Unknown,
}

impl Digestible for Input {
    fn digest<S: Sha256>(&self) -> Digest {
        match self.x {}
    }
}

/// Public output commitment carried by a receipt claim.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Output {
    journal: MaybePruned<Vec<u8>>,
    assumptions: MaybePruned<Assumptions>,
}

impl Digestible for Output {
    fn digest<S: Sha256>(&self) -> Digest {
        tagged_struct::<S>(
            "risc0.Output",
            &[self.journal.digest::<S>(), self.assumptions.digest::<S>()],
            &[],
        )
    }
}

/// An assumption made while proving a guest execution.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Assumption {
    claim: Digest,
    control_root: Digest,
}

impl Digestible for Assumption {
    fn digest<S: Sha256>(&self) -> Digest {
        tagged_struct::<S>("risc0.Assumption", &[self.claim, self.control_root], &[])
    }
}

/// Ordered assumptions list.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Assumptions(Vec<MaybePruned<Assumption>>);

impl Digestible for Assumptions {
    fn digest<S: Sha256>(&self) -> Digest {
        tagged_list::<S>(
            "risc0.Assumptions",
            &self.0.iter().map(|a| a.digest::<S>()).collect::<Vec<_>>(),
        )
    }
}

/// The exact successful RISC Zero claim used by `ReceiptClaim::ok` upstream.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ReceiptClaim {
    pre: MaybePruned<SystemState>,
    post: MaybePruned<SystemState>,
    exit_code: ExitCode,
    input: MaybePruned<Option<Input>>,
    output: MaybePruned<Option<Output>>,
}

impl ReceiptClaim {
    /// The claim for a successful `Halted(0)` execution with this image ID and
    /// SHA-256 journal digest.
    fn ok(image_id: Digest, journal_digest: Digest) -> Self {
        Self {
            pre: MaybePruned::Pruned(image_id),
            post: MaybePruned::Value(SystemState {
                pc: 0,
                merkle_root: Digest::ZERO,
            }),
            exit_code: ExitCode::Halted(0),
            input: MaybePruned::from(None),
            output: MaybePruned::from(Some(Output {
                journal: MaybePruned::Pruned(journal_digest),
                assumptions: MaybePruned::Pruned(Digest::ZERO),
            })),
        }
    }
}

impl Digestible for ReceiptClaim {
    fn digest<S: Sha256>(&self) -> Digest {
        let (sys_exit, user_exit) = self.exit_code.into_pair();
        tagged_struct::<S>(
            "risc0.ReceiptClaim",
            &[
                self.input.digest::<S>(),
                self.pre.digest::<S>(),
                self.post.digest::<S>(),
                self.output.digest::<S>(),
            ],
            &[sys_exit, user_exit],
        )
    }
}

/// Compute the typed SHA-256 receipt-claim digest that a successful Gram proof
/// must authenticate, from the trusted image ID and the exact canonical
/// statement bytes supplied by the caller.
///
/// The crate does not parse, trim, tag or otherwise reinterpret the statement.
/// Every byte in `canonical_statement` is hashed as the journal. Track A may
/// therefore place its finalized `gram/v0/statement` bytes here after its own
/// framing validation; no verifier change is needed for that layout.
pub fn expected_claim_digest(expected_image_id: [u32; 8], canonical_statement: &[u8]) -> Digest {
    let journal_digest = *Impl::hash_bytes(canonical_statement);
    let claim = ReceiptClaim::ok(Digest::new(expected_image_id), journal_digest);
    claim.digest::<Impl>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_digest_binds_exact_image_and_statement_bytes() {
        let image = [0x1111_2222; 8];
        let a = expected_claim_digest(image, b"gram/v0/statement");
        let b = expected_claim_digest(image, b"gram/v0/statemenT");
        let c = expected_claim_digest([0x1111_2223; 8], b"gram/v0/statement");
        let d = expected_claim_digest(image, b"gram/v0/statement\0");
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
        assert_eq!(a, expected_claim_digest(image, b"gram/v0/statement"));
    }

    #[test]
    fn claim_digest_binds_statement_length() {
        // No implicit zero-padding or length elision: appending a zero byte
        // changes the hashed journal and therefore the claim digest.
        let image = [0x3333_4444; 8];
        assert_ne!(
            expected_claim_digest(image, b"abc"),
            expected_claim_digest(image, b"abc\0")
        );
    }

    #[test]
    fn pinned_rv32im_tag_helpers_still_compile() {
        // Regression guard: these helper types are part of the copied upstream
        // claim digest preimage even though Gram itself returns only Halted(0).
        let a = Assumption {
            claim: Digest::ZERO,
            control_root: Digest::ZERO,
        };
        let list = Assumptions(vec![MaybePruned::Pruned(a.digest::<Impl>())]);
        let _ = list.digest::<Impl>();
    }
}

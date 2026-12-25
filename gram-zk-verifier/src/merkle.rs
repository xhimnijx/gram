// Derived from RISC Zero `risc0-zkvm` v3.2.0 `src/receipt/merkle.rs`.
// Copyright 2024 RISC Zero, Inc. Licensed under Apache-2.0.

use risc0_zkp::{
    core::{
        digest::Digest,
        hash::{HashFn, HashSuite},
    },
    field::baby_bear::BabyBear,
};

/// Fixed depth of the allowed recursion-program Merkle tree.
///
/// This prevents a shorter or longer proof from reinterpreting an internal node
/// as a leaf. Keep it pinned to the upstream circuit generation.
pub const ALLOWED_CODE_MERKLE_DEPTH: usize = 8;

/// Inclusion proof for a recursion-program control ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleProof {
    /// Leaf index in `[0, 2^ALLOWED_CODE_MERKLE_DEPTH)`.
    pub index: u32,
    /// Exactly `ALLOWED_CODE_MERKLE_DEPTH` sibling digests.
    pub digests: Vec<Digest>,
}

impl MerkleProof {
    /// Compute the root obtained from `leaf` and this proof path.
    pub fn root(&self, leaf: &Digest, hashfn: &dyn HashFn<BabyBear>) -> Digest {
        let mut cur = *leaf;
        let mut cur_index = self.index;
        for sibling in &self.digests {
            cur = if cur_index & 1 == 0 {
                *hashfn.hash_pair(&cur, sibling)
            } else {
                *hashfn.hash_pair(sibling, &cur)
            };
            cur_index >>= 1;
        }
        cur
    }

    /// Verify inclusion of `leaf` in the fixed-depth allowed-control tree.
    ///
    /// Unlike the upstream helper, this hardened verifier also rejects indices
    /// with bits outside the fixed-depth path.
    pub fn verify(&self, leaf: &Digest, root: &Digest, suite: &HashSuite<BabyBear>) -> bool {
        self.digests.len() == ALLOWED_CODE_MERKLE_DEPTH
            && self.index < (1u32 << ALLOWED_CODE_MERKLE_DEPTH)
            && self.root(leaf, suite.hashfn.as_ref()) == *root
    }
}

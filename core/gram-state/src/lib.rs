#![forbid(unsafe_code)]

//! Deterministic pre-state chain ID, genesis, anchor-window rules, cumulative
//! block uniqueness overlays and the public burn/supply invariant.

use std::collections::{BTreeSet, VecDeque};
use std::fmt;

use gram_codec::Encoder;
use gram_note::{NoteTree, TreeError};
use gram_tx::{ProofVerifier, Transaction, TxError};
use gram_types::{
    derive_chain_id, hash_tagged, Hash, ANCHOR_WINDOW, DOMAIN_STATE_ROOT, PROTOCOL_VERSION,
    TRANSACTION_VERSION, ML_DSA_87_PUBLIC_KEY_LEN,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisConfig {
    pub protocol_version: u32,
    pub network_label: Vec<u8>,
    /// Raw ML-DSA-87 keys. Their 64-byte SHA-512 validator IDs, not these raw
    /// keys or 32-byte hashes, are the entries inside the chain-ID preimage.
    pub genesis_validator_pubkeys: Vec<[u8; ML_DSA_87_PUBLIC_KEY_LEN]>,
    pub genesis_nonce: u64,
}

impl GenesisConfig {
    /// Computed strictly before notes, addresses, tree leaves or any block
    /// hash. Allocations are deliberately not an input.
    pub fn chain_id(&self) -> Hash {
        derive_chain_id(
            self.protocol_version,
            &self.network_label,
            &self.genesis_validator_pubkeys,
            self.genesis_nonce,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisAllocation {
    pub commitment: Hash,
    pub value: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GenesisError {
    UnsupportedProtocolVersion(u32),
    DuplicateCommitment,
    SupplyOverflow,
    Tree(TreeError),
}

impl fmt::Display for GenesisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for GenesisError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    chain_id: Hash,
    height: u64,
    tree: NoteTree,
    roots: VecDeque<(u64, Hash)>,
    all_commitments: BTreeSet<Hash>,
    spent_nullifiers: BTreeSet<Hash>,
    burned: u128,
    genesis_supply: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateError {
    WrongBlockHeight { expected: u64, got: u64 },
    WrongChain,
    Tx(TxError),
    Expired { block_height: u64, valid_until: u64 },
    BadAnchor,
    DuplicateNullifier,
    DuplicateCommitment,
    Tree(TreeError),
    SupplyUnderflow,
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for StateError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockEffect {
    pub height: u64,
    pub root: Hash,
    pub burned_after: u128,
    pub unspent_after: u128,
}

fn put_u128(e: &mut Encoder, value: u128) {
    e.put_fixed(&value.to_le_bytes());
}

impl State {
    pub fn genesis(
        config: &GenesisConfig,
        allocations: &[GenesisAllocation],
    ) -> Result<Self, GenesisError> {
        if config.protocol_version != PROTOCOL_VERSION {
            return Err(GenesisError::UnsupportedProtocolVersion(
                config.protocol_version,
            ));
        }
        let chain_id = config.chain_id();
        let mut tree = NoteTree::new(chain_id);
        let mut all = BTreeSet::new();
        let mut supply: u128 = 0;
        for allocation in allocations {
            if !all.insert(allocation.commitment) {
                return Err(GenesisError::DuplicateCommitment);
            }
            tree.append(&allocation.commitment).map_err(GenesisError::Tree)?;
            supply = supply
                .checked_add(allocation.value as u128)
                .ok_or(GenesisError::SupplyOverflow)?;
        }
        let root = tree.root();
        let mut roots = VecDeque::with_capacity(ANCHOR_WINDOW as usize);
        roots.push_back((0, root));
        Ok(Self {
            chain_id,
            height: 0,
            tree,
            roots,
            all_commitments: all,
            spent_nullifiers: BTreeSet::new(),
            burned: 0,
            genesis_supply: supply,
        })
    }

    pub fn chain_id(&self) -> Hash {
        self.chain_id
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn note_root(&self) -> Hash {
        self.tree.root()
    }

    pub fn genesis_supply(&self) -> u128 {
        self.genesis_supply
    }

    pub fn burned(&self) -> u128 {
        self.burned
    }

    /// The invariant represented by public state. Hidden note values are not
    /// re-derived here; proof soundness supplies conservation.
    pub fn unspent_value(&self) -> u128 {
        self.genesis_supply
            .checked_sub(self.burned)
            .expect("accepted state never burns above genesis supply")
    }

    pub fn commitment_count(&self) -> usize {
        self.all_commitments.len()
    }

    pub fn spent_count(&self) -> usize {
        self.spent_nullifiers.len()
    }

    pub fn is_spent(&self, nf: &Hash) -> bool {
        self.spent_nullifiers.contains(nf)
    }

    pub fn is_known_commitment(&self, c: &Hash) -> bool {
        self.all_commitments.contains(c)
    }

    /// Roots are retained for the last 2,000 finalized heights; the height-0
    /// genesis root is included before the window fills.
    pub fn retained_root_heights(&self) -> Vec<u64> {
        self.roots.iter().map(|(height, _)| *height).collect()
    }

    pub fn anchor_allowed(&self, anchor: &Hash, block_height: u64) -> bool {
        if self.height.checked_add(1) != Some(block_height) {
            return false;
        }
        let lower = block_height.saturating_sub(ANCHOR_WINDOW);
        let upper = block_height - 1;
        self.roots.iter().any(|(height, root)| {
            *height >= lower && *height <= upper && root == anchor
        })
    }

    /// Deterministic public-state digest. It commits to the chain ID, height,
    /// note/tree state, burn, and the sorted global and spent sets.
    ///
    /// Scaling boundary: sorting the global commitment and spent-nullifier
    /// sets is O(N log N) on every call. This is acceptable for Phase 2/3
    /// testnets and model tests only. A production consensus design must
    /// replace this whole-set sort with a maintained Merkle/accumulator
    /// commitment and incremental proofs; this method is not claimed scalable
    /// or suitable as a mainnet state-root algorithm.
    pub fn state_root(&self) -> Hash {
        let mut e = Encoder::new();
        e.put_fixed(&self.chain_id);
        e.put_u64(self.height);
        e.put_fixed(&self.tree.root());
        put_u128(&mut e, self.burned);
        put_u128(&mut e, self.genesis_supply);
        e.put_u32(self.all_commitments.len() as u32);
        for c in &self.all_commitments {
            e.put_fixed(c);
        }
        e.put_u32(self.spent_nullifiers.len() as u32);
        for nf in &self.spent_nullifiers {
            e.put_fixed(nf);
        }
        hash_tagged(DOMAIN_STATE_ROOT, &[&e.finish()])
    }

    /// Applies a whole block atomically. Every transaction uses anchors from
    /// the parent root history. Nullifiers are checked against a cumulative
    /// spent set including earlier transactions; commits are checked against a
    /// cumulative global set. Any failure leaves `self` unchanged.
    pub fn apply_block<V: ProofVerifier + ?Sized>(
        &mut self,
        block_height: u64,
        transactions: &[Transaction],
        verifier: &V,
    ) -> Result<BlockEffect, StateError> {
        let expected = self.height.checked_add(1).ok_or(StateError::WrongBlockHeight {
            expected: u64::MAX,
            got: block_height,
        })?;
        if block_height != expected {
            return Err(StateError::WrongBlockHeight {
                expected,
                got: block_height,
            });
        }
        let mut work = self.clone();
        for tx in transactions {
            tx.validate_shape().map_err(StateError::Tx)?;
            if tx.chain_id != work.chain_id {
                return Err(StateError::WrongChain);
            }
            if block_height > tx.valid_until {
                return Err(StateError::Expired {
                    block_height,
                    valid_until: tx.valid_until,
                });
            }
            if !work.anchor_allowed(&tx.anchor_root, block_height) {
                return Err(StateError::BadAnchor);
            }
            for nf in &tx.nullifiers {
                if work.spent_nullifiers.contains(nf) {
                    return Err(StateError::DuplicateNullifier);
                }
            }
            for output in &tx.outputs {
                if work.all_commitments.contains(&output.commitment) {
                    return Err(StateError::DuplicateCommitment);
                }
            }
            let statement = tx.statement();
            verifier
                .verify(&statement, &tx.proof)
                .map_err(|error| StateError::Tx(TxError::ProofRejected(error)))?;
            for nf in &tx.nullifiers {
                work.spent_nullifiers.insert(*nf);
            }
            for output in &tx.outputs {
                work.all_commitments.insert(output.commitment);
                work.tree
                    .append(&output.commitment)
                    .map_err(StateError::Tree)?;
            }
            work.burned = work
                .burned
                .checked_add(tx.fee as u128)
                .filter(|burned| *burned <= work.genesis_supply)
                .ok_or(StateError::SupplyUnderflow)?;
        }
        work.height = block_height;
        let root = work.tree.root();
        work.roots.push_back((block_height, root));
        while work.roots.len() > ANCHOR_WINDOW as usize {
            work.roots.pop_front();
        }
        let effect = BlockEffect {
            height: block_height,
            root,
            burned_after: work.burned,
            unspent_after: work.unspent_value(),
        };
        *self = work;
        Ok(effect)
    }
}

pub fn default_protocol_version() -> u32 {
    PROTOCOL_VERSION
}

pub fn default_transaction_version() -> u8 {
    TRANSACTION_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;
    use gram_tx::{Ciphertext, ProofVerifyError, TxOutput};
    use gram_types::{CIPHERTEXT_LEN, MAX_FEE};

    #[cfg(test)]
    struct AcceptAll;

    #[cfg(test)]
    impl ProofVerifier for AcceptAll {
        fn verify(&self, statement: &[u8], _proof: &[u8]) -> Result<(), ProofVerifyError> {
            if statement.len() != 547 {
                return Err(ProofVerifyError::InvalidStatementLength {
                    actual: statement.len(),
                });
            }
            Ok(())
        }
    }

    fn config() -> GenesisConfig {
        GenesisConfig {
            protocol_version: 0,
            network_label: b"gram-phase2-unit".to_vec(),
            genesis_validator_pubkeys: (1u8..=4)
                .map(|b| [b; ML_DSA_87_PUBLIC_KEY_LEN])
                .collect(),
            genesis_nonce: 7,
        }
    }

    fn item(kind: &str, tag: u64, index: u8) -> Hash {
        hash_tagged(
            "gram/test/state-item",
            &[kind.as_bytes(), &tag.to_le_bytes(), &[index]],
        )
    }

    fn hash(n: u8) -> Hash {
        hash_tagged("gram/test/genesis-item", &[&[n]])
    }

    fn state_with_supply(supply: u64) -> State {
        State::genesis(
            &config(),
            &[GenesisAllocation {
                commitment: hash(1),
                value: supply,
            }],
        )
        .unwrap()
    }

    fn state() -> State {
        state_with_supply(1_000_000)
    }

    fn tx(anchor: Hash, tag: u64, valid_until: u64, fee: u64) -> Transaction {
        Transaction {
            version: 0,
            chain_id: config().chain_id(),
            anchor_root: anchor,
            valid_until,
            fee,
            nullifiers: [item("nf", tag, 0), item("nf", tag, 1)],
            outputs: [
                TxOutput {
                    commitment: item("c", tag, 0),
                    ciphertext: Ciphertext([0u8; CIPHERTEXT_LEN]),
                },
                TxOutput {
                    commitment: item("c", tag, 1),
                    ciphertext: Ciphertext([0u8; CIPHERTEXT_LEN]),
                },
            ],
            proof: vec![tag as u8],
        }
    }

    #[test]
    fn genesis_chain_id_is_independent_of_allocations() {
        let cfg = config();
        let a = State::genesis(
            &cfg,
            &[GenesisAllocation {
                commitment: hash(1),
                value: 123,
            }],
        )
        .unwrap();
        let b = State::genesis(
            &cfg,
            &[GenesisAllocation {
                commitment: hash(2),
                value: 999,
            }],
        )
        .unwrap();
        assert_eq!(a.chain_id(), b.chain_id());
        assert_ne!(a.note_root(), b.note_root());
        assert_ne!(a.state_root(), b.state_root());
    }

    #[test]
    fn fee_expiry_inclusive_anchor_and_supply_invariant() {
        let mut s = state();
        let initial = s.state_root();
        assert!(tx(s.note_root(), 1, 1, 5).apply_ok(&mut s, 1));
        assert_eq!(s.unspent_value(), 999_995);
        assert_eq!(s.burned(), 5);
        assert_ne!(s.state_root(), initial);
        // h == valid_until is accepted above; h == valid_until + 1 is rejected.
        let bad = s.clone();
        let mut next = s.clone();
        assert_eq!(
            next.apply_block(2, &[tx(s.note_root(), 2, 1, 1)], &AcceptAll),
            Err(StateError::Expired {
                block_height: 2,
                valid_until: 1
            })
        );
        assert_eq!(next, bad);
        let _ = initial;
    }

    #[test]
    fn maximum_fee_is_inclusive_when_supply_can_pay_it() {
        let mut s = state_with_supply(5_000_000_000);
        assert!(tx(s.note_root(), 1, 10, MAX_FEE).apply_ok(&mut s, 1));
        assert_eq!(s.burned(), MAX_FEE as u128);
        assert_eq!(s.unspent_value(), 5_000_000_000u128 - MAX_FEE as u128);
    }

    trait ApplyOk {
        fn apply_ok(self, state: &mut State, height: u64) -> bool;
    }

    impl ApplyOk for Transaction {
        fn apply_ok(self, state: &mut State, height: u64) -> bool {
            state.apply_block(height, &[self], &AcceptAll).is_ok()
        }
    }

    #[test]
    fn zero_fee_above_max_and_supply_underflow_reject_atomically() {
        let mut s = state();
        let before = s.clone();
        for fee in [0, MAX_FEE + 1] {
            assert_eq!(
                s.apply_block(1, &[tx(s.note_root(), 1, 10, fee)], &AcceptAll),
                Err(StateError::Tx(TxError::InvalidFee))
            );
        }
        assert_eq!(s, before);
        let mut s = state_with_supply(150);
        let before = s.clone();
        assert_eq!(
            s.apply_block(1, &[tx(s.note_root(), 2, 10, 151)], &AcceptAll),
            Err(StateError::SupplyUnderflow)
        );
        assert_eq!(s, before);
    }

    #[test]
    fn cumulative_overlay_rejects_duplicate_spend_or_commit_in_a_block() {
        let mut s = state();
        let before = s.clone();
        let a = tx(s.note_root(), 1, 10, 1);
        let mut b = tx(s.note_root(), 2, 10, 1);
        b.nullifiers[1] = a.nullifiers[0];
        assert_eq!(
            s.apply_block(1, &[a.clone(), b], &AcceptAll),
            Err(StateError::DuplicateNullifier)
        );
        assert_eq!(s, before);
        let mut b = tx(s.note_root(), 3, 10, 1);
        b.outputs[1].commitment = a.outputs[0].commitment;
        assert_eq!(
            s.apply_block(1, &[a.clone(), b], &AcceptAll),
            Err(StateError::DuplicateCommitment)
        );
        assert_eq!(s, before);
        assert!(s.apply_block(1, &[a], &AcceptAll).is_ok());
        let mut next = s.clone();
        let mut replay = tx(s.note_root(), 4, 10, 1);
        replay.nullifiers[0] = s.clone().spent_nullifiers.iter().next().copied().unwrap();
        assert!(next.apply_block(2, &[replay], &AcceptAll).is_err());
        assert_eq!(next, s);
    }

    #[test]
    fn anchor_window_clamps_at_genesis_and_retains_exactly_2000_heights() {
        let mut s = state();
        let genesis_root = s.note_root();
        let mut first_root_after_block = None;
        for h in 1..=2_000u64 {
            let anchor = s.note_root();
            let t = tx(anchor, h, 3_000, 1);
            let effect = s.apply_block(h, &[t], &AcceptAll).unwrap();
            if h == 1 {
                first_root_after_block = Some(effect.root);
            }
        }
        assert_eq!(s.height(), 2_000);
        assert_eq!(s.retained_root_heights(), (1..=2_000).collect::<Vec<_>>());
        assert_eq!(s.unspent_value(), 998_000);
        let old = tx(genesis_root, 2_001, 3_000, 1);
        assert_eq!(
            s.apply_block(2_001, &[old], &AcceptAll),
            Err(StateError::BadAnchor)
        );
        let boundary = tx(first_root_after_block.unwrap(), 2_002, 3_000, 1);
        let effect = s.apply_block(2_001, &[boundary], &AcceptAll).unwrap();
        assert_eq!(effect.height, 2_001);
        assert_eq!(s.retained_root_heights(), (2..=2_001).collect::<Vec<_>>());
        assert_eq!(s.unspent_value(), 997_999);
    }
}

#![forbid(unsafe_code)]

//! Phase 4 production node composition.
//!
//! `gram-node` is the only crate here that names a production proof verifier.
//! [`NodeVerifier`] is a newtype implementing `gram_tx::ProofVerifier` by
//! calling `gram_zk_verifier::verify_canonical` with the pinned guest image ID,
//! the exact 547-byte canonical statement, and exactly 223,007 canonical proof
//! bytes. No proving backend (`risc0-zkvm`, `gram-prover`) is linked.
//!
//! The node owns canonical state, block application, the fixed-validator
//! consensus instance, the bounded mempool and a replayable finality snapshot.
//! Networking is deliberately outside this crate's core; the integration test
//! drives the same signed messages through `gram-net` framing/authentication.

use std::collections::BTreeMap;
use std::fmt;

use gram_codec::{CodecError, Decoder, Encoder};
use gram_consensus::{
    genesis_block_hash, proposer_for, verify_signed_proposal, Block, CommitCertificate, Consensus,
    ConsensusAction, ConsensusError, ConsensusMessage, SignedProposal, SignedVote, Step,
    ValidatorSet, VoteSigner, MAX_BLOCK_BYTES, MAX_BLOCK_TXS, MAX_CERTIFICATE_BYTES,
    VALIDATOR_COUNT,
};
use gram_crypto::ml_dsa_validator_only::MlDsaKeyPair;
use gram_mempool::{Admission, Mempool, MempoolConfig, MempoolError, RateKey};
use gram_state::{GenesisAllocation, GenesisConfig, GenesisError, State, StateError};
use gram_tx::{ProofVerifyError, ProofVerifier, Transaction};
use gram_types::{Hash, STATEMENT_LEN};
use gram_zk_verifier::verify_canonical;

/// Pinned RISC Zero guest image ID for the Phase 4 Tier-T research profile.
pub const PINNED_GUEST_IMAGE_ID: [u32; 8] = [
    1959567955,
    2587277637,
    2110549540,
    1527498470,
    508699292,
    1731456382,
    3352463741,
    1645606516,
];
/// Exact canonical v1 proof wire size. Defined locally until the core constant
/// is finalized; `gram-mempool` independently enforces the same number.
pub const CANONICAL_PROOF_BYTES: usize = 223_007;
/// The node verifier accepts only this canonical statement length.
pub const CANONICAL_STATEMENT_BYTES: usize = STATEMENT_LEN;
pub const SNAPSHOT_VERSION: u8 = 1;
pub const MAX_SNAPSHOT_BLOCKS: u32 = 1_000_000;

/// Production-only proof adapter. There is no fallback mock or alternate
/// verifier constructor in the non-test node API.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NodeVerifier;

impl ProofVerifier for NodeVerifier {
    fn verify(
        &self,
        canonical_statement: &[u8],
        canonical_proof: &[u8],
    ) -> Result<(), ProofVerifyError> {
        if canonical_statement.len() != CANONICAL_STATEMENT_BYTES {
            return Err(ProofVerifyError::InvalidStatementLength {
                actual: canonical_statement.len(),
            });
        }
        if canonical_proof.len() != CANONICAL_PROOF_BYTES {
            return Err(ProofVerifyError::InvalidProofEncoding);
        }
        // `verify_canonical` binds the complete statement, the pinned image ID,
        // the exact v1 canonical proof grammar and the sealed control tree. It
        // returns no witness or metadata on success.
        verify_canonical(
            PINNED_GUEST_IMAGE_ID,
            canonical_statement,
            canonical_proof,
        )
        .map_err(|_| ProofVerifyError::Rejected)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeError {
    Codec(CodecError),
    Genesis(GenesisError),
    State(StateError),
    Consensus(ConsensusError),
    Mempool(MempoolError),
    HeightOverflow,
    UnexpectedBlockHeight { expected: u64, got: u64 },
    WrongParentHash { expected: Hash, got: Hash },
    StateRootMismatch { computed: Hash, declared: Hash },
    InvalidCertificate,
    ConflictingFinality {
        height: u64,
        first: Hash,
        second: Hash,
    },
    NoValidProposal,
    UnsupportedSnapshotVersion(u8),
    SnapshotTooManyBlocks(u32),
    SnapshotBlockCountMismatch { declared: usize, applied: u64 },
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for NodeError {}

impl From<CodecError> for NodeError {
    fn from(value: CodecError) -> Self {
        Self::Codec(value)
    }
}

impl From<GenesisError> for NodeError {
    fn from(value: GenesisError) -> Self {
        Self::Genesis(value)
    }
}

impl From<StateError> for NodeError {
    fn from(value: StateError) -> Self {
        Self::State(value)
    }
}

impl From<ConsensusError> for NodeError {
    fn from(value: ConsensusError) -> Self {
        Self::Consensus(value)
    }
}

impl From<MempoolError> for NodeError {
    fn from(value: MempoolError) -> Self {
        Self::Mempool(value)
    }
}

/// A complete Phase 4 node. `V` is the proof-verification backend; production
/// callers use [`NodeVerifier`], while integration tests supply a `#[cfg(test)]`
/// mock so they can exercise consensus and wallet cryptography without proving.
pub struct Node<V: ProofVerifier> {
    validators: ValidatorSet,
    chain_id: Hash,
    validator_index: u8,
    verifier: V,
    state: State,
    tip_hash: Hash,
    consensus: Consensus,
    mempool: Mempool,
    outbox: Vec<ConsensusMessage>,
    finalized_blocks: Vec<Block>,
    certificates: Vec<CommitCertificate>,
    finalized_by_height: BTreeMap<u64, Hash>,
    /// Post-state computed during proposal validation, keyed by full block hash.
    /// This avoids verifying the same proof twice when that proposal commits.
    pending_states: BTreeMap<Hash, State>,
    invalid_proposal_attempts: u64,
    equivocation_evidence: Vec<SignedVote>,
}

impl<V: ProofVerifier> Node<V> {
    pub fn new(
        genesis: GenesisConfig,
        allocations: &[GenesisAllocation],
        validator_index: u8,
        validator_keypair: MlDsaKeyPair,
        verifier: V,
        mempool_config: MempoolConfig,
    ) -> Result<Self, NodeError> {
        if validator_index as usize >= VALIDATOR_COUNT {
            return Err(NodeError::Consensus(
                ConsensusError::InvalidValidatorIndex {
                    index: validator_index,
                },
            ));
        }
        let validators = ValidatorSet::from_public_keys(&genesis.genesis_validator_pubkeys)
            .map_err(NodeError::Consensus)?;
        let expected_key = &genesis.genesis_validator_pubkeys[validator_index as usize];
        if validator_keypair.verification_key != *expected_key {
            return Err(NodeError::Consensus(ConsensusError::InvalidSignerKey));
        }
        let signer = VoteSigner::from_keypair(validator_index, &validator_keypair)
            .map_err(NodeError::Consensus)?;
        let state = State::genesis(&genesis, allocations).map_err(NodeError::Genesis)?;
        let chain_id = genesis.chain_id();
        if state.chain_id() != chain_id {
            return Err(NodeError::Consensus(ConsensusError::WrongChain));
        }
        if state.height() == u64::MAX {
            return Err(NodeError::HeightOverflow);
        }
        let consensus = Consensus::new(
            validators.clone(),
            signer,
            chain_id,
            state.height() + 1,
        )
        .map_err(NodeError::Consensus)?;
        let tip_hash = genesis_block_hash(&chain_id, &state.state_root());
        Ok(Self {
            validators,
            chain_id,
            validator_index,
            verifier,
            state,
            tip_hash,
            consensus,
            mempool: Mempool::new(mempool_config),
            outbox: Vec::new(),
            finalized_blocks: Vec::new(),
            certificates: Vec::new(),
            finalized_by_height: BTreeMap::new(),
            pending_states: BTreeMap::new(),
            invalid_proposal_attempts: 0,
            equivocation_evidence: Vec::new(),
        })
    }

    /// Restores from a canonical finalized-chain snapshot. Every certificate
    /// and every transaction proof is replayed/validated through the supplied
    /// verifier before the restored state is returned. The mempool restarts
    /// empty; unverified pending work is never persisted.
    pub fn from_snapshot(
        genesis: GenesisConfig,
        allocations: &[GenesisAllocation],
        validator_index: u8,
        validator_keypair: MlDsaKeyPair,
        verifier: V,
        mempool_config: MempoolConfig,
        snapshot: &[u8],
    ) -> Result<Self, NodeError> {
        let mut node = Self::new(
            genesis,
            allocations,
            validator_index,
            validator_keypair,
            verifier,
            mempool_config,
        )?;
        let mut d = Decoder::new(snapshot);
        let version = d.u8()?;
        if version != SNAPSHOT_VERSION {
            return Err(NodeError::UnsupportedSnapshotVersion(version));
        }
        let count = d.u32()?;
        if count > MAX_SNAPSHOT_BLOCKS {
            return Err(NodeError::SnapshotTooManyBlocks(count));
        }
        let start_height = node.state.height();
        for _ in 0..count {
            let block_bytes = d.bytes(MAX_BLOCK_BYTES)?;
            let block = Block::decode(block_bytes).map_err(NodeError::Consensus)?;
            let cert_bytes = d.bytes(MAX_CERTIFICATE_BYTES)?;
            let certificate =
                CommitCertificate::decode(cert_bytes).map_err(NodeError::Consensus)?;
            node.receive_committed(&block, &certificate)?;
        }
        d.finish()?;
        let applied = node.state.height().saturating_sub(start_height);
        if applied != count as u64 {
            return Err(NodeError::SnapshotBlockCountMismatch {
                declared: count as usize,
                applied,
            });
        }
        Ok(node)
    }

    pub fn chain_id(&self) -> Hash {
        self.chain_id
    }

    pub fn validator_index(&self) -> u8 {
        self.validator_index
    }

    pub fn validators(&self) -> &ValidatorSet {
        &self.validators
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    pub fn mempool(&self) -> &Mempool {
        &self.mempool
    }

    pub fn tip_hash(&self) -> Hash {
        self.tip_hash
    }

    pub fn finalized_height(&self) -> u64 {
        self.state.height()
    }

    pub fn finalized_blocks(&self) -> &[Block] {
        &self.finalized_blocks
    }

    pub fn certificates(&self) -> &[CommitCertificate] {
        &self.certificates
    }

    pub fn consensus_height(&self) -> u64 {
        self.consensus.height()
    }

    pub fn consensus_round(&self) -> u64 {
        self.consensus.round()
    }

    pub fn consensus_step(&self) -> Step {
        self.consensus.step()
    }

    pub fn is_current_proposer(&self) -> bool {
        self.consensus.is_proposer() && self.consensus.height() == self.state.height().saturating_add(1)
    }

    pub fn invalid_proposal_attempts(&self) -> u64 {
        self.invalid_proposal_attempts
    }

    pub fn equivocation_evidence(&self) -> &[SignedVote] {
        &self.equivocation_evidence
    }

    /// Submits an already-decoded transaction through structural admission,
    /// effect-ID deduplication, conflict/quota checks and proof verification.
    pub fn submit_transaction(
        &mut self,
        tx: Transaction,
        rate_key: RateKey,
        now: u64,
    ) -> Result<Admission, MempoolError> {
        self.mempool
            .admit_and_verify(tx, &self.state, rate_key, now, &self.verifier)
    }

    /// Raw anonymous-submission path. Decoding, size, framing, quota and proof
    /// checks are identical to the bounded mempool worker boundary.
    pub fn submit_raw_transaction(
        &mut self,
        raw: &[u8],
        rate_key: RateKey,
        now: u64,
    ) -> Result<Admission, MempoolError> {
        self.mempool
            .admit_raw_and_verify(raw, &self.state, rate_key, now, &self.verifier)
    }

    /// Creates and signs a proposal iff this node is the deterministic proposer
    /// for the current height/round. Candidate selection is bounded by eight
    /// transactions and the 8 MiB block cap. The proposal and this node's
    /// prevote are appended to the outbox. If the consensus instance holds a
    /// locked or valid block, that exact block is re-proposed with
    /// `valid_round` instead of selecting fresh mempool candidates.
    pub fn create_proposal(&mut self) -> Result<bool, NodeError> {
        let height = self
            .state
            .height()
            .checked_add(1)
            .ok_or(NodeError::HeightOverflow)?;
        if self.consensus.height() != height
            || self.consensus.step() != Step::Propose
            || !self.consensus.is_proposer()
        {
            return Ok(false);
        }
        // Standard Tendermint re-proposal: once this validator has a locked or
        // valid block, its proposal must be that exact block carrying
        // valid_round, never a fresh conflicting block from the mempool.
        if let Some(valid) = self
            .consensus
            .valid_block()
            .or_else(|| self.consensus.locked_block())
            .cloned()
        {
            let hash = valid.hash();
            let post_state = match self.pending_states.get(&hash) {
                Some(state) => state.clone(),
                // The block was validated before it became valid; this is only
                // a defensive fallback if the cached post-state was dropped.
                None => self.validate_block(&valid)?,
            };
            let actions = self
                .consensus
                .propose(valid)
                .map_err(NodeError::Consensus)?;
            self.pending_states.insert(hash, post_state);
            self.handle_actions(actions)?;
            return Ok(true);
        }
        let selected = self
            .mempool
            .select_for_block(MAX_BLOCK_TXS, MAX_BLOCK_BYTES.saturating_sub(512));
        let mut built = None;
        // Normally every verified candidate applies. If a state race made the
        // first prefix invalid, drop trailing candidates deterministically; an
        // empty block (height advancement only) is always available.
        for count in (0..=selected.len()).rev() {
            let subset = selected[..count].to_vec();
            let mut work = self.state.clone();
            if work
                .apply_block(height, &subset, &self.verifier)
                .is_err()
            {
                continue;
            }
            let block = match Block::new(
                self.chain_id,
                height,
                self.tip_hash,
                work.state_root(),
                subset,
            ) {
                Ok(block) => block,
                Err(_) => continue,
            };
            if block.encode().len() <= MAX_BLOCK_BYTES {
                built = Some((block, work));
                break;
            }
        }
        let (block, post_state) = built.ok_or(NodeError::NoValidProposal)?;
        let hash = block.hash();
        let actions = self
            .consensus
            .propose(block)
            .map_err(NodeError::Consensus)?;
        self.pending_states.insert(hash, post_state);
        self.handle_actions(actions)?;
        Ok(true)
    }

    /// Validates and handles a signed proposal. Out-of-date/future proposals
    /// are ignored. A proposal from the current proposer whose block fails
    /// header, parent, proof, anchor, expiry, overlay or state-root validation
    /// is rejected and counted, without recording a prevote.
    pub fn receive_proposal(&mut self, signed: &SignedProposal) -> Result<(), NodeError> {
        let proposal = &signed.proposal;
        if proposal.chain_id != self.chain_id {
            return Err(NodeError::Consensus(ConsensusError::WrongChain));
        }
        if proposal.height != self.consensus.height() || proposal.round != self.consensus.round() {
            return Ok(());
        }
        if self.consensus.step() == Step::Committed {
            return Ok(());
        }
        verify_signed_proposal(&self.validators, signed).map_err(NodeError::Consensus)?;
        let expected = proposer_for(proposal.height, proposal.round);
        if proposal.proposer != expected {
            return Err(NodeError::Consensus(ConsensusError::WrongProposer {
                expected,
                got: proposal.proposer,
            }));
        }
        let hash = proposal.block.hash();
        if let Some(existing) = self.consensus.proposal_hash() {
            if existing != hash {
                return Err(NodeError::Consensus(ConsensusError::ConflictingProposal));
            }
            // Exact (height, round, block_hash) duplicate of a proposal that
            // was already signature-checked and state/proof-validated for this
            // round. Return before cloning State or running the verifier again.
            return Ok(());
        }
        // A block validated earlier at this height (e.g. re-proposed in a later
        // round with valid_round) keeps its already computed post-state. The
        // state only changes on commit, which clears pending_states.
        if !self.pending_states.contains_key(&hash) {
            let work = match self.validate_block(&proposal.block) {
                Ok(work) => work,
                Err(error) => {
                    self.invalid_proposal_attempts = self.invalid_proposal_attempts.saturating_add(1);
                    return Err(error);
                }
            };
            self.pending_states.insert(hash, work);
        }
        let actions = self
            .consensus
            .receive_proposal(signed, true)
            .map_err(NodeError::Consensus)?;
        self.handle_actions(actions)
    }

    /// Receives a signed vote. Identical duplicates are no-ops; a conflicting
    /// vote from the same validator at the same height/round/kind is kept as
    /// evidence and never replaces the first vote.
    pub fn receive_vote(&mut self, signed: &SignedVote) -> Result<(), NodeError> {
        let actions = match self.consensus.receive_vote(signed) {
            Ok(actions) => actions,
            Err(ConsensusError::Equivocation { .. }) => {
                self.equivocation_evidence.push(signed.clone());
                return Ok(());
            }
            Err(error) => return Err(NodeError::Consensus(error)),
        };
        self.handle_actions(actions)
    }

    /// Advances local round timers: Propose -> nil prevote, Prevote -> nil
    /// precommit, Precommit -> next round. The resulting messages are placed in
    /// the outbox. Actual wall-clock scheduling is supplied by the caller.
    pub fn timeout(&mut self) -> Result<(), NodeError> {
        let actions = self
            .consensus
            .on_timeout()
            .map_err(NodeError::Consensus)?;
        self.handle_actions(actions)
    }

    /// Queues the current proposal and all known round votes for gossip after
    /// message loss or partition healing. Duplicates are harmless.
    pub fn retransmit(&mut self) {
        self.outbox.extend(self.consensus.retransmit());
    }

    pub fn drain_outbox(&mut self) -> Vec<ConsensusMessage> {
        std::mem::take(&mut self.outbox)
    }

    /// Accepts a finalized block with a quorum certificate, independent of the
    /// current proposal. This is the catch-up/sync path after a partition or
    /// restart. Finalized history never reorgs: a different hash at an already
    /// finalized height is a hard `ConflictingFinality` error.
    pub fn receive_committed(
        &mut self,
        block: &Block,
        certificate: &CommitCertificate,
    ) -> Result<(), NodeError> {
        certificate
            .verify(&self.validators, &self.chain_id)
            .map_err(NodeError::Consensus)?;
        let hash = block.hash();
        if certificate.block_hash != hash || certificate.height != block.height {
            return Err(NodeError::InvalidCertificate);
        }
        if let Some(existing) = self.finalized_by_height.get(&block.height) {
            if *existing == hash {
                return Ok(());
            }
            return Err(NodeError::ConflictingFinality {
                height: block.height,
                first: *existing,
                second: hash,
            });
        }
        self.commit_block(block, certificate)
    }

    fn validate_block(&self, block: &Block) -> Result<State, NodeError> {
        block.validate_structure().map_err(NodeError::Consensus)?;
        if block.chain_id != self.chain_id {
            return Err(NodeError::Consensus(ConsensusError::BlockWrongChain));
        }
        let expected = self
            .state
            .height()
            .checked_add(1)
            .ok_or(NodeError::HeightOverflow)?;
        if block.height != expected {
            return Err(NodeError::UnexpectedBlockHeight {
                expected,
                got: block.height,
            });
        }
        if block.parent_hash != self.tip_hash {
            return Err(NodeError::WrongParentHash {
                expected: self.tip_hash,
                got: block.parent_hash,
            });
        }
        let mut work = self.state.clone();
        work.apply_block(block.height, &block.transactions, &self.verifier)
            .map_err(NodeError::State)?;
        let computed = work.state_root();
        if computed != block.state_root {
            return Err(NodeError::StateRootMismatch {
                computed,
                declared: block.state_root,
            });
        }
        Ok(work)
    }

    fn commit_block(&mut self, block: &Block, certificate: &CommitCertificate) -> Result<(), NodeError> {
        certificate
            .verify(&self.validators, &self.chain_id)
            .map_err(NodeError::Consensus)?;
        let hash = block.hash();
        if certificate.block_hash != hash || certificate.height != block.height {
            return Err(NodeError::InvalidCertificate);
        }
        if let Some(existing) = self.finalized_by_height.get(&block.height) {
            if *existing == hash {
                return Ok(());
            }
            return Err(NodeError::ConflictingFinality {
                height: block.height,
                first: *existing,
                second: hash,
            });
        }
        let expected = self
            .state
            .height()
            .checked_add(1)
            .ok_or(NodeError::HeightOverflow)?;
        if block.height != expected {
            return Err(NodeError::UnexpectedBlockHeight {
                expected,
                got: block.height,
            });
        }
        if block.parent_hash != self.tip_hash {
            return Err(NodeError::WrongParentHash {
                expected: self.tip_hash,
                got: block.parent_hash,
            });
        }
        let work = if let Some(work) = self.pending_states.remove(&hash) {
            if work.height() != block.height || work.state_root() != block.state_root {
                return Err(NodeError::StateRootMismatch {
                    computed: work.state_root(),
                    declared: block.state_root,
                });
            }
            work
        } else {
            self.validate_block(block)?
        };
        self.state = work;
        self.tip_hash = hash;
        self.finalized_by_height.insert(block.height, hash);
        self.finalized_blocks.push(block.clone());
        self.certificates.push(certificate.clone());
        self.mempool
            .prune_after_block(&self.state, &block.transactions);
        let next = block.height.checked_add(1).ok_or(NodeError::HeightOverflow)?;
        self.consensus
            .reset_to_height(next)
            .map_err(NodeError::Consensus)?;
        self.pending_states.clear();
        Ok(())
    }

    fn handle_actions(&mut self, actions: Vec<ConsensusAction>) -> Result<(), NodeError> {
        for action in actions {
            match action {
                ConsensusAction::Proposal(proposal) => {
                    self.outbox.push(ConsensusMessage::Proposal(proposal))
                }
                ConsensusAction::Vote(vote) => self.outbox.push(ConsensusMessage::Vote(vote)),
                ConsensusAction::RoundAdvanced { .. } => {}
                ConsensusAction::Committed {
                    certificate,
                    block,
                } => self.commit_block(&block, &certificate)?,
            }
        }
        Ok(())
    }

    /// Encodes the finalized chain (full blocks and non-aggregated quorum
    /// certificates) for restart/replay. Pending mempool and provisional state
    /// are intentionally not persisted.
    pub fn snapshot(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_u8(SNAPSHOT_VERSION);
        e.put_u32(self.finalized_blocks.len() as u32);
        for (block, certificate) in self
            .finalized_blocks
            .iter()
            .zip(self.certificates.iter())
        {
            let block_bytes = block.encode();
            e.put_bytes(&block_bytes);
            let cert_bytes = certificate.encode();
            e.put_bytes(&cert_bytes);
        }
        e.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gram_tx::ProofVerifyError;
    use gram_types::{CIPHERTEXT_LEN, STATEMENT_LEN, TRANSACTION_VERSION};

    /// Test-only verifier. It never exists in a production build.
    #[cfg(test)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    struct MockVerifier;

    #[cfg(test)]
    impl ProofVerifier for MockVerifier {
        fn verify(
            &self,
            statement: &[u8],
            proof: &[u8],
        ) -> Result<(), ProofVerifyError> {
            if statement.len() != STATEMENT_LEN {
                return Err(ProofVerifyError::InvalidStatementLength {
                    actual: statement.len(),
                });
            }
            if proof.len() != CANONICAL_PROOF_BYTES {
                return Err(ProofVerifyError::InvalidProofEncoding);
            }
            Ok(())
        }
    }

    #[test]
    fn node_verifier_enforces_exact_statement_and_proof_lengths() {
        let verifier = NodeVerifier;
        assert_eq!(
            verifier.verify(&[0u8; STATEMENT_LEN - 1], &[0u8; CANONICAL_PROOF_BYTES]),
            Err(ProofVerifyError::InvalidStatementLength {
                actual: STATEMENT_LEN - 1
            })
        );
        assert_eq!(
            verifier.verify(&[0u8; STATEMENT_LEN], &[0u8; CANONICAL_PROOF_BYTES - 1]),
            Err(ProofVerifyError::InvalidProofEncoding)
        );
        // Exact lengths reach the pinned canonical verifier. All-zero bytes are
        // not a canonical proof magic and must be rejected, not accepted.
        assert_eq!(
            verifier.verify(&[0u8; STATEMENT_LEN], &[0u8; CANONICAL_PROOF_BYTES]),
            Err(ProofVerifyError::Rejected)
        );
    }

    #[test]
    fn pinned_guest_id_and_mock_boundary_are_fixed() {
        assert_eq!(
            PINNED_GUEST_IMAGE_ID,
            [
                1959567955, 2587277637, 2110549540, 1527498470, 508699292, 1731456382,
                3352463741, 1645606516
            ]
        );
        let proof = vec![0xAB; CANONICAL_PROOF_BYTES];
        MockVerifier
            .verify(&[0u8; STATEMENT_LEN], &proof)
            .unwrap();
        assert!(MockVerifier
            .verify(&[0u8; STATEMENT_LEN], &proof[..proof.len() - 1])
            .is_err());
        // A transaction-shaped helper is kept here to ensure the statement
        // length used by the mock matches the fixed-arity core transaction.
        let tx = Transaction {
            version: TRANSACTION_VERSION,
            chain_id: [1u8; 64],
            anchor_root: [2u8; 64],
            valid_until: 10,
            fee: 1,
            nullifiers: [[3u8; 64], [4u8; 64]],
            outputs: [
                gram_tx::TxOutput {
                    commitment: [5u8; 64],
                    ciphertext: gram_tx::Ciphertext([0u8; CIPHERTEXT_LEN]),
                },
                gram_tx::TxOutput {
                    commitment: [6u8; 64],
                    ciphertext: gram_tx::Ciphertext([0u8; CIPHERTEXT_LEN]),
                },
            ],
            proof,
        };
        assert_eq!(tx.statement().len(), STATEMENT_LEN);
    }
}

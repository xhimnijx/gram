use std::collections::BTreeMap;
use std::fmt;

use gram_codec::{Decoder, Encoder};
use gram_crypto::ml_dsa_validator_only::MlDsaKeyPair;
use gram_crypto::{ML_DSA_87_PRIVATE_KEY_LEN, ML_DSA_87_PUBLIC_KEY_LEN};
use gram_types::Hash;

use crate::{
    sign_proposal, sign_vote, ConsensusError, Proposal, SignedProposal, SignedVote, ValidatorSet,
    Vote, VoteKind, MAX_CERTIFICATE_BYTES, MAX_CONSENSUS_MESSAGE_BYTES, MAX_FUTURE_ROUNDS,
    MAX_PAST_ROUNDS, MAX_SIGNED_PROPOSAL_BYTES, MAX_SIGNED_VOTE_BYTES, QUORUM, ROUND_SKIP_QUORUM,
    VALIDATOR_COUNT, WIRE_VERSION,
};

/// Deterministic round-robin proposer. No randomness, beacon, stake or wall
/// clock is involved.
pub fn proposer_for(height: u64, round: u64) -> u8 {
    ((height % VALIDATOR_COUNT as u64 + round % VALIDATOR_COUNT as u64)
        % VALIDATOR_COUNT as u64) as u8
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Propose,
    Prevote,
    Precommit,
    Committed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsensusAction {
    Proposal(SignedProposal),
    Vote(SignedVote),
    Committed {
        certificate: CommitCertificate,
        block: crate::Block,
    },
    RoundAdvanced { round: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsensusMessage {
    Proposal(SignedProposal),
    Vote(SignedVote),
}

impl ConsensusMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        match self {
            Self::Proposal(proposal) => {
                e.put_u8(1);
                let inner = proposal.encode();
                e.put_bytes(&inner);
            }
            Self::Vote(vote) => {
                e.put_u8(2);
                let inner = vote.encode();
                e.put_bytes(&inner);
            }
        }
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ConsensusError> {
        if bytes.len() > MAX_CONSENSUS_MESSAGE_BYTES {
            return Err(ConsensusError::InvalidMessage);
        }
        let mut d = Decoder::new(bytes);
        let message = match d.u8()? {
            1 => {
                let inner = d.bytes(MAX_SIGNED_PROPOSAL_BYTES)?;
                Self::Proposal(SignedProposal::decode(inner)?)
            }
            2 => {
                let inner = d.bytes(MAX_SIGNED_VOTE_BYTES)?;
                Self::Vote(SignedVote::decode(inner)?)
            }
            other => return Err(ConsensusError::InvalidMessageTag(other)),
        };
        d.finish()?;
        Ok(message)
    }
}

/// A non-aggregated quorum certificate: at least three distinct validator
/// ML-DSA-87 precommit signatures on one block at one height and round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitCertificate {
    pub height: u64,
    pub round: u64,
    pub block_hash: Hash,
    /// Canonical order: strictly increasing validator index.
    pub precommits: Vec<SignedVote>,
}

impl CommitCertificate {
    pub fn verify(&self, validators: &ValidatorSet, chain_id: &Hash) -> Result<(), ConsensusError> {
        if self.precommits.len() < QUORUM {
            return Err(ConsensusError::InsufficientVotes {
                got: self.precommits.len(),
                need: QUORUM,
            });
        }
        let mut previous: Option<u8> = None;
        for signed in &self.precommits {
            let vote = &signed.vote;
            if vote.kind != VoteKind::Precommit {
                return Err(ConsensusError::CertificateWrongKind {
                    validator: vote.validator,
                });
            }
            if vote.chain_id != *chain_id {
                return Err(ConsensusError::WrongChain);
            }
            if vote.height != self.height {
                return Err(ConsensusError::WrongHeight {
                    expected: self.height,
                    got: vote.height,
                });
            }
            if vote.round != self.round {
                return Err(ConsensusError::WrongRound {
                    expected: self.round,
                    got: vote.round,
                });
            }
            if vote.block_hash != Some(self.block_hash) {
                return Err(ConsensusError::CertificateVoteMismatch {
                    validator: vote.validator,
                });
            }
            if let Some(previous) = previous {
                if vote.validator <= previous {
                    return Err(ConsensusError::CertificateNotIncreasing {
                        validator: vote.validator,
                    });
                }
            }
            validators.verify_vote(signed)?;
            previous = Some(vote.validator);
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_u8(WIRE_VERSION);
        e.put_u64(self.height);
        e.put_u64(self.round);
        e.put_fixed(&self.block_hash);
        e.put_u32(self.precommits.len() as u32);
        for vote in &self.precommits {
            let bytes = vote.encode();
            e.put_bytes(&bytes);
        }
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ConsensusError> {
        if bytes.len() > MAX_CERTIFICATE_BYTES {
            return Err(ConsensusError::InvalidMessage);
        }
        let mut d = Decoder::new(bytes);
        let version = d.u8()?;
        if version != WIRE_VERSION {
            return Err(ConsensusError::InvalidWireVersion {
                what: "certificate",
                got: version,
            });
        }
        let height = d.u64()?;
        let round = d.u64()?;
        let block_hash = d.take_fixed()?;
        let count = d.u32()? as usize;
        if count > VALIDATOR_COUNT {
            return Err(ConsensusError::InvalidMessage);
        }
        let mut precommits = Vec::with_capacity(count);
        for _ in 0..count {
            let inner = d.bytes(MAX_SIGNED_VOTE_BYTES)?;
            precommits.push(SignedVote::decode(inner)?);
        }
        d.finish()?;
        Ok(Self {
            height,
            round,
            block_hash,
            precommits,
        })
    }
}

/// Holder of one validator's consensus signing key. `Debug` never prints the
/// private key.
#[derive(Clone, PartialEq, Eq)]
pub struct VoteSigner {
    validator: u8,
    signing_key: [u8; ML_DSA_87_PRIVATE_KEY_LEN],
    verification_key: [u8; ML_DSA_87_PUBLIC_KEY_LEN],
}

impl fmt::Debug for VoteSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VoteSigner")
            .field("validator", &self.validator)
            .field("signing_key", &"<redacted>")
            .finish()
    }
}

impl VoteSigner {
    pub fn from_keypair(
        validator: u8,
        keypair: &MlDsaKeyPair,
    ) -> Result<Self, ConsensusError> {
        if validator as usize >= VALIDATOR_COUNT {
            return Err(ConsensusError::InvalidValidatorIndex { index: validator });
        }
        Ok(Self {
            validator,
            signing_key: keypair.signing_key,
            verification_key: keypair.verification_key,
        })
    }

    pub fn validator(&self) -> u8 {
        self.validator
    }

    fn sign_vote(&self, vote: Vote) -> Result<SignedVote, ConsensusError> {
        debug_assert_eq!(vote.validator, self.validator);
        sign_vote(&self.signing_key, vote)
    }

    fn sign_proposal(&self, proposal: Proposal) -> Result<SignedProposal, ConsensusError> {
        debug_assert_eq!(proposal.proposer, self.validator);
        sign_proposal(&self.signing_key, proposal)
    }
}

/// Verified votes for one round. At most one vote per validator and kind is
/// kept; a conflicting vote is reported as `Equivocation` and never replaces
/// the first one.
#[derive(Clone, Debug, Default)]
struct RoundVotes {
    prevotes: BTreeMap<u8, SignedVote>,
    precommits: BTreeMap<u8, SignedVote>,
}

/// Per-validator state machine for one height at a time. The node layer owns
/// state application, proof verification, persistence, timers and networking.
pub struct Consensus {
    validators: ValidatorSet,
    signer: VoteSigner,
    chain_id: Hash,
    height: u64,
    round: u64,
    step: Step,
    proposal: Option<crate::Block>,
    sent_proposal: Option<SignedProposal>,
    /// Verified votes indexed by round. Bounded to
    /// `[round - MAX_PAST_ROUNDS, round + MAX_FUTURE_ROUNDS]`.
    votes: BTreeMap<u64, RoundVotes>,
    /// Tendermint lock. `locked_round == None` is the paper's `-1`.
    locked_block: Option<crate::Block>,
    locked_round: Option<u64>,
    /// Latest block for which a 2f+1 prevote quorum was observed together with
    /// its proposal (`valid_round == None` is the paper's `validRound = -1`).
    valid_block: Option<crate::Block>,
    valid_round: Option<u64>,
    pending_commit: Option<CommitCertificate>,
}

impl Consensus {
    pub fn new(
        validators: ValidatorSet,
        signer: VoteSigner,
        chain_id: Hash,
        height: u64,
    ) -> Result<Self, ConsensusError> {
        if signer.verification_key != *validators.public_key(signer.validator)? {
            return Err(ConsensusError::InvalidSignerKey);
        }
        Ok(Self {
            validators,
            signer,
            chain_id,
            height,
            round: 0,
            step: Step::Propose,
            proposal: None,
            sent_proposal: None,
            votes: BTreeMap::new(),
            locked_block: None,
            locked_round: None,
            valid_block: None,
            valid_round: None,
            pending_commit: None,
        })
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn round(&self) -> u64 {
        self.round
    }

    pub fn step(&self) -> Step {
        self.step
    }

    pub fn validator(&self) -> u8 {
        self.signer.validator
    }

    pub fn chain_id(&self) -> Hash {
        self.chain_id
    }

    pub fn is_proposer(&self) -> bool {
        proposer_for(self.height, self.round) == self.signer.validator
    }

    pub fn proposal_hash(&self) -> Option<Hash> {
        self.proposal.as_ref().map(crate::Block::hash)
    }

    pub fn locked_hash(&self) -> Option<Hash> {
        self.locked_block.as_ref().map(crate::Block::hash)
    }

    /// Round in which this validator last locked a block (`None` is -1).
    pub fn locked_round(&self) -> Option<u64> {
        self.locked_round
    }

    pub fn valid_hash(&self) -> Option<Hash> {
        self.valid_block.as_ref().map(crate::Block::hash)
    }

    /// Round in which this validator last observed a 2f+1 prevote quorum
    /// together with the matching proposal (`None` is -1).
    pub fn valid_round(&self) -> Option<u64> {
        self.valid_round
    }

    pub fn locked_block(&self) -> Option<&crate::Block> {
        self.locked_block.as_ref()
    }

    /// Latest block backed by an observed prevote quorum. A correct proposer
    /// re-proposes this block (or the locked block when it is newer) with
    /// `valid_round`.
    pub fn valid_block(&self) -> Option<&crate::Block> {
        self.valid_block.as_ref()
    }

    /// Hash of a verified commit certificate waiting for its full block.
    pub fn pending_commit_hash(&self) -> Option<Hash> {
        self.pending_commit.as_ref().map(|certificate| certificate.block_hash)
    }

    /// Number of votes currently retained across all stored rounds. The
    /// retention window is bounded by `MAX_PAST_ROUNDS + MAX_FUTURE_ROUNDS`.
    pub fn buffered_vote_count(&self) -> usize {
        self.votes
            .values()
            .map(|round| round.prevotes.len() + round.precommits.len())
            .sum()
    }

    fn current_proposer(&self) -> u8 {
        proposer_for(self.height, self.round)
    }

    fn make_vote(
        &self,
        kind: VoteKind,
        block_hash: Option<Hash>,
    ) -> Result<SignedVote, ConsensusError> {
        self.signer.sign_vote(Vote {
            chain_id: self.chain_id,
            height: self.height,
            round: self.round,
            kind,
            block_hash,
            validator: self.signer.validator,
        })
    }

    fn votes_mut(&mut self, round: u64) -> &mut RoundVotes {
        self.votes.entry(round).or_default()
    }

    fn record_vote(&mut self, round: u64, kind: VoteKind, signed: SignedVote) {
        let validator = signed.vote.validator;
        let round_votes = self.votes.entry(round).or_default();
        match kind {
            VoteKind::Prevote => round_votes.prevotes.insert(validator, signed),
            VoteKind::Precommit => round_votes.precommits.insert(validator, signed),
        };
    }

    fn vote_for(&self, round: u64, kind: VoteKind, validator: u8) -> Option<&SignedVote> {
        let round_votes = self.votes.get(&round)?;
        match kind {
            VoteKind::Prevote => round_votes.prevotes.get(&validator),
            VoteKind::Precommit => round_votes.precommits.get(&validator),
        }
    }

    fn find_block(&self, hash: &Hash) -> Option<crate::Block> {
        for block in [
            self.proposal.as_ref(),
            self.valid_block.as_ref(),
            self.locked_block.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if block.hash() == *hash {
                return Some(block.clone());
            }
        }
        None
    }

    fn quorum_value(
        votes: &BTreeMap<u8, SignedVote>,
    ) -> Result<Option<Option<Hash>>, ConsensusError> {
        let mut counts: BTreeMap<Option<Hash>, usize> = BTreeMap::new();
        for signed in votes.values() {
            *counts.entry(signed.vote.block_hash).or_insert(0) += 1;
        }
        let mut quorum = counts
            .into_iter()
            .filter(|(_, count)| *count >= QUORUM)
            .map(|(value, _)| value);
        let first = quorum.next();
        if quorum.next().is_some() {
            return Err(ConsensusError::ConflictingQuorums);
        }
        Ok(first)
    }

    fn quorum_for(
        &self,
        round: u64,
        kind: VoteKind,
    ) -> Result<Option<Option<Hash>>, ConsensusError> {
        let Some(round_votes) = self.votes.get(&round) else {
            return Ok(None);
        };
        let votes = match kind {
            VoteKind::Prevote => &round_votes.prevotes,
            VoteKind::Precommit => &round_votes.precommits,
        };
        Self::quorum_value(votes)
    }

    fn has_prevote_quorum(&self, round: u64, hash: Hash) -> Result<bool, ConsensusError> {
        Ok(matches!(
            self.quorum_for(round, VoteKind::Prevote)?,
            Some(Some(quorum_hash)) if quorum_hash == hash
        ))
    }

    /// The locally cached valid block proves that its `valid_round` had a
    /// polka even if the old votes have since fallen out of the bounded window.
    fn local_valid_proves(&self, round: u64, hash: Hash) -> bool {
        self.valid_round == Some(round)
            && self
                .valid_block
                .as_ref()
                .is_some_and(|block| block.hash() == hash)
    }

    /// Standard Tendermint prevote decision for a proposal at `self.round`.
    /// `valid_round == None` is the paper's `vr = -1` proposal rule. A proposal
    /// with `valid_round = Some(vr)` may be prevoted only when 2f+1 prevotes
    /// for the same block at `vr` are known and ``locked_round <= vr`` (or the
    /// locked value is the proposed block). A locked validator never prevotes
    /// a conflicting block without that higher-round polka.
    fn should_prevote(
        &self,
        hash: Hash,
        valid_round: Option<u64>,
    ) -> Result<bool, ConsensusError> {
        match valid_round {
            None => Ok(self
                .locked_block
                .as_ref()
                .is_none_or(|locked| locked.hash() == hash)),
            Some(vr) => {
                if vr >= self.round {
                    return Ok(false);
                }
                if !(self.has_prevote_quorum(vr, hash)? || self.local_valid_proves(vr, hash)) {
                    return Ok(false);
                }
                let lock_allows = match (&self.locked_block, self.locked_round) {
                    (None, _) => true,
                    (Some(locked), Some(locked_round)) => {
                        locked_round <= vr || locked.hash() == hash
                    }
                    (Some(locked), None) => locked.hash() == hash,
                };
                Ok(lock_allows)
            }
        }
    }

    fn certificate_for(&self, round: u64, hash: Hash) -> Result<CommitCertificate, ConsensusError> {
        let Some(round_votes) = self.votes.get(&round) else {
            return Err(ConsensusError::InsufficientVotes {
                got: 0,
                need: QUORUM,
            });
        };
        let precommits: Vec<SignedVote> = round_votes
            .precommits
            .values()
            .filter(|signed| signed.vote.block_hash == Some(hash))
            .cloned()
            .collect();
        if precommits.len() < QUORUM {
            return Err(ConsensusError::InsufficientVotes {
                got: precommits.len(),
                need: QUORUM,
            });
        }
        Ok(CommitCertificate {
            height: self.height,
            round,
            block_hash: hash,
            precommits,
        })
    }

    fn prune_votes(&mut self) {
        let minimum = self.round.saturating_sub(MAX_PAST_ROUNDS);
        self.votes.retain(|round, _| *round >= minimum);
    }

    /// Highest future round for which verified votes from at least f+1 = 2
    /// distinct validators are buffered. Any message type counts; two votes
    /// from the same validator (even of different kinds) count once.
    fn round_skip_target(&self) -> Option<u64> {
        let mut target = None;
        for (&round, round_votes) in &self.votes {
            if round <= self.round {
                continue;
            }
            let mut senders = [false; VALIDATOR_COUNT];
            for validator in round_votes
                .prevotes
                .keys()
                .chain(round_votes.precommits.keys())
            {
                if let Some(present) = senders.get_mut(*validator as usize) {
                    *present = true;
                }
            }
            if senders.iter().filter(|present| **present).count() >= ROUND_SKIP_QUORUM {
                target = Some(round);
            }
        }
        target
    }

    /// Tendermint's f+1 round-skip rule. Locks and valid values are preserved:
    /// only the round, step and current-round proposal are reset.
    fn jump_to_round(&mut self, target: u64) -> Result<(), ConsensusError> {
        if target <= self.round {
            return Ok(());
        }
        self.round = target;
        self.step = Step::Propose;
        self.proposal = None;
        self.sent_proposal = None;
        self.prune_votes();
        Ok(())
    }

    fn start_next_round(&mut self) -> Result<(), ConsensusError> {
        self.round = self.round.checked_add(1).ok_or(ConsensusError::RoundOverflow)?;
        self.step = Step::Propose;
        self.proposal = None;
        self.sent_proposal = None;
        // Votes of old rounds remain available (within the bounded window) for
        // valid-round polka checks and late commit certificates. Locked/valid
        // values and a pending commit certificate survive a round change; they
        // are cleared only by finalization or a height reset.
        self.prune_votes();
        Ok(())
    }

    /// Evaluates prevote/precommit quorums and (nil) round changes until no
    /// further state transition is enabled. Every signature is produced once
    /// per validator, kind and round.
    fn advance_state(&mut self) -> Result<Vec<ConsensusAction>, ConsensusError> {
        let mut out = Vec::new();
        if self.step == Step::Committed {
            return Ok(out);
        }
        loop {
            let mut changed = false;

            // Finality. A commit certificate is self-contained and final: a
            // local lock on an older block never blocks committing a newer
            // precommit quorum. Keep the certificate until its matching full
            // block arrives, including across round changes and timeouts.
            if let Some(certificate) = self.pending_commit.clone() {
                if let Some(block) = self.find_block(&certificate.block_hash) {
                    self.pending_commit = None;
                    self.step = Step::Committed;
                    out.push(ConsensusAction::Committed { certificate, block });
                    return Ok(out);
                }
            }
            let rounds: Vec<u64> = self.votes.keys().copied().collect();
            for round in rounds {
                let Some(hash) = (match self.quorum_for(round, VoteKind::Precommit)? {
                    Some(Some(hash)) => Some(hash),
                    _ => None,
                }) else {
                    continue;
                };
                let same_pending = match &self.pending_commit {
                    Some(existing) => {
                        if existing.block_hash != hash {
                            return Err(ConsensusError::ConflictingQuorums);
                        }
                        true
                    }
                    None => false,
                };
                if !same_pending {
                    self.pending_commit = Some(self.certificate_for(round, hash)?);
                }
                if let Some(block) = self.find_block(&hash) {
                    let certificate = self
                        .pending_commit
                        .take()
                        .ok_or(ConsensusError::ConflictingQuorums)?;
                    self.step = Step::Committed;
                    out.push(ConsensusAction::Committed { certificate, block });
                    return Ok(out);
                }
            }

            // 2f+1 precommits for nil at the current round ends the round.
            if matches!(
                self.quorum_for(self.round, VoteKind::Precommit)?,
                Some(None)
            ) {
                self.start_next_round()?;
                out.push(ConsensusAction::RoundAdvanced { round: self.round });
                changed = true;
                if changed {
                    continue;
                }
            }

            // Current-round proposal + 2f+1 prevotes. This is Tendermint's lock
            // update, and also the unlock/relock path for a higher round: a
            // validator that prevoted nil, or is still locked on an older
            // block, locks the polka block at the current round and precommits
            // it. The same rule refreshes validValue/validRound when step is
            // already precommit (e.g. after a prevote timeout), without sending
            // a second precommit.
            match self.quorum_for(self.round, VoteKind::Prevote)? {
                Some(Some(hash)) => {
                    let proposal_matches = self
                        .proposal
                        .as_ref()
                        .is_some_and(|block| block.hash() == hash);
                    if proposal_matches {
                        match self.step {
                            Step::Prevote => {
                                let block = self
                                    .proposal
                                    .clone()
                                    .ok_or(ConsensusError::InvalidBlock)?;
                                self.locked_block = Some(block.clone());
                                self.locked_round = Some(self.round);
                                self.valid_block = Some(block);
                                self.valid_round = Some(self.round);
                                let vote = self.make_vote(VoteKind::Precommit, Some(hash))?;
                                self.record_vote(
                                    self.round,
                                    VoteKind::Precommit,
                                    vote.clone(),
                                );
                                self.step = Step::Precommit;
                                out.push(ConsensusAction::Vote(vote));
                                changed = true;
                            }
                            Step::Precommit => {
                                if self.valid_round != Some(self.round) {
                                    let block = self
                                        .proposal
                                        .clone()
                                        .ok_or(ConsensusError::InvalidBlock)?;
                                    self.valid_block = Some(block);
                                    self.valid_round = Some(self.round);
                                    changed = true;
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Some(None) => {
                    if self.step == Step::Prevote {
                        let vote = self.make_vote(VoteKind::Precommit, None)?;
                        self.record_vote(self.round, VoteKind::Precommit, vote.clone());
                        self.step = Step::Precommit;
                        out.push(ConsensusAction::Vote(vote));
                        changed = true;
                    }
                }
                None => {}
            }
            if changed {
                continue;
            }
            break;
        }
        Ok(out)
    }

    /// Proposes a block when this node is the deterministic proposer for the
    /// current height and round. Returns the signed proposal and this node's
    /// prevote for broadcast. If this validator has a valid or locked block,
    /// `block` must be that exact block: it is re-proposed with `valid_round`
    /// and a conflicting block is rejected with `MustReproposeValidBlock`.
    pub fn propose(&mut self, block: crate::Block) -> Result<Vec<ConsensusAction>, ConsensusError> {
        if self.step != Step::Propose {
            return Err(ConsensusError::CannotProposeInStep(self.step));
        }
        if !self.is_proposer() {
            return Err(ConsensusError::WrongProposer {
                expected: self.current_proposer(),
                got: self.signer.validator,
            });
        }
        if self.proposal.is_some() {
            return Err(ConsensusError::ConflictingProposal);
        }
        block.validate_structure()?;
        if block.chain_id != self.chain_id {
            return Err(ConsensusError::BlockWrongChain);
        }
        if block.height != self.height {
            return Err(ConsensusError::BlockWrongHeight {
                expected: self.height,
                got: block.height,
            });
        }
        let hash = block.hash();
        // A correct proposer must re-propose the locked/valid block. It never
        // creates a conflicting proposal while it holds a lock; the signed
        // proposal carries valid_round so receivers can check the polka.
        if let Some(required) = self.valid_block.as_ref().or(self.locked_block.as_ref()) {
            if required.hash() != hash {
                return Err(ConsensusError::MustReproposeValidBlock);
            }
        }
        let valid_round = if self.valid_block.is_some() {
            self.valid_round
        } else {
            None
        };
        let prevote_hash = if self.should_prevote(hash, valid_round)? {
            Some(hash)
        } else {
            None
        };
        let proposal = Proposal {
            chain_id: self.chain_id,
            height: self.height,
            round: self.round,
            proposer: self.signer.validator,
            valid_round,
            block: block.clone(),
        };
        let signed = self.signer.sign_proposal(proposal)?;
        let vote = self.make_vote(VoteKind::Prevote, prevote_hash)?;
        self.proposal = Some(block);
        self.sent_proposal = Some(signed.clone());
        self.record_vote(self.round, VoteKind::Prevote, vote.clone());
        self.step = Step::Prevote;
        let mut out = vec![ConsensusAction::Proposal(signed), ConsensusAction::Vote(vote)];
        out.extend(self.advance_state()?);
        Ok(out)
    }

    /// Receives a signed proposal. The caller MUST perform proof/state
    /// validation and pass the result as `block_is_valid`; `false` rejects the
    /// proposal without recording a prevote.
    pub fn receive_proposal(
        &mut self,
        signed: &SignedProposal,
        block_is_valid: bool,
    ) -> Result<Vec<ConsensusAction>, ConsensusError> {
        self.validators.verify_proposal(signed)?;
        let proposal = &signed.proposal;
        if proposal.chain_id != self.chain_id {
            return Err(ConsensusError::WrongChain);
        }
        if proposal.height != self.height || proposal.round != self.round {
            return Ok(Vec::new());
        }
        let expected = self.current_proposer();
        if proposal.proposer != expected {
            return Err(ConsensusError::WrongProposer {
                expected,
                got: proposal.proposer,
            });
        }
        if self.step == Step::Committed {
            return Ok(Vec::new());
        }
        proposal.block.validate_structure()?;
        if proposal.block.chain_id != self.chain_id {
            return Err(ConsensusError::BlockWrongChain);
        }
        if proposal.block.height != self.height {
            return Err(ConsensusError::BlockWrongHeight {
                expected: self.height,
                got: proposal.block.height,
            });
        }
        if !block_is_valid {
            return Err(ConsensusError::InvalidBlock);
        }
        let hash = proposal.block.hash();
        if let Some(existing) = &self.proposal {
            if existing.hash() != hash {
                return Err(ConsensusError::ConflictingProposal);
            }
            // The current-round proposal was already accepted (and validated by
            // the node layer); processing it again cannot change any state.
            return Ok(Vec::new());
        }
        self.proposal = Some(proposal.block.clone());

        let mut out = Vec::new();
        if self.step == Step::Propose
            && self
                .vote_for(self.round, VoteKind::Prevote, self.signer.validator)
                .is_none()
        {
            let prevote_hash = if self.should_prevote(hash, proposal.valid_round)? {
                Some(hash)
            } else {
                None
            };
            let vote = self.make_vote(VoteKind::Prevote, prevote_hash)?;
            self.record_vote(self.round, VoteKind::Prevote, vote.clone());
            self.step = Step::Prevote;
            out.push(ConsensusAction::Vote(vote));
        }
        out.extend(self.advance_state()?);
        Ok(out)
    }

    /// Receives one signed vote. Duplicate identical votes are idempotent.
    /// A different vote from the same validator at the same height, round and
    /// kind returns `Equivocation` and leaves the first vote untouched.
    pub fn receive_vote(
        &mut self,
        signed: &SignedVote,
    ) -> Result<Vec<ConsensusAction>, ConsensusError> {
        self.validators.verify_vote(signed)?;
        let vote = &signed.vote;
        if vote.chain_id != self.chain_id {
            return Err(ConsensusError::WrongChain);
        }
        if vote.height != self.height {
            return Ok(Vec::new());
        }
        if self.step == Step::Committed {
            return Ok(Vec::new());
        }
        // Verified future-round votes are buffered only inside the bounded
        // look-ahead window. Old-round votes remain useful (within the bounded
        // look-back) for valid_round polka checks and late commit certificates.
        let maximum = self.round.saturating_add(MAX_FUTURE_ROUNDS);
        let minimum = self.round.saturating_sub(MAX_PAST_ROUNDS);
        if vote.round > maximum || vote.round < minimum {
            return Ok(Vec::new());
        }
        let validator = vote.validator;
        let kind = vote.kind;
        let existing = self
            .vote_for(vote.round, kind, validator)
            .map(|existing| existing.vote == *vote);
        if let Some(identical) = existing {
            if identical {
                return Ok(Vec::new());
            }
            return Err(ConsensusError::Equivocation { validator });
        }
        let round_votes = self.votes_mut(vote.round);
        let map = match kind {
            VoteKind::Prevote => &mut round_votes.prevotes,
            VoteKind::Precommit => &mut round_votes.precommits,
        };
        map.insert(validator, signed.clone());
        let mut out = Vec::new();
        // Tendermint f+1 round skip: f+1 = 2 distinct validators with verified
        // votes from the same higher round. Locks and valid values are kept.
        if let Some(target) = self.round_skip_target() {
            if target > self.round {
                self.jump_to_round(target)?;
                out.push(ConsensusAction::RoundAdvanced { round: target });
            }
        }
        out.extend(self.advance_state()?);
        Ok(out)
    }

    /// Local round timeout. Propose -> prevote nil; Prevote -> precommit nil;
    /// Precommit -> next round. Nil votes can also advance a round earlier when
    /// a quorum is observed. There is no wall-clock dependency in this crate.
    pub fn on_timeout(&mut self) -> Result<Vec<ConsensusAction>, ConsensusError> {
        if self.step == Step::Committed {
            return Ok(Vec::new());
        }
        match self.step {
            Step::Propose => {
                if self
                    .vote_for(self.round, VoteKind::Prevote, self.signer.validator)
                    .is_some()
                {
                    return self.advance_state();
                }
                let vote = self.make_vote(VoteKind::Prevote, None)?;
                self.record_vote(self.round, VoteKind::Prevote, vote.clone());
                self.step = Step::Prevote;
                let mut out = vec![ConsensusAction::Vote(vote)];
                out.extend(self.advance_state()?);
                Ok(out)
            }
            Step::Prevote => {
                if self
                    .vote_for(self.round, VoteKind::Precommit, self.signer.validator)
                    .is_some()
                {
                    return self.advance_state();
                }
                let vote = self.make_vote(VoteKind::Precommit, None)?;
                self.record_vote(self.round, VoteKind::Precommit, vote.clone());
                self.step = Step::Precommit;
                let mut out = vec![ConsensusAction::Vote(vote)];
                out.extend(self.advance_state()?);
                Ok(out)
            }
            Step::Precommit => {
                self.start_next_round()?;
                let mut out = vec![ConsensusAction::RoundAdvanced { round: self.round }];
                out.extend(self.advance_state()?);
                Ok(out)
            }
            Step::Committed => Ok(Vec::new()),
        }
    }

    /// Current proposal and all votes known in this round, for gossip/repair
    /// after message loss or a partition heals. Broadcaster should tolerate
    /// duplicates.
    pub fn retransmit(&self) -> Vec<ConsensusMessage> {
        if self.step == Step::Committed {
            return Vec::new();
        }
        let mut out = Vec::new();
        if let Some(proposal) = &self.sent_proposal {
            out.push(ConsensusMessage::Proposal(proposal.clone()));
        }
        if let Some(round_votes) = self.votes.get(&self.round) {
            out.extend(
                round_votes
                    .prevotes
                    .values()
                    .map(|vote| ConsensusMessage::Vote(vote.clone())),
            );
            out.extend(
                round_votes
                    .precommits
                    .values()
                    .map(|vote| ConsensusMessage::Vote(vote.clone())),
            );
        }
        out
    }

    /// Moves to a later height after a verified commit or state sync. Votes and
    /// locks belong to the old height and are cleared. The same height is a
    /// no-op so duplicate commit certificates are harmless.
    pub fn reset_to_height(&mut self, height: u64) -> Result<(), ConsensusError> {
        if height < self.height {
            return Err(ConsensusError::InvalidHeightReset {
                current: self.height,
                requested: height,
            });
        }
        if height == self.height {
            return Ok(());
        }
        self.height = height;
        self.round = 0;
        self.step = Step::Propose;
        self.proposal = None;
        self.sent_proposal = None;
        self.votes.clear();
        self.locked_block = None;
        self.locked_round = None;
        self.valid_block = None;
        self.valid_round = None;
        self.pending_commit = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gram_crypto::ml_dsa_validator_only::generate_key_pair;
    use gram_types::ML_DSA_87_PUBLIC_KEY_LEN;

    fn setup() -> (ValidatorSet, Vec<MlDsaKeyPair>) {
        let keys: Vec<MlDsaKeyPair> = (1u8..=4)
            .map(|seed| generate_key_pair(&[seed; 32]))
            .collect();
        let public: Vec<[u8; ML_DSA_87_PUBLIC_KEY_LEN]> = keys
            .iter()
            .map(|pair| pair.verification_key)
            .collect();
        (ValidatorSet::from_public_keys(&public).unwrap(), keys)
    }

    fn make_consensus(
        validators: &ValidatorSet,
        keys: &[MlDsaKeyPair],
        validator: u8,
        chain: Hash,
        height: u64,
    ) -> Consensus {
        let signer = VoteSigner::from_keypair(validator, &keys[validator as usize]).unwrap();
        Consensus::new(validators.clone(), signer, chain, height).unwrap()
    }

    fn make_block(chain: Hash, height: u64, tag: u8) -> crate::Block {
        crate::Block::new(chain, height, [0x10; 64], [tag; 64], Vec::new()).unwrap()
    }

    fn make_prevote(
        keys: &[MlDsaKeyPair],
        chain: Hash,
        height: u64,
        round: u64,
        block_hash: Option<Hash>,
        validator: u8,
    ) -> SignedVote {
        sign_vote(
            &keys[validator as usize].signing_key,
            Vote {
                chain_id: chain,
                height,
                round,
                kind: VoteKind::Prevote,
                block_hash,
                validator,
            },
        )
        .unwrap()
    }

    fn make_precommit(
        keys: &[MlDsaKeyPair],
        chain: Hash,
        height: u64,
        round: u64,
        block_hash: Option<Hash>,
        validator: u8,
    ) -> SignedVote {
        sign_vote(
            &keys[validator as usize].signing_key,
            Vote {
                chain_id: chain,
                height,
                round,
                kind: VoteKind::Precommit,
                block_hash,
                validator,
            },
        )
        .unwrap()
    }

    fn make_proposal(
        keys: &[MlDsaKeyPair],
        chain: Hash,
        height: u64,
        round: u64,
        proposer: u8,
        valid_round: Option<u64>,
        block: &crate::Block,
    ) -> SignedProposal {
        sign_proposal(
            &keys[proposer as usize].signing_key,
            Proposal {
                chain_id: chain,
                height,
                round,
                proposer,
                valid_round,
                block: block.clone(),
            },
        )
        .unwrap()
    }

    fn has_vote(actions: &[ConsensusAction], kind: VoteKind, block_hash: Option<Hash>) -> bool {
        actions.iter().any(|action| {
            matches!(
                action,
                ConsensusAction::Vote(vote)
                    if vote.vote.kind == kind && vote.vote.block_hash == block_hash
            )
        })
    }

    /// Gets a fresh round-0 validator locked on `block` via a proposal plus a
    /// prevote quorum (the validator's own prevote is the third vote).
    fn lock_at_round_zero(
        consensus: &mut Consensus,
        keys: &[MlDsaKeyPair],
        chain: Hash,
        block: &crate::Block,
    ) -> Hash {
        let height = consensus.height();
        let round = consensus.round();
        assert_eq!(round, 0);
        let proposer = proposer_for(height, round);
        assert_ne!(proposer, consensus.validator());
        let hash = block.hash();
        let actions = consensus
            .receive_proposal(
                &make_proposal(keys, chain, height, round, proposer, None, block),
                true,
            )
            .unwrap();
        assert!(has_vote(&actions, VoteKind::Prevote, Some(hash)));
        let mut prevotes = 1;
        for validator in 0..VALIDATOR_COUNT as u8 {
            if validator == consensus.validator() || prevotes >= QUORUM {
                continue;
            }
            consensus
                .receive_vote(&make_prevote(
                    keys,
                    chain,
                    height,
                    round,
                    Some(hash),
                    validator,
                ))
                .unwrap();
            prevotes += 1;
        }
        assert_eq!(consensus.locked_hash(), Some(hash));
        assert_eq!(consensus.locked_round(), Some(0));
        assert_eq!(consensus.valid_hash(), Some(hash));
        assert_eq!(consensus.valid_round(), Some(0));
        assert_eq!(consensus.step(), Step::Precommit);
        hash
    }

    #[test]
    fn certificate_requires_three_distinct_ordered_precommits() {
        let (validators, keys) = setup();
        let chain = [3u8; 64];
        let block_hash = [4u8; 64];
        let signed = |validator: u8| {
            sign_vote(
                &keys[validator as usize].signing_key,
                Vote {
                    chain_id: chain,
                    height: 1,
                    round: 0,
                    kind: VoteKind::Precommit,
                    block_hash: Some(block_hash),
                    validator,
                },
            )
            .unwrap()
        };
        let mut cert = CommitCertificate {
            height: 1,
            round: 0,
            block_hash,
            precommits: vec![signed(0), signed(1), signed(2)],
        };
        cert.verify(&validators, &chain).unwrap();
        assert_eq!(CommitCertificate::decode(&cert.encode()).unwrap(), cert);
        let mut duplicate = cert.clone();
        duplicate.precommits = vec![signed(0), signed(0), signed(1), signed(2)];
        assert!(matches!(
            duplicate.verify(&validators, &chain),
            Err(ConsensusError::CertificateNotIncreasing { .. })
        ));
        let mut two = cert.clone();
        two.precommits.pop();
        assert!(matches!(
            two.verify(&validators, &chain),
            Err(ConsensusError::InsufficientVotes { got: 2, need: 3 })
        ));
        let mut wrong_kind = cert.clone();
        wrong_kind.precommits[0] = sign_vote(
            &keys[0].signing_key,
            Vote {
                chain_id: chain,
                height: 1,
                round: 0,
                kind: VoteKind::Prevote,
                block_hash: Some(block_hash),
                validator: 0,
            },
        )
        .unwrap();
        assert!(matches!(
            wrong_kind.verify(&validators, &chain),
            Err(ConsensusError::CertificateWrongKind { validator: 0 })
        ));
        cert.precommits[0].signature[0] ^= 1;
        assert!(cert.verify(&validators, &chain).is_err());
    }

    #[test]
    fn message_wire_roundtrips_and_rejects_unknown_tags() {
        let (_, keys) = setup();
        let vote = sign_vote(
            &keys[0].signing_key,
            Vote {
                chain_id: [1u8; 64],
                height: 5,
                round: 2,
                kind: VoteKind::Prevote,
                block_hash: None,
                validator: 0,
            },
        )
        .unwrap();
        let msg = ConsensusMessage::Vote(vote);
        assert_eq!(
            ConsensusMessage::decode(&msg.encode()).unwrap(),
            msg
        );
        assert!(matches!(
            ConsensusMessage::decode(&[9]),
            Err(ConsensusError::InvalidMessageTag(9))
        ));
        assert_eq!(proposer_for(1, 0), 1);
        assert_eq!(proposer_for(1, 1), 2);
        assert_eq!(proposer_for(5, 2), 3);
    }

    #[test]
    fn current_round_polka_replaces_an_older_lock_and_updates_valid_round() {
        let (validators, keys) = setup();
        let chain = [0x21; 64];
        let height = 1;
        let mut consensus = make_consensus(&validators, &keys, 0, chain, height);
        let block_a = make_block(chain, height, 0xAA);
        let hash_a = lock_at_round_zero(&mut consensus, &keys, chain, &block_a);

        // Precommit timeout: the lock and valid value survive the round change.
        let actions = consensus.on_timeout().unwrap();
        assert!(matches!(
            actions.first(),
            Some(ConsensusAction::RoundAdvanced { round: 1 })
        ));
        assert_eq!(consensus.round(), 1);
        assert_eq!(consensus.locked_hash(), Some(hash_a));
        assert_eq!(consensus.locked_round(), Some(0));
        assert_eq!(consensus.valid_hash(), Some(hash_a));
        assert_eq!(consensus.valid_round(), Some(0));

        // A fresh conflicting proposal at round 1 is prevoted nil because the
        // validator is still locked on A and the proposal has no valid_round.
        assert_eq!(proposer_for(height, 1), 2);
        let block_b = make_block(chain, height, 0xBB);
        let hash_b = block_b.hash();
        let actions = consensus
            .receive_proposal(
                &make_proposal(&keys, chain, height, 1, 2, None, &block_b),
                true,
            )
            .unwrap();
        assert!(has_vote(&actions, VoteKind::Prevote, None));
        assert!(!has_vote(&actions, VoteKind::Prevote, Some(hash_b)));
        assert_eq!(consensus.locked_hash(), Some(hash_a));

        // The current-round prevote quorum for B, together with its proposal,
        // relocks the validator at round 1 and precommits B even though it
        // prevoted nil and was locked on A at an older round.
        consensus
            .receive_vote(&make_prevote(&keys, chain, height, 1, Some(hash_b), 1))
            .unwrap();
        consensus
            .receive_vote(&make_prevote(&keys, chain, height, 1, Some(hash_b), 2))
            .unwrap();
        let relock = consensus
            .receive_vote(&make_prevote(&keys, chain, height, 1, Some(hash_b), 3))
            .unwrap();
        assert!(has_vote(&relock, VoteKind::Precommit, Some(hash_b)));
        assert_eq!(consensus.step(), Step::Precommit);
        assert_eq!(consensus.locked_hash(), Some(hash_b));
        assert_eq!(consensus.locked_round(), Some(1));
        assert_eq!(consensus.valid_hash(), Some(hash_b));
        assert_eq!(consensus.valid_round(), Some(1));

        // A precommit quorum for the new block is final even though the
        // validator was locked on a different block at an older round.
        consensus
            .receive_vote(&make_precommit(&keys, chain, height, 1, Some(hash_b), 1))
            .unwrap();
        let committed = consensus
            .receive_vote(&make_precommit(&keys, chain, height, 1, Some(hash_b), 2))
            .unwrap();
        let certificate = committed
            .iter()
            .find_map(|action| match action {
                ConsensusAction::Committed {
                    certificate,
                    block,
                } => {
                    assert_eq!(block.hash(), hash_b);
                    Some(certificate)
                }
                _ => None,
            })
            .expect("precommit quorum for B finalizes it");
        assert_eq!(certificate.round, 1);
        assert_eq!(certificate.block_hash, hash_b);
        assert_eq!(consensus.step(), Step::Committed);
    }

    #[test]
    fn valid_round_reproposal_lets_a_locked_proposer_prevote_the_polka_block() {
        let (validators, keys) = setup();
        let chain = [0x22; 64];
        let height = 2;
        let mut consensus = make_consensus(&validators, &keys, 0, chain, height);
        let block_a = make_block(chain, height, 0xAA);
        let hash_a = lock_at_round_zero(&mut consensus, &keys, chain, &block_a);

        consensus.on_timeout().unwrap();
        assert_eq!(consensus.round(), 1);
        assert_eq!(proposer_for(height, 1), 3);
        let block_b = make_block(chain, height, 0xBB);
        let hash_b = block_b.hash();
        let nil_prevote = consensus
            .receive_proposal(
                &make_proposal(&keys, chain, height, 1, 3, None, &block_b),
                true,
            )
            .unwrap();
        assert!(has_vote(&nil_prevote, VoteKind::Prevote, None));
        assert_eq!(consensus.locked_hash(), Some(hash_a));

        // Prevote timeout: precommit nil. The round-1 polka for B still updates
        // valid_block/valid_round, but the old lock on A remains.
        let nil_precommit = consensus.on_timeout().unwrap();
        assert!(has_vote(&nil_precommit, VoteKind::Precommit, None));
        assert_eq!(consensus.step(), Step::Precommit);
        for validator in [1u8, 2, 3] {
            let actions = consensus
                .receive_vote(&make_prevote(
                    &keys,
                    chain,
                    height,
                    1,
                    Some(hash_b),
                    validator,
                ))
                .unwrap();
            assert!(
                !has_vote(&actions, VoteKind::Precommit, Some(hash_b)),
                "validator already precommitted nil in round 1"
            );
        }
        assert_eq!(consensus.step(), Step::Precommit);
        assert_eq!(consensus.locked_hash(), Some(hash_a));
        assert_eq!(consensus.locked_round(), Some(0));
        assert_eq!(consensus.valid_hash(), Some(hash_b));
        assert_eq!(consensus.valid_round(), Some(1));

        // The next proposer is validator 0. It must re-propose valid block B
        // with valid_round = 1 and may prevote it although locked on A at 0.
        consensus.on_timeout().unwrap();
        assert_eq!(consensus.round(), 2);
        assert_eq!(consensus.step(), Step::Propose);
        assert!(consensus.is_proposer());
        let actions = consensus.propose(block_b.clone()).unwrap();
        let signed = actions
            .iter()
            .find_map(|action| match action {
                ConsensusAction::Proposal(proposal) => Some(proposal),
                _ => None,
            })
            .expect("proposer emits its proposal");
        assert_eq!(signed.proposal.valid_round, Some(1));
        assert_eq!(signed.proposal.block.hash(), hash_b);
        assert!(has_vote(&actions, VoteKind::Prevote, Some(hash_b)));
        assert!(!has_vote(&actions, VoteKind::Prevote, None));

        // The current-round polka for B relocks the validator at round 2.
        consensus
            .receive_vote(&make_prevote(&keys, chain, height, 2, Some(hash_b), 1))
            .unwrap();
        let relock = consensus
            .receive_vote(&make_prevote(&keys, chain, height, 2, Some(hash_b), 2))
            .unwrap();
        assert!(has_vote(&relock, VoteKind::Precommit, Some(hash_b)));
        assert_eq!(consensus.locked_hash(), Some(hash_b));
        assert_eq!(consensus.locked_round(), Some(2));
        assert_eq!(consensus.valid_round(), Some(2));
    }

    #[test]
    fn proposal_with_unproven_valid_round_does_not_unlock() {
        let (validators, keys) = setup();
        let chain = [0x23; 64];
        let height = 1;
        let mut consensus = make_consensus(&validators, &keys, 0, chain, height);
        let block_a = make_block(chain, height, 0xAA);
        let hash_a = lock_at_round_zero(&mut consensus, &keys, chain, &block_a);
        consensus.on_timeout().unwrap();
        assert_eq!(consensus.round(), 1);

        // Claim valid_round = 0 for B, but round 0 only had a polka for A.
        let block_b = make_block(chain, height, 0xBB);
        let hash_b = block_b.hash();
        let actions = consensus
            .receive_proposal(
                &make_proposal(&keys, chain, height, 1, 2, Some(0), &block_b),
                true,
            )
            .unwrap();
        assert!(has_vote(&actions, VoteKind::Prevote, None));
        assert!(!has_vote(&actions, VoteKind::Prevote, Some(hash_b)));
        assert_eq!(consensus.locked_hash(), Some(hash_a));
        assert_eq!(consensus.locked_round(), Some(0));
        assert_eq!(consensus.valid_hash(), Some(hash_a));
        assert_eq!(consensus.valid_round(), Some(0));
    }

    #[test]
    fn proposer_rejects_a_conflicting_block_and_reproposes_locked_block_with_valid_round() {
        let (validators, keys) = setup();
        let chain = [0x24; 64];
        let height = 3;
        let mut consensus = make_consensus(&validators, &keys, 0, chain, height);
        let block_a = make_block(chain, height, 0xAA);
        let hash_a = lock_at_round_zero(&mut consensus, &keys, chain, &block_a);

        consensus.on_timeout().unwrap();
        assert_eq!(consensus.round(), 1);
        assert_eq!(proposer_for(height, 1), 0);
        assert!(consensus.is_proposer());
        let block_b = make_block(chain, height, 0xBB);

        // A locked proposer never creates/prevotes a conflicting proposal.
        assert!(matches!(
            consensus.propose(block_b),
            Err(ConsensusError::MustReproposeValidBlock)
        ));
        assert_eq!(consensus.step(), Step::Propose);
        assert_eq!(consensus.proposal_hash(), None);
        assert_eq!(consensus.locked_hash(), Some(hash_a));

        let actions = consensus.propose(block_a.clone()).unwrap();
        let signed = actions
            .iter()
            .find_map(|action| match action {
                ConsensusAction::Proposal(proposal) => Some(proposal),
                _ => None,
            })
            .expect("locked block is re-proposed");
        assert_eq!(signed.proposal.valid_round, Some(0));
        assert_eq!(signed.proposal.block.hash(), hash_a);
        assert!(has_vote(&actions, VoteKind::Prevote, Some(hash_a)));
        assert!(!has_vote(&actions, VoteKind::Prevote, None));
        assert_eq!(consensus.step(), Step::Prevote);
    }

    #[test]
    fn future_round_votes_are_verified_bounded_and_skip_at_f_plus_one() {
        let (validators, keys) = setup();
        let chain = [0x25; 64];
        let height = 1;
        let mut consensus = make_consensus(&validators, &keys, 0, chain, height);
        let block_a = make_block(chain, height, 0xAA);
        let hash_a = lock_at_round_zero(&mut consensus, &keys, chain, &block_a);
        let baseline = consensus.buffered_vote_count();

        // Signature verification happens before buffering; a bad future vote
        // neither enters the buffer nor contributes to a round skip.
        let mut forged = make_precommit(&keys, chain, height, 5, Some(hash_a), 1);
        forged.signature[0] ^= 1;
        assert!(matches!(
            consensus.receive_vote(&forged),
            Err(ConsensusError::InvalidSignature { validator: 1 })
        ));
        assert_eq!(consensus.buffered_vote_count(), baseline);
        assert_eq!(consensus.round(), 0);

        // One validator (even with both vote kinds) is below f + 1 = 2.
        consensus
            .receive_vote(&make_precommit(&keys, chain, height, 5, Some(hash_a), 1))
            .unwrap();
        consensus
            .receive_vote(&make_prevote(&keys, chain, height, 5, Some(hash_a), 1))
            .unwrap();
        assert_eq!(consensus.round(), 0);
        assert_eq!(consensus.locked_round(), Some(0));
        assert_eq!(consensus.valid_round(), Some(0));

        // A second distinct validator at the same future round triggers the
        // f + 1 round skip; the lock and valid value are preserved.
        let skipped = consensus
            .receive_vote(&make_prevote(&keys, chain, height, 5, Some(hash_a), 2))
            .unwrap();
        assert!(skipped.iter().any(
            |action| matches!(action, ConsensusAction::RoundAdvanced { round: 5 })
        ));
        assert_eq!(consensus.round(), 5);
        assert_eq!(consensus.step(), Step::Propose);
        assert_eq!(consensus.locked_hash(), Some(hash_a));
        assert_eq!(consensus.locked_round(), Some(0));
        assert_eq!(consensus.valid_hash(), Some(hash_a));
        assert_eq!(consensus.valid_round(), Some(0));

        // The buffered votes at the skipped-to round are still applied: the
        // third precommit completes a round-5 commit certificate for the
        // locked block even though its proposal was from round 0.
        consensus
            .receive_vote(&make_precommit(&keys, chain, height, 5, Some(hash_a), 2))
            .unwrap();
        let committed = consensus
            .receive_vote(&make_precommit(&keys, chain, height, 5, Some(hash_a), 3))
            .unwrap();
        let certificate = committed
            .iter()
            .find_map(|action| match action {
                ConsensusAction::Committed {
                    certificate,
                    block,
                } => {
                    assert_eq!(block.hash(), hash_a);
                    Some(certificate)
                }
                _ => None,
            })
            .expect("buffered precommit quorum finalizes the locked block");
        assert_eq!(certificate.round, 5);
        assert_eq!(certificate.block_hash, hash_a);
        assert_eq!(consensus.step(), Step::Committed);
        assert_eq!(consensus.buffered_vote_count(), baseline + 5);
    }

    #[test]
    fn future_round_votes_beyond_the_lookahead_window_are_not_buffered() {
        let (validators, keys) = setup();
        let chain = [0x26; 64];
        let height = 1;
        let mut consensus = make_consensus(&validators, &keys, 0, chain, height);
        let baseline = consensus.buffered_vote_count();
        let too_far = MAX_FUTURE_ROUNDS + 1;
        for validator in [1u8, 2, 3] {
            let actions = consensus
                .receive_vote(&make_precommit(&keys, chain, height, too_far, None, validator))
                .unwrap();
            assert!(actions.is_empty());
            assert_eq!(consensus.round(), 0);
            assert_eq!(consensus.buffered_vote_count(), baseline);
        }
        // Exactly at the bounded look-ahead: two distinct validators skip.
        consensus
            .receive_vote(&make_precommit(
                &keys,
                chain,
                height,
                MAX_FUTURE_ROUNDS,
                None,
                1,
            ))
            .unwrap();
        consensus
            .receive_vote(&make_precommit(
                &keys,
                chain,
                height,
                MAX_FUTURE_ROUNDS,
                None,
                2,
            ))
            .unwrap();
        assert_eq!(consensus.round(), MAX_FUTURE_ROUNDS);
        assert_eq!(consensus.buffered_vote_count(), baseline + 2);
    }

    #[test]
    fn pending_commit_survives_timeouts_and_round_skips_until_its_block_arrives() {
        let (validators, keys) = setup();
        let chain = [0x27; 64];
        let height = 1;
        let mut consensus = make_consensus(&validators, &keys, 0, chain, height);
        let block_a = make_block(chain, height, 0xAA);
        let hash_a = block_a.hash();

        // A finality certificate for A arrives before the proposal/block.
        for validator in [1u8, 2, 3] {
            consensus
                .receive_vote(&make_precommit(
                    &keys,
                    chain,
                    height,
                    0,
                    Some(hash_a),
                    validator,
                ))
                .unwrap();
        }
        assert_eq!(consensus.pending_commit_hash(), Some(hash_a));
        assert_eq!(consensus.step(), Step::Propose);
        assert_eq!(consensus.locked_hash(), None);

        // Three timeouts: Propose -> prevote nil, Prevote -> precommit nil,
        // Precommit -> start_next_round. No step may clear the certificate.
        for expected_step in [Step::Prevote, Step::Precommit, Step::Propose] {
            consensus.on_timeout().unwrap();
            assert_eq!(consensus.step(), expected_step);
            assert_eq!(consensus.pending_commit_hash(), Some(hash_a));
        }
        assert_eq!(consensus.round(), 1);
        assert_eq!(consensus.pending_commit_hash(), Some(hash_a));

        // f + 1 future votes skip to round 9 and still must not clear it.
        consensus
            .receive_vote(&make_precommit(&keys, chain, height, 9, None, 1))
            .unwrap();
        consensus
            .receive_vote(&make_precommit(&keys, chain, height, 9, None, 2))
            .unwrap();
        assert_eq!(consensus.round(), 9);
        assert_eq!(consensus.step(), Step::Propose);
        assert_eq!(consensus.pending_commit_hash(), Some(hash_a));

        // The matching block finally arrives as a round-9 proposal. The old
        // round-0 certificate is emitted and the pending slot is cleared.
        assert_eq!(proposer_for(height, 9), 2);
        let actions = consensus
            .receive_proposal(
                &make_proposal(&keys, chain, height, 9, 2, None, &block_a),
                true,
            )
            .unwrap();
        let certificate = actions
            .iter()
            .find_map(|action| match action {
                ConsensusAction::Committed {
                    certificate,
                    block,
                } => {
                    assert_eq!(block.hash(), hash_a);
                    Some(certificate)
                }
                _ => None,
            })
            .expect("arrival of the certificate block commits");
        assert_eq!(certificate.round, 0);
        assert_eq!(certificate.block_hash, hash_a);
        assert_eq!(consensus.step(), Step::Committed);
        assert_eq!(consensus.pending_commit_hash(), None);
    }
}

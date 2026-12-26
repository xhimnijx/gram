use std::collections::BTreeMap;
use std::fmt;

use gram_codec::{Decoder, Encoder};
use gram_crypto::ml_dsa_validator_only::MlDsaKeyPair;
use gram_crypto::{ML_DSA_87_PRIVATE_KEY_LEN, ML_DSA_87_PUBLIC_KEY_LEN};
use gram_types::Hash;

use crate::{
    sign_proposal, sign_vote, ConsensusError, Proposal, SignedProposal, SignedVote, ValidatorSet,
    Vote, VoteKind, MAX_CERTIFICATE_BYTES, MAX_CONSENSUS_MESSAGE_BYTES, MAX_SIGNED_PROPOSAL_BYTES,
    MAX_SIGNED_VOTE_BYTES, QUORUM, VALIDATOR_COUNT, WIRE_VERSION,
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
    prevotes: BTreeMap<u8, SignedVote>,
    precommits: BTreeMap<u8, SignedVote>,
    locked_block: Option<crate::Block>,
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
            prevotes: BTreeMap::new(),
            precommits: BTreeMap::new(),
            locked_block: None,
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

    fn find_block(&self, hash: &Hash) -> Option<crate::Block> {
        if let Some(block) = &self.proposal {
            if block.hash() == *hash {
                return Some(block.clone());
            }
        }
        if let Some(block) = &self.locked_block {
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

    fn certificate_for(&self, hash: Hash) -> Result<CommitCertificate, ConsensusError> {
        let precommits: Vec<SignedVote> = self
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
            round: self.round,
            block_hash: hash,
            precommits,
        })
    }

    fn start_next_round(&mut self) -> Result<(), ConsensusError> {
        self.round = self.round.checked_add(1).ok_or(ConsensusError::RoundOverflow)?;
        self.step = Step::Propose;
        self.proposal = None;
        self.sent_proposal = None;
        self.prevotes.clear();
        self.precommits.clear();
        self.pending_commit = None;
        // A precommit lock survives a round change. It is cleared only by
        // committing the locked block or by a successful block commit.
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

            if let Some(value) = Self::quorum_value(&self.precommits)? {
                match value {
                    Some(hash) => {
                        if let Some(locked) = self.locked_block.as_ref() {
                            if locked.hash() != hash {
                                return Err(ConsensusError::ConflictingQuorums);
                            }
                        }
                        let certificate = self.certificate_for(hash)?;
                        if let Some(block) = self.find_block(&hash) {
                            self.step = Step::Committed;
                            self.pending_commit = None;
                            out.push(ConsensusAction::Committed { certificate, block });
                            return Ok(out);
                        }
                        // The certificate is valid but the full block has not
                        // arrived yet. A later proposal/message re-runs this.
                        self.pending_commit = Some(certificate);
                        return Ok(out);
                    }
                    None => {
                        self.start_next_round()?;
                        out.push(ConsensusAction::RoundAdvanced { round: self.round });
                        changed = true;
                    }
                }
            }
            if changed {
                continue;
            }

            if !self.precommits.contains_key(&self.signer.validator) {
                if let Some(value) = Self::quorum_value(&self.prevotes)? {
                    match value {
                        Some(hash) => {
                            let lock_conflict = self
                                .locked_block
                                .as_ref()
                                .map(|locked| locked.hash() != hash)
                                .unwrap_or(false);
                            if !lock_conflict {
                                if let Some(block) = self.find_block(&hash) {
                                    let vote = self.make_vote(VoteKind::Precommit, Some(hash))?;
                                    self.precommits.insert(self.signer.validator, vote.clone());
                                    self.locked_block = Some(block);
                                    self.step = Step::Precommit;
                                    out.push(ConsensusAction::Vote(vote));
                                    changed = true;
                                }
                                // Without the full block, do not precommit yet.
                            }
                        }
                        None => {
                            let vote = self.make_vote(VoteKind::Precommit, None)?;
                            self.precommits.insert(self.signer.validator, vote.clone());
                            self.step = Step::Precommit;
                            out.push(ConsensusAction::Vote(vote));
                            changed = true;
                        }
                    }
                }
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
    /// prevote for broadcast.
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
        let proposal = Proposal {
            chain_id: self.chain_id,
            height: self.height,
            round: self.round,
            proposer: self.signer.validator,
            block: block.clone(),
        };
        let signed = self.signer.sign_proposal(proposal)?;
        let vote = self.make_vote(VoteKind::Prevote, Some(hash))?;
        self.proposal = Some(block);
        self.sent_proposal = Some(signed.clone());
        self.prevotes.insert(self.signer.validator, vote.clone());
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
        } else {
            self.proposal = Some(proposal.block.clone());
        }

        let mut out = Vec::new();
        if self.step == Step::Propose
            && !self.prevotes.contains_key(&self.signer.validator)
            && self
                .locked_block
                .as_ref()
                .map(|locked| locked.hash() == hash)
                .unwrap_or(true)
        {
            let vote = self.make_vote(VoteKind::Prevote, Some(hash))?;
            self.prevotes.insert(self.signer.validator, vote.clone());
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
        if vote.height != self.height || vote.round != self.round {
            return Ok(Vec::new());
        }
        if self.step == Step::Committed {
            return Ok(Vec::new());
        }
        let map = match vote.kind {
            VoteKind::Prevote => &mut self.prevotes,
            VoteKind::Precommit => &mut self.precommits,
        };
        if let Some(existing) = map.get(&vote.validator) {
            if existing.vote == *vote {
                return Ok(Vec::new());
            }
            return Err(ConsensusError::Equivocation {
                validator: vote.validator,
            });
        }
        map.insert(vote.validator, signed.clone());
        self.advance_state()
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
                if self.prevotes.contains_key(&self.signer.validator) {
                    return Ok(Vec::new());
                }
                let vote = self.make_vote(VoteKind::Prevote, None)?;
                self.prevotes.insert(self.signer.validator, vote.clone());
                self.step = Step::Prevote;
                let mut out = vec![ConsensusAction::Vote(vote)];
                out.extend(self.advance_state()?);
                Ok(out)
            }
            Step::Prevote => {
                if self.precommits.contains_key(&self.signer.validator) {
                    return self.advance_state();
                }
                let vote = self.make_vote(VoteKind::Precommit, None)?;
                self.precommits.insert(self.signer.validator, vote.clone());
                self.step = Step::Precommit;
                let mut out = vec![ConsensusAction::Vote(vote)];
                out.extend(self.advance_state()?);
                Ok(out)
            }
            Step::Precommit => {
                self.start_next_round()?;
                Ok(vec![ConsensusAction::RoundAdvanced { round: self.round }])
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
        out.extend(
            self.prevotes
                .values()
                .map(|vote| ConsensusMessage::Vote(vote.clone())),
        );
        out.extend(
            self.precommits
                .values()
                .map(|vote| ConsensusMessage::Vote(vote.clone())),
        );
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
        self.prevotes.clear();
        self.precommits.clear();
        self.locked_block = None;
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
}

use gram_codec::{Decoder, Encoder};
use gram_crypto::ml_dsa_validator_only::{sign, verify};
use gram_crypto::{
    ML_DSA_87_PRIVATE_KEY_LEN, ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIGNATURE_LEN,
};
use gram_types::{hash_tagged, validator_id, Hash};

use crate::{
    Block, ConsensusError, DOMAIN_PROPOSAL, DOMAIN_VOTE, MAX_BLOCK_BYTES,
    MAX_PROPOSAL_BYTES, MAX_SIGNED_PROPOSAL_BYTES, MAX_SIGNED_VOTE_BYTES, PROPOSAL_CONTEXT,
    PROPOSAL_VERSION, VALIDATOR_COUNT, VOTE_CONTEXT, WIRE_VERSION,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum VoteKind {
    Prevote = 0,
    Precommit = 1,
}

impl VoteKind {
    pub fn from_u8(value: u8) -> Result<Self, ConsensusError> {
        match value {
            0 => Ok(Self::Prevote),
            1 => Ok(Self::Precommit),
            other => Err(ConsensusError::InvalidVoteKind(other)),
        }
    }
}

/// A canonical vote. Nil is `block_hash == None`. There is deliberately no
/// timestamp, signature aggregation, stake, reward or transaction payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    pub chain_id: Hash,
    pub height: u64,
    pub round: u64,
    pub kind: VoteKind,
    pub block_hash: Option<Hash>,
    pub validator: u8,
}

impl Vote {
    fn write_fields(&self, e: &mut Encoder) {
        e.put_u8(WIRE_VERSION);
        e.put_fixed(&self.chain_id);
        e.put_u64(self.height);
        e.put_u64(self.round);
        e.put_u8(self.kind as u8);
        match &self.block_hash {
            None => e.put_u8(0),
            Some(hash) => {
                e.put_u8(1);
                e.put_fixed(hash);
            }
        }
        e.put_u8(self.validator);
    }

    fn read_fields(d: &mut Decoder<'_>) -> Result<Self, ConsensusError> {
        let version = d.u8()?;
        if version != WIRE_VERSION {
            return Err(ConsensusError::InvalidWireVersion {
                what: "vote",
                got: version,
            });
        }
        let chain_id = d.take_fixed()?;
        let height = d.u64()?;
        let round = d.u64()?;
        let kind = VoteKind::from_u8(d.u8()?)?;
        let block_hash = match d.u8()? {
            0 => None,
            1 => Some(d.take_fixed()?),
            other => return Err(ConsensusError::InvalidVoteValue(other)),
        };
        let validator = d.u8()?;
        Ok(Self {
            chain_id,
            height,
            round,
            kind,
            block_hash,
            validator,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        self.write_fields(&mut e);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ConsensusError> {
        let mut d = Decoder::new(bytes);
        let vote = Self::read_fields(&mut d)?;
        d.finish()?;
        Ok(vote)
    }

    /// Domain-separated canonical vote digest signed by ML-DSA-87. The signer
    /// index and nil/block choice are bound; no timestamp is present.
    pub fn digest(&self) -> Hash {
        let mut e = Encoder::new();
        e.put_u8(WIRE_VERSION);
        e.put_fixed(&self.chain_id);
        e.put_u64(self.height);
        e.put_u64(self.round);
        e.put_u8(self.kind as u8);
        match &self.block_hash {
            None => e.put_u8(0),
            Some(hash) => {
                e.put_u8(1);
                e.put_fixed(hash);
            }
        }
        e.put_u8(self.validator);
        hash_tagged(DOMAIN_VOTE, &[&e.finish()])
    }
}

pub fn vote_digest(vote: &Vote) -> Hash {
    vote.digest()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedVote {
    pub vote: Vote,
    pub signature: [u8; ML_DSA_87_SIGNATURE_LEN],
}

pub fn sign_vote(
    signing_key: &[u8; ML_DSA_87_PRIVATE_KEY_LEN],
    vote: Vote,
) -> Result<SignedVote, ConsensusError> {
    let mut randomness = [0u8; 32];
    getrandom::fill(&mut randomness).map_err(|_| ConsensusError::SigningFailed)?;
    let signature = sign(signing_key, &vote.digest(), VOTE_CONTEXT, &randomness)
        .map_err(|_| ConsensusError::SigningFailed)?;
    Ok(SignedVote { vote, signature })
}

impl SignedVote {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        self.vote.write_fields(&mut e);
        e.put_fixed(&self.signature);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ConsensusError> {
        if bytes.len() > MAX_SIGNED_VOTE_BYTES {
            return Err(ConsensusError::InvalidMessage);
        }
        let mut d = Decoder::new(bytes);
        let vote = Vote::read_fields(&mut d)?;
        let signature = d.take_fixed()?;
        d.finish()?;
        Ok(Self { vote, signature })
    }
}

/// A proposal carries the complete canonical block. It is signed under a
/// distinct FIPS 204 context from votes and peer envelopes. `valid_round` is
/// the round in which the proposer last observed a 2f+1 prevote quorum for
/// `block` (`None` is Tendermint's `validRound = -1`): a correct proposer
/// re-proposes its locked/valid block with this field set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub chain_id: Hash,
    pub height: u64,
    pub round: u64,
    pub proposer: u8,
    pub valid_round: Option<u64>,
    pub block: Block,
}

impl Proposal {
    fn write_fields(&self, e: &mut Encoder) {
        e.put_u8(PROPOSAL_VERSION);
        e.put_fixed(&self.chain_id);
        e.put_u64(self.height);
        e.put_u64(self.round);
        e.put_u8(self.proposer);
        match self.valid_round {
            None => e.put_u8(0),
            Some(round) => {
                e.put_u8(1);
                e.put_u64(round);
            }
        }
        let block_bytes = self.block.encode();
        e.put_bytes(&block_bytes);
    }

    fn read_fields(d: &mut Decoder<'_>) -> Result<Self, ConsensusError> {
        let version = d.u8()?;
        if version != PROPOSAL_VERSION {
            return Err(ConsensusError::InvalidWireVersion {
                what: "proposal",
                got: version,
            });
        }
        let chain_id = d.take_fixed()?;
        let height = d.u64()?;
        let round = d.u64()?;
        let proposer = d.u8()?;
        if proposer as usize >= VALIDATOR_COUNT {
            return Err(ConsensusError::InvalidValidatorIndex { index: proposer });
        }
        let valid_round = match d.u8()? {
            0 => None,
            1 => Some(d.u64()?),
            other => return Err(ConsensusError::InvalidProposalValidRound(other)),
        };
        let block_bytes = d.bytes(MAX_BLOCK_BYTES)?;
        let block = Block::decode(block_bytes)?;
        if block.chain_id != chain_id {
            return Err(ConsensusError::BlockWrongChain);
        }
        if block.height != height {
            return Err(ConsensusError::BlockWrongHeight {
                expected: height,
                got: block.height,
            });
        }
        Ok(Self {
            chain_id,
            height,
            round,
            proposer,
            valid_round,
            block,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        self.write_fields(&mut e);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ConsensusError> {
        if bytes.len() > MAX_PROPOSAL_BYTES {
            return Err(ConsensusError::InvalidMessage);
        }
        let mut d = Decoder::new(bytes);
        let proposal = Self::read_fields(&mut d)?;
        d.finish()?;
        Ok(proposal)
    }

    pub fn digest(&self) -> Hash {
        hash_tagged(DOMAIN_PROPOSAL, &[&self.encode()])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedProposal {
    pub proposal: Proposal,
    pub signature: [u8; ML_DSA_87_SIGNATURE_LEN],
}

pub fn sign_proposal(
    signing_key: &[u8; ML_DSA_87_PRIVATE_KEY_LEN],
    proposal: Proposal,
) -> Result<SignedProposal, ConsensusError> {
    let mut randomness = [0u8; 32];
    getrandom::fill(&mut randomness).map_err(|_| ConsensusError::SigningFailed)?;
    let signature = sign(signing_key, &proposal.digest(), PROPOSAL_CONTEXT, &randomness)
        .map_err(|_| ConsensusError::SigningFailed)?;
    Ok(SignedProposal {
        proposal,
        signature,
    })
}

impl SignedProposal {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        self.proposal.write_fields(&mut e);
        e.put_fixed(&self.signature);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ConsensusError> {
        if bytes.len() > MAX_SIGNED_PROPOSAL_BYTES {
            return Err(ConsensusError::InvalidMessage);
        }
        let mut d = Decoder::new(bytes);
        let proposal = Proposal::read_fields(&mut d)?;
        let signature = d.take_fixed()?;
        d.finish()?;
        Ok(Self {
            proposal,
            signature,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Validator {
    pub id: Hash,
    pub public_key: [u8; ML_DSA_87_PUBLIC_KEY_LEN],
}

/// Ordered fixed set of exactly four validators. IDs are the SHA-512
/// `gram/v0/validator-id` hashes fixed in the chain-ID preimage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorSet {
    validators: Vec<Validator>,
}

impl ValidatorSet {
    pub fn from_public_keys(keys: &[[u8; ML_DSA_87_PUBLIC_KEY_LEN]]) -> Result<Self, ConsensusError> {
        if keys.len() != VALIDATOR_COUNT {
            return Err(ConsensusError::InvalidValidatorCount {
                actual: keys.len(),
            });
        }
        let mut validators = Vec::with_capacity(VALIDATOR_COUNT);
        for (index, key) in keys.iter().enumerate() {
            let id = validator_id(key);
            if validators
                .iter()
                .any(|validator: &Validator| validator.id == id || validator.public_key == *key)
            {
                return Err(ConsensusError::DuplicateValidator { index });
            }
            validators.push(Validator {
                id,
                public_key: *key,
            });
        }
        Ok(Self { validators })
    }

    pub fn validators(&self) -> &[Validator] {
        &self.validators
    }

    pub fn public_key(&self, index: u8) -> Result<&[u8; ML_DSA_87_PUBLIC_KEY_LEN], ConsensusError> {
        self.validators
            .get(index as usize)
            .map(|validator| &validator.public_key)
            .ok_or(ConsensusError::InvalidValidatorIndex { index })
    }

    pub fn verify_vote(&self, signed: &SignedVote) -> Result<(), ConsensusError> {
        let key = self.public_key(signed.vote.validator)?;
        if !verify(key, &signed.vote.digest(), VOTE_CONTEXT, &signed.signature) {
            return Err(ConsensusError::InvalidSignature {
                validator: signed.vote.validator,
            });
        }
        Ok(())
    }

    pub fn verify_proposal(&self, signed: &SignedProposal) -> Result<(), ConsensusError> {
        let proposer = signed.proposal.proposer;
        let key = self.public_key(proposer)?;
        if !verify(
            key,
            &signed.proposal.digest(),
            PROPOSAL_CONTEXT,
            &signed.signature,
        ) {
            return Err(ConsensusError::InvalidSignature { validator: proposer });
        }
        Ok(())
    }
}

pub fn verify_signed_proposal(
    validators: &ValidatorSet,
    signed: &SignedProposal,
) -> Result<(), ConsensusError> {
    validators.verify_proposal(signed)
}

pub fn verify_signed_vote(
    validators: &ValidatorSet,
    signed: &SignedVote,
) -> Result<(), ConsensusError> {
    validators.verify_vote(signed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use gram_crypto::ml_dsa_validator_only::{generate_key_pair, MlDsaKeyPair};

    fn keys() -> Vec<MlDsaKeyPair> {
        (1u8..=4)
            .map(|seed| generate_key_pair(&[seed; 32]))
            .collect()
    }

    fn set(keys: &[MlDsaKeyPair]) -> ValidatorSet {
        let public: Vec<[u8; ML_DSA_87_PUBLIC_KEY_LEN]> = keys
            .iter()
            .map(|pair| pair.verification_key)
            .collect();
        ValidatorSet::from_public_keys(&public).unwrap()
    }

    #[test]
    fn vote_digest_is_canonical_domain_separated_and_binds_every_field() {
        let vote = Vote {
            chain_id: [1u8; 64],
            height: 7,
            round: 2,
            kind: VoteKind::Precommit,
            block_hash: Some([2u8; 64]),
            validator: 3,
        };
        assert_eq!(vote.digest(), vote_digest(&vote));
        assert_eq!(Vote::decode(&vote.encode()).unwrap(), vote);
        assert_ne!(
            vote.digest(),
            hash_tagged("gram/v0/other-domain", &[&vote.encode()])
        );
        let mut changed = vote.clone();
        changed.round += 1;
        assert_ne!(changed.digest(), vote.digest());
        let mut changed = vote.clone();
        changed.kind = VoteKind::Prevote;
        assert_ne!(changed.digest(), vote.digest());
        let mut changed = vote.clone();
        changed.block_hash = None;
        assert_ne!(changed.digest(), vote.digest());
        let mut changed = vote.clone();
        changed.validator = 2;
        assert_ne!(changed.digest(), vote.digest());
        assert_ne!(vote.encode(), changed.encode());
    }

    #[test]
    fn ml_dsa_votes_verify_and_tamper_is_rejected() {
        let keys = keys();
        let validators = set(&keys);
        let vote = Vote {
            chain_id: [9u8; 64],
            height: 1,
            round: 0,
            kind: VoteKind::Prevote,
            block_hash: Some([4u8; 64]),
            validator: 1,
        };
        let signed = sign_vote(&keys[1].signing_key, vote.clone()).unwrap();
        validators.verify_vote(&signed).unwrap();
        assert_eq!(SignedVote::decode(&signed.encode()).unwrap(), signed);
        // A valid signature for validator 1 cannot be transplanted to validator 0
        // because the signer index is in the signed canonical vote digest.
        let mut moved = signed.clone();
        moved.vote.validator = 0;
        assert!(matches!(
            validators.verify_vote(&moved),
            Err(ConsensusError::InvalidSignature { validator: 0 })
        ));
        let mut tampered = signed.clone();
        tampered.signature[0] ^= 1;
        assert!(validators.verify_vote(&tampered).is_err());
        let mut tampered = signed;
        tampered.vote.height = 2;
        assert!(validators.verify_vote(&tampered).is_err());
    }

    #[test]
    fn proposal_context_is_distinct_from_vote_context_and_roundtrips() {
        let keys = keys();
        let validators = set(&keys);
        let block = Block::new([5u8; 64], 3, [6u8; 64], [7u8; 64], vec![]).unwrap();
        let proposal = Proposal {
            chain_id: [5u8; 64],
            height: 3,
            round: 1,
            proposer: 2,
            valid_round: Some(0),
            block,
        };
        let signed = sign_proposal(&keys[2].signing_key, proposal.clone()).unwrap();
        validators.verify_proposal(&signed).unwrap();
        assert_eq!(SignedProposal::decode(&signed.encode()).unwrap(), signed);
        assert_eq!(
            SignedProposal::decode(&signed.encode())
                .unwrap()
                .proposal
                .valid_round,
            Some(0)
        );
        let mut fresh = proposal.clone();
        fresh.valid_round = None;
        assert_eq!(
            Proposal::decode(&fresh.encode()).unwrap().valid_round,
            None
        );
        // Proposal v1 is a distinct wire version from votes/certificates, and
        // an unknown valid_round presence tag is rejected rather than treated
        // as a valid proposal.
        let mut bytes = proposal.encode();
        assert_eq!(bytes[0], PROPOSAL_VERSION);
        assert_ne!(PROPOSAL_VERSION, WIRE_VERSION);
        let valid_tag_at = 1 + 64 + 8 + 8 + 1;
        bytes[valid_tag_at] = 2;
        assert!(matches!(
            Proposal::decode(&bytes),
            Err(ConsensusError::InvalidProposalValidRound(2))
        ));
        assert_ne!(PROPOSAL_CONTEXT, VOTE_CONTEXT);
        // Signing the same digest under the vote context does not verify as a
        // proposal, and vice versa.
        let cross = sign(
            &keys[2].signing_key,
            &proposal.digest(),
            VOTE_CONTEXT,
            &[0u8; 32],
        )
        .unwrap();
        assert!(!verify(
            &keys[2].verification_key,
            &proposal.digest(),
            PROPOSAL_CONTEXT,
            &cross
        ));
        let mut tampered = signed;
        tampered.signature[10] ^= 1;
        assert!(validators.verify_proposal(&tampered).is_err());
    }

    #[test]
    fn vote_wire_rejects_unknown_tags_versions_and_trailing_bytes() {
        let vote = Vote {
            chain_id: [0u8; 64],
            height: 0,
            round: 0,
            kind: VoteKind::Prevote,
            block_hash: None,
            validator: 0,
        };
        let mut bytes = vote.encode();
        bytes.push(1);
        assert!(matches!(
            Vote::decode(&bytes),
            Err(ConsensusError::Codec(gram_codec::CodecError::TrailingBytes))
        ));
        let mut bytes = vote.encode();
        bytes[0] = 1;
        assert!(matches!(
            Vote::decode(&bytes),
            Err(ConsensusError::InvalidWireVersion { .. })
        ));
        let mut bytes = vote.encode();
        let kind_at = 1 + 64 + 8 + 8;
        bytes[kind_at] = 2;
        assert!(matches!(Vote::decode(&bytes), Err(ConsensusError::InvalidVoteKind(2))));
        let mut bytes = vote.encode();
        let value_at = kind_at + 1;
        bytes[value_at] = 2;
        assert!(matches!(Vote::decode(&bytes), Err(ConsensusError::InvalidVoteValue(2))));
    }
}

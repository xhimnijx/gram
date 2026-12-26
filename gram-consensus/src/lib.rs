#![forbid(unsafe_code)]

//! Phase 4 fixed-validator consensus for Gram.
//!
//! This crate contains the deterministic block format, ML-DSA-87 signed
//! proposals and votes, quorum certificates, and the four-validator
//! Tendermint-style state machine. It is deliberately storage-free and
//! verifier-free: `gram-node` applies committed blocks to `gram-state` and
//! supplies `gram-zk-verifier` through `gram-tx::ProofVerifier`.
//!
//! Consensus-critical Phase 4 tags are defined here because the Stage 0 base
//! document does not assign their exact ASCII spelling. Changing any of them is
//! a hard fork; the manifest/report records them explicitly.

use std::fmt;

use gram_codec::CodecError;
use gram_crypto::{ML_DSA_87_PRIVATE_KEY_LEN, ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIGNATURE_LEN};
use gram_tx::TxDecodeError;

mod block;
mod engine;
mod vote;

pub use block::{genesis_block_hash, Block};
pub use engine::{
    proposer_for, CommitCertificate, Consensus, ConsensusAction, ConsensusMessage, Step,
    VoteSigner,
};
pub use vote::{
    sign_proposal, sign_vote, verify_signed_proposal, verify_signed_vote, vote_digest, Proposal,
    SignedProposal, SignedVote, Vote, VoteKind, Validator, ValidatorSet,
};

/// Fixed validator count in Phase 4. There is no rotation or stake.
pub const VALIDATOR_COUNT: usize = 4;
/// Quorum for prevotes, precommits and finality certificates.
pub const QUORUM: usize = 3;
/// `f + 1` for the fixed four-validator set (`f = 1`). Two distinct validators
/// with verified votes from the same future round let a lagging node skip to
/// that round, as in standard Tendermint.
pub const ROUND_SKIP_QUORUM: usize = 2;
/// Bounded look-ahead for buffered verified future-round votes. A vote more
/// than this many rounds ahead of the current round is ignored after signature
/// verification and never stored.
pub const MAX_FUTURE_ROUNDS: u64 = 32;
/// Bounded look-back for round votes kept for `valid_round` polka checks and
/// late finality certificates. Votes older than `round - MAX_PAST_ROUNDS`
/// are pruned when the round advances.
pub const MAX_PAST_ROUNDS: u64 = 64;
/// The only block wire version implemented in Phase 4.
pub const BLOCK_VERSION: u8 = 0;
/// Hard block byte cap (8 MiB). The cap takes precedence over the count cap.
pub const MAX_BLOCK_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of transactions in a block.
pub const MAX_BLOCK_TXS: usize = 8;
/// Maximum canonical transaction encoding accepted from the wire.
pub const MAX_TX_BYTES: usize = gram_tx::TX_FIXED_OVERHEAD + 4 + gram_tx::MAX_PROOF_BYTES;
/// Conservative bound for an unsigned proposal (block plus fixed header).
pub const MAX_PROPOSAL_BYTES: usize = MAX_BLOCK_BYTES + 16 * 1024;
/// Conservative bound for a signed proposal.
pub const MAX_SIGNED_PROPOSAL_BYTES: usize =
    MAX_PROPOSAL_BYTES + ML_DSA_87_SIGNATURE_LEN + 64;
/// Bound for one signed vote.
pub const MAX_SIGNED_VOTE_BYTES: usize = 8 * 1024;
/// Bound for one canonical commit certificate (at most four votes).
pub const MAX_CERTIFICATE_BYTES: usize = 64 * 1024;
/// Bound for one encoded consensus message.
pub const MAX_CONSENSUS_MESSAGE_BYTES: usize = 1 + 4 + MAX_SIGNED_PROPOSAL_BYTES;

pub const WIRE_VERSION: u8 = 0;
/// Proposal wire version. v1 adds the signed `valid_round` field used by the
/// Tendermint valid-value re-proposal rule. Votes and certificates stay on
/// `WIRE_VERSION`; only the proposal encoding and its digest change.
pub const PROPOSAL_VERSION: u8 = 1;

// Domain tags for hashes and FIPS 204 signing contexts. Vote and proposal
// digests are domain-separated; the FIPS contexts are a second, independent
// separation at the ML-DSA boundary.
pub const DOMAIN_VOTE: &str = "gram/v0/consensus-vote";
pub const DOMAIN_PROPOSAL: &str = "gram/v0/consensus-proposal";
pub const DOMAIN_BLOCK_HASH: &str = "gram/v0/block-hash";
pub const DOMAIN_TX_ROOT: &str = "gram/v0/block-tx-root";
pub const DOMAIN_GENESIS_BLOCK: &str = "gram/v0/genesis-block";
pub const VOTE_CONTEXT: &[u8] = b"gram/v0/consensus/vote";
pub const PROPOSAL_CONTEXT: &[u8] = b"gram/v0/consensus/proposal";

pub const ML_DSA_PRIVATE_KEY_LEN: usize = ML_DSA_87_PRIVATE_KEY_LEN;
pub const ML_DSA_PUBLIC_KEY_LEN: usize = ML_DSA_87_PUBLIC_KEY_LEN;
pub const ML_DSA_SIGNATURE_LEN: usize = ML_DSA_87_SIGNATURE_LEN;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsensusError {
    Codec(CodecError),
    Transaction(TxDecodeError),
    InvalidValidatorCount { actual: usize },
    DuplicateValidator { index: usize },
    InvalidValidatorIndex { index: u8 },
    InvalidSignerKey,
    SigningFailed,
    InvalidSignature { validator: u8 },
    WrongChain,
    WrongHeight { expected: u64, got: u64 },
    WrongRound { expected: u64, got: u64 },
    WrongProposer { expected: u8, got: u8 },
    InvalidWireVersion { what: &'static str, got: u8 },
    InvalidVoteKind(u8),
    InvalidVoteValue(u8),
    InvalidProposalValidRound(u8),
    InvalidMessageTag(u8),
    BlockTooLarge { actual: usize, max: usize },
    TooManyTransactions { actual: usize, max: usize },
    UnsupportedBlockVersion(u8),
    BlockWrongChain,
    BlockWrongHeight { expected: u64, got: u64 },
    TransactionRootMismatch,
    InvalidBlock,
    CannotProposeInStep(Step),
    ConflictingProposal,
    MustReproposeValidBlock,
    Equivocation { validator: u8 },
    InsufficientVotes { got: usize, need: usize },
    CertificateNotIncreasing { validator: u8 },
    CertificateWrongKind { validator: u8 },
    CertificateVoteMismatch { validator: u8 },
    ConflictingQuorums,
    RoundOverflow,
    HeightOverflow,
    InvalidHeightReset { current: u64, requested: u64 },
    InvalidMessage,
}

impl fmt::Display for ConsensusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ConsensusError {}

impl From<CodecError> for ConsensusError {
    fn from(value: CodecError) -> Self {
        Self::Codec(value)
    }
}

impl From<TxDecodeError> for ConsensusError {
    fn from(value: TxDecodeError) -> Self {
        Self::Transaction(value)
    }
}

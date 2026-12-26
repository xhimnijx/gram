//! Four-node Phase 4 integration scenario.
//!
//! Three honest validators (indices 0, 2, 3) run the real `gram-consensus`
//! state machine and `gram-node` state/mempool code. Validator 1 is Byzantine.
//! Proof verification is replaced only by a `#[cfg(test)]` marker verifier so
//! this test does not run the (unavailable) RISC Zero prover. Messages are
//! sealed, length-framed and authenticated with `gram-net` P2P keys.

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use gram_consensus::{
    proposer_for, sign_proposal, sign_vote, Block, ConsensusMessage, Proposal, Step, Vote, VoteKind,
};
use gram_crypto::ml_dsa_validator_only::{generate_key_pair, MlDsaKeyPair};
use gram_mempool::{Admission, MempoolConfig, MempoolError, RateKey, CANONICAL_PROOF_BYTES};
use gram_net::{
    open_validator_frame, seal_validator_frame, AnonymousSubmissionEndpoint, NetError, PeerKeySet,
    SubmissionFrame, ValidatorSession,
};
use gram_node::Node;
use gram_note::{note_commitment, nullifier};
use gram_state::{GenesisAllocation, GenesisConfig};
use gram_tx::{ProofVerifyError, ProofVerifier, Transaction, TxOutput};
use gram_types::{
    Hash, ML_DSA_87_PUBLIC_KEY_LEN, STATEMENT_LEN, TRANSACTION_VERSION,
};
use gram_wallet::{
    encrypt_note, fresh_dummy_input, fresh_dummy_output, WalletError, WalletKeys,
};

const HONEST: [usize; 3] = [0, 2, 3];
const BYZANTINE: usize = 1;
const VALIDATOR_COUNT: usize = 4;
const GENESIS_VALUE: u64 = 1_000;
const NOTE_VALUE: u64 = 1_000;

/// Marker verifier used only by this integration test. The production node
/// verifier is `gram_node::NodeVerifier` and is never substituted here.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
struct TestVerifier;

#[cfg(test)]
impl ProofVerifier for TestVerifier {
    fn verify(&self, statement: &[u8], proof: &[u8]) -> Result<(), ProofVerifyError> {
        if statement.len() != STATEMENT_LEN {
            return Err(ProofVerifyError::InvalidStatementLength {
                actual: statement.len(),
            });
        }
        if proof.len() != CANONICAL_PROOF_BYTES {
            return Err(ProofVerifyError::InvalidProofEncoding);
        }
        // The marker stands in for a real canonical v1 proof. A mutated proof
        // (first byte != 0xAB) is rejected, which lets the Byzantine proposal
        // attempt exercise the proof-rejection path in a test-sized message.
        if proof.first() != Some(&0xAB) {
            return Err(ProofVerifyError::Rejected);
        }
        Ok(())
    }
}

/// Wraps `TestVerifier` and counts proof checks so duplicate-proposal handling
/// can be shown to skip State cloning and verifier work.
#[derive(Clone)]
struct CountingVerifier {
    calls: Arc<AtomicUsize>,
}

impl CountingVerifier {
    fn new() -> (Self, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        (
            Self {
                calls: calls.clone(),
            },
            calls,
        )
    }
}

impl ProofVerifier for CountingVerifier {
    fn verify(&self, statement: &[u8], proof: &[u8]) -> Result<(), ProofVerifyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        TestVerifier.verify(statement, proof)
    }
}

#[derive(Clone)]
struct SpendNote {
    nullifier: Hash,
    value: u64,
}

struct Fixture {
    genesis: GenesisConfig,
    allocations: Vec<GenesisAllocation>,
    g: Hash,
    consensus_keys: Vec<MlDsaKeyPair>,
    p2p_keys: Vec<MlDsaKeyPair>,
    bob: WalletKeys,
    unrelated: WalletKeys,
    notes: Vec<SpendNote>,
}

impl Fixture {
    fn new() -> Result<Self, Box<dyn Error>> {
        let consensus_keys: Vec<MlDsaKeyPair> = (0..VALIDATOR_COUNT)
            .map(|index| generate_key_pair(&[(0x11 + index) as u8; 32]))
            .collect();
        let p2p_keys: Vec<MlDsaKeyPair> = (0..VALIDATOR_COUNT)
            .map(|index| generate_key_pair(&[(0x71 + index) as u8; 32]))
            .collect();
        let verification_keys: Vec<[u8; ML_DSA_87_PUBLIC_KEY_LEN]> = consensus_keys
            .iter()
            .map(|pair| pair.verification_key)
            .collect();
        let genesis = GenesisConfig {
            protocol_version: 0,
            network_label: b"gram-phase4-integration".to_vec(),
            genesis_validator_pubkeys: verification_keys,
            genesis_nonce: 4_242,
        };
        let g = genesis.chain_id();

        let alice = WalletKeys::from_seed(g, &[0xA1; 32], 0, 1)?;
        let bob = WalletKeys::from_seed(g, &[0xB2; 32], 0, 1)?;
        let unrelated = WalletKeys::from_seed(g, &[0xC3; 32], 0, 1)?;
        let alice_bundle = alice.bundle(0)?;
        let mut allocations = Vec::new();
        let mut notes = Vec::new();
        for index in 0..3u8 {
            let rho = [0x31u8.wrapping_add(index); 32];
            let rcm = [0x41u8.wrapping_add(index); 32];
            let commitment = note_commitment(
                &g,
                0,
                0,
                NOTE_VALUE,
                &alice_bundle.address,
                &rho,
                &rcm,
            );
            let nf = nullifier(&g, &alice.addresses[0].nk, &commitment);
            allocations.push(GenesisAllocation {
                commitment,
                value: NOTE_VALUE,
            });
            notes.push(SpendNote {
                nullifier: nf,
                value: NOTE_VALUE,
            });
        }
        Ok(Self {
            genesis,
            allocations,
            g,
            consensus_keys,
            p2p_keys,
            bob,
            unrelated,
            notes,
        })
    }
}

/// Builds an honest-shaped Alice -> Bob transaction with one real Alice input,
/// one fresh zero-value dummy input, one real encrypted Bob output, and one
/// fresh zero-value dummy output. The proof marker is accepted only by
/// `TestVerifier`; the value/conservation/encryption path is real Phase 3 code.
fn build_alice_tx(
    fixture: &Fixture,
    anchor: Hash,
    note_index: usize,
    bob_value: u64,
    fee: u64,
    valid_until: u64,
    tag: u8,
) -> Result<Transaction, Box<dyn Error>> {
    let note = &fixture.notes[note_index];
    assert_eq!(note.value, bob_value + fee, "transaction must conserve value");
    let dummy_input = fresh_dummy_input(&fixture.g)?;
    let bob_bundle = fixture.bob.bundle(0)?;
    let bob_output = encrypt_note(
        &fixture.g,
        0,
        &bob_bundle,
        bob_value,
        [tag; 32],
        [tag.wrapping_add(1); 32],
    )?;
    let dummy_output = fresh_dummy_output(&fixture.g, 1)?;
    assert_ne!(bob_output.commitment, dummy_output.commitment);
    let tx = Transaction {
        version: TRANSACTION_VERSION,
        chain_id: fixture.g,
        anchor_root: anchor,
        valid_until,
        fee,
        nullifiers: [note.nullifier, dummy_input.nullifier],
        outputs: [
            TxOutput {
                commitment: bob_output.commitment,
                ciphertext: bob_output.ciphertext,
            },
            TxOutput {
                commitment: dummy_output.commitment,
                ciphertext: dummy_output.ciphertext,
            },
        ],
        proof: vec![0xAB; CANONICAL_PROOF_BYTES],
    };
    assert_eq!(tx.statement().len(), STATEMENT_LEN);
    Ok(tx)
}

struct Delivery {
    from: usize,
    due: u64,
    sequence: u64,
    to: usize,
    frame: Vec<u8>,
}

struct Harness {
    nodes: Vec<Node<TestVerifier>>,
    p2p_keys: Vec<MlDsaKeyPair>,
    peer_keys: PeerKeySet,
    outbound: ValidatorSession,
    inbound: Vec<ValidatorSession>,
    clock: u64,
    pending: Vec<Delivery>,
    next_sequence: u64,
    isolated: BTreeSet<usize>,
    byzantine_rejections: usize,
}

impl Harness {
    fn new(
        genesis: &GenesisConfig,
        allocations: &[GenesisAllocation],
        consensus_keys: &[MlDsaKeyPair],
        p2p_keys: &[MlDsaKeyPair],
    ) -> Result<Self, Box<dyn Error>> {
        let mut nodes = Vec::with_capacity(VALIDATOR_COUNT);
        for index in 0..VALIDATOR_COUNT {
            nodes.push(Node::new(
                genesis.clone(),
                allocations,
                index as u8,
                consensus_keys[index].clone(),
                TestVerifier,
                MempoolConfig::default(),
            )?);
        }
        let p2p_public: Vec<[u8; ML_DSA_87_PUBLIC_KEY_LEN]> = p2p_keys
            .iter()
            .map(|pair| pair.verification_key)
            .collect();
        let peer_keys = PeerKeySet::from_public_keys(&p2p_public)?;
        let chain_id = genesis.chain_id();
        let outbound = ValidatorSession::new(chain_id);
        let inbound = (0..VALIDATOR_COUNT)
            .map(|_| ValidatorSession::new(chain_id))
            .collect();
        Ok(Self {
            nodes,
            p2p_keys: p2p_keys.to_vec(),
            peer_keys,
            outbound,
            inbound,
            clock: 0,
            pending: Vec::new(),
            next_sequence: 0,
            isolated: BTreeSet::new(),
            byzantine_rejections: 0,
        })
    }

    fn isolated_from(&self, from: usize, to: usize) -> bool {
        self.isolated.contains(&from) != self.isolated.contains(&to)
    }

    fn isolate(&mut self, node: usize) {
        self.isolated.insert(node);
    }

    fn heal(&mut self) {
        self.isolated.clear();
    }

    /// Seals each message once, then queues it to honest recipients subject to
    /// an isolated-node cut, explicit drop recipients, duplication and delay.
    fn broadcast(
        &mut self,
        from: usize,
        messages: &[ConsensusMessage],
        delay: u64,
        drop_to: &[usize],
        duplicate_to: &[usize],
    ) {
        let mut frames = Vec::with_capacity(messages.len());
        for message in messages {
            let encoded = message.encode();
            let framed = seal_validator_frame(
                &mut self.outbound,
                from as u8,
                &self.p2p_keys[from].signing_key,
                &encoded,
            )
            .expect("test validator frames fit the network bound");
            frames.push(framed);
        }
        let due = self.clock + delay;
        for frame in frames {
            for to in HONEST {
                if to == from
                    || drop_to.contains(&to)
                    || self.isolated_from(from, to)
                {
                    continue;
                }
                self.queue(from, due, to, frame.clone());
                if duplicate_to.contains(&to) {
                    self.queue(from, due, to, frame.clone());
                }
            }
        }
    }

    /// Queues one frame on the `from` -> `to` link. A real framed transport
    /// delivers each authenticated sender stream in order, so a later frame on
    /// the same link may not overtake an earlier delayed one (that would make
    /// the per-sender replay high-water mark drop a legitimate late message).
    fn queue(&mut self, from: usize, due: u64, to: usize, frame: Vec<u8>) {
        let last_due = self
            .pending
            .iter()
            .filter(|delivery| delivery.from == from && delivery.to == to)
            .map(|delivery| delivery.due)
            .max()
            .unwrap_or(0);
        let due = due.max(last_due);
        let sequence = self.next_sequence;
        self.next_sequence += 1;
        self.pending.push(Delivery {
            from,
            due,
            sequence,
            to,
            frame,
        });
    }

    /// Queues (and optionally duplicates) all messages currently in a node's
    /// outbox. Returns the number of messages drained, before replication.
    fn drain_outbox(
        &mut self,
        node: usize,
        delay: u64,
        drop_to: &[usize],
        duplicate_to: &[usize],
    ) -> usize {
        let messages = self.nodes[node].drain_outbox();
        let count = messages.len();
        if !messages.is_empty() {
            self.broadcast(node, &messages, delay, drop_to, duplicate_to);
        }
        count
    }

    /// Delivers all due messages in deterministic (due, insertion) order.
    /// Messages produced by the recipient are decoded and auto-broadcast with
    /// zero delay/duplication. Inputs from validator 1 are adversarial: their
    /// signature/framing must still be valid, but node-level rejection of an
    /// invalid proposal is expected and counted rather than fatal.
    fn pump(&mut self) -> Result<usize, Box<dyn Error>> {
        let mut delivered = 0usize;
        loop {
            let next = self
                .pending
                .iter()
                .enumerate()
                .filter(|(_, delivery)| delivery.due <= self.clock)
                .min_by_key(|(_, delivery)| (delivery.due, delivery.sequence))
                .map(|(index, _)| index);
            let Some(index) = next else {
                break;
            };
            let delivery = self.pending.remove(index);
            let envelope = match open_validator_frame(
                &mut self.inbound[delivery.to],
                &self.peer_keys,
                &delivery.frame,
            ) {
                Ok(envelope) => envelope,
                // A duplicated frame carries the same sender sequence as the
                // first delivery; the per-recipient replay tracker rejects it
                // before consensus sees the message a second time.
                Err(NetError::ReplayedSequence { .. }) => {
                    delivered += 1;
                    continue;
                }
                Err(error) => return Err(Box::new(error)),
            };
            let message = ConsensusMessage::decode(&envelope.payload)?;
            let result = match &message {
                ConsensusMessage::Proposal(proposal) => {
                    self.nodes[delivery.to].receive_proposal(proposal)
                }
                ConsensusMessage::Vote(vote) => self.nodes[delivery.to].receive_vote(vote),
            };
            if let Err(error) = result {
                if envelope.sender as usize == BYZANTINE {
                    self.byzantine_rejections += 1;
                } else {
                    return Err(Box::new(error));
                }
            }
            // Auto-broadcast any prevote/precommit the honest recipient emitted.
            let _ = self.drain_outbox(delivery.to, 0, &[], &[]);
            delivered += 1;
        }
        Ok(delivered)
    }

    fn advance(&mut self, ticks: u64) -> Result<usize, Box<dyn Error>> {
        self.clock = self.clock.saturating_add(ticks);
        self.pump()
    }

    fn submit_to_honest(
        &mut self,
        tx: &Transaction,
        now: u64,
    ) -> Result<(), Box<dyn Error>> {
        for index in HONEST {
            let admission = self.nodes[index].submit_transaction(
                tx.clone(),
                RateKey::new(10_000 + index as u64),
                now,
            )?;
            assert_eq!(
                admission,
                Admission::Accepted { txid: tx.txid() },
                "honest node {index} must accept the structurally valid, verified tx"
            );
        }
        Ok(())
    }

    fn assert_honest_agree(&self, height: u64, context: &str) {
        let tip = self.nodes[0].tip_hash();
        let state_root = self.nodes[0].state().state_root();
        for index in HONEST {
            assert_eq!(
                self.nodes[index].finalized_height(),
                height,
                "{context}: honest node {index} height"
            );
            assert_eq!(
                self.nodes[index].tip_hash(),
                tip,
                "{context}: honest node {index} final tip"
            );
            assert_eq!(
                self.nodes[index].state().state_root(),
                state_root,
                "{context}: honest node {index} state root"
            );
        }
        let expected = &self.nodes[0].finalized_blocks();
        for index in HONEST {
            let blocks = self.nodes[index].finalized_blocks();
            assert_eq!(blocks.len(), expected.len());
            for (left, right) in blocks.iter().zip(expected.iter()) {
                assert_eq!(left.hash(), right.hash(), "no conflicting finality");
            }
        }
    }
}

#[test]
fn four_node_phase4_consensus_mempool_network_and_wallet_end_to_end(
) -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let mut h = Harness::new(
        &fixture.genesis,
        &fixture.allocations,
        &fixture.consensus_keys,
        &fixture.p2p_keys,
    )?;
    assert_eq!(h.nodes.len(), 4);
    for index in HONEST {
        assert_eq!(h.nodes[index].finalized_height(), 0);
        assert_eq!(h.nodes[index].state().burned(), 0);
        assert_eq!(h.nodes[index].consensus_height(), 1);
        assert_eq!(h.nodes[index].consensus_round(), 0);
        assert_eq!(h.nodes[index].consensus_step(), Step::Propose);
        assert_eq!(h.nodes[index].state().genesis_supply(), 3 * GENESIS_VALUE as u128);
    }

    // ------------------------------------------------------------------
    // Height 1, round 0: deterministically selected Byzantine proposer.
    // It sends a signed invalid block (wrong state root) and equivocates with
    // two different prevotes for the same height/round/kind.
    // ------------------------------------------------------------------
    assert_eq!(proposer_for(1, 0), BYZANTINE as u8);
    let genesis_tip = h.nodes[0].tip_hash();
    let invalid_block = Block::new(fixture.g, 1, genesis_tip, [0xEE; 64], Vec::new())?;
    let invalid_proposal = Proposal {
        chain_id: fixture.g,
        height: 1,
        round: 0,
        proposer: BYZANTINE as u8,
        valid_round: None,
        block: invalid_block,
    };
    let signed_invalid = sign_proposal(
        &fixture.consensus_keys[BYZANTINE].signing_key,
        invalid_proposal,
    )?;
    let equivocation_a = sign_vote(
        &fixture.consensus_keys[BYZANTINE].signing_key,
        Vote {
            chain_id: fixture.g,
            height: 1,
            round: 0,
            kind: VoteKind::Prevote,
            block_hash: Some([0x11; 64]),
            validator: BYZANTINE as u8,
        },
    )?;
    let equivocation_b = sign_vote(
        &fixture.consensus_keys[BYZANTINE].signing_key,
        Vote {
            chain_id: fixture.g,
            height: 1,
            round: 0,
            kind: VoteKind::Prevote,
            block_hash: Some([0x22; 64]),
            validator: BYZANTINE as u8,
        },
    )?;
    h.broadcast(
        BYZANTINE,
        &[
            ConsensusMessage::Proposal(signed_invalid),
            ConsensusMessage::Vote(equivocation_a),
            ConsensusMessage::Vote(equivocation_b),
        ],
        0,
        &[],
        &[],
    );
    let delivered_byzantine = h.pump()?;
    assert!(delivered_byzantine >= 9);
    assert!(h.byzantine_rejections >= 3);
    for index in HONEST {
        assert!(
            h.nodes[index].invalid_proposal_attempts() >= 1,
            "honest node {index} must reject the Byzantine block"
        );
        assert_eq!(
            h.nodes[index].equivocation_evidence().len(),
            1,
            "honest node {index} must retain one conflicting vote as evidence"
        );
        assert_eq!(h.nodes[index].finalized_height(), 0);
        assert_eq!(h.nodes[index].consensus_step(), Step::Propose);
        assert_eq!(h.nodes[index].consensus_round(), 0);
    }
    h.assert_honest_agree(0, "after Byzantine invalid proposal");

    // No honest node voted for the invalid block. They time out to nil prevotes.
    for index in HONEST {
        h.nodes[index].timeout()?;
    }
    for index in HONEST {
        // One nil prevote is delayed by one logical tick.
        let delay = if index == 0 { 1 } else { 0 };
        assert_eq!(h.drain_outbox(index, delay, &[], &[]), 1);
    }
    h.pump()?;
    // The two on-time nil prevotes are insufficient for quorum.
    assert_eq!(h.nodes[2].finalized_height(), 0);
    assert_eq!(h.nodes[3].finalized_height(), 0);
    // Node 0 already holds its own nil prevote plus the two on-time ones, so it
    // has cast a nil precommit. Delivering the delayed prevote gives nodes 2
    // and 3 their third nil prevote; their precommits complete the nil quorum
    // on all three honest nodes and the round advances to round 1.
    h.advance(1)?;
    for index in HONEST {
        assert_eq!(h.nodes[index].finalized_height(), 0);
        assert_eq!(h.nodes[index].consensus_round(), 1);
        assert_eq!(h.nodes[index].consensus_step(), Step::Propose);
        assert_eq!(h.nodes[index].consensus_height(), 1);
    }

    // ------------------------------------------------------------------
    // Height 1, round 1: honest proposer. The Alice -> Bob transaction with
    // dummy input/output is submitted anonymously in shape (the test uses the
    // mempool directly; gram-net's anonymous framing is exercised below too).
    // ------------------------------------------------------------------
    let anchor_one = h.nodes[0].state().note_root();
    let tx_one = build_alice_tx(&fixture, anchor_one, 0, 900, 100, 100, 0x21)?;
    let now = h.clock;
    h.submit_to_honest(&tx_one, now)?;
    assert_eq!(proposer_for(1, 1), 2);
    assert!(h.nodes[2].create_proposal()?);
    // Drop both the proposal and the proposer prevote to node 0 and duplicate
    // both to node 3. Node 3 prevotes; only two honest prevotes are available.
    assert_eq!(h.drain_outbox(2, 0, &[0], &[3]), 2);
    h.pump()?;
    assert_eq!(h.nodes[3].consensus_step(), Step::Prevote);
    assert_eq!(h.nodes[3].finalized_height(), 0);
    assert_eq!(h.nodes[0].consensus_step(), Step::Propose);
    h.assert_honest_agree(0, "after dropped proposal to node 0");

    // Retransmit the proposal and known prevotes. This repairs the drop; the
    // duplicate deliveries already processed are idempotent.
    h.nodes[2].retransmit();
    assert!(h.drain_outbox(2, 0, &[], &[]) >= 3);
    h.pump()?;
    for index in HONEST {
        assert_eq!(h.nodes[index].finalized_height(), 1);
        assert_eq!(h.nodes[index].consensus_height(), 2);
        assert_eq!(h.nodes[index].consensus_round(), 0);
        assert_eq!(h.nodes[index].consensus_step(), Step::Propose);
        assert!(h.nodes[index].mempool().is_empty());
    }
    h.assert_honest_agree(1, "after honest round-1 finality");

    // End-to-end shielded payment: Bob scans and recovers his note; the dummy
    // output and an unrelated wallet are NotMine.
    let block_one = h.nodes[0].finalized_blocks()[0].clone();
    assert_eq!(block_one.transactions.len(), 1);
    assert_eq!(block_one.transactions[0].txid(), tx_one.txid());
    let bob_output = &block_one.transactions[0].outputs[0];
    let dummy_output = &block_one.transactions[0].outputs[1];
    let scanned = fixture
        .bob
        .scan(0, &bob_output.commitment, &bob_output.ciphertext.0)?;
    assert_eq!(scanned.address_index, 0);
    assert_eq!(scanned.note.value, 900);
    assert_eq!(scanned.note.address, fixture.bob.bundle(0)?.address);
    assert_eq!(scanned.note.commitment, bob_output.commitment);
    assert_eq!(
        scanned.nullifier,
        nullifier(
            &fixture.g,
            &fixture.bob.addresses[0].nk,
            &bob_output.commitment
        )
    );
    assert_eq!(
        fixture
            .bob
            .scan(1, &dummy_output.commitment, &dummy_output.ciphertext.0),
        Err(WalletError::NotMine)
    );
    assert_eq!(
        fixture.unrelated.scan(
            0,
            &bob_output.commitment,
            &bob_output.ciphertext.0
        ),
        Err(WalletError::NotMine)
    );
    assert_eq!(h.nodes[0].state().burned(), 100);
    assert_eq!(h.nodes[0].state().unspent_value(), 3 * GENESIS_VALUE as u128 - 100);

    // ------------------------------------------------------------------
    // Height 2: exercise mempool duplicates/conflicts, then isolate node 0.
    // Only two honest validators remain on the majority side, so no quorum or
    // finality is possible until the partition heals.
    // ------------------------------------------------------------------
    let anchor_two = h.nodes[0].state().note_root();
    let tx_two = build_alice_tx(&fixture, anchor_two, 1, 800, 200, 100, 0x31)?;
    let now = h.clock;
    h.submit_to_honest(&tx_two, now)?;

    assert_eq!(
        h.nodes[2].submit_transaction(
            tx_two.clone(),
            RateKey::new(20_000),
            now
        )?,
        Admission::Duplicate { txid: tx_two.txid() }
    );
    let mut nullifier_conflict = tx_two.clone();
    nullifier_conflict.outputs[0].commitment = [0xE1; 64];
    assert!(matches!(
        h.nodes[2].submit_transaction(
            nullifier_conflict,
            RateKey::new(20_001),
            now
        ),
        Err(MempoolError::NullifierConflict(_))
    ));
    let mut commitment_conflict = tx_two.clone();
    commitment_conflict.nullifiers[0][0] ^= 0x55;
    commitment_conflict.nullifiers[1][0] ^= 0x55;
    assert_eq!(
        h.nodes[2].submit_transaction(
            commitment_conflict,
            RateKey::new(20_002),
            now
        ),
        Err(MempoolError::CommitmentConflict(
            tx_two.outputs[0].commitment
        ))
    );
    assert_eq!(
        h.nodes[2].mempool().accepted_count(),
        1,
        "conflicting novelty must not evict or replace the accepted effect"
    );

    h.isolate(0);
    assert!(h.nodes[2].create_proposal()?);
    assert!(h.drain_outbox(2, 0, &[], &[3]) >= 2);
    h.pump()?;
    // Two honest prevotes (nodes 2 and 3) are not quorum; node 0 saw nothing.
    for index in HONEST {
        assert_eq!(h.nodes[index].finalized_height(), 1);
    }
    assert_eq!(h.nodes[2].consensus_step(), Step::Prevote);
    assert_eq!(h.nodes[3].consensus_step(), Step::Prevote);
    assert_eq!(h.nodes[0].consensus_step(), Step::Propose);
    h.assert_honest_agree(1, "while node 0 is isolated");

    // Heal the partition and gossip current-round proposal/votes.
    h.heal();
    h.nodes[2].retransmit();
    let _ = h.drain_outbox(2, 0, &[], &[]);
    h.nodes[3].retransmit();
    let _ = h.drain_outbox(3, 0, &[], &[]);
    h.pump()?;
    h.assert_honest_agree(2, "after partition heal");
    assert_eq!(h.nodes[0].state().burned(), 300);
    for index in HONEST {
        assert_eq!(h.nodes[index].consensus_height(), 3);
        assert_eq!(h.nodes[index].consensus_round(), 0);
        assert_eq!(h.nodes[index].consensus_step(), Step::Propose);
        assert!(h.nodes[index].mempool().is_empty());
    }

    // ------------------------------------------------------------------
    // Restart node 3 from a canonical finalized-chain snapshot. All proofs and
    // certificates are replayed by the node verifier during restore. The
    // restarted node is the deterministic proposer for height 3 and helps
    // produce the next finalized block.
    // ------------------------------------------------------------------
    let snapshot = h.nodes[3].snapshot();
    let saved_root = h.nodes[3].state().state_root();
    let saved_tip = h.nodes[3].tip_hash();
    let restored = Node::<TestVerifier>::from_snapshot(
        fixture.genesis.clone(),
        &fixture.allocations,
        3,
        fixture.consensus_keys[3].clone(),
        TestVerifier,
        MempoolConfig::default(),
        &snapshot,
    )?;
    assert_eq!(restored.finalized_height(), 2);
    assert_eq!(restored.state().state_root(), saved_root);
    assert_eq!(restored.tip_hash(), saved_tip);
    assert_eq!(restored.finalized_blocks().len(), 2);
    assert_eq!(restored.certificates().len(), 2);
    assert!(restored.mempool().is_empty());
    assert_eq!(restored.consensus_height(), 3);
    assert_eq!(restored.consensus_step(), Step::Propose);
    h.nodes[3] = restored;

    let anchor_three = h.nodes[0].state().note_root();
    let tx_three = build_alice_tx(&fixture, anchor_three, 2, 950, 50, 100, 0x41)?;
    let now = h.clock;
    h.submit_to_honest(&tx_three, now)?;
    assert_eq!(proposer_for(3, 0), 3);
    assert!(h.nodes[3].create_proposal()?);
    // Duplicate the restarted proposer's messages to one peer.
    assert_eq!(h.drain_outbox(3, 0, &[], &[2]), 2);
    h.pump()?;
    h.assert_honest_agree(3, "after restart and height-3 finality");
    for index in HONEST {
        assert_eq!(h.nodes[index].finalized_height(), 3);
        assert_eq!(h.nodes[index].consensus_height(), 4);
        assert_eq!(h.nodes[index].consensus_round(), 0);
        assert_eq!(h.nodes[index].consensus_step(), Step::Propose);
        assert!(h.nodes[index].mempool().is_empty());
    }
    // Diagnostic rejection counters are not consensus state; restarting node 3
    // from the finalized snapshot resets only its local counter, not its state.
    assert!(h.nodes[0].invalid_proposal_attempts() >= 1);
    assert!(h.nodes[2].invalid_proposal_attempts() >= 1);
    assert_eq!(h.nodes[3].invalid_proposal_attempts(), 0);
    assert_eq!(h.nodes[0].state().burned(), 350);
    assert_eq!(
        h.nodes[0].state().unspent_value(),
        3 * GENESIS_VALUE as u128 - 350
    );
    assert_eq!(h.nodes[0].finalized_blocks().len(), 3);
    for height in 1..=3usize {
        let expected = h.nodes[0].finalized_blocks()[height - 1].hash();
        for index in HONEST {
            assert_eq!(
                h.nodes[index].finalized_blocks()[height - 1].hash(),
                expected,
                "height {height} must have one finalized hash on every honest node"
            );
        }
    }

    // ------------------------------------------------------------------
    // Anonymous framing path: the same raw tx kind is accepted only through
    // gram-net's identity-free submission frame and logged nowhere.
    // ------------------------------------------------------------------
    let mut anonymous_state = gram_state::State::genesis(
        &fixture.genesis,
        &fixture.allocations,
    )?;
    let anonymous_tx = build_alice_tx(
        &fixture,
        anonymous_state.note_root(),
        0,
        900,
        100,
        100,
        0x51,
    )?;
    let framed = SubmissionFrame::new(anonymous_tx.encode())?.encode()?;
    let mut mempool = gram_mempool::Mempool::new(MempoolConfig::default());
    let endpoint = AnonymousSubmissionEndpoint;
    let admission = endpoint.submit(
        &mut mempool,
        &anonymous_state,
        &TestVerifier,
        RateKey::anonymous(),
        0,
        &framed,
    )?;
    assert_eq!(
        admission,
        Admission::Accepted {
            txid: anonymous_tx.txid()
        }
    );
    assert!(mempool.is_accepted(&anonymous_tx.txid()));
    // The stored transaction has no caller identity; the mempool indexes only
    // its proof-independent state effect and full canonical body.
    let stored = mempool.get(&anonymous_tx.txid()).expect("accepted tx kept");
    assert_eq!(stored, &anonymous_tx);
    let _ = &mut anonymous_state;
    Ok(())
}

#[test]
fn locked_proposer_reproposes_locked_block_with_valid_round() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let validator = 2usize;
    let mut node = Node::new(
        fixture.genesis.clone(),
        &fixture.allocations,
        validator as u8,
        fixture.consensus_keys[validator].clone(),
        TestVerifier,
        MempoolConfig::default(),
    )?;

    // Height 1 round 0 proposer is validator 1. A valid empty block A gets a
    // prevote quorum from validators 2 (own), 0 and 3, so node 2 locks A at
    // round 0 without finality (only its own precommit exists).
    let mut empty_post = node.state().clone();
    empty_post.apply_block(1, &[], &TestVerifier)?;
    let block_a = Block::new(
        fixture.g,
        1,
        node.tip_hash(),
        empty_post.state_root(),
        Vec::new(),
    )?;
    let hash_a = block_a.hash();
    let signed_a = sign_proposal(
        &fixture.consensus_keys[1].signing_key,
        Proposal {
            chain_id: fixture.g,
            height: 1,
            round: 0,
            proposer: 1,
            valid_round: None,
            block: block_a.clone(),
        },
    )?;
    node.receive_proposal(&signed_a)?;
    for voter in [0u8, 3] {
        let vote = sign_vote(
            &fixture.consensus_keys[voter as usize].signing_key,
            Vote {
                chain_id: fixture.g,
                height: 1,
                round: 0,
                kind: VoteKind::Prevote,
                block_hash: Some(hash_a),
                validator: voter,
            },
        )?;
        node.receive_vote(&vote)?;
    }
    assert_eq!(node.consensus_step(), Step::Precommit);
    let _ = node.drain_outbox();

    // A valid transaction is waiting in the mempool. A fresh proposal would
    // include it and have a different hash; the locked proposer must instead
    // re-propose block A with valid_round = 0.
    let anchor = node.state().note_root();
    let tx = build_alice_tx(&fixture, anchor, 0, 900, 100, 100, 0x61)?;
    assert_eq!(
        node.submit_transaction(tx.clone(), RateKey::new(700), 0)?,
        Admission::Accepted { txid: tx.txid() }
    );

    // Precommit timeout enters round 1, where validator 2 is the proposer.
    node.timeout()?;
    assert_eq!(node.consensus_round(), 1);
    assert_eq!(node.consensus_step(), Step::Propose);
    assert!(node.is_current_proposer());
    let _ = node.drain_outbox();
    assert!(node.create_proposal()?);
    let messages = node.drain_outbox();

    let proposal = messages
        .iter()
        .find_map(|message| match message {
            ConsensusMessage::Proposal(proposal) => Some(proposal),
            _ => None,
        })
        .expect("locked proposer must emit its re-proposal");
    assert_eq!(proposal.proposal.block.hash(), hash_a);
    assert_eq!(proposal.proposal.valid_round, Some(0));
    assert!(
        proposal.proposal.block.transactions.is_empty(),
        "the mempool transaction must not replace the locked block"
    );
    let prevote = messages
        .iter()
        .find_map(|message| match message {
            ConsensusMessage::Vote(vote) if vote.vote.kind == VoteKind::Prevote => Some(vote),
            _ => None,
        })
        .expect("proposer prevote must be emitted");
    assert_eq!(prevote.vote.round, 1);
    assert_eq!(prevote.vote.block_hash, Some(hash_a));
    Ok(())
}

#[test]
fn pending_commit_survives_timeouts_until_matching_block_is_proposed() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let mut node = Node::new(
        fixture.genesis.clone(),
        &fixture.allocations,
        0,
        fixture.consensus_keys[0].clone(),
        TestVerifier,
        MempoolConfig::default(),
    )?;
    let mut empty_post = node.state().clone();
    empty_post.apply_block(1, &[], &TestVerifier)?;
    let block_a = Block::new(
        fixture.g,
        1,
        node.tip_hash(),
        empty_post.state_root(),
        Vec::new(),
    )?;
    let hash_a = block_a.hash();

    // The round-0 finality certificate arrives before the block itself. It
    // cannot commit yet, so the consensus engine holds it as pending.
    for validator in [1u8, 2, 3] {
        let vote = sign_vote(
            &fixture.consensus_keys[validator as usize].signing_key,
            Vote {
                chain_id: fixture.g,
                height: 1,
                round: 0,
                kind: VoteKind::Precommit,
                block_hash: Some(hash_a),
                validator,
            },
        )?;
        node.receive_vote(&vote)?;
    }
    assert_eq!(node.consensus_step(), Step::Propose);
    assert_eq!(node.finalized_height(), 0);

    // Propose -> Prevote -> Precommit -> next round. None of these transitions
    // may discard the pending certificate.
    node.timeout()?;
    assert_eq!(node.consensus_step(), Step::Prevote);
    assert_eq!(node.finalized_height(), 0);
    node.timeout()?;
    assert_eq!(node.consensus_step(), Step::Precommit);
    assert_eq!(node.finalized_height(), 0);
    node.timeout()?;
    assert_eq!(node.consensus_round(), 1);
    assert_eq!(node.consensus_step(), Step::Propose);
    assert_eq!(node.finalized_height(), 0);

    // The matching block arrives as validator 2's round-1 proposal. The
    // pending round-0 certificate finalizes it.
    assert_eq!(proposer_for(1, 1), 2);
    let signed = sign_proposal(
        &fixture.consensus_keys[2].signing_key,
        Proposal {
            chain_id: fixture.g,
            height: 1,
            round: 1,
            proposer: 2,
            valid_round: None,
            block: block_a.clone(),
        },
    )?;
    node.receive_proposal(&signed)?;
    assert_eq!(node.finalized_height(), 1);
    assert_eq!(node.finalized_blocks()[0].hash(), hash_a);
    assert_eq!(node.certificates()[0].round, 0);
    assert_eq!(node.certificates()[0].block_hash, hash_a);
    assert_eq!(node.consensus_height(), 2);
    assert_eq!(node.consensus_round(), 0);
    assert_eq!(node.consensus_step(), Step::Propose);
    Ok(())
}

#[test]
fn duplicate_validated_proposal_skips_state_clone_and_verifier() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let (verifier, calls) = CountingVerifier::new();
    let mut node = Node::new(
        fixture.genesis.clone(),
        &fixture.allocations,
        0,
        fixture.consensus_keys[0].clone(),
        verifier,
        MempoolConfig::default(),
    )?;

    // Build the expected post-state with the marker verifier so only node
    // validation contributes to the counter below.
    let anchor = node.state().note_root();
    let tx = build_alice_tx(&fixture, anchor, 0, 900, 100, 100, 0x71)?;
    let mut work = node.state().clone();
    work.apply_block(1, &[tx.clone()], &TestVerifier)?;
    let block = Block::new(
        fixture.g,
        1,
        node.tip_hash(),
        work.state_root(),
        vec![tx.clone()],
    )?;
    assert_eq!(proposer_for(1, 0), 1);
    let signed = sign_proposal(
        &fixture.consensus_keys[1].signing_key,
        Proposal {
            chain_id: fixture.g,
            height: 1,
            round: 0,
            proposer: 1,
            valid_round: None,
            block,
        },
    )?;

    assert_eq!(calls.load(Ordering::SeqCst), 0);
    node.receive_proposal(&signed)?;
    let after_first = calls.load(Ordering::SeqCst);
    assert!(
        after_first > 0,
        "the first proposal validation must verify the transaction proof"
    );
    assert_eq!(node.consensus_step(), Step::Prevote);
    assert_eq!(node.invalid_proposal_attempts(), 0);

    // Same (height, round, block_hash): already signature-checked, state-cloned
    // and proof-verified for this round. No State clone and no verifier call.
    node.receive_proposal(&signed)?;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        after_first,
        "duplicate validated proposal must not re-run the proof verifier"
    );
    assert_eq!(node.consensus_step(), Step::Prevote);
    assert_eq!(node.invalid_proposal_attempts(), 0);
    Ok(())
}

#[test]
fn node_future_round_votes_skip_and_finalize_the_locked_block() -> Result<(), Box<dyn Error>> {
    let fixture = Fixture::new()?;
    let mut node = Node::new(
        fixture.genesis.clone(),
        &fixture.allocations,
        0,
        fixture.consensus_keys[0].clone(),
        TestVerifier,
        MempoolConfig::default(),
    )?;
    let mut empty_post = node.state().clone();
    empty_post.apply_block(1, &[], &TestVerifier)?;
    let block_a = Block::new(
        fixture.g,
        1,
        node.tip_hash(),
        empty_post.state_root(),
        Vec::new(),
    )?;
    let hash_a = block_a.hash();

    // Lock A at round 0: validator 1's proposal, then prevotes from 1 and 2
    // complete the quorum together with the node's own prevote.
    let signed_a = sign_proposal(
        &fixture.consensus_keys[1].signing_key,
        Proposal {
            chain_id: fixture.g,
            height: 1,
            round: 0,
            proposer: 1,
            valid_round: None,
            block: block_a.clone(),
        },
    )?;
    node.receive_proposal(&signed_a)?;
    for voter in [1u8, 2] {
        let vote = sign_vote(
            &fixture.consensus_keys[voter as usize].signing_key,
            Vote {
                chain_id: fixture.g,
                height: 1,
                round: 0,
                kind: VoteKind::Prevote,
                block_hash: Some(hash_a),
                validator: voter,
            },
        )?;
        node.receive_vote(&vote)?;
    }
    assert_eq!(node.consensus_step(), Step::Precommit);
    let _ = node.drain_outbox();

    // Two distinct validators' verified precommits from round 5 trigger the
    // f+1 = 2 round skip from round 0 to round 5 while keeping the lock.
    for voter in [1u8, 2] {
        let vote = sign_vote(
            &fixture.consensus_keys[voter as usize].signing_key,
            Vote {
                chain_id: fixture.g,
                height: 1,
                round: 5,
                kind: VoteKind::Precommit,
                block_hash: Some(hash_a),
                validator: voter,
            },
        )?;
        node.receive_vote(&vote)?;
    }
    assert_eq!(node.consensus_round(), 5);
    assert_eq!(node.consensus_step(), Step::Propose);
    assert_eq!(node.finalized_height(), 0);

    // The third buffered precommit completes the round-5 certificate. The
    // locked/valid block A is still known, so the node finalizes it even
    // though its proposal was from round 0.
    let third = sign_vote(
        &fixture.consensus_keys[3].signing_key,
        Vote {
            chain_id: fixture.g,
            height: 1,
            round: 5,
            kind: VoteKind::Precommit,
            block_hash: Some(hash_a),
            validator: 3,
        },
    )?;
    node.receive_vote(&third)?;
    assert_eq!(node.finalized_height(), 1);
    assert_eq!(node.finalized_blocks()[0].hash(), hash_a);
    assert_eq!(node.certificates()[0].round, 5);
    assert_eq!(node.certificates()[0].block_hash, hash_a);
    assert_eq!(node.consensus_height(), 2);
    assert_eq!(node.consensus_step(), Step::Propose);
    Ok(())
}

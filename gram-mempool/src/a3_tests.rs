use std::collections::{BTreeMap, BTreeSet};

use gram_note::note_commitment;
use gram_pow::{
    turnstile_exit_ciphertext, ExitOpening, EXIT_CT_MAGIC, MAX_BLOCK_BYTES, MAX_REGULAR_TXS,
};
use gram_tx::{
    Ciphertext, ProofVerifier, ProofVerifyError, Transaction, TxError, TxOutput,
};
use gram_types::{
    Hash, CIPHERTEXT_LEN, STATEMENT_LEN, TRANSACTION_VERSION,
};
use sha2::{Digest as _, Sha512};

use super::*;

struct AcceptAll;

impl ProofVerifier for AcceptAll {
    fn verify(&self, statement: &[u8], proof: &[u8]) -> Result<(), ProofVerifyError> {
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

struct RejectAll;

impl ProofVerifier for RejectAll {
    fn verify(&self, _: &[u8], _: &[u8]) -> Result<(), ProofVerifyError> {
        Err(ProofVerifyError::Rejected)
    }
}

#[derive(Clone, Debug)]
struct TestView {
    g_pool0: Hash,
    tip_height: u64,
    root: Hash,
    spent: BTreeSet<Hash>,
    known: BTreeSet<Hash>,
    allowed: BTreeSet<Hash>,
    confirmed: BTreeSet<Hash>,
}

impl TestView {
    fn new() -> Self {
        let root = [0xAAu8; 64];
        let mut allowed = BTreeSet::new();
        allowed.insert(root);
        Self {
            g_pool0: [0x42u8; 64],
            tip_height: 100,
            root,
            spent: BTreeSet::new(),
            known: BTreeSet::new(),
            allowed,
            confirmed: BTreeSet::new(),
        }
    }
}

impl ChainView for TestView {
    fn g_pool0(&self) -> Hash {
        self.g_pool0
    }

    fn tip_height(&self) -> u64 {
        self.tip_height
    }

    fn is_nullifier_spent(&self, nullifier: &Hash) -> bool {
        self.spent.contains(nullifier)
    }

    fn is_known_commitment(&self, commitment: &Hash) -> bool {
        self.known.contains(commitment)
    }

    fn anchor_allowed(&self, anchor: &Hash) -> bool {
        self.allowed.contains(anchor)
    }

    fn is_confirmed_txid(&self, txid: &Hash) -> bool {
        self.confirmed.contains(txid)
    }
}

fn domain_key(tag: u64, domain: u8) -> Hash {
    let mut out = [domain; 64];
    out[..8].copy_from_slice(&tag.to_le_bytes());
    out[8..16].copy_from_slice(&(domain as u64).to_le_bytes());
    out
}

fn proof_bytes(tag: u64, variant: u8) -> Vec<u8> {
    let mut proof = vec![variant; CANONICAL_PROOF_BYTES];
    proof[..8].copy_from_slice(&tag.to_le_bytes());
    proof[8] = variant;
    proof
}

fn base_tx(view: &TestView, tag: u64, fee: u64) -> Transaction {
    Transaction {
        version: TRANSACTION_VERSION,
        chain_id: view.g_pool0,
        anchor_root: view.root,
        valid_until: view.tip_height.saturating_add(1_000),
        fee,
        nullifiers: [domain_key(tag, 0x11), domain_key(tag, 0x22)],
        outputs: [
            TxOutput {
                commitment: domain_key(tag, 0x33),
                ciphertext: Ciphertext([0x5A; CIPHERTEXT_LEN]),
            },
            TxOutput {
                commitment: domain_key(tag, 0x44),
                ciphertext: Ciphertext([0x6B; CIPHERTEXT_LEN]),
            },
        ],
        proof: proof_bytes(tag, 1),
    }
}

fn item(view: &TestView, tag: u64, fee: u64) -> MempoolTx {
    MempoolTx::normal(base_tx(view, tag, fee))
}

fn bulk_config() -> MempoolConfig {
    let mut config = MempoolConfig::default();
    config.peer_token_burst = 10_000;
    config.peer_refill_tokens = 10_000;
    config.global_token_burst = 10_000;
    config.global_refill_tokens = 10_000;
    config
}

fn peer_tokens(mempool: &Mempool, peer: RateKey) -> Option<u32> {
    mempool
        .peer_budgets
        .get(&peer)
        .map(|budget| budget.tokens.tokens)
}

fn global_tokens(mempool: &Mempool) -> u32 {
    mempool.global_tokens.tokens
}

fn token_snapshot(mempool: &Mempool, peer: RateKey) -> (Option<u32>, u32, usize) {
    (
        peer_tokens(mempool, peer),
        global_tokens(mempool),
        mempool.peer_outstanding(peer),
    )
}

fn exit_openings(values: [u64; 2]) -> [ExitOpening; 2] {
    [
        ExitOpening {
            value: values[0],
            address: [0x71; 64],
            rho: [0x81; 32],
            rcm: [0x91; 32],
        },
        ExitOpening {
            value: values[1],
            address: [0x72; 64],
            rho: [0x82; 32],
            rcm: [0x92; 32],
        },
    ]
}

fn exit_item(
    view: &TestView,
    tag: u64,
    fee: u64,
    openings: &[ExitOpening; 2],
) -> MempoolTx {
    let mut tx = base_tx(view, tag, fee);
    let commitment0 = note_commitment(
        &view.g_pool0,
        0,
        0,
        openings[0].value,
        &openings[0].address,
        &openings[0].rho,
        &openings[0].rcm,
    );
    let commitment1 = note_commitment(
        &view.g_pool0,
        0,
        0,
        openings[1].value,
        &openings[1].address,
        &openings[1].rho,
        &openings[1].rcm,
    );
    tx.outputs[0].commitment = commitment0;
    tx.outputs[1].commitment = commitment1;
    tx.outputs[0].ciphertext.0 = turnstile_exit_ciphertext(openings);
    tx.outputs[1].ciphertext.0 = [0u8; CIPHERTEXT_LEN];
    MempoolTx::turnstile_exit(tx, openings.clone())
}

fn synth_hash(domain: u8, index: u64) -> Hash {
    let mut preimage = Vec::with_capacity(16);
    preimage.extend_from_slice(&[domain; 8]);
    preimage.extend_from_slice(&index.to_le_bytes());
    let mut out = [0u8; 64];
    out.copy_from_slice(&Sha512::digest(&preimage));
    out
}

#[test]
fn defaults_match_the_phase_a3_caps() {
    let config = MempoolConfig::default();
    assert_eq!(config.max_receipts, 8_192);
    assert_eq!(config.max_orphans, 512);
    assert_eq!(config.orphan_budget_per_block, 32);
    assert_eq!(config.peer_proof_limit, 8);
    assert_eq!(config.peer_token_burst, 8);
    assert_eq!(config.peer_refill_tokens, 1);
    assert_eq!(config.global_token_burst, 32);
    assert_eq!(config.global_refill_tokens, 32);
    assert_eq!(config.token_period_secs, 10);
    assert_eq!(config.reproof_cooldown_blocks, 6);
    assert_eq!(MAX_REGULAR_TXS, 8);
    assert_eq!(MAX_BLOCK_BYTES, 8 * 1024 * 1024);
}

#[test]
fn normal_and_turnstile_exit_are_statically_checked_via_gram_pow_and_fee_range() {
    let view = TestView::new();
    let mut mempool = Mempool::new(bulk_config());
    let clock = ManualClock::new(0);
    let verifier = CountingProofVerifier::new(AcceptAll);
    let peer = RateKey::new(1);

    let normal = item(&view, 1, 1);
    assert_eq!(
        mempool
            .submit_and_verify(normal.clone(), &view, peer, &clock, &verifier)
            .unwrap(),
        Admission::Accepted { txid: normal.txid() }
    );
    assert_eq!(verifier.calls(), 1);

    let mut reserved = item(&view, 2, 10);
    reserved.tx.outputs[0].ciphertext.0[..16].copy_from_slice(&EXIT_CT_MAGIC);
    let before = token_snapshot(&mempool, peer);
    assert!(matches!(
        mempool.submit(reserved, &view, peer, &clock),
        Err(MempoolError::Pow(_))
    ));
    assert_eq!(token_snapshot(&mempool, peer), before);

    let openings = exit_openings([5, 7]);
    let valid_exit = exit_item(&view, 3, 10, &openings);
    assert_eq!(
        mempool
            .submit_and_verify(valid_exit.clone(), &view, peer, &clock, &verifier)
            .unwrap(),
        Admission::Accepted {
            txid: valid_exit.txid()
        }
    );
    assert_eq!(verifier.calls(), 2);

    let mut bad_openings = valid_exit.clone();
    bad_openings.exit_openings.as_mut().unwrap()[0].value += 1;
    let before = token_snapshot(&mempool, peer);
    assert!(matches!(
        mempool.submit(bad_openings, &view, peer, &clock),
        Err(MempoolError::Pow(_))
    ));
    assert_eq!(token_snapshot(&mempool, peer), before);

    let mut bad_exit_tail = valid_exit.clone();
    bad_exit_tail.tx.outputs[1].ciphertext.0[CIPHERTEXT_LEN - 1] = 1;
    let before = token_snapshot(&mempool, peer);
    assert!(matches!(
        mempool.submit(bad_exit_tail, &view, peer, &clock),
        Err(MempoolError::Pow(_))
    ));
    assert_eq!(token_snapshot(&mempool, peer), before);

    let mut wrong_kind = item(&view, 4, 10);
    wrong_kind.kind = TxKind::TurnstileExit;
    wrong_kind.exit_openings = None;
    assert_eq!(
        mempool.submit(wrong_kind, &view, peer, &clock),
        Err(MempoolError::InvalidTxKind)
    );
    let mut wrong_kind = item(&view, 5, 10);
    wrong_kind.exit_openings = Some(openings);
    assert_eq!(
        mempool.submit(wrong_kind, &view, peer, &clock),
        Err(MempoolError::InvalidTxKind)
    );

    for fee in [0u64, (u32::MAX as u64) + 1] {
        let bad_fee = item(&view, 6 + fee, fee);
        let before = token_snapshot(&mempool, peer);
        assert_eq!(
            mempool.submit(bad_fee, &view, peer, &clock),
            Err(MempoolError::FeeOutOfRange(fee))
        );
        assert_eq!(token_snapshot(&mempool, peer), before);
    }

    for (tag, fee) in [(20u64, 1u64), (21, u32::MAX as u64)] {
        let accepted = item(&view, tag, fee);
        assert_eq!(
            mempool
                .submit_and_verify(accepted.clone(), &view, peer, &clock, &verifier)
                .unwrap(),
            Admission::Accepted { txid: accepted.txid() }
        );
    }
    assert_eq!(verifier.calls(), 4);
}

#[test]
fn invalid_shapes_canonical_checks_and_conflicts_do_not_charge_tokens() {
    let mut view = TestView::new();
    let mut mempool = Mempool::new(bulk_config());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(2);
    let verifier = CountingProofVerifier::new(AcceptAll);

    let accepted = item(&view, 10, 10);
    mempool
        .submit_and_verify(accepted.clone(), &view, peer, &clock, &verifier)
        .unwrap();
    let accepted_txid = accepted.txid();

    let mut wrong_chain = item(&view, 11, 10);
    wrong_chain.tx.chain_id[0] ^= 1;
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(wrong_chain, &view, peer, &clock),
        Err(MempoolError::WrongChain)
    );
    assert_eq!(token_snapshot(&mempool, peer), before);

    let mut short_proof = item(&view, 12, 10);
    short_proof.tx.proof.pop();
    let before = token_snapshot(&mempool, peer);
    assert!(matches!(
        mempool.submit(short_proof, &view, peer, &clock),
        Err(MempoolError::ProofWireLength { .. })
    ));
    assert_eq!(token_snapshot(&mempool, peer), before);

    let mut duplicate_nullifier = item(&view, 13, 10);
    duplicate_nullifier.tx.nullifiers[1] = duplicate_nullifier.tx.nullifiers[0];
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(duplicate_nullifier, &view, peer, &clock),
        Err(MempoolError::Transaction(TxError::DuplicateNullifier))
    );
    assert_eq!(token_snapshot(&mempool, peer), before);

    let mut duplicate_commitment = item(&view, 14, 10);
    duplicate_commitment.tx.outputs[1].commitment =
        duplicate_commitment.tx.outputs[0].commitment;
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(duplicate_commitment, &view, peer, &clock),
        Err(MempoolError::Transaction(TxError::DuplicateCommitment))
    );
    assert_eq!(token_snapshot(&mempool, peer), before);

    let mut expired = item(&view, 15, 10);
    expired.tx.valid_until = view.tip_height;
    let before = token_snapshot(&mempool, peer);
    assert!(matches!(
        mempool.submit(expired, &view, peer, &clock),
        Err(MempoolError::Expired { .. })
    ));
    assert_eq!(token_snapshot(&mempool, peer), before);

    let mut bad_anchor = item(&view, 16, 10);
    bad_anchor.tx.anchor_root = domain_key(0xDEAD, 0x77);
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(bad_anchor, &view, peer, &clock),
        Err(MempoolError::BadAnchor)
    );
    assert_eq!(token_snapshot(&mempool, peer), before);

    let spent_item = item(&view, 17, 10);
    view.spent.insert(spent_item.tx.nullifiers[0]);
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(spent_item.clone(), &view, peer, &clock),
        Err(MempoolError::NullifierSpent(spent_item.tx.nullifiers[0]))
    );
    assert_eq!(token_snapshot(&mempool, peer), before);
    view.spent.remove(&spent_item.tx.nullifiers[0]);

    let known_item = item(&view, 18, 10);
    view.known.insert(known_item.tx.outputs[0].commitment);
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(known_item.clone(), &view, peer, &clock),
        Err(MempoolError::CommitmentKnown(known_item.tx.outputs[0].commitment))
    );
    assert_eq!(token_snapshot(&mempool, peer), before);
    view.known.remove(&known_item.tx.outputs[0].commitment);

    let confirmed_item = item(&view, 19, 10);
    view.confirmed.insert(confirmed_item.txid());
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(confirmed_item.clone(), &view, peer, &clock),
        Err(MempoolError::AlreadyConfirmed(confirmed_item.txid()))
    );
    assert_eq!(token_snapshot(&mempool, peer), before);
    view.confirmed.remove(&confirmed_item.txid());

    let mut nf_conflict = item(&view, 22, 10);
    nf_conflict.tx.nullifiers[0] = accepted.tx.nullifiers[0];
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(nf_conflict, &view, peer, &clock),
        Err(MempoolError::NullifierConflict(accepted.tx.nullifiers[0]))
    );
    assert_eq!(token_snapshot(&mempool, peer), before);

    let mut commitment_conflict = item(&view, 23, 10);
    commitment_conflict.tx.outputs[0].commitment = accepted.tx.outputs[0].commitment;
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(commitment_conflict, &view, peer, &clock),
        Err(MempoolError::CommitmentConflict(
            accepted.tx.outputs[0].commitment
        ))
    );
    assert_eq!(token_snapshot(&mempool, peer), before);

    assert_eq!(mempool.accepted_count(), 1);
    assert!(mempool.is_accepted(&accepted_txid));
    assert_eq!(mempool.pending_count(), 0);
    assert_eq!(mempool.queued_count(), 0);
    assert_eq!(mempool.receipt_count(), 1);
}

#[test]
fn receipt_key_is_the_exact_hash_tuple_and_changed_proof_bytes_miss_cache() {
    let mut view = TestView::new();
    let mut mempool = Mempool::new(bulk_config());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(3);
    let verifier = CountingProofVerifier::new(AcceptAll);

    let mut original = item(&view, 30, 10);
    let txid = original.txid();
    let statement = original.tx.statement();
    let mut expected_statement = [0u8; 64];
    expected_statement.copy_from_slice(&Sha512::digest(statement));
    let mut expected_proof = [0u8; 64];
    expected_proof.copy_from_slice(&Sha512::digest(&original.tx.proof));
    let key = ReceiptKey::for_transaction(txid, &original.tx);
    assert_eq!(
        key,
        ReceiptKey::from_hashes(txid, expected_statement, expected_proof)
    );
    assert_ne!(
        key,
        ReceiptKey::from_hashes([0x99; 64], expected_statement, expected_proof)
    );
    assert_ne!(
        key,
        ReceiptKey::from_hashes(txid, [0x99; 64], expected_proof)
    );
    assert_ne!(
        key,
        ReceiptKey::from_hashes(txid, expected_statement, [0x99; 64])
    );
    assert_eq!(
        key.txid, txid,
        "the first tuple component is the proof-independent txid"
    );

    assert_eq!(
        mempool
            .submit_and_verify(original.clone(), &view, peer, &clock, &verifier)
            .unwrap(),
        Admission::Accepted { txid }
    );
    assert_eq!(verifier.calls(), 1);
    assert!(mempool.receipt_contains(&key));

    let first_block = domain_key(0x1111, 0xBB);
    let disconnected = mempool.on_block_disconnect(first_block, &[original.clone()]);
    assert_eq!(disconnected.stored, vec![txid]);
    assert_eq!(mempool.orphan_count(), 1);
    assert_eq!(mempool.pending_count(), 0);
    assert_eq!(mempool.queued_count(), 0);
    assert!(mempool.next_job().is_none());
    assert!(mempool.receipt_contains(&key));

    // Exact cached bytes can re-enter through ordinary submission without a
    // verifier call or any proof token. The stale orphan copy is consumed.
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool
            .submit_and_verify(original.clone(), &view, peer, &clock, &verifier)
            .unwrap(),
        Admission::Accepted { txid }
    );
    assert_eq!(verifier.calls(), 1);
    assert_eq!(token_snapshot(&mempool, peer), before);
    assert_eq!(mempool.orphan_count(), 0);

    // The block-disconnect/resurrect path also avoids the verifier.
    let second_block = domain_key(0x2222, 0xBB);
    mempool.on_block_disconnect(second_block, &[original.clone()]);
    let resurrected = mempool.resurrect_block(&second_block, &view);
    assert_eq!(resurrected.resurrected, vec![txid]);
    assert!(resurrected.dropped.is_empty());
    assert_eq!(verifier.calls(), 1);
    assert!(mempool.is_accepted(&txid));

    // A single changed proof byte changes the key, so it is a re-proof: after
    // the six-block cooldown the verifier is invoked again.
    view.tip_height += 6;
    original.tx.proof[8] ^= 1;
    let changed_key = ReceiptKey::for_transaction(txid, &original.tx);
    assert_ne!(changed_key, key);
    assert_eq!(changed_key.txid, key.txid);
    assert_eq!(changed_key.statement_sha512, key.statement_sha512);
    assert_eq!(
        mempool
            .submit_and_verify(original.clone(), &view, peer, &clock, &verifier)
            .unwrap(),
        Admission::Accepted { txid }
    );
    assert_eq!(verifier.calls(), 2);
    assert!(mempool.receipt_contains(&changed_key));
    assert!(!mempool.receipt_contains(&key));
    assert_eq!(mempool.receipt_count(), 1);
}

#[test]
fn repeated_shallow_reorgs_resurrect_from_cache_with_zero_extra_verifier_calls() {
    let mut view = TestView::new();
    let mut mempool = Mempool::new(bulk_config());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(4);
    let verifier = CountingProofVerifier::new(AcceptAll);

    // Three cached transactions make every shallow reorg a batch
    // resurrection; fees are descending so the deterministic outcome order is
    // also the original order.
    let txs = vec![
        item(&view, 40, 30),
        item(&view, 41, 20),
        item(&view, 42, 10),
    ];
    let txids: Vec<Hash> = txs.iter().map(MempoolTx::txid).collect();
    let mut expected_removed = txids.clone();
    expected_removed.sort();
    for tx in &txs {
        assert_eq!(
            mempool
                .submit_and_verify(tx.clone(), &view, peer, &clock, &verifier)
                .unwrap(),
            Admission::Accepted { txid: tx.txid() }
        );
    }
    assert_eq!(verifier.calls(), 3);

    let mut completed_reorgs = 0usize;
    for index in 0..25u64 {
        let old_root = domain_key(0xE000 + index, 0xEE);
        let alternate_root = domain_key(0xE100 + index, 0xEE);
        let old_block = domain_key(0xE200 + index, 0xBB);

        let mut old_view = view.clone();
        old_view.tip_height += 1;
        old_view.root = old_root;
        old_view.allowed.insert(old_root);
        old_view.confirmed.extend(txids.iter().copied());
        for tx in &txs {
            old_view.spent.extend(tx.tx.nullifiers);
            old_view
                .known
                .extend(tx.tx.outputs.iter().map(|output| output.commitment));
        }
        let reconciled = mempool.reconcile(&old_view);
        assert_eq!(reconciled.removed_accepted, expected_removed);
        assert!(txids.iter().all(|txid| !mempool.is_accepted(txid)));

        let disconnected = mempool.on_block_disconnect(old_block, &txs);
        assert_eq!(disconnected.stored, txids);
        assert_eq!(mempool.orphan_count(), 3);
        assert_eq!(mempool.pending_count(), 0);
        assert_eq!(mempool.queued_count(), 0);
        assert!(mempool.next_job().is_none());

        let mut new_view = view.clone();
        new_view.tip_height += 1;
        new_view.root = alternate_root;
        new_view.allowed.insert(alternate_root);
        let calls_before = verifier.calls();
        let resurrected = mempool.resurrect_block(&old_block, &new_view);
        assert!(
            resurrected.dropped.is_empty(),
            "unexpected orphan drops: {:?}",
            resurrected.dropped
        );
        assert_eq!(resurrected.resurrected, txids);
        assert_eq!(verifier.calls(), calls_before);
        assert_eq!(verifier.calls(), 3);
        assert!(txids.iter().all(|txid| mempool.is_accepted(txid)));
        assert_eq!(mempool.orphan_count(), 0);
        view = new_view;
        completed_reorgs += 1;
    }
    assert_eq!(completed_reorgs, 25);
    assert!(completed_reorgs >= 20);
    assert_eq!(verifier.calls(), 3);
    assert_eq!(verifier.successes(), 3);
    assert_eq!(mempool.accepted_count(), 3);
}

#[test]
fn orphan_resurrection_caps_32_per_block_and_orders_fee_rate_then_txid() {
    let view = TestView::new();
    let mut mempool = Mempool::new(bulk_config());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(5);
    let verifier = CountingProofVerifier::new(AcceptAll);

    let items: Vec<MempoolTx> = (0..40u64)
        .map(|index| item(&view, 100 + index, 1_000 + index * 7))
        .collect();
    for entry in &items {
        assert_eq!(
            mempool
                .submit_and_verify(entry.clone(), &view, peer, &clock, &verifier)
                .unwrap(),
            Admission::Accepted {
                txid: entry.txid()
            }
        );
    }
    assert_eq!(verifier.calls(), 40);
    assert_eq!(mempool.accepted_count(), 40);

    let block = domain_key(0x5151, 0xBB);
    let disconnected = mempool.on_block_disconnect(block, &items);
    assert_eq!(disconnected.stored.len(), 40);
    assert_eq!(mempool.orphan_count(), 40);
    assert_eq!(mempool.accepted_count(), 0);
    assert_eq!(mempool.pending_count(), 0);
    assert!(mempool.next_job().is_none());

    let mut ordered: Vec<(u64, Hash)> = items
        .iter()
        .map(|entry| (entry.tx.fee, entry.txid()))
        .collect();
    ordered.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
    let expected: Vec<Hash> = ordered.iter().take(32).map(|pair| pair.1).collect();
    let expected_over_budget: BTreeSet<Hash> = ordered
        .iter()
        .skip(32)
        .map(|pair| pair.1)
        .collect();

    let calls_before = verifier.calls();
    let resurrected = mempool.resurrect_block(&block, &view);
    assert_eq!(resurrected.resurrected, expected);
    assert_eq!(verifier.calls(), calls_before);
    assert_eq!(mempool.accepted_count(), 32);
    assert_eq!(mempool.orphan_count(), 0);
    assert_eq!(resurrected.dropped.len(), 8);
    let over_budget: BTreeSet<Hash> = resurrected
        .dropped
        .iter()
        .filter(|drop| drop.reason == OrphanDropReason::OverBudget)
        .map(|drop| drop.txid)
        .collect();
    assert_eq!(over_budget, expected_over_budget);
    assert!(resurrected
        .dropped
        .iter()
        .all(|drop| drop.reason == OrphanDropReason::OverBudget));
}

#[test]
fn orphan_pool_is_capped_at_512_with_deterministic_lru_eviction() {
    let view = TestView::new();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let items: Vec<MempoolTx> = (0..520u64)
        .map(|index| item(&view, 2_000 + index, 10))
        .collect();
    let block = domain_key(0xF000, 0xBB);
    let disconnected = mempool.on_block_disconnect(block, &items);
    assert_eq!(disconnected.stored.len(), 520);
    assert_eq!(disconnected.evicted.len(), 8);
    let first_eight: Vec<Hash> = items[..8].iter().map(MempoolTx::txid).collect();
    assert_eq!(disconnected.evicted, first_eight);
    assert_eq!(mempool.orphan_count(), 512);
    assert_eq!(mempool.pending_count(), 0);
    assert_eq!(mempool.queued_count(), 0);
    assert!(mempool.next_job().is_none());
    for index in 0..8 {
        assert!(!mempool.orphan_contains(&items[index].txid()));
    }
    for index in 8..520 {
        assert!(mempool.orphan_contains(&items[index].txid()));
    }
    drop(items);

    // Touch A so B, not A, is the deterministic LRU victim.
    let mut small_config = MempoolConfig::default();
    small_config.max_orphans = 3;
    let mut small = Mempool::new(small_config);
    let a = item(&view, 3_001, 10);
    let b = item(&view, 3_002, 10);
    let c = item(&view, 3_003, 10);
    let d = item(&view, 3_004, 10);
    small.on_block_disconnect(domain_key(1, 0xBB), &[a.clone(), b.clone(), c.clone()]);
    let touched = small.on_block_disconnect(domain_key(2, 0xBB), &[a.clone()]);
    assert_eq!(touched.stored, vec![a.txid()]);
    let evicted = small.on_block_disconnect(domain_key(3, 0xBB), &[d.clone()]);
    assert_eq!(evicted.evicted, vec![b.txid()]);
    assert!(small.orphan_contains(&a.txid()));
    assert!(!small.orphan_contains(&b.txid()));
    assert!(small.orphan_contains(&c.txid()));
    assert!(small.orphan_contains(&d.txid()));
}

#[test]
fn receipt_cache_is_capped_at_8192_with_deterministic_lru() {
    let key = |index: u64| ReceiptKey {
        txid: synth_hash(0x11, index),
        statement_sha512: synth_hash(0x22, index),
        proof_sha512: synth_hash(0x33, index),
    };
    let mut mempool = Mempool::new(MempoolConfig::default());
    assert_eq!(mempool.config().max_receipts, 8_192);
    for index in 0..8_192 {
        mempool.insert_receipt(key(index));
    }
    assert_eq!(mempool.receipt_count(), 8_192);
    assert!(mempool.receipt_contains(&key(0)));
    assert!(mempool.receipt_contains(&key(8_191)));

    // Touch key 0 to make key 1 the deterministic LRU victim.
    assert!(mempool.touch_receipt(&key(0)));
    mempool.insert_receipt(key(8_192));
    assert_eq!(mempool.receipt_count(), 8_192);
    assert!(mempool.receipt_contains(&key(0)));
    assert!(!mempool.receipt_contains(&key(1)));
    assert!(mempool.receipt_contains(&key(8_192)));

    let mut replay = Mempool::new(MempoolConfig::default());
    for index in 0..8_192 {
        replay.insert_receipt(key(index));
    }
    assert!(replay.touch_receipt(&key(0)));
    replay.insert_receipt(key(8_192));
    assert_eq!(mempool.receipts, replay.receipts);
}

#[test]
fn per_peer_budget_limits_eight_outstanding_and_refills_one_per_ten_seconds() {
    let view = TestView::new();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let mut clock = ManualClock::new(0);
    let peer = RateKey::new(7);
    let items: Vec<MempoolTx> = (0..10u64)
        .map(|index| item(&view, 300 + index, 10))
        .collect();
    let mut txids = Vec::new();
    for entry in &items[..8] {
        assert_eq!(
            mempool.submit(entry.clone(), &view, peer, &clock).unwrap(),
            Admission::Queued {
                txid: entry.txid()
            }
        );
        txids.push(entry.txid());
    }
    assert_eq!(mempool.queued_count(), 8);
    assert_eq!(mempool.peer_outstanding(peer), 8);
    assert_eq!(peer_tokens(&mempool, peer), Some(0));
    assert_eq!(global_tokens(&mempool), 24);

    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool
            .submit(items[8].clone(), &view, peer, &clock),
        Err(MempoolError::PeerProofLimit { maximum: 8 })
    );
    assert_eq!(token_snapshot(&mempool, peer), before);

    let job1 = mempool.next_job().unwrap();
    let job2 = mempool.next_job().unwrap();
    assert_eq!(job1.txid, txids[0]);
    assert_eq!(job2.txid, txids[1]);
    assert_eq!(mempool.queued_count(), 6);
    assert_eq!(mempool.in_flight_count(), 2);
    assert_eq!(mempool.peer_outstanding(peer), 8);
    assert_eq!(
        mempool.finish_job(&job1.txid, Ok(()), &view).unwrap(),
        Admission::Accepted { txid: job1.txid }
    );
    assert_eq!(mempool.peer_outstanding(peer), 7);
    assert_eq!(mempool.accepted_count(), 1);

    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool
            .submit(items[8].clone(), &view, peer, &clock),
        Err(MempoolError::PeerRateLimited)
    );
    assert_eq!(token_snapshot(&mempool, peer), before);
    clock.advance_secs(9);
    assert_eq!(
        mempool
            .submit(items[8].clone(), &view, peer, &clock),
        Err(MempoolError::PeerRateLimited)
    );
    clock.advance_secs(1);
    assert_eq!(
        mempool
            .submit(items[8].clone(), &view, peer, &clock)
            .unwrap(),
        Admission::Queued {
            txid: items[8].txid()
        }
    );
    assert_eq!(peer_tokens(&mempool, peer), Some(0));
    assert_eq!(global_tokens(&mempool), 31);
    assert_eq!(mempool.peer_outstanding(peer), 8);
}

#[test]
fn global_budget_limits_32_proof_starts_per_ten_seconds_across_peers() {
    let view = TestView::new();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let mut clock = ManualClock::new(0);
    let items: Vec<MempoolTx> = (0..40u64)
        .map(|index| item(&view, 400 + index, 10))
        .collect();
    for peer_index in 0..4u64 {
        let peer = RateKey::new(100 + peer_index);
        for j in 0..8usize {
            let entry = &items[peer_index as usize * 8 + j];
            assert!(matches!(
                mempool.submit(entry.clone(), &view, peer, &clock).unwrap(),
                Admission::Queued { .. }
            ));
        }
    }
    assert_eq!(mempool.queued_count(), 32);
    assert_eq!(global_tokens(&mempool), 0);

    let peer5 = RateKey::new(200);
    let before = token_snapshot(&mempool, peer5);
    assert_eq!(
        mempool
            .submit(items[32].clone(), &view, peer5, &clock),
        Err(MempoolError::GlobalRateLimited)
    );
    assert_eq!(token_snapshot(&mempool, peer5), before);
    assert_eq!(peer_tokens(&mempool, peer5), None);
    assert_eq!(mempool.tracked_peers(), 4);
    for entry in &items[33..40] {
        assert_eq!(
            mempool
                .submit(entry.clone(), &view, peer5, &clock),
            Err(MempoolError::GlobalRateLimited)
        );
    }
    assert_eq!(mempool.queued_count(), 32);
    assert_eq!(mempool.peer_outstanding(peer5), 0);

    clock.advance_secs(9);
    assert_eq!(
        mempool
            .submit(items[32].clone(), &view, peer5, &clock),
        Err(MempoolError::GlobalRateLimited)
    );
    clock.advance_secs(1);
    assert_eq!(
        mempool
            .submit(items[32].clone(), &view, peer5, &clock)
            .unwrap(),
        Admission::Queued {
            txid: items[32].txid()
        }
    );
    assert_eq!(global_tokens(&mempool), 31);
    assert_eq!(peer_tokens(&mempool, peer5), Some(7));
    assert_eq!(mempool.queued_count(), 33);
}

#[test]
fn reproof_has_one_outstanding_job_six_block_cooldown_global_charge_and_atomic_eviction() {
    let mut view = TestView::new();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(9);
    let unused_accept = CountingProofVerifier::new(AcceptAll);

    let proof1 = item(&view, 500, 10);
    let txid = proof1.txid();
    let key1 = ReceiptKey::for_transaction(txid, &proof1.tx);
    assert_eq!(
        mempool.submit(proof1.clone(), &view, peer, &clock).unwrap(),
        Admission::Queued { txid }
    );
    assert_eq!(token_snapshot(&mempool, peer), (Some(7), 31, 1));

    // Exact retransmission while queued is a duplicate, not a second job.
    assert_eq!(
        mempool.submit(proof1.clone(), &view, peer, &clock).unwrap(),
        Admission::Duplicate { txid }
    );
    assert_eq!(token_snapshot(&mempool, peer), (Some(7), 31, 1));

    let mut proof2 = proof1.clone();
    proof2.tx.proof[8] ^= 1;
    let key2 = ReceiptKey::for_transaction(txid, &proof2.tx);
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(proof2.clone(), &view, peer, &clock),
        Err(MempoolError::ProofJobPending(txid))
    );
    assert_eq!(token_snapshot(&mempool, peer), before);
    assert_eq!(mempool.queued_count(), 1);
    assert_eq!(mempool.pending_count(), 1);

    let first_job = mempool.next_job().unwrap();
    assert_eq!(first_job.txid, txid);
    assert_eq!(mempool.in_flight_count(), 1);
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(proof2.clone(), &view, peer, &clock),
        Err(MempoolError::ProofJobPending(txid))
    );
    assert_eq!(token_snapshot(&mempool, peer), before);

    assert_eq!(
        mempool.finish_job(&txid, Ok(()), &view).unwrap(),
        Admission::Accepted { txid }
    );
    assert_eq!(mempool.accepted_count(), 1);
    assert_eq!(mempool.pending_count(), 0);
    assert_eq!(mempool.receipt_count(), 1);
    assert!(mempool.receipt_contains(&key1));
    assert_eq!(token_snapshot(&mempool, peer), (Some(7), 31, 0));

    // Same canonical height is within the six-block cooldown. No tokens are
    // consumed and the old accepted proof/receipt stay valid.
    assert_eq!(
        mempool.submit(proof2.clone(), &view, peer, &clock),
        Err(MempoolError::ReproofCooldown { next_height: 106 })
    );
    assert_eq!(token_snapshot(&mempool, peer), (Some(7), 31, 0));
    assert_eq!(mempool.receipt_count(), 1);
    assert!(mempool.receipt_contains(&key1));
    assert!(mempool.is_accepted(&txid));
    for height in 101..106 {
        view.tip_height = height;
        assert_eq!(
            mempool.submit(proof2.clone(), &view, peer, &clock),
            Err(MempoolError::ReproofCooldown { next_height: 106 })
        );
        assert_eq!(token_snapshot(&mempool, peer), (Some(7), 31, 0));
    }

    view.tip_height = 106;
    assert_eq!(
        mempool.submit(proof2.clone(), &view, peer, &clock).unwrap(),
        Admission::Queued { txid }
    );
    // One per-peer and one node-global token are charged at replacement.
    assert_eq!(token_snapshot(&mempool, peer), (Some(6), 30, 1));
    assert!(!mempool.is_accepted(&txid));
    assert_eq!(mempool.accepted_count(), 0);
    assert_eq!(mempool.receipt_count(), 0);
    assert!(!mempool.receipt_contains(&key1));
    assert_eq!(mempool.queued_count(), 1);
    assert_eq!(mempool.peer_outstanding(peer), 1);

    // The old proof cannot re-enter while the replacement is outstanding.
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(proof1.clone(), &view, peer, &clock),
        Err(MempoolError::ProofJobPending(txid))
    );
    assert_eq!(token_snapshot(&mempool, peer), before);
    assert_eq!(
        mempool.submit(proof2.clone(), &view, peer, &clock).unwrap(),
        Admission::Duplicate { txid }
    );

    let second_job = mempool.next_job().unwrap();
    assert_eq!(second_job.txid, txid);
    assert_eq!(second_job.proof, proof2.tx.proof);
    assert_eq!(
        mempool.finish_job(&txid, Ok(()), &view).unwrap(),
        Admission::Accepted { txid }
    );
    assert_eq!(mempool.receipt_count(), 1);
    assert!(mempool.receipt_contains(&key2));
    assert!(!mempool.receipt_contains(&key1));
    assert_eq!(token_snapshot(&mempool, peer), (Some(6), 30, 0));

    // A rejected replacement still consumes its proof tokens and leaves no
    // accepted/old proof behind; the failed attempt still starts the cooldown.
    let mut proof3 = proof2.clone();
    proof3.tx.proof[100] ^= 1;
    let key3 = ReceiptKey::for_transaction(txid, &proof3.tx);
    view.tip_height = 112;
    let reject = CountingProofVerifier::new(RejectAll);
    assert_eq!(
        mempool.submit_and_verify(proof3.clone(), &view, peer, &clock, &reject),
        Err(MempoolError::ProofRejected(ProofVerifyError::Rejected))
    );
    assert_eq!(reject.calls(), 1);
    assert_eq!(token_snapshot(&mempool, peer), (Some(5), 29, 0));
    assert_eq!(mempool.accepted_count(), 0);
    assert_eq!(mempool.pending_count(), 0);
    assert_eq!(mempool.receipt_count(), 0);
    assert!(!mempool.receipt_contains(&key2));
    assert!(!mempool.receipt_contains(&key3));
    assert_eq!(mempool.peer_outstanding(peer), 0);

    assert_eq!(
        mempool.submit(proof2.clone(), &view, peer, &clock),
        Err(MempoolError::ReproofCooldown { next_height: 118 })
    );
    assert_eq!(token_snapshot(&mempool, peer), (Some(5), 29, 0));
    view.tip_height = 118;
    assert_eq!(
        mempool
            .submit_and_verify(proof2.clone(), &view, peer, &clock, &unused_accept)
            .unwrap(),
        Admission::Accepted { txid }
    );
    assert_eq!(unused_accept.calls(), 1);
    assert_eq!(token_snapshot(&mempool, peer), (Some(4), 28, 0));
    assert!(mempool.receipt_contains(&key2));
    assert_eq!(mempool.receipt_count(), 1);
}

#[test]
fn resurrection_drops_spent_known_conflicting_confirmed_and_anchor_orphaned_txs() {
    let mut view = TestView::new();
    let mut mempool = Mempool::new(bulk_config());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(10);
    let verifier = CountingProofVerifier::new(AcceptAll);

    let a = item(&view, 600, 10);
    let b = item(&view, 601, 11);
    let mut c = item(&view, 602, 12);
    c.tx.anchor_root = domain_key(0xCAFE, 0x77);
    view.allowed.insert(c.tx.anchor_root);
    let d = item(&view, 603, 13);
    let e = item(&view, 604, 14);
    let f = item(&view, 605, 15);
    let g = item(&view, 606, 16);
    let h = item(&view, 607, 17);
    let all = [&a, &b, &c, &d, &e, &f, &g, &h];
    for entry in all {
        assert!(matches!(
            mempool
                .submit_and_verify((*entry).clone(), &view, peer, &clock, &verifier)
                .unwrap(),
            Admission::Accepted { .. }
        ));
    }
    assert_eq!(verifier.calls(), 8);
    assert_eq!(mempool.accepted_count(), 8);

    let block = domain_key(0x6161, 0xBB);
    let disconnected = mempool.on_block_disconnect(
        block,
        &[
            a.clone(),
            b.clone(),
            c.clone(),
            d.clone(),
            e.clone(),
            f.clone(),
            g.clone(),
            h.clone(),
        ],
    );
    assert_eq!(disconnected.stored.len(), 8);
    assert_eq!(mempool.orphan_count(), 8);
    assert_eq!(mempool.accepted_count(), 0);
    assert_eq!(mempool.pending_count(), 0);
    assert!(mempool.next_job().is_none());

    view.spent.insert(a.tx.nullifiers[0]);
    view.known.insert(b.tx.outputs[0].commitment);
    view.allowed.remove(&c.tx.anchor_root);
    view.confirmed.insert(d.txid());

    // Accepted-pool collisions under the new tip.
    let mut accepted_nf = item(&view, 650, 20);
    accepted_nf.tx.nullifiers[0] = e.tx.nullifiers[0];
    assert!(matches!(
        mempool
            .submit_and_verify(accepted_nf, &view, peer, &clock, &verifier)
            .unwrap(),
        Admission::Accepted { .. }
    ));
    let mut accepted_commitment = item(&view, 651, 21);
    accepted_commitment.tx.outputs[0].commitment = f.tx.outputs[0].commitment;
    assert!(matches!(
        mempool
            .submit_and_verify(accepted_commitment, &view, peer, &clock, &verifier)
            .unwrap(),
        Admission::Accepted { .. }
    ));
    assert_eq!(mempool.accepted_count(), 2);
    assert_eq!(verifier.calls(), 10);

    // A cached-order test with one intentionally missing receipt.
    let g_key = ReceiptKey::for_transaction(g.txid(), &g.tx);
    assert!(mempool.receipts.remove(&g_key).is_some());
    let calls_before = verifier.calls();
    let outcome = mempool.resurrect_block(&block, &view);
    assert_eq!(outcome.resurrected, vec![h.txid()]);
    assert_eq!(verifier.calls(), calls_before);
    assert_eq!(mempool.orphan_count(), 0);
    assert_eq!(mempool.accepted_count(), 3);
    let reasons: BTreeMap<Hash, OrphanDropReason> = outcome
        .dropped
        .iter()
        .map(|drop| (drop.txid, drop.reason))
        .collect();
    assert_eq!(reasons.len(), 7);
    assert_eq!(
        reasons.get(&a.txid()),
        Some(&OrphanDropReason::NullifierSpent)
    );
    assert_eq!(
        reasons.get(&b.txid()),
        Some(&OrphanDropReason::CommitmentKnown)
    );
    assert_eq!(
        reasons.get(&c.txid()),
        Some(&OrphanDropReason::AnchorNotAllowed)
    );
    assert_eq!(
        reasons.get(&d.txid()),
        Some(&OrphanDropReason::AlreadyConfirmed)
    );
    assert_eq!(
        reasons.get(&e.txid()),
        Some(&OrphanDropReason::NullifierConflict)
    );
    assert_eq!(
        reasons.get(&f.txid()),
        Some(&OrphanDropReason::CommitmentConflict)
    );
    assert_eq!(
        reasons.get(&g.txid()),
        Some(&OrphanDropReason::NoCachedReceipt)
    );
}

#[test]
fn template_selects_top_eight_by_fee_rate_then_txid_and_guards_effects_and_bytes() {
    let view = TestView::new();
    let mut mempool = Mempool::new(bulk_config());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(11);
    let verifier = CountingProofVerifier::new(AcceptAll);
    let fees = [100u64, 95, 95, 90, 80, 70, 60, 50, 40, 30];
    let mut items = Vec::new();
    for (index, fee) in fees.into_iter().enumerate() {
        let entry = item(&view, 700 + index as u64, fee);
        assert!(matches!(
            mempool
                .submit_and_verify(entry.clone(), &view, peer, &clock, &verifier)
                .unwrap(),
            Admission::Accepted { .. }
        ));
        items.push(entry);
    }
    assert_eq!(mempool.accepted_count(), 10);
    let mut ordered: Vec<(u64, Hash)> = items
        .iter()
        .map(|entry| (entry.tx.fee, entry.txid()))
        .collect();
    ordered.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
    let expected: Vec<Hash> = ordered.iter().map(|pair| pair.1).collect();

    let template = mempool.template();
    assert_eq!(template.len(), 8);
    let template_ids: Vec<Hash> = template.iter().map(MempoolTx::txid).collect();
    assert_eq!(template_ids, expected[..8]);
    let equal_fee_ids: Vec<Hash> = items[1..3].iter().map(MempoolTx::txid).collect();
    let positions: Vec<usize> = equal_fee_ids
        .iter()
        .map(|txid| template_ids.iter().position(|candidate| candidate == txid).unwrap())
        .collect();
    assert_eq!(
        positions[0] < positions[1],
        equal_fee_ids[0] < equal_fee_ids[1]
    );
    let mut nullifiers = BTreeSet::new();
    let mut commitments = BTreeSet::new();
    for entry in &template {
        for nullifier in &entry.tx.nullifiers {
            assert!(nullifiers.insert(*nullifier));
        }
        for output in &entry.tx.outputs {
            assert!(commitments.insert(output.commitment));
        }
    }

    let encoded_len = items[0].encoded_len();
    assert_eq!(
        mempool
            .select_for_block_with_limits(8, encoded_len * 2)
            .iter()
            .map(MempoolTx::txid)
            .collect::<Vec<_>>(),
        expected[..2]
    );
    assert_eq!(
        mempool
            .select_for_block_with_limits(3, usize::MAX)
            .iter()
            .map(MempoolTx::txid)
            .collect::<Vec<_>>(),
        expected[..3]
    );
    assert!(mempool
        .select_for_block_with_limits(8, encoded_len - 1)
        .is_empty());

    // White-box: insert an accepted entry that collides with the first
    // fee-rate candidate. The template's own effect guard must skip the older
    // colliding candidate and still be conflict-free.
    let mut colliding = item(&view, 799, 1_000_000);
    let original_top = &items[0];
    colliding.tx.nullifiers[0] = original_top.tx.nullifiers[0];
    let colliding_txid = colliding.txid();
    mempool.accepted.insert(
        colliding_txid,
        AcceptedEntry {
            txid: colliding_txid,
            encoded_len: colliding.encoded_len(),
            item: colliding.clone(),
        },
    );
    mempool.accepted_bytes = mempool
        .accepted_bytes
        .saturating_add(colliding.encoded_len());
    let guarded = mempool.template();
    let guarded_ids: Vec<Hash> = guarded.iter().map(MempoolTx::txid).collect();
    assert!(guarded_ids.contains(&colliding_txid));
    assert!(!guarded_ids.contains(&original_top.txid()));
    assert_eq!(guarded.len(), 8);
    let mut guarded_nullifiers = BTreeSet::new();
    let mut guarded_commitments = BTreeSet::new();
    for entry in &guarded {
        for nullifier in &entry.tx.nullifiers {
            assert!(guarded_nullifiers.insert(*nullifier));
        }
        for output in &entry.tx.outputs {
            assert!(guarded_commitments.insert(output.commitment));
        }
    }
}

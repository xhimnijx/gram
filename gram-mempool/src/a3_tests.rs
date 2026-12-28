use std::collections::{BTreeMap, BTreeSet};

use gram_circuit_v1::types::{StatementV1, Val};
use gram_circuit_v1::{ProofV1, MAX_PROOF_V1_BYTES};
use gram_pow::{
    ct_binding_digest_v1, note_commitment_v1, turnstile_exit_ciphertext_v1, CiphertextV1,
    DigestV1, ExitOpeningV1, KOALA_BEAR_MODULUS, MAX_BLOCK_BYTES, MAX_REGULAR_TXS,
};
use gram_storage::BlockTransaction;
use gram_types::Hash;
use sha2::{Digest as _, Sha512};

use super::*;

struct AcceptAll;

impl MempoolProofVerifier for AcceptAll {
    fn verify(&self, _statement: &StatementV1, _proof: &ProofV1) -> Result<(), ProofReject> {
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct TestView {
    g_pool1: DigestV1,
    tip_height: u64,
    root: DigestV1,
    spent: BTreeSet<DigestV1>,
    known: BTreeSet<DigestV1>,
    allowed: BTreeSet<DigestV1>,
    confirmed: BTreeSet<Hash>,
}

impl TestView {
    fn new() -> Self {
        let root = test_digest(0xAA, 1);
        let mut allowed = BTreeSet::new();
        allowed.insert(root);
        Self {
            g_pool1: test_digest(0x42, 0),
            tip_height: 100,
            root,
            spent: BTreeSet::new(),
            known: BTreeSet::new(),
            allowed,
            confirmed: BTreeSet::new(),
        }
    }
}

impl ChainStateView for TestView {
    fn g_pool1(&self) -> DigestV1 {
        self.g_pool1
    }

    fn tip_height(&self) -> u64 {
        self.tip_height
    }

    fn is_nullifier_spent(&self, nullifier: &DigestV1) -> bool {
        self.spent.contains(nullifier)
    }

    fn is_known_commitment(&self, commitment: &DigestV1) -> bool {
        self.known.contains(commitment)
    }

    fn anchor_allowed(&self, anchor: &DigestV1) -> bool {
        self.allowed.contains(anchor)
    }

    fn is_confirmed_txid(&self, txid: &Hash) -> bool {
        self.confirmed.contains(txid)
    }
}

fn test_digest(domain: u8, tag: u64) -> DigestV1 {
    let mut preimage = Vec::with_capacity(24);
    preimage.extend_from_slice(&[domain; 16]);
    preimage.extend_from_slice(&tag.to_le_bytes());
    let hash = Sha512::digest(&preimage);
    let mut out = [0u32; 12];
    for (index, word) in out.iter_mut().enumerate() {
        let raw = u32::from_le_bytes(hash[index * 4..index * 4 + 4].try_into().unwrap());
        *word = raw % KOALA_BEAR_MODULUS;
    }
    out
}

fn normal_ct(tag: u64, which: u8) -> CiphertextV1 {
    let mut ct = [0u8; CT_V1_LEN];
    for (index, byte) in ct.iter_mut().enumerate() {
        *byte = ((tag as usize).wrapping_mul(131)
            + (which as usize).wrapping_mul(17)
            + index.wrapping_mul(7)) as u8;
    }
    ct[0] = 1;
    ct[1] = tag as u8;
    ct
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn zero_vals(out: &mut Vec<u8>, count: usize) {
    out.resize(out.len() + count * 4, 0);
}

fn zero_challenges(out: &mut Vec<u8>, count: usize) {
    zero_vals(out, count * 4);
}

fn zero_roots(out: &mut Vec<u8>, count: usize) {
    out.resize(out.len() + count * 64, 0);
}

/// Build a syntactically canonical ProofV1 wire object without running the
/// prover. `ProofV1::decode` accepts it; tests' counting verifier treats it as
/// opaque, while `RealMempoolVerifierV1` still rejects it.
fn synthetic_proof(
    seed: u32,
    input_pruned: u32,
    commit_pruned: &[u32; 15],
) -> Vec<u8> {
    assert!(input_pruned <= 640);
    assert!(commit_pruned.iter().all(|count| *count <= 640));
    let mut body = Vec::new();
    put_u32(&mut body, 15); // EXPECTED_DEGREE_BITS
    put_u32(&mut body, 0); // ood_pow_witness
    zero_roots(&mut body, 1); // trace cap at CAP_HEIGHT_INPUT=0
    zero_roots(&mut body, 1); // quotient chunks cap
    body.push(1); // random cap present
    zero_roots(&mut body, 1);
    put_u32(&mut body, 130); // trace_local WIDTH
    zero_challenges(&mut body, 130);
    body.push(1); // trace_next present
    put_u32(&mut body, 130);
    zero_challenges(&mut body, 130);
    body.push(0); // preprocessed absent
    put_u32(&mut body, 8); // EXPECTED_QUOTIENT_CHUNKS
    for _ in 0..8 {
        zero_challenges(&mut body, 4);
    }
    body.push(1); // random opened values present
    put_u32(&mut body, 4);
    zero_challenges(&mut body, 4);
    put_u32(&mut body, 3); // hidden rounds
    for (matrices, points) in [(1usize, 1usize), (1, 2), (8, 1)] {
        put_u32(&mut body, matrices as u32);
        for _ in 0..matrices {
            put_u32(&mut body, points as u32);
            for _ in 0..points {
                zero_challenges(&mut body, 4);
            }
        }
    }
    put_u32(&mut body, 0); // batch_pow_witness
    put_u32(&mut body, 15); // commit_phase_commits
    for _ in 0..15 {
        zero_roots(&mut body, 1);
    }
    put_u32(&mut body, 15); // commit_pow_witnesses
    for _ in 0..15 {
        put_u32(&mut body, 0);
    }
    put_u32(&mut body, 3); // input_openings
    for batch in 0..3usize {
        let widths: &[usize] = match batch {
            0 => &[8],
            1 => &[134], // WIDTH + NUM_RANDOM_CODEWORDS = 130 + 4
            2 => &[8, 8, 8, 8, 8, 8, 8, 8],
            _ => unreachable!(),
        };
        put_u32(&mut body, 40); // opened_values queries
        for _ in 0..40 {
            for width in widths {
                zero_vals(&mut body, *width);
            }
        }
        put_u32(&mut body, 40); // salts queries
        for _ in 0..40 {
            for _ in widths {
                zero_vals(&mut body, 4);
            }
        }
        put_u32(&mut body, input_pruned);
        for _ in 0..input_pruned {
            zero_roots(&mut body, 1);
        }
    }
    put_u32(&mut body, 15); // commit_phase_openings
    for round in 0..15 {
        put_u32(&mut body, 40); // sibling queries
        for _ in 0..40 {
            zero_challenges(&mut body, 1);
        }
        put_u32(&mut body, 40); // commit salts queries
        for _ in 0..40 {
            zero_vals(&mut body, 4);
        }
        let pruned = commit_pruned[round];
        put_u32(&mut body, pruned);
        for _ in 0..pruned {
            zero_roots(&mut body, 1);
        }
    }
    put_u32(&mut body, 1); // final_poly
    zero_challenges(&mut body, 1);
    put_u32(&mut body, 0); // query_pow_witness
    // First trace_local challenge coefficient: canonical and distinct per seed.
    body[205..209].copy_from_slice(&(seed % KOALA_BEAR_MODULUS).to_le_bytes());
    let mut out = Vec::with_capacity(13 + body.len());
    out.extend_from_slice(b"GRAMV1P\0");
    out.push(1);
    put_u32(&mut out, body.len() as u32);
    out.extend_from_slice(&body);
    out
}

fn small_proof(seed: u32) -> Vec<u8> {
    synthetic_proof(seed, 0, &[0u32; 15])
}

fn largest_proof(seed: u32) -> Vec<u8> {
    let mut commit_pruned = [0u32; 15];
    for slot in &mut commit_pruned[..8] {
        *slot = 640;
    }
    commit_pruned[8] = 127;
    synthetic_proof(seed, 640, &commit_pruned)
}

fn digest_fields(values: &DigestV1) -> [Val; 12] {
    std::array::from_fn(|index| Val::new(values[index]))
}

fn digest_field(values: &[Val; 12]) -> DigestV1 {
    let mut out = [0u32; 12];
    for (slot, value) in out.iter_mut().zip(values.iter()) {
        *slot = value.as_canonical_u32();
    }
    out
}

struct Fixture {
    view: TestView,
    ct0: CiphertextV1,
    ct1: CiphertextV1,
    ct_digest: DigestV1,
}

impl Fixture {
    fn new() -> Self {
        let view = TestView::new();
        let ct0 = normal_ct(1, 0);
        let ct1 = normal_ct(1, 1);
        let ct_digest = ct_binding_digest_v1(&view.g_pool1, &ct0, &ct1).unwrap();
        Self {
            view,
            ct0,
            ct1,
            ct_digest,
        }
    }

    fn statement(&self, tag: u64, fee: u64) -> StatementV1 {
        StatementV1 {
            g_pool1: digest_fields(&self.view.g_pool1),
            anchor_root: digest_fields(&self.view.root),
            nf: [
                digest_fields(&test_digest(0x11, tag)),
                digest_fields(&test_digest(0x22, tag)),
            ],
            cm_out: [
                digest_fields(&test_digest(0x33, tag)),
                digest_fields(&test_digest(0x44, tag)),
            ],
            fee,
            ct_binding_digest: digest_fields(&self.ct_digest),
        }
    }

    fn item_with_proof(&self, tag: u64, fee: u64, proof: Vec<u8>) -> BlockTransaction {
        BlockTransaction {
            statement: self.statement(tag, fee),
            ct0: self.ct0,
            ct1: self.ct1,
            proof,
            exit_openings: None,
        }
    }

    fn item(&self, tag: u64, fee: u64, proof_seed: u32) -> BlockTransaction {
        self.item_with_proof(tag, fee, small_proof(proof_seed))
    }

    fn large_item(&self, tag: u64, fee: u64, proof_seed: u32) -> BlockTransaction {
        self.item_with_proof(tag, fee, largest_proof(proof_seed))
    }

    fn exit_item(&self, tag: u64, fee: u64, proof_seed: u32) -> BlockTransaction {
        let openings = [
            ExitOpeningV1 {
                value: 5,
                pk: test_digest(0x71, 0),
                rho: [1, 2, 3, 4],
                rcm: [5, 6, 7, 8],
            },
            ExitOpeningV1 {
                value: 7,
                pk: test_digest(0x72, 0),
                rho: [9, 10, 11, 12],
                rcm: [13, 14, 15, 16],
            },
        ];
        let cm0 = note_commitment_v1(
            &self.view.g_pool1,
            openings[0].value,
            &openings[0].pk,
            &openings[0].rho,
            &openings[0].rcm,
        )
        .unwrap();
        let cm1 = note_commitment_v1(
            &self.view.g_pool1,
            openings[1].value,
            &openings[1].pk,
            &openings[1].rho,
            &openings[1].rcm,
        )
        .unwrap();
        let ct0 = turnstile_exit_ciphertext_v1(&self.view.g_pool1, &openings).unwrap();
        let ct1 = [0u8; CT_V1_LEN];
        let ct_digest = ct_binding_digest_v1(&self.view.g_pool1, &ct0, &ct1).unwrap();
        let mut statement = self.statement(tag, fee);
        statement.cm_out = [digest_fields(&cm0), digest_fields(&cm1)];
        statement.ct_binding_digest = digest_fields(&ct_digest);
        BlockTransaction {
            statement,
            ct0,
            ct1,
            proof: small_proof(proof_seed),
            exit_openings: Some(openings),
        }
    }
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

fn synth_hash(domain: u8, index: u64) -> Hash {
    let mut preimage = Vec::with_capacity(16);
    preimage.extend_from_slice(&[domain; 8]);
    preimage.extend_from_slice(&index.to_le_bytes());
    let mut out = [0u8; 64];
    out.copy_from_slice(&Sha512::digest(&preimage));
    out
}

#[test]
fn defaults_match_v1_caps_and_template_overhead() {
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
    assert_eq!(MAX_REGULAR_TXS, 16);
    assert_eq!(MAX_TXS_PER_BLOCK, 16);
    assert_eq!(MAX_PROOF_BYTES, 524_288);
    assert_eq!(MAX_PROOF_V1_BYTES, 524_288);
    assert_eq!(MAX_BLOCK_BYTES, 8_388_608);
    assert_eq!(TEMPLATE_FIXED_OVERHEAD, 316 + 11_290 + 1);
    assert_eq!(TEMPLATE_FIXED_OVERHEAD + 16 * (4 + TX_RECORD_FIXED_BYTES), 11_607 + 16 * 4_058);
}

#[test]
fn synthetic_proof_fixture_is_canonical_and_large_proof_respects_cap() {
    let small = small_proof(7);
    assert!(ProofV1::decode(&small).is_ok());
    let large = largest_proof(9);
    assert!(large.len() > 500_000, "large proof length {}", large.len());
    assert!(large.len() <= MAX_PROOF_V1_BYTES, "large proof length {}", large.len());
    assert!(ProofV1::decode(&large).is_ok());
    assert_eq!(small.len(), 65_569);
    assert_eq!(large.len(), 524_257);
}

#[test]
fn real_verifier_direct_api_rejects_synthetic_non_proof() {
    let fixture = Fixture::new();
    let item = fixture.exit_item(1, 10, 99);
    let proof = ProofV1::decode(&small_proof(1234)).unwrap();
    assert_eq!(
        RealMempoolVerifierV1.verify(&item.statement, &proof),
        Err(ProofReject::Rejected)
    );
    assert_eq!(
        MempoolProofVerifier::verify(&RealMempoolVerifierV1, &item.statement, &proof),
        Err(ProofReject::Rejected)
    );
}

#[test]
fn statement_weight_and_binding_validation_are_checked_before_tokens() {
    let fixture = Fixture::new();
    let mut view = fixture.view.clone();
    let mut mempool = Mempool::new(bulk_config());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(1);
    let verifier = CountingProofVerifier::new(AcceptAll);

    let normal = fixture.item(1, 10, 1);
    assert!(matches!(
        mempool
            .submit_and_verify(normal.clone(), &view, peer, &clock, &verifier)
            .unwrap(),
        Admission::Accepted { .. }
    ));
    let exit = fixture.exit_item(2, 11, 2);
    assert!(matches!(
        mempool
            .submit_and_verify(exit.clone(), &view, peer, &clock, &verifier)
            .unwrap(),
        Admission::Accepted { .. }
    ));
    assert_eq!(verifier.calls(), 2);
    let accepted_txid = normal.txid().unwrap();

    let cases: Vec<(&str, BlockTransaction, MempoolError)> = {
        let wrong_pool = {
            let mut item = fixture.item(3, 12, 3);
            item.statement.g_pool1 = digest_fields(&test_digest(0x99, 3));
            item
        };
        let equal_nf = {
            let mut item = fixture.item(4, 12, 4);
            item.statement.nf[1] = item.statement.nf[0];
            item
        };
        let equal_cm = {
            let mut item = fixture.item(5, 12, 5);
            item.statement.cm_out[1] = item.statement.cm_out[0];
            item
        };
        let zero_fee = {
            let mut item = fixture.item(6, 12, 6);
            item.statement.fee = 0;
            item
        };
        let huge_fee = {
            let mut item = fixture.item(7, 12, 7);
            item.statement.fee = (u32::MAX as u64) + 1;
            item
        };
        let wrong_ct_digest = {
            let mut item = fixture.item(8, 12, 8);
            item.statement.ct_binding_digest = digest_fields(&test_digest(0x98, 8));
            item
        };
        let invalid_kind = {
            let mut item = fixture.item(9, 12, 9);
            item.ct0[0] = 2;
            item
        };
        let normal_spurious_openings = {
            let mut item = fixture.item(10, 12, 10);
            item.exit_openings = exit.exit_openings.clone();
            item
        };
        let exit_missing_openings = {
            let mut item = exit.clone();
            item.statement.nf = [
                digest_fields(&test_digest(0x11, 90)),
                digest_fields(&test_digest(0x22, 90)),
            ];
            item.exit_openings = None;
            item
        };
        let exit_bad_openings = {
            let mut item = exit.clone();
            item.statement.nf = [
                digest_fields(&test_digest(0x11, 91)),
                digest_fields(&test_digest(0x22, 91)),
            ];
            item.exit_openings.as_mut().unwrap()[0].value += 1;
            item
        };
        let bad_proof = {
            let mut item = fixture.item(11, 12, 11);
            item.proof = vec![0u8; 32];
            item
        };
        let oversized_proof = {
            let mut item = fixture.item(12, 12, 12);
            item.proof = vec![0u8; MAX_PROOF_V1_BYTES + 1];
            item
        };
        vec![
            ("wrong_pool", wrong_pool, MempoolError::WrongPool),
            (
                "equal_nf",
                equal_nf,
                MempoolError::Statement(StatementError::NullifiersEqual),
            ),
            (
                "equal_cm",
                equal_cm,
                MempoolError::Statement(StatementError::CommitmentsEqual),
            ),
            ("zero_fee", zero_fee, MempoolError::FeeOutOfRange(0)),
            (
                "huge_fee",
                huge_fee,
                MempoolError::FeeOutOfRange((u32::MAX as u64) + 1),
            ),
            (
                "wrong_ct_digest",
                wrong_ct_digest,
                MempoolError::CtDigestMismatch,
            ),
            ("invalid_kind", invalid_kind, MempoolError::InvalidTxKind),
            (
                "normal_spurious_openings",
                normal_spurious_openings,
                MempoolError::InvalidTxKind,
            ),
            (
                "exit_missing_openings",
                exit_missing_openings,
                MempoolError::InvalidTxKind,
            ),
            (
                "exit_bad_openings",
                exit_bad_openings,
                MempoolError::Pow(gram_pow::PowError::InvalidExitCiphertext(
                    "openings digest mismatch",
                )),
            ),
            (
                "bad_proof",
                bad_proof,
                MempoolError::ProofCodec(ProofError::BadMagic),
            ),
            (
                "oversized_proof",
                oversized_proof,
                MempoolError::ProofTooLarge {
                    actual: MAX_PROOF_V1_BYTES + 1,
                    maximum: MAX_PROOF_V1_BYTES,
                },
            ),
        ]
    };
    for (name, item, expected) in cases {
        let before = token_snapshot(&mempool, peer);
        let result = mempool.submit(item, &view, peer, &clock);
        assert_eq!(result, Err(expected), "case {name}");
        assert_eq!(token_snapshot(&mempool, peer), before, "case {name}");
    }

    let spent = fixture.item(20, 12, 20);
    view.spent.insert(digest_field(&spent.statement.nf[0]));
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(spent.clone(), &view, peer, &clock),
        Err(MempoolError::NullifierSpent(digest_field(
            &spent.statement.nf[0]
        )))
    );
    assert_eq!(token_snapshot(&mempool, peer), before);
    view.spent.clear();

    let known = fixture.item(21, 12, 21);
    view.known.insert(digest_field(&known.statement.cm_out[0]));
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(known.clone(), &view, peer, &clock),
        Err(MempoolError::CommitmentKnown(digest_field(
            &known.statement.cm_out[0]
        )))
    );
    assert_eq!(token_snapshot(&mempool, peer), before);
    view.known.clear();

    let anchored = fixture.item(22, 12, 22);
    let anchor = digest_field(&anchored.statement.anchor_root);
    view.allowed.remove(&anchor);
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(anchored.clone(), &view, peer, &clock),
        Err(MempoolError::BadAnchor)
    );
    assert_eq!(token_snapshot(&mempool, peer), before);
    view.allowed.insert(anchor);

    let confirmed = fixture.item(23, 12, 23);
    view.confirmed.insert(confirmed.txid().unwrap());
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(confirmed.clone(), &view, peer, &clock),
        Err(MempoolError::AlreadyConfirmed(confirmed.txid().unwrap()))
    );
    assert_eq!(token_snapshot(&mempool, peer), before);
    view.confirmed.clear();

    let mut nf_conflict = fixture.item(24, 12, 24);
    nf_conflict.statement.nf[0] = normal.statement.nf[0];
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(nf_conflict.clone(), &view, peer, &clock),
        Err(MempoolError::NullifierConflict(digest_field(
            &normal.statement.nf[0]
        )))
    );
    assert_eq!(token_snapshot(&mempool, peer), before);

    let mut cm_conflict = fixture.item(25, 12, 25);
    cm_conflict.statement.cm_out[0] = normal.statement.cm_out[0];
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(cm_conflict.clone(), &view, peer, &clock),
        Err(MempoolError::CommitmentConflict(digest_field(
            &normal.statement.cm_out[0]
        )))
    );
    assert_eq!(token_snapshot(&mempool, peer), before);

    assert!(mempool.is_accepted(&accepted_txid));
    assert_eq!(mempool.accepted_count(), 2);
    assert_eq!(mempool.pending_count(), 0);
}

#[test]
fn pending_mempool_effects_conflict_but_same_txid_reproof_is_allowed() {
    let fixture = Fixture::new();
    let view = fixture.view.clone();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(2);
    let first = fixture.item(30, 10, 30);
    let txid = first.txid().unwrap();
    assert_eq!(
        mempool.submit(first.clone(), &view, peer, &clock).unwrap(),
        Admission::Queued { txid }
    );
    let before = token_snapshot(&mempool, peer);
    let mut second = fixture.item(31, 10, 31);
    second.statement.nf[0] = first.statement.nf[0];
    assert!(matches!(
        mempool.submit(second, &view, peer, &clock),
        Err(MempoolError::NullifierConflict(_))
    ));
    assert_eq!(token_snapshot(&mempool, peer), before);
    let mut third = fixture.item(32, 10, 32);
    third.statement.cm_out[1] = first.statement.cm_out[1];
    assert!(matches!(
        mempool.submit(third, &view, peer, &clock),
        Err(MempoolError::CommitmentConflict(_))
    ));
    assert_eq!(token_snapshot(&mempool, peer), before);

    // Same-txid re-proof is not a self-conflict, but it must wait for the one
    // outstanding job for that txid.
    let mut reproof = first.clone();
    reproof.proof = small_proof(300);
    assert_eq!(
        mempool.submit(reproof, &view, peer, &clock),
        Err(MempoolError::ProofJobPending(txid))
    );
    assert_eq!(token_snapshot(&mempool, peer), before);
}

#[test]
fn receipt_cache_is_exact_tuple_exact_bytes_and_resurrection_skips_verifier() {
    let fixture = Fixture::new();
    let mut view = fixture.view.clone();
    let mut mempool = Mempool::new(bulk_config());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(3);
    let verifier = CountingProofVerifier::new(AcceptAll);

    let mut original = fixture.item(40, 10, 40);
    let txid = original.txid().unwrap();
    let statement_bytes = original.statement.to_bytes().unwrap();
    let mut statement_hash = [0u8; 64];
    statement_hash.copy_from_slice(&Sha512::digest(statement_bytes));
    let mut proof_hash = [0u8; 64];
    proof_hash.copy_from_slice(&Sha512::digest(&original.proof));
    let key = ReceiptKey::new(txid, &statement_bytes, &original.proof);
    assert_eq!(key, ReceiptKey::from_hashes(txid, statement_hash, proof_hash));
    assert_ne!(key, ReceiptKey::from_hashes(txid, [9u8; 64], proof_hash));
    assert_ne!(key, ReceiptKey::from_hashes(txid, statement_hash, [9u8; 64]));
    assert_ne!(key, ReceiptKey::from_hashes([9u8; 64], statement_hash, proof_hash));

    assert_eq!(
        mempool
            .submit_and_verify(original.clone(), &view, peer, &clock, &verifier)
            .unwrap(),
        Admission::Accepted { txid }
    );
    assert_eq!(verifier.calls(), 1);
    assert!(mempool.receipt_contains(&key));

    let first_block = synth_hash(0x11, 1);
    let disconnected = mempool.on_block_disconnect(first_block, &[original.clone()]);
    assert_eq!(disconnected.stored, vec![txid]);
    assert_eq!(mempool.orphan_count(), 1);
    assert_eq!(mempool.pending_count(), 0);
    assert_eq!(mempool.queued_count(), 0);
    assert!(mempool.next_job().is_none());
    assert!(mempool.receipt_contains(&key));

    // Exact cached bytes re-enter through ordinary submission without a
    // verifier call or proof token; the stale orphan copy is consumed.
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

    // Block disconnect/resurrection also avoids the verifier.
    let second_block = synth_hash(0x22, 2);
    mempool.on_block_disconnect(second_block, &[original.clone()]);
    let resurrected = mempool.resurrect_block(&second_block, &view);
    assert_eq!(resurrected.resurrected, vec![txid]);
    assert!(resurrected.dropped.is_empty());
    assert_eq!(verifier.calls(), 1);
    assert!(mempool.is_accepted(&txid));

    // A different canonical ProofV1 object is a different key and is a real
    // re-proof after the six-block cooldown.
    view.tip_height += 6;
    original.proof = small_proof(41);
    let changed_key = ReceiptKey::new(txid, &statement_bytes, &original.proof);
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
fn reproof_swaps_atomically_only_after_success_and_failure_preserves_old() {
    let fixture = Fixture::new();
    let mut view = fixture.view.clone();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(9);
    let accept = CountingProofVerifier::new(AcceptAll);

    let old_item = fixture.item(50, 10, 50);
    let txid = old_item.txid().unwrap();
    let old_key = ReceiptKey::new(
        txid,
        &old_item.statement.to_bytes().unwrap(),
        &old_item.proof,
    );
    assert_eq!(
        mempool
            .submit_and_verify(old_item.clone(), &view, peer, &clock, &accept)
            .unwrap(),
        Admission::Accepted { txid }
    );
    assert_eq!(accept.calls(), 1);
    assert_eq!(token_snapshot(&mempool, peer), (Some(7), 31, 0));
    assert!(mempool.receipt_contains(&old_key));
    assert_eq!(
        mempool
            .seen
            .get(&txid)
            .and_then(|record| record.last_job_height),
        Some(100)
    );

    let mut proof2 = old_item.clone();
    proof2.proof = small_proof(51);
    let key2 = ReceiptKey::new(txid, &old_item.statement.to_bytes().unwrap(), &proof2.proof);
    assert_eq!(
        mempool.submit(proof2.clone(), &view, peer, &clock),
        Err(MempoolError::ReproofCooldown { next_height: 106 })
    );
    assert_eq!(token_snapshot(&mempool, peer), (Some(7), 31, 0));
    assert!(mempool.is_accepted(&txid));
    assert!(mempool.receipt_contains(&old_key));

    view.tip_height = 106;
    assert_eq!(
        mempool.submit(proof2.clone(), &view, peer, &clock).unwrap(),
        Admission::Queued { txid }
    );
    assert_eq!(token_snapshot(&mempool, peer), (Some(6), 30, 1));
    assert!(mempool.is_accepted(&txid));
    assert_eq!(
        mempool.get_accepted(&txid).unwrap().proof,
        old_item.proof,
        "old accepted proof remains while replacement is pending"
    );
    assert_eq!(mempool.receipt_count(), 1);
    assert!(mempool.receipt_contains(&old_key));
    assert!(!mempool.receipt_contains(&key2));
    assert_eq!(mempool.queued_count(), 1);
    assert_eq!(mempool.peer_outstanding(peer), 1);
    assert_eq!(
        mempool
            .seen
            .get(&txid)
            .and_then(|record| record.last_job_height),
        Some(100),
        "queuing a replacement is not a successful accepted proof"
    );

    // Old proof cannot be cache-hit while a replacement job owns the txid.
    assert_eq!(
        mempool.submit(old_item.clone(), &view, peer, &clock),
        Err(MempoolError::ProofJobPending(txid))
    );
    assert_eq!(
        mempool.submit(proof2.clone(), &view, peer, &clock).unwrap(),
        Admission::Duplicate { txid }
    );
    let job = mempool.next_job().unwrap();
    assert_eq!(job.txid, txid);
    assert_eq!(
        mempool.finish_job(&txid, Err(ProofReject::Rejected), &view),
        Err(MempoolError::ProofRejected(ProofReject::Rejected))
    );
    assert_eq!(token_snapshot(&mempool, peer), (Some(6), 30, 0));
    assert!(mempool.is_accepted(&txid));
    assert_eq!(mempool.get_accepted(&txid).unwrap().proof, old_item.proof);
    assert_eq!(mempool.receipt_count(), 1);
    assert!(mempool.receipt_contains(&old_key));
    assert!(!mempool.receipt_contains(&key2));
    assert_eq!(
        mempool
            .seen
            .get(&txid)
            .and_then(|record| record.last_job_height),
        Some(100),
        "a failed replacement must not reset or advance the accepted cooldown"
    );

    // The failed attempt did not advance seen: the valid replacement is
    // admitted immediately at the already-unlocked height 106.
    assert_eq!(
        mempool
            .submit_and_verify(proof2.clone(), &view, peer, &clock, &accept)
            .unwrap(),
        Admission::Accepted { txid }
    );
    assert_eq!(accept.calls(), 2);
    assert_eq!(token_snapshot(&mempool, peer), (Some(5), 29, 0));
    assert_eq!(mempool.get_accepted(&txid).unwrap().proof, proof2.proof);
    assert_eq!(mempool.receipt_count(), 1);
    assert!(mempool.receipt_contains(&key2));
    assert!(!mempool.receipt_contains(&old_key));
    assert_eq!(
        mempool
            .seen
            .get(&txid)
            .and_then(|record| record.last_job_height),
        Some(106)
    );

    // A successful replacement at 106 resets the cooldown anchor to 106.
    let mut proof3 = old_item.clone();
    proof3.proof = small_proof(52);
    let key3 = ReceiptKey::new(txid, &old_item.statement.to_bytes().unwrap(), &proof3.proof);
    assert_eq!(
        mempool.submit(proof3.clone(), &view, peer, &clock),
        Err(MempoolError::ReproofCooldown { next_height: 112 })
    );
    view.tip_height = 112;

    // A failed attempt at 112 leaves the accepted proof/receipt intact and
    // consumes tokens, but does not record seen or block the valid proof.
    assert_eq!(
        mempool.submit(proof3.clone(), &view, peer, &clock).unwrap(),
        Admission::Queued { txid }
    );
    assert_eq!(token_snapshot(&mempool, peer), (Some(4), 28, 1));
    assert_eq!(mempool.get_accepted(&txid).unwrap().proof, proof2.proof);
    assert!(mempool.receipt_contains(&key2));
    let _third_job = mempool.next_job().unwrap();
    assert_eq!(
        mempool.finish_job(&txid, Err(ProofReject::Rejected), &view),
        Err(MempoolError::ProofRejected(ProofReject::Rejected))
    );
    assert_eq!(token_snapshot(&mempool, peer), (Some(4), 28, 0));
    assert!(mempool.is_accepted(&txid));
    assert_eq!(mempool.get_accepted(&txid).unwrap().proof, proof2.proof);
    assert_eq!(mempool.receipt_count(), 1);
    assert!(mempool.receipt_contains(&key2));
    assert!(!mempool.receipt_contains(&key3));
    assert_eq!(
        mempool
            .seen
            .get(&txid)
            .and_then(|record| record.last_job_height),
        Some(106),
        "the failed third replacement must not move the successful anchor"
    );
    assert_eq!(
        mempool
            .submit_and_verify(proof3.clone(), &view, peer, &clock, &accept)
            .unwrap(),
        Admission::Accepted { txid }
    );
    assert_eq!(accept.calls(), 3);
    assert_eq!(token_snapshot(&mempool, peer), (Some(3), 27, 0));
    assert_eq!(mempool.get_accepted(&txid).unwrap().proof, proof3.proof);
    assert_eq!(mempool.receipt_count(), 1);
    assert!(mempool.receipt_contains(&key3));
    assert!(!mempool.receipt_contains(&key2));
    assert_eq!(
        mempool.submit(proof2.clone(), &view, peer, &clock),
        Err(MempoolError::ReproofCooldown { next_height: 118 })
    );
}

#[test]
fn repeated_shallow_reorgs_resurrect_cached_batch_with_zero_extra_verifier_calls() {
    let fixture = Fixture::new();
    let mut view = fixture.view.clone();
    let mut mempool = Mempool::new(bulk_config());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(4);
    let verifier = CountingProofVerifier::new(AcceptAll);

    let txs = vec![
        fixture.item(60, 30, 60),
        fixture.item(61, 20, 61),
        fixture.item(62, 10, 62),
    ];
    let txids: Vec<Hash> = txs.iter().map(|item| item.txid().unwrap()).collect();
    for item in &txs {
        assert!(matches!(
            mempool
                .submit_and_verify(item.clone(), &view, peer, &clock, &verifier)
                .unwrap(),
            Admission::Accepted { .. }
        ));
    }
    assert_eq!(verifier.calls(), 3);

    let mut completed_reorgs = 0usize;
    let mut anchor = view.root;
    for index in 0..25u64 {
        let alternate_root = test_digest(0xEE, 0x100 + index);
        let old_block = synth_hash(0xE2, index);
        let disconnected = mempool.on_block_disconnect(old_block, &txs);
        assert_eq!(disconnected.stored, txids);
        assert_eq!(mempool.orphan_count(), 3);
        assert_eq!(mempool.pending_count(), 0);
        assert!(mempool.next_job().is_none());

        view.tip_height += 1;
        view.root = alternate_root;
        view.allowed.insert(anchor);
        view.allowed.insert(alternate_root);
        let calls_before = verifier.calls();
        let resurrected = mempool.resurrect_block(&old_block, &view);
        assert!(
            resurrected.dropped.is_empty(),
            "unexpected drops {:?}",
            resurrected.dropped
        );
        assert_eq!(resurrected.resurrected, txids);
        assert_eq!(verifier.calls(), calls_before);
        assert_eq!(verifier.calls(), 3);
        assert!(txids.iter().all(|txid| mempool.is_accepted(txid)));
        assert_eq!(mempool.orphan_count(), 0);
        anchor = alternate_root;
        completed_reorgs += 1;
    }
    assert_eq!(completed_reorgs, 25);
    assert!(completed_reorgs >= 20);
    assert_eq!(verifier.calls(), 3);
    assert_eq!(verifier.successes(), 3);
    assert_eq!(mempool.accepted_count(), 3);
}

#[test]
fn orphan_resurrection_caps_32_per_block_and_orders_exact_fee_rate_then_txid() {
    let fixture = Fixture::new();
    let view = fixture.view.clone();
    let mut mempool = Mempool::new(bulk_config());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(5);
    let verifier = CountingProofVerifier::new(AcceptAll);

    let items: Vec<BlockTransaction> = (0..40u64)
        .map(|index| fixture.item(100 + index, 1_000 + index * 7, 100 + index as u32))
        .collect();
    for item in &items {
        assert!(matches!(
            mempool
                .submit_and_verify(item.clone(), &view, peer, &clock, &verifier)
                .unwrap(),
            Admission::Accepted { .. }
        ));
    }
    assert_eq!(verifier.calls(), 40);
    assert_eq!(mempool.accepted_count(), 40);

    let block = synth_hash(0x51, 51);
    let disconnected = mempool.on_block_disconnect(block, &items);
    assert_eq!(disconnected.stored.len(), 40);
    assert_eq!(mempool.orphan_count(), 40);
    assert_eq!(mempool.accepted_count(), 0);
    assert_eq!(mempool.pending_count(), 0);
    assert!(mempool.next_job().is_none());

    let mut ordered: Vec<(u64, usize, Hash)> = items
        .iter()
        .map(|item| (item.statement.fee, tx_encoded_len(item), item.txid().unwrap()))
        .collect();
    ordered.sort_by(|left, right| {
        fee_rate_cmp(left.0, left.1, right.0, right.1, &left.2, &right.2)
    });
    let expected: Vec<Hash> = ordered.iter().take(32).map(|entry| entry.2).collect();
    let expected_over: BTreeSet<Hash> = ordered.iter().skip(32).map(|entry| entry.2).collect();

    let calls_before = verifier.calls();
    let resurrected = mempool.resurrect_block(&block, &view);
    assert_eq!(resurrected.resurrected, expected);
    assert_eq!(verifier.calls(), calls_before);
    assert_eq!(mempool.accepted_count(), 32);
    assert_eq!(mempool.orphan_count(), 0);
    assert_eq!(resurrected.dropped.len(), 8);
    let over: BTreeSet<Hash> = resurrected
        .dropped
        .iter()
        .filter(|drop| drop.reason == OrphanDropReason::OverBudget)
        .map(|drop| drop.txid)
        .collect();
    assert_eq!(over, expected_over);
}

#[test]
fn orphan_pool_retains_best_512_by_fee_rate_and_highest_txid_tie_break() {
    let fixture = Fixture::new();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let items: Vec<BlockTransaction> = (0..520u64)
        .map(|index| {
            let fee = 1 + ((index * 37) % 41) * 10;
            fixture.item(2_000 + index, fee, 2_000 + index as u32)
        })
        .collect();
    let block = synth_hash(0xF0, 0);
    let disconnected = mempool.on_block_disconnect(block, &items);
    assert_eq!(mempool.orphan_count(), 512);
    assert_eq!(mempool.pending_count(), 0);
    assert_eq!(mempool.queued_count(), 0);
    assert!(mempool.next_job().is_none());

    let mut ordered: Vec<(u64, usize, Hash)> = items
        .iter()
        .map(|item| (item.statement.fee, tx_encoded_len(item), item.txid().unwrap()))
        .collect();
    ordered.sort_by(|left, right| {
        fee_rate_cmp(left.0, left.1, right.0, right.1, &left.2, &right.2)
    });
    let expected: BTreeSet<Hash> = ordered.iter().take(512).map(|entry| entry.2).collect();
    let actual: BTreeSet<Hash> = mempool.orphan_pool.keys().copied().collect();
    assert_eq!(actual, expected);
    assert!(disconnected.stored.len() >= 512);

    // Equal-fee tie: the highest txid is evicted. Insert in an order that
    // exercises an eviction, not only a rejected candidate at the end.
    let mut small_config = MempoolConfig::default();
    small_config.max_orphans = 3;
    let mut small = Mempool::new(small_config);
    let mut equal_fee: Vec<BlockTransaction> = (0..4u64)
        .map(|index| fixture.item(3_000 + index, 10, 3_000 + index as u32))
        .collect();
    equal_fee.sort_by_key(|item| item.txid().unwrap());
    let txids: Vec<Hash> = equal_fee.iter().map(|item| item.txid().unwrap()).collect();
    let insertion = [2usize, 0, 3, 1];
    let mut last_outcome = None;
    for index in insertion {
        last_outcome = Some(small.on_block_disconnect(
            synth_hash(0xD0, index as u64),
            &[equal_fee[index].clone()],
        ));
    }
    let retained: BTreeSet<Hash> = small.orphan_pool.keys().copied().collect();
    assert_eq!(retained, BTreeSet::from([txids[0], txids[1], txids[2]]));
    assert!(last_outcome
        .as_ref()
        .unwrap()
        .evicted
        .contains(&txids[3]));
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
    let fixture = Fixture::new();
    let view = fixture.view.clone();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let mut clock = ManualClock::new(0);
    let peer = RateKey::new(7);
    let items: Vec<BlockTransaction> = (0..10u64)
        .map(|index| fixture.item(300 + index, 10, 300 + index as u32))
        .collect();
    let mut txids = Vec::new();
    for item in &items[..8] {
        let txid = item.txid().unwrap();
        assert_eq!(
            mempool.submit(item.clone(), &view, peer, &clock).unwrap(),
            Admission::Queued { txid }
        );
        txids.push(txid);
    }
    assert_eq!(mempool.queued_count(), 8);
    assert_eq!(mempool.peer_outstanding(peer), 8);
    assert_eq!(peer_tokens(&mempool, peer), Some(0));
    assert_eq!(global_tokens(&mempool), 24);
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(items[8].clone(), &view, peer, &clock),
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
        mempool.submit(items[8].clone(), &view, peer, &clock),
        Err(MempoolError::PeerRateLimited)
    );
    assert_eq!(token_snapshot(&mempool, peer), before);
    clock.advance_secs(9);
    assert_eq!(
        mempool.submit(items[8].clone(), &view, peer, &clock),
        Err(MempoolError::PeerRateLimited)
    );
    clock.advance_secs(1);
    assert_eq!(
        mempool.submit(items[8].clone(), &view, peer, &clock).unwrap(),
        Admission::Queued {
            txid: items[8].txid().unwrap()
        }
    );
    assert_eq!(peer_tokens(&mempool, peer), Some(0));
    assert_eq!(global_tokens(&mempool), 31);
    assert_eq!(mempool.peer_outstanding(peer), 8);
}

#[test]
fn global_budget_limits_32_proof_starts_per_ten_seconds_across_peers() {
    let fixture = Fixture::new();
    let view = fixture.view.clone();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let mut clock = ManualClock::new(0);
    let items: Vec<BlockTransaction> = (0..40u64)
        .map(|index| fixture.item(400 + index, 10, 400 + index as u32))
        .collect();
    for peer_index in 0..4u64 {
        let peer = RateKey::new(100 + peer_index);
        for offset in 0..8usize {
            let item = &items[peer_index as usize * 8 + offset];
            assert!(matches!(
                mempool.submit(item.clone(), &view, peer, &clock).unwrap(),
                Admission::Queued { .. }
            ));
        }
    }
    assert_eq!(mempool.queued_count(), 32);
    assert_eq!(global_tokens(&mempool), 0);
    let peer5 = RateKey::new(200);
    let before = token_snapshot(&mempool, peer5);
    assert_eq!(
        mempool.submit(items[32].clone(), &view, peer5, &clock),
        Err(MempoolError::GlobalRateLimited)
    );
    assert_eq!(token_snapshot(&mempool, peer5), before);
    assert_eq!(peer_tokens(&mempool, peer5), None);
    assert_eq!(mempool.tracked_peers(), 4);
    for item in &items[33..40] {
        assert_eq!(
            mempool.submit(item.clone(), &view, peer5, &clock),
            Err(MempoolError::GlobalRateLimited)
        );
    }
    assert_eq!(mempool.queued_count(), 32);
    assert_eq!(mempool.peer_outstanding(peer5), 0);
    clock.advance_secs(9);
    assert_eq!(
        mempool.submit(items[32].clone(), &view, peer5, &clock),
        Err(MempoolError::GlobalRateLimited)
    );
    clock.advance_secs(1);
    assert_eq!(
        mempool.submit(items[32].clone(), &view, peer5, &clock).unwrap(),
        Admission::Queued {
            txid: items[32].txid().unwrap()
        }
    );
    assert_eq!(global_tokens(&mempool), 31);
    assert_eq!(peer_tokens(&mempool, peer5), Some(7));
    assert_eq!(mempool.queued_count(), 33);
}

#[test]
fn resurrection_drops_canonical_spent_known_anchor_confirmed_and_accepted_conflicts() {
    let fixture = Fixture::new();
    let mut view = fixture.view.clone();
    let mut mempool = Mempool::new(bulk_config());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(10);
    let verifier = CountingProofVerifier::new(AcceptAll);

    let a = fixture.item(600, 10, 600);
    let b = fixture.item(601, 11, 601);
    let mut c = fixture.item(602, 12, 602);
    let special_anchor = test_digest(0xCA, 602);
    c.statement.anchor_root = digest_fields(&special_anchor);
    view.allowed.insert(special_anchor);
    let d = fixture.item(603, 13, 603);
    let e = fixture.item(604, 14, 604);
    let f = fixture.item(605, 15, 605);
    let g = fixture.item(606, 16, 606);
    let h = fixture.item(607, 17, 607);
    let all = [&a, &b, &c, &d, &e, &f, &g, &h];
    for item in all {
        assert!(matches!(
            mempool
                .submit_and_verify((*item).clone(), &view, peer, &clock, &verifier)
                .unwrap(),
            Admission::Accepted { .. }
        ));
    }
    assert_eq!(verifier.calls(), 8);
    assert_eq!(mempool.accepted_count(), 8);

    let block = synth_hash(0x61, 61);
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
    assert!(mempool.next_job().is_none());

    view.spent.insert(digest_field(&a.statement.nf[0]));
    view.known.insert(digest_field(&b.statement.cm_out[0]));
    view.allowed
        .remove(&digest_field(&c.statement.anchor_root));
    view.confirmed.insert(d.txid().unwrap());

    let mut accepted_nf = fixture.item(650, 20, 650);
    accepted_nf.statement.nf[0] = e.statement.nf[0];
    assert!(matches!(
        mempool
            .submit_and_verify(accepted_nf, &view, peer, &clock, &verifier)
            .unwrap(),
        Admission::Accepted { .. }
    ));
    let mut accepted_cm = fixture.item(651, 21, 651);
    accepted_cm.statement.cm_out[0] = f.statement.cm_out[0];
    assert!(matches!(
        mempool
            .submit_and_verify(accepted_cm, &view, peer, &clock, &verifier)
            .unwrap(),
        Admission::Accepted { .. }
    ));
    assert_eq!(verifier.calls(), 10);
    let g_txid = g.txid().unwrap();
    let g_key = ReceiptKey::new(
        g_txid,
        &g.statement.to_bytes().unwrap(),
        &g.proof,
    );
    assert!(mempool.receipts.remove(&g_key).is_some());

    let calls_before = verifier.calls();
    let outcome = mempool.resurrect_block(&block, &view);
    assert_eq!(outcome.resurrected, vec![h.txid().unwrap()]);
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
        reasons.get(&a.txid().unwrap()),
        Some(&OrphanDropReason::NullifierSpent)
    );
    assert_eq!(
        reasons.get(&b.txid().unwrap()),
        Some(&OrphanDropReason::CommitmentKnown)
    );
    assert_eq!(
        reasons.get(&c.txid().unwrap()),
        Some(&OrphanDropReason::AnchorNotAllowed)
    );
    assert_eq!(
        reasons.get(&d.txid().unwrap()),
        Some(&OrphanDropReason::AlreadyConfirmed)
    );
    assert_eq!(
        reasons.get(&e.txid().unwrap()),
        Some(&OrphanDropReason::NullifierConflict)
    );
    assert_eq!(
        reasons.get(&f.txid().unwrap()),
        Some(&OrphanDropReason::CommitmentConflict)
    );
    assert_eq!(
        reasons.get(&g_txid),
        Some(&OrphanDropReason::NoCachedReceipt)
    );
}

#[test]
fn template_selects_up_to_16_exact_fee_rate_tie_order() {
    let fixture = Fixture::new();
    let view = fixture.view.clone();
    let mut mempool = Mempool::new(bulk_config());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(11);
    let verifier = CountingProofVerifier::new(AcceptAll);
    let fees = [
        160u64, 150, 150, 140, 130, 120, 110, 100, 90, 80, 70, 60, 50, 40, 30, 20,
    ];
    let mut items = Vec::new();
    for (index, fee) in fees.into_iter().enumerate() {
        let item = fixture.item(700 + index as u64, fee, 700 + index as u32);
        assert!(matches!(
            mempool
                .submit_and_verify(item.clone(), &view, peer, &clock, &verifier)
                .unwrap(),
            Admission::Accepted { .. }
        ));
        items.push(item);
    }
    assert_eq!(mempool.accepted_count(), 16);
    let mut ordered: Vec<(u64, usize, Hash)> = items
        .iter()
        .map(|item| (item.statement.fee, tx_encoded_len(item), item.txid().unwrap()))
        .collect();
    ordered.sort_by(|left, right| {
        fee_rate_cmp(left.0, left.1, right.0, right.1, &left.2, &right.2)
    });
    let expected: Vec<Hash> = ordered.iter().map(|entry| entry.2).collect();
    let template = mempool.template();
    assert_eq!(template.len(), 16);
    assert_eq!(
        template
            .iter()
            .map(|item| item.txid().unwrap())
            .collect::<Vec<_>>(),
        expected
    );
    assert!(template_block_size_upper_bound(&template) <= MAX_BLOCK_BYTES);
    let equal_fee = [items[1].txid().unwrap(), items[2].txid().unwrap()];
    let ids: Vec<Hash> = template.iter().map(|item| item.txid().unwrap()).collect();
    assert_eq!(
        ids.iter().position(|id| id == &equal_fee[0])
            < ids.iter().position(|id| id == &equal_fee[1]),
        equal_fee[0] < equal_fee[1]
    );
}

#[test]
fn template_size_accounts_for_worst_case_coinbase_and_record_framing() {
    let fixture = Fixture::new();
    let view = fixture.view.clone();
    let mut mempool = Mempool::new(bulk_config());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(12);
    let verifier = CountingProofVerifier::new(AcceptAll);
    let mut items = Vec::new();
    for index in 0..16u64 {
        let item = fixture.large_item(800 + index, 1_000 - index, 800 + index as u32);
        assert!(item.proof.len() <= MAX_PROOF_V1_BYTES);
        assert!(matches!(
            mempool
                .submit_and_verify(item.clone(), &view, peer, &clock, &verifier)
                .unwrap(),
            Admission::Accepted { .. }
        ));
        items.push(item);
    }
    assert_eq!(mempool.accepted_count(), 16);
    let template = mempool.template();
    assert_eq!(template.len(), 15);
    let total = template_block_size_upper_bound(&template);
    assert!(total <= MAX_BLOCK_BYTES);
    assert!(template_block_size_upper_bound(&items) > MAX_BLOCK_BYTES);
    assert_eq!(
        template_block_size_upper_bound(&items),
        TEMPLATE_FIXED_OVERHEAD + 16 * (4 + tx_encoded_len(&items[0]))
    );
    let ids: Vec<Hash> = template.iter().map(|item| item.txid().unwrap()).collect();
    let expected: Vec<Hash> = items[..15]
        .iter()
        .map(|item| item.txid().unwrap())
        .collect();
    assert_eq!(ids, expected);
}

#[cfg(feature = "test-utils")]
#[test]
fn storage_chain_view_adapter_reads_genesis_and_empty_sets() {
    use gram_pow::{Header, GENESIS_TIME, MAX_TARGET};
    use gram_storage::{empty_state_root, Storage, ValidationMode};

    let chain = gram_pow::mainnet_chain_id(GENESIS_TIME).unwrap();
    let dir = std::env::temp_dir().join("gram-mempool-v13-storage-view");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("view-{}.redb", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut storage = Storage::open_with_mode(
        &path,
        chain,
        Some(empty_state_root(&chain)),
        ValidationMode::SkipPow,
    )
    .unwrap();
    let header = Header::new(
        chain,
        0,
        [0u8; 64],
        GENESIS_TIME,
        MAX_TARGET,
        empty_state_root(&chain),
        gram_pow::tx_merkle_root(&[]),
    );
    storage
        .initialize_genesis_with_time(&header, 0, GENESIS_TIME)
        .unwrap();
    let view = &storage;
    assert_eq!(ChainStateView::g_pool1(view), storage.g_pool1());
    assert_eq!(ChainStateView::tip_height(view), 0);
    let root = storage.state().unwrap().commitment_root;
    assert!(ChainStateView::anchor_allowed(view, &root));
    assert!(!ChainStateView::is_nullifier_spent(
        view,
        &test_digest(1, 0)
    ));
    assert!(!ChainStateView::is_known_commitment(view, &root));
    assert!(!ChainStateView::is_confirmed_txid(view, &[0x55u8; 64]));
    drop(storage);
    let _ = std::fs::remove_file(&path);
}

// R2-LOW-1 regression: a long-lived accepted transaction must survive more
// than `max_seen` later acceptances, retain its original accepted height for
// cooldown, and unlock a re-proof at exactly accepted_height + cooldown.
#[test]
fn r2_low_1_long_lived_accepted_survives_seen_trim_and_reproof_unlocks() {
    let fixture = Fixture::new();
    let mut view = fixture.view.clone();
    let mut config = bulk_config();
    config.max_seen = 2;
    let mut mempool = Mempool::new(config);
    let clock = ManualClock::new(0);
    let peer = RateKey::new(12);
    let accept = CountingProofVerifier::new(AcceptAll);

    let long_lived = fixture.item(70_001, 10, 70_001);
    let txid = long_lived.txid().unwrap();
    assert_eq!(
        mempool
            .submit_and_verify(long_lived.clone(), &view, peer, &clock, &accept)
            .unwrap(),
        Admission::Accepted { txid }
    );
    assert_eq!(
        mempool
            .seen
            .get(&txid)
            .and_then(|record| record.last_job_height),
        Some(100)
    );
    assert_eq!(mempool.accepted.get(&txid).unwrap().accepted_height, 100);

    // Six later acceptances (> max_seen=2) at the same tip must not evict the
    // live accepted transaction's seen/proof-height record.
    for offset in 0..6u64 {
        let other = fixture.item(71_000 + offset, 10, 71_000 + offset as u32);
        assert!(matches!(
            mempool
                .submit_and_verify(other, &view, peer, &clock, &accept)
                .unwrap(),
            Admission::Accepted { .. }
        ));
    }
    assert!(mempool.is_accepted(&txid));
    assert_eq!(
        mempool
            .seen
            .get(&txid)
            .and_then(|record| record.last_job_height),
        Some(100),
        "live accepted seen record must survive trimming"
    );
    assert_eq!(mempool.seen_count(), 7, "all seven are live accepted entries");
    assert_eq!(mempool.accepted.get(&txid).unwrap().accepted_height, 100);

    // Just before the cooldown expires the replacement is rejected with the
    // original accepted height (not a fresh tip-height anchor).
    let mut reproof = long_lived.clone();
    reproof.proof = small_proof(79_999);
    view.tip_height = 105;
    assert_eq!(
        mempool.submit(reproof.clone(), &view, peer, &clock),
        Err(MempoolError::ReproofCooldown { next_height: 106 })
    );
    assert!(mempool.is_accepted(&txid));

    // At accepted_height + cooldown (100 + 6) the re-proof is accepted and
    // atomically replaces the old proof/receipt.
    view.tip_height = 106;
    assert_eq!(
        mempool
            .submit_and_verify(reproof, &view, peer, &clock, &accept)
            .unwrap(),
        Admission::Accepted { txid }
    );
    assert!(mempool.is_accepted(&txid));
    assert_eq!(mempool.accepted.get(&txid).unwrap().accepted_height, 106);
    assert_eq!(
        mempool
            .seen
            .get(&txid)
            .and_then(|record| record.last_job_height),
        Some(106)
    );
    assert_eq!(accept.calls(), 8);
}

#[test]
fn failed_attempt_is_not_seen_and_does_not_block_valid_proof_immediately() {
    let fixture = Fixture::new();
    let view = fixture.view.clone();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(20);

    let work = fixture.item(900, 10, 900);
    let txid = work.txid().unwrap();
    assert_eq!(
        mempool.submit(work.clone(), &view, peer, &clock).unwrap(),
        Admission::Queued { txid }
    );
    assert_eq!(token_snapshot(&mempool, peer), (Some(7), 31, 1));
    let _job = mempool.next_job().unwrap();
    assert_eq!(
        mempool.finish_job(&txid, Err(ProofReject::Rejected), &view),
        Err(MempoolError::ProofRejected(ProofReject::Rejected))
    );
    assert_eq!(token_snapshot(&mempool, peer), (Some(7), 31, 0));
    assert!(!mempool.seen.contains_key(&txid));
    assert_eq!(mempool.pending_count(), 0);
    assert_eq!(mempool.accepted_count(), 0);
    assert_eq!(mempool.receipt_count(), 0);

    let mut valid = fixture.item(900, 10, 900);
    valid.proof = small_proof(901);
    let accept = CountingProofVerifier::new(AcceptAll);
    assert_eq!(
        mempool
            .submit_and_verify(valid.clone(), &view, peer, &clock, &accept)
            .unwrap(),
        Admission::Accepted { txid }
    );
    assert_eq!(accept.calls(), 1);
    assert_eq!(token_snapshot(&mempool, peer), (Some(6), 30, 0));
    assert_eq!(
        mempool
            .seen
            .get(&txid)
            .and_then(|record| record.last_job_height),
        Some(100)
    );
    assert!(mempool.is_accepted(&txid));
}

#[test]
fn uncached_disconnected_orphan_resubmits_without_cooldown_and_accept_removes_stale_orphan() {
    let fixture = Fixture::new();
    let view = fixture.view.clone();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(21);

    let orphan = fixture.item(910, 10, 910);
    let txid = orphan.txid().unwrap();
    let block = synth_hash(0xAA, 910);
    let disconnected = mempool.on_block_disconnect(block, &[orphan.clone()]);
    assert_eq!(disconnected.stored, vec![txid]);
    assert_eq!(mempool.orphan_count(), 1);
    assert_eq!(mempool.accepted_count(), 0);
    assert_eq!(mempool.pending_count(), 0);
    assert_eq!(mempool.receipt_count(), 0);
    assert!(!mempool.seen.contains_key(&txid));
    assert_eq!(token_snapshot(&mempool, peer), (None, 32, 0));

    let mut fresh = orphan.clone();
    fresh.proof = small_proof(911);
    assert_eq!(
        mempool.submit(fresh.clone(), &view, peer, &clock).unwrap(),
        Admission::Queued { txid }
    );
    assert_eq!(mempool.orphan_count(), 1, "orphan stays until acceptance");
    assert_eq!(token_snapshot(&mempool, peer), (Some(7), 31, 1));
    let _job = mempool.next_job().unwrap();
    assert_eq!(
        mempool.finish_job(&txid, Ok(()), &view).unwrap(),
        Admission::Accepted { txid }
    );
    assert_eq!(mempool.orphan_count(), 0);
    assert_eq!(mempool.accepted_count(), 1);
    assert_eq!(mempool.receipt_count(), 1);
    assert_eq!(token_snapshot(&mempool, peer), (Some(7), 31, 0));
    assert_eq!(
        mempool
            .seen
            .get(&txid)
            .and_then(|record| record.last_job_height),
        Some(100)
    );
}

#[test]
fn backward_height_movement_clamps_cooldown_anchor_120_to_112_unlocks_118() {
    let fixture = Fixture::new();
    let mut view = fixture.view.clone();
    view.tip_height = 120;
    let mut mempool = Mempool::new(MempoolConfig::default());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(22);
    let accept = CountingProofVerifier::new(AcceptAll);

    let old_item = fixture.item(920, 10, 920);
    let txid = old_item.txid().unwrap();
    let old_key = ReceiptKey::new(
        txid,
        &old_item.statement.to_bytes().unwrap(),
        &old_item.proof,
    );
    assert_eq!(
        mempool
            .submit_and_verify(old_item.clone(), &view, peer, &clock, &accept)
            .unwrap(),
        Admission::Accepted { txid }
    );
    assert_eq!(
        mempool
            .seen
            .get(&txid)
            .and_then(|record| record.last_job_height),
        Some(120)
    );
    assert_eq!(token_snapshot(&mempool, peer), (Some(7), 31, 0));

    let mut replacement = old_item.clone();
    replacement.proof = small_proof(921);
    let key2 = ReceiptKey::new(
        txid,
        &old_item.statement.to_bytes().unwrap(),
        &replacement.proof,
    );

    // The explicit post-disconnect variant clamps immediately when given the
    // post-reorg tip height.
    let mut clamped = mempool.clone();
    let _ = clamped.on_block_disconnect_at(synth_hash(0xAB, 1), &[old_item.clone()], 112);
    assert_eq!(
        clamped
            .seen
            .get(&txid)
            .and_then(|record| record.last_job_height),
        Some(112)
    );

    // Reconcile at the lower new tip clamps the stored accepted anchor.
    view.tip_height = 112;
    let reconciled = mempool.reconcile(&view);
    assert!(reconciled.removed_accepted.is_empty());
    assert_eq!(
        mempool
            .seen
            .get(&txid)
            .and_then(|record| record.last_job_height),
        Some(112)
    );
    assert_eq!(
        mempool.submit(replacement.clone(), &view, peer, &clock),
        Err(MempoolError::ReproofCooldown { next_height: 118 })
    );
    assert_eq!(token_snapshot(&mempool, peer), (Some(7), 31, 0));
    view.tip_height = 117;
    assert_eq!(
        mempool.submit(replacement.clone(), &view, peer, &clock),
        Err(MempoolError::ReproofCooldown { next_height: 118 })
    );
    view.tip_height = 118;
    assert_eq!(
        mempool
            .submit_and_verify(replacement.clone(), &view, peer, &clock, &accept)
            .unwrap(),
        Admission::Accepted { txid }
    );
    assert_eq!(token_snapshot(&mempool, peer), (Some(6), 30, 0));
    assert_eq!(
        mempool
            .seen
            .get(&txid)
            .and_then(|record| record.last_job_height),
        Some(118)
    );
    assert!(mempool.receipt_contains(&key2));
    assert!(!mempool.receipt_contains(&old_key));
}

#[test]
fn full_accepted_pool_rejects_equal_rate_candidate_with_zero_tokens_and_zero_verifier_calls() {
    let fixture = Fixture::new();
    let view = fixture.view.clone();
    let mut mempool = Mempool::new(bulk_config());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(40);
    let verifier = CountingProofVerifier::new(AcceptAll);
    let mut accepted = Vec::new();
    for index in 0..64u64 {
        let item = fixture.item(1_000 + index, 1, 1_000 + index as u32);
        assert!(matches!(
            mempool
                .submit_and_verify(item.clone(), &view, peer, &clock, &verifier)
                .unwrap(),
            Admission::Accepted { .. }
        ));
        accepted.push(item);
    }
    assert_eq!(mempool.accepted_count(), 64);
    assert_eq!(verifier.calls(), 64);
    let before_tokens = token_snapshot(&mempool, peer);
    let candidate = fixture.item(1_100, 1, 1_100);
    assert_eq!(
        mempool.submit_and_verify(candidate, &view, peer, &clock, &verifier),
        Err(MempoolError::MempoolFull)
    );
    assert_eq!(token_snapshot(&mempool, peer), before_tokens);
    assert_eq!(verifier.calls(), 64);
    assert_eq!(mempool.accepted_count(), 64);
    assert_eq!(mempool.pending_count(), 0);
    assert_eq!(mempool.queued_count(), 0);
    assert!(accepted.iter().all(|item| mempool.is_accepted(&item.txid().unwrap())));
}

#[test]
fn high_rate_candidate_evicts_lowest_one_and_releases_its_reservations() {
    let fixture = Fixture::new();
    let view = fixture.view.clone();
    let mut config = bulk_config();
    config.max_accepted_transactions = 3;
    config.max_accepted_bytes = 10_000_000;
    let mut mempool = Mempool::new(config);
    let clock = ManualClock::new(0);
    let peer = RateKey::new(41);
    let verifier = CountingProofVerifier::new(AcceptAll);

    let low1 = fixture.item(1_200, 1, 1_200);
    let low2 = fixture.item(1_201, 2, 1_201);
    let low3 = fixture.item(1_202, 3, 1_202);
    for item in [&low1, &low2, &low3] {
        assert!(matches!(
            mempool
                .submit_and_verify(item.clone(), &view, peer, &clock, &verifier)
                .unwrap(),
            Admission::Accepted { .. }
        ));
    }
    assert_eq!(mempool.accepted_count(), 3);
    let low1_txid = low1.txid().unwrap();
    let low1_nf = digest_field(&low1.statement.nf[0]);
    let low1_cm = digest_field(&low1.statement.cm_out[0]);
    let candidate = fixture.item(1_210, 100, 1_210);
    let candidate_txid = candidate.txid().unwrap();
    let candidate_nf = digest_field(&candidate.statement.nf[0]);
    let candidate_cm = digest_field(&candidate.statement.cm_out[0]);
    assert!(mempool.nullifier_owner.contains_key(&low1_nf));
    assert!(mempool.commitment_owner.contains_key(&low1_cm));

    assert_eq!(
        mempool
            .submit_and_verify(candidate.clone(), &view, peer, &clock, &verifier)
            .unwrap(),
        Admission::Accepted {
            txid: candidate_txid
        }
    );
    assert_eq!(verifier.calls(), 4);
    assert_eq!(mempool.accepted_count(), 3);
    assert!(!mempool.is_accepted(&low1_txid));
    assert!(mempool.is_accepted(&low2.txid().unwrap()));
    assert!(mempool.is_accepted(&low3.txid().unwrap()));
    assert!(mempool.is_accepted(&candidate_txid));
    assert!(!mempool.nullifier_owner.contains_key(&low1_nf));
    assert!(!mempool.commitment_owner.contains_key(&low1_cm));
    assert!(mempool.nullifier_owner.contains_key(&candidate_nf));
    assert!(mempool.commitment_owner.contains_key(&candidate_cm));
    assert_eq!(
        mempool.accepted_bytes(),
        tx_encoded_len(&low2) + tx_encoded_len(&low3) + tx_encoded_len(&candidate)
    );
}

#[test]
fn equal_rate_victims_are_evicted_highest_txid_first() {
    let fixture = Fixture::new();
    let view = fixture.view.clone();
    let mut config = bulk_config();
    config.max_accepted_transactions = 2;
    config.max_accepted_bytes = 10_000_000;
    let mut mempool = Mempool::new(config);
    let clock = ManualClock::new(0);
    let peer = RateKey::new(43);
    let verifier = CountingProofVerifier::new(AcceptAll);
    let first = fixture.item(1_250, 1, 1_250);
    let second = fixture.item(1_251, 1, 1_251);
    for item in [&first, &second] {
        assert!(matches!(
            mempool
                .submit_and_verify(item.clone(), &view, peer, &clock, &verifier)
                .unwrap(),
            Admission::Accepted { .. }
        ));
    }
    let first_txid = first.txid().unwrap();
    let second_txid = second.txid().unwrap();
    let (victim, survivor) = if first_txid > second_txid {
        (first_txid, second_txid)
    } else {
        (second_txid, first_txid)
    };
    let candidate = fixture.item(1_260, 100, 1_260);
    assert!(matches!(
        mempool
            .submit_and_verify(candidate.clone(), &view, peer, &clock, &verifier)
            .unwrap(),
        Admission::Accepted { .. }
    ));
    assert!(mempool.is_accepted(&survivor));
    assert!(!mempool.is_accepted(&victim));
    assert!(mempool.is_accepted(&candidate.txid().unwrap()));
}

#[test]
fn large_high_fee_candidate_evicts_multiple_for_byte_cap_and_stays_within_limit() {
    let fixture = Fixture::new();
    let view = fixture.view.clone();
    let small1 = fixture.item(1_300, 1, 1_300);
    let small2 = fixture.item(1_301, 2, 1_301);
    let small3 = fixture.item(1_302, 3, 1_302);
    let candidate = fixture.large_item(1_310, 1_000, 1_310);
    let small_len = tx_encoded_len(&small1);
    let candidate_len = tx_encoded_len(&candidate);
    let mut config = bulk_config();
    config.max_accepted_transactions = 64;
    config.max_accepted_bytes = candidate_len + small_len;
    assert!(config.max_accepted_bytes >= 3 * small_len);
    let mut mempool = Mempool::new(config);
    let clock = ManualClock::new(0);
    let peer = RateKey::new(42);
    let verifier = CountingProofVerifier::new(AcceptAll);
    for item in [&small1, &small2, &small3] {
        assert!(matches!(
            mempool
                .submit_and_verify(item.clone(), &view, peer, &clock, &verifier)
                .unwrap(),
            Admission::Accepted { .. }
        ));
    }
    assert_eq!(mempool.accepted_count(), 3);
    assert_eq!(mempool.accepted_bytes(), 3 * small_len);
    assert!(matches!(
        mempool
            .submit_and_verify(candidate.clone(), &view, peer, &clock, &verifier)
            .unwrap(),
        Admission::Accepted { .. }
    ));
    assert_eq!(mempool.accepted_count(), 2);
    assert_eq!(mempool.accepted_bytes(), candidate_len + small_len);
    assert!(mempool.accepted_bytes() <= mempool.config().max_accepted_bytes);
    assert!(!mempool.is_accepted(&small1.txid().unwrap()));
    assert!(!mempool.is_accepted(&small2.txid().unwrap()));
    assert!(mempool.is_accepted(&small3.txid().unwrap()));
    assert!(mempool.is_accepted(&candidate.txid().unwrap()));
    assert!(!mempool
        .nullifier_owner
        .contains_key(&digest_field(&small1.statement.nf[0])));
    assert!(!mempool
        .commitment_owner
        .contains_key(&digest_field(&small2.statement.cm_out[0])));
}

#[cfg(feature = "test-utils")]
#[test]
fn immature_coinbase_commitment_rejects_submit_pre_token_and_reconcile_evicts_queued() {
    use gram_pow::{
        subsidy_atoms, CoinbaseOutputV1, CoinbaseV1, Header, GENESIS_TIME, MAX_TARGET,
    };
    use gram_storage::{empty_state_root, BlockTemplate, Storage, ValidationMode};

    let chain = gram_pow::mainnet_chain_id(GENESIS_TIME).unwrap();
    let dir = std::env::temp_dir().join("gram-mempool-v13-storage-view");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("coinbase-{}.redb", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut storage = Storage::open_with_mode(
        &path,
        chain,
        Some(empty_state_root(&chain)),
        ValidationMode::SkipPow,
    )
    .unwrap();
    let header = Header::new(
        chain,
        0,
        [0u8; 64],
        GENESIS_TIME,
        MAX_TARGET,
        empty_state_root(&chain),
        gram_pow::tx_merkle_root(&[]),
    );
    storage
        .initialize_genesis_with_time(&header, 0, GENESIS_TIME)
        .unwrap();
    let g_pool1 = storage.g_pool1();
    let value = subsidy_atoms(1);
    let pk = test_digest(0x91, 1);
    let rho = [1u32, 2, 3, 4];
    let rcm = [5u32, 6, 7, 8];
    let coinbase_cm = note_commitment_v1(&g_pool1, value, &pk, &rho, &rcm).unwrap();
    let ct0 = normal_ct(1, 0);
    let ct1 = normal_ct(1, 1);
    let ct_digest = ct_binding_digest_v1(&g_pool1, &ct0, &ct1).unwrap();
    let anchor = storage.state().unwrap().commitment_root;

    let make_statement = |tag: u64, cm1: DigestV1| StatementV1 {
        g_pool1: digest_fields(&g_pool1),
        anchor_root: digest_fields(&anchor),
        nf: [
            digest_fields(&test_digest(0x11, tag)),
            digest_fields(&test_digest(0x22, tag)),
        ],
        cm_out: [digest_fields(&coinbase_cm), digest_fields(&cm1)],
        fee: 10,
        ct_binding_digest: digest_fields(&ct_digest),
    };
    let colliding = BlockTransaction {
        statement: make_statement(990, test_digest(0x44, 990)),
        ct0,
        ct1,
        proof: small_proof(990),
        exit_openings: None,
    };
    let colliding_txid = colliding.txid().unwrap();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let clock = ManualClock::new(0);
    let peer = RateKey::new(30);
    assert_eq!(
        mempool
            .submit(colliding.clone(), &storage, peer, &clock)
            .unwrap(),
        Admission::Queued {
            txid: colliding_txid
        }
    );
    assert_eq!(mempool.pending_count(), 1);
    assert_eq!(token_snapshot(&mempool, peer), (Some(7), 31, 1));

    // The coinbase output is still immature and not in active commitment
    // leaves, but the canonical-block window scan must see it immediately.
    let coinbase = CoinbaseV1 {
        version: 1,
        height: 1,
        subsidy: value,
        fees_total: 0,
        outputs: vec![CoinbaseOutputV1 {
            value,
            pk,
            rho,
            rcm,
        }],
    };
    let body = storage
        .seal_next_block(BlockTemplate {
            timestamp: GENESIS_TIME + 120,
            nonce: 0,
            coinbase,
            transactions: Vec::new(),
        })
        .unwrap();
    storage.connect_block(&body).unwrap();
    let reconciled = mempool.reconcile(&storage);
    assert_eq!(reconciled.removed_pending, vec![colliding_txid]);
    assert_eq!(mempool.pending_count(), 0);
    assert_eq!(mempool.accepted_count(), 0);
    assert_eq!(mempool.peer_outstanding(peer), 0);
    assert_eq!(token_snapshot(&mempool, peer), (Some(7), 31, 0));

    let colliding2 = BlockTransaction {
        statement: make_statement(991, test_digest(0x44, 991)),
        ct0,
        ct1,
        proof: small_proof(991),
        exit_openings: None,
    };
    let before = token_snapshot(&mempool, peer);
    assert_eq!(
        mempool.submit(colliding2, &storage, peer, &clock),
        Err(MempoolError::CommitmentKnown(coinbase_cm))
    );
    assert_eq!(token_snapshot(&mempool, peer), before);
    assert_eq!(mempool.pending_count(), 0);
    drop(storage);
    let _ = std::fs::remove_file(&path);
}

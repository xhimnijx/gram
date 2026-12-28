//! Real Plonky3 `pool_v1` ProofV1 end-to-end test: storage commitment_path ->
//! prove_spend_v1 -> RealProofV1Verifier -> connect_block, Normal + exit,
//! same-txid re-proof, heavier journaled branch reorg with a real TurnstileExit.
//! Three proofs are generated (P1 normal, P2 normal re-proof, P_EXIT); each
//! takes about a minute in this VM.  No mock verifier exists.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use gram_circuit_v1::native::{
    compute_merkle_root_v1, ct_binding_digest_v1, hash_addr_v1, hash_nf_v1, hash_note_v1,
    hash_pool_v1, relation_v1, WitnessV1,
};
use gram_circuit_v1::types::{StatementV1, Val};
use gram_circuit_v1::{prove_spend_v1, verify_spend_v1};
use gram_pow::{
    subsidy_atoms, turnstile_exit_ciphertext_v1, CoinbaseOutputV1, CoinbaseV1, DigestV1,
    ExitOpeningV1, Header, GENESIS_TIME, MAX_TARGET,
};
use gram_storage::{
    empty_state_root, BlockBody, BlockTemplate, RealProofV1Verifier, Storage, ValidationMode,
};
use gram_types::{hash_tagged, Hash};
use p3_field::{PrimeCharacteristicRing, PrimeField32};

static NEXT_DB: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    path: PathBuf,
}
impl TempDb {
    fn new(tag: &str) -> Self {
        let dir = env::temp_dir().join("gram-storage-v12-proof-tests");
        fs::create_dir_all(&dir).unwrap();
        let number = NEXT_DB.fetch_add(1, Ordering::SeqCst);
        let path = dir.join(format!("{tag}-{}-{number}.redb", std::process::id()));
        let _ = fs::remove_file(&path);
        Self { path }
    }
}
impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn g_main() -> Hash {
    gram_pow::mainnet_chain_id(GENESIS_TIME).unwrap()
}

fn init_relaxed(db: &TempDb) -> Storage {
    let g = g_main();
    let mut st = Storage::open_with_mode(
        &db.path,
        g,
        Some(empty_state_root(&g)),
        ValidationMode::SkipPow,
    )
    .unwrap();
    let header = Header::new(
        g,
        0,
        [0u8; 64],
        GENESIS_TIME,
        MAX_TARGET,
        empty_state_root(&g),
        gram_pow::tx_merkle_root(&[]),
    );
    st.initialize_genesis_with_time(&header, 0, GENESIS_TIME)
        .unwrap();
    st
}

fn digest_seed(tag: &str, seed: u64, index: u8) -> DigestV1 {
    let hash = hash_tagged(tag, &[&seed.to_le_bytes(), &[index]]);
    let mut out = [0u32; 12];
    for (i, word) in out.iter_mut().enumerate() {
        let raw = u32::from_le_bytes(hash[i * 4..i * 4 + 4].try_into().unwrap());
        *word = raw % gram_pow::KOALA_BEAR_MODULUS;
    }
    out
}

fn coinbase_generic(
    _gp1: &DigestV1,
    height: u64,
    fees: u64,
    seed: u64,
    count: usize,
    actual: Option<u64>,
) -> CoinbaseV1 {
    let subsidy = subsidy_atoms(height);
    let cap = subsidy + fees;
    let total = actual.unwrap_or(cap);
    assert!((1..=128).contains(&count));
    assert!(total >= count as u64 && total <= cap);
    let mut values = vec![1u64; count];
    values[count - 1] = total - (count as u64 - 1);
    let outputs = values
        .into_iter()
        .enumerate()
        .map(|(i, value)| CoinbaseOutputV1 {
            value,
            pk: digest_seed("gram/v12/proof/cb-pk", seed, i as u8),
            rho: {
                let d = digest_seed("gram/v12/proof/cb-rho", seed, i as u8);
                [d[0], d[1], d[2], d[3]]
            },
            rcm: {
                let d = digest_seed("gram/v12/proof/cb-rcm", seed, i as u8);
                [d[0], d[1], d[2], d[3]]
            },
        })
        .collect();
    CoinbaseV1 {
        version: 1,
        height,
        subsidy,
        fees_total: fees,
        outputs,
    }
}

fn seal_plain(st: &Storage, timestamp: u64, seed: u64) -> BlockBody {
    let height = st.tip().unwrap().height + 1;
    let coinbase = coinbase_generic(&st.g_pool1(), height, 0, seed, 1, None);
    st.seal_next_block(BlockTemplate {
        timestamp,
        nonce: 0,
        coinbase,
        transactions: vec![],
    })
    .unwrap()
}

fn connect(st: &mut Storage, body: &BlockBody) {
    st.connect_block(body).unwrap();
}

/// Test-only legacy scan of canonical bodies (never used by production O(1)
/// lookups) to check the V1-5 confirmed-txid index parity at real-proof
/// checkpoints.
fn assert_txid_index_parity(st: &Storage, candidates: &[Hash]) {
    let tip = st.tip().unwrap();
    let mut legacy: BTreeSet<Hash> = BTreeSet::new();
    for height in 1..=tip.height {
        let id = st.block_id_at_height(height).unwrap().unwrap();
        let body = st.load_stripped_block(&id).unwrap();
        for tx in &body.transactions {
            legacy.insert(tx.txid().unwrap());
        }
    }
    for txid in candidates {
        assert_eq!(
            st.is_confirmed_txid(txid).unwrap(),
            legacy.contains(txid),
            "confirmed txid O(1) index parity"
        );
    }
}

// ---------------------------------------------------------------------------
// Field helpers / witness construction
// ---------------------------------------------------------------------------

fn field_seq(seed: u64, n: usize) -> Vec<Val> {
    let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
    (0..n)
        .map(|_| {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            let y = x.wrapping_mul(0x2545_f491_4f6c_dd1d);
            Val::new((y % Val::ORDER_U32 as u64) as u32)
        })
        .collect()
}

fn val_array<const N: usize>(seed: u64) -> [Val; N] {
    let values = field_seq(seed, N);
    std::array::from_fn(|i| values[i])
}

fn value_limbs(value: u64) -> [Val; 4] {
    std::array::from_fn(|k| Val::new(((value >> (16 * k)) & 0xffff) as u32))
}

fn field_digest(field: &[Val; 12]) -> DigestV1 {
    std::array::from_fn(|i| field[i].as_canonical_u32())
}

fn field_words(field: &[Val; 4]) -> [u32; 4] {
    std::array::from_fn(|i| field[i].as_canonical_u32())
}

fn normal_ct(seed: u64, which: usize) -> [u8; 1852] {
    let mut ct = [0u8; 1852];
    let mut x = seed
        .wrapping_add(0x1234_5678_u64.wrapping_mul(which as u64 + 1))
        .wrapping_mul(0x2545_f491_4f6c_dd1d);
    for b in &mut ct {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        *b = (x >> 33) as u8;
    }
    ct[0] = 0x01; // Normal ciphertext layout version on both slots.
    ct
}

struct ProofFixture {
    sk: [[Val; 4]; 2],
    rho_in: [[Val; 4]; 2],
    rcm_in: [[Val; 4]; 2],
    pk_in: [[Val; 12]; 2],
    v_in: [[Val; 4]; 2],
    nf: [[Val; 12]; 2],
    pos_bits: [[Val; 32]; 2],
    siblings: [[[Val; 12]; 32]; 2],
}

#[test]
fn real_proof_normal_exit_same_txid_reorg_and_max16() {
    let db = TempDb::new("real-proof");
    let mut st = init_relaxed(&db);
    let g = g_main();
    let gp1 = st.g_pool1();
    let g_field = hash_pool_v1(&g);
    assert_eq!(field_digest(&g_field), gp1, "storage g_pool1 is frozen H_POOL");

    // Input notes are the two outputs of the height-1 coinbase (values 100/60).
    let seed = 0x00C0_FFEE_1234u64;
    let sk: [[Val; 4]; 2] = std::array::from_fn(|i| val_array(seed + 10 + i as u64));
    let rho_in: [[Val; 4]; 2] = std::array::from_fn(|i| val_array(seed + 20 + i as u64));
    let rcm_in: [[Val; 4]; 2] = std::array::from_fn(|i| val_array(seed + 30 + i as u64));
    let pk_in: [[Val; 12]; 2] = std::array::from_fn(|i| hash_addr_v1(&g_field, &sk[i]));
    let v_in: [[Val; 4]; 2] = std::array::from_fn(|i| value_limbs([100u64, 60][i]));
    let cm_in: [[Val; 12]; 2] = std::array::from_fn(|i| {
        hash_note_v1(&g_field, &v_in[i], &pk_in[i], &rho_in[i], &rcm_in[i])
    });
    let nf: [[Val; 12]; 2] = std::array::from_fn(|i| hash_nf_v1(&g_field, &sk[i], &rho_in[i]));

    // Height 1 coinbase: exactly the two input notes, under-minted to 160 atoms.
    let mut ts = GENESIS_TIME;
    ts += 120;
    let cb1 = CoinbaseV1 {
        version: 1,
        height: 1,
        subsidy: subsidy_atoms(1),
        fees_total: 0,
        outputs: vec![
            CoinbaseOutputV1 {
                value: 100,
                pk: field_digest(&pk_in[0]),
                rho: field_words(&rho_in[0]),
                rcm: field_words(&rcm_in[0]),
            },
            CoinbaseOutputV1 {
                value: 60,
                pk: field_digest(&pk_in[1]),
                rho: field_words(&rho_in[1]),
                rcm: field_words(&rcm_in[1]),
            },
        ],
    };
    let body1 = st
        .seal_next_block(BlockTemplate {
            timestamp: ts,
            nonce: 0,
            coinbase: cb1,
            transactions: vec![],
        })
        .unwrap();
    connect(&mut st, &body1);
    // Heights 2..=100 exact single-output coinbases (no regular transactions).
    for height in 2..=100u64 {
        ts += 120;
        let cb = coinbase_generic(&gp1, height, 0, 100_000 + height, 1, None);
        let body = st
            .seal_next_block(BlockTemplate {
                timestamp: ts,
                nonce: 0,
                coinbase: cb,
                transactions: vec![],
            })
            .unwrap();
        connect(&mut st, &body);
    }
    // Before activation the two input commitments are immature coinbase
    // outputs: O(1) indexes must see them as known but not active.
    let input_cm0 = field_digest(&cm_in[0]);
    let input_cm1 = field_digest(&cm_in[1]);
    for cm in [&input_cm0, &input_cm1] {
        assert!(!st.is_active_commitment(cm).unwrap());
        assert_eq!(st.immature_commitment_count(cm).unwrap(), 1);
        assert!(st.is_known_commitment(cm).unwrap());
    }
    assert_eq!(st.state().unwrap().commitment_leaf_count, 0);
    // Height 101 activates the height-1 bucket (the two input notes) in order.
    ts += 120;
    let plain101 = seal_plain(&st, ts, 100_101);
    connect(&mut st, &plain101);
    let state101 = st.state().unwrap();
    assert_eq!(state101.height, 101);
    assert_eq!(state101.commitment_leaf_count, 2);
    assert_eq!(
        st.commitment_leaf(0).unwrap(),
        Some(field_digest(&cm_in[0]))
    );
    assert_eq!(
        st.commitment_leaf(1).unwrap(),
        Some(field_digest(&cm_in[1]))
    );
    for cm in [&input_cm0, &input_cm1] {
        assert!(st.is_active_commitment(cm).unwrap());
        assert_eq!(st.immature_commitment_count(cm).unwrap(), 0);
        assert!(st.is_known_commitment(cm).unwrap());
    }

    // The exact circuit path comes from storage.commitment_path, not a
    // separately manufactured tree.
    let mut siblings = [[[Val::ZERO; 12]; 32]; 2];
    let mut pos_bits = [[Val::ZERO; 32]; 2];
    let anchor_root: [Val; 12] = std::array::from_fn(|i| {
        Val::new(state101.commitment_root[i])
    });
    for input in 0..2usize {
        let path = st.commitment_path(input as u64).unwrap().unwrap();
        for level in 0..32usize {
            siblings[input][level] = std::array::from_fn(|i| Val::new(path[level][i]));
        }
        pos_bits[input] = std::array::from_fn(|level| {
            if input == 1 && level == 0 {
                Val::ONE
            } else {
                Val::ZERO
            }
        });
        let pos_bool: [bool; 32] = std::array::from_fn(|level| input == 1 && level == 0);
        let root = compute_merkle_root_v1(
            &g_field,
            &cm_in[input],
            &pos_bool,
            &siblings[input],
        );
        assert_eq!(root, anchor_root, "storage path must reproduce anchor root");
    }
    let fixture = ProofFixture {
        sk,
        rho_in,
        rcm_in,
        pk_in,
        v_in,
        nf,
        pos_bits,
        siblings,
    };

    // --- Normal proof P1 and hiding re-proof P2 for the same statement. -----
    let pk_out: [[Val; 12]; 2] = std::array::from_fn(|j| val_array(seed + 40 + j as u64));
    let rho_out: [[Val; 4]; 2] = std::array::from_fn(|j| val_array(seed + 50 + j as u64));
    let rcm_out: [[Val; 4]; 2] = std::array::from_fn(|j| val_array(seed + 60 + j as u64));
    let v_out: [[Val; 4]; 2] = std::array::from_fn(|j| value_limbs([80u64, 73][j]));
    let cm_out: [[Val; 12]; 2] = std::array::from_fn(|j| {
        hash_note_v1(&g_field, &v_out[j], &pk_out[j], &rho_out[j], &rcm_out[j])
    });
    let ct0_normal = normal_ct(seed, 0);
    let ct1_normal = normal_ct(seed, 1);
    let statement_normal = StatementV1 {
        g_pool1: g_field,
        anchor_root,
        nf: fixture.nf,
        cm_out,
        fee: 7,
        ct_binding_digest: ct_binding_digest_v1(&g_field, &ct0_normal, &ct1_normal),
    };
    statement_normal.validate().unwrap();
    let witness_normal = WitnessV1 {
        g_chain: g,
        sk: fixture.sk,
        rho_in: fixture.rho_in,
        rcm_in: fixture.rcm_in,
        pk_in: fixture.pk_in,
        v_in: fixture.v_in,
        is_dummy: [Val::ZERO, Val::ZERO],
        pos_bits: fixture.pos_bits,
        siblings: fixture.siblings,
        pk_out,
        rho_out,
        rcm_out,
        v_out,
        fee: value_limbs(7),
        ct: [ct0_normal.to_vec(), ct1_normal.to_vec()],
    };
    relation_v1(&statement_normal, &witness_normal).unwrap();
    let p1 = prove_spend_v1(&statement_normal, &witness_normal).expect("real Normal proof P1");
    let p1_bytes = p1.encode();
    assert!(p1_bytes.len() <= gram_circuit_v1::MAX_PROOF_V1_BYTES);
    let p2 = prove_spend_v1(&statement_normal, &witness_normal).expect("real Normal proof P2");
    let p2_bytes = p2.encode();
    assert_ne!(p1_bytes, p2_bytes, "hiding prover must produce fresh proof bytes");
    verify_spend_v1(&statement_normal, &p1).unwrap();
    verify_spend_v1(&statement_normal, &p2).unwrap();
    RealProofV1Verifier.verify(&statement_normal, &p1).unwrap();
    RealProofV1Verifier.verify(&statement_normal, &p2).unwrap();

    let tx_normal_p1 = gram_storage::BlockTransaction {
        statement: statement_normal.clone(),
        ct0: ct0_normal,
        ct1: ct1_normal,
        proof: p1_bytes.clone(),
        exit_openings: None,
    };
    let tx_normal_p2 = gram_storage::BlockTransaction {
        proof: p2_bytes.clone(),
        ..tx_normal_p1.clone()
    };
    let txid_normal = tx_normal_p1.txid().unwrap();
    assert_eq!(txid_normal, tx_normal_p2.txid().unwrap());
    assert_ne!(p1_bytes, p2_bytes);

    let make_normal_block = |st: &Storage, tx: gram_storage::BlockTransaction, timestamp: u64, seed: u64| {
        let cb = coinbase_generic(&st.g_pool1(), 102, 7, seed, 1, None);
        st.seal_next_block(BlockTemplate {
            timestamp,
            nonce: 0,
            coinbase: cb,
            transactions: vec![tx],
        })
        .unwrap()
    };
    let ts101 = ts;
    // Branch A first: real proof P1.
    let body_normal_p1 = make_normal_block(&st, tx_normal_p1.clone(), ts101 + 120, 200_102);
    // V1-5 proof-stripped codec: only ProofV1 bytes disappear; header,
    // coinbase, statement, both ciphertexts and public openings are retained.
    let stripped_codec = BlockBody::decode_stripped(
        &body_normal_p1.with_proofs_stripped().encode().unwrap(),
    )
    .unwrap();
    assert_eq!(stripped_codec.header, body_normal_p1.header);
    assert_eq!(stripped_codec.coinbase, body_normal_p1.coinbase);
    assert_eq!(stripped_codec.transactions.len(), 1);
    assert_eq!(
        stripped_codec.transactions[0].statement,
        body_normal_p1.transactions[0].statement
    );
    assert_eq!(stripped_codec.transactions[0].ct0, body_normal_p1.transactions[0].ct0);
    assert_eq!(stripped_codec.transactions[0].ct1, body_normal_p1.transactions[0].ct1);
    assert_eq!(
        stripped_codec.transactions[0].exit_openings,
        body_normal_p1.transactions[0].exit_openings
    );
    assert!(stripped_codec.transactions[0].proof.is_empty());
    assert!(BlockBody::decode(&body_normal_p1.with_proofs_stripped().encode().unwrap()).is_err());
    st.connect_block(&body_normal_p1).expect("real P1 block connects");
    let state102_p1 = st.state().unwrap();
    assert_eq!(state102_p1.height, 102);
    assert_eq!(state102_p1.nullifier_count, 2);
    assert_eq!(state102_p1.commitment_leaf_count, 5); // h1(2)+h2 activation(1)+Normal outputs(2)
    assert_eq!(state102_p1.supply.fees_charged, 7);
    assert_eq!(state102_p1.supply.fees_reminted, 7);
    assert_eq!(state102_p1.supply.exit_claims, 0);
    assert_eq!(state102_p1.total_supply, state102_p1.supply.subsidy_issued);
    assert_eq!(st.verified_proof_records(&txid_normal).unwrap().len(), 1);
    let record_p1 = st.verified_proof_records(&txid_normal).unwrap();
    assert!(st.is_confirmed_txid(&txid_normal).unwrap());
    assert_txid_index_parity(&st, &[txid_normal]);

    // Roll back to h=101 and connect the same statement/txid with proof P2.
    // A different timestamp yields a different block id/body, both persist.
    st.rollback_tip().unwrap();
    assert_eq!(st.state().unwrap(), state101);
    assert!(!st.is_confirmed_txid(&txid_normal).unwrap());
    assert_txid_index_parity(&st, &[txid_normal]);
    let body_normal_p2 = make_normal_block(&st, tx_normal_p2.clone(), ts101 + 121, 200_102);
    assert_ne!(body_normal_p2.header.block_id(), body_normal_p1.header.block_id());
    assert_eq!(body_normal_p2.header.state_root, body_normal_p1.header.state_root);
    st.connect_block(&body_normal_p2)
        .expect("real P2 block connects");
    assert!(st.is_confirmed_txid(&txid_normal).unwrap());
    assert_txid_index_parity(&st, &[txid_normal]);
    let state102_p2 = st.state().unwrap();
    assert_eq!(state102_p2.state_root, state102_p1.state_root);
    let records = st.verified_proof_records(&txid_normal).unwrap();
    assert_eq!(records.len(), 2, "composite txid||proof records distinguish P1/P2");
    assert_ne!(records[0], records[1]);
    assert!(records.contains(&record_p1[0]));
    for key in &records {
        assert_eq!(key.len(), 66);
    }

    // --- Real TurnstileExit proof for the same input notes. -----------------
    let exit_values = [80u64, 73];
    let mut openings_vec = Vec::new();
    for j in 0..2usize {
        openings_vec.push(ExitOpeningV1 {
            value: exit_values[j],
            pk: field_digest(&pk_out[j]),
            rho: field_words(&rho_out[j]),
            rcm: field_words(&rcm_out[j]),
        });
    }
    let openings = [openings_vec.remove(0), openings_vec.remove(0)];
    let ct0_exit = turnstile_exit_ciphertext_v1(&gp1, &openings).unwrap();
    let ct1_exit = [0u8; 1852];
    let statement_exit = StatementV1 {
        g_pool1: g_field,
        anchor_root,
        nf: fixture.nf,
        cm_out,
        fee: 7,
        ct_binding_digest: ct_binding_digest_v1(&g_field, &ct0_exit, &ct1_exit),
    };
    let witness_exit = WitnessV1 {
        g_chain: g,
        sk: fixture.sk,
        rho_in: fixture.rho_in,
        rcm_in: fixture.rcm_in,
        pk_in: fixture.pk_in,
        v_in: fixture.v_in,
        is_dummy: [Val::ZERO, Val::ZERO],
        pos_bits: fixture.pos_bits,
        siblings: fixture.siblings,
        pk_out,
        rho_out,
        rcm_out,
        v_out,
        fee: value_limbs(7),
        ct: [ct0_exit.to_vec(), ct1_exit.to_vec()],
    };
    relation_v1(&statement_exit, &witness_exit).unwrap();
    let p_exit = prove_spend_v1(&statement_exit, &witness_exit).expect("real TurnstileExit proof");
    verify_spend_v1(&statement_exit, &p_exit).unwrap();
    let tx_exit = gram_storage::BlockTransaction {
        statement: statement_exit,
        ct0: ct0_exit,
        ct1: ct1_exit,
        proof: p_exit.encode(),
        exit_openings: Some(openings),
    };
    let txid_exit = tx_exit.txid().unwrap();
    assert_ne!(txid_exit, txid_normal);

    // Roll back to h=101 and build the heavier branch B starting with the real
    // TurnstileExit block 102, then five more coinbase-only blocks (to 107).
    st.rollback_tip().unwrap();
    assert_eq!(st.state().unwrap(), state101);
    let cb_exit = coinbase_generic(&gp1, 102, 7, 300_102, 1, None);
    let body_exit = st
        .seal_next_block(BlockTemplate {
            timestamp: ts101 + 120,
            nonce: 0,
            coinbase: cb_exit,
            transactions: vec![tx_exit.clone()],
        })
        .expect("TurnstileExit block seals");
    st.connect_block(&body_exit)
        .expect("real TurnstileExit block connects");
    assert!(st.is_confirmed_txid(&txid_exit).unwrap());
    assert!(!st.is_confirmed_txid(&txid_normal).unwrap());
    assert_txid_index_parity(&st, &[txid_normal, txid_exit]);
    let state_exit102 = st.state().unwrap();
    assert_eq!(state_exit102.height, 102);
    assert_eq!(state_exit102.nullifier_count, 2);
    assert_eq!(state_exit102.commitment_leaf_count, 3, "h1(2)+h2(1); exit outputs add no leaves");
    assert_eq!(state_exit102.exit_claim_count, 1);
    assert_eq!(state_exit102.supply.exit_claims, 153);
    assert_eq!(state_exit102.total_supply, state_exit102.supply.subsidy_issued);
    let claim = st.exit_claim(&txid_exit).unwrap().unwrap();
    assert_eq!(claim.exit_value, 153);
    assert_eq!((claim.v0, claim.v1), (80, 73));
    assert!(st.is_proof_verified(&txid_exit).unwrap());

    let mut ts_b = ts101 + 120;
    for height in 103..=107u64 {
        ts_b += 120;
        let cb = coinbase_generic(&gp1, height, 0, 400_000 + height, 1, None);
        let body = st
            .seal_next_block(BlockTemplate {
                timestamp: ts_b,
                nonce: 0,
                coinbase: cb,
                transactions: vec![],
            })
            .unwrap();
        connect(&mut st, &body);
    }
    let tip_b = st.tip().unwrap().block_id;
    let state_b = st.state().unwrap();
    assert_eq!(state_b.height, 107);
    assert_txid_index_parity(&st, &[txid_normal, txid_exit]);
    assert_eq!(st.exit_claim(&txid_exit).unwrap().unwrap().exit_value, 153);

    // Roll back to the common ancestor h=101, build branch A with real P1 plus
    // three plain blocks (height 105), then journal-reorg to heavier B (107).
    st.rollback_to(state101.tip_block_id).unwrap();
    assert_eq!(st.state().unwrap(), state101);
    st.connect_block(&body_normal_p1)
        .expect("P1 branch block reconnects");
    let mut ts_a = ts101 + 120;
    for height in 103..=105u64 {
        ts_a += 120;
        let cb = coinbase_generic(&gp1, height, 0, 500_000 + height, 1, None);
        let body = st
            .seal_next_block(BlockTemplate {
                timestamp: ts_a,
                nonce: 0,
                coinbase: cb,
                transactions: vec![],
            })
            .unwrap();
        connect(&mut st, &body);
    }
    let tip_a = st.tip().unwrap().block_id;
    let state_a = st.state().unwrap();
    assert_eq!(state_a.height, 105);
    assert_ne!(tip_a, tip_b);
    assert!(st.is_confirmed_txid(&txid_normal).unwrap());
    assert!(!st.is_confirmed_txid(&txid_exit).unwrap());
    assert_txid_index_parity(&st, &[txid_normal, txid_exit]);

    let outcome = st.reorg_to(state101.tip_block_id, tip_b).unwrap();
    assert_eq!(outcome.from_tip, tip_a);
    assert_eq!(outcome.target_tip, tip_b);
    assert_eq!(outcome.rolled_back, 4);
    assert_eq!(outcome.attached, 6);
    assert_eq!(st.tip().unwrap().block_id, tip_b);
    assert_eq!(st.state().unwrap(), state_b, "real-proof branch reorg must be exact");
    assert!(!st.is_confirmed_txid(&txid_normal).unwrap());
    assert!(st.is_confirmed_txid(&txid_exit).unwrap());
    assert_txid_index_parity(&st, &[txid_normal, txid_exit]);
    assert_eq!(st.exit_claim(&txid_exit).unwrap().unwrap().exit_value, 153);
    assert!(st.is_proof_verified(&txid_exit).unwrap());
    assert!(st.block_by_id(&tip_a).unwrap().is_some());
    assert!(st.block_by_id(&tip_b).unwrap().is_some());
    // Both real Normal proofs P1/P2 remain verified on persisted branches.
    assert_eq!(st.verified_proof_records(&txid_normal).unwrap().len(), 2);

    // --- MAX_REGULAR_TXS: 16 accepted statically, 17 rejected. --------------
    st.rollback_to(state101.tip_block_id).unwrap();
    assert_eq!(st.state().unwrap(), state101);
    let dummy_statement = statement_normal.clone();
    let mut dummy_txs = Vec::new();
    for i in 0..16u8 {
        let mut statement = dummy_statement.clone();
        let nf0 = [Val::new((i as u32 * 2 + 1) % Val::ORDER_U32), Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO];
        let nf1 = [Val::new((i as u32 * 2 + 2) % Val::ORDER_U32), Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO];
        statement.nf = [nf0, nf1];
        let mut cm0 = [Val::ZERO; 12];
        cm0[0] = Val::new(1000 + i as u32 * 2);
        let mut cm1 = [Val::ZERO; 12];
        cm1[0] = Val::new(1001 + i as u32 * 2);
        // Statements only need canonical fields for static validation; these
        // copies of real proof bytes are never connected/verified.
        statement.cm_out = [cm0, cm1];
        dummy_txs.push(gram_storage::BlockTransaction {
            statement,
            ct0: ct0_normal,
            ct1: ct1_normal,
            proof: p1_bytes.clone(),
            exit_openings: None,
        });
    }
    let fees16 = 16 * 7u64;
    let cb16 = coinbase_generic(&gp1, 102, fees16, 600_102, 1, None);
    let body16 = st
        .seal_next_block(BlockTemplate {
            timestamp: ts101 + 120,
            nonce: 0,
            coinbase: cb16.clone(),
            transactions: dummy_txs.clone(),
        })
        .expect("16 regular txs statically accepted");
    st.validate_block(&body16).expect("16 txs validate");
    let mut dummy17 = dummy_txs;
    dummy17.push(gram_storage::BlockTransaction {
        statement: {
            let mut s = dummy_statement.clone();
            let mut nf0 = [Val::ZERO; 12];
            nf0[0] = Val::new(9000);
            let mut nf1 = [Val::ZERO; 12];
            nf1[0] = Val::new(9001);
            s.nf = [nf0, nf1];
            let mut cm0 = [Val::ZERO; 12];
            cm0[0] = Val::new(9100);
            let mut cm1 = [Val::ZERO; 12];
            cm1[0] = Val::new(9101);
            s.cm_out = [cm0, cm1];
            s
        },
        ct0: ct0_normal,
        ct1: ct1_normal,
        proof: p1_bytes.clone(),
        exit_openings: None,
    });
    let cb17 = coinbase_generic(&gp1, 102, 17 * 7, 600_117, 1, None);
    assert!(
        st.seal_next_block(BlockTemplate {
            timestamp: ts101 + 120,
            nonce: 0,
            coinbase: cb17,
            transactions: dummy17,
        })
        .is_err(),
        "17 regular txs must be rejected"
    );
}

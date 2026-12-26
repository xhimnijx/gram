//! Honest-witness construction and the `pool_v1` acceptance tests.

#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::panic::AssertUnwindSafe;
use std::sync::{Mutex, OnceLock};

use p3_air::{Air, BaseAir, DebugConstraintBuilder, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear as Val;
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrixView;
use p3_matrix::stack::ViewPair;

use crate::api::{prove_spend_v1, verify_spend_v1};
use crate::circuit::{generate_trace_v1, SpendAir, CM_CHECK_ROW, FEE_CHECK_ROW, NF_CHECK_ROW};
use crate::native::{
    compute_merkle_root_v1, ct_binding_digest_v1, hash_addr_v1, hash_leaf_v1, hash_nf_v1,
    hash_node_v1, hash_note_v1, hash_pool_v1, relation_v1, RelationError, WitnessV1, DEPTH,
};
use crate::types::{StatementV1, MAX_PROOF_V1_BYTES};

// `CT_BYTES_CONST` is defined below as a local re-export to avoid importing
// the native ciphertext length constant in several places.
pub const CT_BYTES_CONST: usize = 1852;

static HEAVY: Mutex<()> = Mutex::new(());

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
    let v = field_seq(seed, N);
    core::array::from_fn(|i| v[i])
}

pub fn value_limbs(v: u64) -> [Val; 4] {
    core::array::from_fn(|k| Val::new(((v >> (16 * k)) & 0xffff) as u32))
}

fn value_from_limbs(limbs: &[Val; 4]) -> u64 {
    let mut v = 0u64;
    for (k, l) in limbs.iter().enumerate() {
        v |= (l.as_canonical_u32() as u64 & 0xffff) << (16 * k);
    }
    v
}

fn base(pos: u32, level: u32) -> u32 {
    if level >= 32 {
        0
    } else {
        pos & !((1u32 << level) - 1)
    }
}

/// Sparse depth-32 tree over `(position, leaf_digest)` entries. Empty slots
/// use the spec's empty leaf/node chain.
struct SparseTree {
    g: [Val; 12],
    nodes: Vec<BTreeMap<u32, [Val; 12]>>,
    empty: Vec<[Val; 12]>,
}

impl SparseTree {
    fn new(g: [Val; 12], leaves: &[(u32, [Val; 12])]) -> Self {
        let mut empty = vec![[Val::ZERO; 12]; DEPTH + 1];
        empty[0] = hash_leaf_v1(&g, &[Val::ZERO; 12]);
        for l in 1..=DEPTH {
            empty[l] = hash_node_v1(&g, (l - 1) as u32, &empty[l - 1], &empty[l - 1]);
        }
        let mut nodes: Vec<BTreeMap<u32, [Val; 12]>> = vec![BTreeMap::new(); DEPTH + 1];
        for (pos, leaf) in leaves {
            nodes[0].insert(*pos, *leaf);
        }
        for l in 1..=32u32 {
            let mut bases = BTreeSet::new();
            for (pos, _) in leaves {
                bases.insert(base(*pos, l));
            }
            for b in bases {
                let left = nodes[(l - 1) as usize]
                    .get(&b)
                    .copied()
                    .unwrap_or(empty[(l - 1) as usize]);
                let right = nodes[(l - 1) as usize]
                    .get(&(b | (1u32 << (l - 1))))
                    .copied()
                    .unwrap_or(empty[(l - 1) as usize]);
                nodes[l as usize].insert(b, hash_node_v1(&g, l - 1, &left, &right));
            }
        }
        Self { g, nodes, empty }
    }

    fn root(&self) -> [Val; 12] {
        self.nodes[32].get(&0).copied().unwrap_or(self.empty[32])
    }

    fn siblings(&self, pos: u32) -> [[Val; 12]; DEPTH] {
        core::array::from_fn(|l| {
            let cur_base = base(pos, l as u32);
            let sibling_base = cur_base ^ (1u32 << l);
            self.nodes[l]
                .get(&sibling_base)
                .copied()
                .unwrap_or(self.empty[l])
        })
    }

    fn root_from(&self, leaf: [Val; 12], pos: u32, siblings: &[[Val; 12]; DEPTH]) -> [Val; 12] {
        let mut cur = leaf;
        for l in 0..DEPTH {
            let bit = (pos >> l) & 1 == 1;
            let (left, right) = if bit {
                (siblings[l], cur)
            } else {
                (cur, siblings[l])
            };
            cur = hash_node_v1(&self.g, l as u32, &left, &right);
        }
        cur
    }
}

pub struct Built {
    pub statement: StatementV1,
    pub witness: WitnessV1,
    pub cm_in: [[Val; 12]; 2],
    pub g: [Val; 12],
}

#[derive(Clone)]
pub struct Spec {
    pub seed: u64,
    pub real: [bool; 2],
    pub v_in: [u64; 2],
    pub v_out: [u64; 2],
    pub fee: u64,
    pub positions: [u32; 2],
}

impl Spec {
    pub fn two_real(seed: u64) -> Self {
        Self {
            seed,
            real: [true, true],
            v_in: [100, 60],
            v_out: [80, 73],
            fee: 7,
            positions: [0x0000_0005, 0x8000_0011],
        }
    }
    pub fn one_real_one_dummy(seed: u64) -> Self {
        Self {
            seed,
            real: [true, false],
            v_in: [60, 0],
            v_out: [40, 13],
            fee: 7,
            positions: [0x0000_0007, 0x8000_0013],
        }
    }
    pub fn two_dummy(seed: u64) -> Self {
        Self {
            seed,
            real: [false, false],
            v_in: [0, 0],
            v_out: [0, 0],
            fee: 1,
            positions: [0x0000_0005, 0x8000_0011],
        }
    }
}

fn normal_ct(seed: u64, which: usize) -> [u8; CT_BYTES_CONST] {
    let mut ct = [0u8; CT_BYTES_CONST];
    let mut x = seed
        .wrapping_add(0x1234_5678_u64.wrapping_mul(which as u64 + 1))
        .wrapping_mul(0x2545_f491_4f6c_dd1d);
    for b in &mut ct {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        *b = (x >> 33) as u8;
    }
    ct
}

pub fn build(spec: &Spec) -> Built {
    let ct0 = normal_ct(spec.seed, 0);
    let ct1 = normal_ct(spec.seed, 1);
    build_with_ct(spec, ct0, ct1)
}

pub fn build_with_ct(
    spec: &Spec,
    ct0: [u8; CT_BYTES_CONST],
    ct1: [u8; CT_BYTES_CONST],
) -> Built {
    let g_chain: [u8; 64] = {
        let vals = field_seq(spec.seed ^ 0xaaaa_5555, 64);
        core::array::from_fn(|i| (vals[i].as_canonical_u32() & 0xff) as u8)
    };
    let g = hash_pool_v1(&g_chain);
    let sk: [[Val; 4]; 2] = core::array::from_fn(|i| val_array(spec.seed + 10 + i as u64));
    let rho_in: [[Val; 4]; 2] = core::array::from_fn(|i| val_array(spec.seed + 20 + i as u64));
    let rcm_in: [[Val; 4]; 2] = core::array::from_fn(|i| val_array(spec.seed + 30 + i as u64));
    let pk_out: [[Val; 12]; 2] = core::array::from_fn(|j| val_array(spec.seed + 40 + j as u64));
    let rho_out: [[Val; 4]; 2] = core::array::from_fn(|j| val_array(spec.seed + 50 + j as u64));
    let rcm_out: [[Val; 4]; 2] = core::array::from_fn(|j| val_array(spec.seed + 60 + j as u64));
    let pk_in: [[Val; 12]; 2] = core::array::from_fn(|i| hash_addr_v1(&g, &sk[i]));
    let v_in: [[Val; 4]; 2] = core::array::from_fn(|i| value_limbs(spec.v_in[i]));
    let v_out: [[Val; 4]; 2] = core::array::from_fn(|i| value_limbs(spec.v_out[i]));
    let cm_in: [[Val; 12]; 2] = core::array::from_fn(|i| {
        hash_note_v1(&g, &v_in[i], &pk_in[i], &rho_in[i], &rcm_in[i])
    });
    let nf: [[Val; 12]; 2] = core::array::from_fn(|i| hash_nf_v1(&g, &sk[i], &rho_in[i]));
    let cm_out: [[Val; 12]; 2] = core::array::from_fn(|j| {
        hash_note_v1(&g, &v_out[j], &pk_out[j], &rho_out[j], &rcm_out[j])
    });

    let leaves: Vec<(u32, [Val; 12])> = (0..2)
        .filter(|i| spec.real[*i])
        .map(|i| (spec.positions[i], hash_leaf_v1(&g, &cm_in[i])))
        .collect();
    let tree = SparseTree::new(g, &leaves);
    let anchor_root = tree.root();
    let mut pos_bits = [[Val::ZERO; DEPTH]; 2];
    let mut siblings = [[[Val::ZERO; 12]; DEPTH]; 2];
    for i in 0..2 {
        for l in 0..DEPTH {
            pos_bits[i][l] = if (spec.positions[i] >> l) & 1 == 1 {
                Val::ONE
            } else {
                Val::ZERO
            };
        }
        if spec.real[i] {
            siblings[i] = tree.siblings(spec.positions[i]);
            assert_eq!(
                tree.root_from(hash_leaf_v1(&g, &cm_in[i]), spec.positions[i], &siblings[i]),
                anchor_root,
                "sparse tree helper must be self-consistent"
            );
        } else {
            // Arbitrary canonical siblings for a dummy input.
            for l in 0..DEPTH {
                siblings[i][l] = val_array(spec.seed + 1000 + (i * 100 + l) as u64);
            }
        }
    }
    let fee_limbs: [Val; 4] = core::array::from_fn(|k| Val::new(((spec.fee >> (16 * k)) & 0xffff) as u32));
    let ct_digest = ct_binding_digest_v1(&g, &ct0, &ct1);
    let statement = StatementV1 {
        g_pool1: g,
        anchor_root,
        nf,
        cm_out,
        fee: spec.fee,
        ct_binding_digest: ct_digest,
    };
    let witness = WitnessV1 {
        g_chain,
        sk,
        rho_in,
        rcm_in,
        pk_in,
        v_in,
        is_dummy: [
            if spec.real[0] { Val::ZERO } else { Val::ONE },
            if spec.real[1] { Val::ZERO } else { Val::ONE },
        ],
        pos_bits,
        siblings,
        pk_out,
        rho_out,
        rcm_out,
        v_out,
        fee: fee_limbs,
        ct: [ct0.to_vec(), ct1.to_vec()],
    };
    Built {
        statement,
        witness,
        cm_in,
        g,
    }
}

pub fn air_check_panics(statement: &StatementV1, witness: &WitnessV1) -> bool {
    let air = SpendAir::new();
    let trace = generate_trace_v1(statement, witness);
    let pv = statement.public_values();
    std::panic::catch_unwind(AssertUnwindSafe(|| {
        p3_air::check_constraints(&air, &trace, &pv);
    }))
    .is_err()
}

/// Evaluate the AIR on exactly one trace row and report whether it has a
/// violated constraint. A full-trace `check_constraints` scan costs tens of
/// seconds; this fast path is enough to show that the AIR rejects a hostile
/// trace at the row where its targeted constraint lives.
pub fn row_has_failure(statement: &StatementV1, witness: &WitnessV1, row: usize) -> bool {
    let air = SpendAir::new();
    let trace = generate_trace_v1(statement, witness);
    let height = trace.height();
    let pv = statement.public_values();
    let rows: Vec<&[Val]> = trace.row_slices().collect();
    let local = rows[row];
    let next = rows[(row + 1) % height];
    let main_pair = ViewPair::new(
        RowMajorMatrixView::new_row(local),
        RowMajorMatrixView::new_row(next),
    );
    let prep_pair = ViewPair::new(
        RowMajorMatrixView::<Val>::new(&[], 0),
        RowMajorMatrixView::<Val>::new(&[], 0),
    );
    let periodic_row = air.periodic_values(row);
    let mut builder = DebugConstraintBuilder::new(
        row,
        main_pair,
        prep_pair,
        &pv,
        Val::from_bool(row == 0),
        Val::from_bool(row == height - 1),
        Val::from_bool(row != height - 1),
        &periodic_row,
    );
    air.eval(&mut builder);
    builder.has_failures()
}

/// Recompute a statement from a (possibly hostile) witness with a chosen
/// anchor and fee. Used to isolate a single failed relation constraint.
pub fn statement_from_witness(
    witness: &WitnessV1,
    anchor_root: [Val; 12],
    fee: u64,
) -> StatementV1 {
    let g = hash_pool_v1(&witness.g_chain);
    let nf = core::array::from_fn(|i| hash_nf_v1(&g, &witness.sk[i], &witness.rho_in[i]));
    let cm_out = core::array::from_fn(|j| {
        hash_note_v1(
            &g,
            &witness.v_out[j],
            &witness.pk_out[j],
            &witness.rho_out[j],
            &witness.rcm_out[j],
        )
    });
    let mut ct0 = [0u8; CT_BYTES_CONST];
    let mut ct1 = [0u8; CT_BYTES_CONST];
    ct0.copy_from_slice(&witness.ct[0]);
    ct1.copy_from_slice(&witness.ct[1]);
    StatementV1 {
        g_pool1: g,
        anchor_root,
        nf,
        cm_out,
        fee,
        ct_binding_digest: ct_binding_digest_v1(&g, &ct0, &ct1),
    }
}

#[test]
fn honest_two_real_satisfies_relation_and_air() {
    let built = build(&Spec::two_real(1));
    relation_v1(&built.statement, &built.witness).expect("honest two-real relation");
    // Full-trace constraint satisfaction is exercised by the real-proof
    // tests; spot-check structurally important rows here.
    for row in [0usize, 191, 352, 416, 4447, NF_CHECK_ROW, CM_CHECK_ROW] {
        assert!(!row_has_failure(&built.statement, &built.witness, row), "row {row}");
    }
}

#[test]
#[ignore]
fn debug_honest_failures() {
    let built = build(&Spec::two_real(1));
    let air = SpendAir::new();
    let trace = generate_trace_v1(&built.statement, &built.witness);
    let pv = built.statement.public_values();
    let report = p3_air::check_all_constraints(&air, &trace, &pv, Some(40));
    println!(
        "total_rows={} constraints_per_row={} failures={}",
        report.total_rows,
        report.total_constraints_per_row,
        report.failures.len()
    );
    for f in &report.failures {
        println!("row={} constraint={}", f.row, f.constraint);
    }
    let row = 416usize;
    let get = |r: usize, c: usize| trace.values[r * crate::circuit::WIDTH + c].as_canonical_u32();
    println!("row416 side(bit0 of path)={} chunk0..12={:?}", get(row, crate::circuit::COL_BITS), (0..12).map(|j| get(row, crate::circuit::COL_CHUNK + j)).collect::<Vec<_>>());
    println!("row416 carry={:?}", (0..12).map(|j| get(row, crate::circuit::COL_CARRY + j)).collect::<Vec<_>>());
}

#[test]
fn honest_one_real_one_dummy_satisfies_relation_and_air() {
    let built = build(&Spec::one_real_one_dummy(2));
    relation_v1(&built.statement, &built.witness).expect("honest one-real relation");
    for row in [0usize, 191, 352, 416, 4447, NF_CHECK_ROW, CM_CHECK_ROW] {
        assert!(!row_has_failure(&built.statement, &built.witness, row), "row {row}");
    }
}

#[test]
fn two_dummy_zero_value_cannot_satisfy_relation_with_fee() {
    let built = build(&Spec::two_dummy(3));
    assert!(relation_v1(&built.statement, &built.witness).is_err());
    assert!(prove_spend_v1(&built.statement, &built.witness).is_err());
    // Conservation fails on the first row.
    assert!(row_has_failure(&built.statement, &built.witness, 0));
}

struct RealFixture {
    built: Built,
    proof_bytes: Vec<u8>,
    proof_bytes_2: Vec<u8>,
}

fn two_real_fixture() -> &'static RealFixture {
    static FIXTURE: OnceLock<RealFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let _guard = HEAVY.lock().unwrap();
        let built = build(&Spec::two_real(11));
        let p1 = prove_spend_v1(&built.statement, &built.witness).expect("prove two-real");
        let b1 = p1.encode();
        let p2 = prove_spend_v1(&built.statement, &built.witness).expect("prove two-real again");
        let b2 = p2.encode();
        println!("production proof bytes: {}", b1.len());
        assert!(b1.len() <= MAX_PROOF_V1_BYTES, "proof is {} bytes", b1.len());
        assert_eq!(validate_bytes(&built.statement, &b1), Ok(()));
        assert_eq!(validate_bytes(&built.statement, &b2), Ok(()));
        assert_ne!(b1, b2, "hiding randomness must make repeated proofs distinct");
        RealFixture {
            built,
            proof_bytes: b1,
            proof_bytes_2: b2,
        }
    })
}

fn validate_bytes(statement: &StatementV1, bytes: &[u8]) -> Result<(), String> {
    let proof = crate::proof::ProofV1::decode(bytes).map_err(|e| e.to_string())?;
    assert_eq!(proof.encode(), bytes, "encoding must be canonical");
    verify_spend_v1(statement, &proof).map_err(|e| e.to_string())
}

#[test]
fn real_two_real_repeat_hiding_and_public_input_mutations() {
    let fx = two_real_fixture();
    let _guard = HEAVY.lock().unwrap();
    let proof = crate::proof::ProofV1::decode(&fx.proof_bytes).unwrap();
    verify_spend_v1(&fx.built.statement, &proof).expect("valid two-real proof");
    let proof2 = crate::proof::ProofV1::decode(&fx.proof_bytes_2).unwrap();
    verify_spend_v1(&fx.built.statement, &proof2).expect("second valid two-real proof");
    assert_ne!(fx.proof_bytes, fx.proof_bytes_2);

    let s = &fx.built.statement;
    let tweak = |x: Val| -> Val { x + Val::ONE };
    let mut mutations: Vec<StatementV1> = Vec::new();
    let mut m = s.clone();
    m.g_pool1[0] = tweak(m.g_pool1[0]);
    mutations.push(m);
    let mut m = s.clone();
    m.anchor_root[3] = tweak(m.anchor_root[3]);
    mutations.push(m);
    let mut m = s.clone();
    m.nf[0][5] = tweak(m.nf[0][5]);
    mutations.push(m);
    let mut m = s.clone();
    m.nf[1][7] = tweak(m.nf[1][7]);
    mutations.push(m);
    let mut m = s.clone();
    m.cm_out[0][2] = tweak(m.cm_out[0][2]);
    mutations.push(m);
    let mut m = s.clone();
    m.cm_out[1][9] = tweak(m.cm_out[1][9]);
    mutations.push(m);
    let mut m = s.clone();
    m.fee = if s.fee == 7 { 8 } else { 7 };
    mutations.push(m);
    let mut m = s.clone();
    m.ct_binding_digest[4] = tweak(m.ct_binding_digest[4]);
    mutations.push(m);
    for (i, m) in mutations.iter().enumerate() {
        assert!(
            verify_spend_v1(m, &proof).is_err(),
            "public input mutation {i} must be rejected"
        );
    }
}

#[test]
fn real_one_real_one_dummy_proves_and_verifies() {
    let _guard = HEAVY.lock().unwrap();
    let built = build(&Spec::one_real_one_dummy(31));
    let proof = prove_spend_v1(&built.statement, &built.witness).expect("prove 1-real+1-dummy");
    let bytes = proof.encode();
    assert!(bytes.len() <= MAX_PROOF_V1_BYTES, "proof is {} bytes", bytes.len());
    let decoded = crate::proof::ProofV1::decode(&bytes).unwrap();
    verify_spend_v1(&built.statement, &decoded).expect("1-real+1-dummy proof must verify");
}

#[test]
fn real_turnstile_exit_ciphertext_binding() {
    let _guard = HEAVY.lock().unwrap();
    let spec = Spec::two_real(41);
    // gram-pow TurnstileExit fixed-slot layout: 16-byte magic, 64-byte
    // opening digest at [16..80), zero tail at [80..], and zero ct1.
    let mut ct0 = [0u8; CT_BYTES_CONST];
    ct0[..16].copy_from_slice(b"GRAM/V0/EXIT\0\0\0\0");
    for (i, b) in ct0[16..80].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(11);
    }
    let ct1 = [0u8; CT_BYTES_CONST];
    assert_eq!(&ct0[..16], b"GRAM/V0/EXIT\0\0\0\0");
    assert!(ct0[80..].iter().all(|b| *b == 0));
    assert!(ct1.iter().all(|b| *b == 0));
    let built = build_with_ct(&spec, ct0, ct1);
    let expected = ct_binding_digest_v1(&built.statement.g_pool1, &ct0, &ct1);
    assert_eq!(built.statement.ct_binding_digest, expected);
    let proof = prove_spend_v1(&built.statement, &built.witness).expect("prove turnstile witness");
    let bytes = proof.encode();
    assert!(bytes.len() <= MAX_PROOF_V1_BYTES, "proof is {} bytes", bytes.len());
    let decoded = crate::proof::ProofV1::decode(&bytes).unwrap();
    verify_spend_v1(&built.statement, &decoded).expect("turnstile-bound proof must verify");
    // Changing a ciphertext byte but keeping the statement must not verify.
    let mut hostile = built.witness.clone();
    hostile.ct[0][100] ^= 1;
    assert!(relation_v1(&built.statement, &hostile).is_err());
}

#[test]
fn hostile_witnesses_fail_relation_and_targeted_air_rows() {
    let base = build(&Spec::two_real(21));
    let p = Val::ORDER_U32 as u64;

    // 1. Non-conserving values: v_in sum 160, v_out sum 154, fee 7.
    {
        let mut w = base.witness.clone();
        w.v_out[1] = value_limbs(74);
        let st = statement_from_witness(&w, base.statement.anchor_root, 7);
        assert!(relation_v1(&st, &w).is_err());
        assert!(row_has_failure(&st, &w, 0));
    }
    // 2. Modular/unsigned wraparound: v_out0 = v_in0 + p, a 31-bit-large value.
    {
        let mut w = base.witness.clone();
        let large = value_from_limbs(&w.v_in[0]) + p;
        w.v_out[0] = value_limbs(large);
        let st = statement_from_witness(&w, base.statement.anchor_root, 7);
        assert!(relation_v1(&st, &w).is_err());
        assert!(row_has_failure(&st, &w, 0));
    }
    // 3. fee = 0.
    {
        let w = base.witness.clone();
        let mut st = base.statement.clone();
        st.fee = 0;
        assert!(relation_v1(&st, &w).is_err());
        assert!(row_has_failure(&st, &w, FEE_CHECK_ROW));
    }
    // 4. fee = 2^32.
    {
        let mut w = base.witness.clone();
        w.fee = [Val::ZERO, Val::ZERO, Val::ONE, Val::ZERO];
        let mut st = base.statement.clone();
        st.fee = 1u64 << 32;
        assert!(relation_v1(&st, &w).is_err());
        assert!(row_has_failure(&st, &w, 0));
    }
    // 5. dummy=1 with a nonzero input value (conservation otherwise holds).
    {
        let mut w = base.witness.clone();
        w.is_dummy[1] = Val::ONE;
        w.v_in[1] = value_limbs(1);
        w.v_out[1] = value_limbs(14);
        let st = statement_from_witness(&w, base.statement.anchor_root, 7);
        assert_eq!(relation_v1(&st, &w), Err(RelationError::DummyValueNonzero { input: 1 }));
        // input 1 root end row = 8831.
        assert!(row_has_failure(&st, &w, 8831));
    }
    // 6. dummy=2 (non-boolean).
    {
        let mut w = base.witness.clone();
        w.is_dummy[0] = Val::new(2);
        assert!(relation_v1(&base.statement, &w).is_err());
        assert!(row_has_failure(&base.statement, &w, 4447));
    }
    // 7. Invalid Merkle sibling.
    {
        let mut w = base.witness.clone();
        w.siblings[0][0][0] += Val::ONE;
        assert!(relation_v1(&base.statement, &w).is_err());
        assert!(row_has_failure(&base.statement, &w, 4447));
    }
    // 8. Non-boolean path bit 2.
    {
        let mut w = base.witness.clone();
        w.pos_bits[0][5] = Val::new(2);
        assert!(relation_v1(&base.statement, &w).is_err());
        // pos[5] at the start of the input-0 node phase (row 384).
        assert!(row_has_failure(&base.statement, &w, 384));
    }
    // 9. Wrong sk: H_NF_0 output no longer matches the public nullifier.
    {
        let mut w = base.witness.clone();
        w.sk[0][0] += Val::ONE;
        assert!(relation_v1(&base.statement, &w).is_err());
        // H_NF_0 block 1 end row = 191.
        assert!(row_has_failure(&base.statement, &w, 191));
    }
    // 10. nf_0 == nf_1.
    {
        let b = build(&Spec::one_real_one_dummy(22));
        let mut w = b.witness.clone();
        w.sk[1] = w.sk[0];
        w.rho_in[1] = w.rho_in[0];
        let mut st = b.statement.clone();
        st.nf[1] = st.nf[0];
        assert!(relation_v1(&st, &w).is_err());
        assert!(row_has_failure(&st, &w, NF_CHECK_ROW));
    }
    // 11. cm_out_0 == cm_out_1 (conservation and inputs otherwise honest).
    {
        let mut s = Spec::two_real(23);
        s.v_in = [100, 67];
        s.v_out = [80, 80];
        let b = build(&s);
        let mut w = b.witness.clone();
        w.pk_out[1] = w.pk_out[0];
        w.rho_out[1] = w.rho_out[0];
        w.rcm_out[1] = w.rcm_out[0];
        let st = statement_from_witness(&w, b.statement.anchor_root, 7);
        assert_eq!(st.cm_out[0], st.cm_out[1]);
        assert!(relation_v1(&st, &w).is_err());
        assert!(row_has_failure(&st, &w, CM_CHECK_ROW));
    }
}

#[test]
fn canonical_proof_codec_malformed_inputs_are_clean_errors() {
    let fx = two_real_fixture();
    let _guard = HEAVY.lock().unwrap();
    let bytes = &fx.proof_bytes;
    let len = bytes.len();
    // Round-trip is canonical for the real proof.
    let proof = crate::proof::ProofV1::decode(bytes).expect("decode real proof");
    assert_eq!(&proof.encode(), bytes);
    assert!(len <= MAX_PROOF_V1_BYTES);

    // Header: empty, wrong magic, wrong version, oversized declared length.
    assert!(crate::proof::ProofV1::decode(&[]).is_err());
    let mut m = bytes.clone();
    m[0] ^= 1;
    assert!(crate::proof::ProofV1::decode(&m).is_err());
    let mut m = bytes.clone();
    m[8] = 2;
    assert!(crate::proof::ProofV1::decode(&m).is_err());
    let mut m = bytes.clone();
    m[9..13].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(crate::proof::ProofV1::decode(&m).is_err());
    // Too-long input is rejected before parsing.
    let long = vec![0u8; MAX_PROOF_V1_BYTES + 1];
    assert!(crate::proof::ProofV1::decode(&long).is_err());

    // Truncations at header boundaries and a grid across the whole encoding.
    let mut cuts: Vec<usize> = (0..=13).collect();
    cuts.extend((0..160).map(|i| i * len / 160));
    cuts.extend([len - 1, len - 2, len - 13, len / 2]);
    for cut in cuts {
        if cut < len {
            assert!(
                crate::proof::ProofV1::decode(&bytes[..cut]).is_err(),
                "truncation at {cut} must be rejected"
            );
        }
    }
    // Trailing bytes.
    for extra in [1usize, 2, 3, 7, 64, 1000] {
        let mut v = bytes.clone();
        v.extend(std::iter::repeat_n(0xA5u8, extra));
        assert!(crate::proof::ProofV1::decode(&v).is_err());
    }

    // Non-canonical field words at the first payload field (ood_pow_witness).
    for bad in [Val::ORDER_U32, u32::MAX, 0x8000_0000] {
        let mut m = bytes.clone();
        m[17..21].copy_from_slice(&bad.to_le_bytes());
        assert!(crate::proof::ProofV1::decode(&m).is_err(), "word {bad:#x}");
    }
    // Forged huge counts at known vector count offsets:
    // header 13, degree 4, ood 4, trace cap 64, quotient cap 64,
    // random presence 1, random cap 64 => trace_local count offset 214.
    // trace_next count at 2299, quotient outer count at 4384, random count
    // at 4901, hidden rounds count at 4969.
    let count_offsets = [214usize, 2299, 4384, 4901, 4969];
    for off in count_offsets {
        let mut m = bytes.clone();
        m[off..off + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(crate::proof::ProofV1::decode(&m).is_err(), "huge count at {off}");
    }
    // Wrong (but small) count at trace_local.
    let mut m = bytes.clone();
    m[214..218].copy_from_slice(&129u32.to_le_bytes());
    assert!(crate::proof::ProofV1::decode(&m).is_err());

    // Bit flips across the entire encoding: decode must never panic; if a
    // flip still decodes as a well-formed proof, verification must fail.
    for i in 0..128 {
        let pos = (i * len) / 128 + (i % 5);
        if pos >= len {
            continue;
        }
        let mut m = bytes.clone();
        m[pos] ^= 1 << (i % 8);
        let decoded = std::panic::catch_unwind(|| crate::proof::ProofV1::decode(&m));
        assert!(decoded.is_ok(), "decode panicked on flip at {pos}");
        if let Ok(Ok(p)) = decoded {
            assert!(
                verify_spend_v1(&fx.built.statement, &p).is_err(),
                "tampered proof (bit flip at {pos}) verified"
            );
        }
    }
}

fn peak_rss_mb() -> f64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            if let Some(kb) = rest.split_whitespace().next().and_then(|v| v.parse::<f64>().ok()) {
                return kb / 1024.0;
            }
        }
    }
    0.0
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

#[test]
fn security_breakdown_meets_floor() {
    let sec = crate::security::security_report();
    println!(
        "constraints={} max_degree={} chunks={} batched={} conjectured={} proven_udr={} proven_ldr={} proven={}",
        sec.num_constraints,
        sec.max_constraint_degree,
        sec.num_quotient_chunks,
        sec.num_batched_functions,
        sec.conjectured_bits,
        sec.proven_unique_decoding_bits,
        sec.proven_list_decoding_bits,
        sec.proven_bits
    );
    assert!(sec.conjectured_bits >= 100, "conjectured {} < 100", sec.conjectured_bits);
    assert_eq!(sec.num_quotient_chunks, crate::proof::EXPECTED_QUOTIENT_CHUNKS);
    assert_eq!(sec.max_constraint_degree, 4);
}

/// Release benchmark: five independent prove+verify runs on the production
/// 2-real witness, printing rows/cols/proof bytes/median times/peak RSS and
/// the full p3-security breakdown.
#[test]
#[ignore]
fn benchmark_five_runs() {
    use std::time::Instant;
    let _guard = HEAVY.lock().unwrap();
    let built = build(&Spec::two_real(131));
    let air = crate::circuit::SpendAir::new();
    let _ = air;
    let rows = crate::circuit::TRACE_HEIGHT;
    let cols = crate::circuit::WIDTH;
    let mut prove_ms = Vec::new();
    let mut verify_ms = Vec::new();
    let mut sizes = Vec::new();
    for run in 0..5 {
        let t0 = Instant::now();
        let proof = prove_spend_v1(&built.statement, &built.witness).expect("bench prove");
        let prove_elapsed = t0.elapsed().as_secs_f64() * 1000.0;
        let bytes = proof.encode();
        let t1 = Instant::now();
        let decoded = crate::proof::ProofV1::decode(&bytes).expect("bench decode");
        verify_spend_v1(&built.statement, &decoded).expect("bench verify");
        let verify_elapsed = t1.elapsed().as_secs_f64() * 1000.0;
        println!(
            "bench run={} rows={} cols={} proof_bytes={} prove_ms={:.1} verify_ms={:.1} peak_rss_mb={:.1}",
            run,
            rows,
            cols,
            bytes.len(),
            prove_elapsed,
            verify_elapsed,
            peak_rss_mb()
        );
        sizes.push(bytes.len());
        prove_ms.push(prove_elapsed);
        verify_ms.push(verify_elapsed);
    }
    println!(
        "SUMMARY rows={} cols={} proof_bytes={} median_prove_ms={:.1} median_verify_ms={:.1} peak_rss_mb={:.1}",
        rows,
        cols,
        sizes[0],
        median(prove_ms),
        median(verify_ms),
        peak_rss_mb()
    );
    let sec = crate::security::security_report();
    println!(
        "p3-security constraints={} max_degree={} quotient_chunks={} batched_functions={} conjectured_bits={} proven_unique_bits={} proven_list_bits={} proven_bits={}",
        sec.num_constraints,
        sec.max_constraint_degree,
        sec.num_quotient_chunks,
        sec.num_batched_functions,
        sec.conjectured_bits,
        sec.proven_unique_decoding_bits,
        sec.proven_list_decoding_bits,
        sec.proven_bits
    );
    for t in &sec.conjectured_terms {
        println!(
            "CONJECTURED {} {} {:.2}",
            t.label,
            t.component.unwrap_or("-"),
            t.bits
        );
    }
    for t in &sec.proven_udr_terms {
        println!("PROVEN_UDR {} {} {:.2}", t.label, t.component.unwrap_or("-"), t.bits);
    }
    for t in &sec.proven_ldr_terms {
        println!("PROVEN_LDR {} {} {:.2}", t.label, t.component.unwrap_or("-"), t.bits);
    }
}

#[test]
#[ignore]
fn debug_proof_structure() {
    let _guard = HEAVY.lock().unwrap();
    let built = build(&Spec::two_real(131));
    let proof = prove_spend_v1(&built.statement, &built.witness).expect("prove");
    let bytes = proof.encode();
    println!("encoded bytes = {}", bytes.len());
    let p = proof.inner();
    println!(
        "caps trace={} quotient={} random={:?}",
        p.commitments.trace.num_roots(),
        p.commitments.quotient_chunks.num_roots(),
        p.commitments.random.as_ref().map(|c| c.num_roots())
    );
    let ov = &p.opened_values;
    println!(
        "opened trace_local={} trace_next={:?} quotient_chunks={:?} random={:?} preprocessed={}",
        ov.trace_local.len(),
        ov.trace_next.as_ref().map(|v| v.len()),
        ov.quotient_chunks.iter().map(|c| c.len()).collect::<Vec<_>>(),
        ov.random.as_ref().map(|v| v.len()),
        ov.preprocessed.is_some()
    );
    let (hidden, fri) = &p.opening_proof;
    println!(
        "hidden rounds={} shapes={:?}",
        hidden.len(),
        hidden
            .iter()
            .map(|r| r.iter().map(|m| m.iter().map(|pt| pt.len()).collect::<Vec<_>>()).collect::<Vec<_>>())
            .collect::<Vec<_>>()
    );
    println!(
        "fri commit_commits={} cap_lens={:?} pow={} final_poly={}",
        fri.commit_phase_commits.len(),
        fri.commit_phase_commits.iter().map(|c| c.num_roots()).collect::<Vec<_>>(),
        fri.commit_pow_witnesses.len(),
        fri.final_poly.len()
    );
    for (i, b) in fri.input_openings.iter().enumerate() {
        println!(
            "input_openings[{i}] queries={} matrices_lens={:?} widths={:?} salts={:?} pruned={}",
            b.opened_values.len(),
            b.opened_values.iter().map(|q| q.len()).collect::<Vec<_>>(),
            b.opened_values[0].iter().map(|r| r.len()).collect::<Vec<_>>(),
            b.opening_proof.0.iter().map(|q| q.iter().map(|s| s.len()).collect::<Vec<_>>()).collect::<Vec<_>>(),
            b.opening_proof.1.sibling_hashes.len()
        );
    }
    for (i, o) in fri.commit_phase_openings.iter().enumerate() {
        println!(
            "commit_openings[{i}] queries={} sibling_lens={:?} salt_shapes={:?} pruned={}",
            o.sibling_values.len(),
            o.sibling_values.iter().map(|v| v.len()).collect::<Vec<_>>(),
            o.opening_proof.0.iter().map(|q| q.iter().map(|s| s.len()).collect::<Vec<_>>()).collect::<Vec<_>>(),
            o.opening_proof.1.sibling_hashes.len()
        );
    }
    let _ = (bytes, p, ov, hidden, fri);
}

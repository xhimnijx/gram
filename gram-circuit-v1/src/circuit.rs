//! The `pool_v1` AIR and its deterministic trace generator.
//!
//! Trace layout: 386 sponge absorb blocks, each 32 rows of 31 textbook
//! Poseidon1-24 round transitions plus one output row. Rows are ordered as
//! H_POOL(2), then for each input H_ADDR(2), H_NF(2), H_NOTE_in(3),
//! H_LEAF(2), H_NODE x32 levels(128), then H_NOTE_out x2(6), then H_CT(104).
//! After the 12352 block rows come 24 limb-decomposition rows (20 witness
//! value/fee limbs plus 4 conserved sum limbs) and three inverse-check rows;
//! the remaining rows are unconstrained padding.

use std::collections::BTreeMap;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear as Val;
use p3_matrix::dense::RowMajorMatrix;

use crate::native::{
    ct_binding_digest_v1, dense_mds, hash_addr_v1, hash_leaf_v1, hash_node_v1, hash_note_v1,
    pack_bytes_v1, textbook_round, WitnessV1, CT_BYTES, HALF_FULL_ROUNDS, H_ADDR, H_CT,
    H_LEAF, H_NF, H_NODE, H_NOTE, H_POOL, PARTIAL_ROUNDS, ROUND_CONSTANTS,
};
use crate::types::{
    StatementV1, PV_ANCHOR, PV_CMOUT0, PV_CMOUT1, PV_CT_DIGEST, PV_FEE, PV_GP, PV_NF0, PV_NF1,
    PUBLIC_VALUES,
};

pub const TRACE_LOG_HEIGHT: usize = 14;
pub const TRACE_HEIGHT: usize = 1 << TRACE_LOG_HEIGHT;
pub const BLOCK_ROWS: usize = 32;
pub const NUM_ROUNDS: usize = 31;
pub const NUM_BLOCKS: usize = 386;
pub const LIMB_BASE: usize = NUM_BLOCKS * BLOCK_ROWS; // 12352
pub const NUM_VALUE_LIMB_ROWS: usize = 20;
pub const NUM_LIMB_ROWS: usize = 24;
pub const NF_CHECK_ROW: usize = LIMB_BASE + NUM_LIMB_ROWS; // 12376
pub const CM_CHECK_ROW: usize = NF_CHECK_ROW + 1; // 12377

// ----------------------------- main columns -----------------------------
pub const COL_STATE: usize = 0; // 24
pub const COL_CHUNK: usize = 24; // 12
pub const COL_LANE: usize = 36; // 12
pub const COL_BITS: usize = 48; // 24
pub const COL_CARRY: usize = 72; // 12
pub const COL_VIN: usize = 84; // 8
pub const COL_VOUT: usize = 92; // 8
pub const COL_SK: usize = 100; // 4 (shared across input regions via gated constancy)
pub const COL_RHO: usize = 104; // 4 (shared across input regions)
pub const COL_CIN: usize = 108; // 3
pub const COL_CT: usize = 111; // 3
pub const COL_CF: usize = 114; // 3
pub const COL_CARRY_FLAGS_END: usize = COL_CF + 2; // 116: all 9 add carries
pub const COL_SEL: usize = 117; // 12 (also the top 8 path-bit shift-register lanes in node phases)
pub const COL_DINV: usize = 129; // 1 (distinctness + fee nonzero inverse)
pub const WIDTH: usize = 130;

const _: () = assert!(COL_STATE == 0 && COL_CARRY + 12 == COL_VIN && WIDTH == COL_DINV + 1);

/// Column of the j-th (0..16) non-fee limb value: VIN(8), VOUT(8).
/// Fee limbs j=16..20 are public values and are read from the public slice.
pub const fn limb_wire_col(j: usize) -> usize {
    if j < 8 {
        COL_VIN + j
    } else {
        COL_VOUT + (j - 8)
    }
}

// -------------------------- periodic columns ----------------------------
pub const P_BLOCK_START: usize = 0;
pub const P_BLOCK_END: usize = 1;
pub const P_ROUND_ROW: usize = 2;
pub const P_ROUND_FULL: usize = 3;
pub const P_RC: usize = 4; // 24: 4..28
pub const P_HASH_NEXT: usize = 28;
pub const P_CONT_NEXT: usize = 29;
pub const P_NEXT_TAG: usize = 30;
pub const P_NEXT_COUNT: usize = 31;
pub const P_GP_PREFIX_START: usize = 32;
pub const P_POOL_END: usize = 33;
pub const P_NF0_END: usize = 34;
pub const P_NF1_END: usize = 35;
pub const P_CMOUT0_END: usize = 36;
pub const P_CMOUT1_END: usize = 37;
pub const P_CT_END: usize = 38;
pub const P_LANE_VALID: usize = 39; // 12: 39..51
pub const P_CHUNK_ONE: usize = 51;
pub const P_NODE_B1: usize = 52;
pub const P_NODE_B2: usize = 53;
pub const P_NODE_B3: usize = 54;
pub const P_NODE_LEVEL: usize = 55;
pub const P_ROOT0_END: usize = 56;
pub const P_ROOT1_END: usize = 57;
pub const P_CARRY_LOAD: usize = 58;
pub const P_CARRY_HOLD: usize = 59;
pub const P_POS_SHIFT: usize = 60;
pub const P_PACK_LOAD: usize = 61;
pub const P_PACK_SHIFT: usize = 62;
pub const P_PACK_CHECK24: usize = 63;
pub const P_PACK_CHECK8: usize = 64;
pub const P_LIMB_CHECK: usize = 65;
pub const P_LIMB_SEL: usize = 66; // 20: 66..86
pub const P_NF_CHECK_ROW: usize = 86;
pub const P_CM_CHECK_ROW: usize = 87;
pub const P_HADDR_B1: usize = 88; // 2
pub const P_HNF_B1: usize = 90; // 2
pub const P_HNOTE_IN_B1: usize = 92; // 2
pub const P_HNOTE_IN_B2: usize = 94; // 2
pub const P_HNOTE_OUT_B1: usize = 96; // 2
pub const P_HLEAF_B1: usize = 98; // 2
pub const P_IN_INPUT0: usize = 100;
pub const P_IN_INPUT1: usize = 101;
pub const P_FEE_CHECK_ROW: usize = 102;
pub const P_SIDE_HOLD: usize = 103;
pub const P_SUM_SEL: usize = 104; // 4: conserved-sum limb selectors
pub const NUM_PERIODIC: usize = 108;
pub const FEE_CHECK_ROW: usize = CM_CHECK_ROW + 1; // 12378

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HashRef {
    Pool,
    Addr(u8),
    Nf(u8),
    NoteIn(u8),
    Leaf(u8),
    Node(u8, u8),
    NoteOut(u8),
    Ct,
}

impl HashRef {
    pub const fn tag(self) -> u32 {
        match self {
            HashRef::Pool => H_POOL,
            HashRef::Addr(_) => H_ADDR,
            HashRef::Nf(_) => H_NF,
            HashRef::NoteIn(_) | HashRef::NoteOut(_) => H_NOTE,
            HashRef::Leaf(_) => H_LEAF,
            HashRef::Node(_, _) => H_NODE,
            HashRef::Ct => H_CT,
        }
    }

    pub const fn count(self) -> usize {
        match self {
            HashRef::Pool => 23,
            HashRef::Addr(_) => 16,
            HashRef::Nf(_) => 20,
            HashRef::NoteIn(_) | HashRef::NoteOut(_) => 36,
            HashRef::Leaf(_) => 24,
            HashRef::Node(_, _) => 37,
            HashRef::Ct => 1248,
        }
    }

    pub const fn blocks(self) -> usize {
        self.count().div_ceil(12)
    }

    pub const fn is_node(self) -> bool {
        matches!(self, HashRef::Node(_, _))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackLane {
    None,
    Full24,
    Single8,
}

#[derive(Clone, Debug)]
pub struct Block {
    pub hash: HashRef,
    pub block: usize,
    pub pack: [PackLane; 12],
}

pub struct Program {
    pub blocks: Vec<Block>,
    pub periodic: Vec<Vec<Val>>,
    pub load: Vec<bool>,
    pub node_start: [usize; 2],
    pub root_end: [usize; 2],
}

fn push_hash(blocks: &mut Vec<Block>, hash: HashRef) {
    for block in 0..hash.blocks() {
        let mut pack = [PackLane::None; 12];
        match hash {
            HashRef::Pool => {
                if block == 0 {
                    pack = [PackLane::Full24; 12];
                } else if block == 1 {
                    for j in 0..9 {
                        pack[j] = PackLane::Full24;
                    }
                    pack[9] = PackLane::Single8;
                }
            }
            HashRef::Ct if block >= 1 => {
                for j in 0..12 {
                    let idx = (block - 1) * 12 + j;
                    pack[j] = if idx == 617 || idx == 1235 {
                        PackLane::Single8
                    } else {
                        PackLane::Full24
                    };
                }
            }
            _ => {}
        }
        blocks.push(Block { hash, block, pack });
    }
}

/// Build the fixed block schedule and all public periodic columns.
pub fn build_program() -> Program {
    let mut blocks = Vec::with_capacity(NUM_BLOCKS);
    push_hash(&mut blocks, HashRef::Pool);
    for i in 0..2u8 {
        push_hash(&mut blocks, HashRef::Addr(i));
        push_hash(&mut blocks, HashRef::Nf(i));
        push_hash(&mut blocks, HashRef::NoteIn(i));
        push_hash(&mut blocks, HashRef::Leaf(i));
        for level in 0..32u8 {
            push_hash(&mut blocks, HashRef::Node(i, level));
        }
    }
    for j in 0..2u8 {
        push_hash(&mut blocks, HashRef::NoteOut(j));
    }
    push_hash(&mut blocks, HashRef::Ct);
    assert_eq!(blocks.len(), NUM_BLOCKS);

    let mut periodic = vec![vec![Val::ZERO; TRACE_HEIGHT]; NUM_PERIODIC];
    let mut load = vec![false; TRACE_HEIGHT];
    let mut node_start = [0usize; 2];
    let mut root_end = [0usize; 2];

    for (bi, blk) in blocks.iter().enumerate() {
        let h = blk.hash;
        let r0 = bi * BLOCK_ROWS;
        let r1 = r0 + BLOCK_ROWS - 1;
        let i = match h {
            HashRef::Addr(i) | HashRef::Nf(i) | HashRef::NoteIn(i) | HashRef::Leaf(i)
            | HashRef::Node(i, _) => i as usize,
            HashRef::NoteOut(j) => j as usize,
            _ => 0,
        };

        periodic[P_BLOCK_START][r0] = Val::ONE;
        periodic[P_BLOCK_END][r1] = Val::ONE;
        for j in 0..NUM_ROUNDS {
            let r = r0 + j;
            periodic[P_ROUND_ROW][r] = Val::ONE;
            let full = j < HALF_FULL_ROUNDS || j >= HALF_FULL_ROUNDS + PARTIAL_ROUNDS;
            if full {
                periodic[P_ROUND_FULL][r] = Val::ONE;
            }
            for k in 0..24 {
                periodic[P_RC + k][r] = ROUND_CONSTANTS[j][k];
            }
        }
        if blk.block == 0 {
            if h != HashRef::Pool {
                periodic[P_GP_PREFIX_START][r0] = Val::ONE;
            }
            if r0 > 0 {
                periodic[P_HASH_NEXT][r0 - 1] = Val::ONE;
                periodic[P_NEXT_TAG][r0 - 1] = Val::new(h.tag());
                periodic[P_NEXT_COUNT][r0 - 1] = Val::new(h.count() as u32);
            }
        } else {
            periodic[P_CONT_NEXT][r0 - 1] = Val::ONE;
        }
        let remaining = h.count().saturating_sub(12 * blk.block);
        for j in 0..12 {
            if j < remaining {
                periodic[P_LANE_VALID + j][r0] = Val::ONE;
            }
        }
        let mut any_pack = false;
        for j in 0..12 {
            match blk.pack[j] {
                PackLane::None => {}
                PackLane::Full24 => {
                    any_pack = true;
                    periodic[P_PACK_CHECK24][r0 + 1 + j] = Val::ONE;
                }
                PackLane::Single8 => {
                    any_pack = true;
                    periodic[P_PACK_CHECK8][r0 + 1 + j] = Val::ONE;
                }
            }
        }
        if any_pack {
            periodic[P_PACK_LOAD][r0] = Val::ONE;
            for j in 1..=11 {
                periodic[P_PACK_SHIFT][r0 + j] = Val::ONE;
            }
        }

        match h {
            HashRef::Pool => {
                if blk.block == 1 {
                    periodic[P_CHUNK_ONE][r0] = Val::ONE;
                    periodic[P_POOL_END][r1] = Val::ONE;
                }
            }
            HashRef::Addr(_) => {
                if blk.block == 1 {
                    periodic[P_HADDR_B1 + i][r0] = Val::ONE;
                    load[r1] = true;
                }
            }
            HashRef::Nf(_) => {
                if blk.block == 1 {
                    periodic[P_HNF_B1 + i][r0] = Val::ONE;
                    periodic[if i == 0 { P_NF0_END } else { P_NF1_END }][r1] = Val::ONE;
                }
            }
            HashRef::NoteIn(_) => {
                if blk.block == 1 {
                    periodic[P_HNOTE_IN_B1 + i][r0] = Val::ONE;
                }
                if blk.block == 2 {
                    periodic[P_HNOTE_IN_B2 + i][r0] = Val::ONE;
                    load[r1] = true;
                }
            }
            HashRef::Leaf(_) => {
                if blk.block == 1 {
                    periodic[P_HLEAF_B1 + i][r0] = Val::ONE;
                    load[r1] = true;
                }
            }
            HashRef::Node(inp, level) => {
                let i = inp as usize;
                match blk.block {
                    0 => {
                        if level == 0 {
                            node_start[i] = r0;
                        }
                        // Side bit (COL_BITS[0]) must stay fixed from block1
                        // through block3 starts of every node hash.
                        for r in (r0 + 32)..=(r0 + 96) {
                            periodic[P_SIDE_HOLD][r] = Val::ONE;
                        }
                    }
                    1 => {
                        periodic[P_NODE_B1][r0] = Val::ONE;
                        periodic[P_NODE_LEVEL][r0] = Val::new(level as u32);
                    }
                    2 => periodic[P_NODE_B2][r0] = Val::ONE,
                    3 => {
                        periodic[P_NODE_B3][r0] = Val::ONE;
                        if level < 31 {
                            load[r1] = true;
                            periodic[P_POS_SHIFT][r1] = Val::ONE;
                        } else {
                            periodic[if i == 0 { P_ROOT0_END } else { P_ROOT1_END }][r1] = Val::ONE;
                            root_end[i] = r1;
                        }
                    }
                    _ => {}
                }
            }
            HashRef::NoteOut(out) => {
                let j = out as usize;
                if blk.block == 1 {
                    periodic[P_HNOTE_OUT_B1 + j][r0] = Val::ONE;
                }
                if blk.block == 2 {
                    periodic[if j == 0 { P_CMOUT0_END } else { P_CMOUT1_END }][r1] = Val::ONE;
                }
            }
            HashRef::Ct => {
                if blk.block == 103 {
                    periodic[P_CT_END][r1] = Val::ONE;
                }
            }
        }
    }

    let load_rows: Vec<usize> = (0..TRACE_HEIGHT).filter(|r| load[*r]).collect();
    let first = *load_rows.first().expect("load rows");
    let last = *load_rows.last().expect("load rows");
    for &r in &load_rows {
        periodic[P_CARRY_LOAD][r] = Val::ONE;
    }
    // Hold the carried digest through Node(1,31)'s block starts (rows
    // 8704..8830), but not across the transition into the next hash region
    // at row 8831.
    let hold_end = root_end[1].saturating_sub(1);
    assert!(hold_end >= last);
    for r in first..=hold_end {
        if !load[r] {
            periodic[P_CARRY_HOLD][r] = Val::ONE;
        }
    }
    for j in 0..NUM_LIMB_ROWS {
        periodic[P_LIMB_CHECK][LIMB_BASE + j] = Val::ONE;
    }
    for j in 0..NUM_VALUE_LIMB_ROWS {
        periodic[P_LIMB_SEL + j][LIMB_BASE + j] = Val::ONE;
    }
    for k in 0..4 {
        periodic[P_SUM_SEL + k][LIMB_BASE + NUM_VALUE_LIMB_ROWS + k] = Val::ONE;
    }
    periodic[P_NF_CHECK_ROW][NF_CHECK_ROW] = Val::ONE;
    periodic[P_CM_CHECK_ROW][CM_CHECK_ROW] = Val::ONE;
    periodic[P_FEE_CHECK_ROW][FEE_CHECK_ROW] = Val::ONE;

    // Shared sk/rho wire columns are constant inside each input's hash region.
    let mut input_start = [usize::MAX; 2];
    let mut input_end = [0usize; 2];
    for (bi, blk) in blocks.iter().enumerate() {
        let r0 = bi * BLOCK_ROWS;
        match blk.hash {
            HashRef::Addr(i) if blk.block == 0 => input_start[i as usize] = r0,
            HashRef::Node(i, 31) if blk.block == 3 => input_end[i as usize] = r0 + BLOCK_ROWS - 1,
            _ => {}
        }
    }
    for i in 0..2 {
        let sel = if i == 0 { P_IN_INPUT0 } else { P_IN_INPUT1 };
        for r in input_start[i]..input_end[i] {
            periodic[sel][r] = Val::ONE;
        }
    }

    // Structural invariant: every selector that reads COL_CARRY must sit on
    // a row whose carry value was established by a load or held from the
    // previous row.
    let carry_readers = [
        P_NODE_B1,
        P_NODE_B2,
        P_NODE_B3,
        P_HNOTE_IN_B1,
        P_HNOTE_IN_B1 + 1,
        P_HNOTE_IN_B2,
        P_HNOTE_IN_B2 + 1,
        P_HLEAF_B1,
        P_HLEAF_B1 + 1,
    ];
    for r in 0..TRACE_HEIGHT {
        for &sel in &carry_readers {
            if periodic[sel][r] != Val::ZERO {
                assert!(r > 0, "carry reader at row 0: selector {sel}");
                assert!(
                    periodic[P_CARRY_LOAD][r - 1] != Val::ZERO
                        || periodic[P_CARRY_HOLD][r - 1] != Val::ZERO,
                    "carry reader {sel} at row {r} lacks load/hold on row {}",
                    r - 1
                );
            }
        }
    }
    assert!(
        periodic[P_CARRY_HOLD][root_end[1]] == Val::ZERO,
        "carry hold must not extend into the transition out of the root region"
    );

    Program {
        blocks,
        periodic,
        load,
        node_start,
        root_end,
    }
}

/// Production AIR. Holds the public periodic-column table and dense MDS.
pub struct SpendAir {
    mds: [[Val; 24]; 24],
}

impl SpendAir {
    pub fn new() -> Self {
        Self { mds: dense_mds() }
    }
}

impl Default for SpendAir {
    fn default() -> Self {
        Self::new()
    }
}

impl BaseAir<Val> for SpendAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn num_public_values(&self) -> usize {
        PUBLIC_VALUES
    }

    fn num_periodic_columns(&self) -> usize {
        NUM_PERIODIC
    }

    fn periodic_columns(&self) -> std::borrow::Cow<'_, [Vec<Val>]> {
        std::borrow::Cow::Owned(build_program().periodic)
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for SpendAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local_v: Vec<AB::Var> = main.current_slice().to_vec();
        let next_v: Vec<AB::Var> = main.next_slice().to_vec();
        let per: Vec<AB::PeriodicVar> = builder.periodic_values().to_vec();
        let pubv: Vec<AB::PublicVar> = builder.public_values().to_vec();
        assert_eq!(local_v.len(), WIDTH);
        assert_eq!(next_v.len(), WIDTH);
        assert_eq!(per.len(), NUM_PERIODIC);
        assert_eq!(pubv.len(), PUBLIC_VALUES);
        let c: [AB::Expr; WIDTH] = core::array::from_fn(|i| local_v[i].into());
        let n: [AB::Expr; WIDTH] = core::array::from_fn(|i| next_v[i].into());
        let pe = |i: usize| -> AB::Expr { per[i].into() };
        let pv = |i: usize| -> AB::Expr { pubv[i].into() };
        let one = AB::Expr::ONE;

        // A. Constant-across-trace witness columns: VIN/VOUT and carry adds.
        for col in (COL_VIN..=COL_VOUT + 7).chain(COL_CIN..=COL_CARRY_FLAGS_END) {
            builder.assert_zero(n[col].clone() - c[col].clone());
        }
        // Shared sk/rho columns are constant inside each input's hash region.
        for j in 0..4 {
            for region in [P_IN_INPUT0, P_IN_INPUT1] {
                builder.assert_zero(
                    pe(region) * (n[COL_SK + j].clone() - c[COL_SK + j].clone()),
                );
                builder.assert_zero(
                    pe(region) * (n[COL_RHO + j].clone() - c[COL_RHO + j].clone()),
                );
            }
        }

        // B. Booleanity: bits, distinct selectors, add carries. (BITS/SEL also
        // hold the 32 path bits during node phases, so they are covered here.)
        for k in 0..24 {
            let b = c[COL_BITS + k].clone();
            builder.assert_zero(b.clone() * (one.clone() - b));
        }
        for k in 0..12 {
            let b = c[COL_SEL + k].clone();
            builder.assert_zero(b.clone() * (one.clone() - b));
        }
        for col in COL_CIN..=COL_CARRY_FLAGS_END {
            let b = c[col].clone();
            builder.assert_zero(b.clone() * (one.clone() - b));
        }

        // C. Fee constraints (fee limbs are public values).
        builder.assert_zero(pv(PV_FEE + 2));
        builder.assert_zero(pv(PV_FEE + 3));
        // Fee nonzero: one-hot SEL[0]/SEL[1] picks the nonzero low limb.
        // This covers fees p and 2p, whose 32-bit value is 0 in the field.
        let s0 = c[COL_SEL].clone();
        let s1 = c[COL_SEL + 1].clone();
        builder.assert_zero(
            pe(P_FEE_CHECK_ROW) * (s0.clone() + s1.clone() - one.clone()),
        );
        let fee_limb = s0 * pv(PV_FEE) + s1 * pv(PV_FEE + 1);
        builder.assert_zero(
            pe(P_FEE_CHECK_ROW) * (fee_limb * c[COL_DINV].clone() - one.clone()),
        );

        // D. Conservation (exact limb addition, top carries omitted => zero).
        let base = Val::new(65_536);
        for k in 0..4 {
            let mut lhs = c[COL_VIN + k].clone() + c[COL_VIN + 4 + k].clone();
            if k > 0 {
                lhs = lhs + c[COL_CIN + k - 1].clone();
            }
            if k < 3 {
                lhs = lhs - c[COL_CIN + k].clone() * base;
            }
            let mut tmp = c[COL_VOUT + k].clone() + c[COL_VOUT + 4 + k].clone();
            if k > 0 {
                tmp = tmp + c[COL_CT + k - 1].clone();
            }
            if k < 3 {
                tmp = tmp - c[COL_CT + k].clone() * base;
            }
            let mut rhs = tmp + pv(PV_FEE + k);
            if k > 0 {
                rhs = rhs + c[COL_CF + k - 1].clone();
            }
            if k < 3 {
                rhs = rhs - c[COL_CF + k].clone() * base;
            }
            builder.assert_zero(lhs - rhs);
        }

        // E. Sponge absorb transitions and hash-start resets.
        let cont = pe(P_CONT_NEXT);
        for j in 0..12 {
            builder.assert_zero(
                cont.clone()
                    * (n[COL_STATE + j].clone()
                        - c[COL_STATE + j].clone()
                        - n[COL_CHUNK + j].clone()),
            );
        }
        for j in 12..24 {
            builder.assert_zero(
                cont.clone() * (n[COL_STATE + j].clone() - c[COL_STATE + j].clone()),
            );
        }
        let hstart = pe(P_HASH_NEXT);
        for j in 0..12 {
            builder.assert_zero(
                hstart.clone() * (n[COL_STATE + j].clone() - n[COL_CHUNK + j].clone()),
            );
        }
        builder.assert_zero(hstart.clone() * (n[COL_STATE + 12].clone() - pe(P_NEXT_TAG)));
        builder.assert_zero(hstart.clone() * (n[COL_STATE + 13].clone() - pe(P_NEXT_COUNT)));
        for j in 14..24 {
            builder.assert_zero(hstart.clone() * n[COL_STATE + j].clone());
        }

        // Row 0 boundary: H_POOL first block start.
        builder.when_first_row().assert_zero(
            c[COL_STATE + 12].clone() - Val::new(H_POOL),
        );
        builder.when_first_row().assert_zero(
            c[COL_STATE + 13].clone() - Val::new(23),
        );
        for j in 0..12 {
            builder
                .when_first_row()
                .assert_zero(c[COL_STATE + j].clone() - c[COL_CHUNK + j].clone());
        }
        for j in 14..24 {
            builder.when_first_row().assert_zero(c[COL_STATE + j].clone());
        }

        // Textbook Poseidon1-24 rounds.
        let full_sel = pe(P_ROUND_FULL);
        let part_sel = pe(P_ROUND_ROW) - full_sel.clone();
        for i in 0..24 {
            let mut full = AB::Expr::ZERO;
            let mut part = AB::Expr::ZERO;
            for k in 0..24 {
                let x = c[COL_STATE + k].clone() + pe(P_RC + k);
                let cube = x.clone() * x.clone() * x;
                full = full + cube.clone() * self.mds[i][k];
                let term = if k == 0 {
                    cube
                } else {
                    c[COL_STATE + k].clone() + pe(P_RC + k)
                };
                part = part + term * self.mds[i][k];
            }
            builder.assert_zero(
                full_sel.clone() * (n[COL_STATE + i].clone() - full),
            );
            builder.assert_zero(
                part_sel.clone() * (n[COL_STATE + i].clone() - part),
            );
        }

        // F. Chunk padding, pool version element and pool prefix.
        for j in 0..12 {
            builder.assert_zero(
                (one.clone() - pe(P_LANE_VALID + j)) * c[COL_CHUNK + j].clone(),
            );
        }
        builder.assert_zero(
            pe(P_CHUNK_ONE) * (c[COL_CHUNK + 10].clone() - one.clone()),
        );
        for j in 0..12 {
            builder.assert_zero(
                pe(P_GP_PREFIX_START) * (c[COL_CHUNK + j].clone() - pv(PV_GP + j)),
            );
        }

        // G. Hash-end public value bindings.
        for j in 0..12 {
            builder.assert_zero(
                pe(P_POOL_END) * (c[COL_STATE + j].clone() - pv(PV_GP + j)),
            );
            builder.assert_zero(
                pe(P_NF0_END) * (c[COL_STATE + j].clone() - pv(PV_NF0 + j)),
            );
            builder.assert_zero(
                pe(P_NF1_END) * (c[COL_STATE + j].clone() - pv(PV_NF1 + j)),
            );
            builder.assert_zero(
                pe(P_CMOUT0_END) * (c[COL_STATE + j].clone() - pv(PV_CMOUT0 + j)),
            );
            builder.assert_zero(
                pe(P_CMOUT1_END) * (c[COL_STATE + j].clone() - pv(PV_CMOUT1 + j)),
            );
            builder.assert_zero(
                pe(P_CT_END) * (c[COL_STATE + j].clone() - pv(PV_CT_DIGEST + j)),
            );
        }
        // Merkle root binding and dummy value-zero rule at each input's root.
        for i in 0..2 {
            let sel = pe(if i == 0 { P_ROOT0_END } else { P_ROOT1_END });
            for j in 0..12 {
                builder.assert_zero(
                    sel.clone()
                        * (one.clone() - c[COL_SEL].clone())
                        * (c[COL_STATE + j].clone() - pv(PV_ANCHOR + j)),
                );
            }
            for k in 0..4 {
                builder.assert_zero(
                    sel.clone() * c[COL_SEL].clone() * c[COL_VIN + i * 4 + k].clone(),
                );
            }
        }

        // H. Carry column: load from state, hold; node left/right swap.
        for j in 0..12 {
            builder.assert_zero(
                pe(P_CARRY_LOAD) * (n[COL_CARRY + j].clone() - c[COL_STATE + j].clone()),
            );
            builder.assert_zero(
                pe(P_CARRY_HOLD) * (n[COL_CARRY + j].clone() - c[COL_CARRY + j].clone()),
            );
        }
        // Side bit must be identical at block1/block2/block3 starts of each
        // node hash; prevents per-block side-bit flipping.
        builder.assert_zero(
            pe(P_SIDE_HOLD) * (n[COL_BITS].clone() - c[COL_BITS].clone()),
        );
        // Path bits live in a 32-bit shift register spanning BITS[0..24] and
        // SEL[0..8]; BITS and SEL are already globally Boolean-constrained.
        let side = c[COL_BITS].clone();
        let not_side = one.clone() - side.clone();
        {
            let ps = pe(P_POS_SHIFT);
            for j in 0..23 {
                builder.assert_zero(
                    ps.clone() * (n[COL_BITS + j].clone() - c[COL_BITS + j + 1].clone()),
                );
            }
            builder.assert_zero(
                ps.clone() * (n[COL_BITS + 23].clone() - c[COL_SEL].clone()),
            );
            for s in 0..7 {
                builder.assert_zero(
                    ps.clone() * (n[COL_SEL + s].clone() - c[COL_SEL + s + 1].clone()),
                );
            }
            builder.assert_zero(ps * n[COL_SEL + 7].clone());
        }
        {
            let b1 = pe(P_NODE_B1);
            builder.assert_zero(b1.clone() * (c[COL_CHUNK].clone() - pe(P_NODE_LEVEL)));
            for j in 0..11 {
                builder.assert_zero(
                    b1.clone()
                        * not_side.clone()
                        * (c[COL_CHUNK + 1 + j].clone() - c[COL_CARRY + j].clone()),
                );
            }
            let b2 = pe(P_NODE_B2);
            for j in 0..11 {
                builder.assert_zero(
                    b2.clone()
                        * side.clone()
                        * (c[COL_CHUNK + 1 + j].clone() - c[COL_CARRY + j].clone()),
                );
            }
            builder.assert_zero(
                b2.clone()
                    * not_side.clone()
                    * (c[COL_CHUNK].clone() - c[COL_CARRY + 11].clone()),
            );
            let b3 = pe(P_NODE_B3);
            builder.assert_zero(
                b3 * side.clone() * (c[COL_CHUNK].clone() - c[COL_CARRY + 11].clone()),
            );
        }
        // Special input placements.
        for i in 0..2 {
            let s = pe(P_HADDR_B1 + i);
            for k in 0..4 {
                builder.assert_zero(
                    s.clone() * (c[COL_CHUNK + k].clone() - c[COL_SK + k].clone()),
                );
            }
            let s = pe(P_HNF_B1 + i);
            for k in 0..4 {
                builder.assert_zero(
                    s.clone() * (c[COL_CHUNK + k].clone() - c[COL_SK + k].clone()),
                );
                builder.assert_zero(
                    s.clone()
                        * (c[COL_CHUNK + 4 + k].clone() - c[COL_RHO + k].clone()),
                );
            }
            let s = pe(P_HNOTE_IN_B1 + i);
            for k in 0..4 {
                builder.assert_zero(
                    s.clone() * (c[COL_CHUNK + k].clone() - c[COL_VIN + i * 4 + k].clone()),
                );
            }
            for k in 0..8 {
                builder.assert_zero(
                    s.clone() * (c[COL_CHUNK + 4 + k].clone() - c[COL_CARRY + k].clone()),
                );
            }
            let s = pe(P_HNOTE_IN_B2 + i);
            for k in 0..4 {
                builder.assert_zero(
                    s.clone() * (c[COL_CHUNK + k].clone() - c[COL_CARRY + 8 + k].clone()),
                );
                builder.assert_zero(
                    s.clone()
                        * (c[COL_CHUNK + 4 + k].clone() - c[COL_RHO + k].clone()),
                );
            }
            let s = pe(P_HNOTE_OUT_B1 + i);
            for k in 0..4 {
                builder.assert_zero(
                    s.clone() * (c[COL_CHUNK + k].clone() - c[COL_VOUT + i * 4 + k].clone()),
                );
            }
            let s = pe(P_HLEAF_B1 + i);
            for k in 0..12 {
                builder.assert_zero(
                    s.clone() * (c[COL_CHUNK + k].clone() - c[COL_CARRY + k].clone()),
                );
            }
        }

        // I. Byte-pack range checks on 24-bit and 8-bit lane values.
        for j in 0..12 {
            builder.assert_zero(
                pe(P_PACK_LOAD) * (n[COL_LANE + j].clone() - c[COL_CHUNK + j].clone()),
            );
        }
        for j in 0..11 {
            builder.assert_zero(
                pe(P_PACK_SHIFT) * (n[COL_LANE + j].clone() - c[COL_LANE + 1 + j].clone()),
            );
        }
        let mut sum24 = AB::Expr::ZERO;
        let mut sum8 = AB::Expr::ZERO;
        for k in 0..24 {
            sum24 = sum24 + c[COL_BITS + k].clone() * Val::new(1u32 << k);
            if k < 8 {
                sum8 = sum8 + c[COL_BITS + k].clone() * Val::new(1u32 << k);
            }
        }
        builder.assert_zero(
            pe(P_PACK_CHECK24) * (c[COL_LANE].clone() - sum24),
        );
        builder.assert_zero(
            pe(P_PACK_CHECK8) * (c[COL_LANE].clone() - sum8),
        );

        // J. 16-bit limb decomposition of the 20 value/fee limbs and of the
        // four conserved sum limbs (forces sum_in = sum_out < 2^64).
        let mut mux = AB::Expr::ZERO;
        for j in 0..NUM_VALUE_LIMB_ROWS {
            let wire = if j < 16 {
                c[limb_wire_col(j)].clone()
            } else {
                pv(PV_FEE + j - 16)
            };
            mux = mux + pe(P_LIMB_SEL + j) * wire;
        }
        for k in 0..4 {
            let mut lhs = c[COL_VIN + k].clone() + c[COL_VIN + 4 + k].clone();
            if k > 0 {
                lhs = lhs + c[COL_CIN + k - 1].clone();
            }
            if k < 3 {
                lhs = lhs - c[COL_CIN + k].clone() * base;
            }
            mux = mux + pe(P_SUM_SEL + k) * lhs;
        }
        let mut sum16 = AB::Expr::ZERO;
        for k in 0..16 {
            sum16 = sum16 + c[COL_BITS + k].clone() * Val::new(1u32 << k);
        }
        builder.assert_zero(pe(P_LIMB_CHECK) * (mux - sum16));

        // K. Vector distinctness with prover-chosen disagreeing coordinate.
        {
            let s = pe(P_NF_CHECK_ROW);
            let mut sum = AB::Expr::ZERO;
            let mut d = AB::Expr::ZERO;
            for j in 0..12 {
                let sel = c[COL_SEL + j].clone();
                sum = sum + sel.clone();
                d = d + sel * (pv(PV_NF0 + j) - pv(PV_NF1 + j));
            }
            builder.assert_zero(s.clone() * (sum - one.clone()));
            builder.assert_zero(s * (d * c[COL_DINV].clone() - one.clone()));
        }
        {
            let s = pe(P_CM_CHECK_ROW);
            let mut sum = AB::Expr::ZERO;
            let mut d = AB::Expr::ZERO;
            for j in 0..12 {
                let sel = c[COL_SEL + j].clone();
                sum = sum + sel.clone();
                d = d + sel * (pv(PV_CMOUT0 + j) - pv(PV_CMOUT1 + j));
            }
            builder.assert_zero(s.clone() * (sum - one.clone()));
            builder.assert_zero(s * (d * c[COL_DINV].clone() - one.clone()));
        }
    }
}

// ----------------------------- trace ------------------------------------

fn push_len12(elems: &mut Vec<Val>, values: &[Val; 12]) {
    elems.extend_from_slice(values);
}

fn hash_inputs(
    hash: HashRef,
    g: &[Val; 12],
    witness: &WitnessV1,
    pk: &[[Val; 12]; 2],
    cm_in: &[[Val; 12]; 2],
) -> Vec<Val> {
    let mut elems = Vec::new();
    match hash {
        HashRef::Pool => {
            elems = pack_bytes_v1(&witness.g_chain);
            elems.push(Val::ONE);
        }
        HashRef::Addr(i) => {
            let i = i as usize;
            push_len12(&mut elems, g);
            elems.extend_from_slice(&witness.sk[i]);
        }
        HashRef::Nf(i) => {
            let i = i as usize;
            push_len12(&mut elems, g);
            elems.extend_from_slice(&witness.sk[i]);
            elems.extend_from_slice(&witness.rho_in[i]);
        }
        HashRef::NoteIn(i) => {
            let i = i as usize;
            push_len12(&mut elems, g);
            elems.extend_from_slice(&witness.v_in[i]);
            push_len12(&mut elems, &pk[i]);
            elems.extend_from_slice(&witness.rho_in[i]);
            elems.extend_from_slice(&witness.rcm_in[i]);
        }
        HashRef::Leaf(i) => {
            let i = i as usize;
            push_len12(&mut elems, g);
            push_len12(&mut elems, &cm_in[i]);
        }
        HashRef::Node(i, level) => {
            let i = i as usize;
            let level = level as usize;
            let mut cur = hash_leaf_v1(g, &cm_in[i]);
            for l in 0..level {
                let bit = witness.pos_bits[i][l] == Val::ONE;
                let sib = witness.siblings[i][l];
                let (left, right) = if bit { (sib, cur) } else { (cur, sib) };
                cur = hash_node_v1(g, l as u32, &left, &right);
            }
            let bit = witness.pos_bits[i][level] == Val::ONE;
            let sib = witness.siblings[i][level];
            let (left, right) = if bit { (sib, cur) } else { (cur, sib) };
            push_len12(&mut elems, g);
            elems.push(Val::new(level as u32));
            push_len12(&mut elems, &left);
            push_len12(&mut elems, &right);
        }
        HashRef::NoteOut(j) => {
            let j = j as usize;
            push_len12(&mut elems, g);
            elems.extend_from_slice(&witness.v_out[j]);
            push_len12(&mut elems, &witness.pk_out[j]);
            elems.extend_from_slice(&witness.rho_out[j]);
            elems.extend_from_slice(&witness.rcm_out[j]);
        }
        HashRef::Ct => {
            push_len12(&mut elems, g);
            let mut ct0 = [0u8; CT_BYTES];
            let mut ct1 = [0u8; CT_BYTES];
            let n0 = witness.ct[0].len().min(CT_BYTES);
            let n1 = witness.ct[1].len().min(CT_BYTES);
            ct0[..n0].copy_from_slice(&witness.ct[0][..n0]);
            ct1[..n1].copy_from_slice(&witness.ct[1][..n1]);
            let _ = ct_binding_digest_v1(g, &ct0, &ct1);
            elems.extend(pack_bytes_v1(&ct0));
            elems.extend(pack_bytes_v1(&ct1));
        }
    }
    elems
}

/// Generate the trace for a (possibly hostile) witness. The AIR, not this
/// function, determines whether the trace satisfies the relation.
pub fn generate_trace_v1(statement: &StatementV1, witness: &WitnessV1) -> RowMajorMatrix<Val> {
    let program = build_program();
    let g = statement.g_pool1;
    let mut pk = [[Val::ZERO; 12]; 2];
    let mut cm_in = [[Val::ZERO; 12]; 2];
    for i in 0..2 {
        pk[i] = hash_addr_v1(&g, &witness.sk[i]);
        cm_in[i] = hash_note_v1(
            &g,
            &witness.v_in[i],
            &pk[i],
            &witness.rho_in[i],
            &witness.rcm_in[i],
        );
    }
    let mut cache: BTreeMap<HashRef, Vec<Val>> = BTreeMap::new();
    for blk in &program.blocks {
        if !cache.contains_key(&blk.hash) {
            cache.insert(blk.hash, hash_inputs(blk.hash, &g, witness, &pk, &cm_in));
        }
    }

    let mut values = vec![Val::ZERO; TRACE_HEIGHT * WIDTH];
    let mut last_state = [Val::ZERO; 24];
    for (bi, blk) in program.blocks.iter().enumerate() {
        let r0 = bi * BLOCK_ROWS;
        let inputs = &cache[&blk.hash];
        let count = blk.hash.count();
        let mut chunk = [Val::ZERO; 12];
        for j in 0..12 {
            let idx = blk.block * 12 + j;
            if idx < count {
                chunk[j] = inputs[idx];
            }
        }
        for j in 0..12 {
            values[r0 * WIDTH + COL_CHUNK + j] = chunk[j];
        }
        let mut s = if blk.block == 0 {
            let mut s = [Val::ZERO; 24];
            for j in 0..12 {
                s[j] = chunk[j];
            }
            s[12] = Val::new(blk.hash.tag());
            s[13] = Val::new(count as u32);
            s
        } else {
            let mut s = last_state;
            for j in 0..12 {
                s[j] += chunk[j];
            }
            s
        };
        for round in 0..NUM_ROUNDS {
            let r = r0 + round;
            for k in 0..24 {
                values[r * WIDTH + COL_STATE + k] = s[k];
            }
            s = textbook_round(&s, round);
        }
        let r = r0 + BLOCK_ROWS - 1;
        for k in 0..24 {
            values[r * WIDTH + COL_STATE + k] = s[k];
        }
        last_state = s;

        // Pack-check lanes: after r0, lane[0] holds chunk[0], shifted by one
        // per row; bits decompose the checked value.
        for k in 0..12 {
            let rr = r0 + 1 + k;
            for j in 0..12 {
                let v = if j + k < 12 { chunk[j + k] } else { Val::ZERO };
                values[rr * WIDTH + COL_LANE + j] = v;
            }
            match blk.pack[k] {
                PackLane::None => {}
                PackLane::Full24 => {
                    let x = chunk[k].as_canonical_u32();
                    for t in 0..24 {
                        if (x >> t) & 1 == 1 {
                            values[rr * WIDTH + COL_BITS + t] = Val::ONE;
                        }
                    }
                }
                PackLane::Single8 => {
                    let x = chunk[k].as_canonical_u32();
                    for t in 0..8 {
                        if (x >> t) & 1 == 1 {
                            values[rr * WIDTH + COL_BITS + t] = Val::ONE;
                        }
                    }
                }
            }
        }
    }

    // Carry column: deterministic simulation of the AIR's load/hold rules.
    let mut carry = [Val::ZERO; 12];
    for r in 0..TRACE_HEIGHT {
        for j in 0..12 {
            values[r * WIDTH + COL_CARRY + j] = carry[j];
        }
        if r + 1 < TRACE_HEIGHT && program.load[r] {
            for j in 0..12 {
                carry[j] = values[r * WIDTH + COL_STATE + j];
            }
        }
    }

    // Path bits as a shifting 32-bit register through each node phase.
    for i in 0..2 {
        let start = program.node_start[i];
        for level in 0..32usize {
            for rr in 0..128 {
                let r = start + level * 128 + rr;
                for k in 0..32 {
                    let idx = level + k;
                    let v = if idx < 32 { witness.pos_bits[i][idx] } else { Val::ZERO };
                    if k < 24 {
                        values[r * WIDTH + COL_BITS + k] = v;
                    } else {
                        values[r * WIDTH + COL_SEL + (k - 24)] = v;
                    }
                }
            }
        }
        let r = program.root_end[i];
        values[r * WIDTH + COL_SEL] = witness.is_dummy[i];
    }

    // Distinctness and fee-nonzero inverses at the check rows.
    let pv = statement.public_values();
    for (row, a, b) in [
        (NF_CHECK_ROW, PV_NF0, PV_NF1),
        (CM_CHECK_ROW, PV_CMOUT0, PV_CMOUT1),
    ] {
        for j in 0..12 {
            let d = pv[a + j] - pv[b + j];
            if d != Val::ZERO {
                values[row * WIDTH + COL_SEL + j] = Val::ONE;
                values[row * WIDTH + COL_DINV] = d.inverse();
                break;
            }
        }
    }
    // Fee nonzero: one-hot SEL[0]/SEL[1] selects the nonzero low limb.
    if pv[PV_FEE] != Val::ZERO {
        values[FEE_CHECK_ROW * WIDTH + COL_SEL] = Val::ONE;
        values[FEE_CHECK_ROW * WIDTH + COL_DINV] = pv[PV_FEE].inverse();
    } else if pv[PV_FEE + 1] != Val::ZERO {
        values[FEE_CHECK_ROW * WIDTH + COL_SEL + 1] = Val::ONE;
        values[FEE_CHECK_ROW * WIDTH + COL_DINV] = pv[PV_FEE + 1].inverse();
    } else {
        // Invalid fee = 0: the AIR's one-hot/nonzero check must fail.
        values[FEE_CHECK_ROW * WIDTH + COL_SEL] = Val::ONE;
    }

    // Limb rows: the 20 value/fee limbs.
    let limbs: [Val; NUM_VALUE_LIMB_ROWS] = core::array::from_fn(|j| {
        if j < 8 {
            witness.v_in[j / 4][j % 4]
        } else if j < 16 {
            witness.v_out[(j - 8) / 4][(j - 8) % 4]
        } else {
            pv[PV_FEE + j - 16]
        }
    });
    for (j, limb) in limbs.iter().enumerate() {
        let row = LIMB_BASE + j;
        let x = limb.as_canonical_u32();
        for t in 0..16 {
            if (x >> t) & 1 == 1 {
                values[row * WIDTH + COL_BITS + t] = Val::ONE;
            }
        }
    }

    // Constant-across-trace witness columns.
    let mut cv = [Val::ZERO; WIDTH];
    for i in 0..2 {
        for k in 0..4 {
            cv[COL_VIN + i * 4 + k] = witness.v_in[i][k];
            cv[COL_VOUT + i * 4 + k] = witness.v_out[i][k];
        }
    }
    let raw = |v: Val| v.as_canonical_u32() as u64;
    let mut carry_out = 0u64;
    for k in 0..4 {
        let s = raw(witness.v_in[0][k]) + raw(witness.v_in[1][k]) + carry_out;
        carry_out = s >> 16;
        if k < 3 {
            cv[COL_CIN + k] = Val::new(carry_out as u32);
        }
    }
    let mut carry_tmp = 0u64;
    let mut carry_fee = 0u64;
    for k in 0..4 {
        let s = raw(witness.v_out[0][k]) + raw(witness.v_out[1][k]) + carry_tmp;
        carry_tmp = s >> 16;
        if k < 3 {
            cv[COL_CT + k] = Val::new(carry_tmp as u32);
        }
        let tmp_limb = s & 0xffff;
        let sf = tmp_limb + raw(pv[PV_FEE + k]) + carry_fee;
        carry_fee = sf >> 16;
        if k < 3 {
            cv[COL_CF + k] = Val::new(carry_fee as u32);
        }
    }
    for r in 0..TRACE_HEIGHT {
        for col in (COL_VIN..=COL_VOUT + 7).chain(COL_CIN..=COL_CARRY_FLAGS_END) {
            values[r * WIDTH + col] = cv[col];
        }
    }
    // Conserved-sum limb rows (LIMB_BASE+20..23): lhs_k =
    // vin0[k]+vin1[k]+cin[k-1]-65536*cin[k], top carry omitted.
    for k in 0..4 {
        let mut lhs = witness.v_in[0][k] + witness.v_in[1][k];
        if k > 0 {
            lhs = lhs + cv[COL_CIN + k - 1];
        }
        if k < 3 {
            lhs = lhs - cv[COL_CIN + k] * Val::new(65_536);
        }
        let x = lhs.as_canonical_u32();
        let row = LIMB_BASE + NUM_VALUE_LIMB_ROWS + k;
        for t in 0..16 {
            if (x >> t) & 1 == 1 {
                values[row * WIDTH + COL_BITS + t] = Val::ONE;
            }
        }
    }
    // Shared sk/rho columns: input 0 across its hash region, then input 1.
    let mut input_start = [usize::MAX; 2];
    let mut input_end = [0usize; 2];
    for (bi, blk) in program.blocks.iter().enumerate() {
        let r0 = bi * BLOCK_ROWS;
        match blk.hash {
            HashRef::Addr(i) if blk.block == 0 => input_start[i as usize] = r0,
            HashRef::Node(i, 31) if blk.block == 3 => input_end[i as usize] = r0 + BLOCK_ROWS - 1,
            _ => {}
        }
    }
    for i in 0..2 {
        for r in input_start[i]..=input_end[i] {
            for k in 0..4 {
                values[r * WIDTH + COL_SK + k] = witness.sk[i][k];
                values[r * WIDTH + COL_RHO + k] = witness.rho_in[i][k];
            }
        }
    }

    RowMajorMatrix::new(values, WIDTH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_shape_is_frozen() {
        let program = build_program();
        assert_eq!(program.blocks.len(), NUM_BLOCKS);
        assert_eq!(program.periodic.len(), NUM_PERIODIC);
        assert!(program.periodic.iter().all(|c| c.len() == TRACE_HEIGHT));
        // Every periodic column must be consistent with the block layout.
        assert_eq!(program.periodic[P_BLOCK_START].iter().filter(|v| **v != Val::ZERO).count(), NUM_BLOCKS);
        let full24 = program.periodic[P_PACK_CHECK24].iter().filter(|v| **v == Val::ONE).count();
        let single8 = program.periodic[P_PACK_CHECK8].iter().filter(|v| **v == Val::ONE).count();
        assert_eq!((full24, single8), (1255, 3));
        assert_eq!(full24 + single8, 1258);
        assert_eq!(
            program.periodic[P_SIDE_HOLD].iter().filter(|v| **v == Val::ONE).count(),
            2 * 32 * 65
        );
        assert_eq!(
            program.periodic[P_LIMB_CHECK].iter().filter(|v| **v == Val::ONE).count(),
            NUM_LIMB_ROWS
        );
        assert_eq!(program.periodic[P_CARRY_HOLD][8830], Val::ONE);
        assert_eq!(program.periodic[P_CARRY_HOLD][8831], Val::ZERO);
    }
}

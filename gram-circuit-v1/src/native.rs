//! Native domain-separated Poseidon1-24 sponge, the exact `relation_v1`
//! differential oracle, and witness/statement construction helpers.

use core::fmt;
use std::sync::OnceLock;

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{
    default_koalabear_poseidon1_24, KoalaBear as Val, KOALABEAR_POSEIDON1_RC_24,
    KOALABEAR_POSEIDON_HALF_FULL_ROUNDS, KOALABEAR_POSEIDON_PARTIAL_ROUNDS_24,
    KOALABEAR_S_BOX_DEGREE, MDSKoalaBearData, Poseidon1KoalaBear,
};
use p3_monty_31::MDSUtils;
use p3_symmetric::Permutation;

use crate::types::StatementV1;

pub const H_POOL: u32 = 0x1001;
pub const H_ADDR: u32 = 0x1002;
pub const H_NOTE: u32 = 0x1003;
pub const H_NF: u32 = 0x1004;
pub const H_LEAF: u32 = 0x1005;
pub const H_NODE: u32 = 0x1006;
pub const H_CT: u32 = 0x1007;

pub const POSEIDON1_WIDTH: usize = 24;
pub const RATE: usize = 12;
pub const DEPTH: usize = 32;
pub const CT_BYTES: usize = 1852;
pub const CT_PACK_ELEMS: usize = 618;

/// Fixed textbook round constants and circulant first column used by both
/// the native sponge and the round-level AIR. `default_koalabear_poseidon1_24`
/// internally uses the sparse decomposition of these same textbook rounds.
pub const ROUND_CONSTANTS: [[Val; 24]; 31] = KOALABEAR_POSEIDON1_RC_24;
pub const HALF_FULL_ROUNDS: usize = KOALABEAR_POSEIDON_HALF_FULL_ROUNDS;
pub const PARTIAL_ROUNDS: usize = KOALABEAR_POSEIDON_PARTIAL_ROUNDS_24;
pub const SBOX_DEGREE: u64 = KOALABEAR_S_BOX_DEGREE;
const _: () = assert!(2 * HALF_FULL_ROUNDS + PARTIAL_ROUNDS == 31);
const _: () = assert!(SBOX_DEGREE == 3);

/// Dense MDS matrix, row-major, matching `p3_poseidon1::utils::circulant_to_dense`.
fn dense_mds_ref() -> &'static [[Val; 24]; 24] {
    static MDS: OnceLock<[[Val; 24]; 24]> = OnceLock::new();
    MDS.get_or_init(|| {
        let col: [Val; 24] =
            <MDSKoalaBearData as MDSUtils>::MATRIX_CIRC_MDS_24_COL.map(Val::from_i64);
        core::array::from_fn(|i| core::array::from_fn(|j| col[(24 + i - j) % 24]))
    })
}

pub fn dense_mds() -> [[Val; 24]; 24] {
    *dense_mds_ref()
}

/// Apply one textbook Poseidon1 round (add constants, cubic S-box, dense MDS).
pub fn textbook_round(state: &[Val; 24], round: usize) -> [Val; 24] {
    debug_assert!(round < 31);
    let mds = dense_mds_ref();
    let rc = &ROUND_CONSTANTS[round];
    let partial = round >= HALF_FULL_ROUNDS && round < HALF_FULL_ROUNDS + PARTIAL_ROUNDS;
    let mut y = [Val::ZERO; 24];
    for k in 0..24 {
        let x = state[k] + rc[k];
        y[k] = if k == 0 || !partial { x * x * x } else { x };
    }
    core::array::from_fn(|i| {
        let mut acc = Val::ZERO;
        for k in 0..24 {
            acc += mds[i][k] * y[k];
        }
        acc
    })
}

/// Apply all 31 textbook rounds.
pub fn textbook_permute(state: &[Val; 24]) -> [Val; 24] {
    let mut s = *state;
    for round in 0..31 {
        s = textbook_round(&s, round);
    }
    s
}

/// The p3 Poseidon1-24 permutation; `Poseidon1::new` computes the sparse
/// decomposition and inverses, so construct it once and reuse it.
fn poseidon_perm() -> &'static Poseidon1KoalaBear<24> {
    static PERM: OnceLock<Poseidon1KoalaBear<24>> = OnceLock::new();
    PERM.get_or_init(default_koalabear_poseidon1_24)
}

/// Domain-separated Poseidon1 sponge from spec section 2.1.
pub fn sponge_v1(domain: u32, inputs: &[Val]) -> [Val; 12] {
    let perm = poseidon_perm();
    let mut state = [Val::ZERO; 24];
    state[12] = Val::new(domain);
    state[13] = Val::new(inputs.len() as u32);
    let mut chunks = inputs.chunks(RATE);
    let first = chunks.next();
    match first {
        None => {
            perm.permute_mut(&mut state);
        }
        Some(chunk) => {
            for (i, value) in chunk.iter().enumerate() {
                state[i] += *value;
            }
            perm.permute_mut(&mut state);
            for chunk in chunks {
                for (i, value) in chunk.iter().enumerate() {
                    state[i] += *value;
                }
                perm.permute_mut(&mut state);
            }
        }
    }
    core::array::from_fn(|i| state[i])
}

/// `pack(bytes)`: consecutive 3-byte little-endian groups as field elements.
/// A final group of one or two bytes is zero-extended.
pub fn pack_bytes_v1(bytes: &[u8]) -> Vec<Val> {
    bytes
        .chunks(3)
        .map(|chunk| {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            Val::new(b0 + 256 * b1 + 65_536 * b2)
        })
        .collect()
}

pub fn hash_pool_v1(g_chain: &[u8; 64]) -> [Val; 12] {
    let mut elems = pack_bytes_v1(g_chain);
    debug_assert_eq!(elems.len(), 22);
    elems.push(Val::ONE);
    sponge_v1(H_POOL, &elems)
}

pub fn hash_addr_v1(g_pool1: &[Val; 12], sk: &[Val; 4]) -> [Val; 12] {
    let mut elems = Vec::with_capacity(16);
    elems.extend_from_slice(g_pool1);
    elems.extend_from_slice(sk);
    sponge_v1(H_ADDR, &elems)
}

pub fn hash_note_v1(
    g_pool1: &[Val; 12],
    v: &[Val; 4],
    pk: &[Val; 12],
    rho: &[Val; 4],
    rcm: &[Val; 4],
) -> [Val; 12] {
    let mut elems = Vec::with_capacity(36);
    elems.extend_from_slice(g_pool1);
    elems.extend_from_slice(v);
    elems.extend_from_slice(pk);
    elems.extend_from_slice(rho);
    elems.extend_from_slice(rcm);
    sponge_v1(H_NOTE, &elems)
}

pub fn hash_nf_v1(g_pool1: &[Val; 12], sk: &[Val; 4], rho: &[Val; 4]) -> [Val; 12] {
    let mut elems = Vec::with_capacity(20);
    elems.extend_from_slice(g_pool1);
    elems.extend_from_slice(sk);
    elems.extend_from_slice(rho);
    sponge_v1(H_NF, &elems)
}

pub fn hash_leaf_v1(g_pool1: &[Val; 12], cm: &[Val; 12]) -> [Val; 12] {
    let mut elems = Vec::with_capacity(24);
    elems.extend_from_slice(g_pool1);
    elems.extend_from_slice(cm);
    sponge_v1(H_LEAF, &elems)
}

pub fn hash_node_v1(
    g_pool1: &[Val; 12],
    level: u32,
    left: &[Val; 12],
    right: &[Val; 12],
) -> [Val; 12] {
    let mut elems = Vec::with_capacity(37);
    elems.extend_from_slice(g_pool1);
    elems.push(Val::new(level));
    elems.extend_from_slice(left);
    elems.extend_from_slice(right);
    sponge_v1(H_NODE, &elems)
}

fn hash_ct_slices(g_pool1: &[Val; 12], ct0: &[u8], ct1: &[u8]) -> Option<[Val; 12]> {
    if ct0.len() != CT_BYTES || ct1.len() != CT_BYTES {
        return None;
    }
    let mut elems = Vec::with_capacity(1248);
    elems.extend_from_slice(g_pool1);
    elems.extend(pack_bytes_v1(ct0));
    elems.extend(pack_bytes_v1(ct1));
    debug_assert_eq!(elems.len(), 1248);
    Some(sponge_v1(H_CT, &elems))
}

/// Canonical `ct_binding_digest = H_CT(g_pool1, ct0, ct1)`.
pub fn ct_binding_digest_v1(
    g_pool1: &[Val; 12],
    ct0: &[u8; CT_BYTES],
    ct1: &[u8; CT_BYTES],
) -> [Val; 12] {
    hash_ct_slices(g_pool1, ct0, ct1).expect("fixed ciphertext lengths")
}

/// Compute the depth-32 root from an opening commitment.
pub fn compute_merkle_root_v1(
    g_pool1: &[Val; 12],
    cm_in: &[Val; 12],
    pos_bits: &[bool; DEPTH],
    siblings: &[[Val; 12]; DEPTH],
) -> [Val; 12] {
    let mut cur = hash_leaf_v1(g_pool1, cm_in);
    for level in 0..DEPTH {
        let (left, right) = if pos_bits[level] {
            (siblings[level], cur)
        } else {
            (cur, siblings[level])
        };
        cur = hash_node_v1(g_pool1, level as u32, &left, &right);
    }
    cur
}

pub fn field_to_bool(v: Val) -> Option<bool> {
    if v == Val::ZERO {
        Some(false)
    } else if v == Val::ONE {
        Some(true)
    } else {
        None
    }
}

pub fn field_to_u16(v: Val) -> Option<u16> {
    let x = v.as_canonical_u32();
    if x <= 0xffff {
        Some(x as u16)
    } else {
        None
    }
}

/// Raw-field witness matching spec section 4. Values stay as canonical field
/// elements so hostile witnesses (non-boolean bits, out-of-range limbs, ...)
/// can be evaluated by `relation_v1` and by the AIR test harness.
#[derive(Clone, Debug)]
pub struct WitnessV1 {
    pub g_chain: [u8; 64],
    pub sk: [[Val; 4]; 2],
    pub rho_in: [[Val; 4]; 2],
    pub rcm_in: [[Val; 4]; 2],
    pub pk_in: [[Val; 12]; 2],
    pub v_in: [[Val; 4]; 2],
    pub is_dummy: [Val; 2],
    pub pos_bits: [[Val; DEPTH]; 2],
    pub siblings: [[[Val; 12]; DEPTH]; 2],
    pub pk_out: [[Val; 12]; 2],
    pub rho_out: [[Val; 4]; 2],
    pub rcm_out: [[Val; 4]; 2],
    pub v_out: [[Val; 4]; 2],
    pub fee: [Val; 4],
    /// Full ciphertext bytes. `relation_v1` requires exactly 1852 bytes each.
    pub ct: [Vec<u8>; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelationError {
    StatementInvalid,
    CommitmentsEqual,
    NullifiersEqual,
    CtLength { which: usize, got: usize },
    GPoolMismatch,
    FeeLimbRange(u32),
    FeeHighLimbNonzero,
    FeeMismatch { witness: u64, statement: u64 },
    FeeZero,
    NonBooleanDummy { input: usize },
    NonBooleanPathBit { input: usize, level: usize },
    ValueLimbRange { which: &'static str },
    PublicKeyMismatch { input: usize },
    NullifierMismatch { input: usize },
    RootMismatch { input: usize },
    DummyValueNonzero { input: usize },
    CommitmentMismatch { output: usize },
    ConservationMismatch,
    ValueOverflow,
    CtDigestMismatch,
}

impl fmt::Display for RelationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for RelationError {}

fn parse_value_limbs(limbs: &[Val; 4], which: &'static str) -> Result<u64, RelationError> {
    let mut value = 0u64;
    for (k, limb) in limbs.iter().enumerate() {
        let l = field_to_u16(*limb).ok_or(RelationError::ValueLimbRange { which })?;
        value |= (l as u64) << (16 * k);
    }
    Ok(value)
}

fn parse_fee_limbs(limbs: &[Val; 4]) -> Result<u64, RelationError> {
    let mut value = 0u64;
    for (k, limb) in limbs.iter().enumerate() {
        let x = limb.as_canonical_u32();
        if x > 0xffff {
            return Err(RelationError::FeeLimbRange(x));
        }
        if k >= 2 && x != 0 {
            return Err(RelationError::FeeHighLimbNonzero);
        }
        value |= (x as u64) << (16 * k);
    }
    if value == 0 {
        return Err(RelationError::FeeZero);
    }
    Ok(value)
}

/// Native differential oracle over the exact section-4 relation.
pub fn relation_v1(statement: &StatementV1, witness: &WitnessV1) -> Result<(), RelationError> {
    statement.validate().map_err(|_| RelationError::StatementInvalid)?;
    let g = hash_pool_v1(&witness.g_chain);
    if g != statement.g_pool1 {
        return Err(RelationError::GPoolMismatch);
    }
    let fee = parse_fee_limbs(&witness.fee)?;
    if fee != statement.fee {
        return Err(RelationError::FeeMismatch {
            witness: fee,
            statement: statement.fee,
        });
    }
    let mut inputs = [0u64; 2];
    let mut outputs = [0u64; 2];
    for i in 0..2 {
        let dummy = field_to_bool(witness.is_dummy[i]).ok_or(RelationError::NonBooleanDummy { input: i })?;
        inputs[i] = parse_value_limbs(&witness.v_in[i], "v_in")?;
        let mut bits = [false; DEPTH];
        for (l, bit) in witness.pos_bits[i].iter().enumerate() {
            bits[l] = field_to_bool(*bit).ok_or(RelationError::NonBooleanPathBit { input: i, level: l })?;
        }
        let pk = hash_addr_v1(&g, &witness.sk[i]);
        if pk != witness.pk_in[i] {
            return Err(RelationError::PublicKeyMismatch { input: i });
        }
        let cm_in = hash_note_v1(&g, &witness.v_in[i], &witness.pk_in[i], &witness.rho_in[i], &witness.rcm_in[i]);
        let nf = hash_nf_v1(&g, &witness.sk[i], &witness.rho_in[i]);
        if nf != statement.nf[i] {
            return Err(RelationError::NullifierMismatch { input: i });
        }
        let root = compute_merkle_root_v1(&g, &cm_in, &bits, &witness.siblings[i]);
        if !dummy {
            if root != statement.anchor_root {
                return Err(RelationError::RootMismatch { input: i });
            }
        } else if witness.v_in[i].iter().any(|v| *v != Val::ZERO) {
            return Err(RelationError::DummyValueNonzero { input: i });
        }
    }
    for j in 0..2 {
        outputs[j] = parse_value_limbs(&witness.v_out[j], "v_out")?;
        let cm = hash_note_v1(&g, &witness.v_out[j], &witness.pk_out[j], &witness.rho_out[j], &witness.rcm_out[j]);
        if cm != statement.cm_out[j] {
            return Err(RelationError::CommitmentMismatch { output: j });
        }
    }
    let sum_in = inputs[0] as u128 + inputs[1] as u128;
    let sum_out = outputs[0] as u128 + outputs[1] as u128 + fee as u128;
    if sum_in >= (1u128 << 64) || sum_out >= (1u128 << 64) {
        return Err(RelationError::ValueOverflow);
    }
    if sum_in != sum_out {
        return Err(RelationError::ConservationMismatch);
    }
    if witness.ct[0].len() != CT_BYTES {
        return Err(RelationError::CtLength { which: 0, got: witness.ct[0].len() });
    }
    if witness.ct[1].len() != CT_BYTES {
        return Err(RelationError::CtLength { which: 1, got: witness.ct[1].len() });
    }
    let ct_digest = hash_ct_slices(&g, &witness.ct[0], &witness.ct[1]).expect("lengths checked");
    if ct_digest != statement.ct_binding_digest {
        return Err(RelationError::CtDigestMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn textbook_poseidon1_24_matches_p3_optimized_permutation() {
        let perm = default_koalabear_poseidon1_24();
        let inputs: [Val; 24] = core::array::from_fn(|i| Val::new((i as u32 + 1) * 1234567));
        let expected = perm.permute(inputs);
        let got = textbook_permute(&inputs);
        assert_eq!(got, expected);
        let mut zero = [Val::ZERO; 24];
        perm.permute_mut(&mut zero);
        assert_eq!(zero, textbook_permute(&[Val::ZERO; 24]));
    }

    #[test]
    fn sponge_matches_manual_first_block() {
        // A single 12-element block with empty capacity tags: tag at 12,
        // input count at 13, all other capacity entries zero.
        let inputs: [Val; 12] = core::array::from_fn(|i| Val::new(i as u32 + 3));
        let mut state = [Val::ZERO; 24];
        state[12] = Val::new(H_NOTE);
        state[13] = Val::new(12);
        for i in 0..12 {
            state[i] += inputs[i];
        }
        let expected = default_koalabear_poseidon1_24().permute(state);
        let got = sponge_v1(H_NOTE, &inputs);
        assert_eq!(got, core::array::from_fn(|i| expected[i]));
    }
}

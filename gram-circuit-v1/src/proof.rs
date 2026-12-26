//! Canonical bounded `ProofV1` wire codec.
//!
//! Layout: magic `GRAMV1P\0` (8 bytes), version `1` (1 byte), payload length
//! (u32 LE) and a fully shape-checked payload. Every vector is length-prefixed
//! (u32 LE); fixed-shape vectors must carry the exact expected count and are
//! rejected before allocation otherwise. Variable-length Merkle multiproofs
//! carry a count bounded by [`MAX_PRUNE_DIGESTS`] and by the remaining input
//! bytes before allocation. Every KoalaBear word must be canonical (< p).

use core::fmt;

use p3_commit::Pcs;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};
use p3_fri::{BatchMultiOpening, CommitPhaseMultiStep, FriProof};
use p3_koala_bear::KoalaBear as Val;
use p3_merkle_tree::{MerkleCap, PrunedMerklePaths};
use p3_uni_stark::{Commitments, OpenedValues, Proof, StarkGenericConfig};

use crate::circuit::{TRACE_LOG_HEIGHT, WIDTH};
use crate::hash::DIGEST_ELEMS;
use crate::pcs::{
    CAP_HEIGHT_FRI, CAP_HEIGHT_INPUT, Challenge, FriMmcs, LOG_BLOWUP, LOG_FINAL_POLY_LEN,
    NUM_QUERIES, NUM_RANDOM_CODEWORDS, SpendConfig, ValMmcs,
};
use crate::types::{MAX_PROOF_V1_BYTES, PROOF_MAGIC, PROOF_VERSION};

pub type Ch = Challenge;
pub type Cap = MerkleCap<Val, [u64; DIGEST_ELEMS]>;
pub type P3Proof = Proof<SpendConfig>;
pub type FriProofV1 = FriProof<Ch, FriMmcs, Val, Vec<BatchMultiOpening<Val, ValMmcs>>>;

pub const EXPECTED_DEGREE_BITS: usize = TRACE_LOG_HEIGHT + 1; // 15
/// Constraint degree 4 in this AIR: 4 chunks before ZK, 8 after the ZK split.
pub const EXPECTED_QUOTIENT_CHUNKS: usize = 8;
pub const EXPECTED_FRI_COMMIT_ROUNDS: usize = 15;
/// Maximum number of pruned Merkle digests accepted in one multiproof.
pub const MAX_PRUNE_DIGESTS: usize = 640;
pub const HEADER_BYTES: usize = 13;

const TRACE_LDE_LOG: usize = TRACE_LOG_HEIGHT + 1 + LOG_BLOWUP; // 18
const FINAL_LOG_HEIGHT: usize = LOG_BLOWUP + LOG_FINAL_POLY_LEN; // 3
const TRACE_COMMITTED_WIDTH: usize = WIDTH + NUM_RANDOM_CODEWORDS; // 180
const ROUND0_WIDTH: usize = NUM_RANDOM_CODEWORDS + 4; // 8
const QUOTIENT_CHUNK_WIDTH: usize = 4 + NUM_RANDOM_CODEWORDS; // 8

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofError {
    TooShort,
    TooLong(usize),
    BadMagic,
    BadVersion(u8),
    LengthMismatch { declared: usize, actual: usize },
    TrailingBytes(usize),
    NonCanonicalField { word: u32 },
    CountMismatch {
        what: &'static str,
        expected: usize,
        got: usize,
    },
    CountTooLarge {
        what: &'static str,
        got: usize,
    },
    InvalidShape(&'static str),
    UnexpectedOption(&'static str),
    EncodeShape(&'static str),
}

impl fmt::Display for ProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for ProofError {}

/// Decoded canonical proof. Fields are private: the only ways to obtain a
/// value are `ProofV1::decode` (validated wire bytes) or the crate's own
/// prover output.
pub struct ProofV1 {
    inner: P3Proof,
}

impl ProofV1 {
    pub(crate) fn from_p3(inner: P3Proof) -> Self {
        Self { inner }
    }

    pub(crate) fn inner(&self) -> &P3Proof {
        &self.inner
    }

    /// Deterministic canonical encoding of this proof value.
    pub fn encode(&self) -> Vec<u8> {
        encode_proof(&self.inner)
    }

    /// Decode exactly one canonical proof object with all shape, count and
    /// canonical-field checks applied before any allocation.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProofError> {
        Ok(Self {
            inner: decode_proof(bytes)?,
        })
    }
}

// ----------------------------- encoding ---------------------------------

fn write_u32(out: &mut Vec<u8>, x: u32) {
    out.extend_from_slice(&x.to_le_bytes());
}
fn write_val(out: &mut Vec<u8>, v: Val) {
    write_u32(out, v.as_canonical_u32());
}
fn write_ch(out: &mut Vec<u8>, c: &Ch) {
    for v in c.as_basis_coefficients_slice() {
        write_val(out, *v);
    }
}
fn write_val_list(out: &mut Vec<u8>, v: &[Val]) {
    write_u32(out, v.len() as u32);
    for x in v {
        write_val(out, *x);
    }
}
fn write_val_row(out: &mut Vec<u8>, v: &[Val]) {
    for x in v {
        write_val(out, *x);
    }
}
fn write_ch_list(out: &mut Vec<u8>, v: &[Ch]) {
    write_u32(out, v.len() as u32);
    for x in v {
        write_ch(out, x);
    }
}
fn write_ch_row(out: &mut Vec<u8>, v: &[Ch]) {
    for x in v {
        write_ch(out, x);
    }
}
fn write_digest(out: &mut Vec<u8>, d: &[u64; DIGEST_ELEMS]) {
    for w in d {
        out.extend_from_slice(&w.to_le_bytes());
    }
}
fn write_cap(out: &mut Vec<u8>, cap: &Cap) {
    for d in cap.roots() {
        write_digest(out, d);
    }
}
fn write_pruned(out: &mut Vec<u8>, p: &PrunedMerklePaths<u64, DIGEST_ELEMS>) {
    write_u32(out, p.sibling_hashes.len() as u32);
    for d in &p.sibling_hashes {
        write_digest(out, d);
    }
}

fn fri_round_depth(round: usize) -> usize {
    TRACE_LDE_LOG - 1 - round
}
fn fri_round_cap_len(round: usize) -> usize {
    1usize << fri_round_depth(round).min(CAP_HEIGHT_FRI)
}
fn input_cap_len() -> usize {
    1usize << CAP_HEIGHT_INPUT
}

/// Expected (matrices, widths) for each of the three FRI input opening rounds.
fn input_batch_widths(batch: usize) -> &'static [usize] {
    match batch {
        0 => &[ROUND0_WIDTH],
        1 => &[TRACE_COMMITTED_WIDTH],
        2 => &[QUOTIENT_CHUNK_WIDTH; EXPECTED_QUOTIENT_CHUNKS],
        _ => &[],
    }
}

fn encode_proof(proof: &P3Proof) -> Vec<u8> {
    let mut out = Vec::new();
    write_u32(&mut out, EXPECTED_DEGREE_BITS as u32);
    write_val(&mut out, proof.ood_pow_witness);
    write_cap(&mut out, &proof.commitments.trace);
    write_cap(&mut out, &proof.commitments.quotient_chunks);
    match &proof.commitments.random {
        Some(c) => {
            out.push(1);
            write_cap(&mut out, c);
        }
        None => out.push(0),
    }
    let ov = &proof.opened_values;
    write_ch_list(&mut out, &ov.trace_local);
    match &ov.trace_next {
        Some(v) => {
            out.push(1);
            write_ch_list(&mut out, v);
        }
        None => out.push(0),
    }
    match &ov.preprocessed {
        None => out.push(0),
        Some(_) => out.push(1),
    }
    write_u32(&mut out, ov.quotient_chunks.len() as u32);
    for chunk in &ov.quotient_chunks {
        write_ch_row(&mut out, chunk);
    }
    match &ov.random {
        Some(v) => {
            out.push(1);
            write_ch_list(&mut out, v);
        }
        None => out.push(0),
    }

    let (hidden, fri) = &proof.opening_proof;
    write_u32(&mut out, hidden.len() as u32);
    for round in hidden {
        write_u32(&mut out, round.len() as u32);
        for mat in round {
            write_u32(&mut out, mat.len() as u32);
            for point in mat {
                write_ch_row(&mut out, point);
            }
        }
    }
    write_val(&mut out, fri.batch_pow_witness);
    write_u32(&mut out, fri.commit_phase_commits.len() as u32);
    for (i, cap) in fri.commit_phase_commits.iter().enumerate() {
        debug_assert_eq!(cap.num_roots(), fri_round_cap_len(i));
        write_cap(&mut out, cap);
    }
    write_val_list(&mut out, &fri.commit_pow_witnesses);
    write_u32(&mut out, fri.input_openings.len() as u32);
    for batch in &fri.input_openings {
        write_u32(&mut out, batch.opened_values.len() as u32);
        for query in &batch.opened_values {
            for row in query {
                write_val_row(&mut out, row);
            }
        }
        let (salts, pruned) = &batch.opening_proof;
        write_u32(&mut out, salts.len() as u32);
        for query in salts {
            for salt in query {
                write_val_row(&mut out, salt);
            }
        }
        write_pruned(&mut out, pruned);
    }
    write_u32(&mut out, fri.commit_phase_openings.len() as u32);
    for step in &fri.commit_phase_openings {
        write_u32(&mut out, step.sibling_values.len() as u32);
        for siblings in &step.sibling_values {
            write_ch_row(&mut out, siblings);
        }
        let (salts, pruned) = &step.opening_proof;
        write_u32(&mut out, salts.len() as u32);
        for query in salts {
            for salt in query {
                write_val_row(&mut out, salt);
            }
        }
        write_pruned(&mut out, pruned);
    }
    write_ch_list(&mut out, &fri.final_poly);
    write_val(&mut out, fri.query_pow_witness);

    let mut framed = Vec::with_capacity(HEADER_BYTES + out.len());
    framed.extend_from_slice(&PROOF_MAGIC);
    framed.push(PROOF_VERSION);
    write_u32(&mut framed, out.len() as u32);
    framed.extend_from_slice(&out);
    debug_assert!(framed.len() <= MAX_PROOF_V1_BYTES);
    framed
}

// ----------------------------- decoding ---------------------------------

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], ProofError> {
        if n > self.remaining() {
            return Err(ProofError::TooShort);
        }
        let s = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn read_u8(&mut self) -> Result<u8, ProofError> {
        Ok(self.take(1)?[0])
    }
    fn read_u32(&mut self) -> Result<u32, ProofError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn read_u64(&mut self) -> Result<u64, ProofError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes(b.try_into().unwrap()))
    }
    fn read_val(&mut self) -> Result<Val, ProofError> {
        let word = self.read_u32()?;
        if word >= Val::ORDER_U32 {
            return Err(ProofError::NonCanonicalField { word });
        }
        Ok(Val::new(word))
    }
    fn read_ch(&mut self) -> Result<Ch, ProofError> {
        let mut coeffs = [Val::ZERO; 4];
        for c in &mut coeffs {
            *c = self.read_val()?;
        }
        Ok(Ch::from_basis_coefficients_fn(|i| coeffs[i]))
    }
    fn read_count(&mut self, what: &'static str, max: usize) -> Result<usize, ProofError> {
        let n = self.read_u32()? as usize;
        if n > max {
            return Err(ProofError::CountTooLarge { what, got: n });
        }
        Ok(n)
    }
    fn read_exact_count(&mut self, what: &'static str, expected: usize) -> Result<usize, ProofError> {
        let n = self.read_count(what, expected)?;
        if n != expected {
            return Err(ProofError::CountMismatch {
                what,
                expected,
                got: n,
            });
        }
        Ok(n)
    }
    fn read_val_vec(&mut self, what: &'static str, expected: usize) -> Result<Vec<Val>, ProofError> {
        let _ = what;
        if expected > self.remaining() / 4 {
            return Err(ProofError::TooShort);
        }
        let mut out = Vec::with_capacity(expected);
        for _ in 0..expected {
            out.push(self.read_val()?);
        }
        Ok(out)
    }
    fn read_val_list(
        &mut self,
        what: &'static str,
        expected: usize,
    ) -> Result<Vec<Val>, ProofError> {
        self.read_exact_count(what, expected)?;
        self.read_val_vec(what, expected)
    }
    fn read_ch_vec(&mut self, what: &'static str, expected: usize) -> Result<Vec<Ch>, ProofError> {
        let _ = what;
        if expected > self.remaining() / 16 {
            return Err(ProofError::TooShort);
        }
        let mut out = Vec::with_capacity(expected);
        for _ in 0..expected {
            out.push(self.read_ch()?);
        }
        Ok(out)
    }
    fn read_ch_list(
        &mut self,
        what: &'static str,
        expected: usize,
    ) -> Result<Vec<Ch>, ProofError> {
        self.read_exact_count(what, expected)?;
        self.read_ch_vec(what, expected)
    }
    fn read_digest(&mut self) -> Result<[u64; DIGEST_ELEMS], ProofError> {
        let mut d = [0u64; DIGEST_ELEMS];
        for w in &mut d {
            *w = self.read_u64()?;
        }
        Ok(d)
    }
    fn read_cap(&mut self, what: &'static str, expected: usize) -> Result<Cap, ProofError> {
        let _ = what;
        if expected > self.remaining() / 64 {
            return Err(ProofError::TooShort);
        }
        let mut roots = Vec::with_capacity(expected);
        for _ in 0..expected {
            roots.push(self.read_digest()?);
        }
        Ok(MerkleCap::new(roots))
    }
    fn read_pruned(
        &mut self,
        what: &'static str,
    ) -> Result<PrunedMerklePaths<u64, DIGEST_ELEMS>, ProofError> {
        let n = self.read_count(what, MAX_PRUNE_DIGESTS)?;
        if n > self.remaining() / 64 {
            return Err(ProofError::TooShort);
        }
        let mut sibling_hashes = Vec::with_capacity(n);
        for _ in 0..n {
            sibling_hashes.push(self.read_digest()?);
        }
        Ok(PrunedMerklePaths { sibling_hashes })
    }
}

fn shape_err<T>(what: &'static str) -> Result<T, ProofError> {
    Err(ProofError::InvalidShape(what))
}

fn decode_proof(bytes: &[u8]) -> Result<P3Proof, ProofError> {
    if bytes.len() < HEADER_BYTES {
        return Err(ProofError::TooShort);
    }
    if bytes.len() > MAX_PROOF_V1_BYTES {
        return Err(ProofError::TooLong(bytes.len()));
    }
    if bytes[..8] != PROOF_MAGIC {
        return Err(ProofError::BadMagic);
    }
    if bytes[8] != PROOF_VERSION {
        return Err(ProofError::BadVersion(bytes[8]));
    }
    let declared = u32::from_le_bytes([bytes[9], bytes[10], bytes[11], bytes[12]]) as usize;
    let actual = bytes.len() - HEADER_BYTES;
    if declared != actual {
        return Err(ProofError::LengthMismatch { declared, actual });
    }
    let mut r = Reader {
        bytes: &bytes[HEADER_BYTES..],
        pos: 0,
    };

    let degree_bits = r.read_u32()? as usize;
    if degree_bits != EXPECTED_DEGREE_BITS {
        return Err(ProofError::CountMismatch {
            what: "degree_bits",
            expected: EXPECTED_DEGREE_BITS,
            got: degree_bits,
        });
    }
    let ood_pow_witness = r.read_val()?;
    if ood_pow_witness != Val::ZERO {
        return shape_err("ood_pow_witness must be zero with no OOD grinding");
    }
    let trace_cap = r.read_cap("commitments.trace cap", input_cap_len())?;
    let quotient_cap = r.read_cap("commitments.quotient_chunks cap", input_cap_len())?;
    let random_cap = match r.read_u8()? {
        0 => return shape_err("missing randomization commitment"),
        1 => Some(r.read_cap("commitments.random cap", input_cap_len())?),
        _ => return Err(ProofError::UnexpectedOption("commitments.random")),
    };
    let trace_local = r.read_ch_list("opened_values.trace_local", WIDTH)?;
    let trace_next = match r.read_u8()? {
        0 => None,
        1 => Some(r.read_ch_list("opened_values.trace_next", WIDTH)?),
        _ => return Err(ProofError::UnexpectedOption("opened_values.trace_next")),
    };
    match r.read_u8()? {
        0 => {}
        _ => return Err(ProofError::UnexpectedOption("opened_values.preprocessed")),
    }
    {
        let n = r.read_exact_count("opened_values.quotient_chunks", EXPECTED_QUOTIENT_CHUNKS)?;
        if n > r.remaining() / 16 {
            return Err(ProofError::TooShort);
        }
    }
    // Re-parse the already-validated outer count.
    // (read_exact_count consumed the count; recover by reading from a small
    // helper below instead of seeking backwards.)
    // NOTE: the count was consumed, so parse the chunks directly.
    let mut quotient_chunks = Vec::with_capacity(EXPECTED_QUOTIENT_CHUNKS);
    for _ in 0..EXPECTED_QUOTIENT_CHUNKS {
        quotient_chunks.push(r.read_ch_vec("quotient_chunk", 4)?);
    }
    let random_values = match r.read_u8()? {
        0 => None,
        1 => Some(r.read_ch_list("opened_values.random", 4)?),
        _ => return Err(ProofError::UnexpectedOption("opened_values.random")),
    };

    // Hidden randomization-codeword openings: (rounds, matrices, points, 4).
    let hidden_shape: [(usize, usize); 3] = [(1, 1), (1, 2), (EXPECTED_QUOTIENT_CHUNKS, 1)];
    let rounds = r.read_exact_count("pcs.hidden.rounds", 3)?;
    debug_assert_eq!(rounds, 3);
    let mut hidden: p3_commit::OpenedValues<Ch> = Vec::with_capacity(3);
    for &(matrices, points) in &hidden_shape {
        let m = r.read_exact_count("pcs.hidden.matrices", matrices)?;
        debug_assert_eq!(m, matrices);
        let mut round: Vec<Vec<Vec<Ch>>> = Vec::with_capacity(m);
        for _ in 0..m {
            let p = r.read_exact_count("pcs.hidden.points", points)?;
            let mut mat: Vec<Vec<Ch>> = Vec::with_capacity(p);
            for _ in 0..p {
                mat.push(r.read_ch_vec("pcs.hidden.values", NUM_RANDOM_CODEWORDS)?);
            }
            round.push(mat);
        }
        hidden.push(round);
    }

    let batch_pow_witness = r.read_val()?;
    {
        let n = r.read_exact_count("fri.commit_phase_commits", EXPECTED_FRI_COMMIT_ROUNDS)?;
        debug_assert_eq!(n, EXPECTED_FRI_COMMIT_ROUNDS);
    }
    let mut commit_phase_commits = Vec::with_capacity(EXPECTED_FRI_COMMIT_ROUNDS);
    for round in 0..EXPECTED_FRI_COMMIT_ROUNDS {
        commit_phase_commits.push(r.read_cap("fri.commit_cap", fri_round_cap_len(round))?);
    }
    let commit_pow_witnesses =
        r.read_val_list("fri.commit_pow_witnesses", EXPECTED_FRI_COMMIT_ROUNDS)?;

    {
        let n = r.read_exact_count("fri.input_openings", 3)?;
        debug_assert_eq!(n, 3);
    }
    let mut input_openings: Vec<BatchMultiOpening<Val, ValMmcs>> = Vec::with_capacity(3);
    for batch in 0..3usize {
        let widths = input_batch_widths(batch);
        let nq = r.read_exact_count("fri.opened_values.queries", NUM_QUERIES)?;
        debug_assert_eq!(nq, NUM_QUERIES);
        let mut opened_values: Vec<Vec<Vec<Val>>> = Vec::with_capacity(nq);
        for _ in 0..nq {
            let mut query: Vec<Vec<Val>> = Vec::with_capacity(widths.len());
            for &w in widths {
                query.push(r.read_val_vec("fri.opened_row", w)?);
            }
            opened_values.push(query);
        }
        let ns = r.read_exact_count("fri.salts.queries", NUM_QUERIES)?;
        debug_assert_eq!(ns, NUM_QUERIES);
        let mut salts: Vec<Vec<Vec<Val>>> = Vec::with_capacity(ns);
        for _ in 0..ns {
            let mut query: Vec<Vec<Val>> = Vec::with_capacity(widths.len());
            for _ in 0..widths.len() {
                query.push(r.read_val_vec("fri.salts.elems", crate::pcs::SALT_ELEMS)?);
            }
            salts.push(query);
        }
        let pruned = r.read_pruned("fri.input_pruned")?;
        input_openings.push(BatchMultiOpening {
            opened_values,
            opening_proof: (salts, pruned),
        });
    }

    {
        let n = r.read_exact_count("fri.commit_phase_openings", EXPECTED_FRI_COMMIT_ROUNDS)?;
        debug_assert_eq!(n, EXPECTED_FRI_COMMIT_ROUNDS);
    }
    let mut commit_phase_openings: Vec<CommitPhaseMultiStep<Ch, FriMmcs>> =
        Vec::with_capacity(EXPECTED_FRI_COMMIT_ROUNDS);
    for _ in 0..EXPECTED_FRI_COMMIT_ROUNDS {
        let nq = r.read_exact_count("fri.siblings.queries", NUM_QUERIES)?;
        debug_assert_eq!(nq, NUM_QUERIES);
        let mut sibling_values: Vec<Vec<Ch>> = Vec::with_capacity(nq);
        for _ in 0..nq {
            sibling_values.push(r.read_ch_vec("fri.siblings.values", 1)?);
        }
        let ns = r.read_exact_count("fri.commit_salts.queries", NUM_QUERIES)?;
        debug_assert_eq!(ns, NUM_QUERIES);
        let mut salts: Vec<Vec<Vec<Val>>> = Vec::with_capacity(ns);
        for _ in 0..ns {
            let mut query: Vec<Vec<Val>> = Vec::with_capacity(1);
            for _ in 0..1 {
                query.push(r.read_val_vec("fri.commit_salts.elems", crate::pcs::SALT_ELEMS)?);
            }
            salts.push(query);
        }
        let pruned = r.read_pruned("fri.commit_pruned")?;
        commit_phase_openings.push(CommitPhaseMultiStep {
            sibling_values,
            opening_proof: (salts, pruned),
        });
    }
    let final_poly = r.read_ch_list("fri.final_poly", 1)?;
    let query_pow_witness = r.read_val()?;

    if r.remaining() != 0 {
        return Err(ProofError::TrailingBytes(r.remaining()));
    }

    let fri = FriProof {
        batch_pow_witness,
        commit_phase_commits,
        commit_pow_witnesses,
        input_openings,
        commit_phase_openings,
        final_poly,
        query_pow_witness,
    };
    let random_values = random_values.ok_or(ProofError::InvalidShape("missing random opened values"))?;
    let trace_next = trace_next.ok_or(ProofError::InvalidShape("missing trace_next"))?;
    let commitments = Commitments {
        trace: trace_cap,
        quotient_chunks: quotient_cap,
        random: random_cap,
    };
    let opened_values = OpenedValues {
        trace_local,
        trace_next: Some(trace_next),
        preprocessed: None,
        quotient_chunks,
        random: Some(random_values),
    };
    Ok(Proof {
        commitments,
        opened_values,
        opening_proof: (hidden, fri),
        degree_bits,
        ood_pow_witness,
    })
}

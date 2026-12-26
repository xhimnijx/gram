#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use core::hint::black_box;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha512};

pub const DEPTH: usize = 32;
pub const STATEMENT_TAG: &[u8] = b"gram/v0/statement";
pub const WITNESS_MAGIC: &[u8; 8] = b"GRAMP1\x00\x03";
pub const CT_LEN: usize = 1852;
pub const MAX_FEE: u64 = u32::MAX as u64;

pub type Hash = [u8; 64];
pub type Path = [Hash; DEPTH];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputWitness {
    pub value: u64,
    pub sk_spend: [u8; 32],
    pub nk: [u8; 32],
    pub h_ek: Hash,
    pub rho: [u8; 32],
    pub rcm: [u8; 32],
    pub index: u32,
    pub path: Path,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputWitness {
    pub value: u64,
    pub address: Hash,
    pub rho: [u8; 32],
    pub rcm: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Witness {
    pub g: Hash,
    pub anchor: Hash,
    pub valid_until: u64,
    pub fee: u64,
    pub inputs: [InputWitness; 2],
    pub outputs: [OutputWitness; 2],
    pub ciphertexts: [[u8; CT_LEN]; 2],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vector {
    pub input_commitments: [Hash; 2],
    pub input_roots: [Hash; 2],
    pub nullifiers: [Hash; 2],
    pub output_commitments: [Hash; 2],
    pub ciphertext_hashes: [Hash; 2],
    pub statement: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelationError {
    Encoding,
    Arithmetic,
    DummyMembershipBypass,
    Conservation,
    FeeRange,
    DuplicateNullifier,
    DuplicateCommitment,
}

fn hash_parts(tag: &[u8], parts: &[&[u8]]) -> Hash {
    let mut h = Sha512::new();
    h.update(tag);
    h.update([0u8]);
    for part in parts {
        h.update(part);
    }
    let out = h.finalize();
    let mut result = [0u8; 64];
    result.copy_from_slice(&out);
    result
}

pub fn h_spend(g: &Hash, sk: &[u8; 32]) -> Hash {
    hash_parts(b"gram/v0/spend", &[g, sk])
}

pub fn h_nfpk(g: &Hash, nk: &[u8; 32]) -> Hash {
    hash_parts(b"gram/v0/nfpk", &[g, nk])
}

pub fn h_ek(g: &Hash, ek: &[u8]) -> Hash {
    hash_parts(b"gram/v0/ek", &[g, ek])
}

pub fn address_from_ak(g: &Hash, ak: &Hash, nfpk: &Hash, h_ek: &Hash) -> Hash {
    hash_parts(b"gram/v0/address", &[g, ak, nfpk, h_ek])
}

pub fn derive_address(g: &Hash, sk: &[u8; 32], nk: &[u8; 32], h_ek: &Hash) -> Hash {
    let ak = h_spend(g, sk);
    let nfpk = h_nfpk(g, nk);
    address_from_ak(g, &ak, &nfpk, h_ek)
}

pub fn note_commitment(
    g: &Hash,
    version: u8,
    asset: u16,
    value: u64,
    address: &Hash,
    rho: &[u8; 32],
    rcm: &[u8; 32],
) -> Hash {
    hash_parts(
        b"gram/v0/note",
        &[
            g,
            &[version],
            &asset.to_le_bytes(),
            &value.to_le_bytes(),
            address,
            rho,
            rcm,
        ],
    )
}

pub fn h_leaf(g: &Hash, commitment: &Hash) -> Hash {
    hash_parts(b"gram/v0/leaf", &[g, commitment])
}

pub fn h_node(g: &Hash, level: u8, left: &Hash, right: &Hash) -> Hash {
    hash_parts(b"gram/v0/node", &[g, &[level], left, right])
}

pub fn h_ct(g: &Hash, index: u8, ciphertext: &[u8]) -> Hash {
    hash_parts(b"gram/v0/ct", &[g, &[index], ciphertext])
}

fn prf_nf(g: &Hash, nk: &[u8; 32], commitment: &Hash) -> Hash {
    let mut mac: Hmac<Sha512> = Hmac::new_from_slice(nk).expect("HMAC accepts any key length");
    mac.update(b"gram/v0/nf");
    mac.update(&[0u8]);
    mac.update(g);
    mac.update(commitment);
    let out = mac.finalize().into_bytes();
    let mut result = [0u8; 64];
    result.copy_from_slice(&out);
    result
}

pub fn empty_roots(g: &Hash) -> [Hash; DEPTH + 1] {
    let mut roots = [[0u8; 64]; DEPTH + 1];
    roots[0] = hash_parts(b"gram/v0/empty-leaf", &[g]);
    for level in 0..DEPTH {
        roots[level + 1] = h_node(g, level as u8, &roots[level], &roots[level]);
    }
    roots
}

pub fn path_root(g: &Hash, commitment: &Hash, index: u32, path: &Path) -> Hash {
    let mut current = h_leaf(g, commitment);
    for (level, sibling) in path.iter().enumerate() {
        // Branchless conditional swap. The bit selects which child is left;
        // no index-dependent control flow reaches the hash or prover trace.
        let mask = 0u8.wrapping_sub(((index >> level) & 1) as u8);
        let mut left = [0u8; 64];
        let mut right = [0u8; 64];
        for byte in 0..64 {
            left[byte] = (current[byte] & !mask) | (sibling[byte] & mask);
            right[byte] = (sibling[byte] & !mask) | (current[byte] & mask);
        }
        current = h_node(g, level as u8, &left, &right);
    }
    current
}

fn ct_equal(a: &Hash, b: &Hash) -> u8 {
    let mut diff = 0u8;
    for i in 0..64 {
        diff |= a[i] ^ b[i];
    }
    let nonzero = diff | diff.wrapping_neg();
    let is_zero = ((nonzero >> 7) ^ 1) & 1;
    is_zero
}

pub fn evaluate(wire: &[u8]) -> Result<Vec<u8>, RelationError> {
    let witness = decode(wire)?;
    evaluate_witness(&witness).map(|vector| vector.statement)
}

pub fn evaluate_witness(witness: &Witness) -> Result<Vector, RelationError> {
    if witness.fee < 1 || witness.fee > MAX_FEE {
        return Err(RelationError::FeeRange);
    }
    let g = witness.g;
    let mut input_commitments = [[0u8; 64]; 2];
    let mut input_roots = [[0u8; 64]; 2];
    let mut nullifiers = [[0u8; 64]; 2];
    let mut sum_in: u128 = 0;

    for i in 0..2 {
        let input = &witness.inputs[i];
        let ak = h_spend(&g, &input.sk_spend);
        let nfpk = h_nfpk(&g, &input.nk);
        let address = address_from_ak(&g, &ak, &nfpk, &input.h_ek);
        let commitment = note_commitment(
            &g,
            0,
            0,
            input.value,
            &address,
            &input.rho,
            &input.rcm,
        );

        // The Merkle work is unconditional. black_box prevents LLVM from sinking it
        // into the value-zero acceptance branch.
        let root = path_root(&g, &commitment, input.index, &input.path);
        let root = black_box(root);
        let is_zero = ((input.value == 0) as u8) | 0;
        let is_member = ct_equal(&root, &witness.anchor);
        let accept = black_box(is_zero | is_member);
        if accept == 0 {
            return Err(RelationError::DummyMembershipBypass);
        }

        let nf = prf_nf(&g, &input.nk, &commitment);
        input_commitments[i] = commitment;
        input_roots[i] = root;
        nullifiers[i] = nf;
        sum_in = sum_in
            .checked_add(input.value as u128)
            .ok_or(RelationError::Arithmetic)?;
    }

    let mut output_commitments = [[0u8; 64]; 2];
    let mut ciphertext_hashes = [[0u8; 64]; 2];
    let mut sum_out: u128 = 0;

    for j in 0..2 {
        let output = &witness.outputs[j];
        output_commitments[j] = note_commitment(
            &g,
            0,
            0,
            output.value,
            &output.address,
            &output.rho,
            &output.rcm,
        );
        ciphertext_hashes[j] = h_ct(&g, j as u8, &witness.ciphertexts[j]);
        sum_out = sum_out
            .checked_add(output.value as u128)
            .ok_or(RelationError::Arithmetic)?;
    }

    let rhs = sum_out
        .checked_add(witness.fee as u128)
        .ok_or(RelationError::Arithmetic)?;
    if sum_in != rhs {
        return Err(RelationError::Conservation);
    }
    if nullifiers[0] == nullifiers[1] {
        return Err(RelationError::DuplicateNullifier);
    }
    if output_commitments[0] == output_commitments[1] {
        return Err(RelationError::DuplicateCommitment);
    }

    let mut statement = Vec::with_capacity(STATEMENT_TAG.len() + 1 + 64 + 1 + 64 + 8 + 8 + 6 * 64);
    statement.extend_from_slice(STATEMENT_TAG);
    statement.push(0);
    statement.extend_from_slice(&g);
    statement.push(0); // transaction/note version
    statement.extend_from_slice(&witness.anchor);
    statement.extend_from_slice(&witness.valid_until.to_le_bytes());
    statement.extend_from_slice(&witness.fee.to_le_bytes());
    for nf in nullifiers {
        statement.extend_from_slice(&nf);
    }
    for j in 0..2 {
        statement.extend_from_slice(&output_commitments[j]);
        statement.extend_from_slice(&ciphertext_hashes[j]);
    }

    Ok(Vector {
        input_commitments,
        input_roots,
        nullifiers,
        output_commitments,
        ciphertext_hashes,
        statement,
    })
}

/// Node-level checks that are deliberately outside the zero-knowledge guest.
pub fn check_node_uniqueness(vector: &Vector) -> Result<(), RelationError> {
    if vector.nullifiers[0] == vector.nullifiers[1] {
        return Err(RelationError::DuplicateNullifier);
    }
    if vector.output_commitments[0] == vector.output_commitments[1] {
        return Err(RelationError::DuplicateCommitment);
    }
    Ok(())
}

fn push_hash(dst: &mut Vec<u8>, h: &Hash) {
    dst.extend_from_slice(h);
}

pub fn encode(witness: &Witness) -> Vec<u8> {
    let mut out = Vec::with_capacity(10_000);
    out.extend_from_slice(WITNESS_MAGIC);
    push_hash(&mut out, &witness.g);
    push_hash(&mut out, &witness.anchor);
    out.extend_from_slice(&witness.valid_until.to_le_bytes());
    out.extend_from_slice(&witness.fee.to_le_bytes());
    for input in &witness.inputs {
        out.extend_from_slice(&input.value.to_le_bytes());
        out.extend_from_slice(&input.sk_spend);
        out.extend_from_slice(&input.nk);
        push_hash(&mut out, &input.h_ek);
        out.extend_from_slice(&input.rho);
        out.extend_from_slice(&input.rcm);
        out.extend_from_slice(&input.index.to_le_bytes());
        for node in &input.path {
            push_hash(&mut out, node);
        }
    }
    for output in &witness.outputs {
        out.extend_from_slice(&output.value.to_le_bytes());
        push_hash(&mut out, &output.address);
        out.extend_from_slice(&output.rho);
        out.extend_from_slice(&output.rcm);
    }
    for ct in &witness.ciphertexts {
        out.extend_from_slice(ct);
    }
    out
}

fn take<'a>(wire: &'a [u8], at: &mut usize, n: usize) -> Result<&'a [u8], RelationError> {
    let end = at.checked_add(n).ok_or(RelationError::Encoding)?;
    if end > wire.len() {
        return Err(RelationError::Encoding);
    }
    let result = &wire[*at..end];
    *at = end;
    Ok(result)
}

fn take_hash(wire: &[u8], at: &mut usize) -> Result<Hash, RelationError> {
    let mut h = [0u8; 64];
    h.copy_from_slice(take(wire, at, 64)?);
    Ok(h)
}

fn take_u64(wire: &[u8], at: &mut usize) -> Result<u64, RelationError> {
    let mut b = [0u8; 8];
    b.copy_from_slice(take(wire, at, 8)?);
    Ok(u64::from_le_bytes(b))
}

fn take_u32(wire: &[u8], at: &mut usize) -> Result<u32, RelationError> {
    let mut b = [0u8; 4];
    b.copy_from_slice(take(wire, at, 4)?);
    Ok(u32::from_le_bytes(b))
}

fn take_32(wire: &[u8], at: &mut usize) -> Result<[u8; 32], RelationError> {
    let mut b = [0u8; 32];
    b.copy_from_slice(take(wire, at, 32)?);
    Ok(b)
}

pub fn decode(wire: &[u8]) -> Result<Witness, RelationError> {
    let mut at = 0usize;
    if take(wire, &mut at, 8)? != WITNESS_MAGIC {
        return Err(RelationError::Encoding);
    }
    let g = take_hash(wire, &mut at)?;
    let anchor = take_hash(wire, &mut at)?;
    let valid_until = take_u64(wire, &mut at)?;
    let fee = take_u64(wire, &mut at)?;

    let input_placeholder: InputWitness = InputWitness {
        value: 0,
        sk_spend: [0; 32],
        nk: [0; 32],
        h_ek: [0; 64],
        rho: [0; 32],
        rcm: [0; 32],
        index: 0,
        path: [[0; 64]; DEPTH],
    };
    let mut input_values = [input_placeholder; 2];
    for slot in &mut input_values {
        let value = take_u64(wire, &mut at)?;
        let sk_spend = take_32(wire, &mut at)?;
        let nk = take_32(wire, &mut at)?;
        let h_ek = take_hash(wire, &mut at)?;
        let rho = take_32(wire, &mut at)?;
        let rcm = take_32(wire, &mut at)?;
        let index = take_u32(wire, &mut at)?;
        let mut path = [[0u8; 64]; DEPTH];
        for node in &mut path {
            *node = take_hash(wire, &mut at)?;
        }
        *slot = InputWitness {
            value,
            sk_spend,
            nk,
            h_ek,
            rho,
            rcm,
            index,
            path,
        };
    }

    let mut outputs = [OutputWitness {
        value: 0,
        address: [0; 64],
        rho: [0; 32],
        rcm: [0; 32],
    }; 2];
    for slot in &mut outputs {
        *slot = OutputWitness {
            value: take_u64(wire, &mut at)?,
            address: take_hash(wire, &mut at)?,
            rho: take_32(wire, &mut at)?,
            rcm: take_32(wire, &mut at)?,
        };
    }
    let mut ciphertexts = [[0u8; CT_LEN]; 2];
    for ct in &mut ciphertexts {
        ct.copy_from_slice(take(wire, &mut at, CT_LEN)?);
    }
    if at != wire.len() {
        return Err(RelationError::Encoding);
    }
    Ok(Witness {
        g,
        anchor,
        valid_until,
        fee,
        inputs: input_values,
        outputs,
        ciphertexts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_roundtrip() {
        let witness = Witness {
            g: [1; 64],
            anchor: [2; 64],
            valid_until: 9,
            fee: 1,
            inputs: [InputWitness {
                value: 0,
                sk_spend: [3; 32],
                nk: [4; 32],
                h_ek: [5; 64],
                rho: [10; 32],
                rcm: [11; 32],
                index: 0,
                path: [[6; 64]; DEPTH],
            }; 2],
            outputs: [OutputWitness {
                value: 0,
                address: [7; 64],
                rho: [8; 32],
                rcm: [9; 32],
            }; 2],
            ciphertexts: [[0xaa; CT_LEN]; 2],
        };
        assert_eq!(decode(&encode(&witness)).unwrap(), witness);
    }
}

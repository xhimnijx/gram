#![forbid(unsafe_code)]

//! Shielded addresses, note commitments, nullifiers and the append-only
//! depth-32 note tree. No proof backend or wallet encryption is implemented.

use std::collections::BTreeMap;

use gram_types::{
    hash_tagged, Hash, Scalar, ANCHOR_WINDOW, DOMAIN_ADDRESS, DOMAIN_EK, DOMAIN_EMPTY_LEAF,
    DOMAIN_LEAF, DOMAIN_NF, DOMAIN_NFPK, DOMAIN_NODE, DOMAIN_NOTE, DOMAIN_SPEND, TREE_CAPACITY,
    TREE_DEPTH,
};
use hmac::{Hmac, Mac};
use sha2::Sha512;

pub type Path = [Hash; TREE_DEPTH];

pub fn h_spend(g: &Hash, sk_spend: &Scalar) -> Hash {
    hash_tagged(DOMAIN_SPEND, &[g, sk_spend])
}

pub fn h_nfpk(g: &Hash, nk: &Scalar) -> Hash {
    hash_tagged(DOMAIN_NFPK, &[g, nk])
}

pub fn h_ek(g: &Hash, ek_kem: &[u8]) -> Hash {
    hash_tagged(DOMAIN_EK, &[g, ek_kem])
}

pub fn address_from_ak(g: &Hash, ak: &Hash, nfpk: &Hash, h_ek: &Hash) -> Hash {
    hash_tagged(DOMAIN_ADDRESS, &[g, ak, nfpk, h_ek])
}

pub fn derive_address(g: &Hash, sk_spend: &Scalar, nk: &Scalar, h_ek: &Hash) -> Hash {
    address_from_ak(g, &h_spend(g, sk_spend), &h_nfpk(g, nk), h_ek)
}

pub fn note_commitment(
    g: &Hash,
    version: u8,
    asset: u16,
    value: u64,
    address: &Hash,
    rho: &Scalar,
    rcm: &Scalar,
) -> Hash {
    hash_tagged(
        DOMAIN_NOTE,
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

pub fn nullifier(g: &Hash, nk: &Scalar, commitment: &Hash) -> Hash {
    let mut mac: Hmac<Sha512> = Hmac::new_from_slice(nk).expect("HMAC accepts a 32-byte key");
    mac.update(DOMAIN_NF.as_bytes());
    mac.update(&[0u8]);
    mac.update(g);
    mac.update(commitment);
    let out = mac.finalize().into_bytes();
    let mut result = [0u8; 64];
    result.copy_from_slice(&out);
    result
}

pub fn h_leaf(g: &Hash, c: &Hash) -> Hash {
    hash_tagged(DOMAIN_LEAF, &[g, c])
}

pub fn h_node(g: &Hash, level: u8, left: &Hash, right: &Hash) -> Hash {
    hash_tagged(DOMAIN_NODE, &[g, &[level], left, right])
}

pub fn path_root(g: &Hash, commitment: &Hash, index: u32, path: &Path) -> Hash {
    let mut current = h_leaf(g, commitment);
    for (level, sibling) in path.iter().enumerate() {
        let (left, right) = if ((index >> level) & 1) == 0 {
            (current, *sibling)
        } else {
            (*sibling, current)
        };
        current = h_node(g, level as u8, &left, &right);
    }
    current
}

pub fn empty_roots(g: &Hash) -> [Hash; TREE_DEPTH + 1] {
    let mut roots = [[0u8; 64]; TREE_DEPTH + 1];
    roots[0] = hash_tagged(DOMAIN_EMPTY_LEAF, &[g]);
    for level in 0..TREE_DEPTH {
        roots[level + 1] = h_node(g, level as u8, &roots[level], &roots[level]);
    }
    roots
}

#[derive(Clone, Debug)]
pub struct Note {
    pub version: u8,
    pub asset: u16,
    pub value: u64,
    pub address: Hash,
    pub rho: Scalar,
    pub rcm: Scalar,
}

impl Note {
    pub fn commitment(&self, g: &Hash) -> Hash {
        note_commitment(
            g,
            self.version,
            self.asset,
            self.value,
            &self.address,
            &self.rho,
            &self.rcm,
        )
    }
}

/// Fresh dummy input material. The caller supplies fresh public-test/secret
/// bytes; this function never samples or reuses randomness.
#[derive(Clone, Debug)]
pub struct DummyNote {
    pub address: Hash,
    pub commitment: Hash,
    pub nullifier: Hash,
    pub sk_spend: Scalar,
    pub nk: Scalar,
    pub h_ek: Hash,
    pub rho: Scalar,
    pub rcm: Scalar,
}

pub fn dummy_input(
    g: &Hash,
    sk_spend: Scalar,
    nk: Scalar,
    h_ek: Hash,
    rho: Scalar,
    rcm: Scalar,
) -> DummyNote {
    let address = derive_address(g, &sk_spend, &nk, &h_ek);
    let commitment = note_commitment(g, 0, 0, 0, &address, &rho, &rcm);
    let nf = nullifier(g, &nk, &commitment);
    DummyNote {
        address,
        commitment,
        nullifier: nf,
        sk_spend,
        nk,
        h_ek,
        rho,
        rcm,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TreeError {
    Full,
    IndexOutOfRange,
}

/// Sparse append-only tree. Only populated nodes are stored; missing siblings
/// use the deterministic empty roots. Hash-map iteration is never used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteTree {
    g: Hash,
    filled: u64,
    nodes: [BTreeMap<u64, Hash>; TREE_DEPTH + 1],
    zeros: [Hash; TREE_DEPTH + 1],
}

impl NoteTree {
    pub fn new(g: Hash) -> Self {
        Self {
            g,
            filled: 0,
            nodes: std::array::from_fn(|_| BTreeMap::new()),
            zeros: empty_roots(&g),
        }
    }

    pub fn len(&self) -> u64 {
        self.filled
    }

    pub fn is_empty(&self) -> bool {
        self.filled == 0
    }

    pub fn root(&self) -> Hash {
        self.nodes[TREE_DEPTH]
            .get(&0)
            .copied()
            .unwrap_or(self.zeros[TREE_DEPTH])
    }

    pub fn append(&mut self, commitment: &Hash) -> Result<(u64, Hash), TreeError> {
        if self.filled >= TREE_CAPACITY {
            return Err(TreeError::Full);
        }
        let index = self.filled;
        let mut current = h_leaf(&self.g, commitment);
        self.nodes[0].insert(index, current);
        for level in 0..TREE_DEPTH {
            let child_index = index >> level;
            let sibling_index = child_index ^ 1;
            let sibling = self.nodes[level]
                .get(&sibling_index)
                .copied()
                .unwrap_or(self.zeros[level]);
            let (left, right) = if child_index & 1 == 0 {
                (current, sibling)
            } else {
                (sibling, current)
            };
            current = h_node(&self.g, level as u8, &left, &right);
            self.nodes[level + 1].insert(index >> (level + 1), current);
        }
        self.filled += 1;
        Ok((index, self.root()))
    }

    pub fn path(&self, index: u64) -> Result<Path, TreeError> {
        if index >= self.filled {
            return Err(TreeError::IndexOutOfRange);
        }
        let mut path = [[0u8; 64]; TREE_DEPTH];
        for (level, slot) in path.iter_mut().enumerate() {
            let sibling_index = (index >> level) ^ 1;
            *slot = self.nodes[level]
                .get(&sibling_index)
                .copied()
                .unwrap_or(self.zeros[level]);
        }
        Ok(path)
    }
}

/// The only dummy predicate. There is no caller-supplied dummy flag.
pub fn is_dummy_value(value: u64) -> bool {
    value == 0
}

/// Root-window relation used by the state machine; kept here so the test
/// oracle can exercise the same arithmetic without a state dependency.
pub fn anchor_height_allowed(block_height: u64, anchor_height: u64) -> bool {
    let lower = block_height.saturating_sub(ANCHOR_WINDOW);
    anchor_height >= lower && anchor_height < block_height
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(g: &Hash, label: u8) -> Scalar {
        hash_tagged("gram/test/seed", &[g, &[label]])[..32].try_into().unwrap()
    }

    #[test]
    fn address_commitment_and_nullifier_bind_all_parts() {
        let g = [9u8; 64];
        let sk = seed(&g, 1);
        let nk = seed(&g, 2);
        let hek = h_ek(&g, b"public-kem-key");
        let a = derive_address(&g, &sk, &nk, &hek);
        let rho = seed(&g, 3);
        let rcm = seed(&g, 4);
        let c = note_commitment(&g, 0, 0, 7, &a, &rho, &rcm);
        let nf = nullifier(&g, &nk, &c);
        assert_ne!(c, note_commitment(&g, 0, 0, 8, &a, &rho, &rcm));
        assert_ne!(c, note_commitment(&g, 0, 0, 7, &a, &seed(&g, 5), &rcm));
        assert_ne!(a, address_from_ak(&g, &h_spend(&g, &sk), &h_nfpk(&g, &nk), &[1; 64]));
        assert_ne!(nf, nullifier(&g, &seed(&g, 6), &c));
        assert_ne!(nf, nullifier(&g, &nk, &[0u8; 64]));
    }

    #[test]
    fn tree_is_append_only_and_paths_recompute_roots() {
        let g = [3u8; 64];
        let mut t = NoteTree::new(g);
        assert_eq!(t.root(), empty_roots(&g)[TREE_DEPTH]);
        let mut last = t.root();
        for i in 0..7u8 {
            let c = [i.wrapping_mul(17); 64];
            let (index, root) = t.append(&c).unwrap();
            assert_eq!(index, i as u64);
            assert_ne!(root, last);
            last = root;
            assert_eq!(t.root(), root);
            assert_eq!(path_root(&g, &c, index as u32, &t.path(index).unwrap()), root);
        }
        assert_eq!(t.path(7), Err(TreeError::IndexOutOfRange));
    }

    #[test]
    fn dummy_is_value_zero_only_and_keeps_nullifier_distribution() {
        let g = [11u8; 64];
        let sk = seed(&g, 20);
        let nk = seed(&g, 21);
        let hek = h_ek(&g, b"dummy-public-ek");
        let d = dummy_input(&g, sk, nk, hek, seed(&g, 23), seed(&g, 24));
        assert!(is_dummy_value(0));
        assert!(!is_dummy_value(1));
        assert_eq!(d.commitment, note_commitment(&g, 0, 0, 0, &d.address, &d.rho, &d.rcm));
        assert_eq!(d.nullifier, nullifier(&g, &d.nk, &d.commitment));
        assert_eq!(anchor_height_allowed(1, 0), true);
        assert_eq!(anchor_height_allowed(2001, 0), false);
        assert_eq!(anchor_height_allowed(2001, 1), true);
    }
}

//! pool_v1 incremental state trees and public-state digest.
//!
//! * Commitments: exact depth-32 Poseidon1 Merkle tree from
//!   `gram-circuit-v1`: leaves are `hash_leaf_v1(g_pool1, cm)`, nodes are
//!   `hash_node_v1(g_pool1, level, L, R)`, zero subtree roots use
//!   `cm = 0^12`.  Digests are 12 KoalaBear words (48 canonical bytes).
//! * Nullifiers: path-compressed radix SMT over the full 384-bit (48-byte)
//!   nullifier, MSB first.  Hash values remain 64-byte SHA-512 `H_tag`
//!   digests with v1 domains (`gram/v1/nf-empty`, `nf-leaf`, `nf-node`).
//! * Anchor ring: perfect depth-11 tree over 2,048 leaves (2,000 ring slots +
//!   48 padding); a slot holds a commitment-root `DigestV1`.
//! * Immature queue: 100 buckets of dynamic 1..=128 `DigestV1` outputs.  Each
//!   bucket hashes `H_tag("gram/v1/immature-bucket", bucket || count || outputs)`
//!   (or `immature-empty`); a depth-7 tree over 128 bucket leaves is the root.
//! * Exit ledger: append-only perfect depth-32 SHA-512 H_tag Merkle tree over
//!   canonical `ExitClaim` encodings (`gram/v1/exit-*`), frontier in meta.
//! * State root: 64-byte SHA-512 H_tag over `g_pool1(48) || pool_id=1 ||
//!   height(u64 LE) || commitment_root(48) || nullifier_root(64) ||
//!   anchor_ring_root(64) || immature_queue_root(64) || exit_ledger_root(64) ||
//!   six u128 LE counters || pool_version=1`, tag `gram/v1/state-root`.
//!
//! The exact anchor/immature/exit-ledger/state-root formulas are A2/V1-2
//! storage choices (the V1-1 spec fixes the circuit commitment tree only);
//! they are documented here and in README.

use std::collections::BTreeMap;

use gram_circuit_v1::native::{hash_leaf_v1, hash_node_v1};
use gram_circuit_v1::types::Val;
use gram_pow::DigestV1;
use gram_types::{hash_tagged, Hash};
use p3_field::{PrimeCharacteristicRing, PrimeField32};

use crate::types::SupplyCounters;
use crate::StorageError;

pub const ANCHOR_TREE_DEPTH: usize = 11;
pub const ANCHOR_RING_SLOTS: usize = 2000;
pub const ANCHOR_TREE_LEAVES: usize = 2048;
pub const IMMATURE_BUCKETS: usize = 100;
pub const IMMATURE_TREE_DEPTH: usize = 7;
pub const IMMATURE_TREE_LEAVES: usize = 128;

// ---------------------------------------------------------------------------
// Digest helpers
// ---------------------------------------------------------------------------

pub(crate) fn digest_raw(digest: &DigestV1) -> [u8; 48] {
    gram_pow::encode_digest_v1(digest).expect("canonical digest by construction")
}

pub(crate) fn digest_from_raw(bytes: &[u8]) -> Result<DigestV1, StorageError> {
    gram_pow::decode_digest_v1(bytes).map_err(|error| error.to_string()).map_err(StorageError::Codec)
}

pub(crate) fn digest_to_field(digest: &DigestV1) -> [Val; 12] {
    std::array::from_fn(|index| Val::new(digest[index]))
}

pub(crate) fn field_to_digest(field: &[Val; 12]) -> DigestV1 {
    std::array::from_fn(|index| field[index].as_canonical_u32())
}

// ---------------------------------------------------------------------------
// Nullifier radix SMT (384-bit keys, 64-byte SHA-512 hash values)
// ---------------------------------------------------------------------------

pub fn nf_empty_root() -> Hash {
    hash_tagged("gram/v1/nf-empty", &[])
}

pub fn nf_leaf_hash(key: &DigestV1) -> Hash {
    hash_tagged("gram/v1/nf-leaf", &[&digest_raw(key)])
}

pub fn nf_node_hash(depth: u16, left: &Hash, right: &Hash) -> Hash {
    hash_tagged("gram/v1/nf-node", &[&depth.to_be_bytes(), left, right])
}

fn bit(key: &DigestV1, depth: u16) -> u8 {
    let bytes = digest_raw(key);
    let index = depth as usize;
    (bytes[index / 8] >> (7 - (index % 8))) & 1
}

fn first_diff_bit(a: &DigestV1, b: &DigestV1) -> Option<u16> {
    let a = digest_raw(a);
    let b = digest_raw(b);
    for index in 0..384usize {
        let x = (a[index / 8] >> (7 - (index % 8))) & 1;
        let y = (b[index / 8] >> (7 - (index % 8))) & 1;
        if x != y {
            return Some(index as u16);
        }
    }
    None
}

/// The first `depth` bits of `key`, with later bits zeroed.  Clearing bits can
/// only lower each canonical KoalaBear word, so the result stays canonical.
fn prefix_bits(key: &DigestV1, depth: u16) -> DigestV1 {
    let mut bytes = digest_raw(key);
    let d = depth as usize;
    let full_bytes = d / 8;
    let rem = d % 8;
    if full_bytes < 48 {
        if rem != 0 {
            let keep = 0xffu8 << (8 - rem);
            bytes[full_bytes] &= keep;
            for byte in bytes.iter_mut().skip(full_bytes + 1) {
                *byte = 0;
            }
        } else {
            for byte in bytes.iter_mut().skip(full_bytes) {
                *byte = 0;
            }
        }
    }
    digest_from_raw(&bytes).expect("bit-prefix of canonical digest remains canonical")
}

fn nf_node_key(depth: u16, prefix: &DigestV1) -> Vec<u8> {
    let mut key = Vec::with_capacity(50);
    key.extend_from_slice(&depth.to_be_bytes());
    key.extend_from_slice(&digest_raw(prefix));
    key
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RootRef {
    /// 0 = empty, 1 = leaf, 2 = branch.
    pub kind: u8,
    pub depth: u16,
    /// Leaf: full 48-byte key (depth MUST be 0).  Branch: prefix of length
    /// `depth`, rest zero.
    pub bits: DigestV1,
    pub hash: Hash,
}

impl RootRef {
    pub(crate) fn empty() -> Self {
        Self {
            kind: 0,
            depth: 0,
            bits: [0u32; 12],
            hash: nf_empty_root(),
        }
    }

    pub(crate) fn leaf(key: &DigestV1) -> Self {
        Self {
            kind: 1,
            depth: 0,
            bits: *key,
            hash: nf_leaf_hash(key),
        }
    }

    pub(crate) fn branch(depth: u16, prefix: DigestV1, hash: Hash) -> Self {
        Self {
            kind: 2,
            depth,
            bits: prefix,
            hash,
        }
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(115);
        out.push(self.kind);
        out.extend_from_slice(&self.depth.to_le_bytes());
        out.extend_from_slice(&digest_raw(&self.bits));
        out.extend_from_slice(&self.hash);
        out
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() != 115 || bytes[0] > 2 {
            return Err(StorageError::CorruptState(
                "invalid nullifier root reference".into(),
            ));
        }
        let kind = bytes[0];
        let depth = u16::from_le_bytes(bytes[1..3].try_into().unwrap());
        let bits = digest_from_raw(&bytes[3..51])?;
        let hash: Hash = bytes[51..115].try_into().unwrap();
        match kind {
            0 => {
                if depth != 0 || bits != [0u32; 12] || hash != nf_empty_root() {
                    return Err(StorageError::CorruptState(
                        "non-canonical empty nullifier root".into(),
                    ));
                }
            }
            1 => {
                // A compressed leaf always records depth 0; its position in the
                // branch structure is carried by its parent/root path, never by
                // a misleading leaf depth.
                if depth != 0 || hash != nf_leaf_hash(&bits) {
                    return Err(StorageError::CorruptState(
                        "nullifier leaf root hash/depth mismatch".into(),
                    ));
                }
            }
            2 => {
                if depth >= 384 || bits != prefix_bits(&bits, depth) {
                    return Err(StorageError::CorruptState(
                        "invalid nullifier branch prefix".into(),
                    ));
                }
            }
            _ => unreachable!(),
        }
        Ok(Self {
            kind,
            depth,
            bits,
            hash,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChildRef {
    /// 1 = leaf, 2 = branch.
    pub kind: u8,
    pub depth: u16,
    /// Leaf: full key (depth 0).  Branch: its shared prefix of length depth.
    pub bits: DigestV1,
    pub hash: Hash,
}

const CHILD_LEN: usize = 1 + 2 + 48 + 64;
const BRANCH_LEN: usize = 2 * CHILD_LEN;

impl ChildRef {
    fn leaf(key: &DigestV1) -> Self {
        Self {
            kind: 1,
            depth: 0,
            bits: *key,
            hash: nf_leaf_hash(key),
        }
    }

    fn branch(depth: u16, prefix: DigestV1, hash: Hash) -> Self {
        Self {
            kind: 2,
            depth,
            bits: prefix,
            hash,
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.kind);
        out.extend_from_slice(&self.depth.to_le_bytes());
        out.extend_from_slice(&digest_raw(&self.bits));
        out.extend_from_slice(&self.hash);
    }

    fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() != CHILD_LEN {
            return Err(StorageError::CorruptState(
                "invalid nullifier child reference length".into(),
            ));
        }
        let kind = bytes[0];
        let depth = u16::from_le_bytes(bytes[1..3].try_into().unwrap());
        let bits = digest_from_raw(&bytes[3..51])?;
        let hash: Hash = bytes[51..115].try_into().unwrap();
        match kind {
            1 => {
                if depth != 0 || hash != nf_leaf_hash(&bits) {
                    return Err(StorageError::CorruptState(
                        "invalid nullifier leaf child".into(),
                    ));
                }
            }
            2 => {
                if depth >= 384 || bits != prefix_bits(&bits, depth) {
                    return Err(StorageError::CorruptState(
                        "invalid nullifier branch child".into(),
                    ));
                }
            }
            _ => {
                return Err(StorageError::CorruptState(
                    "invalid nullifier child kind".into(),
                ))
            }
        }
        Ok(Self {
            kind,
            depth,
            bits,
            hash,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BranchNode {
    pub left: ChildRef,
    pub right: ChildRef,
}

impl BranchNode {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BRANCH_LEN);
        self.left.encode_into(&mut out);
        self.right.encode_into(&mut out);
        debug_assert_eq!(out.len(), BRANCH_LEN);
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() != BRANCH_LEN {
            return Err(StorageError::CorruptState(
                "invalid nullifier branch record length".into(),
            ));
        }
        Ok(Self {
            left: ChildRef::decode(&bytes[..CHILD_LEN])?,
            right: ChildRef::decode(&bytes[CHILD_LEN..])?,
        })
    }

    fn hash(&self, depth: u16) -> Hash {
        nf_node_hash(depth, &self.left.hash, &self.right.hash)
    }
}

struct Frame {
    depth: u16,
    prefix: DigestV1,
    node: BranchNode,
    side: u8,
}

pub(crate) struct NfTrie<'a> {
    pub root: RootRef,
    pub nodes: BTreeMap<Vec<u8>, Vec<u8>>,
    reader: &'a dyn Fn(&[u8]) -> Result<Option<Vec<u8>>, StorageError>,
}

impl<'a> NfTrie<'a> {
    pub(crate) fn new(
        root: RootRef,
        reader: &'a dyn Fn(&[u8]) -> Result<Option<Vec<u8>>, StorageError>,
    ) -> Self {
        Self {
            root,
            nodes: BTreeMap::new(),
            reader,
        }
    }

    fn read_branch(&self, depth: u16, prefix: &DigestV1) -> Result<BranchNode, StorageError> {
        let key = nf_node_key(depth, prefix);
        let bytes = match self.nodes.get(&key) {
            Some(value) => value.clone(),
            None => (self.reader)(&key)?.ok_or_else(|| {
                StorageError::CorruptState(format!(
                    "missing nullifier branch depth={depth} key={:02x?}",
                    &key[..]
                ))
            })?,
        };
        BranchNode::decode(&bytes)
    }

    fn replace_child(
        &mut self,
        mut updated: BranchNode,
        cur_depth: u16,
        cur_prefix: &DigestV1,
        side: u8,
        frames: &[Frame],
        replacement: ChildRef,
    ) -> Hash {
        if side == 0 {
            updated.left = replacement;
        } else {
            updated.right = replacement;
        }
        let mut child_hash = updated.hash(cur_depth);
        self.nodes
            .insert(nf_node_key(cur_depth, cur_prefix), updated.encode());
        for frame in frames.iter().rev() {
            let mut node = frame.node;
            if frame.side == 0 {
                node.left.hash = child_hash;
            } else {
                node.right.hash = child_hash;
            }
            child_hash = node.hash(frame.depth);
            self.nodes
                .insert(nf_node_key(frame.depth, &frame.prefix), node.encode());
        }
        self.root.hash = child_hash;
        child_hash
    }

    /// Insert `key`.  Duplicate leaves are rejected.
    pub(crate) fn insert(&mut self, key: &DigestV1) -> Result<(), StorageError> {
        match self.root.kind {
            0 => {
                self.root = RootRef::leaf(key);
                Ok(())
            }
            1 => {
                let old = self.root.bits;
                if old == *key {
                    return Err(StorageError::DuplicateNullifier);
                }
                let depth = first_diff_bit(&old, key)
                    .ok_or_else(|| StorageError::CorruptState("duplicate SMT key".into()))?;
                let old_child = ChildRef::leaf(&old);
                let new_child = ChildRef::leaf(key);
                let (left, right) = if bit(&old, depth) == 0 {
                    (old_child, new_child)
                } else {
                    (new_child, old_child)
                };
                let prefix = prefix_bits(key, depth);
                let hash = nf_node_hash(depth, &left.hash, &right.hash);
                self.nodes.insert(
                    nf_node_key(depth, &prefix),
                    BranchNode { left, right }.encode(),
                );
                self.root = RootRef::branch(depth, prefix, hash);
                Ok(())
            }
            2 => {
                // New key may diverge above the root branch's shared prefix.
                if let Some(diff) = first_diff_bit(key, &self.root.bits) {
                    if diff < self.root.depth {
                        let old_child =
                            ChildRef::branch(self.root.depth, self.root.bits, self.root.hash);
                        let new_child = ChildRef::leaf(key);
                        let (left, right) = if bit(key, diff) == 0 {
                            (new_child, old_child)
                        } else {
                            (old_child, new_child)
                        };
                        let prefix = prefix_bits(key, diff);
                        let hash = nf_node_hash(diff, &left.hash, &right.hash);
                        self.nodes.insert(
                            nf_node_key(diff, &prefix),
                            BranchNode { left, right }.encode(),
                        );
                        self.root = RootRef::branch(diff, prefix, hash);
                        return Ok(());
                    }
                }
                let mut cur_depth = self.root.depth;
                let mut cur_prefix = self.root.bits;
                let mut cur_node = self.read_branch(cur_depth, &cur_prefix)?;
                if cur_node.hash(cur_depth) != self.root.hash {
                    return Err(StorageError::CorruptState(
                        "nullifier root branch hash mismatch".into(),
                    ));
                }
                let mut frames: Vec<Frame> = Vec::new();
                loop {
                    let side = bit(key, cur_depth);
                    let child = if side == 0 {
                        cur_node.left
                    } else {
                        cur_node.right
                    };
                    match child.kind {
                        1 => {
                            let old = child.bits;
                            if old == *key {
                                return Err(StorageError::DuplicateNullifier);
                            }
                            let depth = first_diff_bit(&old, key).ok_or_else(|| {
                                StorageError::CorruptState("duplicate SMT leaf".into())
                            })?;
                            if depth <= cur_depth {
                                return Err(StorageError::CorruptState(
                                    "SMT branch ordering violated".into(),
                                ));
                            }
                            let old_child = ChildRef::leaf(&old);
                            let new_child = ChildRef::leaf(key);
                            let (left, right) = if bit(&old, depth) == 0 {
                                (old_child, new_child)
                            } else {
                                (new_child, old_child)
                            };
                            let prefix = prefix_bits(key, depth);
                            let hash = nf_node_hash(depth, &left.hash, &right.hash);
                            self.nodes.insert(
                                nf_node_key(depth, &prefix),
                                BranchNode { left, right }.encode(),
                            );
                            let replacement = ChildRef::branch(depth, prefix, hash);
                            self.replace_child(
                                cur_node,
                                cur_depth,
                                &cur_prefix,
                                side,
                                &frames,
                                replacement,
                            );
                            return Ok(());
                        }
                        2 => {
                            let child_depth = child.depth;
                            if child_depth <= cur_depth {
                                return Err(StorageError::CorruptState(
                                    "SMT child depth is not increasing".into(),
                                ));
                            }
                            let child_prefix = child.bits;
                            if let Some(diff) = first_diff_bit(key, &child_prefix) {
                                if diff < child_depth {
                                    // Split above the compressed child branch;
                                    // reuse the existing child row unchanged.
                                    let old_child =
                                        ChildRef::branch(child.depth, child.bits, child.hash);
                                    let new_child = ChildRef::leaf(key);
                                    let (left, right) = if bit(key, diff) == 0 {
                                        (new_child, old_child)
                                    } else {
                                        (old_child, new_child)
                                    };
                                    let prefix = prefix_bits(key, diff);
                                    let hash = nf_node_hash(diff, &left.hash, &right.hash);
                                    self.nodes.insert(
                                        nf_node_key(diff, &prefix),
                                        BranchNode { left, right }.encode(),
                                    );
                                    let replacement = ChildRef::branch(diff, prefix, hash);
                                    self.replace_child(
                                        cur_node,
                                        cur_depth,
                                        &cur_prefix,
                                        side,
                                        &frames,
                                        replacement,
                                    );
                                    return Ok(());
                                }
                            }
                            let child_node = self.read_branch(child_depth, &child_prefix)?;
                            if child_node.hash(child_depth) != child.hash {
                                return Err(StorageError::CorruptState(
                                    "nullifier branch child hash mismatch".into(),
                                ));
                            }
                            frames.push(Frame {
                                depth: cur_depth,
                                prefix: cur_prefix,
                                node: cur_node,
                                side,
                            });
                            cur_depth = child_depth;
                            cur_prefix = child_prefix;
                            cur_node = child_node;
                        }
                        _ => {
                            return Err(StorageError::CorruptState(
                                "invalid nullifier child inside branch".into(),
                            ))
                        }
                    }
                }
            }
            _ => Err(StorageError::CorruptState(
                "invalid nullifier root kind".into(),
            )),
        }
    }
}

// ---------------------------------------------------------------------------
// Commitment tree (Poseidon1 / gram-circuit-v1)
// ---------------------------------------------------------------------------

pub fn commitment_empty_roots(g_pool1: &DigestV1) -> [DigestV1; 33] {
    let g = digest_to_field(g_pool1);
    let zero = [Val::ZERO; 12];
    let mut zeros = [[0u32; 12]; 33];
    zeros[0] = field_to_digest(&hash_leaf_v1(&g, &zero));
    for level in 0..32usize {
        zeros[level + 1] = field_to_digest(&hash_node_v1(
            &g,
            level as u32,
            &digest_to_field(&zeros[level]),
            &digest_to_field(&zeros[level]),
        ));
    }
    zeros
}

pub(crate) struct CommitmentTree {
    g_field: [Val; 12],
    zeros: [DigestV1; 33],
    pub count: u64,
    pub frontier: [DigestV1; 32],
    pub root: DigestV1,
    pub node_writes: Vec<(u8, u32, DigestV1)>,
    pub leaf_writes: Vec<(u32, DigestV1)>,
    pub added: Vec<DigestV1>,
}

impl CommitmentTree {
    pub(crate) fn new(
        g_pool1: &DigestV1,
        count: u64,
        frontier: [DigestV1; 32],
        root: DigestV1,
    ) -> Self {
        Self {
            g_field: digest_to_field(g_pool1),
            zeros: commitment_empty_roots(g_pool1),
            count,
            frontier,
            root,
            node_writes: Vec::new(),
            leaf_writes: Vec::new(),
            added: Vec::new(),
        }
    }

    pub(crate) fn append(&mut self, commitment: &DigestV1) -> Result<u64, StorageError> {
        if self.count >= (1u64 << 32) {
            return Err(StorageError::InvalidBlock(
                "commitment tree capacity exceeded".into(),
            ));
        }
        let index = self.count as u32;
        let mut current_val = hash_leaf_v1(&self.g_field, &digest_to_field(commitment));
        let mut current = field_to_digest(&current_val);
        self.node_writes.push((0, index, current));
        for level in 0..32usize {
            let sibling = if ((index >> level) & 1) == 0 {
                self.frontier[level] = current;
                self.zeros[level]
            } else {
                let left = self.frontier[level];
                left
            };
            let (left, right) = if ((index >> level) & 1) == 0 {
                (current, sibling)
            } else {
                (sibling, current)
            };
            current_val = hash_node_v1(
                &self.g_field,
                level as u32,
                &digest_to_field(&left),
                &digest_to_field(&right),
            );
            current = field_to_digest(&current_val);
            let parent_index = if level + 1 == 32 {
                0
            } else {
                index >> (level + 1)
            };
            self.node_writes
                .push(((level + 1) as u8, parent_index, current));
        }
        self.count += 1;
        self.root = current;
        self.leaf_writes.push((index, *commitment));
        self.added.push(*commitment);
        Ok(index as u64)
    }
}

// ---------------------------------------------------------------------------
// Exit ledger
// ---------------------------------------------------------------------------

pub(crate) fn exit_leaf_hash(claim: &crate::types::ExitClaim) -> Hash {
    let encoded = claim
        .encode()
        .expect("ExitClaim digests are canonical by construction");
    hash_tagged("gram/v1/exit-leaf", &[&encoded])
}

pub(crate) fn exit_zero_roots() -> [Hash; 33] {
    let mut zeros = [[0u8; 64]; 33];
    zeros[0] = hash_tagged("gram/v1/exit-empty", &[]);
    for level in 0..32usize {
        zeros[level + 1] = hash_tagged(
            "gram/v1/exit-node",
            &[&[level as u8], &zeros[level], &zeros[level]],
        );
    }
    zeros
}

pub(crate) struct ExitTree {
    zeros: [Hash; 33],
    pub count: u64,
    pub frontier: [Hash; 32],
    pub root: Hash,
}

impl ExitTree {
    pub(crate) fn new(count: u64, frontier: [Hash; 32], root: Hash) -> Self {
        Self {
            zeros: exit_zero_roots(),
            count,
            frontier,
            root,
        }
    }

    pub(crate) fn append(&mut self, claim: &crate::types::ExitClaim) -> Result<u64, StorageError> {
        if self.count >= (1u64 << 32) {
            return Err(StorageError::InvalidBlock(
                "exit ledger capacity exceeded".into(),
            ));
        }
        let index = self.count as u32;
        let mut current = exit_leaf_hash(claim);
        for level in 0..32usize {
            let sibling = if ((index >> level) & 1) == 0 {
                self.frontier[level] = current;
                self.zeros[level]
            } else {
                let left = self.frontier[level];
                left
            };
            let (left, right) = if ((index >> level) & 1) == 0 {
                (current, sibling)
            } else {
                (sibling, current)
            };
            current = hash_tagged("gram/v1/exit-node", &[&[level as u8], &left, &right]);
        }
        self.count += 1;
        self.root = current;
        Ok(index as u64)
    }
}

// ---------------------------------------------------------------------------
// Anchor ring (SHA-512 H_tag v1)
// ---------------------------------------------------------------------------

pub fn anchor_leaf_hash(index: u16, value: Option<&DigestV1>) -> Hash {
    match value {
        Some(digest) => {
            let mut pre = Vec::with_capacity(2 + 48);
            pre.extend_from_slice(&index.to_be_bytes());
            pre.extend_from_slice(&digest_raw(digest));
            hash_tagged("gram/v1/anchor-leaf", &[&pre])
        }
        None => hash_tagged("gram/v1/anchor-empty", &[&index.to_be_bytes()]),
    }
}

pub fn anchor_ring_root(slots: &[Option<DigestV1>; ANCHOR_RING_SLOTS]) -> Hash {
    let mut level: Vec<Hash> = (0..ANCHOR_TREE_LEAVES)
        .map(|index| {
            if index < ANCHOR_RING_SLOTS {
                anchor_leaf_hash(index as u16, slots[index].as_ref())
            } else {
                anchor_leaf_hash(index as u16, None)
            }
        })
        .collect();
    for depth in 0..ANCHOR_TREE_DEPTH {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(hash_tagged(
                "gram/v1/anchor-node",
                &[&[depth as u8], &pair[0], &pair[1]],
            ));
        }
        level = next;
    }
    level[0]
}

// ---------------------------------------------------------------------------
// Immature queue (dynamic 1..=128 outputs per bucket)
// ---------------------------------------------------------------------------

pub fn immature_bucket_root(bucket: u8, outputs: Option<&[DigestV1]>) -> Hash {
    match outputs {
        None => hash_tagged("gram/v1/immature-empty", &[&[bucket]]),
        Some(outputs) => {
            let mut pre = Vec::with_capacity(2 + outputs.len() * 48);
            pre.push(bucket);
            pre.push(outputs.len() as u8);
            for digest in outputs {
                pre.extend_from_slice(&digest_raw(digest));
            }
            hash_tagged("gram/v1/immature-bucket", &[&pre])
        }
    }
}

pub fn immature_queue_root(
    buckets: &[Option<Vec<DigestV1>>; IMMATURE_BUCKETS],
) -> Hash {
    let mut level: Vec<Hash> = (0..IMMATURE_TREE_LEAVES)
        .map(|index| {
            if index < IMMATURE_BUCKETS {
                immature_bucket_root(index as u8, buckets[index].as_deref())
            } else {
                immature_bucket_root(index as u8, None)
            }
        })
        .collect();
    for depth in 0..IMMATURE_TREE_DEPTH {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(hash_tagged(
                "gram/v1/immature-node",
                &[&[depth as u8], &pair[0], &pair[1]],
            ));
        }
        level = next;
    }
    level[0]
}

// ---------------------------------------------------------------------------
// State root
// ---------------------------------------------------------------------------

pub(crate) fn compute_state_root(
    g_pool1: &DigestV1,
    height: u64,
    commitment_root: &DigestV1,
    nullifier_root: &Hash,
    anchor_ring_root: &Hash,
    immature_queue_root: &Hash,
    exit_ledger_root: &Hash,
    supply: &SupplyCounters,
    pool_version: u8,
) -> Hash {
    let mut preimage = Vec::with_capacity(48 + 1 + 8 + 48 + 4 * 64 + 6 * 16 + 1);
    preimage.extend_from_slice(&digest_raw(g_pool1));
    preimage.push(1u8); // pool_id = 1
    preimage.extend_from_slice(&height.to_le_bytes());
    preimage.extend_from_slice(&digest_raw(commitment_root));
    preimage.extend_from_slice(nullifier_root);
    preimage.extend_from_slice(anchor_ring_root);
    preimage.extend_from_slice(immature_queue_root);
    preimage.extend_from_slice(exit_ledger_root);
    for counter in [
        supply.subsidy_issued,
        supply.coinbase_value,
        supply.fees_charged,
        supply.fees_reminted,
        supply.exit_claims,
        supply.burned,
    ] {
        preimage.extend_from_slice(&counter.to_le_bytes());
    }
    preimage.push(pool_version);
    hash_tagged("gram/v1/state-root", &[&preimage])
}

/// Canonical empty pool_v1 state root for a chain id `g`.
pub fn empty_state_root(g: &Hash) -> Hash {
    let g_pool1 = gram_pow::hash_pool_v1(g);
    let zeros = commitment_empty_roots(&g_pool1);
    let commitment_root = zeros[32];
    let nullifier_root = nf_empty_root();
    let mut slots: [Option<DigestV1>; ANCHOR_RING_SLOTS] = [None; ANCHOR_RING_SLOTS];
    slots[0] = Some(commitment_root);
    let anchor_root = anchor_ring_root(&slots);
    let buckets: [Option<Vec<DigestV1>>; IMMATURE_BUCKETS] = std::array::from_fn(|_| None);
    let immature_root = immature_queue_root(&buckets);
    let exit_root = exit_zero_roots()[32];
    compute_state_root(
        &g_pool1,
        0,
        &commitment_root,
        &nullifier_root,
        &anchor_root,
        &immature_root,
        &exit_root,
        &SupplyCounters::default(),
        1,
    )
}

/// Encoding of a commitment-tree node key: level u8 || index u32 LE.
pub(crate) fn commitment_node_key(level: u8, index: u32) -> Vec<u8> {
    let mut key = Vec::with_capacity(5);
    key.push(level);
    key.extend_from_slice(&index.to_le_bytes());
    key
}

/// Encoding of a commitment leaf index: u32 LE.
pub(crate) fn index_key(index: u32) -> Vec<u8> {
    index.to_le_bytes().to_vec()
}

pub(crate) fn parse_u32(bytes: &[u8]) -> Result<u32, StorageError> {
    if bytes.len() != 4 {
        return Err(StorageError::CorruptState("invalid u32 key/value".into()));
    }
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn key_from_bits(depths: &[u16]) -> DigestV1 {
        let mut bytes = [0u8; 48];
        for depth in depths {
            let index = *depth as usize;
            bytes[index / 8] |= 1 << (7 - (index % 8));
        }
        digest_from_raw(&bytes).unwrap()
    }

    fn seeded_digest(seed: u64) -> DigestV1 {
        let hash = hash_tagged("gram/v1/test/key", &[&seed.to_le_bytes()]);
        let mut bytes = [0u8; 48];
        bytes.copy_from_slice(&hash[..48]);
        // Replace any non-canonical word by a deterministic canonical one.
        std::array::from_fn(|index| {
            let word = u32::from_le_bytes(bytes[index * 4..index * 4 + 4].try_into().unwrap());
            word % gram_pow::KOALA_BEAR_MODULUS
        })
    }

    fn naive_nf_root(keys: &BTreeSet<DigestV1>) -> Hash {
        fn rec(keys: &[DigestV1]) -> Hash {
            if keys.is_empty() {
                return nf_empty_root();
            }
            if keys.len() == 1 {
                return nf_leaf_hash(&keys[0]);
            }
            let mut depth = 0u16;
            loop {
                let first = bit(&keys[0], depth);
                if keys.iter().any(|key| bit(key, depth) != first) {
                    break;
                }
                depth += 1;
            }
            let left: Vec<DigestV1> = keys
                .iter()
                .copied()
                .filter(|key| bit(key, depth) == 0)
                .collect();
            let right: Vec<DigestV1> = keys
                .iter()
                .copied()
                .filter(|key| bit(key, depth) == 1)
                .collect();
            nf_node_hash(depth, &rec(&left), &rec(&right))
        }
        let all: Vec<DigestV1> = keys.iter().copied().collect();
        rec(&all)
    }

    #[test]
    fn v1_384_bit_radix_smt_matches_naive_oracle_and_compresses() {
        let reader = |_key: &[u8]| -> Result<Option<Vec<u8>>, StorageError> { Ok(None) };
        let mut trie = NfTrie::new(RootRef::empty(), &reader);
        let mut keys = BTreeSet::new();
        let mut sequence = vec![
            key_from_bits(&[]),
            key_from_bits(&[383]),
            key_from_bits(&[382]),
            key_from_bits(&[0]),
            key_from_bits(&[383, 382]),
            key_from_bits(&[0, 383]),
        ];
        for seed in 0..140u64 {
            sequence.push(seeded_digest(seed));
        }
        for (index, key) in sequence.iter().enumerate() {
            keys.insert(*key);
            trie.insert(key).unwrap();
            assert_eq!(
                trie.root.hash,
                naive_nf_root(&keys),
                "incremental radix root mismatch after {index} keys"
            );
            // Full 384-bit key material is retained even for long shared
            // prefixes; no 512-bit truncation/extension exists.
            assert_eq!(trie.nodes.len(), keys.len() - 1, "branch count");
        }
        // The extreme prefix cases are truly 384-bit branch positions.
        assert!(sequence.contains(&key_from_bits(&[383])));
        assert!(sequence.contains(&key_from_bits(&[382])));
        // RootRef stores a full 48-byte leaf key and requires leaf depth 0.
        let leaf = RootRef::leaf(&sequence[1]);
        let encoded = leaf.encode();
        assert_eq!(encoded.len(), 115);
        assert_eq!(RootRef::decode(&encoded).unwrap(), leaf);
        let mut bad_depth = encoded.clone();
        bad_depth[1] = 1;
        assert!(RootRef::decode(&bad_depth).is_err());
        // Duplicate insertion must be rejected by the trie itself.
        assert_eq!(trie.insert(&sequence[1]), Err(StorageError::DuplicateNullifier));
    }

    #[test]
    fn v1_poseidon_commitment_tree_zero_to_512_matches_independent_oracle() {
        let g_pool1 = gram_pow::hash_pool_v1(&[0x5au8; 64]);
        let zeros = commitment_empty_roots(&g_pool1);
        let mut tree = CommitmentTree::new(
            &g_pool1,
            0,
            zeros[..32].try_into().unwrap(),
            zeros[32],
        );
        let mut nodes: BTreeMap<(u8, u32), DigestV1> = BTreeMap::new();
        let mut leaves = Vec::new();
        for index in 0..512u32 {
            let commitment = seeded_digest(10_000 + index as u64);
            leaves.push(commitment);
            let g_field = digest_to_field(&g_pool1);
            let mut current =
                field_to_digest(&hash_leaf_v1(&g_field, &digest_to_field(&commitment)));
            nodes.insert((0, index), current);
            for level in 0..32usize {
                let base = index >> level;
                let sibling = nodes
                    .get(&(level as u8, base ^ 1))
                    .copied()
                    .unwrap_or(zeros[level]);
                let (left, right) = if (base & 1) == 0 {
                    (current, sibling)
                } else {
                    (sibling, current)
                };
                current = field_to_digest(&hash_node_v1(
                    &g_field,
                    level as u32,
                    &digest_to_field(&left),
                    &digest_to_field(&right),
                ));
                let parent_index = if level + 1 == 32 {
                    0
                } else {
                    index >> (level + 1)
                };
                nodes.insert(((level + 1) as u8, parent_index), current);
            }
            let appended = tree.append(&commitment).unwrap();
            assert_eq!(appended, index as u64);
            assert_eq!(tree.count, index as u64 + 1);
            assert_eq!(tree.root, current, "root mismatch at index {index}");
            assert_eq!(tree.root, nodes[&(32, 0)]);
        }
        // The incremental frontier-derived root, a fresh root_from path using
        // storage.commitment_path-style siblings, and the oracle all agree.
        let index = 317u32;
        let path: [DigestV1; 32] = std::array::from_fn(|level| {
            nodes
                .get(&(level as u8, (index >> level) ^ 1))
                .copied()
                .unwrap_or(zeros[level])
        });
        let pos_bits: [bool; 32] = std::array::from_fn(|level| (index >> level) & 1 == 1);
        let g_field = digest_to_field(&g_pool1);
        let path_fields: [[Val; 12]; 32] =
            std::array::from_fn(|level| digest_to_field(&path[level]));
        let root_from_path = field_to_digest(&gram_circuit_v1::native::compute_merkle_root_v1(
            &g_field,
            &digest_to_field(&leaves[index as usize]),
            &pos_bits,
            &path_fields,
        ));
        assert_eq!(root_from_path, tree.root);
        assert_eq!(tree.frontier.iter().filter(|d| **d != [0u32; 12]).count() > 0, true);
    }
}

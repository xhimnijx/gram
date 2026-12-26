//! Incremental state trees and the exact public-state digest.
//!
//! * Commitments reuse the existing depth-32 sparse append-only tree formulas
//!   from `gram-note` (`empty-leaf`, `leaf`, `node` domains with `g_pool0`).
//! * Nullifiers are the section 5.3 path-compressed radix SMT keyed by the
//!   full 512-bit nullifier, MSB first.  A leaf is `nf-leaf(k)`; a branch at
//!   depth `d` is `nf-node(depth_u16_be, left, right)` and exists only when
//!   both children occur.  Branches are persisted individually, so insertion
//!   touches O(number of branch levels) records and creates at most one new
//!   branch plus one leaf.
//! * The anchor ring is a perfect depth-11 tree over 2,048 leaves; the first
//!   2,000 are the ring slots and the remaining 48 are zero padding.
//! * The immature queue is a perfect depth-8 tree over 256 leaves; the first
//!   200 are 100 buckets x 2 output slots, and the remaining 56 are padding.
//! * The exit ledger is an append-only depth-32 Merkle tree using an explicit
//!   empty-leaf root per level (unlike the sparse commitment tree).
//!
//! A2 does not freeze the exact domain formulas for anchors, immature buckets
//! or the exit ledger.  The formulas below are this crate's canonical choice,
//! documented here and in the crate README so an independent implementation
//! can reproduce them.

use std::collections::BTreeMap;

use gram_note::{empty_roots, h_leaf, h_node};
use gram_types::{hash_tagged, Hash};

use crate::schema;
use crate::types::SupplyCounters;
use crate::StorageError;

pub const ANCHOR_TREE_DEPTH: usize = 11;
pub const ANCHOR_RING_SLOTS: usize = 2000;
pub const ANCHOR_TREE_LEAVES: usize = 2048;
pub const IMMATURE_TREE_DEPTH: usize = 8;
pub const IMMATURE_BUCKETS: usize = 100;
pub const IMMATURE_TREE_LEAVES: usize = 256;

pub fn nf_empty_root() -> Hash {
    hash_tagged("gram/v0/nf-empty", &[])
}

pub fn nf_leaf_hash(key: &Hash) -> Hash {
    hash_tagged("gram/v0/nf-leaf", &[key])
}

pub fn nf_node_hash(depth: u16, left: &Hash, right: &Hash) -> Hash {
    hash_tagged(
        "gram/v0/nf-node",
        &[&depth.to_be_bytes(), left, right],
    )
}

fn bit(key: &Hash, depth: u16) -> u8 {
    let index = depth as usize;
    (key[index / 8] >> (7 - (index % 8))) & 1
}

fn first_diff_bit(a: &Hash, b: &Hash) -> Option<u16> {
    for index in 0..512usize {
        let x = (a[index / 8] >> (7 - (index % 8))) & 1;
        let y = (b[index / 8] >> (7 - (index % 8))) & 1;
        if x != y {
            return Some(index as u16);
        }
    }
    None
}

/// The first `depth` bits of `key`, with all later bits zeroed.
fn prefix_bits(key: &Hash, depth: u16) -> Hash {
    let mut out = *key;
    let d = depth as usize;
    let full_bytes = d / 8;
    let rem = d % 8;
    if full_bytes < 64 {
        if rem != 0 {
            let keep = 0xffu8 << (8 - rem);
            out[full_bytes] &= keep;
            for byte in out.iter_mut().skip(full_bytes + 1) {
                *byte = 0;
            }
        } else {
            for byte in out.iter_mut().skip(full_bytes) {
                *byte = 0;
            }
        }
    }
    out
}

fn nf_node_key(depth: u16, prefix: &Hash) -> Vec<u8> {
    let mut key = Vec::with_capacity(66);
    key.extend_from_slice(&depth.to_be_bytes());
    key.extend_from_slice(prefix);
    key
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RootRef {
    /// 0 = empty, 1 = leaf, 2 = branch.
    pub kind: u8,
    pub depth: u16,
    /// Leaf: full 64-byte key.  Branch: prefix of length `depth`, rest zero.
    pub bits: Hash,
    pub hash: Hash,
}

impl RootRef {
    pub(crate) fn empty() -> Self {
        Self {
            kind: 0,
            depth: 0,
            bits: [0u8; 64],
            hash: nf_empty_root(),
        }
    }

    pub(crate) fn leaf(key: &Hash) -> Self {
        Self {
            kind: 1,
            depth: 0,
            bits: *key,
            hash: nf_leaf_hash(key),
        }
    }

    pub(crate) fn branch(depth: u16, prefix: Hash, hash: Hash) -> Self {
        Self {
            kind: 2,
            depth,
            bits: prefix,
            hash,
        }
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(131);
        out.push(self.kind);
        out.extend_from_slice(&self.depth.to_le_bytes());
        out.extend_from_slice(&self.bits);
        out.extend_from_slice(&self.hash);
        out
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() != 131 || bytes[0] > 2 {
            return Err(StorageError::CorruptState(
                "invalid nullifier root reference".into(),
            ));
        }
        let kind = bytes[0];
        let depth = u16::from_le_bytes(bytes[1..3].try_into().unwrap());
        let bits: Hash = bytes[3..67].try_into().unwrap();
        let hash: Hash = bytes[67..131].try_into().unwrap();
        match kind {
            0 => {
                if depth != 0 || bits != [0u8; 64] || hash != nf_empty_root() {
                    return Err(StorageError::CorruptState(
                        "non-canonical empty nullifier root".into(),
                    ));
                }
            }
            1 => {
                if depth != 0 || hash != nf_leaf_hash(&bits) {
                    return Err(StorageError::CorruptState(
                        "nullifier leaf root hash mismatch".into(),
                    ));
                }
            }
            2 => {
                if depth >= 512 || bits != prefix_bits(&bits, depth) {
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
    /// Leaf: full key.  Branch: zero.
    pub bits: Hash,
    pub hash: Hash,
}

impl ChildRef {
    fn leaf(key: &Hash) -> Self {
        Self {
            kind: 1,
            depth: 0,
            bits: *key,
            hash: nf_leaf_hash(key),
        }
    }

    fn branch(depth: u16, prefix: Hash, hash: Hash) -> Self {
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
        out.extend_from_slice(&self.bits);
        out.extend_from_slice(&self.hash);
    }

    fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() != 131 {
            return Err(StorageError::CorruptState(
                "invalid nullifier child reference length".into(),
            ));
        }
        let kind = bytes[0];
        let depth = u16::from_le_bytes(bytes[1..3].try_into().unwrap());
        let bits: Hash = bytes[3..67].try_into().unwrap();
        let hash: Hash = bytes[67..131].try_into().unwrap();
        match kind {
            1 => {
                if depth != 0 || hash != nf_leaf_hash(&bits) {
                    return Err(StorageError::CorruptState(
                        "invalid nullifier leaf child".into(),
                    ));
                }
            }
            2 => {
                if depth >= 512 || bits != prefix_bits(&bits, depth) {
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

const CHILD_LEN: usize = 131;
const BRANCH_LEN: usize = 2 * CHILD_LEN;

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
    prefix: Hash,
    node: BranchNode,
    side: u8,
}

/// Path-compressed nullifier trie with a read-through overlay.  New/changed
/// branch rows land in `nodes`; insertion reads unchanged branches via the
/// closure and never enumerates the table.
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

    fn read_branch(&self, depth: u16, prefix: &Hash) -> Result<BranchNode, StorageError> {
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
        let node = BranchNode::decode(&bytes)?;
        // The parent branch / root reference hash is checked by the caller
        // against `node.hash(depth)` while walking.
        Ok(node)
    }

    /// Replace one child of `cur` and propagate the changed hash up the saved
    /// root-to-parent frames.  Returns the new root hash.
    fn replace_child(
        &mut self,
        mut updated: BranchNode,
        cur_depth: u16,
        cur_prefix: &Hash,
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
        self.nodes.insert(
            nf_node_key(cur_depth, cur_prefix),
            updated.encode(),
        );
        for frame in frames.iter().rev() {
            let mut node = frame.node;
            if frame.side == 0 {
                node.left.hash = child_hash;
            } else {
                node.right.hash = child_hash;
            }
            child_hash = node.hash(frame.depth);
            self.nodes.insert(
                nf_node_key(frame.depth, &frame.prefix),
                node.encode(),
            );
        }
        self.root.hash = child_hash;
        child_hash
    }

    /// Insert `key`.  A duplicate leaf is rejected; callers also maintain the
    /// explicit nullifier table and block-level duplicate set.
    pub(crate) fn insert(&mut self, key: &Hash) -> Result<(), StorageError> {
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
                // `key` may diverge from the root's shared prefix before the
                // root branch depth; then a new root branch sits above the old
                // root subtree.  (A key that agrees for all `depth` bits still
                // belongs below the root even if the next bit differs.)
                if let Some(diff) = first_diff_bit(key, &self.root.bits) {
                    if diff < self.root.depth {
                        let old_child = ChildRef::branch(
                            self.root.depth,
                            self.root.bits,
                            self.root.hash,
                        );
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
                                    // The new key diverges from the compressed
                                    // child branch before that branch's split
                                    // point.  Split above it: one side is the
                                    // whole existing child subtree, the other
                                    // the new leaf.  The child branch row is
                                    // reused unchanged.
                                    let old_child = ChildRef::branch(
                                        child.depth,
                                        child.bits,
                                        child.hash,
                                    );
                                    let new_child = ChildRef::leaf(key);
                                    let (left, right) = if bit(key, diff) == 0 {
                                        (new_child, old_child)
                                    } else {
                                        (old_child, new_child)
                                    };
                                    let prefix = prefix_bits(key, diff);
                                    let hash =
                                        nf_node_hash(diff, &left.hash, &right.hash);
                                    self.nodes.insert(
                                        nf_node_key(diff, &prefix),
                                        BranchNode { left, right }.encode(),
                                    );
                                    let replacement =
                                        ChildRef::branch(diff, prefix, hash);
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

/// Append-only commitment tree state; `append` is O(TREE_DEPTH) hashes and
/// returns every node/leaf row that the caller must persist.
pub(crate) struct CommitmentTree {
    g_pool0: Hash,
    zeros: [Hash; 33],
    pub count: u64,
    pub frontier: [Hash; 32],
    pub root: Hash,
    pub node_writes: Vec<(u8, u32, Hash)>,
    pub leaf_writes: Vec<(u32, Hash)>,
    pub added: Vec<Hash>,
}

impl CommitmentTree {
    pub(crate) fn new(g_pool0: Hash, count: u64, frontier: [Hash; 32], root: Hash) -> Self {
        Self {
            g_pool0,
            zeros: empty_roots(&g_pool0),
            count,
            frontier,
            root,
            node_writes: Vec::new(),
            leaf_writes: Vec::new(),
            added: Vec::new(),
        }
    }

    pub(crate) fn append(&mut self, commitment: &Hash) -> Result<u64, StorageError> {
        if self.count >= (1u64 << 32) {
            return Err(StorageError::InvalidBlock(
                "commitment tree capacity exceeded".into(),
            ));
        }
        let index = self.count as u32;
        let mut current = h_leaf(&self.g_pool0, commitment);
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
            current = h_node(&self.g_pool0, level as u8, &left, &right);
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

pub(crate) fn exit_leaf_hash(claim: &crate::types::ExitClaim) -> Hash {
    hash_tagged("gram/v0/exit-leaf", &[&claim.encode()])
}

pub(crate) fn exit_zero_roots() -> [Hash; 33] {
    let mut zeros = [[0u8; 64]; 33];
    zeros[0] = hash_tagged("gram/v0/exit-empty", &[]);
    for level in 0..32usize {
        zeros[level + 1] = hash_tagged(
            "gram/v0/exit-node",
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
            current = hash_tagged(
                "gram/v0/exit-node",
                &[&[level as u8], &left, &right],
            );
        }
        self.count += 1;
        self.root = current;
        Ok(index as u64)
    }
}

pub fn anchor_ring_root(slots: &[Option<Hash>; ANCHOR_RING_SLOTS]) -> Hash {
    let mut level: Vec<Hash> = (0..ANCHOR_TREE_LEAVES)
        .map(|index| {
            if index < ANCHOR_RING_SLOTS {
                slots[index].unwrap_or([0u8; 64])
            } else {
                [0u8; 64]
            }
        })
        .collect();
    for depth in 0..ANCHOR_TREE_DEPTH {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(hash_tagged(
                "gram/v0/anchor-node",
                &[&[depth as u8], &pair[0], &pair[1]],
            ));
        }
        level = next;
    }
    level[0]
}

pub fn immature_leaf_hash(index: u16, commitment: Option<&Hash>) -> Hash {
    match commitment {
        Some(commitment) => hash_tagged(
            "gram/v0/immature-leaf",
            &[&index.to_be_bytes(), commitment],
        ),
        None => hash_tagged("gram/v0/immature-empty", &[&index.to_be_bytes()]),
    }
}

pub fn immature_queue_root(buckets: &[Option<[Hash; 2]>; IMMATURE_BUCKETS]) -> Hash {
    let mut level: Vec<Hash> = (0..IMMATURE_TREE_LEAVES)
        .map(|index| {
            if index < IMMATURE_BUCKETS * 2 {
                let bucket = index / 2;
                let slot = index % 2;
                immature_leaf_hash(index as u16, buckets[bucket].as_ref().map(|pair| &pair[slot]))
            } else {
                immature_leaf_hash(index as u16, None)
            }
        })
        .collect();
    for depth in 0..IMMATURE_TREE_DEPTH {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(hash_tagged(
                "gram/v0/immature-node",
                &[&[depth as u8], &pair[0], &pair[1]],
            ));
        }
        level = next;
    }
    level[0]
}

/// Exact `state_root` preimage of spec section 5.3.  Counters are u128 LE,
/// `height` is u64 LE, pool id and pool version are one byte each.
pub(crate) fn compute_state_root(
    g_pool0: &Hash,
    height: u64,
    commitment_root: &Hash,
    nullifier_root: &Hash,
    anchor_ring_root: &Hash,
    immature_queue_root: &Hash,
    exit_ledger_root: &Hash,
    supply: &SupplyCounters,
    pool_version: u8,
) -> Hash {
    let mut preimage = Vec::with_capacity(490);
    preimage.extend_from_slice(g_pool0);
    preimage.push(0u8); // pool_id = 0
    preimage.extend_from_slice(&height.to_le_bytes());
    preimage.extend_from_slice(commitment_root);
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
    hash_tagged("gram/v0/state-root", &[&preimage])
}

/// Canonical empty pool_v0 state root for a chain id.
pub fn empty_state_root(g: &Hash) -> Hash {
    let g_pool0 = gram_pow::pool_context(g, 0);
    let zeros = empty_roots(&g_pool0);
    let commitment_root = zeros[32];
    let nullifier_root = nf_empty_root();
    let mut slots = [None; ANCHOR_RING_SLOTS];
    slots[0] = Some(commitment_root);
    let anchor_root = anchor_ring_root(&slots);
    let buckets = [None; IMMATURE_BUCKETS];
    let immature_root = immature_queue_root(&buckets);
    let exit_root = exit_zero_roots()[32];
    compute_state_root(
        &g_pool0,
        0,
        &commitment_root,
        &nullifier_root,
        &anchor_root,
        &immature_root,
        &exit_root,
        &SupplyCounters::default(),
        0,
    )
}

/// Encoding of a commitment-tree node key: level u8 || index u32 LE.
pub(crate) fn commitment_node_key(level: u8, index: u32) -> Vec<u8> {
    let mut key = Vec::with_capacity(5);
    key.push(level);
    key.extend_from_slice(&index.to_le_bytes());
    key
}

/// Encoding of a commitment leaf key/index: u32 LE in both the leaf table and
/// the commitment->index table.
pub(crate) fn index_key(index: u32) -> Vec<u8> {
    index.to_le_bytes().to_vec()
}

pub(crate) fn parse_u32(bytes: &[u8]) -> Result<u32, StorageError> {
    if bytes.len() != 4 {
        return Err(StorageError::CorruptState("invalid u32 key/value".into()));
    }
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

#[allow(dead_code)]
fn _schema_anchor(id: u8) -> bool {
    schema::is_state_table(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ExitClaim;
    use gram_note::{path_root, NoteTree};
    use std::collections::HashMap;

    fn tree_leaf(index: u64) -> Hash {
        hash_tagged("gram/test/tree-leaf", &[&index.to_le_bytes()])
    }

    /// Independent frontier oracle derived from the definition of the
    /// left-to-right append tree, not from the incremental frontier algorithm.
    fn expected_commit_frontier(gp0: &Hash, leaves: &[Hash]) -> [Hash; 32] {
        let zeros = empty_roots(gp0);
        let mut out = [[0u8; 64]; 32];
        if leaves.is_empty() {
            out.copy_from_slice(&zeros[..32]);
            return out;
        }
        let mut levels: Vec<Vec<Hash>> = vec![leaves.iter().map(|leaf| h_leaf(gp0, leaf)).collect()];
        for depth in 1..=32usize {
            let mut next = Vec::with_capacity((levels[depth - 1].len() + 1) / 2);
            for pair in levels[depth - 1].chunks(2) {
                let left = pair[0];
                let right = if pair.len() == 2 { pair[1] } else { zeros[depth - 1] };
                next.push(h_node(gp0, (depth - 1) as u8, &left, &right));
            }
            levels.push(next);
        }
        for (level, slot) in out.iter_mut().enumerate() {
            let index = ((leaves.len() - 1) >> level) & !1usize;
            *slot = levels[level]
                .get(index)
                .copied()
                .unwrap_or(zeros[level]);
        }
        out
    }

    #[test]
    fn commitment_tree_matches_note_tree_for_every_prefix_through_512() {
        let g = hash_tagged("gram/test/tree-chain", &[]);
        let gp0 = gram_pow::pool_context(&g, 0);
        let zeros = empty_roots(&gp0);
        let mut tree = CommitmentTree::new(
            gp0,
            0,
            zeros[..32].try_into().unwrap(),
            zeros[32],
        );
        let mut note = NoteTree::new(gp0);
        let mut leaves: Vec<Hash> = Vec::new();
        let mut nodes: HashMap<(u8, u32), Hash> = HashMap::new();
        let mut consumed_writes = 0usize;
        assert_eq!(tree.root, note.root());
        assert_eq!(tree.frontier, zeros[..32]);
        for index in 0..512u64 {
            let commitment = tree_leaf(index);
            let (note_index, note_root) = note.append(&commitment).unwrap();
            assert_eq!(note_index, index);
            tree.append(&commitment).unwrap();
            for &(level, node_index, hash) in &tree.node_writes[consumed_writes..] {
                nodes.insert((level, node_index), hash);
            }
            consumed_writes = tree.node_writes.len();
            leaves.push(commitment);
            assert_eq!(tree.count, index + 1);
            assert_eq!(
                tree.root, note_root,
                "commitment root diverged after {} leaves",
                index + 1
            );
            assert_eq!(tree.frontier, expected_commit_frontier(&gp0, &leaves));
            if index < 16 || (index + 1).is_power_of_two() || index == 511 {
                for j in 0..=index {
                    let note_path = note.path(j).unwrap();
                    let mut path = [[0u8; 64]; 32];
                    for (level, slot) in path.iter_mut().enumerate() {
                        let sibling = ((j as u32) >> level) ^ 1;
                        *slot = nodes
                            .get(&(level as u8, sibling))
                            .copied()
                            .unwrap_or(zeros[level]);
                    }
                    assert_eq!(
                        path,
                        note_path,
                        "path for leaf {j} diverged after {} leaves",
                        index + 1
                    );
                    assert_eq!(
                        path_root(&gp0, &leaves[j as usize], j as u32, &path),
                        tree.root
                    );
                }
            }
        }
        assert_eq!(leaves.len(), 512);
    }

    fn sample_claim(index: u64) -> ExitClaim {
        let h = |tag: &str, slot: u8| {
            hash_tagged(tag, &[&index.to_le_bytes(), &[slot]])
        };
        ExitClaim {
            txid: h("gram/test/exit-txid", 0),
            height: index + 1,
            v0: index + 1,
            v1: index + 2,
            exit_value: 2 * index + 3,
            openings_digest: h("gram/test/exit-digest", 1),
            nf0: h("gram/test/exit-nf0", 2),
            nf1: h("gram/test/exit-nf1", 3),
        }
    }

    /// Independent full recomputation from the leaf prefix, padding every
    /// missing sibling with the canonical exit empty root at that level.
    fn full_exit_root(zeros: &[Hash; 33], leaves: &[Hash]) -> Hash {
        if leaves.is_empty() {
            return zeros[32];
        }
        let mut level = leaves.to_vec();
        for depth in 0..32usize {
            let mut next = Vec::with_capacity((level.len() + 1) / 2);
            for pair in level.chunks(2) {
                let left = pair[0];
                let right = if pair.len() == 2 { pair[1] } else { zeros[depth] };
                next.push(hash_tagged(
                    "gram/v0/exit-node",
                    &[&[depth as u8], &left, &right],
                ));
            }
            level = next;
        }
        level[0]
    }

    fn expected_exit_frontier(zeros: &[Hash; 33], leaves: &[Hash]) -> [Hash; 32] {
        let mut out = [[0u8; 64]; 32];
        if leaves.is_empty() {
            out.copy_from_slice(&zeros[..32]);
            return out;
        }
        let mut levels: Vec<Vec<Hash>> = vec![leaves.to_vec()];
        for depth in 1..=32usize {
            let mut next = Vec::with_capacity((levels[depth - 1].len() + 1) / 2);
            for pair in levels[depth - 1].chunks(2) {
                let left = pair[0];
                let right = if pair.len() == 2 { pair[1] } else { zeros[depth - 1] };
                next.push(hash_tagged(
                    "gram/v0/exit-node",
                    &[&[(depth - 1) as u8], &left, &right],
                ));
            }
            levels.push(next);
        }
        for (level, slot) in out.iter_mut().enumerate() {
            let index = ((leaves.len() - 1) >> level) & !1usize;
            *slot = levels[level]
                .get(index)
                .copied()
                .unwrap_or(zeros[level]);
        }
        out
    }

    #[test]
    fn exit_tree_matches_independent_full_recompute_for_every_prefix_through_512() {
        let zeros = exit_zero_roots();
        let mut tree = ExitTree::new(0, zeros[..32].try_into().unwrap(), zeros[32]);
        let mut claims = Vec::new();
        let mut leaves: Vec<Hash> = Vec::new();
        assert_eq!(tree.root, zeros[32]);
        assert_eq!(tree.frontier, zeros[..32]);
        for index in 0..512u64 {
            let claim = sample_claim(index);
            tree.append(&claim).unwrap();
            claims.push(claim);
            leaves.push(exit_leaf_hash(&claims[index as usize]));
            assert_eq!(tree.count, index + 1);
            assert_eq!(
                tree.root,
                full_exit_root(&zeros, &leaves),
                "exit root diverged after {} claims",
                index + 1
            );
            assert_eq!(tree.frontier, expected_exit_frontier(&zeros, &leaves));
        }
        assert_eq!(claims.len(), 512);
    }

    #[test]
    fn root_ref_leaf_decode_requires_zero_depth() {
        let key = tree_leaf(999);
        let bytes = RootRef::leaf(&key).encode();
        assert_eq!(RootRef::decode(&bytes).unwrap(), RootRef::leaf(&key));
        let mut bad = bytes.clone();
        bad[1] = 1; // depth u16 LE = 1, illegal for a leaf root reference
        let err = RootRef::decode(&bad).unwrap_err();
        assert!(matches!(err, StorageError::CorruptState(_)), "{err:?}");
    }
}

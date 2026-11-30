//! The incremental note-tree frontier over `yugen_ref::tree` (arity 4, depth 20, cm* at leaf 0);
//! its root equals `yugen_ref::tree::Tree::root()` after every append (M5-D6, package Y6).
//!
//! ycash6 hands the whole commitment list to its helper's `root` once per block (open item
//! M-4). A [`Frontier`] keeps, per level, the completed nodes left of the open path (at most
//! three, the arity less one), so an append hashes at most one node per level and a root at
//! most one per level, whatever the tree's size.

use std::sync::OnceLock;

use yugen_ref::params::{TREE_ARITY, TREE_DEPTH};
use yugen_ref::tree::{empty_roots, leaf_hash, node_hash};

/// A 48-byte tree node, leaf commitment or root.
pub type Node = [u8; 48];

/// The tree's capacity: `4^20` leaves.
pub const CAPACITY: u64 = 1 << (2 * TREE_DEPTH);

/// The encoded frontier's largest size: the leaf count, then per level a count and its nodes.
pub const ENCODED_MAX: usize = 8 + TREE_DEPTH * (1 + (TREE_ARITY - 1) * 48);

/// `E[l]`, the root of an empty subtree of height `l` (computed once).
fn empty() -> &'static [Node; TREE_DEPTH + 1] {
    static EMPTY: OnceLock<[Node; TREE_DEPTH + 1]> = OnceLock::new();
    EMPTY.get_or_init(empty_roots)
}

/// Why an append or a decode failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrontierError {
    /// The tree holds [`CAPACITY`] leaves.
    Full,
    /// The encoded bytes are not a frontier this code writes.
    Malformed,
}

/// The frontier of the append-only note tree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Frontier {
    /// The number of leaves appended (cm* included once appended).
    size: u64,
    /// `left[l]`: the completed level-`l` nodes of the open level-`l+1` node, in order (fewer
    /// than four).
    left: [Vec<Node>; TREE_DEPTH],
}

impl Frontier {
    /// The empty tree.
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of leaves appended.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Appends a commitment (its leaf hash); returns its position.
    pub fn append(&mut self, cm: &Node) -> Result<u64, FrontierError> {
        if self.size >= CAPACITY {
            return Err(FrontierError::Full);
        }
        let position = self.size;
        let mut carry = leaf_hash(cm);
        for (level, left) in (1u8..).zip(self.left.iter_mut()) {
            left.push(carry);
            if left.len() < TREE_ARITY {
                break;
            }
            let children: [Node; TREE_ARITY] = match left.as_slice().try_into() {
                Ok(c) => c,
                Err(_) => return Err(FrontierError::Malformed),
            };
            left.clear();
            // A full level-`TREE_DEPTH` group is the root of a full tree: below CAPACITY the
            // loop never reaches it.
            carry = node_hash(level, &children);
        }
        self.size = self.size.saturating_add(1);
        Ok(position)
    }

    /// The root: `yugen_ref::tree::Tree::root()` of the same leaves.
    pub fn root(&self) -> Node {
        let empty = empty();
        // The open node at the current level: `None` when its subtree is empty.
        let mut open: Option<Node> = None;
        for ((level, left), e) in (1u8..).zip(self.left.iter()).zip(empty.iter()) {
            if left.is_empty() && open.is_none() {
                continue;
            }
            let mut children = [*e; TREE_ARITY];
            let filled = left.iter().copied().chain(open);
            for (slot, node) in children.iter_mut().zip(filled) {
                *slot = node;
            }
            open = Some(node_hash(level, &children));
        }
        open.unwrap_or_else(|| *empty.last().unwrap_or(&[0u8; 48]))
    }

    /// The stored form: `LE64(size)`, then per level `count || count x node`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENCODED_MAX);
        out.extend_from_slice(&self.size.to_le_bytes());
        for left in &self.left {
            out.push(u8::try_from(left.len()).unwrap_or(u8::MAX));
            for node in left {
                out.extend_from_slice(node);
            }
        }
        out
    }

    /// Reads [`Self::encode`]'s form; refuses anything else, including a frontier whose level
    /// counts disagree with its size.
    pub fn decode(bytes: &[u8]) -> Result<Self, FrontierError> {
        let (size, mut rest) = bytes
            .split_first_chunk::<8>()
            .ok_or(FrontierError::Malformed)?;
        let size = u64::from_le_bytes(*size);
        if size > CAPACITY {
            return Err(FrontierError::Malformed);
        }
        let mut f = Frontier {
            size,
            ..Default::default()
        };
        let mut digits = size;
        for left in f.left.iter_mut() {
            let (count, tail) = rest.split_first().ok_or(FrontierError::Malformed)?;
            let count = usize::from(*count);
            // The level's count is the size's base-4 digit at that level.
            if u64::try_from(count).ok() != Some(digits % 4) {
                return Err(FrontierError::Malformed);
            }
            digits /= 4;
            rest = tail;
            for _ in 0..count {
                let (node, tail) = rest
                    .split_first_chunk::<48>()
                    .ok_or(FrontierError::Malformed)?;
                left.push(*node);
                rest = tail;
            }
        }
        if !rest.is_empty() {
            return Err(FrontierError::Malformed);
        }
        Ok(f)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use yugen_ref::tree::{canary_nullifier, Tree};

    fn cm(i: u64) -> Node {
        let mut c = [0u8; 48];
        c[..8].copy_from_slice(&i.to_le_bytes());
        c[40..].copy_from_slice(&(i.wrapping_mul(0x9e37_79b9_7f4a_7c15)).to_le_bytes());
        c
    }

    #[test]
    fn empty_frontier_is_the_empty_tree() {
        assert_eq!(Frontier::new().root(), Tree::new().root());
    }

    /// M5-D6: the frontier's root equals the reference tree's after every append, cm* first,
    /// across every level carry up to 4^4 + 5 leaves.
    #[test]
    fn root_equals_the_reference_after_every_append() {
        let mut f = Frontier::new();
        let mut t = Tree::new();
        let star = canary_nullifier().1;
        assert_eq!(f.append(&star).unwrap(), t.append(&star));
        assert_eq!(f.root(), t.root());
        for i in 0..(256 + 5) {
            let c = cm(i);
            assert_eq!(f.append(&c).unwrap(), t.append(&c));
            assert_eq!(f.root(), t.root(), "after {} leaves", f.size());
            assert_eq!(Frontier::decode(&f.encode()).unwrap(), f);
        }
    }

    #[test]
    fn decode_refuses_inconsistent_frontiers() {
        let mut f = Frontier::new();
        for i in 0..6 {
            f.append(&cm(i)).unwrap();
        }
        let mut bytes = f.encode();
        assert!(bytes.len() <= ENCODED_MAX);
        // A size whose digits disagree with the level counts.
        bytes[0] = 7;
        assert_eq!(Frontier::decode(&bytes), Err(FrontierError::Malformed));
        let mut long = f.encode();
        long.push(0);
        assert_eq!(Frontier::decode(&long), Err(FrontierError::Malformed));
        assert_eq!(Frontier::decode(&[0u8; 3]), Err(FrontierError::Malformed));
    }
}

use super::{super::TrieMask, CHILD_INDEX_RANGE, RlpNode};
use alloy_primitives::{B256, hex};
use alloy_rlp::{Buf, BufMut, Decodable, EMPTY_STRING_CODE, Encodable, Header, length_of_length};
use core::{fmt, ops::Range, slice::Iter};

use alloc::sync::Arc;
#[allow(unused_imports)]
use alloc::vec::Vec;
#[cfg(verus_keep_ghost)]
use {
    crate::verus::{
        mask::{bit, lemma_popc_below_mono, lemma_popc_below_strict, popc, popc_below},
        mpt::*,
        rlp::{BufMutSpec, EncodableSpecImpl, axiom_rlp_node_len, rlp_node_bytes},
    },
    vstd::prelude::*,
};

/// A branch node in an Ethereum Merkle Patricia Trie.
///
/// Branch node is a 17-element array consisting of 16 slots that correspond to each hexadecimal
/// character and an additional slot for a value. We do exclude the node value since all paths have
/// a fixed size.
#[derive(PartialEq, Eq, Clone, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BranchNode {
    /// The collection of RLP encoded children.
    pub stack: Vec<RlpNode>,
    /// The bitmask indicating the presence of children at the respective nibble positions
    pub state_mask: TrieMask,
}

impl fmt::Debug for BranchNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BranchNode")
            .field("stack", &self.stack.iter().map(hex::encode).collect::<Vec<_>>())
            .field("state_mask", &self.state_mask)
            .field("first_child_index", &self.as_ref().first_child_index())
            .finish()
    }
}

impl Encodable for BranchNode {
    #[inline]
    fn encode(&self, out: &mut dyn BufMut) {
        self.as_ref().encode(out)
    }

    #[inline]
    fn length(&self) -> usize {
        self.as_ref().length()
    }
}

impl Decodable for BranchNode {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let mut bytes = Header::decode_bytes(buf, true)?;

        let mut children = [&[][..]; 16];
        let mut child_count = 0;
        let mut state_mask = TrieMask::default();
        for index in CHILD_INDEX_RANGE {
            // The buffer must contain empty string code for value.
            if bytes.len() <= 1 {
                return Err(alloy_rlp::Error::InputTooShort);
            }

            if bytes[0] == EMPTY_STRING_CODE {
                bytes.advance(1);
                continue;
            }

            // Decode without advancing
            let Header { payload_length, .. } = Header::decode(&mut &bytes[..])?;
            let len = payload_length + length_of_length(payload_length);
            children[child_count] = &bytes[..len];
            child_count += 1;
            bytes.advance(len);
            state_mask.set_bit(index);
        }

        // Consume empty string code for branch node value.
        let bytes = Header::decode_bytes(&mut bytes, false)?;
        if !bytes.is_empty() {
            return Err(alloy_rlp::Error::Custom("branch values not supported"));
        }
        debug_assert!(bytes.is_empty(), "bytes {}", alloy_primitives::hex::encode(bytes));

        let mut stack = Vec::with_capacity(child_count);
        for child in &children[..child_count] {
            stack.push(RlpNode::from_raw_rlp(child)?);
        }

        Ok(Self { stack, state_mask })
    }
}

impl BranchNode {
    /// Creates a new branch node with the given stack and state mask.
    pub const fn new(stack: Vec<RlpNode>, state_mask: TrieMask) -> Self {
        Self { stack, state_mask }
    }

    /// Return branch node as [BranchNodeRef].
    pub fn as_ref(&self) -> BranchNodeRef<'_> {
        BranchNodeRef::new(&self.stack, self.state_mask)
    }
}

/// A reference to [BranchNode] and its state mask.
/// NOTE: The stack may contain more items that specified in the state mask.
#[cfg_attr(verus_keep_ghost, verus_verify(external_derive))]
#[derive(Clone)]
pub struct BranchNodeRef<'a> {
    /// Reference to the collection of RLP encoded nodes.
    /// NOTE: The referenced stack might have more items than the number of children
    /// for this node. We should only ever access items starting from
    /// [BranchNodeRef::first_child_index].
    pub stack: &'a [RlpNode],
    /// Reference to bitmask indicating the presence of children at
    /// the respective nibble positions.
    pub state_mask: TrieMask,
}

impl fmt::Debug for BranchNodeRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BranchNodeRef")
            .field("stack", &self.stack.iter().map(hex::encode).collect::<Vec<_>>())
            .field("state_mask", &self.state_mask)
            .field("first_child_index", &self.first_child_index())
            .finish()
    }
}

#[cfg(verus_keep_ghost)]
verus! {

impl BranchNodeRef<'_> {
    /// The stack holds an entry for every child.
    pub open spec fn well_formed(&self) -> bool {
        self.stack@.len() >= popc(self.state_mask@)
    }

    /// The references of the present children in nibble order: the last `popc(state_mask)` stack
    /// entries.
    pub open spec fn children_refs(&self) -> Seq<Seq<u8>> {
        let first = self.stack@.len() - popc(self.state_mask@);
        Seq::new(popc(self.state_mask@), |k: int| rlp_node_bytes(self.stack@[first + k]))
    }
}

impl EncodableSpecImpl for BranchNodeRef<'_> {
    open spec fn encodable(&self) -> bool {
        self.well_formed()
    }

    open spec fn encoding(&self) -> Seq<u8> {
        branch_rlp(self.state_mask@, self.children_refs())
    }
}

} // verus!

/// Implementation of RLP encoding for branch node in Ethereum Merkle Patricia Trie.
/// Encode it as a 17-element list consisting of 16 slots that correspond to
/// each child of the node (0-f) and an additional slot for a value.
#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Encodable for BranchNodeRef<'_> {
    #[inline]
    fn encode(&self, out: &mut dyn BufMut) {
        let payload_length = self.rlp_payload_length();
        Header { list: true, payload_length }.encode(out);

        // Extend the RLP buffer with the present children
        let mut child = self.first_child_index();
        let mut nibble = 0u8;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                self.well_formed(),
                nibble <= 16,
                child == self.stack@.len() - popc(self.state_mask@)
                    + popc_below(self.state_mask@, nibble as nat),
                payload_length == branch_slots(self.state_mask@, self.children_refs(), 16).len() + 1,
                (*out).written() == (*old(out)).written() + rlp_header(0xc0, payload_length as nat)
                    + branch_slots(self.state_mask@, self.children_refs(), nibble as nat),
            decreases 16 - nibble,
        ))]
        while nibble < 16 {
            #[cfg(verus_keep_ghost)]
            proof! {
                lemma_popc_below_mono(self.state_mask@, nibble as nat, 16);
            }
            if self.state_mask.is_bit_set(nibble) {
                #[cfg(verus_keep_ghost)]
                proof! {
                    lemma_popc_below_strict(self.state_mask@, nibble as nat, 16);
                }
                // SAFETY: `child` is below `stack.len()`: it is `first_child_index` plus the number
                // of set bits below `nibble`, which is set (checked by Verus, see `crate::verus`).
                out.put_slice(unsafe { self.stack.get_unchecked(child) }.as_slice());
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert(child < self.stack.len());
                }
                child += 1;
            } else {
                out.put_u8(EMPTY_STRING_CODE);
            }
            nibble += 1;
        }

        out.put_u8(EMPTY_STRING_CODE);
        #[cfg(verus_keep_ghost)]
        proof! {
            assert((*final(out)).written() =~= (*old(out)).written() + branch_rlp(
                self.state_mask@,
                self.children_refs(),
            ));
        }
    }

    #[inline]
    fn length(&self) -> usize {
        let payload_length = self.rlp_payload_length();
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_rlp_header_len(0xc0, payload_length as nat);
        }
        payload_length + length_of_length(payload_length)
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl<'a> BranchNodeRef<'a> {
    /// Create a new branch node from the stack of nodes.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            r.stack == stack,
            r.state_mask == state_mask,
    ))]
    pub const fn new(stack: &'a [RlpNode], state_mask: TrieMask) -> Self {
        Self { stack, state_mask }
    }

    /// Returns the stack index of the first child for this node.
    ///
    /// # Panics
    ///
    /// If the stack length is less than number of children specified in state mask.
    /// Means that the node is in inconsistent state.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires
            self.well_formed(),
        ensures
            r == self.stack@.len() - popc(self.state_mask@),
    ))]
    pub const fn first_child_index(&self) -> usize {
        self.stack.len().checked_sub(self.state_mask.len()).unwrap()
    }

    /// Returns an iterator over children of the branch node.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_verify(external))]
    pub fn children(&self) -> impl Iterator<Item = (u8, Option<&RlpNode>)> + '_ {
        BranchChildrenIter::new(self)
    }

    /// Given the hash mask of children, return an iterator over stack items
    /// that match the mask.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_verify(external))]
    pub fn child_hashes(&self, hash_mask: TrieMask) -> impl Iterator<Item = B256> + '_ {
        self.children()
            .filter_map(|(i, c)| c.map(|c| (i, c)))
            .filter(move |(index, _)| hash_mask.is_bit_set(*index))
            .map(|(_, child)| B256::from_slice(&child[1..]))
    }

    /// RLP-encodes the node and returns either `rlp(node)` or `rlp(keccak(rlp(node)))`.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires
            self.well_formed(),
        ensures
            final(rlp)@ == old(rlp)@ + branch_rlp(self.state_mask@, self.children_refs()),
            rlp_node_bytes(r) == node_ref(final(rlp)@),
    ))]
    pub fn rlp(&self, rlp: &mut Vec<u8>) -> RlpNode {
        self.encode(rlp);
        RlpNode::from_rlp(rlp)
    }

    /// Returns the length of RLP encoded fields of branch node.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires
            self.well_formed(),
        ensures
            r == branch_slots(self.state_mask@, self.children_refs(), 16).len() + 1,
            r <= 17 + 33 * 16,
    ))]
    const fn rlp_payload_length(&self) -> usize {
        let first = self.first_child_index();
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_popc_below_mono(self.state_mask@, 0, 16);
        }
        // One byte for each empty child slot and for the empty value.
        let mut len = 1 + (16 - (self.stack.len() - first));
        let mut idx = first;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                self.well_formed(),
                popc(self.state_mask@) <= 16,
                first == self.stack@.len() - popc(self.state_mask@),
                first <= idx <= self.stack@.len(),
                len == 17 - popc(self.state_mask@) + lens_sum(self.children_refs(), (idx - first) as nat),
                lens_sum(self.children_refs(), (idx - first) as nat) <= 33 * (idx - first),
            decreases self.stack@.len() - idx,
        ))]
        while idx < self.stack.len() {
            #[cfg(verus_keep_ghost)]
            proof! {
                broadcast use axiom_rlp_node_len;
                assert(self.children_refs()[idx - first] == rlp_node_bytes(self.stack@[idx as int]));
            }
            len += self.stack[idx].as_slice().len();
            idx += 1;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_branch_slots_len(self.state_mask@, self.children_refs(), 16);
        }
        len
    }
}

/// Iterator over branch node children.
#[derive(Debug)]
struct BranchChildrenIter<'a> {
    range: Range<u8>,
    state_mask: TrieMask,
    stack_iter: Iter<'a, RlpNode>,
}

impl<'a> BranchChildrenIter<'a> {
    /// Create new iterator over branch node children.
    #[inline]
    fn new(node: &BranchNodeRef<'a>) -> Self {
        Self {
            range: CHILD_INDEX_RANGE,
            state_mask: node.state_mask,
            stack_iter: node.stack[node.first_child_index()..].iter(),
        }
    }
}

impl<'a> Iterator for BranchChildrenIter<'a> {
    type Item = (u8, Option<&'a RlpNode>);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let i = self.range.next()?;
        let value = if self.state_mask.is_bit_set(i) {
            // SAFETY: `first_child_index` guarantees that `stack` is exactly
            // `state_mask.count_ones()` long.
            Some(unsafe { self.stack_iter.next().unwrap_unchecked() })
        } else {
            None
        };
        Some((i, value))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.len();
        (len, Some(len))
    }
}

impl core::iter::FusedIterator for BranchChildrenIter<'_> {}

impl ExactSizeIterator for BranchChildrenIter<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.range.len()
    }
}

/// A struct representing a branch node in an Ethereum trie.
///
/// A branch node can have up to 16 children, each corresponding to one of the possible nibble
/// values (`0` to `f`) in the trie's path.
///
/// The masks in a BranchNode are used to efficiently represent and manage information about the
/// presence and types of its children. They are bitmasks, where each bit corresponds to a nibble
/// (half-byte, or 4 bits) value from `0` to `f`.
#[derive(Debug, Default, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BranchNodeCompact {
    /// The bitmask indicating the presence of children at the respective nibble positions in the
    /// trie. If the bit at position i (counting from the right) is set (1), it indicates that a
    /// child exists for the nibble value i. If the bit is unset (0), it means there is no child
    /// for that nibble value.
    pub state_mask: TrieMask,
    /// The bitmask representing the children at the respective nibble positions in the trie that
    /// are also stored in the database. If the bit at position `i` (counting from the right)
    /// is set (1) and also present in the state_mask, it indicates that the corresponding
    /// child at the nibble value `i` is stored in the database. If the bit is unset (0), it means
    /// the child is not stored in the database.
    pub tree_mask: TrieMask,
    /// The bitmask representing the hashed branch children nodes at the respective nibble
    /// positions in the trie. If the bit at position `i` (counting from the right) is set (1)
    /// and also present in the state_mask, it indicates that the corresponding child at the
    /// nibble value `i` is a hashed branch child node. If the bit is unset (0), it means the child
    /// is not a hashed branch child node.
    pub hash_mask: TrieMask,
    /// Collection of hashes associated with the children of the branch node.
    /// Each child hash is calculated by hashing two consecutive sub-branch roots.
    pub hashes: Arc<Vec<B256>>,
    /// An optional root hash of the subtree rooted at this branch node.
    pub root_hash: Option<B256>,
}

impl BranchNodeCompact {
    /// Creates a new [BranchNodeCompact] from the given parameters.
    pub fn new(
        state_mask: impl Into<TrieMask>,
        tree_mask: impl Into<TrieMask>,
        hash_mask: impl Into<TrieMask>,
        hashes: Vec<B256>,
        root_hash: Option<B256>,
    ) -> Self {
        let (state_mask, tree_mask, hash_mask) =
            (state_mask.into(), tree_mask.into(), hash_mask.into());
        assert!(
            tree_mask.is_subset_of(state_mask),
            "state mask: {state_mask:?} tree mask: {tree_mask:?}"
        );
        assert!(
            hash_mask.is_subset_of(state_mask),
            "state_mask {state_mask:?} hash_mask: {hash_mask:?}"
        );
        assert_eq!(hash_mask.count_ones() as usize, hashes.len());
        Self { state_mask, tree_mask, hash_mask, hashes: hashes.into(), root_hash }
    }

    /// Returns the hash associated with the given nibble.
    pub fn hash_for_nibble(&self, nibble: u8) -> B256 {
        let mask = *TrieMask::from_nibble(nibble) - 1;
        let index = (*self.hash_mask & mask).count_ones();
        self.hashes[index as usize]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nodes::{ExtensionNode, LeafNode};
    use nybbles::Nibbles;

    #[test]
    fn rlp_branch_node_roundtrip() {
        let empty = BranchNode::default();
        let encoded = alloy_rlp::encode(&empty);
        assert_eq!(BranchNode::decode(&mut &encoded[..]).unwrap(), empty);

        let sparse_node = BranchNode::new(
            vec![
                RlpNode::word_rlp(&B256::repeat_byte(1)),
                RlpNode::word_rlp(&B256::repeat_byte(2)),
            ],
            TrieMask::new(0b1000100),
        );
        let encoded = alloy_rlp::encode(&sparse_node);
        assert_eq!(BranchNode::decode(&mut &encoded[..]).unwrap(), sparse_node);

        let leaf_child = LeafNode::new(Nibbles::from_nibbles(hex!("0203")), hex!("1234").to_vec());
        let mut buf = vec![];
        let leaf_rlp = leaf_child.as_ref().rlp(&mut buf);
        let branch_with_leaf = BranchNode::new(vec![leaf_rlp.clone()], TrieMask::new(0b0010));
        let encoded = alloy_rlp::encode(&branch_with_leaf);
        assert_eq!(BranchNode::decode(&mut &encoded[..]).unwrap(), branch_with_leaf);

        let extension_child = ExtensionNode::new(Nibbles::from_nibbles(hex!("0203")), leaf_rlp);
        let mut buf = vec![];
        let extension_rlp = extension_child.as_ref().rlp(&mut buf);
        let branch_with_ext = BranchNode::new(vec![extension_rlp], TrieMask::new(0b00000100000));
        let encoded = alloy_rlp::encode(&branch_with_ext);
        assert_eq!(BranchNode::decode(&mut &encoded[..]).unwrap(), branch_with_ext);

        let full = BranchNode::new(
            core::iter::repeat_n(RlpNode::word_rlp(&B256::repeat_byte(23)), 16).collect(),
            TrieMask::new(u16::MAX),
        );
        let encoded = alloy_rlp::encode(&full);
        assert_eq!(BranchNode::decode(&mut &encoded[..]).unwrap(), full);
    }
}

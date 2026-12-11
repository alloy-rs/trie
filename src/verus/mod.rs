//! Formal verification of the trie node encoding with [Verus](https://github.com/verus-lang/verus).
//!
//! Only Verus compiles this module and the annotations elsewhere in the crate: it sets
//! `cfg(verus_keep_ghost)`, which normal builds never do. Verify with
//!
//! ```sh
//! cargo verus verify --features verus
//! ```
//!
//! [`mpt`] states the Merkle-Patricia trie node encoding as spec functions, following the yellow
//! paper. Verus proves that [`LeafNodeRef`] and [`ExtensionNodeRef`] implement it:
//!
//! - `encode` appends exactly `leaf_rlp(key, value)` or `extension_rlp(key, child)` to any buffer,
//! - `length` returns the length of that encoding, so it always agrees with `encode`,
//! - `rlp` returns the node reference (`node_ref`) of the buffer it encoded into, and
//! - none of the length arithmetic overflows.
//!
//! [`rlp`] holds what is taken on trust: alloy-rlp's `Header::encode`, `length_of_length` and
//! byte-slice encoding, `BufMut` on `Vec<u8>`, `Nibbles::len`, and, in this crate,
//! [`encode_path_leaf`] and [`RlpNode::from_rlp`]. Keccak-256 is uninterpreted apart from
//! returning 32 bytes.
//!
//! The module is public so that downstream crates verified with Verus can use these specs.
//!
//! [`LeafNodeRef`]: crate::nodes::LeafNodeRef
//! [`ExtensionNodeRef`]: crate::nodes::ExtensionNodeRef
//! [`encode_path_leaf`]: crate::nodes::encode_path_leaf
//! [`RlpNode::from_rlp`]: crate::nodes::RlpNode::from_rlp

#![allow(unreachable_pub)]

pub mod mask;
pub mod mpt;
pub mod rlp;

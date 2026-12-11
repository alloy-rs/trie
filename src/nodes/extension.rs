use super::{super::Nibbles, RlpNode, encode_path_leaf, unpack_path_to_nibbles};
use alloy_primitives::hex;
use alloy_rlp::{BufMut, Decodable, Encodable, Header, length_of_length};
use core::fmt;

#[allow(unused_imports)]
use alloc::vec::Vec;
#[cfg(verus_keep_ghost)]
use {
    crate::verus::{
        mpt::*,
        rlp::{
            BufMutSpec, EncodableSpecImpl, axiom_nibbles, axiom_slice_len, nibbles, rlp_node_bytes,
        },
    },
    vstd::prelude::*,
};

/// An extension node in an Ethereum Merkle Patricia Trie.
///
/// An intermediate node that exists solely to compress the trie's paths. It contains a path segment
/// (a shared prefix of keys) and a single child pointer. Essentially, an extension node can be
/// thought of as a shortcut within the trie to reduce its overall depth.
///
/// The purpose of an extension node is to optimize the trie structure by collapsing multiple nodes
/// with a single child into one node. This simplification reduces the space and computational
/// complexity when performing operations on the trie.
#[derive(PartialEq, Eq, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ExtensionNode {
    /// The key for this extension node.
    pub key: Nibbles,
    /// A pointer to the child node.
    pub child: RlpNode,
}

impl fmt::Debug for ExtensionNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtensionNode")
            .field("key", &self.key)
            .field("child", &hex::encode(&self.child))
            .finish()
    }
}

impl Encodable for ExtensionNode {
    #[inline]
    fn encode(&self, out: &mut dyn BufMut) {
        self.as_ref().encode(out)
    }

    #[inline]
    fn length(&self) -> usize {
        self.as_ref().length()
    }
}

impl Decodable for ExtensionNode {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let mut bytes = Header::decode_bytes(buf, true)?;
        let encoded_key = Header::decode_bytes(&mut bytes, false)?;
        if encoded_key.is_empty() {
            return Err(alloy_rlp::Error::Custom("extension node key empty"));
        }

        // Retrieve first byte. If it's [Some], then the nibbles are odd.
        let first = match encoded_key[0] & 0xf0 {
            Self::ODD_FLAG => Some(encoded_key[0] & 0x0f),
            Self::EVEN_FLAG => None,
            _ => return Err(alloy_rlp::Error::Custom("node is not extension")),
        };

        let key = unpack_path_to_nibbles(first, &encoded_key[1..])?;
        let child = RlpNode::from_raw_rlp(bytes)?;
        Ok(Self { key, child })
    }
}

impl ExtensionNode {
    /// The flag representing the even number of nibbles in the extension key.
    pub const EVEN_FLAG: u8 = 0x00;

    /// The flag representing the odd number of nibbles in the extension key.
    pub const ODD_FLAG: u8 = 0x10;

    /// Creates a new extension node with the given key and a pointer to the child.
    pub const fn new(key: Nibbles, child: RlpNode) -> Self {
        Self { key, child }
    }

    /// Return extension node as [ExtensionNodeRef].
    pub fn as_ref(&self) -> ExtensionNodeRef<'_> {
        ExtensionNodeRef { key: &self.key, child: &self.child }
    }
}

/// Reference to the extension node. See [ExtensionNode] from more information.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct ExtensionNodeRef<'a> {
    /// The key for this extension node.
    pub key: &'a Nibbles,
    /// A pointer to the child node.
    pub child: &'a [u8],
}

impl fmt::Debug for ExtensionNodeRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtensionNodeRef")
            .field("key", &self.key)
            .field("node", &hex::encode(self.child))
            .finish()
    }
}

#[cfg(verus_keep_ghost)]
verus! {

impl EncodableSpecImpl for ExtensionNodeRef<'_> {
    open spec fn encodable(&self) -> bool {
        true
    }

    open spec fn encoding(&self) -> Seq<u8> {
        extension_rlp(nibbles(*self.key), self.child@)
    }
}

} // verus!

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Encodable for ExtensionNodeRef<'_> {
    #[inline]
    fn encode(&self, out: &mut dyn BufMut) {
        Header { list: true, payload_length: self.rlp_payload_length() }.encode(out);
        encode_path_leaf(self.key, false).as_slice().encode(out);
        // Pointer to the child is already RLP encoded.
        out.put_slice(self.child);
        #[cfg(verus_keep_ghost)]
        proof! {
            assert((*final(out)).written() =~= (*old(out)).written() + extension_rlp(
                nibbles(*self.key), self.child@,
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
impl<'a> ExtensionNodeRef<'a> {
    /// Creates a new extension node with the given key and a pointer to the child.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            r.key == key,
            r.child == child,
    ))]
    pub const fn new(key: &'a Nibbles, child: &'a [u8]) -> Self {
        Self { key, child }
    }

    /// RLP-encodes the node and returns either `rlp(node)` or `rlp(keccak(rlp(node)))`.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            final(rlp)@ == old(rlp)@ + extension_rlp(nibbles(*self.key), self.child@),
            rlp_node_bytes(r) == node_ref(final(rlp)@),
    ))]
    pub fn rlp(&self, rlp: &mut Vec<u8>) -> RlpNode {
        self.encode(rlp);
        RlpNode::from_rlp(rlp)
    }

    /// Returns the length of RLP encoded fields of extension node.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            r == (rlp_string(hex_prefix(nibbles(*self.key), false)) + self.child@).len(),
            r <= isize::MAX + 64,
    ))]
    const fn rlp_payload_length(&self) -> usize {
        #[cfg(verus_keep_ghost)]
        proof! {
            broadcast use axiom_nibbles, axiom_slice_len;
            lemma_rlp_hex_prefix(nibbles(*self.key), false);
        }
        let mut encoded_key_len = self.key.len() / 2 + 1;
        // For extension nodes the first byte cannot be greater than 0x80.
        if encoded_key_len != 1 {
            encoded_key_len += length_of_length(encoded_key_len);
        }
        encoded_key_len + self.child.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rlp_extension_node_roundtrip() {
        let nibble = Nibbles::from_nibbles_unchecked(hex!("0604060f"));
        let val = hex!("76657262");
        let mut child = vec![];
        val.to_vec().as_slice().encode(&mut child);
        let extension = ExtensionNode::new(nibble, RlpNode::from_raw(&child).unwrap());
        let rlp = extension.as_ref().rlp(&mut vec![]);
        assert_eq!(rlp.as_ref(), hex!("c98300646f8476657262"));
        assert_eq!(ExtensionNode::decode(&mut &rlp[..]).unwrap(), extension);
    }
}

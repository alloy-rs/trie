//! The trusted boundary to alloy-rlp, bytes, nybbles and smallvec.
//!
//! Each declaration states, in terms of [`super::mpt`], what a function from another crate does.
//! Verus takes them on trust; everything that uses them in this crate is verified.

use super::mpt::*;
use crate::nodes::RlpNode;
use alloc::vec::Vec;
use alloy_rlp::{BufMut, Encodable, Header, length_of_length};
use nybbles::Nibbles;
use smallvec::SmallVec;
use vstd::prelude::*;

verus! {

/// A buffer's contents, as the bytes written to it so far.
#[verifier::external_trait_specification]
#[verifier::external_trait_extension(BufMutSpec via BufMutSpecImpl)]
pub trait ExBufMut {
    type ExternalTraitSpecificationFor: BufMut;

    spec fn written(&self) -> Seq<u8>;

    fn put_u8(&mut self, n: u8)
        ensures
            final(self).written() == old(self).written().push(n),
    ;

    fn put_slice(&mut self, src: &[u8])
        ensures
            final(self).written() == old(self).written() + src@,
    ;
}

/// TRUSTED: a `Vec<u8>` appends what is put into it.
#[verifier::assume_external_impl]
impl BufMutSpecImpl for Vec<u8> {
    open spec fn written(&self) -> Seq<u8> {
        self@
    }
}

/// RLP encoding: for a value that is `encodable()`, `encode` appends `encoding()` to the buffer,
/// and `length` is its length.
#[verifier::external_trait_specification]
#[verifier::external_trait_extension(EncodableSpec via EncodableSpecImpl)]
pub trait ExEncodable {
    type ExternalTraitSpecificationFor: Encodable;

    /// Whether the value can be encoded (an inconsistent value may panic instead).
    spec fn encodable(&self) -> bool;

    spec fn encoding(&self) -> Seq<u8>;

    fn encode(&self, out: &mut dyn BufMut)
        requires
            self.encodable(),
        ensures
            (*final(out)).written() == (*old(out)).written() + self.encoding(),
    ;

    fn length(&self) -> (r: usize)
        requires
            self.encodable(),
        ensures
            r == self.encoding().len(),
    ;
}

/// TRUSTED: a byte slice encodes as an RLP string.
#[verifier::assume_external_impl]
impl EncodableSpecImpl for [u8] {
    open spec fn encodable(&self) -> bool {
        true
    }

    open spec fn encoding(&self) -> Seq<u8> {
        rlp_string(self@)
    }
}

/// TRUSTED: a reference encodes as what it points to.
#[verifier::assume_external_impl]
impl<T: ?Sized + Encodable> EncodableSpecImpl for &T {
    open spec fn encodable(&self) -> bool {
        (**self).encodable()
    }

    open spec fn encoding(&self) -> Seq<u8> {
        (**self).encoding()
    }
}

/// TRUSTED: the RLP encoding of the empty string.
pub assume_specification[ alloy_rlp::EMPTY_STRING_CODE ] -> (r: u8)
    ensures
        r == 0x80,
;

/// Transparent: an RLP header.
#[verifier::external_type_specification]
pub struct ExHeader(Header);

/// TRUSTED: `Header::encode` writes the RLP length prefix.
pub assume_specification[ Header::encode ](header: &Header, out: &mut dyn BufMut)
    ensures
        (*final(out)).written() == (*old(out)).written() + rlp_header(
            if header.list { 0xc0 } else { 0x80 },
            header.payload_length as nat,
        ),
;

/// TRUSTED: `length_of_length` is the length of an RLP header for a payload of `len` bytes.
pub assume_specification[ length_of_length ](len: usize) -> (r: usize)
    ensures
        r == rlp_header(0x80, len as nat).len(),
;

/// TRUSTED (a Rust language guarantee): a slice spans at most `isize::MAX` bytes.
pub broadcast axiom fn axiom_slice_len(s: &[u8])
    ensures
        (#[trigger] s@).len() <= isize::MAX,
;

/// Opaque: a nibble path.
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExNibbles(Nibbles);

/// The nibbles of a path.
pub uninterp spec fn nibbles(n: Nibbles) -> Seq<u8>;

/// TRUSTED: a `Nibbles` value holds at most 64 nibbles.
pub broadcast axiom fn axiom_nibbles(n: Nibbles)
    ensures
        is_nibbles(#[trigger] nibbles(n)),
        nibbles(n).len() <= 64,
;

/// TRUSTED: `Nibbles::len` is the number of nibbles.
pub assume_specification[ Nibbles::len ](n: &Nibbles) -> (r: usize)
    ensures
        r == nibbles(*n).len(),
;

/// Opaque: an encoded node reference (an inline node, or 0xa0 and a hash).
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExRlpNode(RlpNode);

/// The bytes an `RlpNode` holds.
pub uninterp spec fn rlp_node_bytes(n: RlpNode) -> Seq<u8>;

/// TRUSTED: `RlpNode::from_rlp` keeps an encoding shorter than 32 bytes and replaces a longer one
/// with the RLP string of its Keccak-256 hash.
pub assume_specification[ RlpNode::from_rlp ](rlp: &[u8]) -> (r: RlpNode)
    ensures
        rlp_node_bytes(r) == node_ref(rlp@),
;

/// TRUSTED: an `RlpNode` holds at most 33 bytes (an inline node is below 32, a hash reference is
/// 33).
pub broadcast axiom fn axiom_rlp_node_len(n: RlpNode)
    ensures
        (#[trigger] rlp_node_bytes(n)).len() <= 33,
;

/// TRUSTED: `RlpNode::as_slice` borrows the bytes it holds.
pub assume_specification[ RlpNode::as_slice ](n: &RlpNode) -> (r: &[u8])
    ensures
        r@ == rlp_node_bytes(*n),
;

/// TRUSTED: cloning an `RlpNode` copies it.
pub assume_specification[ <RlpNode as Clone>::clone ](n: &RlpNode) -> (r: RlpNode)
    ensures
        r == *n,
;

/// TRUSTED: an `RlpNode` derefs to the bytes it holds.
pub assume_specification[ <RlpNode as core::ops::Deref>::deref ](n: &RlpNode) -> (r: &<RlpNode as core::ops::Deref>::Target)
    ensures
        r@ == rlp_node_bytes(*n),
;

/// The inline storage of a `SmallVec`, declared so Verus accepts its bound.
#[verifier::external_trait_specification]
pub trait ExArray {
    type ExternalTraitSpecificationFor: smallvec::Array;

    type Item;
}

/// Opaque: a small vector with inline storage.
#[verifier::external_type_specification]
#[verifier::external_body]
#[verifier::reject_recursive_types(A)]
pub struct ExSmallVec<A: smallvec::Array>(SmallVec<A>);

/// The items a `SmallVec` holds.
pub uninterp spec fn small_items<A: smallvec::Array>(v: SmallVec<A>) -> Seq<A::Item>;

/// TRUSTED: `SmallVec::as_slice` borrows the items it holds.
pub assume_specification<A: smallvec::Array>[ SmallVec::<A>::as_slice ](v: &SmallVec<A>) -> (r: &[A::Item])
    ensures
        r@ == small_items(*v),
;

} // verus!

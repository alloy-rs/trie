//! The Merkle-Patricia trie node encoding, as Ethereum's yellow paper (appendices B, C and D)
//! defines it, written as Verus spec functions.
//!
//! Byte strings are `Seq<u8>` and nibble paths `Seq<u8>` with every element below 16. Nothing here
//! is trusted except [`keccak256`], which is left uninterpreted: proofs may use only that it
//! returns 32 bytes.

use super::mask::{bit, popc_below};
use vstd::prelude::*;

verus! {

/// The big-endian bytes of `n`, without leading zeros (empty for zero).
pub open spec fn be_bytes(n: nat) -> Seq<u8>
    decreases n,
{
    if n == 0 {
        Seq::empty()
    } else {
        be_bytes(n / 256).push((n % 256) as u8)
    }
}

/// An RLP length prefix: `offset` is `0x80` for strings and `0xc0` for lists.
pub open spec fn rlp_header(offset: nat, len: nat) -> Seq<u8> {
    if len < 56 {
        seq![(offset + len) as u8]
    } else {
        seq![(offset + 55 + be_bytes(len).len()) as u8] + be_bytes(len)
    }
}

/// The RLP encoding of a byte string. A single byte below `0x80` is its own encoding.
pub open spec fn rlp_string(b: Seq<u8>) -> Seq<u8> {
    if b.len() == 1 && b[0] < 0x80 {
        b
    } else {
        rlp_header(0x80, b.len()) + b
    }
}

/// The RLP encoding of a list, given the concatenated encodings of its items.
pub open spec fn rlp_list(payload: Seq<u8>) -> Seq<u8> {
    rlp_header(0xc0, payload.len()) + payload
}

/// Every element is a nibble.
pub open spec fn is_nibbles(p: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < p.len() ==> #[trigger] p[i] < 16
}

/// Nibbles packed pairwise into bytes, high nibble first. `p` has even length.
pub open spec fn pack(p: Seq<u8>) -> Seq<u8>
    decreases p.len(),
{
    if p.len() < 2 {
        Seq::empty()
    } else {
        seq![(p[0] * 16 + p[1]) as u8] + pack(p.subrange(2, p.len() as int))
    }
}

/// The hex-prefix encoding of a path (yellow paper, appendix C): a flag nibble (2 for a leaf, plus
/// 1 when the path has odd length), the odd path's first nibble or a zero pad, then the path.
pub open spec fn hex_prefix(p: Seq<u8>, leaf: bool) -> Seq<u8> {
    let flag: nat = if leaf { 2 } else { 0 };
    if p.len() % 2 == 1 {
        seq![((flag + 1) * 16 + p[0]) as u8] + pack(p.subrange(1, p.len() as int))
    } else {
        seq![(flag * 16) as u8] + pack(p)
    }
}

/// A leaf node: the hex-prefixed remaining key and the value, each RLP-encoded as a string.
pub open spec fn leaf_rlp(key: Seq<u8>, value: Seq<u8>) -> Seq<u8> {
    rlp_list(rlp_string(hex_prefix(key, true)) + rlp_string(value))
}

/// An extension node: the hex-prefixed key and the child's reference, already RLP-encoded.
pub open spec fn extension_rlp(key: Seq<u8>, child: Seq<u8>) -> Seq<u8> {
    rlp_list(rlp_string(hex_prefix(key, false)) + child)
}

/// The slot for nibble `i` in a branch whose present children have the references `cs`, in
/// nibble order: the child's reference if bit `i` of `mask` is set, otherwise the empty string.
pub open spec fn branch_slot(mask: u16, cs: Seq<Seq<u8>>, i: nat) -> Seq<u8> {
    if bit(mask, i) {
        cs[popc_below(mask, i) as int]
    } else {
        seq![0x80u8]
    }
}

/// The slots for the nibbles below `n`, concatenated.
pub open spec fn branch_slots(mask: u16, cs: Seq<Seq<u8>>, n: nat) -> Seq<u8>
    decreases n,
{
    if n == 0 {
        Seq::empty()
    } else {
        branch_slots(mask, cs, (n - 1) as nat) + branch_slot(mask, cs, (n - 1) as nat)
    }
}

/// A branch node: the 16 child slots, then an empty value. `cs` holds the references of the
/// `popc(mask)` present children, already RLP-encoded, in nibble order.
pub open spec fn branch_rlp(mask: u16, cs: Seq<Seq<u8>>) -> Seq<u8> {
    rlp_list(branch_slots(mask, cs, 16) + seq![0x80u8])
}

/// TRUSTED (uninterpreted): Keccak-256.
pub uninterp spec fn keccak256(b: Seq<u8>) -> Seq<u8>;

/// TRUSTED: a Keccak-256 digest is 32 bytes.
pub broadcast axiom fn axiom_keccak256_len(b: Seq<u8>)
    ensures
        (#[trigger] keccak256(b)).len() == 32,
;

/// How a parent refers to a node with encoding `enc`: inline when shorter than 32 bytes,
/// otherwise as the RLP string of its Keccak-256 hash.
pub open spec fn node_ref(enc: Seq<u8>) -> Seq<u8> {
    if enc.len() < 32 {
        enc
    } else {
        seq![0xa0u8] + keccak256(enc)
    }
}

/// 256^k.
pub open spec fn pow256(k: nat) -> nat
    decreases k,
{
    if k == 0 {
        1
    } else {
        256 * pow256((k - 1) as nat)
    }
}

/// A number below 256^k has at most k big-endian bytes.
pub proof fn lemma_be_bytes_len(n: nat, k: nat)
    requires
        n < pow256(k),
    ensures
        be_bytes(n).len() <= k,
    decreases n,
{
    if n != 0 {
        assert(k > 0);
        lemma_be_bytes_len(n / 256, (k - 1) as nat);
    }
}

/// An RLP header for a length that fits in a u64 is at most 9 bytes, whether for a string or a
/// list.
pub proof fn lemma_rlp_header_len(offset: nat, len: nat)
    requires
        len <= u64::MAX,
    ensures
        rlp_header(offset, len).len() == rlp_header(0x80, len).len(),
        rlp_header(offset, len).len() <= 9,
{
    assert(pow256(8) == 0x1_0000_0000_0000_0000) by (compute_only);
    lemma_be_bytes_len(len, 8);
}

/// The RLP string of b is at most 9 bytes longer than b.
pub proof fn lemma_rlp_string_len(b: Seq<u8>)
    requires
        b.len() <= u64::MAX,
    ensures
        b.len() <= rlp_string(b).len() <= b.len() + 9,
{
    lemma_rlp_header_len(0x80, b.len());
}

/// Packing an even-length path halves its length.
pub proof fn lemma_pack_len(p: Seq<u8>)
    requires
        p.len() % 2 == 0,
    ensures
        pack(p).len() == p.len() / 2,
    decreases p.len(),
{
    if p.len() >= 2 {
        lemma_pack_len(p.subrange(2, p.len() as int));
    }
}

/// A hex-prefixed path is one byte longer than its packed nibbles, and its first byte is below
/// 0x80, so a one-byte prefix is its own RLP string.
pub proof fn lemma_hex_prefix(p: Seq<u8>, leaf: bool)
    requires
        is_nibbles(p),
    ensures
        hex_prefix(p, leaf).len() == p.len() / 2 + 1,
        hex_prefix(p, leaf)[0] < 0x80,
{
    if p.len() % 2 == 1 {
        lemma_pack_len(p.subrange(1, p.len() as int));
        assert(p[0] < 16);
    } else {
        lemma_pack_len(p);
    }
}

/// The RLP string of a hex-prefixed path of at most 64 nibbles.
pub proof fn lemma_rlp_hex_prefix(p: Seq<u8>, leaf: bool)
    requires
        is_nibbles(p),
        p.len() <= 64,
    ensures
        rlp_string(hex_prefix(p, leaf)).len() == if p.len() / 2 + 1 == 1 {
            1
        } else {
            p.len() / 2 + 2
        },
{
    lemma_hex_prefix(p, leaf);
}

/// The total length of the first `j` byte strings of `cs`.
pub open spec fn lens_sum(cs: Seq<Seq<u8>>, j: nat) -> nat
    decreases j,
{
    if j == 0 {
        0
    } else {
        lens_sum(cs, (j - 1) as nat) + cs[j - 1].len()
    }
}

/// The branch slots below `n` hold one byte per empty slot plus the present children's references.
pub proof fn lemma_branch_slots_len(mask: u16, cs: Seq<Seq<u8>>, n: nat)
    requires
        n <= 16,
    ensures
        branch_slots(mask, cs, n).len() + popc_below(mask, n) == n + lens_sum(cs, popc_below(mask, n)),
    decreases n,
{
    if n > 0 {
        lemma_branch_slots_len(mask, cs, (n - 1) as nat);
    }
}

} // verus!

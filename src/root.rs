use crate::{EMPTY_ROOT_HASH, HashBuilder};
use alloc::vec::Vec;
use alloy_primitives::{B256, keccak256_batch_uncached};
use alloy_rlp::{Encodable, Header};
use nybbles::Nibbles;

/// Minimum number of items before switching from [`HashBuilder`] to level-batched arena hashing.
const BATCH_MIN_ITEMS: usize = 4;

/// Sentinel node / value index in the flat ordered-trie arena.
const NONE: u32 = u32::MAX;

/// Adjust the index of an item for rlp encoding.
pub const fn adjust_index_for_rlp(i: usize, len: usize) -> usize {
    if i > 0x7f {
        i
    } else if i == 0x7f || i + 1 == len {
        0
    } else {
        i + 1
    }
}

/// Compute a trie root of the collection of rlp encodable items.
pub fn ordered_trie_root<T: Encodable>(items: &[T]) -> B256 {
    ordered_trie_root_with_encoder(items, |item, buf| item.encode(buf))
}

/// Compute a trie root of the collection of items with a custom encoder.
pub fn ordered_trie_root_with_encoder<T, F>(items: &[T], mut encode: F) -> B256
where
    F: FnMut(&T, &mut Vec<u8>),
{
    if items.is_empty() {
        return EMPTY_ROOT_HASH;
    }

    let items_len = items.len();
    if items_len < BATCH_MIN_ITEMS {
        let mut value_buffer = Vec::new();
        let mut hb = HashBuilder::default();
        for i in 0..items_len {
            let index = adjust_index_for_rlp(i, items_len);
            let index_buffer = alloy_rlp::encode_fixed_size(&index);
            value_buffer.clear();
            encode(&items[index], &mut value_buffer);
            hb.add_leaf(Nibbles::unpack(&index_buffer), &value_buffer);
        }
        return hb.root();
    }

    // Encode all items into a single contiguous slab in sorted RLP-key order.
    let mut val_slab = Vec::with_capacity(items_len.saturating_mul(128));
    let mut val_ranges = Vec::with_capacity(items_len);
    for i in 0..items_len {
        let index = adjust_index_for_rlp(i, items_len);
        let start = val_slab.len();
        encode(&items[index], &mut val_slab);
        val_ranges.push((start, val_slab.len()));
    }

    ordered_trie_root_batched(items_len, |pos| {
        let (s, e) = val_ranges[pos];
        &val_slab[s..e]
    })
}

/// Compute a trie root of the collection of pre-encoded items.
///
/// This is an optimized version of [`ordered_trie_root_with_encoder`] for items that are
/// already encoded as rlp (for example EIP-2718 transactions).
///
/// Each item is inserted into the trie with its index (adjusted by [`adjust_index_for_rlp`])
/// as the key and the item's byte representation as the value.
///
/// Returns [`EMPTY_ROOT_HASH`] if the collection is empty.
pub fn ordered_trie_root_encoded<T>(items: &[T]) -> B256
where
    T: AsRef<[u8]>,
{
    if items.is_empty() {
        return EMPTY_ROOT_HASH;
    }

    let items_len = items.len();
    if items_len < BATCH_MIN_ITEMS {
        let mut hb = HashBuilder::default();
        for i in 0..items_len {
            let index = adjust_index_for_rlp(i, items_len);
            let index_buffer = alloy_rlp::encode_fixed_size(&index);
            hb.add_leaf(Nibbles::unpack(&index_buffer), items[index].as_ref());
        }
        return hb.root();
    }

    ordered_trie_root_batched(items_len, |pos| {
        let index = adjust_index_for_rlp(pos, items_len);
        items[index].as_ref()
    })
}

/// Fixed-capacity unpacked RLP index nibbles (an RLP-encoded `usize` is at most 9 bytes = 18
/// nibbles).
#[derive(Clone, Copy)]
struct KeyNibbles {
    buf: [u8; 18],
    len: u8,
}

impl KeyNibbles {
    #[inline]
    fn from_index(index: usize) -> Self {
        let encoded = alloy_rlp::encode_fixed_size(&index);
        let mut buf = [0u8; 18];
        for (i, &b) in encoded.iter().enumerate() {
            buf[i * 2] = b >> 4;
            buf[i * 2 + 1] = b & 0x0f;
        }
        Self { buf, len: (encoded.len() * 2) as u8 }
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }
}

/// Flat-arena node representation for level-batched ordered MPT construction.
enum TrieNode {
    Leaf { pos: u32, prefix_len: u8 },
    Extension { pos: u32, prefix_len: u8, lcp: u8, child: u32 },
    Branch { children: [u32; 16], val_pos: u32 },
}

/// Compact-path RLP encoded byte length (including the RLP string header if any).
#[inline]
fn compact_rlp_len(nibs: &[u8], is_leaf: bool) -> usize {
    let raw_len = nibs.len() / 2 + 1;
    if raw_len == 1 {
        let odd = (nibs.len() & 1) as u8;
        let flag = if is_leaf { 2u8 } else { 0u8 } + odd;
        let first = (flag << 4) | if odd == 1 { nibs[0] } else { 0 };
        if first < 0x80 { 1 } else { 2 }
    } else {
        // `raw_len <= 10 < 56`, so header is always 1 byte (`0x80 + raw_len`).
        1 + raw_len
    }
}

/// Encodes a nibble slice as an RLP byte string using Ethereum compact hex-prefix encoding.
#[inline]
fn encode_compact_rlp(nibs: &[u8], is_leaf: bool, out: &mut Vec<u8>) {
    let odd = nibs.len() & 1;
    let flag = if is_leaf { 2u8 } else { 0u8 } + odd as u8;
    let raw_len = nibs.len() / 2 + 1;
    if raw_len == 1 {
        let first = (flag << 4) | if odd == 1 { nibs[0] } else { 0 };
        if first >= 0x80 {
            out.push(0x81);
        }
        out.push(first);
        return;
    }
    // `raw_len <= 10 < 56`
    out.push(0x80 + raw_len as u8);
    if odd == 1 {
        out.push((flag << 4) | nibs[0]);
        for pair in nibs[1..].chunks_exact(2) {
            out.push((pair[0] << 4) | pair[1]);
        }
    } else {
        out.push(flag << 4);
        for pair in nibs.chunks_exact(2) {
            out.push((pair[0] << 4) | pair[1]);
        }
    }
}

/// Builds the ordered MPT topology into a flat arena and hashes nodes bottom-up one level at a
/// time via [`keccak256_batch_uncached`].
fn ordered_trie_root_batched<'a>(items_len: usize, value_at: impl Fn(usize) -> &'a [u8]) -> B256 {
    // Keys from `adjust_index_for_rlp(0..items_len, items_len)` are already in strict
    // lexicographical nibble order.
    let mut keys = Vec::with_capacity(items_len);
    for i in 0..items_len {
        keys.push(KeyNibbles::from_index(adjust_index_for_rlp(i, items_len)));
    }

    let mut nodes = Vec::with_capacity(items_len + items_len / 4 + 8);
    let mut depths = Vec::with_capacity(nodes.capacity());

    fn build(
        keys: &[KeyNibbles],
        start: usize,
        end: usize,
        prefix_len: usize,
        depth: u8,
        nodes: &mut Vec<TrieNode>,
        depths: &mut Vec<u8>,
    ) -> u32 {
        if end - start == 1 {
            let id = nodes.len() as u32;
            nodes.push(TrieNode::Leaf { pos: start as u32, prefix_len: prefix_len as u8 });
            depths.push(depth);
            return id;
        }
        let first = &keys[start].as_slice()[prefix_len..];
        let last = &keys[end - 1].as_slice()[prefix_len..];
        let lcp = first.iter().zip(last.iter()).take_while(|(a, b)| a == b).count();
        if lcp > 0 {
            let child = build(keys, start, end, prefix_len + lcp, depth + 1, nodes, depths);
            let id = nodes.len() as u32;
            nodes.push(TrieNode::Extension {
                pos: start as u32,
                prefix_len: prefix_len as u8,
                lcp: lcp as u8,
                child,
            });
            depths.push(depth);
            return id;
        }
        let mut children = [NONE; 16];
        let mut val_pos = NONE;
        let mut i = start;
        if keys[i].len as usize == prefix_len {
            val_pos = i as u32;
            i += 1;
        }
        while i < end {
            let nib = keys[i].buf[prefix_len] as usize;
            let mut j = i + 1;
            while j < end && keys[j].buf[prefix_len] as usize == nib {
                j += 1;
            }
            children[nib] = build(keys, i, j, prefix_len + 1, depth + 1, nodes, depths);
            i = j;
        }
        let id = nodes.len() as u32;
        nodes.push(TrieNode::Branch { children, val_pos });
        depths.push(depth);
        id
    }

    let root_id = build(&keys, 0, items_len, 0, 0, &mut nodes, &mut depths);
    let max_depth = depths.iter().copied().max().unwrap_or(0) as usize;

    // Group node indices by depth using a two-pass counting layout (1 flat Vec).
    let mut level_counts = [0usize; 20];
    for &d in &depths {
        level_counts[d as usize] += 1;
    }
    let mut level_starts = [0usize; 21];
    for d in 0..=max_depth {
        level_starts[d + 1] = level_starts[d] + level_counts[d];
    }
    let mut level_cursors = level_starts;
    let mut by_depth = alloc::vec![0u32; nodes.len()];
    for (id, &d) in depths.iter().enumerate() {
        let slot = level_cursors[d as usize];
        by_depth[slot] = id as u32;
        level_cursors[d as usize] = slot + 1;
    }

    // Inline child references: either raw <32B RLP or 33B `[0xa0, keccak256(..)]`.
    let mut encoded_refs = alloc::vec![([0u8; 33], 0u8); nodes.len()];
    let mut rlp_slab = Vec::with_capacity(items_len.saturating_mul(64));
    let mut rlp_ranges: Vec<(usize, usize)> = Vec::with_capacity(items_len);
    let mut to_hash_ids: Vec<u32> = Vec::with_capacity(items_len);

    for d in (0..=max_depth).rev() {
        rlp_slab.clear();
        rlp_ranges.clear();
        to_hash_ids.clear();

        for &id in &by_depth[level_starts[d]..level_starts[d + 1]] {
            let start = rlp_slab.len();
            match &nodes[id as usize] {
                TrieNode::Leaf { pos, prefix_len } => {
                    let path = &keys[*pos as usize].as_slice()[*prefix_len as usize..];
                    let val = value_at(*pos as usize);
                    let payload_length = compact_rlp_len(path, true) + val.length();
                    Header { list: true, payload_length }.encode(&mut rlp_slab);
                    encode_compact_rlp(path, true, &mut rlp_slab);
                    val.encode(&mut rlp_slab);
                }
                TrieNode::Extension { pos, prefix_len, lcp, child } => {
                    let p = *prefix_len as usize;
                    let path = &keys[*pos as usize].as_slice()[p..p + *lcp as usize];
                    let (ref_bytes, ref_len) = encoded_refs[*child as usize];
                    let payload_length = compact_rlp_len(path, false) + ref_len as usize;
                    Header { list: true, payload_length }.encode(&mut rlp_slab);
                    encode_compact_rlp(path, false, &mut rlp_slab);
                    rlp_slab.extend_from_slice(&ref_bytes[..ref_len as usize]);
                }
                TrieNode::Branch { children, val_pos } => {
                    let mut payload_length = 0usize;
                    for &cid in children {
                        payload_length +=
                            if cid == NONE { 1 } else { encoded_refs[cid as usize].1 as usize };
                    }
                    let val =
                        if *val_pos == NONE { None } else { Some(value_at(*val_pos as usize)) };
                    payload_length += match val {
                        Some(v) => v.length(),
                        None => 1,
                    };
                    Header { list: true, payload_length }.encode(&mut rlp_slab);
                    for &cid in children {
                        if cid == NONE {
                            rlp_slab.push(0x80);
                        } else {
                            let (ref_bytes, ref_len) = encoded_refs[cid as usize];
                            rlp_slab.extend_from_slice(&ref_bytes[..ref_len as usize]);
                        }
                    }
                    match val {
                        Some(v) => v.encode(&mut rlp_slab),
                        None => rlp_slab.push(0x80),
                    }
                }
            }

            let end = rlp_slab.len();
            let node_len = end - start;
            if node_len >= 32 || d == 0 {
                rlp_ranges.push((start, end));
                to_hash_ids.push(id);
            } else {
                let mut r = [0u8; 33];
                r[..node_len].copy_from_slice(&rlp_slab[start..end]);
                encoded_refs[id as usize] = (r, node_len as u8);
                rlp_slab.truncate(start);
            }
        }

        if !rlp_ranges.is_empty() {
            if d == 0 {
                let mut root = B256::ZERO;
                keccak256_batch_uncached(
                    rlp_ranges.iter().map(|&(s, e)| &rlp_slab[s..e]),
                    |_, hash| root = hash,
                );
                return root;
            }
            let mut idx = 0usize;
            keccak256_batch_uncached(
                rlp_ranges.iter().map(|&(s, e)| &rlp_slab[s..e]),
                |_, hash| {
                    let id = to_hash_ids[idx] as usize;
                    idx += 1;
                    let mut r = [0u8; 33];
                    r[0] = 0xa0;
                    r[1..33].copy_from_slice(hash.as_slice());
                    encoded_refs[id] = (r, 33);
                },
            );
        }
    }

    // Unreachable for non-empty tries since `d == 0` always hashes the root node.
    let (r, len) = encoded_refs[root_id as usize];
    alloy_primitives::keccak256(&r[..len as usize])
}

/// Ethereum specific trie root functions.
#[cfg(feature = "ethereum")]
pub use ethereum::*;
#[cfg(feature = "ethereum")]
mod ethereum {
    use super::*;
    use crate::TrieAccount;
    use alloy_primitives::{Address, U256, keccak256_batch};

    /// Hashes storage keys, sorts them and them calculates the root hash of the storage trie.
    /// See [`storage_root_unsorted`] for more info.
    pub fn storage_root_unhashed(storage: impl IntoIterator<Item = (B256, U256)>) -> B256 {
        let mut raw = Vec::from_iter(storage);
        let mut hashed = Vec::with_capacity(raw.len());
        let mut idx = 0usize;
        keccak256_batch(raw.iter().map(|(slot, _)| slot.as_slice()), |_, hash| {
            hashed.push((hash, raw[idx].1));
            idx += 1;
        });
        raw.clear();
        storage_root_unsorted(hashed)
    }

    /// Sorts and calculates the root hash of account storage trie.
    /// See [`storage_root`] for more info.
    pub fn storage_root_unsorted(storage: impl IntoIterator<Item = (B256, U256)>) -> B256 {
        let mut v = Vec::from_iter(storage);
        v.sort_unstable_by_key(|(key, _)| *key);
        storage_root(v)
    }

    /// Calculates the root hash of account storage trie.
    ///
    /// # Panics
    ///
    /// If the items are not in sorted order.
    pub fn storage_root(storage: impl IntoIterator<Item = (B256, U256)>) -> B256 {
        let mut hb = HashBuilder::default();
        for (hashed_slot, value) in storage {
            hb.add_leaf(
                Nibbles::unpack(hashed_slot),
                alloy_rlp::encode_fixed_size(&value).as_ref(),
            );
        }
        hb.root()
    }

    /// Hashes and sorts account keys, then proceeds to calculating the root hash of the state
    /// represented as MPT.
    /// See [`state_root_unsorted`] for more info.
    pub fn state_root_ref_unhashed<'a, A: Into<TrieAccount> + Clone + 'a>(
        state: impl IntoIterator<Item = (&'a Address, &'a A)>,
    ) -> B256 {
        let raw = Vec::from_iter(state);
        let mut hashed = Vec::with_capacity(raw.len());
        let mut idx = 0usize;
        keccak256_batch(raw.iter().map(|(address, _)| address.as_slice()), |_, hash| {
            hashed.push((hash, raw[idx].1.clone()));
            idx += 1;
        });
        state_root_unsorted(hashed)
    }

    /// Hashes and sorts account keys, then proceeds to calculating the root hash of the state
    /// represented as MPT.
    /// See [`state_root_unsorted`] for more info.
    pub fn state_root_unhashed<A: Into<TrieAccount>>(
        state: impl IntoIterator<Item = (Address, A)>,
    ) -> B256 {
        let raw = Vec::from_iter(state);
        let mut keys = Vec::with_capacity(raw.len());
        keccak256_batch(raw.iter().map(|(address, _)| address.as_slice()), |_, hash| {
            keys.push(hash);
        });
        let hashed = keys.into_iter().zip(raw.into_iter().map(|(_, account)| account));
        state_root_unsorted(hashed)
    }

    /// Sorts the hashed account keys and calculates the root hash of the state represented as MPT.
    /// See [`state_root`] for more info.
    pub fn state_root_unsorted<A: Into<TrieAccount>>(
        state: impl IntoIterator<Item = (B256, A)>,
    ) -> B256 {
        let mut vec = Vec::from_iter(state);
        vec.sort_unstable_by_key(|(key, _)| *key);
        state_root(vec)
    }

    /// Calculates the root hash of the state represented as MPT.
    ///
    /// Corresponds to [geth's `deriveHash`](https://github.com/ethereum/go-ethereum/blob/6c149fd4ad063f7c24d726a73bc0546badd1bc73/core/genesis.go#L119).
    ///
    /// # Panics
    ///
    /// If the items are not in sorted order.
    pub fn state_root<A: Into<TrieAccount>>(state: impl IntoIterator<Item = (B256, A)>) -> B256 {
        let mut hb = HashBuilder::default();
        let mut account_rlp_buf = Vec::new();
        for (hashed_key, account) in state {
            account_rlp_buf.clear();
            account.into().encode(&mut account_rlp_buf);
            hb.add_leaf(Nibbles::unpack(hashed_key), &account_rlp_buf);
        }
        hb.root()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn reference_ordered_trie_root(items: &[Vec<u8>]) -> B256 {
        if items.is_empty() {
            return EMPTY_ROOT_HASH;
        }
        let mut hb = HashBuilder::default();
        let len = items.len();
        for i in 0..len {
            let index = adjust_index_for_rlp(i, len);
            let index_buf = alloy_rlp::encode_fixed_size(&index);
            hb.add_leaf(Nibbles::unpack(&index_buf), &items[index]);
        }
        hb.root()
    }

    #[test]
    fn ordered_trie_root_matches_hash_builder_across_sizes_and_payloads() {
        let sizes = [0, 1, 2, 3, 4, 5, 8, 15, 16, 17, 64, 127, 128, 129, 255, 256, 257, 387, 1000];
        for &n in &sizes {
            // 1. Short (<32B) payloads that exercise embedded RLP leaf nodes
            let short_items: Vec<Vec<u8>> =
                (0..n).map(|i| vec![(i & 0xff) as u8; i % 29]).collect();
            let expected = reference_ordered_trie_root(&short_items);
            assert_eq!(ordered_trie_root_encoded(&short_items), expected, "short encoded n={n}");
            assert_eq!(
                ordered_trie_root_with_encoder(&short_items, |v, buf| buf.extend_from_slice(v)),
                expected,
                "short with_encoder n={n}"
            );

            // 2. Boundary (28..35B) & large (100..500B) mixed payloads
            let mixed_items: Vec<Vec<u8>> = (0..n)
                .map(|i| {
                    let len = match i % 5 {
                        0 => 0,
                        1 => 15,
                        2 => 30 + (i % 4),
                        3 => 140,
                        _ => 420,
                    };
                    (0..len).map(|j| ((i.wrapping_mul(31) + j) & 0xff) as u8).collect()
                })
                .collect();
            let expected = reference_ordered_trie_root(&mixed_items);
            assert_eq!(ordered_trie_root_encoded(&mixed_items), expected, "mixed encoded n={n}");
            assert_eq!(
                ordered_trie_root_with_encoder(&mixed_items, |v, buf| buf.extend_from_slice(v)),
                expected,
                "mixed with_encoder n={n}"
            );
        }
    }
}

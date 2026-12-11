//! Bit masks as Verus specs: the set bits of a `u16`, and how many of them lie below a position.
//!
//! [`popc_below`] is what a branch's dense children array is indexed by: the child for nibble `i`
//! sits at position `popc_below(mask, i)`. The lemmas connect it to `u16::count_ones` and to
//! setting and clearing a bit.

use vstd::{arithmetic::power2::*, bits::nat_count_ones, prelude::*};

verus! {

/// Bit `i` of `m`; false for `i >= 16`.
pub open spec fn bit(m: u16, i: nat) -> bool {
    i < 16 && (m >> (i as u16)) & 1 == 1
}

/// The number of set bits of `m` below position `i`.
pub open spec fn popc_below(m: u16, i: nat) -> nat
    decreases i,
{
    if i == 0 {
        0
    } else {
        popc_below(m, (i - 1) as nat) + if bit(m, (i - 1) as nat) { 1nat } else { 0nat }
    }
}

/// The number of set bits of `m`.
pub open spec fn popc(m: u16) -> nat {
    popc_below(m, 16)
}

/// `popc_below` grows by at most one per position.
pub proof fn lemma_popc_below_mono(m: u16, i: nat, j: nat)
    requires
        i <= j,
    ensures
        popc_below(m, i) <= popc_below(m, j) <= popc_below(m, i) + (j - i),
    decreases j,
{
    if j > i {
        lemma_popc_below_mono(m, i, (j - 1) as nat);
    }
}

/// No bits are set at or above 16.
pub proof fn lemma_popc_below_16(m: u16, j: nat)
    requires
        j >= 16,
    ensures
        popc_below(m, j) == popc(m),
    decreases j,
{
    if j > 16 {
        lemma_popc_below_16(m, (j - 1) as nat);
    }
}

/// A set bit at `i` is counted by `popc_below(m, j)` for every `j > i`.
pub proof fn lemma_popc_below_strict(m: u16, i: nat, j: nat)
    requires
        i < j,
        bit(m, i),
    ensures
        popc_below(m, i) < popc_below(m, j),
{
    lemma_popc_below_mono(m, i + 1, j);
}

/// Halving `x` drops bit 0.
proof fn lemma_popc_below_half(x: u16, k: nat)
    requires
        k < 16,
    ensures
        popc_below(x, k + 1) == (if bit(x, 0) { 1nat } else { 0nat }) + popc_below(x / 2, k),
    decreases k,
{
    if k > 0 {
        lemma_popc_below_half(x, (k - 1) as nat);
        let s = k as u16;
        let t = (k - 1) as u16;
        let h = x / 2;
        assert(((x >> s) & 1 == 1) == ((h >> t) & 1 == 1)) by (bit_vector)
            requires
                1 <= s < 16,
                t == s - 1,
                h == x / 2,
        ;
        assert(bit(x, k) == bit(h, (k - 1) as nat));
        assert(popc_below(x, k + 1) == popc_below(x, k) + if bit(x, k) { 1nat } else { 0nat });
        assert(popc_below(h, k) == popc_below(h, (k - 1) as nat) + if bit(h, (k - 1) as nat) {
            1nat
        } else {
            0nat
        });
    } else {
        reveal_with_fuel(popc_below, 2);
    }
}

/// `u16::count_ones` (specified by `nat_count_ones`) counts the bits [`popc`] counts.
pub proof fn lemma_count_ones(x: u16)
    ensures
        nat_count_ones(x as nat) == popc(x),
{
    lemma2_to64();
    lemma_count_ones_below(x, 16);
}

proof fn lemma_count_ones_below(x: u16, k: nat)
    requires
        k <= 16,
        (x as nat) < pow2(k),
    ensures
        nat_count_ones(x as nat) == popc_below(x, k),
    decreases k,
{
    if k == 0 {
        lemma2_to64();
    } else {
        lemma_pow2_unfold(k);
        let p = pow2((k - 1) as nat);
        let h = x / 2;
        assert((x as nat) / 2 < p) by (nonlinear_arith)
            requires
                (x as nat) < 2 * p,
        ;
        lemma_count_ones_below(h, (k - 1) as nat);
        lemma_popc_below_half(x, (k - 1) as nat);
        assert(((x >> 0u16) & 1 == 1) == (x % 2 == 1)) by (bit_vector);
    }
}

/// The bits of `m` below `n`.
pub open spec fn low_bits(m: u16, n: u8) -> u16 {
    m & (((1u16 << n) - 1u16) as u16)
}

/// Counting the bits of `low_bits(m, n)` counts the bits of `m` below `n`.
pub proof fn lemma_popc_low_bits(m: u16, n: u8)
    requires
        n < 16,
    ensures
        popc(low_bits(m, n)) == popc_below(m, n as nat),
{
    lemma_popc_low_bits_below(m, n, 16);
}

proof fn lemma_popc_low_bits_below(m: u16, n: u8, j: nat)
    requires
        n < 16,
        j <= 16,
    ensures
        popc_below(low_bits(m, n), j) == popc_below(m, if j < n { j } else { n as nat }),
    decreases j,
{
    if j > 0 {
        lemma_popc_low_bits_below(m, n, (j - 1) as nat);
        let s = (j - 1) as u16;
        let l = low_bits(m, n);
        assert(((l >> s) & 1 == 1) == (s < n as u16 && (m >> s) & 1 == 1)) by (bit_vector)
            requires
                s < 16,
                n < 16,
                l == m & (((1u16 << n) - 1u16) as u16),
        ;
    }
}

/// `m & (1 << i)` tests bit `i`.
pub proof fn lemma_bit_test(m: u16, i: u8)
    requires
        i < 16,
    ensures
        (m & (1u16 << i) != 0) == bit(m, i as nat),
{
    assert((m & (1u16 << i) != 0) == ((m >> i) & 1 == 1)) by (bit_vector)
        requires
            i < 16,
    ;
}

/// Setting bit `b` sets exactly that bit.
pub proof fn lemma_bit_set(m: u16, b: u8, i: nat)
    requires
        b < 16,
    ensures
        bit(m | (1u16 << b), i) == (bit(m, i) || i == b as nat),
{
    if i < 16 {
        let s = i as u16;
        let r = m | (1u16 << b);
        assert(((r >> s) & 1 == 1) == ((m >> s) & 1 == 1 || s == b as u16)) by (bit_vector)
            requires
                s < 16,
                b < 16,
                r == m | (1u16 << b),
        ;
    }
}

/// Clearing bit `b` clears exactly that bit.
pub proof fn lemma_bit_unset(m: u16, b: u8, i: nat)
    requires
        b < 16,
    ensures
        bit(m & !(1u16 << b), i) == (bit(m, i) && i != b as nat),
{
    if i < 16 {
        let s = i as u16;
        let r = m & !(1u16 << b);
        assert(((r >> s) & 1 == 1) == ((m >> s) & 1 == 1 && s != b as u16)) by (bit_vector)
            requires
                s < 16,
                b < 16,
                r == m & !(1u16 << b),
        ;
    }
}

/// Setting a clear bit `b` adds one to the count of every position above it.
pub proof fn lemma_popc_below_set(m: u16, b: u8, j: nat)
    requires
        b < 16,
        !bit(m, b as nat),
    ensures
        popc_below(m | (1u16 << b), j) == popc_below(m, j) + if j > b { 1nat } else { 0nat },
    decreases j,
{
    if j > 0 {
        lemma_popc_below_set(m, b, (j - 1) as nat);
        lemma_bit_set(m, b, (j - 1) as nat);
    }
}

/// Clearing a set bit `b` takes one from the count of every position above it.
pub proof fn lemma_popc_below_unset(m: u16, b: u8, j: nat)
    requires
        b < 16,
        bit(m, b as nat),
    ensures
        popc_below(m & !(1u16 << b), j) + (if j > b { 1nat } else { 0nat }) == popc_below(m, j),
    decreases j,
{
    if j > 0 {
        lemma_popc_below_unset(m, b, (j - 1) as nat);
        lemma_bit_unset(m, b, (j - 1) as nat);
    }
}

/// Every count below `popc_below(m, n)` is reached at a set bit below `n`: the `k`-th set bit.
pub proof fn lemma_popc_below_inverse(m: u16, k: nat, n: nat)
    requires
        k < popc_below(m, n),
    ensures
        exists|j: nat| j < n && bit(m, j) && popc_below(m, j) == k,
    decreases n,
{
    let p = (n - 1) as nat;
    if k < popc_below(m, p) {
        lemma_popc_below_inverse(m, k, p);
        let j = choose|j: nat| j < p && bit(m, j) && popc_below(m, j) == k;
        assert(j < n && bit(m, j) && popc_below(m, j) == k);
    } else {
        assert(bit(m, p) && popc_below(m, p) == k);
    }
}

} // verus!

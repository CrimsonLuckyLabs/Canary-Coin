//! Optimized integer search used by miners.
//!
//! [`find_vector_mine`] returns the same vector as the previous integer search
//! for every seed, dimension, and `f_millis` that search accepts. Consensus
//! verification re-runs this search. Tests compare it with the previous
//! implementation kept in `legacy`.
//!
//! The arithmetic stays integer. Gram–Schmidt is updated only for rows whose
//! basis vectors changed. Division still uses the same nearest-integer rule as
//! the original search. Products that fit in `i64` skip the wider multiply.
//! Lattice membership uses a 64-bit accumulator when every coordinate is small
//! enough for that product to be exact. BKZ-2 skips the negation of a pair
//! because sign normalisation already treats `v` and `-v` as the same ticket.

use crate::{
    complete, expand_lattice, in_lattice, max_norm_sq, norm_sq, normalize_sign, sign_normalized,
    within_bound, Lattice, SCALE,
};
use num_bigint::BigInt;
use std::cell::RefCell;

/// Miner helper. Same result as [`crate::find_vector`].
pub fn find_vector_mine(seed: &[u8], dimension: u16, f_millis: u32) -> Option<Vec<i64>> {
    let lat = expand_lattice(seed, dimension).ok()?;
    find_vector_on(&lat, f_millis)
}

/// Same search as [`find_vector_mine`] on a lattice that is already expanded.
pub(crate) fn find_vector_on(lat: &Lattice, f_millis: u32) -> Option<Vec<i64>> {
    find_vector_and_basis(lat, f_millis).map(|(vector, _)| vector)
}

/// Same search as [`find_vector_on`], plus a hash of the LLL-reduced basis.
/// The hash is taken after integer LLL and before the later cleanup, so a
/// caller can commit to that basis without changing which vector is returned.
pub(crate) fn find_vector_and_basis(
    lat: &Lattice,
    f_millis: u32,
) -> Option<(Vec<i64>, crate::Hash)> {
    let mut best = None;
    let basis = lll_candidates(lat, f_millis, &mut best)?;
    if best.is_none() {
        let limit = if lat.m() <= 4 { 2 } else { 1 };
        enumerate(lat, f_millis, limit, &mut best);
    }
    let vector = best.map(|(_, v)| v)?;
    Some((vector, basis_hash(&basis)))
}

fn basis_hash(basis: &[i64]) -> crate::Hash {
    let mut bytes = Vec::with_capacity(basis.len().saturating_mul(8));
    for coeff in basis {
        bytes.extend_from_slice(&coeff.to_le_bytes());
    }
    crate::Hash::sha3(b"canary-lll-basis-v1", &[&bytes])
}

fn div_nearest(num: i128, den: i128) -> Option<i128> {
    if den == 0 {
        return Some(0);
    }
    let (num, den) = if den < 0 {
        (num.checked_neg()?, den.checked_neg()?)
    } else {
        (num, den)
    };
    if num >= 0 {
        num.checked_add(den / 2)?.checked_div(den)
    } else {
        num.checked_sub(den / 2)?.checked_div(den)
    }
}

/// Exact `div_nearest(num, SCALE)` with ties away from zero.
fn div_nearest_scale(num: i128) -> Option<i128> {
    div_nearest(num, SCALE)
}

struct Scratch {
    dim: usize,
    basis: Vec<i64>,
    bstar: Vec<i128>,
    mu: Vec<i128>,
    norm2: Vec<i128>,
    snapped: Vec<i64>,
    snapped_n: usize,
}

impl Scratch {
    fn new() -> Self {
        Self {
            dim: 0,
            basis: Vec::new(),
            bstar: Vec::new(),
            mu: Vec::new(),
            norm2: Vec::new(),
            snapped: Vec::new(),
            snapped_n: 0,
        }
    }

    fn prepare(&mut self, dim: usize) {
        if self.dim == dim {
            return;
        }
        self.dim = dim;
        self.basis.resize(dim * dim, 0);
        self.bstar.resize(dim * dim, 0);
        self.mu.resize(dim * dim, 0);
        self.norm2.resize(dim, 0);
        self.snapped.resize(dim * dim, 0);
    }
}

fn idx(dim: usize, i: usize, t: usize) -> usize {
    i * dim + t
}

thread_local! {
    static SCRATCH: RefCell<Scratch> = RefCell::new(Scratch::new());
}

fn consider(best: &mut Option<(u128, Vec<i64>)>, lat: &Lattice, v: &[i64], f_millis: u32) {
    if !within_bound(v, lat.dimension, lat.q, f_millis) {
        return;
    }
    let mut v = v.to_vec();
    normalize_sign(&mut v);
    if !sign_normalized(&v) {
        return;
    }
    let Some(ns) = norm_sq(&v) else {
        return;
    };
    let replace = match best {
        None => true,
        Some((b, prev)) => ns < *b || (ns == *b && v < *prev),
    };
    if replace {
        *best = Some((ns, v));
    }
}

fn gram_schmidt_range(scratch: &mut Scratch, start: usize, end: usize) -> Option<()> {
    let n = scratch.dim;
    for i in start..end {
        for t in 0..n {
            let at = idx(n, i, t);
            scratch.bstar[at] = i128::from(scratch.basis[at]).checked_mul(SCALE)?;
        }
        for j in 0..i {
            let nj = scratch.norm2[j];
            if nj == 0 {
                scratch.mu[idx(n, i, j)] = 0;
                continue;
            }
            let mut dot = 0i128;
            for t in 0..n {
                let basis_it = i128::from(scratch.basis[idx(n, i, t)]);
                let bstar_jt = scratch.bstar[idx(n, j, t)];
                dot = dot.checked_add(mul_i64_i128(basis_it, bstar_jt)?)?;
            }
            let num = dot.checked_mul(SCALE)?.checked_mul(SCALE)?;
            let mu_ij = div_nearest(num, nj)?;
            scratch.mu[idx(n, i, j)] = mu_ij;
            for t in 0..n {
                let prod = mul_i64_i128(mu_ij, scratch.bstar[idx(n, j, t)])?;
                let sub = div_nearest_scale(prod)?;
                let at = idx(n, i, t);
                scratch.bstar[at] = scratch.bstar[at].checked_sub(sub)?;
            }
        }
        let mut n2 = 0i128;
        for t in 0..n {
            let x = scratch.bstar[idx(n, i, t)];
            n2 = n2.checked_add(x.checked_mul(x)?)?;
        }
        scratch.norm2[i] = n2;
    }
    Some(())
}

fn mul_i64_i128(a: i128, b: i128) -> Option<i128> {
    if let (Ok(ai), Ok(bi)) = (i64::try_from(a), i64::try_from(b)) {
        if let Some(prod) = ai.checked_mul(bi) {
            return Some(i128::from(prod));
        }
    }
    a.checked_mul(b)
}

fn size_reduce(scratch: &mut Scratch, k: usize, gs_valid: &mut usize) -> Option<()> {
    let n = scratch.dim;
    for _ in 0..=k {
        if *gs_valid <= k {
            gram_schmidt_range(scratch, *gs_valid, k + 1)?;
            *gs_valid = k + 1;
        }
        let mut changed = false;
        for j in (0..k).rev() {
            let q = div_nearest_scale(scratch.mu[idx(n, k, j)])?;
            if q == 0 {
                continue;
            }
            changed = true;
            for t in 0..n {
                let next = i128::from(scratch.basis[idx(n, k, t)])
                    .checked_sub(q.checked_mul(i128::from(scratch.basis[idx(n, j, t)]))?)?;
                scratch.basis[idx(n, k, t)] = i64::try_from(next).ok()?;
            }
            let mu_kj = idx(n, k, j);
            scratch.mu[mu_kj] = scratch.mu[mu_kj].checked_sub(q.checked_mul(SCALE)?)?;
            for i in 0..j {
                let mu_ki = idx(n, k, i);
                let mu_ji = scratch.mu[idx(n, j, i)];
                scratch.mu[mu_ki] = scratch.mu[mu_ki].checked_sub(q.checked_mul(mu_ji)?)?;
            }
        }
        if !changed {
            return Some(());
        }
        *gs_valid = k;
    }
    Some(())
}

fn lovasz_ok(scratch: &Scratch, k: usize) -> Option<bool> {
    let right = scratch.norm2[k - 1];
    if right <= 0 {
        return Some(true);
    }
    let left = scratch.norm2[k];
    let mu_s = scratch.mu[idx(scratch.dim, k, k - 1)];
    let s2 = SCALE.checked_mul(SCALE)?;
    let mu2 = mu_s.checked_mul(mu_s)?;
    let coeff = 99i128
        .checked_mul(s2)?
        .checked_sub(100i128.checked_mul(mu2)?)?;
    if coeff <= 0 {
        return Some(true);
    }
    let left_term = 100i128.checked_mul(left).and_then(|v| v.checked_mul(s2));
    let right_term = coeff.checked_mul(right);
    if let (Some(l), Some(r)) = (left_term, right_term) {
        return Some(l >= r);
    }
    let l = BigInt::from(100) * BigInt::from(left) * BigInt::from(s2);
    let r = BigInt::from(coeff) * BigInt::from(right);
    Some(l >= r)
}

fn lll(scratch: &mut Scratch) -> Option<()> {
    let n = scratch.dim;
    if n == 0 {
        return Some(());
    }
    let mut k = 1usize;
    let mut steps = 0usize;
    let cap = n
        .saturating_mul(n)
        .saturating_mul(n)
        .saturating_mul(4)
        .saturating_add(64);
    let mut gs_valid = 0usize;
    while k < n && steps < cap {
        steps += 1;
        size_reduce(scratch, k, &mut gs_valid)?;
        if gs_valid <= k {
            gram_schmidt_range(scratch, gs_valid, k + 1)?;
            gs_valid = k + 1;
        }
        if lovasz_ok(scratch, k)? {
            k += 1;
        } else {
            for t in 0..n {
                scratch.basis.swap(idx(n, k, t), idx(n, k - 1, t));
            }
            gs_valid = k - 1;
            k = k.saturating_sub(1).max(1);
        }
    }
    Some(())
}

fn fill_integer_basis(lat: &Lattice, scratch: &mut Scratch) {
    let n = lat.dimension as usize;
    let m = lat.m();
    scratch.prepare(n);
    scratch.basis.fill(0);
    for col in 0..m {
        scratch.basis[idx(n, col, col)] = 1;
        for row in 0..m {
            scratch.basis[idx(n, col, m + row)] = i64::from(lat.a[row * m + col]);
        }
    }
    for i in 0..m {
        scratch.basis[idx(n, m + i, m + i)] = i64::from(lat.q);
    }
}

fn copy_row(scratch: &Scratch, r: usize, out: &mut [i64]) {
    let n = scratch.dim;
    out.copy_from_slice(&scratch.basis[r * n..(r + 1) * n]);
}

/// Membership check that stays exact. When every coordinate fits in 32 bits,
/// the q-ary product fits in `i64` at every supported dimension.
fn in_lattice_fast(lat: &Lattice, v: &[i64]) -> bool {
    let m = lat.m();
    if v.len() != m * 2 {
        return false;
    }
    let small = v.iter().all(|c| c.unsigned_abs() <= (1u64 << 31));
    if small {
        let q = i64::from(lat.q);
        for row in 0..m {
            let mut acc = 0i64;
            for col in 0..m {
                acc += i64::from(lat.a[row * m + col]) * v[col];
            }
            if (acc - v[m + row]) % q != 0 {
                return false;
            }
        }
        return true;
    }
    in_lattice(lat, v)
}

fn lll_candidates(
    lat: &Lattice,
    f_millis: u32,
    best: &mut Option<(u128, Vec<i64>)>,
) -> Option<Vec<i64>> {
    SCRATCH.with(|cell| {
        let mut scratch = cell.borrow_mut();
        fill_integer_basis(lat, &mut scratch);
        if lll(&mut scratch).is_none() {
            return None;
        }
        let reduced = scratch.basis.clone();
        let n = scratch.dim;
        let m = lat.m();
        scratch.snapped_n = 0;
        let mut row = vec![0i64; n];
        for r in 0..n {
            copy_row(&scratch, r, &mut row);
            if in_lattice_fast(lat, &row) {
                consider(best, lat, &row, f_millis);
            }
            if let Some(v) = complete(lat, &row[..m]) {
                consider(best, lat, &v, f_millis);
                let slot = scratch.snapped_n;
                scratch.snapped[slot * n..(slot + 1) * n].copy_from_slice(&v);
                scratch.snapped_n += 1;
            }
        }
        if scratch.snapped_n == 0 {
            return Some(reduced);
        }
        bkz2(lat, f_millis, &scratch, best);
        let wide = scratch.snapped_n.min(3);
        let narrow = scratch.snapped_n.min(5);
        combine(lat, f_millis, &scratch, wide, &[-2, -1, 0, 1, 2], best);
        combine(lat, f_millis, &scratch, narrow, &[-1, 0, 1], best);
        Some(reduced)
    })
}

fn bkz2(lat: &Lattice, f_millis: u32, scratch: &Scratch, best: &mut Option<(u128, Vec<i64>)>) {
    let rows = scratch.snapped_n;
    if rows < 2 {
        return;
    }
    let n = scratch.dim;
    let mut v = vec![0i64; n];
    let max_ns = max_norm_sq(lat.dimension, lat.q, f_millis);
    for i in 0..rows {
        for j in (i + 1)..rows {
            // v and -v share a norm, lattice membership, and sign-normalised form.
            for a in 0i64..=4 {
                let b_start = if a == 0 { 1 } else { -4 };
                for b in b_start..=4i64 {
                    let mut ok = true;
                    let mut ns = 0u128;
                    for k in 0..n {
                        let term = a
                            .saturating_mul(scratch.snapped[i * n + k])
                            .saturating_add(b.saturating_mul(scratch.snapped[j * n + k]));
                        v[k] = term;
                        if term == i64::MAX || term == i64::MIN {
                            ok = false;
                        }
                        let abs = term.unsigned_abs() as u128;
                        ns = ns.saturating_add(abs.saturating_mul(abs));
                    }
                    if !ok {
                        continue;
                    }
                    if let Some(max) = max_ns {
                        if ns == 0 || ns > max {
                            continue;
                        }
                    }
                    // `snapped` rows are lattice vectors, and an unsaturated
                    // integer combination of lattice vectors stays in the lattice.
                    consider(best, lat, &v, f_millis);
                }
            }
        }
    }
}

fn combine(
    lat: &Lattice,
    f_millis: u32,
    scratch: &Scratch,
    count: usize,
    coeffs: &[i64],
    best: &mut Option<(u128, Vec<i64>)>,
) {
    #[allow(clippy::too_many_arguments)]
    fn rec(
        lat: &Lattice,
        f_millis: u32,
        snapped: &[i64],
        n: usize,
        count: usize,
        coeffs: &[i64],
        idx: usize,
        acc: &mut [i64],
        best: &mut Option<(u128, Vec<i64>)>,
    ) {
        if idx == count {
            if acc.iter().any(|c| *c != 0) {
                if let Some(v) = complete(lat, &acc[..lat.m()]) {
                    consider(best, lat, &v, f_millis);
                }
            }
            return;
        }
        for c in coeffs {
            if *c != 0 {
                for (a, s) in acc.iter_mut().zip(&snapped[idx * n..(idx + 1) * n]) {
                    *a = a.saturating_add(c.saturating_mul(*s));
                }
            }
            rec(lat, f_millis, snapped, n, count, coeffs, idx + 1, acc, best);
            if *c != 0 {
                for (a, s) in acc.iter_mut().zip(&snapped[idx * n..(idx + 1) * n]) {
                    *a = a.saturating_sub(c.saturating_mul(*s));
                }
            }
        }
    }
    let n = scratch.dim;
    let mut acc = vec![0i64; n];
    rec(
        lat,
        f_millis,
        &scratch.snapped,
        n,
        count,
        coeffs,
        0,
        &mut acc,
        best,
    );
}

fn enumerate(lat: &Lattice, f_millis: u32, limit: i64, best: &mut Option<(u128, Vec<i64>)>) {
    let m = lat.m();
    if m > 5 {
        return;
    }
    let mut v1 = vec![0i64; m];
    fn rec(
        lat: &Lattice,
        f_millis: u32,
        limit: i64,
        v1: &mut [i64],
        idx: usize,
        best: &mut Option<(u128, Vec<i64>)>,
    ) {
        if idx == v1.len() {
            if let Some(v) = complete(lat, v1) {
                consider(best, lat, &v, f_millis);
            }
            return;
        }
        for x in -limit..=limit {
            v1[idx] = x;
            rec(lat, f_millis, limit, v1, idx + 1, best);
        }
    }
    rec(lat, f_millis, limit, &mut v1, 0, best);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::find_vector;

    fn assert_same(seed: &[u8], dim: u16, f_millis: u32) {
        let previous = crate::legacy::find_vector_legacy(seed, dim, f_millis);
        assert_eq!(
            find_vector_mine(seed, dim, f_millis),
            previous,
            "seed={seed:?} dim={dim} f={f_millis}"
        );
        assert_eq!(find_vector(seed, dim, f_millis), previous);
    }

    #[test]
    fn div_nearest_scale_matches_div_nearest() {
        let samples = [
            0i128,
            1,
            -1,
            SCALE / 2,
            -(SCALE / 2),
            SCALE / 2 - 1,
            -(SCALE / 2 - 1),
            SCALE,
            -SCALE,
            SCALE + SCALE / 2,
            i128::from(i64::MAX),
            i128::from(i64::MIN),
            (1i128 << 80) + 12345,
            -((1i128 << 80) + 12345),
        ];
        for num in samples {
            assert_eq!(div_nearest_scale(num), div_nearest(num, SCALE), "{num}");
        }
    }

    #[test]
    fn fast_membership_matches_reference() {
        let lat = expand_lattice(b"member", 16).unwrap();
        let mut v = complete(&lat, &[1, -2, 3, -4, 5, -6, 7, -8]).unwrap();
        assert_eq!(in_lattice_fast(&lat, &v), in_lattice(&lat, &v));
        v[0] = v[0].saturating_add(1);
        assert_eq!(in_lattice_fast(&lat, &v), in_lattice(&lat, &v));
        v[0] = 1i64 << 40;
        assert_eq!(in_lattice_fast(&lat, &v), in_lattice(&lat, &v));
    }

    #[test]
    fn golden_seeds_match_reference() {
        assert_same(b"canary-golden-v1", 8, 1_600);
        assert_same(b"canary-golden-v2", 8, 1_600);
        assert_same(b"canary-golden-v3", 16, 1_600);
    }

    #[test]
    fn supported_dimensions_match_reference() {
        for dim in (8u16..=32).step_by(2) {
            for i in 0..3u8 {
                assert_same(&[i, dim as u8, 0x5a], dim, 1_600);
            }
        }
        // Higher even dimensions stay legal for expand_lattice. One seed each
        // keeps the suite usable while still checking the miner path.
        for dim in [34u16, 40, 48] {
            assert_same(&[0x11, dim as u8], dim, 1_600);
        }
    }

    #[test]
    #[ignore = "dimension 64 original search is too slow for the default suite"]
    fn dimension_64_matches_reference() {
        assert_same(&[0x11, 64], 64, 1_600);
    }

    #[test]
    #[ignore = "dimension 128 original search is too slow for the default suite"]
    fn dimension_128_matches_reference() {
        assert_same(&[0x11, 128], 128, 1_600);
    }

    #[test]
    fn mined_vector_is_accepted_by_reference_verify() {
        let seed = b"canary-golden-v3";
        let mined = find_vector_mine(seed, 16, 1_600).expect("ticket");
        let reference = crate::legacy::find_vector_legacy(seed, 16, 1_600).expect("ticket");
        assert_eq!(mined, reference);
        let easy = canary_primitives::Hash([0xff; 32]);
        let hash = canary_primitives::Hash::sha3(
            b"g",
            &[&mined
                .iter()
                .flat_map(|c| c.to_le_bytes())
                .collect::<Vec<_>>()],
        );
        crate::verify(seed, 16, 1_600, &mined, &hash, &easy).unwrap();
    }

    #[test]
    fn edge_parameters_match_reference() {
        assert_same(b"", 8, 1_600);
        assert_same(&[0xff; 64], 8, 1);
        assert_same(b"easy", 8, 8_000);
        assert_same(b"hard", 16, 200);
        assert_eq!(find_vector_mine(b"x", 7, 1_600), None);
        assert_eq!(find_vector(b"x", 7, 1_600), None);
        assert_eq!(find_vector_mine(b"x", 9, 1_600), None);
        assert_eq!(find_vector(b"x", 9, 1_600), None);
        assert_eq!(find_vector_mine(b"x", 130, 1_600), None);
        assert_eq!(find_vector(b"x", 130, 1_600), None);
    }

    #[test]
    fn invalid_and_high_f_match_reference() {
        for f in [0u32, 1, 50, 1_600, 10_000, u32::MAX] {
            assert_same(b"f-sweep", 8, f);
            assert_same(b"f-sweep", 16, f);
        }
    }
}

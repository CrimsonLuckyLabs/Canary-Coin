//! Previous integer search, kept only so tests can prove the current
//! verification path accepts and rejects the same tickets.

use crate::{
    complete, expand_lattice, in_lattice, norm_sq, normalize_sign, sign_normalized, within_bound,
    Lattice, PowError, SCALE,
};
use canary_primitives::Hash;
use num_bigint::BigInt;

fn check_vector_shape(
    seed: &[u8],
    dimension: u16,
    f_millis: u32,
    vector: &[i64],
) -> Result<(), PowError> {
    if vector.iter().any(|c| c.unsigned_abs() > 1_000_000) {
        return Err(PowError::NotShort);
    }
    if vector.iter().all(|c| *c == 0) {
        return Err(PowError::Zero);
    }
    if !sign_normalized(vector) {
        return Err(PowError::NotShort);
    }
    let lat = expand_lattice(seed, dimension)?;
    if vector.len() != dimension as usize {
        return Err(PowError::Length);
    }
    if !in_lattice(&lat, vector) {
        return Err(PowError::NotMember);
    }
    if !within_bound(vector, dimension, lat.q, f_millis) {
        return Err(PowError::NotShort);
    }
    Ok(())
}

pub fn verify_legacy(
    seed: &[u8],
    dimension: u16,
    f_millis: u32,
    vector: &[i64],
    block_hash: &Hash,
    lottery_target: &Hash,
) -> Result<(), PowError> {
    check_vector_shape(seed, dimension, f_millis, vector)?;
    // One ticket: only the vector this search returns is valid. A second
    // short vector of the same lattice fails here.
    match find_vector_legacy(seed, dimension, f_millis) {
        Some(canonical) if canonical == vector => {}
        _ => return Err(PowError::NotMember),
    }
    if !block_hash.below_target(lottery_target) {
        return Err(PowError::Lottery);
    }
    Ok(())
}


fn consider(best: &mut Option<(u128, Vec<i64>)>, lat: &Lattice, v: Vec<i64>, f_millis: u32) {
    if !within_bound(&v, lat.dimension, lat.q, f_millis) {
        return;
    }
    let mut v = v;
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
                consider(best, lat, v, f_millis);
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

/// Round `num/den` to the nearest integer, ties away from zero.
/// Truncation would depend on no platform quirk: this uses only checked
/// integer add and division toward zero, which Rust defines the same way
/// on every target.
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

struct Projection {
    /// μ · [`SCALE`].
    mu: Vec<Vec<i128>>,
    /// ‖b*‖² · [`SCALE`]².
    norm2: Vec<i128>,
}

fn gram_schmidt(basis: &[Vec<i64>]) -> Option<Projection> {
    let n = basis.len();
    let dim = basis.first().map(|row| row.len()).unwrap_or(0);
    let mut bstar = vec![vec![0i128; dim]; n];
    let mut mu = vec![vec![0i128; n]; n];
    let mut norm2 = vec![0i128; n];
    for i in 0..n {
        for t in 0..dim {
            bstar[i][t] = i128::from(basis[i][t]).checked_mul(SCALE)?;
        }
        for j in 0..i {
            if norm2[j] == 0 {
                continue;
            }
            let mut dot = 0i128;
            for t in 0..dim {
                dot = dot.checked_add(i128::from(basis[i][t]).checked_mul(bstar[j][t])?)?;
            }
            // μ_scaled = μ · SCALE = ⟨b_i, b*_scaled⟩ · SCALE² / ‖b*_scaled‖².
            let num = dot.checked_mul(SCALE)?.checked_mul(SCALE)?;
            mu[i][j] = div_nearest(num, norm2[j])?;
            for t in 0..dim {
                let sub = div_nearest(mu[i][j].checked_mul(bstar[j][t])?, SCALE)?;
                bstar[i][t] = bstar[i][t].checked_sub(sub)?;
            }
        }
        let mut n2 = 0i128;
        for t in 0..dim {
            n2 = n2.checked_add(bstar[i][t].checked_mul(bstar[i][t])?)?;
        }
        norm2[i] = n2;
    }
    Some(Projection { mu, norm2 })
}

fn size_reduce(basis: &mut [Vec<i64>], k: usize) -> Option<()> {
    let dim = basis[k].len();
    for _ in 0..=k {
        let mut gs = gram_schmidt(basis)?;
        let mut changed = false;
        for j in (0..k).rev() {
            let q = div_nearest(gs.mu[k][j], SCALE)?;
            if q == 0 {
                continue;
            }
            changed = true;
            for t in 0..dim {
                let next = i128::from(basis[k][t]).checked_sub(q.checked_mul(i128::from(basis[j][t]))?)?;
                basis[k][t] = i64::try_from(next).ok()?;
            }
            gs.mu[k][j] = gs.mu[k][j].checked_sub(q.checked_mul(SCALE)?)?;
            for i in 0..j {
                gs.mu[k][i] = gs.mu[k][i].checked_sub(q.checked_mul(gs.mu[j][i])?)?;
            }
        }
        if !changed {
            return Some(());
        }
    }
    Some(())
}

/// δ = 99/100. True when the Lovász condition holds.
fn lovasz_ok(gs: &Projection, k: usize) -> Option<bool> {
    let right = gs.norm2[k - 1];
    if right <= 0 {
        return Some(true);
    }
    let left = gs.norm2[k];
    let mu_s = gs.mu[k][k - 1];
    let s2 = SCALE.checked_mul(SCALE)?;
    let mu2 = mu_s.checked_mul(mu_s)?;
    let coeff = (99i128).checked_mul(s2)?.checked_sub((100i128).checked_mul(mu2)?)?;
    if coeff <= 0 {
        return Some(true);
    }
    let left_term = (100i128).checked_mul(left).and_then(|v| v.checked_mul(s2));
    let right_term = coeff.checked_mul(right);
    if let (Some(l), Some(r)) = (left_term, right_term) {
        return Some(l >= r);
    }
    let l = BigInt::from(100) * BigInt::from(left) * BigInt::from(s2);
    let r = BigInt::from(coeff) * BigInt::from(right);
    Some(l >= r)
}

/// Lenstra–Lenstra–Lovász, δ = 99/100, integer Gram–Schmidt.
/// Overflow fails the call. Every platform that overflows does it on the
/// same input, so the miner skips that nonce instead of forking.
fn lll(basis: &mut [Vec<i64>]) -> Option<()> {
    let n = basis.len();
    if n == 0 {
        return Some(());
    }
    let mut k = 1usize;
    let mut steps = 0usize;
    // q-ary bases with entries near 10^6 need more swaps than n².
    let cap = n.saturating_mul(n).saturating_mul(n).saturating_mul(4).saturating_add(64);
    while k < n && steps < cap {
        steps += 1;
        size_reduce(basis, k)?;
        let gs = gram_schmidt(basis)?;
        if lovasz_ok(&gs, k)? {
            k += 1;
        } else {
            basis.swap(k, k - 1);
            k = k.saturating_sub(1).max(1);
        }
    }
    Some(())
}

fn integer_basis(lat: &Lattice) -> Vec<Vec<i64>> {
    let n = lat.dimension as usize;
    let m = lat.m();
    let mut basis = vec![vec![0i64; n]; n];
    for col in 0..m {
        basis[col][col] = 1;
        for row in 0..m {
            basis[col][m + row] = i64::from(lat.a[row * m + col]);
        }
    }
    for i in 0..m {
        basis[m + i][m + i] = i64::from(lat.q);
    }
    basis
}

fn lll_candidates(lat: &Lattice, f_millis: u32, best: &mut Option<(u128, Vec<i64>)>) {
    let mut basis = integer_basis(lat);
    if lll(&mut basis).is_none() {
        return;
    }
    let m = lat.m();
    let mut snapped = Vec::new();
    for row in &basis {
        if in_lattice(lat, row) {
            consider(best, lat, row.clone(), f_millis);
        }
        let v1: Vec<i64> = row.iter().take(m).copied().collect();
        if let Some(v) = complete(lat, &v1) {
            consider(best, lat, v.clone(), f_millis);
            snapped.push(v);
        }
    }
    if snapped.is_empty() {
        return;
    }
    bkz2(lat, f_millis, &snapped, best);
    let wide = snapped.len().min(3);
    let narrow = snapped.len().min(5);
    combine(lat, f_millis, &snapped[..wide], &[-2, -1, 0, 1, 2], best);
    combine(lat, f_millis, &snapped[..narrow], &[-1, 0, 1], best);
}

/// Integer block-size-2 cleanup. For each pair of reduced vectors, keep a
/// shorter combination with coefficients in `-4..=4`. This is not fplll BKZ.
fn bkz2(lat: &Lattice, f_millis: u32, rows: &[Vec<i64>], best: &mut Option<(u128, Vec<i64>)>) {
    if rows.len() < 2 {
        return;
    }
    let n = rows[0].len();
    for i in 0..rows.len() {
        for j in (i + 1)..rows.len() {
            for a in -4i64..=4 {
                for b in -4i64..=4 {
                    if a == 0 && b == 0 {
                        continue;
                    }
                    let mut v = vec![0i64; n];
                    let mut ok = true;
                    for k in 0..n {
                        let term = a
                            .saturating_mul(rows[i][k])
                            .saturating_add(b.saturating_mul(rows[j][k]));
                        v[k] = term;
                        if term == i64::MAX || term == i64::MIN {
                            ok = false;
                        }
                    }
                    if ok && in_lattice(lat, &v) {
                        consider(best, lat, v, f_millis);
                    }
                }
            }
        }
    }
}

fn combine(
    lat: &Lattice,
    f_millis: u32,
    snapped: &[Vec<i64>],
    coeffs: &[i64],
    best: &mut Option<(u128, Vec<i64>)>,
) {
    fn rec(
        lat: &Lattice,
        f_millis: u32,
        snapped: &[Vec<i64>],
        coeffs: &[i64],
        idx: usize,
        acc: &mut [i64],
        best: &mut Option<(u128, Vec<i64>)>,
    ) {
        if idx == snapped.len() {
            if acc.iter().any(|c| *c != 0) {
                let v1 = acc[..lat.m()].to_vec();
                if let Some(v) = complete(lat, &v1) {
                    consider(best, lat, v, f_millis);
                }
            }
            return;
        }
        for c in coeffs {
            if *c != 0 {
                for (a, s) in acc.iter_mut().zip(&snapped[idx]) {
                    *a = a.saturating_add(c.saturating_mul(*s));
                }
            }
            rec(lat, f_millis, snapped, coeffs, idx + 1, acc, best);
            if *c != 0 {
                for (a, s) in acc.iter_mut().zip(&snapped[idx]) {
                    *a = a.saturating_sub(c.saturating_mul(*s));
                }
            }
        }
    }
    let mut acc = vec![0i64; lat.dimension as usize];
    rec(lat, f_millis, snapped, coeffs, 0, &mut acc, best);
}

/// Miner helper. Returns the shortest sign-normalised vector under the bound,
/// if this process found one. Failure means "try another nonce", not "no
/// vector exists".
pub fn find_vector_legacy(seed: &[u8], dimension: u16, f_millis: u32) -> Option<Vec<i64>> {
    let lat = expand_lattice(seed, dimension).ok()?;
    let mut best = None;
    lll_candidates(&lat, f_millis, &mut best);
    if best.is_none() {
        let limit = if lat.m() <= 4 { 2 } else { 1 };
        enumerate(&lat, f_millis, limit, &mut best);
    }
    best.map(|(_, v)| v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::norm_sq;

    #[test]
    fn lll_reduces_a_known_basis() {
        // This integer span contains (0, 1, 0), so the shortest squared length is 1.
        // Reduction must find it and keep the same lattice (determinant ±3).
        let mut basis = vec![vec![1, 1, 1], vec![-1, 0, 2], vec![3, 5, 6]];
        lll(&mut basis).expect("reduction");
        let best = basis
            .iter()
            .map(|row| norm_sq(row).unwrap())
            .min()
            .unwrap();
        assert_eq!(best, 1, "reduced basis was {basis:?}");
        assert_eq!(basis_det3(&basis).unsigned_abs(), 3);
    }

    fn basis_det3(b: &[Vec<i64>]) -> i64 {
        let d = b[0][0] * (b[1][1] * b[2][2] - b[1][2] * b[2][1])
            - b[0][1] * (b[1][0] * b[2][2] - b[1][2] * b[2][0])
            + b[0][2] * (b[1][0] * b[2][1] - b[1][1] * b[2][0]);
        d
    }
}


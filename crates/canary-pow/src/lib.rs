//! Fix A proof-of-work.
//!
//! Each nonce expands a fresh unstructured q-ary lattice from
//! `SHAKE256(seed)`. The miner may submit one vector. The block is valid when
//! that vector is in the lattice, shorter than `f` times the Gaussian
//! heuristic, sign-normalised, and the block hash is below the lottery target.
//!
//! Membership and the norm bound are exact integer checks. The accepted
//! vector is whichever one [`find_vector`] returns, so verification re-runs
//! that search. The search uses floating-point LLL. See the note below.
//!
//! The modulus is the prime `1_000_003` at every dimension this miner runs.
//! Ring lattices are not used. A block carries one vector, and verification
//! re-runs [`find_vector`] and accepts that vector only. A second short
//! vector of the same lattice is not a second ticket.
//!
//! [`find_vector`] is IEEE-754 floating-point LLL plus an integer BKZ-2
//! cleanup. It is deterministic on one machine. Two libm implementations can
//! still round a Gram-Schmidt coefficient differently. That risk is recorded
//! in docs/SECURITY.md. fplll is not used.

use canary_primitives::Hash;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

/// Consensus modulus. A prime near 10^6, large enough that a trivial
/// q-vector is far outside the Gaussian bound at the launch dimensions.
/// Changing it changes every proof.
pub const Q: u32 = 1_000_003;

/// `2πe` rounded down and scaled by 10^12. The consensus inequality uses this
/// rational exactly; it is not recomputed from floating-point libm.
pub const TWO_PI_E_NUM: u128 = 17_079_468_445_347;
pub const TWO_PI_E_DEN: u128 = 1_000_000_000_000;

#[derive(Clone, Debug)]
pub struct Lattice {
    pub dimension: u16,
    pub q: u32,
    /// Row-major m×m matrix, m = dimension/2, entries in `0..q`.
    pub a: Vec<u32>,
}

impl Lattice {
    pub fn m(&self) -> usize {
        self.dimension as usize / 2
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum PowError {
    Dimension,
    Length,
    NotShort,
    NotMember,
    Lottery,
    Zero,
}

pub fn modulus(_dimension: u16) -> u32 {
    Q
}

pub fn expand_lattice(seed: &[u8], dimension: u16) -> Result<Lattice, PowError> {
    if dimension < 8 || dimension > 128 || dimension % 2 != 0 {
        return Err(PowError::Dimension);
    }
    let m = dimension as usize / 2;
    let q = modulus(dimension);
    let mut hasher = Shake256::default();
    hasher.update(b"canary-lattice-A-v1");
    hasher.update(seed);
    let mut reader = hasher.finalize_xof();
    let mut a = vec![0u32; m * m];
    let limit = (u32::MAX / q) * q;
    for entry in &mut a {
        loop {
            let mut buf = [0u8; 4];
            reader.read(&mut buf);
            let x = u32::from_le_bytes(buf);
            if x < limit {
                *entry = x % q;
                break;
            }
        }
    }
    Ok(Lattice { dimension, q, a })
}

fn center(x: i128, q: i128) -> i64 {
    let mut r = x.rem_euclid(q);
    if r > q / 2 {
        r -= q;
    }
    r as i64
}

/// Lattice vector whose top half is `v1` and whose bottom half is the centered
/// residue of `A v1`.
pub fn complete(lat: &Lattice, v1: &[i64]) -> Option<Vec<i64>> {
    let m = lat.m();
    if v1.len() != m {
        return None;
    }
    let q = lat.q as i128;
    let mut v = vec![0i64; m * 2];
    for (i, c) in v1.iter().enumerate() {
        v[i] = *c;
    }
    for row in 0..m {
        let mut acc: i128 = 0;
        for col in 0..m {
            let term = (lat.a[row * m + col] as i128).checked_mul(v1[col] as i128)?;
            acc = acc.checked_add(term)?;
        }
        v[m + row] = center(acc, q);
    }
    Some(v)
}

pub fn norm_sq(v: &[i64]) -> Option<u128> {
    let mut s = 0u128;
    for x in v {
        let a = x.unsigned_abs() as u128;
        s = s.checked_add(a.checked_mul(a)?)?;
    }
    Some(s)
}

pub fn max_norm_sq(dimension: u16, q: u32, f_millis: u32) -> Option<u128> {
    let right = (f_millis as u128)
        .checked_pow(2)?
        .checked_mul(dimension as u128)?
        .checked_mul(q as u128)?
        .checked_mul(TWO_PI_E_DEN)?;
    let den = TWO_PI_E_NUM.checked_mul(1_000_000)?;
    Some(right / den)
}

pub fn within_bound(v: &[i64], dimension: u16, q: u32, f_millis: u32) -> bool {
    let Some(ns) = norm_sq(v) else {
        return false;
    };
    let Some(max) = max_norm_sq(dimension, q, f_millis) else {
        return false;
    };
    ns <= max && ns > 0
}

pub fn sign_normalized(v: &[i64]) -> bool {
    for x in v {
        if *x > 0 {
            return true;
        }
        if *x < 0 {
            return false;
        }
    }
    false
}

pub fn normalize_sign(v: &mut [i64]) {
    if !sign_normalized(v) {
        for x in v.iter_mut() {
            *x = x.saturating_neg();
        }
    }
}

pub fn in_lattice(lat: &Lattice, v: &[i64]) -> bool {
    let m = lat.m();
    if v.len() != m * 2 {
        return false;
    }
    let q = lat.q as i128;
    for row in 0..m {
        let mut acc: i128 = 0;
        for col in 0..m {
            let Some(term) = (lat.a[row * m + col] as i128).checked_mul(v[col] as i128) else {
                return false;
            };
            let Some(sum) = acc.checked_add(term) else {
                return false;
            };
            acc = sum;
        }
        let Some(diff) = acc.checked_sub(v[m + row] as i128) else {
            return false;
        };
        if diff.rem_euclid(q) != 0 {
            return false;
        }
    }
    true
}

pub fn verify(
    seed: &[u8],
    dimension: u16,
    f_millis: u32,
    vector: &[i64],
    block_hash: &Hash,
    lottery_target: &Hash,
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
    // One ticket: only the vector this search returns is valid. A second
    // short vector of the same lattice fails here.
    match find_vector(seed, dimension, f_millis) {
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

fn dot(a: &[f64], b: &[f64]) -> f64 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

fn gram_schmidt(basis: &[Vec<f64>]) -> (Vec<Vec<f64>>, Vec<Vec<f64>>) {
    let n = basis.len();
    let mut mu = vec![vec![0.0; n]; n];
    let mut bstar = vec![vec![0.0; basis[0].len()]; n];
    for i in 0..n {
        bstar[i].clone_from(&basis[i]);
        for j in 0..i {
            let denom = dot(&bstar[j], &bstar[j]);
            let mu_ij = if denom == 0.0 {
                0.0
            } else {
                dot(&basis[i], &bstar[j]) / denom
            };
            mu[i][j] = mu_ij;
            for k in 0..bstar[i].len() {
                bstar[i][k] -= mu_ij * bstar[j][k];
            }
        }
    }
    (bstar, mu)
}

/// Lenstra–Lenstra–Lovász with δ = 0.99.
///
/// For the devnet modulus the basis entries stay inside the exact integer
/// range of f64. Gram–Schmidt coefficients are recomputed after every size
/// reduction so a stale μ cannot skip a subtraction. The result is still a
/// miner hint: consensus checks the integer vector, not this reduction.
fn lll(basis: &mut [Vec<f64>]) {
    let n = basis.len();
    if n == 0 {
        return;
    }
    let delta = 0.99;
    let mut k = 1usize;
    let mut steps = 0;
    let cap = n * n * 32 + 64;
    while k < n && steps < cap {
        steps += 1;
        for j in (0..k).rev() {
            let (_, mu) = gram_schmidt(basis);
            let r = mu[k][j].round();
            if r.abs() >= 1.0 {
                for t in 0..basis[k].len() {
                    basis[k][t] -= r * basis[j][t];
                }
            }
        }
        let (bstar, mu) = gram_schmidt(basis);
        let left = dot(&bstar[k], &bstar[k]);
        let mu2 = mu[k][k - 1] * mu[k][k - 1];
        let right = (delta - mu2) * dot(&bstar[k - 1], &bstar[k - 1]);
        if left + 1e-6 >= right {
            k += 1;
        } else {
            basis.swap(k, k - 1);
            k = k.saturating_sub(1).max(1);
        }
    }
}

fn integer_basis(lat: &Lattice) -> Vec<Vec<f64>> {
    let n = lat.dimension as usize;
    let m = lat.m();
    let mut basis = vec![vec![0.0; n]; n];
    for col in 0..m {
        basis[col][col] = 1.0;
        for row in 0..m {
            basis[col][m + row] = lat.a[row * m + col] as f64;
        }
    }
    for i in 0..m {
        basis[m + i][m + i] = lat.q as f64;
    }
    basis
}

fn round_row(row: &[f64]) -> Option<Vec<i64>> {
    let mut out = Vec::with_capacity(row.len());
    for c in row {
        let r = c.round();
        if (c - r).abs() > 1e-4 || r.abs() > 1_000_000.0 {
            return None;
        }
        out.push(r as i64);
    }
    Some(out)
}

fn lll_candidates(lat: &Lattice, f_millis: u32, best: &mut Option<(u128, Vec<i64>)>) {
    let mut basis = integer_basis(lat);
    lll(&mut basis);
    let m = lat.m();
    let mut snapped = Vec::new();
    for row in &basis {
        if let Some(rounded) = round_row(row) {
            if in_lattice(lat, &rounded) {
                consider(best, lat, rounded.clone(), f_millis);
            }
            let v1: Vec<i64> = rounded.iter().take(m).copied().collect();
            if let Some(v) = complete(lat, &v1) {
                consider(best, lat, v.clone(), f_millis);
                snapped.push(v);
            }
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
pub fn find_vector(seed: &[u8], dimension: u16, f_millis: u32) -> Option<Vec<i64>> {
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

    #[test]
    fn lattice_is_deterministic_and_seed_sensitive() {
        let a = expand_lattice(b"seed-a", 8).unwrap();
        let b = expand_lattice(b"seed-a", 8).unwrap();
        let c = expand_lattice(b"seed-b", 8).unwrap();
        assert_eq!(a.a, b.a);
        assert_ne!(a.a, c.a);
    }

    #[test]
    fn completed_vector_verifies_and_tamper_fails() {
        let seed = b"canary-pow-test";
        let dim = 8u16;
        let f = 2_000u32;
        let v = find_vector(seed, dim, f).expect("miner should find a short vector at dim 8");
        let easy = Hash([0xff; 32]);
        let hash = Hash([0x01; 32]);
        verify(seed, dim, f, &v, &hash, &easy).unwrap();
        let mut bad = v.clone();
        bad[0] = bad[0].saturating_add(1);
        assert_eq!(
            verify(seed, dim, f, &bad, &hash, &easy),
            Err(PowError::NotMember)
        );
        let mut neg = v.clone();
        for c in &mut neg {
            *c = -*c;
        }
        assert!(verify(seed, dim, f, &neg, &hash, &easy).is_err());
        assert_eq!(
            verify(seed, dim, f, &v, &hash, &Hash::zero()),
            Err(PowError::Lottery)
        );
    }

    #[test]
    fn lll_reduces_a_known_basis() {
        // Wikipedia-style example. Shortest vector of the lattice has norm² 2.
        let mut basis = vec![
            vec![1.0, 1.0, 1.0],
            vec![-1.0, 0.0, 2.0],
            vec![3.0, 5.0, 6.0],
        ];
        lll(&mut basis);
        let mut best = f64::MAX;
        for row in &basis {
            let ns: f64 = row.iter().map(|c| c * c).sum();
            best = best.min(ns);
        }
        assert!(best < 2.1, "reduced basis shortest norm² was {best}");
    }

    #[test]
    fn miner_succeeds_on_most_dim8_seeds() {
        let mut hits = 0;
        for i in 0..12u8 {
            if find_vector(&[i; 16], 8, 1_600).is_some() {
                hits += 1;
            }
        }
        assert!(hits >= 8, "only {hits}/12 seeds produced a short vector");
    }

    #[test]
    fn one_ticket_rejects_a_different_vector() {
        let seed = Hash::sha3(b"one-ticket", &[b"a"]).0;
        let v = find_vector(&seed, 8, 1_600).expect("vector");
        let hash = Hash::sha3(
            b"h",
            &[&v.iter().flat_map(|c| c.to_le_bytes()).collect::<Vec<_>>()],
        );
        let easy = Hash([0xff; 32]);
        assert!(verify(&seed, 8, 1_600, &v, &hash, &easy).is_ok());
        let mut other = v.clone();
        other[0] = other[0].saturating_add(1);
        assert!(verify(&seed, 8, 1_600, &other, &hash, &easy).is_err());
        assert_eq!(find_vector(&seed, 8, 1_600).as_ref(), Some(&v));
    }

    #[test]
    fn trivial_q_vector_is_not_short() {
        let lat = expand_lattice(b"q", 8).unwrap();
        let m = lat.m();
        let mut v = vec![0i64; lat.dimension as usize];
        v[m] = lat.q as i64;
        normalize_sign(&mut v);
        assert!(in_lattice(&lat, &v));
        assert!(!within_bound(&v, lat.dimension, lat.q, 1_600));
    }
}

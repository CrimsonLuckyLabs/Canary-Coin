//! Fix A proof-of-work.
//!
//! Each nonce expands a fresh unstructured q-ary lattice from
//! `SHAKE256(seed)`. The miner may submit one vector. The block is valid when
//! that vector is in the lattice, shorter than `f` times the Gaussian
//! heuristic, sign-normalised, and the block hash is below the lottery target.
//!
//! Membership and the norm bound are exact integer checks. The accepted
//! vector is whichever one [`find_vector`] returns, so verification re-runs
//! that search. The search is integer-only: fixed-point Gram–Schmidt with
//! round-half-away-from-zero division, then integer BKZ-2. The same bytes
//! go in on every platform and the same vector comes out. fplll is not used.
//!
//! The modulus is the prime `1_000_003` at every dimension this miner runs.
//! Ring lattices are not used. A block carries one vector, and verification
//! re-runs [`find_vector`] and accepts that vector only. A second short
//! vector of the same lattice is not a second ticket.
//!
//! Miners call [`find_vector_mine`], which returns the same vector with less
//! work per nonce. Untrusted blocks still re-run [`find_vector`].

use canary_primitives::Hash;
use num_bigint::BigInt;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

mod fast;

pub use fast::find_vector_mine;

/// Fixed-point scale for Gram–Schmidt. Every division uses [`div_nearest`].
pub(crate) const SCALE: i128 = 1 << 20;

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

pub fn verify(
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
    match find_vector(seed, dimension, f_millis) {
        Some(canonical) if canonical == vector => {}
        _ => return Err(PowError::NotMember),
    }
    if !block_hash.below_target(lottery_target) {
        return Err(PowError::Lottery);
    }
    Ok(())
}

/// Cheap proof checks for a block that was already accepted and stored.
/// Lattice membership, the norm bound, and the lottery still run. The
/// integer LLL search is skipped: that search is what made replaying
/// `chain.redb` take minutes. Untrusted blocks still go through [`verify`].
pub fn verify_stored(
    seed: &[u8],
    dimension: u16,
    f_millis: u32,
    vector: &[i64],
    block_hash: &Hash,
    lottery_target: &Hash,
) -> Result<(), PowError> {
    check_vector_shape(seed, dimension, f_millis, vector)?;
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
        verify_stored(seed, dim, f, &v, &hash, &easy).unwrap();
        let mut bad = v.clone();
        bad[0] = bad[0].saturating_add(1);
        assert_eq!(
            verify(seed, dim, f, &bad, &hash, &easy),
            Err(PowError::NotMember)
        );
        assert_eq!(
            verify_stored(seed, dim, f, &bad, &hash, &easy),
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

    #[test]
    fn golden_vectors_are_pinned() {
        let cases: &[(&[u8], u16, &[i64], &str)] = &[
            (
                b"canary-golden-v1",
                8,
                &[27, -571, 338, -348, -73, -118, 449, -195],
                "f3001f1d1bb3ea49fed264b5a63135295bcbae7053aaa51238168469bedd8df5",
            ),
            (
                b"canary-golden-v2",
                8,
                &[138, -620, 71, 96, -361, -7, 517, 155],
                "b40858873eed677e58212f903fe831a7b7c3defcb70cba9d606986f2343eff69",
            ),
            (
                b"canary-golden-v3",
                16,
                &[
                    176, -98, -285, -168, -79, 518, -40, 201, -128, -94, -140, 77, 668, 158, 25,
                    349,
                ],
                "96c79d46cc068453155289454d09d150cf23ca7a73769531373f98b48ae3d1d8",
            ),
        ];
        for (seed, dim, expect, hash) in cases {
            let v = find_vector(seed, *dim, 1_600).expect("golden vector");
            assert_eq!(&v, expect);
            let bytes: Vec<u8> = v.iter().flat_map(|c| c.to_le_bytes()).collect();
            assert_eq!(
                Hash::sha3(b"canary-golden-vec", &[&bytes]).to_string(),
                *hash
            );
            let easy = Hash([0xff; 32]);
            assert!(verify(seed, *dim, 1_600, &v, &Hash::sha3(b"g", &[&bytes]), &easy).is_ok());
        }
    }

    #[test]
    fn source_has_no_floating_point_tokens() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        assert_no_float_tokens(&root);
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

#[cfg(test)]
fn assert_no_float_tokens(root: &std::path::Path) {
    let mut files = Vec::new();
    collect_sources(root, &mut files);
    for path in files {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let stripped = strip_rust_comments(&text);
        for bits in [32, 64] {
            let token = format!("f{bits}");
            assert!(
                !stripped.contains(&token),
                "{} contains {token}",
                path.display()
            );
        }
    }
}

#[cfg(test)]
fn collect_sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_sources(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[cfg(test)]
fn strip_rust_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = i.saturating_add(2);
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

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
//! Miners call [`find_vector_mine`]. Verification re-runs the same integer
//! search. Tests compare that search with the previous implementation.

pub use canary_primitives::Hash;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

mod fast;
#[cfg(test)]
mod legacy;

pub use fast::find_vector_mine;

/// Fixed-point scale for Gram–Schmidt. Every division rounds half away from zero.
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
    lat: &Lattice,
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
    if vector.len() != dimension as usize {
        return Err(PowError::Length);
    }
    if !in_lattice(lat, vector) {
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
    let lat = expand_lattice(seed, dimension)?;
    check_vector_shape(&lat, dimension, f_millis, vector)?;
    // One ticket: only the vector this search returns is valid. A second
    // short vector of the same lattice fails here.
    match fast::find_vector_on(&lat, f_millis) {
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
    let lat = expand_lattice(seed, dimension)?;
    check_vector_shape(&lat, dimension, f_millis, vector)?;
    if !block_hash.below_target(lottery_target) {
        return Err(PowError::Lottery);
    }
    Ok(())
}

/// Returns the shortest sign-normalised vector under the bound, if this
/// process found one. Failure means "try another nonce", not "no vector
/// exists". Verification re-runs this search and accepts only that vector.
pub fn find_vector(seed: &[u8], dimension: u16, f_millis: u32) -> Option<Vec<i64>> {
    find_vector_mine(seed, dimension, f_millis)
}

/// Vector from [`find_vector`], plus the hash of the integer LLL basis that
/// search produced. `None` when the search finds no vector.
pub fn find_vector_commitment(
    seed: &[u8],
    dimension: u16,
    f_millis: u32,
) -> Option<(Vec<i64>, Hash)> {
    let lat = expand_lattice(seed, dimension).ok()?;
    fast::find_vector_and_basis(&lat, f_millis)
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
    fn verification_matches_the_previous_search() {
        let easy = Hash([0xff; 32]);
        let hard = Hash::zero();
        let mut compared = 0u32;
        let mut agreed_ok = 0u32;
        let seeds: Vec<Vec<u8>> = (0..24u8)
            .map(|i| vec![i, 0x5a, 0xc3, i.wrapping_mul(17)])
            .chain([
                b"canary-golden-v1".to_vec(),
                b"canary-golden-v2".to_vec(),
                b"canary-golden-v3".to_vec(),
                b"canary-pow-test".to_vec(),
                Vec::new(),
                vec![0xff; 32],
            ])
            .collect();
        for seed in &seeds {
            for &(dim, f) in &[(8u16, 1_600u32), (8, 2_000), (16, 1_600), (16, 200), (8, 8_000)] {
                let old = crate::legacy::find_vector_legacy(seed, dim, f);
                let new = find_vector(seed, dim, f);
                assert_eq!(old, new, "seed={seed:?} dim={dim} f={f}");
                compared += 1;
                let hash = Hash::sha3(b"eq", &[seed, &[dim as u8]]);
                match &new {
                    Some(v) => {
                        let old_ok = crate::legacy::verify_legacy(seed, dim, f, v, &hash, &easy);
                        let new_ok = verify(seed, dim, f, v, &hash, &easy);
                        assert_eq!(old_ok, new_ok, "valid ticket seed={seed:?} dim={dim}");
                        assert!(new_ok.is_ok());
                        agreed_ok += 1;
                        let mut bad = v.clone();
                        bad[0] = bad[0].saturating_add(1);
                        assert_eq!(
                            crate::legacy::verify_legacy(seed, dim, f, &bad, &hash, &easy),
                            verify(seed, dim, f, &bad, &hash, &easy)
                        );
                        assert_eq!(
                            crate::legacy::verify_legacy(seed, dim, f, v, &hash, &hard),
                            verify(seed, dim, f, v, &hash, &hard)
                        );
                        let mut neg = v.clone();
                        for c in &mut neg {
                            *c = -*c;
                        }
                        assert_eq!(
                            crate::legacy::verify_legacy(seed, dim, f, &neg, &hash, &easy),
                            verify(seed, dim, f, &neg, &hash, &easy)
                        );
                    }
                    None => {
                        let dummy = vec![1i64; dim as usize];
                        assert_eq!(
                            crate::legacy::verify_legacy(seed, dim, f, &dummy, &hash, &easy),
                            verify(seed, dim, f, &dummy, &hash, &easy)
                        );
                    }
                }
                let short = vec![1i64; dim as usize - 1];
                assert_eq!(
                    crate::legacy::verify_legacy(seed, dim, f, &short, &hash, &easy),
                    verify(seed, dim, f, &short, &hash, &easy)
                );
                let zeros = vec![0i64; dim as usize];
                assert_eq!(
                    crate::legacy::verify_legacy(seed, dim, f, &zeros, &hash, &easy),
                    verify(seed, dim, f, &zeros, &hash, &easy)
                );
            }
        }
        assert!(compared >= 100, "only {compared} cases");
        assert!(agreed_ok >= 20, "only {agreed_ok} accepted tickets");
    }

    #[test]
    #[ignore = "timing comparison against the previous search"]
    fn verification_speed_against_the_previous_search() {
        let easy = Hash([0xff; 32]);
        let mut seeds = Vec::new();
        for i in 0..8u8 {
            seeds.push(vec![i, 0x5a, 0xc3, 0x11]);
        }
        let mut tickets = Vec::new();
        for seed in &seeds {
            if let Some(v) = find_vector(seed, 16, 1_600) {
                tickets.push((seed.clone(), v));
            }
        }
        assert!(!tickets.is_empty());
        let started = std::time::Instant::now();
        for (seed, v) in &tickets {
            let hash = Hash::sha3(b"speed", &[seed]);
            crate::legacy::verify_legacy(seed, 16, 1_600, v, &hash, &easy).unwrap();
        }
        let previous = started.elapsed();
        let started = std::time::Instant::now();
        for (seed, v) in &tickets {
            let hash = Hash::sha3(b"speed", &[seed]);
            verify(seed, 16, 1_600, v, &hash, &easy).unwrap();
        }
        let current = started.elapsed();
        let previous_ms = previous.as_millis().max(1);
        let current_ms = current.as_millis().max(1);
        eprintln!(
            "verify dim 16 tickets {}: previous {} ms current {} ms ratio {}x",
            tickets.len(),
            previous_ms,
            current_ms,
            previous_ms / current_ms
        );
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
    fn reduction_commitment_matches_the_found_vector() {
        let seed = b"canary-pow-test";
        let vector = find_vector(seed, 8, 2_000).expect("vector");
        let (again, commitment) = find_vector_commitment(seed, 8, 2_000).expect("commitment");
        assert_eq!(again, vector);
        let (_, second) = find_vector_commitment(seed, 8, 2_000).expect("commitment");
        assert_eq!(commitment, second);
        let other = find_vector_commitment(b"canary-pow-other", 8, 2_000);
        if let Some((_, other_commitment)) = other {
            assert_ne!(commitment, other_commitment);
        }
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

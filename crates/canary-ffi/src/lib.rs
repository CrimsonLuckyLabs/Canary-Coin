//! C ABI for mining pool servers.
//!
//! A pool hands miners the header of a `getblocktemplate` block. A miner
//! returns a nonce. The pool re-runs that one nonce here: the proof is the
//! vector the miner search returns for the nonce's lattice seed, so a share is
//! checked by repeating the work, never by trusting a submitted vector. That
//! search returns the same vector as `find_vector`.
//!
//! Repeating the work costs the pool as much as the miner's attempt. A miner
//! may also send the vector it found; [`canary_precheck`] then refuses junk
//! for the price of one matrix-vector product, and only shares that pass it
//! are repeated with [`canary_ticket`].
//!
//! All functions are pure. Return codes: `1` ticket (a short vector exists
//! for this nonce), `0` no ticket, `-1` bad input, `-2` output buffer too
//! small. Hashes are 32 bytes, compared as big-endian numbers: a block needs
//! `hash < lottery_target`.

use canary_consensus::{Block, Header, SealAttempt};
use canary_primitives::Hash;

/// Writes the encoded header of `block` (template bytes) to `out`, with the
/// nonce zeroed and the vector empty. `out_len` receives the length.
///
/// # Safety
/// `block` must point to `block_len` readable bytes, `out` to `out_cap`
/// writable bytes, and `out_len` to a writable `usize`.
#[no_mangle]
pub unsafe extern "C" fn canary_block_header(
    block: *const u8,
    block_len: usize,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    let Some(bytes) = input(block, block_len) else {
        return -1;
    };
    let Ok(mut parsed) = Block::decode(bytes) else {
        return -1;
    };
    parsed.header.nonce = 0;
    parsed.header.vector.clear();
    let encoded = Block {
        header: parsed.header,
        txs: Vec::new(),
    }
    .encode_header();
    write(&encoded, out, out_cap, out_len)
}

/// One attempt: `header` (from [`canary_block_header`]) with `nonce`. On a
/// ticket, writes the block hash to `out_hash` (32 bytes) and returns 1.
///
/// # Safety
/// `header` must point to `header_len` readable bytes and `out_hash` to 32
/// writable bytes.
#[no_mangle]
pub unsafe extern "C" fn canary_ticket(
    header: *const u8,
    header_len: usize,
    nonce: u64,
    out_hash: *mut u8,
) -> i32 {
    let Some(bytes) = input(header, header_len) else {
        return -1;
    };
    if out_hash.is_null() {
        return -1;
    }
    let Ok(mut header) = Block::decode_header(bytes) else {
        return -1;
    };
    match attempt(&mut header, nonce, false) {
        Some(hash) => {
            std::ptr::copy_nonoverlapping(hash.as_ptr(), out_hash, 32);
            1
        }
        None => 0,
    }
}

/// Seals `block` (template bytes) with `nonce`: sets the nonce and the vector
/// `find_vector` returns, and writes the full block for `submitblock`.
/// Returns 1 when the nonce has a ticket, whether or not it meets the block
/// target; the caller compares the hash.
///
/// # Safety
/// `block` must point to `block_len` readable bytes, `out` to `out_cap`
/// writable bytes, and `out_len` to a writable `usize`.
#[no_mangle]
pub unsafe extern "C" fn canary_seal(
    block: *const u8,
    block_len: usize,
    nonce: u64,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    let Some(bytes) = input(block, block_len) else {
        return -1;
    };
    let Ok(mut parsed) = Block::decode(bytes) else {
        return -1;
    };
    if attempt(&mut parsed.header, nonce, false).is_none() {
        return 0;
    }
    write(&parsed.encode(), out, out_cap, out_len)
}

/// Cheap share check for a nonce sent with its vector: `vector` must be in
/// this nonce's lattice, short enough, sign-normalised, and give a block hash
/// below `target` (32 bytes, big-endian). On a pass, writes that hash to
/// `out_hash` and returns 1; returns 0 when the share fails.
///
/// This does not re-run the search, so it does not show that `vector` is the
/// one `find_vector` returns, which is the only vector a block may carry. A
/// share that passes still goes through [`canary_ticket`], and the two hashes
/// must match. What this saves is the search for shares that fail.
///
/// # Safety
/// `header` must point to `header_len` readable bytes, `vector` to
/// `vector_len` readable `i64`s, `target` to 32 readable bytes and
/// `out_hash` to 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn canary_precheck(
    header: *const u8,
    header_len: usize,
    nonce: u64,
    vector: *const i64,
    vector_len: usize,
    target: *const u8,
    out_hash: *mut u8,
) -> i32 {
    let Some(bytes) = input(header, header_len) else {
        return -1;
    };
    if vector.is_null() || vector_len == 0 || target.is_null() || out_hash.is_null() {
        return -1;
    }
    let Ok(mut header) = Block::decode_header(bytes) else {
        return -1;
    };
    if vector_len != usize::from(header.dimension) {
        return 0;
    }
    let vector = std::slice::from_raw_parts(vector, vector_len);
    let mut share_target = [0u8; 32];
    std::ptr::copy_nonoverlapping(target, share_target.as_mut_ptr(), 32);
    match precheck(&mut header, nonce, vector, &Hash(share_target)) {
        Some(hash) => {
            std::ptr::copy_nonoverlapping(hash.as_ptr(), out_hash, 32);
            1
        }
        None => 0,
    }
}

fn precheck(header: &mut Header, nonce: u64, vector: &[i64], target: &Hash) -> Option<[u8; 32]> {
    header.nonce = nonce;
    header.vector.clear();
    let seed = header.lattice_seed_for(!header.aux.is_zero());
    header.vector = vector.to_vec();
    let hash = header.hash();
    canary_pow::verify_stored(
        &seed.0,
        header.dimension,
        header.f_millis,
        vector,
        &hash,
        target,
    )
    .ok()?;
    Some(hash.0)
}

fn attempt(header: &mut Header, nonce: u64, bind_reduction: bool) -> Option<[u8; 32]> {
    match header.attempt_for(nonce, bind_reduction) {
        SealAttempt::Miss => None,
        SealAttempt::Ticket | SealAttempt::Solved => Some(header.hash().0),
    }
}

/// Same as [`canary_ticket`], with `bind_reduction` set when the template's
/// parent median time past has reached the upgrade switch.
///
/// # Safety
/// Same requirements as [`canary_ticket`].
#[no_mangle]
pub unsafe extern "C" fn canary_ticket_for(
    header: *const u8,
    header_len: usize,
    nonce: u64,
    bind_reduction: i32,
    out_hash: *mut u8,
) -> i32 {
    let Some(bytes) = input(header, header_len) else {
        return -1;
    };
    if out_hash.is_null() {
        return -1;
    }
    let Ok(mut header) = Block::decode_header(bytes) else {
        return -1;
    };
    match attempt(&mut header, nonce, bind_reduction != 0) {
        Some(hash) => {
            std::ptr::copy_nonoverlapping(hash.as_ptr(), out_hash, 32);
            1
        }
        None => 0,
    }
}

/// Same as [`canary_seal`], with `bind_reduction` set when the upgrade switch
/// applies to this template.
///
/// # Safety
/// Same requirements as [`canary_seal`].
#[no_mangle]
pub unsafe extern "C" fn canary_seal_for(
    block: *const u8,
    block_len: usize,
    nonce: u64,
    bind_reduction: i32,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    let Some(bytes) = input(block, block_len) else {
        return -1;
    };
    let Ok(mut parsed) = Block::decode(bytes) else {
        return -1;
    };
    if attempt(&mut parsed.header, nonce, bind_reduction != 0).is_none() {
        return 0;
    }
    write(&parsed.encode(), out, out_cap, out_len)
}

unsafe fn input<'a>(ptr: *const u8, len: usize) -> Option<&'a [u8]> {
    if ptr.is_null() || len == 0 || len > 8 * 1024 * 1024 {
        return None;
    }
    Some(std::slice::from_raw_parts(ptr, len))
}

unsafe fn write(bytes: &[u8], out: *mut u8, cap: usize, out_len: *mut usize) -> i32 {
    if out.is_null() || out_len.is_null() {
        return -1;
    }
    *out_len = bytes.len();
    if bytes.len() > cap {
        return -2;
    }
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    use canary_consensus::{Chain, NetworkParams, Script};
    use canary_primitives::SchemeId;

    fn template() -> Block {
        let chain = Chain::open(NetworkParams::devnet());
        let payout = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: Hash::sha3(b"canary-ffi-test", &[b"pool"]),
            backup_hash: Hash::zero(),
        };
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        chain.template(payout, 1, time, Vec::new()).unwrap()
    }

    #[test]
    fn a_pool_checks_a_nonce_and_seals_the_same_block_the_node_accepts() {
        let block = template();
        let raw = block.encode();
        let mut header = vec![0u8; 4096];
        let mut header_len = 0usize;
        let code = unsafe {
            canary_block_header(
                raw.as_ptr(),
                raw.len(),
                header.as_mut_ptr(),
                header.len(),
                &mut header_len,
            )
        };
        assert_eq!(code, 1);
        header.truncate(header_len);
        assert_eq!(header, block.encode_header());

        // Find a nonce that solves the devnet lottery, the way a miner would.
        let mut nonce = 0u64;
        let mut hash = [0u8; 32];
        loop {
            let code =
                unsafe { canary_ticket(header.as_ptr(), header.len(), nonce, hash.as_mut_ptr()) };
            assert!(code == 0 || code == 1);
            if code == 1 && hash < block.header.lottery_target.0 {
                break;
            }
            nonce += 1;
            assert!(nonce < 1_000_000, "devnet lottery not solved");
        }

        let mut sealed = vec![0u8; raw.len() + 4096];
        let mut sealed_len = 0usize;
        let code = unsafe {
            canary_seal(
                raw.as_ptr(),
                raw.len(),
                nonce,
                sealed.as_mut_ptr(),
                sealed.len(),
                &mut sealed_len,
            )
        };
        assert_eq!(code, 1);
        sealed.truncate(sealed_len);
        let sealed = Block::decode(&sealed).unwrap();
        assert_eq!(sealed.header.nonce, nonce);
        assert_eq!(sealed.hash().0, hash);

        let mut chain = Chain::open(NetworkParams::devnet());
        let now = sealed.header.time;
        chain.consider(sealed, now).unwrap();
        assert_eq!(chain.height(), 1);
    }

    fn header_bytes(block: &Block) -> Vec<u8> {
        let raw = block.encode();
        let mut header = vec![0u8; 4096];
        let mut len = 0usize;
        let code = unsafe {
            canary_block_header(
                raw.as_ptr(),
                raw.len(),
                header.as_mut_ptr(),
                header.len(),
                &mut len,
            )
        };
        assert_eq!(code, 1);
        header.truncate(len);
        header
    }

    fn precheck_code(
        header: &[u8],
        nonce: u64,
        vector: &[i64],
        target: &[u8; 32],
    ) -> (i32, [u8; 32]) {
        let mut hash = [0u8; 32];
        let code = unsafe {
            canary_precheck(
                header.as_ptr(),
                header.len(),
                nonce,
                vector.as_ptr(),
                vector.len(),
                target.as_ptr(),
                hash.as_mut_ptr(),
            )
        };
        (code, hash)
    }

    #[test]
    fn precheck_passes_the_miners_vector_and_refuses_junk_without_a_search() {
        let block = template();
        let header = header_bytes(&block);
        let easy = [0xffu8; 32];

        // a nonce with a ticket, and the vector the miner found for it
        let mut miner = block.header.clone();
        let nonce = (0u64..1_000)
            .find(|n| miner.attempt(*n) != SealAttempt::Miss)
            .expect("a ticket");
        let vector = miner.vector.clone();

        let (code, hash) = precheck_code(&header, nonce, &vector, &easy);
        assert_eq!(code, 1);
        assert_eq!(hash, miner.hash().0);

        // the full check agrees on the hash
        let mut full = [0u8; 32];
        let code =
            unsafe { canary_ticket(header.as_ptr(), header.len(), nonce, full.as_mut_ptr()) };
        assert_eq!(code, 1);
        assert_eq!(full, hash);

        // a hash not below the share target fails
        let (code, _) = precheck_code(&header, nonce, &vector, &hash);
        assert_eq!(code, 0, "hash equal to the target is not below it");

        // the vector of one nonce is not a vector of another nonce's lattice
        let (code, _) = precheck_code(&header, nonce + 1, &vector, &easy);
        assert_eq!(code, 0);

        // junk: wrong length, all zeros, not in the lattice
        let (code, _) = precheck_code(&header, nonce, &vector[1..], &easy);
        assert_eq!(code, 0);
        let (code, _) = precheck_code(&header, nonce, &vec![0i64; vector.len()], &easy);
        assert_eq!(code, 0);
        let mut bent = vector.clone();
        let last = bent.len() - 1;
        bent[last] += 1;
        let (code, _) = precheck_code(&header, nonce, &bent, &easy);
        assert_eq!(code, 0);

        // bad pointers
        let mut out = [0u8; 32];
        assert_eq!(
            unsafe {
                canary_precheck(
                    header.as_ptr(),
                    header.len(),
                    nonce,
                    std::ptr::null(),
                    0,
                    easy.as_ptr(),
                    out.as_mut_ptr(),
                )
            },
            -1
        );
    }

    #[test]
    fn a_bound_seal_writes_the_reduction_commitment() {
        let mut params = NetworkParams::devnet();
        params.ladder_activation_mtp_ms = Some(0);
        let chain = Chain::open(params);
        let payout = Script::PayToKey {
            scheme: SchemeId::Falcon512,
            pk_hash: Hash::sha3(b"canary-ffi-test", &[b"bound"]),
            backup_hash: Hash::zero(),
        };
        let time = chain.tip_time() + chain.params().target_spacing_ms;
        let block = chain.template(payout, 1, time, Vec::new()).unwrap();
        let raw = block.encode();
        let header = header_bytes(&block);
        let mut nonce = 0u64;
        let mut hash = [0u8; 32];
        loop {
            let code = unsafe {
                canary_ticket_for(
                    header.as_ptr(),
                    header.len(),
                    nonce,
                    1,
                    hash.as_mut_ptr(),
                )
            };
            assert!(code == 0 || code == 1);
            if code == 1 && hash < block.header.lottery_target.0 {
                break;
            }
            nonce += 1;
            assert!(nonce < 1_000_000, "devnet lottery not solved");
        }
        let mut sealed = vec![0u8; raw.len() + 4096];
        let mut sealed_len = 0usize;
        let code = unsafe {
            canary_seal_for(
                raw.as_ptr(),
                raw.len(),
                nonce,
                1,
                sealed.as_mut_ptr(),
                sealed.len(),
                &mut sealed_len,
            )
        };
        assert_eq!(code, 1);
        sealed.truncate(sealed_len);
        let sealed = Block::decode(&sealed).unwrap();
        assert!(!sealed.header.aux.is_zero());
        let mut live = chain;
        live.consider(sealed, time).unwrap();
        assert_eq!(live.height(), 1);
    }

    #[test]
    fn bad_input_and_small_buffers_are_refused() {
        let raw = template().encode();
        let mut out = [0u8; 8];
        let mut len = 0usize;
        assert_eq!(
            unsafe { canary_block_header(raw.as_ptr(), raw.len(), out.as_mut_ptr(), 8, &mut len) },
            -2
        );
        assert!(len > 8);
        let junk = [1u8, 2, 3];
        let mut hash = [0u8; 32];
        assert_eq!(
            unsafe { canary_ticket(junk.as_ptr(), junk.len(), 0, hash.as_mut_ptr()) },
            -1
        );
        assert_eq!(
            unsafe { canary_ticket(std::ptr::null(), 0, 0, hash.as_mut_ptr()) },
            -1
        );
    }
}

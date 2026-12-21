//! C ABI for mining pool servers.
//!
//! A pool hands miners the header of a `getblocktemplate` block. A miner
//! returns a nonce. The pool re-runs that one nonce here: the proof is the
//! vector `find_vector` returns for the nonce's lattice seed, so a share is
//! checked by repeating the work, never by trusting a submitted vector.
//!
//! All functions are pure. Return codes: `1` ticket (a short vector exists
//! for this nonce), `0` no ticket, `-1` bad input, `-2` output buffer too
//! small. Hashes are 32 bytes, compared as big-endian numbers: a block needs
//! `hash < lottery_target`.

use canary_consensus::{Block, Header, SealAttempt};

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
    match attempt(&mut header, nonce) {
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
    if attempt(&mut parsed.header, nonce).is_none() {
        return 0;
    }
    write(&parsed.encode(), out, out_cap, out_len)
}

fn attempt(header: &mut Header, nonce: u64) -> Option<[u8; 32]> {
    match header.attempt(nonce) {
        SealAttempt::Miss => None,
        SealAttempt::Ticket | SealAttempt::Solved => Some(header.hash().0),
    }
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
    use canary_primitives::{Hash, SchemeId};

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

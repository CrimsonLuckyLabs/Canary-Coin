//! Falcon via unmodified PQClean C. Entropy comes only from a SHAKE256 tape.
use crate::Error;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;
use std::cell::RefCell;
use zeroize::{Zeroize, Zeroizing};

pub const PK512: usize = 897;
pub const SK512: usize = 1281;
pub const SIG512: usize = 752;
pub const PK1024: usize = 1793;
pub const SK1024: usize = 2305;
pub const SIG1024: usize = 1462;

struct Tape {
    bytes: Vec<u8>,
    pos: usize,
    overflow: bool,
}

thread_local! {
    static TAPE: RefCell<Option<Tape>> = const { RefCell::new(None) };
}

/// PQClean's `randombytes` hook. A missing tape is a hard failure: the buffer
/// is wiped and the caller returns an error. OS randomness is never used.
#[no_mangle]
pub extern "C" fn PQCLEAN_randombytes(out: *mut u8, n: usize) -> i32 {
    if n == 0 {
        return 0;
    }
    if out.is_null() {
        return -1;
    }
    let ok = TAPE.with(|slot| {
        let mut guard = slot.borrow_mut();
        let Some(tape) = guard.as_mut() else {
            return false;
        };
        if tape.pos.saturating_add(n) > tape.bytes.len() {
            tape.overflow = true;
            return false;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(tape.bytes.as_ptr().add(tape.pos), out, n);
        }
        tape.pos += n;
        true
    });
    if ok {
        0
    } else {
        unsafe { std::ptr::write_bytes(out, 0, n) };
        -1
    }
}

#[used]
static FORCE_RANDOMBYTES: extern "C" fn(*mut u8, usize) -> i32 = PQCLEAN_randombytes;

extern "C" {
    fn PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair(pk: *mut u8, sk: *mut u8) -> i32;
    fn PQCLEAN_FALCON512_CLEAN_crypto_sign_signature(
        sig: *mut u8,
        siglen: *mut usize,
        m: *const u8,
        mlen: usize,
        sk: *const u8,
    ) -> i32;
    fn PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(
        sig: *const u8,
        siglen: usize,
        m: *const u8,
        mlen: usize,
        pk: *const u8,
    ) -> i32;
    fn PQCLEAN_FALCON1024_CLEAN_crypto_sign_keypair(pk: *mut u8, sk: *mut u8) -> i32;
    fn PQCLEAN_FALCON1024_CLEAN_crypto_sign_signature(
        sig: *mut u8,
        siglen: *mut usize,
        m: *const u8,
        mlen: usize,
        sk: *const u8,
    ) -> i32;
    fn PQCLEAN_FALCON1024_CLEAN_crypto_sign_verify(
        sig: *const u8,
        siglen: usize,
        m: *const u8,
        mlen: usize,
        pk: *const u8,
    ) -> i32;
}

fn with_tape<R>(label: &[u8], parts: &[&[u8]], f: impl FnOnce() -> R) -> Result<R, Error> {
    let mut hasher = Shake256::default();
    hasher.update(label);
    for part in parts {
        hasher.update(&(part.len() as u32).to_le_bytes());
        hasher.update(part);
    }
    let mut bytes = vec![0u8; 256];
    hasher.finalize_xof().read(&mut bytes);
    TAPE.with(|slot| {
        *slot.borrow_mut() = Some(Tape {
            bytes,
            pos: 0,
            overflow: false,
        });
    });
    let result = f();
    let overflow = TAPE.with(|slot| {
        let mut guard = slot.borrow_mut();
        let overflow = guard.as_ref().map(|t| t.overflow).unwrap_or(true);
        if let Some(tape) = guard.as_mut() {
            tape.bytes.zeroize();
        }
        *guard = None;
        overflow
    });
    if overflow {
        Err(Error::SeedUnavailable)
    } else {
        Ok(result)
    }
}

pub fn keygen512(subseed: &[u8; 32]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    let mut pk = vec![0u8; PK512];
    let mut sk = vec![0u8; SK512];
    let rc = with_tape(b"canary-falcon-keygen-v1", &[subseed], || unsafe {
        PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair(pk.as_mut_ptr(), sk.as_mut_ptr())
    })?;
    if rc != 0 {
        sk.zeroize();
        return Err(Error::Keygen);
    }
    Ok((pk, Zeroizing::new(sk)))
}

pub fn keygen1024(subseed: &[u8; 32]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    let mut pk = vec![0u8; PK1024];
    let mut sk = vec![0u8; SK1024];
    let rc = with_tape(b"canary-falcon-keygen-v1", &[subseed], || unsafe {
        PQCLEAN_FALCON1024_CLEAN_crypto_sign_keypair(pk.as_mut_ptr(), sk.as_mut_ptr())
    })?;
    if rc != 0 {
        sk.zeroize();
        return Err(Error::Keygen);
    }
    Ok((pk, Zeroizing::new(sk)))
}

fn sign_with(
    sk: &[u8],
    msg: &[u8],
    sk_len: usize,
    sig_max: usize,
    f: unsafe extern "C" fn(*mut u8, *mut usize, *const u8, usize, *const u8) -> i32,
) -> Result<Vec<u8>, Error> {
    if sk.len() != sk_len {
        return Err(Error::Length);
    }
    let mut sig = vec![0u8; sig_max];
    let mut siglen = 0usize;
    let rc = with_tape(b"canary-falcon-sign-v1", &[sk, msg], || unsafe {
        f(
            sig.as_mut_ptr(),
            &mut siglen,
            msg.as_ptr(),
            msg.len(),
            sk.as_ptr(),
        )
    })?;
    if rc != 0 || siglen == 0 || siglen > sig.len() {
        return Err(Error::Keygen);
    }
    sig.truncate(siglen);
    Ok(sig)
}

pub fn sign512(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
    sign_with(
        sk,
        msg,
        SK512,
        SIG512,
        PQCLEAN_FALCON512_CLEAN_crypto_sign_signature,
    )
}

pub fn sign1024(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
    sign_with(
        sk,
        msg,
        SK1024,
        SIG1024,
        PQCLEAN_FALCON1024_CLEAN_crypto_sign_signature,
    )
}

pub fn verify512(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    if pk.len() != PK512 || sig.is_empty() || sig.len() > SIG512 {
        return Err(Error::Length);
    }
    let rc = unsafe {
        PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(
            sig.as_ptr(),
            sig.len(),
            msg.as_ptr(),
            msg.len(),
            pk.as_ptr(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(Error::BadSignature)
    }
}

/// Falcon public key whose polynomial is uniform mod 12289.
///
/// Keygen is not used. Falcon keygen is deterministic, so a published seed
/// would publish the private key as well. The header byte is the PQClean
/// degree tag (`0x00 + logn`). The remaining bytes are the 14-bit encoding
/// of coefficients drawn from SHAKE256(`canary-honeypot-v1` || logn),
/// rejecting samples that are not in `0..12289`. Nobody has a trapdoor for
/// this `h`, because no trapdoor was ever generated.
///
/// This `h` is not an NTRU public key. A break that only forges signatures
/// for keygen's distribution, and not for a uniform `h`, would not spend
/// this output. A signature PQClean accepts for it is a forgery of the
/// verification equation.
pub fn nums_public(logn: u8) -> Vec<u8> {
    let n = 1usize << logn;
    let q = 12_289u32;
    let mut xof = Shake256::default();
    xof.update(b"canary-honeypot-v1");
    xof.update(&[logn]);
    let mut reader = xof.finalize_xof();
    let mut coeffs = Vec::with_capacity(n);
    let mut sample = [0u8; 2];
    while coeffs.len() < n {
        reader.read(&mut sample);
        let word = ((u32::from(sample[0]) << 8) | u32::from(sample[1])) & 0x3FFF;
        if word < q {
            coeffs.push(word as u16);
        }
    }
    let body = ((n * 14) + 7) >> 3;
    let mut pk = vec![0u8; 1 + body];
    pk[0] = logn;
    let mut acc = 0u32;
    let mut acc_len = 0i32;
    let mut at = 1usize;
    for coeff in coeffs {
        acc = (acc << 14) | u32::from(coeff);
        acc_len += 14;
        while acc_len >= 8 {
            acc_len -= 8;
            pk[at] = ((acc >> acc_len) & 0xFF) as u8;
            acc &= (1u32 << acc_len) - 1;
            at += 1;
        }
    }
    if acc_len > 0 {
        pk[at] = ((acc << (8 - acc_len)) & 0xFF) as u8;
    }
    pk
}

pub fn verify1024(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    if pk.len() != PK1024 || sig.is_empty() || sig.len() > SIG1024 {
        return Err(Error::Length);
    }
    let rc = unsafe {
        PQCLEAN_FALCON1024_CLEAN_crypto_sign_verify(
            sig.as_ptr(),
            sig.len(),
            msg.as_ptr(),
            msg.len(),
            pk.as_ptr(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(Error::BadSignature)
    }
}

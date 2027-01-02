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
    fn PQCLEAN_FALCON512_CLEAN_comp_decode(
        x: *mut i16,
        logn: u32,
        input: *const u8,
        in_len: usize,
    ) -> usize;
    fn PQCLEAN_FALCON1024_CLEAN_comp_decode(
        x: *mut i16,
        logn: u32,
        input: *const u8,
        in_len: usize,
    ) -> usize;
    fn PQCLEAN_FALCON512_CLEAN_modq_decode(
        x: *mut u16,
        logn: u32,
        input: *const u8,
        max_in_len: usize,
    ) -> usize;
    fn PQCLEAN_FALCON1024_CLEAN_modq_decode(
        x: *mut u16,
        logn: u32,
        input: *const u8,
        max_in_len: usize,
    ) -> usize;
}

/// Header byte plus the modulus-q body. This is the decode `crypto_sign_verify` uses.
pub fn parse_public(logn: u32, public: &[u8]) -> Result<(), Error> {
    let expect = if logn == 9 { PK512 } else { PK1024 };
    if public.len() != expect || public.first().copied() != Some(logn as u8) {
        return Err(Error::Length);
    }
    let n = 1usize << logn;
    let mut h = vec![0u16; n];
    let got = unsafe {
        if logn == 9 {
            PQCLEAN_FALCON512_CLEAN_modq_decode(
                h.as_mut_ptr(),
                logn,
                public.as_ptr().add(1),
                public.len() - 1,
            )
        } else {
            PQCLEAN_FALCON1024_CLEAN_modq_decode(
                h.as_mut_ptr(),
                logn,
                public.as_ptr().add(1),
                public.len() - 1,
            )
        }
    };
    if got != public.len() - 1 {
        Err(Error::Length)
    } else {
        Ok(())
    }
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
    // Attempt 0 keeps the original tape, so a signature that already encoded
    // stays the same bytes. Later attempts draw a fresh nonce when the
    // compressed encoding does not fit.
    for attempt in 0u32..32 {
        let mut sig = vec![0u8; sig_max];
        let mut siglen = 0usize;
        let counter = attempt.to_le_bytes();
        let parts: &[&[u8]] = if attempt == 0 {
            &[sk, msg]
        } else {
            &[sk, msg, &counter]
        };
        let rc = with_tape(b"canary-falcon-sign-v1", parts, || unsafe {
            f(
                sig.as_mut_ptr(),
                &mut siglen,
                msg.as_ptr(),
                msg.len(),
                sk.as_ptr(),
            )
        })?;
        if rc == 0 && siglen > 0 && siglen <= sig.len() {
            sig.truncate(siglen);
            return Ok(sig);
        }
    }
    Err(Error::Keygen)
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

/// True when the compressed body uses every byte. PQClean also accepts a
/// shorter body followed by zero padding out to the padded length.
pub fn canonical512(sig: &[u8]) -> bool {
    canonical(sig, 9, 512, PQCLEAN_FALCON512_CLEAN_comp_decode)
}

pub fn canonical1024(sig: &[u8]) -> bool {
    canonical(sig, 10, 1024, PQCLEAN_FALCON1024_CLEAN_comp_decode)
}

fn canonical(
    sig: &[u8],
    logn: u32,
    n: usize,
    decode: unsafe extern "C" fn(*mut i16, u32, *const u8, usize) -> usize,
) -> bool {
    const NONCE: usize = 40;
    if sig.len() < 1 + NONCE {
        return false;
    }
    let body = &sig[1 + NONCE..];
    if body.is_empty() {
        return false;
    }
    let mut coeffs = vec![0i16; n];
    let used = unsafe { decode(coeffs.as_mut_ptr(), logn, body.as_ptr(), body.len()) };
    used == body.len()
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

use crate::Hash;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodecError;

fn need<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8], CodecError> {
    if input.len() < n {
        return Err(CodecError);
    }
    let (a, b) = input.split_at(n);
    *input = b;
    Ok(a)
}

pub fn take_u8(input: &mut &[u8]) -> Result<u8, CodecError> {
    let b = need(input, 1)?;
    Ok(b[0])
}

pub fn take_u16(input: &mut &[u8]) -> Result<u16, CodecError> {
    let b = need(input, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

pub fn take_u32(input: &mut &[u8]) -> Result<u32, CodecError> {
    let b = need(input, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub fn take_u64(input: &mut &[u8]) -> Result<u64, CodecError> {
    let b = need(input, 8)?;
    Ok(u64::from_le_bytes(b.try_into().map_err(|_| CodecError)?))
}

pub fn take_i64(input: &mut &[u8]) -> Result<i64, CodecError> {
    Ok(take_u64(input)? as i64)
}

pub fn take_hash(input: &mut &[u8]) -> Result<Hash, CodecError> {
    let b = need(input, 32)?;
    let mut a = [0u8; 32];
    a.copy_from_slice(b);
    Ok(Hash(a))
}

pub fn take_bytes(input: &mut &[u8], max: usize) -> Result<Vec<u8>, CodecError> {
    let n = take_u32(input)? as usize;
    if n > max {
        return Err(CodecError);
    }
    Ok(need(input, n)?.to_vec())
}

pub fn put_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}
pub fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}
pub fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
pub fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}
pub fn put_i64(out: &mut Vec<u8>, v: i64) {
    out.extend_from_slice(&v.to_le_bytes());
}
pub fn put_hash(out: &mut Vec<u8>, h: &Hash) {
    out.extend_from_slice(&h.0);
}
pub fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}

//! Small helpers: hashing, compactSize, nBits encoding and block work.

use std::io::{Cursor, Read};

use primitive_types::U256;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// Threads for parallel verification work: the machine's parallelism, at most 8.
pub fn verify_threads() -> usize {
    std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(8)
}

pub fn sha256d(b: &[u8]) -> [u8; 32] {
    Sha256::digest(Sha256::digest(b)).into()
}

pub fn blake2b_personal(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; 32] {
    let mut s = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(personal)
        .to_state();
    for p in parts {
        s.update(p);
    }
    s.finalize().as_bytes().try_into().expect("32-byte hash")
}

/// Reads a Bitcoin-style compactSize and rejects non-canonical encodings.
pub fn read_compact_size(c: &mut Cursor<&[u8]>) -> Result<u64> {
    let mut b = [0u8; 1];
    c.read_exact(&mut b)
        .map_err(|_| Error::Malformed("truncated compactSize".into()))?;
    let (v, min) = match b[0] {
        0xfd => {
            let mut x = [0u8; 2];
            c.read_exact(&mut x)
                .map_err(|_| Error::Malformed("truncated compactSize".into()))?;
            (u16::from_le_bytes(x) as u64, 0xfd)
        }
        0xfe => {
            let mut x = [0u8; 4];
            c.read_exact(&mut x)
                .map_err(|_| Error::Malformed("truncated compactSize".into()))?;
            (u32::from_le_bytes(x) as u64, 0x1_0000)
        }
        0xff => {
            let mut x = [0u8; 8];
            c.read_exact(&mut x)
                .map_err(|_| Error::Malformed("truncated compactSize".into()))?;
            (u64::from_le_bytes(x), 0x1_0000_0000)
        }
        v => return Ok(v as u64),
    };
    if v < min {
        return Err(Error::Malformed("non-canonical compactSize".into()));
    }
    Ok(v)
}

/// Expands compact `nBits` to a target. Returns `None` for a negative (sign bit set), zero or
/// overflowing encoding, mirroring zcashd's `SetCompact` checks.
pub fn expand_bits(bits: u32) -> Option<U256> {
    let size = bits >> 24;
    let word = bits & 0x007f_ffff;
    if bits & 0x0080_0000 != 0 {
        return None;
    }
    let overflow =
        word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
    if overflow {
        return None;
    }
    let v = if size <= 3 {
        U256::from(word >> (8 * (3 - size)))
    } else {
        U256::from(word) << (8 * (size - 3) as usize)
    };
    if v.is_zero() { None } else { Some(v) }
}

/// Encodes a target as compact `nBits` (zcashd `GetCompact`).
pub fn to_compact(v: U256) -> u32 {
    let mut size = v.bits().div_ceil(8);
    let mut compact: u64 = if size <= 3 {
        v.low_u64() << (8 * (3 - size))
    } else {
        (v >> (8 * (size - 3))).low_u64()
    };
    if compact & 0x0080_0000 != 0 {
        compact >>= 8;
        size += 1;
    }
    (compact as u32) | ((size as u32) << 24)
}

/// Work represented by a target: floor(2^256 / (target + 1)), computed as
/// `(!target / (target + 1)) + 1` like zcashd and Zebra.
pub fn work_from_target(t: U256) -> U256 {
    (!t / (t + U256::one())) + U256::one()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_roundtrip_real_bits() {
        // the mainnet pow limit in compact form; real header nBits are covered in tests/mainnet_fixtures.rs
        let bits = 0x1f07_ffffu32;
        assert_eq!(to_compact(expand_bits(bits).unwrap()), bits);
    }

    #[test]
    fn rejects_bad_encodings() {
        assert!(expand_bits(0x0480_0000 | 0x01).is_none(), "sign bit");
        assert!(expand_bits(0x0300_0000).is_none(), "zero");
        assert!(expand_bits(0xff12_3456).is_none(), "overflow");
    }

    #[test]
    fn compact_size_canonical() {
        let ok = [0xfdu8, 0x40, 0x05];
        assert_eq!(read_compact_size(&mut Cursor::new(&ok[..])).unwrap(), 1344);
        let bad = [0xfdu8, 0x10, 0x00];
        assert!(read_compact_size(&mut Cursor::new(&bad[..])).is_err());
    }
}

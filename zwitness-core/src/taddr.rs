//! Mainnet transparent addresses: `t1` (P2PKH) and `t3` (P2SH), Base58Check with the
//! two-byte prefixes of the protocol spec (§5.6.1.1: 0x1CB8 and 0x1CBD), and the standard
//! output scripts they stand for.

use crate::util::sha256d;

const P2PKH: [u8; 2] = [0x1c, 0xb8];
const P2SH: [u8; 2] = [0x1c, 0xbd];
const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// The output script a mainnet `t1`/`t3` address pays to; `None` for anything else (other
/// networks, other address kinds, a wrong checksum).
pub fn script_of(addr: &str) -> Option<Vec<u8>> {
    let b = decode(addr)?;
    if b.len() != 26 || sha256d(&b[..22])[..4] != b[22..] {
        return None;
    }
    let hash = &b[2..22];
    match [b[0], b[1]] {
        P2PKH => Some([&[0x76, 0xa9, 0x14][..], hash, &[0x88, 0xac]].concat()),
        P2SH => Some([&[0xa9, 0x14][..], hash, &[0x87]].concat()),
        _ => None,
    }
}

/// The mainnet `t1`/`t3` address of a standard P2PKH or P2SH output script; `None` for any
/// other script.
pub fn address_of(script: &[u8]) -> Option<String> {
    let (prefix, hash) = match script {
        [0x76, 0xa9, 0x14, h @ .., 0x88, 0xac] if h.len() == 20 => (P2PKH, h),
        [0xa9, 0x14, h @ .., 0x87] if h.len() == 20 => (P2SH, h),
        _ => return None,
    };
    let mut v = prefix.to_vec();
    v.extend_from_slice(hash);
    let check = sha256d(&v);
    v.extend_from_slice(&check[..4]);
    Some(encode(&v))
}

fn encode(b: &[u8]) -> String {
    // little-endian base-58 digits
    let mut digits: Vec<u8> = Vec::new();
    for &x in b {
        let mut carry = x as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let zeros = b.iter().take_while(|&&x| x == 0).count();
    std::iter::repeat_n('1', zeros)
        .chain(digits.iter().rev().map(|&d| ALPHABET[d as usize] as char))
        .collect()
}

fn decode(s: &str) -> Option<Vec<u8>> {
    // addresses are 35 characters; anything much longer is not one (and would be slow)
    if s.len() > 64 {
        return None;
    }
    // little-endian bytes
    let mut bytes: Vec<u8> = Vec::new();
    for c in s.bytes() {
        let mut carry = ALPHABET.iter().position(|&a| a == c)? as u32;
        for b in bytes.iter_mut() {
            carry += (*b as u32) * 58;
            *b = carry as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push(carry as u8);
            carry >>= 8;
        }
    }
    let zeros = s.bytes().take_while(|&c| c == b'1').count();
    let mut out = vec![0u8; zeros];
    out.extend(bytes.iter().rev());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p2pkh(hash: &str) -> Vec<u8> {
        [
            &[0x76, 0xa9, 0x14][..],
            &hex::decode(hash).unwrap(),
            &[0x88, 0xac],
        ]
        .concat()
    }

    /// ZIP 320 test vector (also in zebra-chain `transparent/address.rs`): this key hash's
    /// P2PKH address is t1VmmGiyjVNeCjxDZzg7vZmd99WyzVby9yC.
    #[test]
    fn zip320_vector() {
        let s = p2pkh("8286bf790866805397e3a947640b77a43f0b43a5");
        assert_eq!(
            address_of(&s).as_deref(),
            Some("t1VmmGiyjVNeCjxDZzg7vZmd99WyzVby9yC")
        );
        assert_eq!(script_of("t1VmmGiyjVNeCjxDZzg7vZmd99WyzVby9yC"), Some(s));
    }

    #[test]
    fn p2sh_round_trip_and_rejections() {
        // a mainnet P2SH address from zebra-chain's address tests
        let a = "t3Vz22vK5z2LcKEdg16Yv4FFneEL1zg9ojd";
        let s = script_of(a).unwrap();
        assert_eq!((s.len(), s[0], s[1], s[22]), (23, 0xa9, 0x14, 0x87));
        assert_eq!(address_of(&s).as_deref(), Some(a));
        // one character changed: the checksum fails
        assert_eq!(script_of("t3Vz22vK5z2LcKEdg16Yv4FFneEL1zg9oje"), None);
        // not Base58; a valid testnet address (zebra-chain `pubkey_testnet`); too long; empty
        assert_eq!(script_of("t3Vz22vK5z2LcKEdg16Yv4FFneEL1zg9oj0"), None);
        assert!(
            decode("tmTc6trRhbv96kGfA99i7vrFwb5p7BVFwc3")
                .is_some_and(|b| b.len() == 26 && sha256d(&b[..22])[..4] == b[22..])
        );
        assert_eq!(script_of("tmTc6trRhbv96kGfA99i7vrFwb5p7BVFwc3"), None);
        assert_eq!(script_of(&"1".repeat(100)), None);
        assert_eq!(script_of(""), None);
        // scripts that are not P2PKH/P2SH have no address
        assert_eq!(address_of(&s[..22]), None);
        assert_eq!(address_of(&[0x6a, 0x01, 0x00]), None);
    }
}

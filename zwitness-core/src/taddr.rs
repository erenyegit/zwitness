//! Mainnet transparent addresses: `t1` (P2PKH) and `t3` (P2SH), Base58Check with the
//! two-byte prefixes of the protocol spec (§5.6.1.1: 0x1CB8 and 0x1CBD), and the standard
//! output scripts they stand for. Post-quantum addresses (`tu1`) are only recognised, so that a
//! request for one can be refused as unsupported and not as broken.

use crate::util::sha256d;
use zcash_address::unified::{self, Container, Encoding, Receiver, Revision};
use zcash_protocol::consensus::NetworkType;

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

/// Whether `addr` is a valid mainnet post-quantum lookup address, as the light client protocol
/// defines it (`Address` in service.proto): a ZIP 316 Revision 2 address of at most 256
/// characters whose only receiver is a post-quantum one, of any signature scheme. An expiry in
/// it does not matter.
pub fn is_pq_lookup(addr: &str) -> bool {
    // checked first: decoding costs time and memory in proportion to the length
    if addr.len() > 256 {
        return false;
    }
    let Ok((NetworkType::Main, Revision::R2, ua)) = unified::Address::decode(addr) else {
        return false;
    };
    matches!(ua.items()[..], [Receiver::PqP2sh(_)])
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
    use zcash_address::unified::{MetadataItem, PqP2shReceiver, Uitem};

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

    fn ua(net: NetworkType, items: Vec<Uitem<Receiver>>) -> String {
        unified::Address::try_from_items(Revision::R2, items)
            .unwrap()
            .encode(&net)
    }

    fn pq(scheme: u8) -> Uitem<Receiver> {
        let mut b = [0x17; 33];
        b[0] = scheme;
        Uitem::Data(Receiver::PqP2sh(PqP2shReceiver::from_bytes(b)))
    }

    fn metadata(typecode: u32, len: usize) -> Uitem<Receiver> {
        let data = vec![7; len];
        Uitem::Metadata(MetadataItem::Unknown { typecode, data })
    }

    #[test]
    fn post_quantum_lookup_addresses() {
        use NetworkType::{Main, Regtest, Test};
        // every scheme, upper case, an expiry, and metadata that may be ignored
        let a = ua(Main, vec![pq(1)]);
        let expiry = Uitem::Metadata(MetadataItem::ExpiryHeight(1));
        for good in [
            a.clone(),
            a.to_uppercase(),
            ua(Main, vec![pq(0)]),
            ua(Main, vec![pq(255)]),
            ua(Main, vec![pq(1), expiry]),
            ua(Main, vec![pq(1), metadata(0xc0, 1)]),
        ] {
            assert!(is_pq_lookup(&good), "{good}");
            assert_eq!(script_of(&good), None);
        }
        let orchard = || Uitem::Data(Receiver::Orchard([5; 43]));
        let long = ua(Main, vec![pq(1), metadata(0xc0, 150)]);
        assert!(long.len() > 256 && unified::Address::decode(&long).is_ok());
        for bad in [
            // other networks
            ua(Test, vec![pq(1)]),
            ua(Regtest, vec![pq(1)]),
            // another receiver as well, or instead
            ua(Main, vec![orchard(), pq(1)]),
            ua(Main, vec![orchard()]),
            ua(Main, vec![Uitem::Data(Receiver::P2pkh([1; 20]))]),
            ua(
                Main,
                vec![Uitem::Data(Receiver::Unknown {
                    typecode: 5,
                    data: vec![1; 33],
                })],
            ),
            long,
            // mixed case, white space, one letter less or changed, only the prefix
            a.replacen('t', "T", 1),
            format!(" {a}"),
            format!("{a}\n"),
            a[..a.len() - 1].into(),
            format!("tu1{}", a[3..].chars().rev().collect::<String>()),
            "tu1".into(),
            "".into(),
            "t1VmmGiyjVNeCjxDZzg7vZmd99WyzVby9yC".into(),
        ] {
            assert!(!is_pq_lookup(&bad), "{bad}");
        }
    }
}

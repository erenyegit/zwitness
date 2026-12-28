//! Wire format of the messages this client uses.

use std::io::{Cursor, Read};

use sha2::{Digest, Sha256};
use zwitness_core::Error;
use zwitness_core::error::Result;
use zwitness_core::header::BlockHeader;
use zwitness_core::params::HEADER_SIZE;
use zwitness_core::util::read_compact_size;

pub const MAGIC_MAINNET: [u8; 4] = [0x24, 0xe9, 0x27, 0x64];
/// Zebra `CURRENT_NETWORK_PROTOCOL_VERSION`.
pub const PROTOCOL_VERSION: u32 = 170_210;
/// Zebra `MAX_PROTOCOL_MESSAGE_LEN`.
pub const MAX_MESSAGE_LEN: usize = 2 * 1024 * 1024;
/// Zebra `MAX_HEADERS_PER_MESSAGE`.
pub const MAX_HEADERS_PER_MESSAGE: usize = 160;
pub const MAX_USER_AGENT_LEN: usize = 256;
/// Inventory type for a block.
pub const MSG_BLOCK: u32 = 2;
const HEADER_LEN: usize = 24;

fn checksum(payload: &[u8]) -> [u8; 4] {
    let h = Sha256::digest(Sha256::digest(payload));
    [h[0], h[1], h[2], h[3]]
}

pub fn write_compact_size(out: &mut Vec<u8>, n: u64) {
    if n < 0xfd {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

/// Frames a message: magic, command (NUL-padded to 12 bytes), length, checksum, payload.
pub fn encode(command: &str, payload: &[u8]) -> Vec<u8> {
    assert!(command.len() <= 12 && command.is_ascii());
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&MAGIC_MAINNET);
    let mut cmd = [0u8; 12];
    cmd[..command.len()].copy_from_slice(command.as_bytes());
    out.extend_from_slice(&cmd);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&checksum(payload));
    out.extend_from_slice(payload);
    out
}

/// Reads one framed message, checking magic, command encoding, length limit and checksum.
/// Bytes of blocks a Zebra node queues for one `getdata` (`GETDATA_SENT_BYTES_LIMIT` in
/// zebrad `components/inbound.rs`, the same as zcashd's send buffer limit). It adds blocks while
/// the total is below this, so the block that crosses it is the last one sent; the remaining
/// requested blocks are skipped silently, without a `notfound`.
pub const GETDATA_SENT_BYTES_LIMIT: usize = 1_000_000;

/// Block hashes a Zebra node serves from one `getdata` (`GETDATA_MAX_BLOCK_COUNT` in
/// zebra-network `constants.rs`, the same as zcashd); further hashes are ignored.
pub const GETDATA_MAX_BLOCK_COUNT: usize = 16;

pub fn read_message(
    r: &mut impl Read,
) -> std::io::Result<std::result::Result<(String, Vec<u8>), Error>> {
    let mut h = [0u8; HEADER_LEN];
    r.read_exact(&mut h)?;
    if h[..4] != MAGIC_MAINNET {
        return Ok(Err(Error::Malformed("wrong network magic".into())));
    }
    let cmd_bytes = &h[4..16];
    let end = cmd_bytes.iter().position(|b| *b == 0).unwrap_or(12);
    if !cmd_bytes[..end].iter().all(|b| b.is_ascii_graphic())
        || cmd_bytes[end..].iter().any(|b| *b != 0)
    {
        return Ok(Err(Error::Malformed("bad command encoding".into())));
    }
    let command = String::from_utf8(cmd_bytes[..end].to_vec()).unwrap();
    let len = u32::from_le_bytes(h[16..20].try_into().unwrap()) as usize;
    if len > MAX_MESSAGE_LEN {
        return Ok(Err(Error::Malformed(format!("message too large: {len}"))));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    if checksum(&payload) != h[20..24] {
        return Ok(Err(Error::Malformed("bad checksum".into())));
    }
    Ok(Ok((command, payload)))
}

/// Address as used inside a `version` message: services, IPv6(-mapped) address, big-endian port.
fn version_addr(out: &mut Vec<u8>, services: u64, ip: [u8; 16], port: u16) {
    out.extend_from_slice(&services.to_le_bytes());
    out.extend_from_slice(&ip);
    out.extend_from_slice(&port.to_be_bytes());
}

/// Our `version` message. We advertise no services and ask not to receive transaction relay.
pub fn version_payload(nonce: u64, timestamp: i64, user_agent: &str, start_height: u32) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    p.extend_from_slice(&0u64.to_le_bytes()); // services: none
    p.extend_from_slice(&timestamp.to_le_bytes());
    let mut unspecified = [0u8; 16];
    unspecified[10] = 0xff;
    unspecified[11] = 0xff;
    version_addr(&mut p, 1, unspecified, 8233);
    version_addr(&mut p, 0, unspecified, 8233);
    p.extend_from_slice(&nonce.to_le_bytes());
    write_compact_size(&mut p, user_agent.len() as u64);
    p.extend_from_slice(user_agent.as_bytes());
    p.extend_from_slice(&start_height.to_le_bytes());
    p.push(0); // relay = false
    p
}

/// The fields of a peer's `version` message we use.
#[derive(Debug, Clone)]
pub struct VersionInfo {
    pub version: u32,
    pub services: u64,
    pub nonce: u64,
    pub user_agent: String,
    pub start_height: u32,
}

pub fn parse_version(p: &[u8]) -> Result<VersionInfo> {
    let bad = || Error::Malformed("version message".into());
    if p.len() < 4 + 8 + 8 + 26 + 26 + 8 + 1 + 4 {
        return Err(bad());
    }
    let version = u32::from_le_bytes(p[0..4].try_into().unwrap());
    let services = u64::from_le_bytes(p[4..12].try_into().unwrap());
    let nonce = u64::from_le_bytes(p[72..80].try_into().unwrap());
    let mut c = Cursor::new(p);
    c.set_position(80);
    let ua_len = read_compact_size(&mut c)? as usize;
    if ua_len > MAX_USER_AGENT_LEN {
        return Err(bad());
    }
    let pos = c.position() as usize;
    if p.len() < pos + ua_len + 4 {
        return Err(bad());
    }
    let user_agent = String::from_utf8_lossy(&p[pos..pos + ua_len]).into_owned();
    let start_height = u32::from_le_bytes(p[pos + ua_len..pos + ua_len + 4].try_into().unwrap());
    Ok(VersionInfo {
        version,
        services,
        nonce,
        user_agent,
        start_height,
    })
}

/// `getheaders`: protocol version, block locator, stop hash (zero = as many as allowed).
pub fn getheaders_payload(locator: &[[u8; 32]]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    write_compact_size(&mut p, locator.len() as u64);
    for h in locator {
        p.extend_from_slice(h);
    }
    p.extend_from_slice(&[0u8; 32]);
    p
}

/// `headers`: count, then each header followed by a transaction count that must be zero.
pub fn parse_headers(p: &[u8]) -> Result<Vec<BlockHeader>> {
    let mut c = Cursor::new(p);
    let n = read_compact_size(&mut c)? as usize;
    if n > MAX_HEADERS_PER_MESSAGE {
        return Err(Error::Malformed(format!("{n} headers in one message")));
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let pos = c.position() as usize;
        if p.len() < pos + HEADER_SIZE {
            return Err(Error::Malformed("truncated headers message".into()));
        }
        out.push(BlockHeader::parse(&p[pos..pos + HEADER_SIZE])?);
        c.set_position((pos + HEADER_SIZE) as u64);
        if read_compact_size(&mut c)? != 0 {
            return Err(Error::Malformed(
                "header with nonzero transaction count".into(),
            ));
        }
    }
    if c.position() as usize != p.len() {
        return Err(Error::Malformed("trailing bytes in headers message".into()));
    }
    Ok(out)
}

/// `getdata` / `notfound` inventory list of blocks.
pub fn inv_payload(kind: u32, hashes: &[[u8; 32]]) -> Vec<u8> {
    let mut p = Vec::new();
    write_compact_size(&mut p, hashes.len() as u64);
    for h in hashes {
        p.extend_from_slice(&kind.to_le_bytes());
        p.extend_from_slice(h);
    }
    p
}

/// Most addresses accepted in one `addr` message (`MAX_ADDRS_IN_MESSAGE` in zebra-network).
pub const MAX_ADDRS_IN_MESSAGE: usize = 1000;

/// Addresses from an `addr` (v1) message, the format Zebra sends: a count, then 30-byte
/// entries (time u32 LE, services u64 LE, IPv6 or IPv4-mapped address, port u16 BE).
pub fn parse_addr(p: &[u8]) -> Result<Vec<std::net::SocketAddr>> {
    use std::net::{IpAddr, Ipv6Addr, SocketAddr};
    let mut c = Cursor::new(p);
    let n = read_compact_size(&mut c)? as usize;
    if n > MAX_ADDRS_IN_MESSAGE {
        return Err(Error::Malformed("too many addresses".into()));
    }
    let pos = c.position() as usize;
    if p.len() != pos + n * 30 {
        return Err(Error::Malformed("addr length".into()));
    }
    Ok((0..n)
        .map(|i| {
            let o = pos + i * 30 + 12;
            let ip: [u8; 16] = p[o..o + 16].try_into().unwrap();
            let port = u16::from_be_bytes([p[o + 16], p[o + 17]]);
            let v6 = Ipv6Addr::from(ip);
            let ip = match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            };
            SocketAddr::new(ip, port)
        })
        .collect())
}

/// An `addr` (v1) message payload (used by tests).
pub fn addr_payload(addrs: &[std::net::SocketAddr]) -> Vec<u8> {
    let mut p = Vec::new();
    write_compact_size(&mut p, addrs.len() as u64);
    for a in addrs {
        p.extend_from_slice(&1_800_000_000u32.to_le_bytes());
        p.extend_from_slice(&1u64.to_le_bytes());
        let ip = match a.ip() {
            std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped(),
            std::net::IpAddr::V6(v6) => v6,
        };
        p.extend_from_slice(&ip.octets());
        p.extend_from_slice(&a.port().to_be_bytes());
    }
    p
}

/// An `inv` / `getdata` / `notfound` payload: (type, hash) entries of 36 bytes each.
pub fn parse_inv(p: &[u8]) -> Result<Vec<(u32, [u8; 32])>> {
    let mut c = Cursor::new(p);
    let n = read_compact_size(&mut c)?;
    let pos = c.position() as usize;
    // The count comes from the peer: compare it with the bytes that are there before
    // multiplying or allocating (like Zebra's `TrustedPreallocate` for inventory hashes).
    let rest = (p.len() - pos) as u64;
    if n > rest / 36 || n * 36 != rest {
        return Err(Error::Malformed("inventory length".into()));
    }
    let n = n as usize;
    Ok((0..n)
        .map(|i| {
            let o = pos + i * 36;
            (
                u32::from_le_bytes(p[o..o + 4].try_into().unwrap()),
                p[o + 4..o + 36].try_into().unwrap(),
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inv_roundtrip_and_hostile_counts() {
        let hs = [[1u8; 32], [2u8; 32]];
        assert_eq!(
            parse_inv(&inv_payload(MSG_BLOCK, &hs)).unwrap(),
            vec![(MSG_BLOCK, hs[0]), (MSG_BLOCK, hs[1])]
        );
        let mut short = inv_payload(MSG_BLOCK, &hs);
        short.pop();
        assert!(parse_inv(&short).is_err());
        // counts whose byte size overflows usize (2^62 * 36 wraps to 0) or is huge
        for n in [1u64 << 62, u64::MAX, (u64::MAX / 36) + 1, 1_000_000] {
            let mut p = Vec::new();
            write_compact_size(&mut p, n);
            assert!(parse_inv(&p).is_err(), "count {n}");
            p.extend_from_slice(&[0u8; 36]);
            assert!(parse_inv(&p).is_err(), "count {n} with one entry");
        }
    }

    #[test]
    fn addr_roundtrip_and_limits() {
        let addrs: Vec<std::net::SocketAddr> = vec![
            "1.2.3.4:8233".parse().unwrap(),
            "[2001:db8::7]:18233".parse().unwrap(),
        ];
        assert_eq!(parse_addr(&addr_payload(&addrs)).unwrap(), addrs);
        let mut bad = addr_payload(&addrs);
        bad.pop();
        assert!(parse_addr(&bad).is_err());
        let many: Vec<std::net::SocketAddr> = (0..1001u32)
            .map(|i| std::net::SocketAddr::from(([1, 2, 3, 4], i as u16)))
            .collect();
        assert!(parse_addr(&addr_payload(&many)).is_err());
    }

    #[test]
    fn frame_roundtrip_and_checks() {
        let m = encode("ping", &7u64.to_le_bytes());
        let (cmd, p) = read_message(&mut &m[..]).unwrap().unwrap();
        assert_eq!(
            (cmd.as_str(), p.as_slice()),
            ("ping", &7u64.to_le_bytes()[..])
        );
        let mut bad = m.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(read_message(&mut &bad[..]).unwrap().is_err(), "checksum");
        let mut magic = m.clone();
        magic[0] ^= 1;
        assert!(read_message(&mut &magic[..]).unwrap().is_err(), "magic");
        let mut big = m.clone();
        big[16..20].copy_from_slice(&((MAX_MESSAGE_LEN + 1) as u32).to_le_bytes());
        assert!(read_message(&mut &big[..]).unwrap().is_err(), "size limit");
        // empty payload checksum is the well-known 5df6e0e2
        assert_eq!(checksum(&[]), [0x5d, 0xf6, 0xe0, 0xe2]);
    }

    #[test]
    fn version_roundtrip() {
        let p = version_payload(42, 1_800_000_000, "/vlc:0.1/", 3_700_000);
        let v = parse_version(&p).unwrap();
        assert_eq!(
            (v.version, v.nonce, v.user_agent.as_str(), v.start_height),
            (PROTOCOL_VERSION, 42, "/vlc:0.1/", 3_700_000)
        );
        assert_eq!(p.len(), 4 + 8 + 8 + 26 + 26 + 8 + 1 + 9 + 4 + 1);
    }

    #[test]
    fn inv_roundtrip() {
        let p = inv_payload(MSG_BLOCK, &[[1; 32], [2; 32]]);
        assert_eq!(
            parse_inv(&p).unwrap(),
            vec![(MSG_BLOCK, [1; 32]), (MSG_BLOCK, [2; 32])]
        );
        assert!(parse_inv(&p[..p.len() - 1]).is_err());
    }

    #[test]
    fn headers_limits() {
        let mut p = Vec::new();
        write_compact_size(&mut p, 161);
        assert!(parse_headers(&p).is_err());
        let mut p = Vec::new();
        write_compact_size(&mut p, 0);
        assert!(parse_headers(&p).unwrap().is_empty());
        p.push(0);
        assert!(parse_headers(&p).is_err(), "trailing");
    }
}

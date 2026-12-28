//! Peer discovery through the public DNS seeders.

use std::net::{SocketAddr, ToSocketAddrs};

/// Zebra `DEFAULT_MAINNET_PEERS` (zebra-network/src/config.rs, main 6321853).
pub const MAINNET_SEEDERS: [&str; 5] = [
    "dnsseed.str4d.xyz:8233",
    "mainnet.seeder.shieldedinfra.net:8233",
    "mainnet.seeder.zfnd.org:8233",
    "mainnet.zodl.com:8233",
    "seeder.zec.rocks:8233",
];

/// Resolves every seeder and returns the distinct IPv4 addresses, interleaved across seeders so
/// that the first few candidates do not all come from one operator.
pub fn resolve_mainnet() -> Vec<(SocketAddr, &'static str)> {
    let per_seed: Vec<Vec<SocketAddr>> = MAINNET_SEEDERS
        .iter()
        .map(|s| {
            s.to_socket_addrs()
                .map(|it| it.filter(|a| a.is_ipv4()).collect())
                .unwrap_or_default()
        })
        .collect();
    let mut out: Vec<(SocketAddr, &'static str)> = Vec::new();
    let longest = per_seed.iter().map(|v| v.len()).max().unwrap_or(0);
    for i in 0..longest {
        for (k, v) in per_seed.iter().enumerate() {
            if let Some(a) = v.get(i)
                && !out.iter().any(|(b, _)| b == a)
            {
                out.push((*a, MAINNET_SEEDERS[k]));
            }
        }
    }
    out
}

/// True for an address worth dialing: a public unicast IP (no private, loopback, link-local,
/// shared, documentation, multicast or unspecified ranges) and a nonzero port. For addresses
/// learned from peers (`Peer::get_addr`), which only the examples use: the proxy itself connects
/// to the seeders' addresses or to a fixed list.
pub fn is_public(a: &SocketAddr) -> bool {
    use std::net::IpAddr;
    if a.port() == 0 {
        return false;
    }
    match a.ip() {
        IpAddr::V4(ip) => {
            let o = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_unspecified()
                || ip.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 shared
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 benchmarking
                || o[0] >= 240)
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            // global unicast 2000::/3, minus documentation 2001:db8::/32
            (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_address_filter() {
        for ok in ["8.8.8.8:8233", "[2a02:c207::1]:8233", "188.165.37.58:8233"] {
            assert!(is_public(&ok.parse().unwrap()), "{ok}");
        }
        for bad in [
            "10.0.0.1:8233",
            "192.168.1.1:8233",
            "172.16.0.1:8233",
            "127.0.0.1:8233",
            "169.254.1.1:8233",
            "100.64.0.1:8233",
            "0.1.2.3:8233",
            "224.0.0.1:8233",
            "8.8.8.8:0",
            "[::1]:8233",
            "[fe80::1]:8233",
            "[fc00::1]:8233",
            "[2001:db8::1]:8233",
            "[::ffff:10.0.0.1]:8233",
        ] {
            assert!(!is_public(&bad.parse().unwrap()), "{bad}");
        }
    }
}

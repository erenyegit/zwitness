//! How many mainnet peers accept a connection: DNS seeders alone, and seeders plus the
//! addresses the connected peers gossip (`getaddr`).
//!
//! Usage: peer_discovery
use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use zwitness_p2p::peer::Peer;
use zwitness_p2p::seeds::{is_public, resolve_mainnet};

/// Tries all addresses (at most `par` at once); returns the peers that completed the handshake.
fn dial(addrs: Vec<SocketAddr>, par: usize) -> (Vec<Peer>, BTreeMap<String, u32>) {
    let mut peers = Vec::new();
    let mut fails: BTreeMap<String, u32> = BTreeMap::new();
    for batch in addrs.chunks(par) {
        let (tx, rx) = mpsc::channel();
        for a in batch.iter().copied() {
            let tx = tx.clone();
            thread::spawn(move || {
                let _ = tx.send((a, Peer::connect(a, Duration::from_secs(8))));
            });
        }
        drop(tx);
        for (_, r) in rx {
            match r {
                Ok(p) => peers.push(p),
                Err(e) => {
                    let s = e.to_string();
                    let k = if s.contains("fill whole buffer") || s.contains("reset by peer") {
                        "closed by peer"
                    } else if s.contains("timed out") || s.contains("Resource temporarily") {
                        "timeout"
                    } else if s.contains("refused") {
                        "refused"
                    } else if s.contains("unreachable") {
                        "unreachable"
                    } else if s.contains("not supported") || s.contains("version") {
                        "old version"
                    } else {
                        "other"
                    };
                    *fails.entry(k.to_string()).or_insert(0) += 1;
                }
            }
        }
    }
    (peers, fails)
}

fn main() {
    let t = Instant::now();
    let seeds: Vec<SocketAddr> = resolve_mainnet().into_iter().map(|(a, _)| a).collect();
    println!("[seeds] {} addresses", seeds.len());
    let (mut peers, fails) = dial(seeds.clone(), 200);
    println!("[seeds] accepted {} {fails:?}", peers.len());
    let mut learned: HashSet<SocketAddr> = HashSet::new();
    let mut raw = 0;
    for p in peers.iter_mut() {
        match p.get_addr() {
            Ok(a) => {
                raw += a.len();
                println!(
                    "[getaddr] {} ({}) -> {} addresses",
                    p.addr,
                    p.info.user_agent,
                    a.len()
                );
                learned.extend(a);
            }
            Err(e) => println!("[getaddr] {} failed: {e}", p.addr),
        }
    }
    let known: HashSet<SocketAddr> = seeds.iter().copied().collect();
    let all = learned.len();
    let new: Vec<SocketAddr> = learned
        .into_iter()
        .filter(|a| is_public(a) && !known.contains(a))
        .collect();
    let ports: BTreeMap<u16, usize> = new.iter().fold(BTreeMap::new(), |mut m, a| {
        *m.entry(a.port()).or_insert(0) += 1;
        m
    });
    println!(
        "[getaddr] {raw} entries, {all} distinct, {} new public ({} IPv4, {} IPv6), ports {:?}",
        new.len(),
        new.iter().filter(|a| a.is_ipv4()).count(),
        new.iter().filter(|a| a.is_ipv6()).count(),
        ports.iter().take(6).collect::<Vec<_>>()
    );
    let (more, fails) = dial(new, 200);
    println!("[gossip] accepted {} {fails:?}", more.len());
    let mut agents: BTreeMap<String, u32> = BTreeMap::new();
    for p in peers.iter().chain(more.iter()) {
        *agents.entry(p.info.user_agent.clone()).or_insert(0) += 1;
    }
    println!(
        "[total] {} peers accept us ({} via seeds, {} via gossip); agents {agents:?}; {:.0} s",
        peers.len() + more.len(),
        peers.len(),
        more.len(),
        t.elapsed().as_secs_f64()
    );
}

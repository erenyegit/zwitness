//! Does the full-block check get faster with more peers? Downloads block ranges from mainnet
//! peers in pieces of 64 (depth 2, like the proxy), with the peers from the DNS seeders only
//! and with the addresses those peers gossip (`getaddr`) added. Every block is checked against
//! its verified header. Headers come from the proxy's data dir (verified on load).
//!
//! cargo run --release -p zwitness-proxy --example peer_scale -- DATA_DIR
use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use zwitness_core::chain::HeaderChain;
use zwitness_core::fullblock::parse_full_block;
use zwitness_p2p::peer::Peer;
use zwitness_p2p::seeds::{is_public, resolve_mainnet};
use zwitness_proxy::store::HeaderFile;
use zwitness_proxy::{Config, Start};

fn dial(addrs: Vec<SocketAddr>) -> Vec<Peer> {
    let mut out = Vec::new();
    for batch in addrs.chunks(200) {
        let (tx, rx) = mpsc::channel();
        for a in batch.iter().copied() {
            let tx = tx.clone();
            thread::spawn(move || {
                let _ = tx.send(Peer::connect(a, Duration::from_secs(8)));
            });
        }
        drop(tx);
        out.extend(rx.into_iter().flatten());
    }
    out
}

/// Returns (peers back, bytes, seconds, blocks per peer).
fn parallel(
    chain: &Arc<HeaderChain>,
    peers: Vec<Peer>,
    first: u32,
    count: u32,
    depth: usize,
    piece: u32,
) -> (Vec<Peer>, usize, f64, Vec<(SocketAddr, u32)>) {
    let queue: Arc<Mutex<VecDeque<u32>>> = Arc::new(Mutex::new(
        (first..first + count).step_by(piece as usize).collect(),
    ));
    let t = Instant::now();
    let mut handles = Vec::new();
    for mut p in peers {
        let queue = queue.clone();
        let chain = chain.clone();
        handles.push(thread::spawn(move || {
            let (mut bytes, mut blocks) = (0, 0);
            loop {
                let Some(a) = queue.lock().unwrap().pop_front() else {
                    break;
                };
                let n = piece.min(first + count - a);
                let hs: Vec<[u8; 32]> = (a..a + n).map(|h| chain.get(h).unwrap().hash()).collect();
                match p.fetch_blocks(&hs, depth) {
                    Ok(raws) => {
                        for (i, raw) in raws.iter().enumerate() {
                            let h = a + i as u32;
                            let fb = parse_full_block(raw, h).unwrap();
                            fb.verify_against(chain.get(h).unwrap()).unwrap();
                            bytes += raw.len();
                        }
                        blocks += n;
                    }
                    Err(_) => {
                        queue.lock().unwrap().push_back(a);
                        let addr = p.addr;
                        return (None, bytes, (addr, blocks));
                    }
                }
            }
            let addr = p.addr;
            (Some(p), bytes, (addr, blocks))
        }));
    }
    let (mut back, mut bytes, mut per) = (Vec::new(), 0, Vec::new());
    for h in handles {
        let (p, b, s) = h.join().unwrap();
        bytes += b;
        per.push(s);
        back.extend(p);
    }
    let secs = t.elapsed().as_secs_f64();
    let left = queue.lock().unwrap().len();
    assert_eq!(left, 0, "pieces left undone");
    per.sort_by_key(|x| std::cmp::Reverse(x.1));
    (back, bytes, secs, per)
}

fn main() {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).expect("DATA_DIR"));
    let cfg = Config::mainnet("http://unused", Start::Nu7);
    let chain = Arc::new(
        HeaderFile::new(&dir, &cfg.checkpoint)
            .load()
            .unwrap()
            .expect("header file")
            .chain,
    );
    let seeds: Vec<SocketAddr> = resolve_mainnet().into_iter().map(|(a, _)| a).collect();
    let t = Instant::now();
    let mut seed_peers = dial(seeds.clone());
    println!(
        "[peers] seeders: {} addresses, {} accepted in {:.1} s",
        seeds.len(),
        seed_peers.len(),
        t.elapsed().as_secs_f64()
    );
    let mut learned: HashSet<SocketAddr> = HashSet::new();
    for p in seed_peers.iter_mut() {
        if let Ok(a) = p.get_addr() {
            learned.extend(a);
        }
    }
    let known: HashSet<SocketAddr> = seeds.iter().copied().collect();
    let new: Vec<SocketAddr> = learned
        .into_iter()
        .filter(|a| is_public(a) && !known.contains(a))
        .collect();
    let t = Instant::now();
    let gossip_peers = dial(new.clone());
    println!(
        "[peers] gossip: {} new public addresses, {} accepted in {:.1} s",
        new.len(),
        gossip_peers.len(),
        t.elapsed().as_secs_f64()
    );
    let tip = chain.tip_height();
    let count = 4_000;
    let mut first = tip - 100_000;
    let mut peers = seed_peers;
    peers.extend(gossip_peers);
    for round in 0..2 {
        for (depth, piece) in [(2usize, 64u32), (4, 64), (8, 128), (16, 256)] {
            let np = peers.len();
            let (back, bytes, secs, per) = parallel(
                &chain,
                std::mem::take(&mut peers),
                first,
                count,
                depth,
                piece,
            );
            println!(
                "[round {round}] depth {depth:>2} piece {piece:>3}, {np} peers: {count} blocks {first}.., {:.0} MB in {secs:.1} s = {:.1} MB/s; busiest {:?}",
                bytes as f64 / 1e6,
                bytes as f64 / 1e6 / secs,
                &per[..per.len().min(5)]
            );
            first += count;
            peers = back;
        }
    }
}

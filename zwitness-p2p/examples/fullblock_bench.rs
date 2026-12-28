//! Measures full-block download from mainnet peers, to choose how the proxy fetches them.
//!
//! Builds the verified header chain from the NU7 checkpoint, connects to several peers and
//! downloads the same block ranges with different strategies; every block is parsed and checked
//! against its verified header (txid merkle root), so the numbers include that work.
//!
//! Usage: fullblock_bench [start-height count]...   (default: 3555000 1500 3700000 1500)
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use zwitness_core::chain::HeaderChain;
use zwitness_core::fullblock::parse_full_block;
use zwitness_p2p::peer::Peer;
use zwitness_p2p::seeds::resolve_mainnet;
use zwitness_p2p::sync::{Checkpoint, bootstrap, sync_from_peer};

fn connect_peers(want: usize) -> Vec<Peer> {
    let (tx, rx) = mpsc::channel();
    for (addr, _) in resolve_mainnet() {
        let tx = tx.clone();
        thread::spawn(move || {
            let _ = tx.send(Peer::connect(addr, Duration::from_secs(8)));
        });
    }
    drop(tx);
    let mut peers = Vec::new();
    for p in rx.into_iter().flatten() {
        if peers.len() < want {
            println!(
                "[peer] {} {} start {}",
                p.addr, p.info.user_agent, p.info.start_height
            );
            peers.push(p);
        }
    }
    peers
}

/// Verifies every block against its header; returns total bytes.
fn check(chain: &HeaderChain, first: u32, raws: &[Vec<u8>]) -> usize {
    let mut bytes = 0;
    for (i, raw) in raws.iter().enumerate() {
        let h = first + i as u32;
        let fb = parse_full_block(raw, h).unwrap_or_else(|e| panic!("block {h}: {e}"));
        fb.verify_against(chain.get(h).unwrap())
            .unwrap_or_else(|e| panic!("block {h}: {e}"));
        bytes += raw.len();
    }
    bytes
}

fn report(name: &str, blocks: usize, bytes: usize, t: Duration) {
    println!(
        "[bench] {name:<34} {blocks} blocks, {:.1} MB in {:>6.2} s: {:>6.0} blocks/s, {:>5.2} MB/s",
        bytes as f64 / 1e6,
        t.as_secs_f64(),
        blocks as f64 / t.as_secs_f64(),
        bytes as f64 / 1e6 / t.as_secs_f64()
    );
}

/// Splits `first..first+count` into pieces of `piece` blocks, fetched by all `peers` in parallel
/// (each peer takes the next piece when done), `depth` requests outstanding per peer.
fn parallel(
    chain: &Arc<HeaderChain>,
    peers: Vec<Peer>,
    first: u32,
    count: u32,
    piece: u32,
    depth: usize,
) -> (Vec<Peer>, usize, Duration) {
    let queue: Arc<Mutex<VecDeque<u32>>> = Arc::new(Mutex::new(
        (first..first + count).step_by(piece as usize).collect(),
    ));
    let t = Instant::now();
    let mut handles = Vec::new();
    for mut p in peers {
        let queue = queue.clone();
        let chain = chain.clone();
        handles.push(thread::spawn(move || {
            let mut bytes = 0;
            loop {
                let Some(a) = queue.lock().unwrap().pop_front() else {
                    break;
                };
                let n = piece.min(first + count - a);
                let hashes: Vec<[u8; 32]> =
                    (a..a + n).map(|h| chain.get(h).unwrap().hash()).collect();
                match p.fetch_blocks(&hashes, depth) {
                    Ok(raws) => bytes += check(&chain, a, &raws),
                    Err(e) => {
                        println!(
                            "[bench] peer {} failed at {a}: {e}; piece goes back",
                            p.addr
                        );
                        queue.lock().unwrap().push_back(a);
                        return (None, bytes);
                    }
                }
            }
            (Some(p), bytes)
        }));
    }
    let mut back = Vec::new();
    let mut bytes = 0;
    for h in handles {
        let (p, b) = h.join().unwrap();
        bytes += b;
        back.extend(p);
    }
    let left = queue.lock().unwrap().len();
    assert_eq!(left, 0, "pieces left undone (all peers failed)");
    (back, bytes, t.elapsed())
}

fn main() {
    let args: Vec<u32> = std::env::args()
        .skip(1)
        .map(|a| a.parse().unwrap())
        .collect();
    let ranges: Vec<(u32, u32)> = if args.is_empty() {
        vec![(3_555_000, 1500), (3_700_000, 1500)]
    } else {
        args.chunks(2).map(|c| (c[0], c[1])).collect()
    };
    let mut peers = connect_peers(8);
    assert!(!peers.is_empty(), "no peers");
    let cp = Checkpoint::mainnet_nu7();
    let t = Instant::now();
    let mut chain = bootstrap(&mut peers[0], &cp).expect("bootstrap");
    sync_from_peer(&mut peers[0], &mut chain).expect("sync");
    println!(
        "[headers] verified up to {} in {:.1} s",
        chain.tip_height(),
        t.elapsed().as_secs_f64()
    );
    let chain = Arc::new(chain);

    for (first, count) in ranges {
        println!("[range] {first}..{}", first + count - 1);
        // 1. one peer, one getdata at a time (what the proxy did)
        let p = &mut peers[0];
        let t = Instant::now();
        let mut bytes = 0;
        let span = count.min(400);
        for a in (first..first + span).step_by(16) {
            let n = 16.min(first + span - a);
            let hs: Vec<[u8; 32]> = (a..a + n).map(|h| chain.get(h).unwrap().hash()).collect();
            bytes += check(&chain, a, &p.get_blocks(&hs).unwrap());
        }
        report(
            "1 peer, sequential (first 400)",
            span as usize,
            bytes,
            t.elapsed(),
        );
        // 2. one peer, pipelined
        for depth in [2, 4] {
            let p = &mut peers[0];
            let t = Instant::now();
            let hs: Vec<[u8; 32]> = (first..first + span)
                .map(|h| chain.get(h).unwrap().hash())
                .collect();
            let b = check(&chain, first, &p.fetch_blocks(&hs, depth).unwrap());
            report(
                &format!("1 peer, depth {depth} (first 400)"),
                span as usize,
                b,
                t.elapsed(),
            );
        }
        // 3. all peers in parallel
        for (n, depth) in [(4, 1), (4, 2), (8, 2), (8, 3)] {
            if peers.len() < n {
                continue;
            }
            let rest = peers.split_off(n);
            let (mut back, b, t) = parallel(&chain, peers, first, count, 64, depth);
            back.extend(rest);
            peers = back;
            report(
                &format!("{n} peers, depth {depth}, pieces of 64"),
                count as usize,
                b,
                t,
            );
            if peers.is_empty() {
                println!("[bench] all peers lost");
                return;
            }
        }
    }
}

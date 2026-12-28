//! Live run on mainnet: discover peers, sync verified headers from the NU8 checkpoint to the tip,
//! compare tips across peers, download recent full blocks from a different peer and verify them.
//!
//! Usage: p2p_live [research-headers.txt] [out-tips.txt]
use std::fs;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use zwitness_core::fullblock::parse_full_block;
use zwitness_p2p::peer::Peer;
use zwitness_p2p::seeds::resolve_mainnet;
use zwitness_p2p::sync::{Checkpoint, bootstrap, compare_with_peer, sync_from_peer};

fn display(h: [u8; 32]) -> String {
    let mut r = h;
    r.reverse();
    hex::encode(r)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let t0 = Instant::now();
    let cands = resolve_mainnet();
    println!(
        "[seeds] {} IPv4 candidates from {} seeders",
        cands.len(),
        zwitness_p2p::seeds::MAINNET_SEEDERS.len()
    );

    // connect in parallel, keep the first 5 that complete the handshake
    let (tx, rx) = mpsc::channel();
    for (addr, seed) in cands.iter().cloned() {
        let tx = tx.clone();
        thread::spawn(move || {
            let r = Peer::connect(addr, Duration::from_secs(8));
            let _ = tx.send((addr, seed, r));
        });
    }
    drop(tx);
    let mut peers: Vec<Peer> = Vec::new();
    let (mut failed, mut old) = (0, 0);
    let mut reasons: std::collections::BTreeMap<&str, u32> = Default::default();
    for (addr, seed, r) in rx {
        match r {
            Ok(p) if peers.len() < 5 => {
                println!(
                    "[peer] {addr} via {seed}: {} version {} start height {}",
                    p.info.user_agent, p.info.version, p.info.start_height
                );
                peers.push(p);
            }
            Ok(_) => {}
            Err(zwitness_core::Error::Unsupported(_)) => old += 1,
            Err(e) => {
                failed += 1;
                let s = e.to_string();
                let kind = if s.contains("fill whole buffer") || s.contains("reset by peer") {
                    "closed by peer after our version"
                } else if s.contains("timed out")
                    || s.contains("timeout")
                    || s.contains("Resource temporarily")
                {
                    "timeout"
                } else if s.contains("refused") {
                    "connection refused"
                } else if s.contains("unreachable") {
                    "unreachable"
                } else {
                    println!("[peer] {addr} via {seed}: failed: {s}");
                    "other"
                };
                *reasons.entry(kind).or_insert(0) += 1;
            }
        }
    }
    println!(
        "[peer] connected {}, refused as too old {old}, failed {failed} {reasons:?}",
        peers.len()
    );
    assert!(peers.len() >= 2, "need at least two peers");

    // headers from peer 0
    let t = Instant::now();
    let cp = Checkpoint::mainnet_nu8();
    let mut chain = bootstrap(&mut peers[0], &cp).expect("bootstrap");
    let r = sync_from_peer(&mut peers[0], &mut chain).expect("sync");
    println!(
        "[sync] from {}: checkpoint {} -> tip {} ({} headers verified after bootstrap) in {:.1?}",
        peers[0].addr,
        cp.height,
        chain.tip_height(),
        r.added,
        t.elapsed()
    );

    // let every other peer offer anything newer or competing, then compare views
    for p in peers.iter_mut().skip(1) {
        match sync_from_peer(p, &mut chain) {
            Ok(r) => println!(
                "[sync] from {}: +{} headers, reorg {:?}, weaker branch {:?}",
                p.addr, r.added, r.reorg, r.rejected_weaker_branch
            ),
            Err(e) => println!("[sync] from {}: ERROR {e}", p.addr),
        }
    }
    for p in peers.iter_mut() {
        let view = compare_with_peer(p, &chain).map_err(|e| e.to_string());
        println!("[view] {}: {view:?}", p.addr);
    }
    println!(
        "[tip] height {} hash {}",
        chain.tip_height(),
        display(chain.tip().hash())
    );

    // double check against the independent research capture
    if let Some(path) = args.get(1) {
        let (mut same, mut diff, mut n) = (0, 0, 0);
        for l in fs::read_to_string(path).unwrap().lines() {
            let p: Vec<&str> = l.split(' ').collect();
            let h: u32 = p[0].parse().unwrap();
            if let Some(hd) = chain.get(h) {
                n += 1;
                if display(hd.hash()) == p[1] {
                    same += 1
                } else {
                    diff += 1
                }
            }
        }
        println!("[double-check] vs research headers: {same}/{n} hashes equal, {diff} differ");
    }

    // recent full blocks from a different peer than the header source
    let tip = chain.tip_height();
    let src = &mut peers[1];
    let (mut ok, mut bytes, mut txs) = (0, 0, 0);
    for h in tip.saturating_sub(5)..=tip {
        let hd = chain.get(h).unwrap();
        match src.get_block(hd.hash()).and_then(|raw| {
            bytes += raw.len();
            let fb = parse_full_block(&raw, h)?;
            fb.verify_against(hd)?;
            txs += fb.txs.len();
            Ok(())
        }) {
            Ok(()) => ok += 1,
            Err(e) => println!("[block] {h}: {e}"),
        }
    }
    println!(
        "[block] {ok}/6 recent full blocks from {} verified against the header chain ({txs} txs, {bytes} bytes)",
        src.addr
    );

    if let Some(out) = args.get(2) {
        let lines: Vec<String> = (tip.saturating_sub(19)..=tip)
            .map(|h| format!("{h} {}", display(chain.get(h).unwrap().hash())))
            .collect();
        fs::write(out, lines.join("\n") + "\n").unwrap();
    }
    println!("[done] in {:.1?}", t0.elapsed());
}

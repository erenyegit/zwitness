//! Which transaction versions and bundle shapes occur on mainnet in the verified range.
//! Fetches sample block ranges from P2P peers (checked against the verified headers from the
//! data dir) and counts transactions by version and shape.
//!
//! cargo run --release -p zwitness-proxy --example tx_survey -- DATA_DIR [first count]...
use std::collections::BTreeMap;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use zwitness_core::fullblock::parse_full_block;
use zwitness_p2p::peer::Peer;
use zwitness_p2p::seeds::resolve_mainnet;
use zwitness_proxy::store::HeaderFile;
use zwitness_proxy::{Config, Start};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let dir = std::path::PathBuf::from(&a[1]);
    let ranges: Vec<(u32, u32)> = a[2..]
        .chunks(2)
        .map(|c| (c[0].parse().unwrap(), c[1].parse().unwrap()))
        .collect();
    let cfg = Config::mainnet("http://unused", Start::Nu7);
    let chain = HeaderFile::new(&dir, &cfg.checkpoint)
        .load()
        .unwrap()
        .expect("header file")
        .chain;
    let (tx, rx) = mpsc::channel();
    for (addr, _) in resolve_mainnet() {
        let tx = tx.clone();
        thread::spawn(move || {
            let _ = tx.send(Peer::connect(addr, Duration::from_secs(8)));
        });
    }
    drop(tx);
    let mut peers: Vec<Peer> = rx.into_iter().flatten().collect();
    assert!(!peers.is_empty());
    let mut counts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for (first, n) in ranges {
        let mut h = first;
        while h < first + n {
            let k = 16.min(first + n - h);
            let hashes: Vec<[u8; 32]> = (h..h + k).map(|x| chain.get(x).unwrap().hash()).collect();
            let raws = loop {
                match peers[0].fetch_blocks(&hashes, 2) {
                    Ok(r) => break r,
                    Err(_) => {
                        peers.remove(0);
                        assert!(!peers.is_empty(), "no peers left");
                    }
                }
            };
            for (i, raw) in raws.iter().enumerate() {
                let x = h + i as u32;
                let fb = parse_full_block(raw, x).unwrap();
                fb.verify_against(chain.get(x).unwrap()).unwrap();
                for t in &fb.txs {
                    let tb = t.transparent_bundle();
                    let shape = format!(
                        "{}{:?} t{}{}{}{} s{}/{} o{} i{} cb{} unk{}",
                        if x >= 3_685_000 { "nu8 " } else { "nu7 " },
                        t.version(),
                        tb.map_or("-".into(), |b| format!(
                            "{}/{}",
                            b.vin().len().min(2),
                            b.vout().len().min(2)
                        )),
                        if tb.is_some_and(|b| !b.pq_inputs().is_empty()) {
                            " pqin"
                        } else {
                            ""
                        },
                        if tb.is_some_and(|b| !b.pq_outputs().is_empty()) {
                            " pqout"
                        } else {
                            ""
                        },
                        if tb.is_some_and(
                            |b| b.vin().len() == 1 && *b.vin()[0].prevout().hash() == [0u8; 32]
                        ) {
                            " nullin"
                        } else {
                            ""
                        },
                        t.sapling_bundle()
                            .map_or(0, |b| b.shielded_spends().len().min(1)),
                        t.sapling_bundle()
                            .map_or(0, |b| b.shielded_outputs().len().min(1)),
                        t.orchard_bundle().map_or(0, |b| b.actions().len().min(1)),
                        t.ironwood_bundle().map_or(0, |b| b.actions().len().min(1)),
                        t.coinbase_bundle().is_some() as u8,
                        t.uninterpreted_bundles().len(),
                    );
                    let e = counts.entry(shape).or_insert((0, 0));
                    e.0 += 1;
                }
            }
            h += k;
        }
    }
    for (k, (n, _)) in &counts {
        println!("{n:>7}  {k}");
    }
}

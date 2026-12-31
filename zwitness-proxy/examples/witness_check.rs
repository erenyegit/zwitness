//! Checks transaction digest witnesses on real blocks: compact blocks from the data dir (as
//! upstream served them), full blocks from P2P peers (checked against the verified headers).
//! For every block: `compare_compact` passes, `block_witness` gives a witness, the witness
//! round-trips through its encoding, `check_block_witness` passes, the header digest equals the
//! library's, and changing any compact field that `compare_compact` compares makes the check
//! fail. With `--dump DIR`, writes the smallest block of each transaction shape (raw full block
//! and compact block) to DIR, for tests.
//!
//! Fetches from one peer at a time (the next one after an error), so it is slow; meant for
//! sample ranges. Results 2026-12-26: 10,000 sample blocks (24,237 txs, v5/v6/v7) and the
//! first 40,000 NU7 blocks (142,504 txs): every block had a witness, every change caught. One
//! earlier run over the whole range stalled after about 15 minutes with no data arriving from
//! its peer; the 40,000-block rerun did not stall, cause not found.
//!
//! cargo run --release -p zwitness-proxy --example witness_check -- DATA_DIR [--dump DIR] [first count]...
use std::collections::BTreeMap;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use prost::Message;
use zwitness_core::compact::CompactBlock;
use zwitness_core::fullblock::{compare_compact, parse_full_block};
use zwitness_core::txwitness::{block_witness, check_block_witness, decode_block, encode_block};
use zwitness_p2p::peer::Peer;
use zwitness_p2p::seeds::resolve_mainnet;
use zwitness_proxy::store::{BlockFile, HeaderFile};
use zwitness_proxy::{Config, Start};

fn acts_of(
    t: &mut zwitness_core::compact::CompactTx,
    ironwood: bool,
) -> Option<&mut Vec<zwitness_core::compact::CompactOrchardAction>> {
    let a = if ironwood {
        &mut t.ironwood_actions
    } else {
        &mut t.actions
    };
    (!a.is_empty()).then_some(a)
}

/// Every way of changing one compact field that `compare_compact` would notice, applied to the
/// first transaction that has the field.
fn mutations(cb: &CompactBlock) -> Vec<(&'static str, CompactBlock)> {
    let mut out = Vec::new();
    let mut m = |what: &'static str, f: &dyn Fn(&mut CompactBlock) -> bool| {
        let mut c = cb.clone();
        if f(&mut c) {
            out.push((what, c));
        }
    };
    fn first<T>(
        cb: &mut CompactBlock,
        pick: impl Fn(&mut zwitness_core::compact::CompactTx) -> Option<&mut T>,
    ) -> Option<&mut T> {
        cb.vtx.iter_mut().find_map(pick)
    }
    m("txid", &|c| {
        first(c, |t| Some(&mut t.txid)).map(|v| v[0] ^= 1).is_some()
    });
    m("sapling nf", &|c| {
        first(c, |t| t.spends.first_mut())
            .map(|s| s.nf[31] ^= 1)
            .is_some()
    });
    m("sapling cmu", &|c| {
        first(c, |t| t.outputs.first_mut())
            .map(|o| o.cmu[5] ^= 1)
            .is_some()
    });
    m("sapling epk", &|c| {
        first(c, |t| t.outputs.first_mut())
            .map(|o| o.ephemeral_key[0] ^= 1)
            .is_some()
    });
    m("sapling ct", &|c| {
        first(c, |t| t.outputs.first_mut())
            .map(|o| o.ciphertext[51] ^= 1)
            .is_some()
    });
    m("sapling spend dropped", &|c| {
        first(c, |t| (!t.spends.is_empty()).then_some(&mut t.spends))
            .map(|s| s.pop())
            .is_some()
    });
    m("sapling output dropped", &|c| {
        first(c, |t| (!t.outputs.is_empty()).then_some(&mut t.outputs))
            .map(|s| s.pop())
            .is_some()
    });
    for (pool, iw) in [("orchard", false), ("ironwood", true)] {
        let name = |f: &'static str| -> &'static str {
            match (pool, f) {
                ("orchard", "nf") => "orchard nf",
                ("orchard", "cmx") => "orchard cmx",
                ("orchard", "epk") => "orchard epk",
                ("orchard", "ct") => "orchard ct",
                ("orchard", "drop") => "orchard action dropped",
                ("ironwood", "nf") => "ironwood nf",
                ("ironwood", "cmx") => "ironwood cmx",
                ("ironwood", "epk") => "ironwood epk",
                ("ironwood", "ct") => "ironwood ct",
                _ => "ironwood action dropped",
            }
        };
        m(name("nf"), &|c| {
            first(c, |t| acts_of(t, iw))
                .map(|a| a[0].nullifier[1] ^= 1)
                .is_some()
        });
        m(name("cmx"), &|c| {
            first(c, |t| acts_of(t, iw))
                .map(|a| a[0].cmx[2] ^= 1)
                .is_some()
        });
        m(name("epk"), &|c| {
            first(c, |t| acts_of(t, iw))
                .map(|a| a[0].ephemeral_key[3] ^= 1)
                .is_some()
        });
        m(name("ct"), &|c| {
            first(c, |t| acts_of(t, iw))
                .map(|a| a[0].ciphertext[0] ^= 1)
                .is_some()
        });
        m(name("drop"), &|c| {
            first(c, |t| acts_of(t, iw)).map(|a| a.pop()).is_some()
        });
    }
    m("vin txid", &|c| {
        first(c, |t| t.vin.first_mut())
            .map(|i| i.prevout_txid[9] ^= 1)
            .is_some()
    });
    m("vin index", &|c| {
        first(c, |t| t.vin.first_mut())
            .map(|i| i.prevout_index ^= 1)
            .is_some()
    });
    m("vin dropped", &|c| {
        first(c, |t| (!t.vin.is_empty()).then_some(&mut t.vin))
            .map(|v| v.pop())
            .is_some()
    });
    m("vin added", &|c| {
        let i = zwitness_core::compact::CompactTxIn {
            prevout_txid: vec![7; 32],
            prevout_index: 1,
        };
        first(c, |t| Some(&mut t.vin))
            .map(|v| v.push(i.clone()))
            .is_some()
    });
    m("vout value", &|c| {
        first(c, |t| t.vout.first_mut())
            .map(|o| o.value ^= 1)
            .is_some()
    });
    m("vout script", &|c| {
        first(c, |t| {
            t.vout.iter_mut().find(|o| !o.script_pub_key.is_empty())
        })
        .map(|o| o.script_pub_key[0] ^= 1)
        .is_some()
    });
    m("vout script longer", &|c| {
        first(c, |t| t.vout.first_mut())
            .map(|o| o.script_pub_key.push(0))
            .is_some()
    });
    m("vout dropped", &|c| {
        first(c, |t| (!t.vout.is_empty()).then_some(&mut t.vout))
            .map(|v| v.pop())
            .is_some()
    });
    m("tx swapped", &|c| {
        if c.vtx.len() < 2 {
            return false;
        }
        c.vtx.swap(0, 1);
        true
    });
    out
}

fn main() {
    let mut a: Vec<String> = std::env::args().skip(1).collect();
    let dir = std::path::PathBuf::from(a.remove(0));
    let dump = a.iter().position(|x| x == "--dump").map(|i| {
        a.remove(i);
        std::path::PathBuf::from(a.remove(i))
    });
    let ranges: Vec<(u32, u32)> = a
        .chunks(2)
        .map(|c| (c[0].parse().unwrap(), c[1].parse().unwrap()))
        .collect();
    let cfg = Config::mainnet("http://unused", Start::Nu7);
    let chain = HeaderFile::new(&dir, &cfg.checkpoint)
        .load()
        .unwrap()
        .expect("header file")
        .chain;
    let start = cfg.start_height();
    let blocks: Vec<CompactBlock> = BlockFile::new(&dir, start)
        .load()
        .unwrap()
        .expect("block file")
        .blocks
        .iter()
        .map(|b| b.open())
        .collect();
    eprintln!("{} compact blocks from {start}", blocks.len());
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

    let (mut nblocks, mut ntx, mut wbytes, mut no_witness) = (0u64, 0u64, 0u64, 0u64);
    let mut check_time = Duration::ZERO;
    let mut caught: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
    let mut failures = 0u64;
    // shape -> (raw size, height, raw full block)
    let mut smallest: BTreeMap<String, (usize, u32, Vec<u8>)> = BTreeMap::new();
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
                let cb = &blocks[(x - start) as usize];
                assert_eq!(cb.height, x as u64);
                let fb = parse_full_block(raw, x).unwrap();
                fb.verify_against(chain.get(x).unwrap()).unwrap();
                compare_compact(cb, &fb).unwrap();
                nblocks += 1;
                ntx += fb.txs.len() as u64;
                let Some(w) = block_witness(cb, &fb) else {
                    no_witness += 1;
                    eprintln!("no witness for block {x}");
                    failures += 1;
                    continue;
                };
                wbytes += w.len() as u64;
                let ws = decode_block(&w).unwrap();
                assert_eq!(encode_block(&ws), w, "re-encoding at {x}");
                for (tx, tw) in fb.txs.iter().zip(&ws) {
                    let lib = tx.txid_digests(&()).unwrap();
                    assert_eq!(
                        lib.header_digest().as_bytes(),
                        tw.header,
                        "header digest at {x}"
                    );
                    let shape = format!(
                        "v{} t{}{}{} s{}{} o{} i{} cb{}",
                        tw.version,
                        tw.transparent.is_some() as u8,
                        if tw.transparent.as_ref().is_some_and(|t| t.null_input) {
                            "n"
                        } else {
                            ""
                        },
                        if tw
                            .transparent
                            .as_ref()
                            .is_some_and(|t| t.lock_time.is_some())
                        {
                            "l"
                        } else {
                            ""
                        },
                        tw.sapling_spends.is_some() as u8,
                        tw.sapling_outputs.is_some() as u8,
                        tw.orchard.is_some() as u8,
                        tw.ironwood.is_some() as u8,
                        tw.coinbase.is_some() as u8,
                    );
                    if smallest.get(&shape).is_none_or(|s| raw.len() < s.0) {
                        smallest.insert(shape, (raw.len(), x, raw.clone()));
                    }
                }
                let t0 = Instant::now();
                check_block_witness(cb, x, &w).unwrap();
                check_time += t0.elapsed();
                for (what, bad) in mutations(cb) {
                    let e = caught.entry(what).or_default();
                    e.1 += 1;
                    // a change that `compare_compact` misses is not expected to be caught either
                    let full_sees = compare_compact(&bad, &fb).is_err();
                    if check_block_witness(&bad, x, &w).is_err() {
                        e.0 += 1;
                    } else if full_sees {
                        eprintln!("NOT CAUGHT at {x}: {what}");
                        failures += 1;
                    }
                }
            }
            h += k;
            if (h - first) % 2000 < k {
                eprintln!("[progress] {h} ({nblocks} blocks, peer {})", peers[0].addr);
            }
        }
    }
    println!(
        "{nblocks} blocks, {ntx} txs, {no_witness} without witness; witness {:.1} MB ({:.0} B/tx); check {:.2} s ({:.1} us/tx)",
        wbytes as f64 / 1e6,
        wbytes as f64 / ntx.max(1) as f64,
        check_time.as_secs_f64(),
        check_time.as_secs_f64() * 1e6 / ntx.max(1) as f64
    );
    for (what, (c, t)) in &caught {
        println!("  mutation {what:<24} caught {c}/{t}");
    }
    for (shape, (size, x, _)) in &smallest {
        println!("  shape {shape:<28} smallest block {x} ({size} bytes)");
    }
    if let Some(d) = dump {
        std::fs::create_dir_all(&d).unwrap();
        let mut done = std::collections::BTreeSet::new();
        for (_, x, raw) in smallest.values() {
            if done.insert(*x) {
                std::fs::write(d.join(format!("{x}.block")), raw).unwrap();
                std::fs::write(
                    d.join(format!("{x}.compact")),
                    blocks[(x - start) as usize].encode_to_vec(),
                )
                .unwrap();
            }
        }
        println!("{} blocks written to {}", done.len(), d.display());
    }
    if failures > 0 {
        eprintln!("{failures} FAILURES");
        std::process::exit(1);
    }
}

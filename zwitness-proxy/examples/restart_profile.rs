//! Where the time of a restart goes, on a real data dir (stop the proxy first; a damaged tail of
//! the files is cut like on a proxy start): reading and re-verifying the headers, reading the
//! blocks, then appending every block to the note trees and the history the way the syncer does
//! (runs of up to 1000 blocks), split into commitment appends, frontier roots (per pool) and
//! history leaves. Repeats the appends for each thread count given.
//!
//! cargo run --release -p zwitness-proxy --example restart_profile -- DATA_DIR [threads]... [--compare]
//!
//! With `--compare`, every block is also appended alone with `EpochHistory::append` (leaf by
//! leaf, one thread; slow), and each block's roots, tree sizes and completed subtrees, and the
//! history roots, must be the same.
use std::time::{Duration, Instant};

use zwitness_core::compact::CompactBlock;
use zwitness_core::header::BlockHeader;
use zwitness_core::history::{AppendTiming, EpochHistory};
use zwitness_core::params::branch_id_at;
use zwitness_core::util::verify_threads;
use zwitness_proxy::store::{BlockFile, HeaderFile};
use zwitness_proxy::{Config, Start};

fn add(a: &mut AppendTiming, b: AppendTiming) {
    a.commitments += b.commitments;
    a.roots += b.roots;
    a.history += b.history;
    for k in 0..3 {
        a.root_jobs[k] += b.root_jobs[k];
        a.root_cpu[k] += b.root_cpu[k];
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = std::path::PathBuf::from(args.next().expect("DATA_DIR"));
    let rest: Vec<String> = args.collect();
    let compare = rest.iter().any(|a| a == "--compare");
    let threads: Vec<usize> = {
        let t: Vec<usize> = rest
            .iter()
            .filter(|a| *a != "--compare")
            .map(|a| a.parse().unwrap())
            .collect();
        if t.is_empty() {
            vec![verify_threads()]
        } else {
            t
        }
    };
    let cfg = Config::mainnet("http://unused", Start::Nu7);
    let start = cfg.start_height();
    let t = Instant::now();
    let chain = HeaderFile::new(&dir, &cfg.checkpoint)
        .load()
        .unwrap()
        .expect("header file")
        .chain;
    println!(
        "headers: {} read and verified again in {:.1} s",
        chain.tip_height(),
        t.elapsed().as_secs_f64()
    );
    let t = Instant::now();
    let l = BlockFile::new(&dir, start)
        .load()
        .unwrap()
        .expect("block file");
    let blocks: Vec<CompactBlock> = l.blocks.iter().map(|b| b.open()).collect();
    println!(
        "blocks: {} read in {:.1} s",
        blocks.len(),
        t.elapsed().as_secs_f64()
    );
    let ts = l.start_tree;
    let (mut outs, mut acts, mut iacts) = (0u64, 0u64, 0u64);
    for b in &blocks {
        for tx in &b.vtx {
            outs += tx.outputs.len() as u64;
            acts += tx.actions.len() as u64;
            iacts += tx.ironwood_actions.len() as u64;
        }
    }
    println!("leaves: sapling {outs}, orchard {acts}, ironwood {iacts}");
    for n in threads {
        let mut h =
            EpochHistory::new_epoch(start, &ts.sapling_tree, &ts.orchard_tree, &ts.ironwood_tree)
                .unwrap();
        let mut total = AppendTiming::default();
        let mut seq = compare.then(|| {
            EpochHistory::new_epoch(start, &ts.sapling_tree, &ts.orchard_tree, &ts.ironwood_tree)
                .unwrap()
        });
        let (mut compared, mut subtrees) = (0u64, 0usize);
        let mut busy = Duration::ZERO;
        let t = Instant::now();
        let mut i = 0;
        while i < blocks.len() {
            if h.at_epoch_end() {
                add(&mut total, h.append_timing());
                h = h.next_epoch().unwrap();
                if let Some(q) = seq.as_mut() {
                    *q = q.next_epoch().unwrap();
                }
            }
            let branch = branch_id_at(start + i as u32);
            let mut refs: Vec<(u32, &BlockHeader, &CompactBlock)> = Vec::new();
            while i < blocks.len() && refs.len() < 1000 {
                let x = start + i as u32;
                if branch_id_at(x) != branch {
                    break;
                }
                refs.push((x, chain.get(x).unwrap(), &blocks[i]));
                i += 1;
            }
            let tb = Instant::now();
            let (res, err) = h.append_many(&refs, n);
            busy += tb.elapsed();
            assert!(err.is_none(), "{err:?}");
            if let Some(q) = seq.as_mut() {
                assert_eq!(res.len(), refs.len());
                for (a, (x, hd, cb)) in res.iter().zip(&refs) {
                    let roots = q.append(*x, hd, cb).unwrap();
                    assert_eq!(a.roots, roots, "roots at {x}");
                    assert_eq!(a.sizes, q.tree_sizes(), "sizes at {x}");
                    assert_eq!(&a.completed, q.completed_subtrees(), "subtrees at {x}");
                    subtrees += a.completed.iter().map(Vec::len).sum::<usize>();
                    compared += 1;
                }
                let last = refs.last().unwrap().0;
                assert_eq!(
                    h.history_root(),
                    q.history_root(),
                    "history root after {last}"
                );
            }
        }
        add(&mut total, h.append_timing());
        let s = |d: Duration| d.as_secs_f64();
        if compare {
            println!(
                "compared with appending one block at a time: {compared} blocks, {subtrees} completed subtrees, all equal"
            );
        }
        let per = |k: usize| 1e3 * s(total.root_cpu[k]) / total.root_jobs[k].max(1) as f64;
        println!(
            "{n} threads: append_many {:.1} s (wall {:.1} s) = commitments {:.1} s + roots {:.1} s + history {:.1} s",
            s(busy),
            s(t.elapsed()),
            s(total.commitments),
            s(total.roots),
            s(total.history)
        );
        println!(
            "  root jobs: sapling {} ({:.1} s cpu, {:.2} ms each), orchard {} ({:.1} s, {:.2} ms), ironwood {} ({:.1} s, {:.2} ms)",
            total.root_jobs[0],
            s(total.root_cpu[0]),
            per(0),
            total.root_jobs[1],
            s(total.root_cpu[1]),
            per(1),
            total.root_jobs[2],
            s(total.root_cpu[2]),
            per(2)
        );
    }
}

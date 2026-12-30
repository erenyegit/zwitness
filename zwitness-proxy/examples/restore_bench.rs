//! Restoring the history from a mark versus rebuilding it, on a real data dir (stop the proxy
//! first; a damaged tail of the files is cut like on a proxy start).
//!
//! cargo run --release -p zwitness-proxy --example restore_bench -- DATA_DIR
//!
//! Appends every stored block from the starting tree state (the full rebuild), taking marks the
//! way the syncer does (after each run of up to 1000 blocks) and recording the history root at
//! a few heights; then restores the history at those heights from the newest mark below and
//! checks it equals the recorded state.

use std::time::Instant;

use zwitness_core::compact::CompactBlock;
use zwitness_core::header::BlockHeader;
use zwitness_core::history::{EpochHistory, TreeMark, TreeRoots};
use zwitness_core::params::{branch_id_at, epoch_start};
use zwitness_core::util::verify_threads;
use zwitness_proxy::store::{BlockFile, HeaderFile};
use zwitness_proxy::{Config, Start};

fn main() {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).expect("DATA_DIR"));
    let cfg = Config::mainnet("http://unused", Start::Nu7);
    let start = cfg.start_height();
    let t = Instant::now();
    let chain = HeaderFile::new(&dir, &cfg.checkpoint)
        .load()
        .unwrap()
        .expect("header file")
        .chain;
    let l = BlockFile::new(&dir, start)
        .load()
        .unwrap()
        .expect("block file");
    let blocks = l.blocks;
    // open for the rebuild only; the restore opens each block itself, as the proxy does
    let open: Vec<CompactBlock> = blocks.iter().map(|b| b.open()).collect();
    let tip = start + blocks.len() as u32 - 1;
    assert!(chain.tip_height() >= tip);
    println!(
        "{} blocks {start}..={tip} and their headers loaded in {:.1} s",
        blocks.len(),
        t.elapsed().as_secs_f64()
    );
    let ts = l.start_tree;
    // the last two: inside the NU7 epoch and its last block (the NU8 boundary)
    let points = [tip, tip - 1, tip - 700, tip - 20_000, 3_600_000, 3_684_999];
    let mut h =
        EpochHistory::new_epoch(start, &ts.sapling_tree, &ts.orchard_tree, &ts.ironwood_tree)
            .unwrap();
    let mut marks: Vec<TreeMark> = vec![h.mark()];
    let mut roots: Vec<TreeRoots> = Vec::with_capacity(blocks.len());
    let mut at_points = Vec::new();
    let t = Instant::now();
    let mut i = 0;
    while i < blocks.len() {
        if h.at_epoch_end() {
            h = h.next_epoch().unwrap();
            marks = vec![h.mark()];
        }
        let branch = branch_id_at(start + i as u32);
        let mut refs: Vec<(u32, &BlockHeader, &CompactBlock)> = Vec::new();
        while i < blocks.len() && refs.len() < 1000 {
            let x = start + i as u32;
            if branch_id_at(x) != branch {
                break;
            }
            refs.push((x, chain.get(x).unwrap(), &open[i]));
            i += 1;
            if points.contains(&x) {
                break; // end the run here to record the state at this height
            }
        }
        let (res, err) = h.append_many(&refs, verify_threads());
        assert!(err.is_none(), "{err:?}");
        roots.extend(res.iter().map(|a| a.roots));
        marks.push(h.mark());
        let x = start + i as u32 - 1;
        if points.contains(&x) {
            at_points.push((x, h.history_root(), h.tree_sizes(), marks.clone()));
        }
    }
    println!(
        "full rebuild (every root computed, {} threads): {:.1} s",
        verify_threads(),
        t.elapsed().as_secs_f64()
    );
    for (to, root, sizes, marks_then) in at_points {
        // what the syncer has after dropping the blocks above `to`: marks at or below it
        for skip_newest in [false, true] {
            let usable: Vec<&TreeMark> = marks_then
                .iter()
                .filter(|m| m.height() <= to && m.height() + 1 >= epoch_start(to))
                .collect();
            let mark = if skip_newest && usable.len() > 1 {
                usable[usable.len() - 2]
            } else {
                usable[usable.len() - 1]
            };
            let es = epoch_start(to);
            let leaves = (es..to + 1).map(|x| {
                let k = (x - start) as usize;
                (x, chain.get(x).unwrap(), blocks[k].open(), roots[k])
            });
            let t = Instant::now();
            let r = EpochHistory::restore(es, mark, leaves).unwrap();
            let secs = t.elapsed().as_secs_f64();
            let same = r.history_root() == root && r.tree_sizes() == sizes;
            println!(
                "restore to {to} from the mark after {} ({} blocks appended again, {} history leaves): {:.3} s, equal to the rebuild: {same}",
                mark.height(),
                to - mark.height(),
                to + 1 - es,
                secs
            );
            assert!(same);
        }
    }
}

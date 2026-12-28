//! Measures what a full-block check holds for the blocks it compares: deep copies of every
//! unchecked `CompactBlock` in the range (before) or shared references (now). This is the extra
//! resident memory of the copies alone, not the proxy's total or peak memory under load. Reads a block
//! file read-only (no `BlockFile::load`, which may cut a damaged tail).
//!
//! Usage: clone_cost <blocks-file>

use std::sync::Arc;

use prost::Message as _;
use zwitness_core::compact::CompactBlock;

/// Resident and peak resident memory of this process, in MiB.
fn rss() -> (f64, f64) {
    let s = std::fs::read_to_string("/proc/self/status").unwrap();
    let kb = |k: &str| -> f64 {
        s.lines()
            .find_map(|l| l.strip_prefix(k))
            .unwrap()
            .trim()
            .trim_end_matches("kB")
            .trim()
            .parse::<f64>()
            .unwrap()
            / 1024.0
    };
    (kb("VmRSS:"), kb("VmHWM:"))
}

fn main() {
    let path = std::env::args().nth(1).expect("blocks file");
    let raw = std::fs::read(&path).unwrap();
    let mut pos = 20; // magic + first height
    let mut recs = Vec::new();
    while pos + 4 <= raw.len() {
        let n = u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        if pos + 4 + n > raw.len() {
            break;
        }
        recs.push(&raw[pos + 4..pos + 4 + n]);
        pos += 4 + n;
    }
    // the first record is the starting tree state
    let blocks: Vec<Arc<CompactBlock>> = recs[1..]
        .iter()
        .map(|r| Arc::new(CompactBlock::decode(*r).unwrap()))
        .collect();
    drop(raw);
    let (base, _) = rss();
    println!(
        "{} blocks decoded; RSS {base:.0} MiB with the blocks held once",
        blocks.len()
    );

    // now: one reference per block
    let shared: Vec<Option<Arc<CompactBlock>>> = blocks.iter().map(|b| Some(b.clone())).collect();
    let (with_shared, _) = rss();
    println!(
        "shared references for every block: +{:.1} MiB",
        with_shared - base
    );
    drop(shared);

    // before: a deep copy of every block
    let (before_copy, _) = rss();
    let copies: Vec<Option<CompactBlock>> = blocks.iter().map(|b| Some((**b).clone())).collect();
    let (with_copies, peak) = rss();
    println!(
        "deep copies of every block: +{:.1} MiB (peak RSS {peak:.0} MiB)",
        with_copies - before_copy
    );
    drop(copies);
}

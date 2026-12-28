//! Debug: per-tx version and transparent vin/vout counts of a full block.
use zwitness_core::fullblock::parse_full_block;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let h: u32 = a[2].parse().unwrap();
    let raw = std::fs::read(format!("{}/blocks/{h}.bin", a[1])).unwrap();
    let fb = parse_full_block(&raw, h).unwrap();
    for (i, tx) in fb.txs.iter().enumerate() {
        let (vi, vo) = tx
            .transparent_bundle()
            .map(|b| (b.vin().len(), b.vout().len()))
            .unwrap_or((0, 0));
        println!("tx {i} {:?} transparent vin {vi} vout {vo}", tx.version());
    }
}

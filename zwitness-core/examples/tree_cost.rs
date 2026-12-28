//! Cost of the note commitment tree work done per block: appending a leaf to a frontier and
//! computing a frontier's root, for Sapling and Orchard-shaped trees (Ironwood uses the
//! Orchard hash). Starts from the mainnet tree state at 3,684,999 in the fixtures.
//!
//! Usage: tree_cost
use std::time::Instant;

use incrementalmerkletree::frontier::Frontier;
use orchard::tree::MerkleHashOrchard;
use zcash_primitives::merkle_tree::read_commitment_tree;

const FIX: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn field(s: &str, k: &str) -> String {
    let key = format!("\"{k}\": \"");
    let i = s.find(&key).unwrap() + key.len();
    s[i..i + s[i..].find('"').unwrap()].to_string()
}

fn main() {
    let ts = std::fs::read_to_string(format!("{FIX}/treestate_3684999.json")).unwrap();
    let sb = hex::decode(field(&ts, "sapling")).unwrap();
    let ob = hex::decode(field(&ts, "orchard")).unwrap();
    let mut sap: Frontier<sapling::Node, 32> =
        read_commitment_tree::<sapling::Node, _, 32>(&sb[..])
            .unwrap()
            .to_frontier();
    let mut orc: Frontier<MerkleHashOrchard, 32> =
        read_commitment_tree::<MerkleHashOrchard, _, 32>(&ob[..])
            .unwrap()
            .to_frontier();
    let n = 300;
    let t = Instant::now();
    for _ in 0..n {
        std::hint::black_box(sap.root());
    }
    let sap_root = t.elapsed().as_secs_f64() / n as f64;
    let t = Instant::now();
    for _ in 0..n {
        std::hint::black_box(orc.root());
    }
    let orc_root = t.elapsed().as_secs_f64() / n as f64;
    // valid leaves: the current tips of each tree
    let sl = *sap.value().unwrap().leaf();
    let ol = *orc.value().unwrap().leaf();
    let m = 20_000;
    let t = Instant::now();
    for _ in 0..m {
        sap.append(sl);
    }
    let sap_app = t.elapsed().as_secs_f64() / m as f64;
    let t = Instant::now();
    for _ in 0..m {
        orc.append(ol);
    }
    let orc_app = t.elapsed().as_secs_f64() / m as f64;
    let hb = std::fs::read(format!("{FIX}/headers.bin")).unwrap();
    let hs: Vec<zwitness_core::header::BlockHeader> = hb
        .chunks(1487)
        .map(|c| zwitness_core::header::BlockHeader::parse(c).unwrap())
        .collect();
    let t = Instant::now();
    for _ in 0..5 {
        for h in &hs {
            h.verify_pow().unwrap();
        }
    }
    println!(
        "equihash check: {:.0} us per header",
        t.elapsed().as_secs_f64() * 1e6 / (5 * hs.len()) as f64
    );
    println!(
        "sapling: root {:.0} us, append {:.1} us; orchard-shaped: root {:.0} us, append {:.1} us",
        sap_root * 1e6,
        sap_app * 1e6,
        orc_root * 1e6,
        orc_app * 1e6
    );
}

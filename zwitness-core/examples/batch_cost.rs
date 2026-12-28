//! Cost of one Orchard-shaped Merkle hash done one at a time (`Hashable::combine`), batched on
//! one thread (`MerkleHashOrchard::combine_batch`) and batched on rayon threads
//! (`Hashable::combine_pairs`), and checks the three agree.
//!
//! Usage: batch_cost [pairs=8192]
use std::time::Instant;

use incrementalmerkletree::{Hashable, Level};
use orchard::tree::MerkleHashOrchard;

fn main() {
    let n: usize = std::env::args().nth(1).map_or(8192, |a| a.parse().unwrap());
    // deterministic valid nodes: hashes of hashes of the empty leaf
    let mut nodes = vec![MerkleHashOrchard::empty_leaf()];
    while nodes.len() < 2 * n {
        let k = nodes.len();
        let next =
            MerkleHashOrchard::combine(Level::from((k % 30) as u8), &nodes[k - 1], &nodes[k / 2]);
        nodes.push(next);
    }
    let pairs: Vec<(&MerkleHashOrchard, &MerkleHashOrchard)> =
        (0..n).map(|i| (&nodes[2 * i], &nodes[2 * i + 1])).collect();
    let level = Level::from(3);
    let t = Instant::now();
    let one: Vec<_> = pairs
        .iter()
        .map(|(l, r)| MerkleHashOrchard::combine(level, l, r))
        .collect();
    let a = t.elapsed().as_secs_f64() * 1e6 / n as f64;
    let t = Instant::now();
    let batch = MerkleHashOrchard::combine_batch(level, pairs.iter().copied());
    let b = t.elapsed().as_secs_f64() * 1e6 / n as f64;
    let t = Instant::now();
    let par = MerkleHashOrchard::combine_pairs(level, pairs.iter().copied());
    let c = t.elapsed().as_secs_f64() * 1e6 / n as f64;
    let t = Instant::now();
    let par2 = MerkleHashOrchard::combine_pairs(level, pairs.iter().copied());
    let d = t.elapsed().as_secs_f64() * 1e6 / n as f64;
    println!(
        "{n} pairs: combine {a:.1} us, combine_batch {b:.1} us, combine_pairs {c:.2} us (again {d:.2} us) per hash; equal: {}",
        one == batch && one == par && one == par2
    );
}

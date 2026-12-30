//! The Merkle hash of the Orchard and Ironwood trees, which the library takes from lookup tables,
//! against its definition in the protocol specification (5.4.1.9 and 5.4.1.3), computed here from the
//! library's constants without tables.

use incrementalmerkletree::{Hashable, Level};
use orchard::tree::MerkleHashOrchard;
use pasta_curves::arithmetic::{CurveAffine, CurveExt};
use pasta_curves::group::ff::{Field, PrimeField};
use pasta_curves::group::{Curve, Group};
use pasta_curves::pallas;

/// The lowest `n` bits of `bytes`, lowest first.
fn bits(bytes: &[u8], n: usize) -> impl Iterator<Item = bool> + '_ {
    (0..n).map(|i| bytes[i / 8] >> (i % 8) & 1 == 1)
}

/// Every word of ten bits doubles the point and adds the generator of that word.
fn by_definition(level: u8, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let level = [level, 0];
    let msg: Vec<bool> = bits(&level, 10)
        .chain(bits(left, 255))
        .chain(bits(right, 255))
        .collect();
    let start = pallas::Point::hash_to_curve(sinsemilla::Q_PERSONALIZATION);
    let mut point = start(b"z.cash:Orchard-MerkleCRH");
    for word in msg.chunks(sinsemilla::K) {
        let word = (0..)
            .zip(word)
            .map(|(i, b)| usize::from(*b) << i)
            .sum::<usize>();
        let (x, y) = sinsemilla::SINSEMILLA_S[word];
        point = point.double() + pallas::Affine::from_xy(x, y).unwrap();
    }
    point.to_affine().coordinates().unwrap().x().to_repr()
}

#[test]
fn merkle_hashes_from_tables_follow_the_specification() {
    // this function exists only with the tables: without them the test does not compile
    sinsemilla::precompute();
    let largest = (-pallas::Base::ONE).to_repr();
    let mut nodes = vec![
        MerkleHashOrchard::from_bytes(&largest).unwrap(),
        MerkleHashOrchard::from_bytes(&[0; 32]).unwrap(),
        MerkleHashOrchard::empty_leaf(),
    ];
    for i in 0..160 {
        let level = (i % 32) as u8;
        let at = Level::from(level);
        let (a, b) = (nodes[i * 7 % nodes.len()], nodes[nodes.len() - 1 - i % 3]);
        for (l, r) in [(a, b), (b, a), (a, a)] {
            let hash = MerkleHashOrchard::combine(at, &l, &r);
            let expected = by_definition(level, &l.to_bytes(), &r.to_bytes());
            assert_eq!(hash.to_bytes(), expected, "{i}");
            // the ways several pairs of one level are hashed, few and many
            for n in [2, 20] {
                let many = MerkleHashOrchard::combine_batch(at, vec![(&l, &r); n]);
                assert!(many == vec![hash; n], "{i}, {n} at once");
            }
            nodes.push(hash);
        }
    }
}

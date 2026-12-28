//! The txid merkle tree committed by `hashMerkleRoot`.

use std::collections::HashSet;

use crate::error::{Error, Result};
use crate::util::sha256d;

/// Merkle root over txids (protocol byte order), Bitcoin style: SHA-256d, odd levels duplicate
/// their last node.
///
/// Duplicate txids are rejected. Duplicating the last txids of a list can give the same root as
/// the honest list (the CVE-2012-2459 mutation), so a server could otherwise add a fake copy of a
/// transaction without changing the root.
pub fn txid_merkle_root(height: u32, txids: &[[u8; 32]]) -> Result<[u8; 32]> {
    if txids.is_empty() {
        return Err(Error::Mismatch {
            height,
            what: "block without transactions",
        });
    }
    let mut seen = HashSet::with_capacity(txids.len());
    if !txids.iter().all(|t| seen.insert(*t)) {
        return Err(Error::Mismatch {
            height,
            what: "duplicate txid",
        });
    }
    Ok(root_unchecked(txids))
}

fn root_unchecked(txids: &[[u8; 32]]) -> [u8; 32] {
    let mut level = txids.to_vec();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().unwrap());
        }
        level = level
            .chunks(2)
            .map(|p| {
                let mut b = [0u8; 64];
                b[..32].copy_from_slice(&p[0]);
                b[32..].copy_from_slice(&p[1]);
                sha256d(&b)
            })
            .collect();
    }
    level[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_tail_mutation_rejected() {
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        // the mutation is real: [a, b, c, c] has the same root as [a, b, c] ...
        assert_eq!(root_unchecked(&[a, b, c, c]), root_unchecked(&[a, b, c]));
        // ... so the checked function must refuse it
        assert!(txid_merkle_root(1, &[a, b, c, c]).is_err());
        assert_eq!(
            txid_merkle_root(1, &[a, b, c]).unwrap(),
            root_unchecked(&[a, b, c])
        );
        assert_eq!(txid_merkle_root(1, &[a]).unwrap(), a);
        assert!(txid_merkle_root(1, &[]).is_err());
    }
}

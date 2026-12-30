//! Tests on real mainnet data from the start of the NU8 epoch (heights 3,685,000..3,685,119).
//!
//! Fixtures (all captured 2026-12-26 from untrusted sources and verified here):
//!   headers.bin        120 raw headers from P2P (Zebra 8.0.1 peer)
//!   compact.bin        [u32 height][u32 len][CompactBlock] from zec.rocks, pool types 1..5
//!   full_<h>.bin       full blocks from P2P getdata
//!   treestate_3684999.json   lightwalletd TreeState just before NU8 activation

use std::collections::BTreeMap;

use zwitness_core::Error;
use zwitness_core::chain::HeaderChain;
use zwitness_core::compact::{CompactBlock, verify_compact_block};
use zwitness_core::daa::CONTEXT_LEN;
use zwitness_core::fullblock::{FullBlock, compare_compact, parse_full_block};
use zwitness_core::header::BlockHeader;
use zwitness_core::history::{EpochHistory, Pool, TreeRoots, check_subtree_roots, subtree_count};
use zwitness_core::txcheck::verify_raw_transaction;

const H0: u32 = 3_685_000;
const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn headers() -> Vec<BlockHeader> {
    let b = std::fs::read(format!("{DIR}/headers.bin")).unwrap();
    b.chunks(1487)
        .map(|c| BlockHeader::parse(c).unwrap())
        .collect()
}

fn compact() -> BTreeMap<u32, CompactBlock> {
    let b = std::fs::read(format!("{DIR}/compact.bin")).unwrap();
    let (mut m, mut i) = (BTreeMap::new(), 0);
    while i < b.len() {
        let h = u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let n = u32::from_le_bytes(b[i + 4..i + 8].try_into().unwrap()) as usize;
        m.insert(h, CompactBlock::decode_bytes(&b[i + 8..i + 8 + n]).unwrap());
        i += 8 + n;
    }
    m
}

fn full(h: u32) -> Option<FullBlock> {
    std::fs::read(format!("{DIR}/full_{h}.bin"))
        .ok()
        .map(|raw| parse_full_block(&raw, h).unwrap())
}

fn treestate() -> (String, String, String) {
    let s = std::fs::read_to_string(format!("{DIR}/treestate_3684999.json")).unwrap();
    let f = |k: &str| {
        let key = format!("\"{k}\": \"");
        let i = s.find(&key).unwrap() + key.len();
        s[i..i + s[i..].find('"').unwrap()].to_string()
    };
    (f("sapling"), f("orchard"), f("ironwood"))
}

fn chain() -> HeaderChain {
    let hs = headers();
    let cp = H0 + CONTEXT_LEN as u32 - 1;
    let mut c =
        HeaderChain::from_checkpoint(cp, hs[CONTEXT_LEN - 1].hash(), hs[..CONTEXT_LEN].to_vec())
            .unwrap();
    for h in &hs[CONTEXT_LEN..] {
        c.push(h.clone()).unwrap();
    }
    c
}

#[test]
fn headers_verify_and_reject_tampering() {
    let c = chain();
    assert_eq!(c.tip_height(), H0 + 119);

    let hs = headers();
    let cp = H0 + CONTEXT_LEN as u32 - 1;
    let fresh = || {
        HeaderChain::from_checkpoint(cp, hs[CONTEXT_LEN - 1].hash(), hs[..CONTEXT_LEN].to_vec())
            .unwrap()
    };
    let next = hs[CONTEXT_LEN].raw().to_vec();
    for (pos, label) in [
        (1000usize, "solution"),
        (104, "nBits"),
        (100, "time"),
        (40, "merkle root"),
    ] {
        let mut bad = next.clone();
        bad[pos] ^= 1;
        let r = fresh().push(BlockHeader::parse(&bad).unwrap());
        assert!(matches!(r, Err(Error::BadPow { .. })), "{label}: {r:?}");
    }
    let mut bad = next.clone();
    bad[10] ^= 1;
    assert!(matches!(
        fresh().push(BlockHeader::parse(&bad).unwrap()),
        Err(Error::BadLink { .. })
    ));
    // block version below 4, or with the high bit set
    for v in [3u32, 0x8000_0004] {
        let mut bad = next.clone();
        bad[..4].copy_from_slice(&v.to_le_bytes());
        let r = fresh().push(BlockHeader::parse(&bad).unwrap());
        assert!(
            matches!(r, Err(Error::Malformed(_))),
            "version {v:#x}: {r:?}"
        );
    }
    // wrong checkpoint hash
    let mut wrong = hs[CONTEXT_LEN - 1].hash();
    wrong[0] ^= 1;
    assert!(HeaderChain::from_checkpoint(cp, wrong, hs[..CONTEXT_LEN].to_vec()).is_err());
}

#[test]
fn difficulty_and_time_rules_on_real_context() {
    use zwitness_core::daa::{PrevBlock, check_header_rules, median_time_past};
    let hs = headers();
    let prev: Vec<PrevBlock> = hs[..CONTEXT_LEN]
        .iter()
        .map(|h| PrevBlock {
            time: h.time(),
            bits: h.bits(),
        })
        .collect();
    let real = &hs[CONTEXT_LEN];
    let h = H0 + CONTEXT_LEN as u32;
    check_header_rules(h, real.time(), real.bits(), &prev).unwrap();
    assert!(matches!(
        check_header_rules(h, real.time(), real.bits() + 1, &prev),
        Err(Error::BadDifficulty { .. })
    ));
    let mtp = median_time_past(&prev);
    assert!(matches!(
        check_header_rules(h, mtp, real.bits(), &prev),
        Err(Error::BadTime { .. })
    ));
    assert!(check_header_rules(h, mtp + 1, real.bits(), &prev).is_ok());
    assert!(check_header_rules(h, mtp + 90 * 60, real.bits(), &prev).is_ok());
    assert!(matches!(
        check_header_rules(h, mtp + 90 * 60 + 1, real.bits(), &prev),
        Err(Error::BadTime { .. })
    ));
    // too early for this version
    assert!(matches!(
        check_header_rules(3_543_405, real.time(), real.bits(), &prev),
        Err(Error::Unsupported(_))
    ));
    // two hours ahead of the local clock at most
    use zwitness_core::chain::check_future_time;
    let now = u64::from(real.time());
    assert!(check_future_time(h, real.time(), now - 7200).is_ok());
    assert!(matches!(
        check_future_time(h, real.time(), now - 7201),
        Err(Error::BadTime { .. })
    ));
}

#[test]
fn real_nbits_roundtrip() {
    for h in headers() {
        let t = zwitness_core::util::expand_bits(h.bits()).unwrap();
        assert_eq!(zwitness_core::util::to_compact(t), h.bits());
    }
}

#[test]
fn compact_blocks_match_headers_and_reject_tampering() {
    let c = chain();
    let cbs = compact();
    assert_eq!(cbs.len(), 120);
    for (&h, cb) in &cbs {
        verify_compact_block(cb, c.get(h).unwrap(), h).unwrap();
    }
    let (&h, base) = cbs.iter().find(|(_, b)| b.vtx.len() >= 4).unwrap();
    let hd = c.get(h).unwrap();
    let mut dropped = base.clone();
    dropped.vtx.pop();
    assert!(verify_compact_block(&dropped, hd, h).is_err());
    let mut swapped = base.clone();
    swapped.vtx.swap(1, 2);
    assert!(
        verify_compact_block(&swapped, hd, h).is_err(),
        "index order"
    );
    let mut reindexed = swapped.clone();
    reindexed.vtx[1].index = 1;
    reindexed.vtx[2].index = 2;
    assert!(
        verify_compact_block(&reindexed, hd, h).is_err(),
        "txid order changes the merkle root"
    );
    let mut wrong_height = base.clone();
    wrong_height.height += 1;
    assert!(verify_compact_block(&wrong_height, hd, h).is_err());
    // the time is served as it is: it must be the header's (0 is not "unset")
    for time in [0, hd.time() + 1] {
        let mut wrong_time = base.clone();
        wrong_time.time = time;
        assert!(
            verify_compact_block(&wrong_time, hd, h).is_err(),
            "time {time}"
        );
    }
    let mut short_ct = base.clone();
    if let Some(a) = short_ct
        .vtx
        .iter_mut()
        .flat_map(|t| t.ironwood_actions.iter_mut())
        .next()
    {
        a.ciphertext.pop();
        assert!(verify_compact_block(&short_ct, hd, h).is_err());
    }
}

/// Appends compact blocks from activation, checking each header that has a full block.
/// Returns (checked, first failing height).
fn history_run(tamper: Option<u32>) -> (usize, Option<u32>, usize) {
    let c = chain();
    let cbs = compact();
    let (s, o, i) = treestate();
    let mut hist = EpochHistory::new_nu8(&s, &o, &i).unwrap();
    let (mut checked, mut first_bad, mut ok_after) = (0, None, 0);
    for (&h, cb) in &cbs {
        let mut cb = cb.clone();
        if tamper == Some(h) {
            cb.chain_metadata = None;
            cb.vtx
                .iter_mut()
                .find(|t| !t.ironwood_actions.is_empty())
                .expect("ironwood tx")
                .ironwood_actions
                .pop();
        } else if tamper.is_some() {
            cb.chain_metadata = None;
        }
        hist.append(h, c.get(h).unwrap(), &cb).unwrap();
        if let Some(fb) = full(h + 1) {
            let next = c.get(h + 1).unwrap();
            fb.verify_against(next).unwrap();
            checked += 1;
            match hist.check_next_header(next, fb.auth_data_root().unwrap()) {
                Ok(()) => {
                    if tamper.is_some_and(|t| h + 1 > t) {
                        ok_after += 1;
                    }
                }
                Err(_) => {
                    first_bad.get_or_insert(h + 1);
                }
            }
        }
    }
    (checked, first_bad, ok_after)
}

#[test]
fn history_tree_matches_block_commitments() {
    let (checked, first_bad, _) = history_run(None);
    // full blocks 3,685,001..030, 3,685,100 and 3,685,113..119
    assert_eq!(checked, 38);
    assert_eq!(first_bad, None);
}

#[test]
fn history_tree_catches_one_omitted_commitment() {
    let cbs = compact();
    let t = *cbs
        .iter()
        .find(|(h, b)| **h > H0 + 5 && b.vtx.iter().any(|x| !x.ironwood_actions.is_empty()))
        .unwrap()
        .0;
    let (_, first_bad, ok_after) = history_run(Some(t));
    assert_eq!(first_bad, Some(t + 1));
    assert_eq!(ok_after, 0);
}

#[test]
fn naive_omission_is_caught_by_chain_metadata() {
    let c = chain();
    let cbs = compact();
    let (s, o, i) = treestate();
    let mut hist = EpochHistory::new_nu8(&s, &o, &i).unwrap();
    let t = *cbs
        .iter()
        .find(|(_, b)| b.vtx.iter().any(|x| !x.ironwood_actions.is_empty()))
        .unwrap()
        .0;
    for (&h, cb) in cbs.range(..t) {
        hist.append(h, c.get(h).unwrap(), cb).unwrap();
    }
    let mut cb = cbs[&t].clone();
    cb.vtx
        .iter_mut()
        .find(|x| !x.ironwood_actions.is_empty())
        .unwrap()
        .ironwood_actions
        .pop();
    assert!(hist.append(t, c.get(t).unwrap(), &cb).is_err());
}

#[test]
fn compact_fields_equal_full_blocks_and_tampering_is_caught() {
    let c = chain();
    let cbs = compact();
    let mut n = 0;
    for h in H0..=H0 + 119 {
        let Some(fb) = full(h) else { continue };
        fb.verify_against(c.get(h).unwrap()).unwrap();
        compare_compact(&cbs[&h], &fb).unwrap_or_else(|e| panic!("{h}: {e}"));
        n += 1;
        if let Some(i) = cbs[&h]
            .vtx
            .iter()
            .position(|t| !t.ironwood_actions.is_empty())
        {
            for k in 0..3 {
                let mut t = cbs[&h].clone();
                let a = &mut t.vtx[i].ironwood_actions[0];
                match k {
                    0 => a.ephemeral_key[5] ^= 1,
                    1 => a.ciphertext[51] ^= 1,
                    _ => a.nullifier[31] ^= 1,
                }
                assert!(compare_compact(&t, &fb).is_err(), "{h} field {k}");
            }
        }
    }
    assert_eq!(n, 39);
}

#[test]
fn coinbase_input_left_out_by_lightwalletd_is_accepted() {
    // 3,685,006 has a v5 coinbase whose null input lightwalletd does not send
    let fb = full(3_685_006).unwrap();
    let cb = &compact()[&3_685_006];
    assert!(cb.vtx[0].vin.is_empty());
    assert_eq!(fb.txs[0].transparent_bundle().unwrap().vin().len(), 1);
    compare_compact(cb, &fb).unwrap();
}

#[test]
fn get_transaction_checks() {
    let c = chain();
    let cbs = compact();
    let h = 3_685_006;
    let txids = verify_compact_block(&cbs[&h], c.get(h).unwrap(), h).unwrap();
    let fb = full(h).unwrap();
    for (tx, id) in fb.txs.iter().zip(&fb.txids) {
        let mut raw = vec![];
        tx.write(&mut raw).unwrap();
        verify_raw_transaction(&raw, id, h, &txids).unwrap();
        let mut other = *id;
        other[0] ^= 1;
        assert!(verify_raw_transaction(&raw, &other, h, &txids).is_err());
        let next_ids = verify_compact_block(&cbs[&(h + 1)], c.get(h + 1).unwrap(), h + 1).unwrap();
        assert!(
            verify_raw_transaction(&raw, id, h + 1, &next_ids).is_err(),
            "wrong height"
        );
        let mut trailing = raw.clone();
        trailing.push(0);
        assert!(verify_raw_transaction(&trailing, id, h, &txids).is_err());
    }
}

/// `subtrees_<pool>.bin`: zec.rocks `GetSubtreeRoots` (all entries, 2026-12-26), each entry
/// root(32) | completingBlockHash(32, display order) | height(u32 LE).
fn subtrees(name: &str) -> Vec<([u8; 32], u32)> {
    let b = std::fs::read(format!("{DIR}/subtrees_{name}.bin")).unwrap();
    b.chunks(68)
        .map(|c| {
            (
                c[..32].try_into().unwrap(),
                u32::from_le_bytes(c[64..].try_into().unwrap()),
            )
        })
        .collect()
}

#[test]
fn upstream_subtree_roots_match_the_tree_state() {
    let (sap, orc, iw) = treestate();
    for (pool, name, tree) in [
        (Pool::Sapling, "sapling", &sap),
        (Pool::Orchard, "orchard", &orc),
        (Pool::Ironwood, "ironwood", &iw),
    ] {
        let all = subtrees(name);
        let prior: Vec<[u8; 32]> = all
            .iter()
            .filter(|e| e.1 <= 3_684_999)
            .map(|e| e.0)
            .collect();
        assert_eq!(
            prior.len() as u64,
            subtree_count(pool, tree).unwrap(),
            "{name} count"
        );
        assert!(!prior.is_empty());
        check_subtree_roots(pool, tree, &prior).unwrap_or_else(|e| panic!("{name}: {e}"));
        // controls: one flipped byte anywhere, a dropped root, two swapped roots
        for i in [0, prior.len() / 2, prior.len() - 1] {
            let mut bad = prior.clone();
            bad[i][5] ^= 1;
            // a flipped byte may not be a valid field element; either way it must fail
            assert!(
                check_subtree_roots(pool, tree, &bad).is_err(),
                "{name} flip {i}"
            );
        }
        assert!(
            check_subtree_roots(pool, tree, &prior[1..]).is_err(),
            "{name} drop"
        );
        if prior.len() > 1 {
            let mut sw = prior.clone();
            sw.swap(0, 1);
            assert!(check_subtree_roots(pool, tree, &sw).is_err(), "{name} swap");
        }
    }
}

#[test]
fn append_many_gives_the_same_results_as_append() {
    let c = chain();
    let cbs = compact();
    let (s, o, i) = treestate();
    let blocks: Vec<(u32, CompactBlock)> = cbs.iter().map(|(h, b)| (*h, b.clone())).collect();
    // one block at a time
    let mut seq = EpochHistory::new_nu8(&s, &o, &i).unwrap();
    let mut want = Vec::new();
    for (h, cb) in &blocks {
        let roots = seq.append(*h, c.get(*h).unwrap(), cb).unwrap();
        want.push((
            roots,
            seq.tree_sizes(),
            seq.completed_subtrees().clone(),
            seq.history_root(),
        ));
    }
    // in batches of different sizes and thread counts
    for (batch, threads) in [(1, 1), (7, 3), (50, 8), (blocks.len(), 4)] {
        let mut h = EpochHistory::new_nu8(&s, &o, &i).unwrap();
        let mut got = Vec::new();
        for part in blocks.chunks(batch) {
            let refs: Vec<(u32, &BlockHeader, &CompactBlock)> = part
                .iter()
                .map(|(x, b)| (*x, c.get(*x).unwrap(), b))
                .collect();
            let (res, err) = h.append_many(&refs, threads);
            assert!(err.is_none(), "{err:?}");
            assert_eq!(res.len(), part.len());
            for r in res {
                got.push((r.roots, r.sizes, r.completed, None));
            }
            let last = got.len() - 1;
            got[last].3 = h.history_root();
        }
        for (k, (g, w)) in got.iter().zip(&want).enumerate() {
            assert_eq!(
                (&g.0, &g.1, &g.2),
                (&w.0, &w.1, &w.2),
                "block {k}, batch {batch}"
            );
            if g.3.is_some() {
                assert_eq!(g.3, w.3, "history root after block {k}, batch {batch}");
            }
        }
        assert_eq!(h.history_root(), seq.history_root());
    }
}

#[test]
fn append_many_stops_at_a_bad_block() {
    let c = chain();
    let cbs = compact();
    let (s, o, i) = treestate();
    let clean: Vec<(u32, CompactBlock)> = cbs.iter().map(|(h, b)| (*h, b.clone())).collect();
    let refs_of = |blocks: &[(u32, CompactBlock)]| -> Vec<(u32, BlockHeader, CompactBlock)> {
        blocks
            .iter()
            .map(|(x, b)| (*x, c.get(*x).unwrap().clone(), b.clone()))
            .collect()
    };
    // the first block after H0 + 3 that matches
    let find = |f: &dyn Fn(&CompactBlock) -> bool| {
        clean.iter().position(|(h, b)| *h > H0 + 3 && f(b)).unwrap()
    };
    let leaves = |b: &CompactBlock, pool: usize| -> usize {
        b.vtx
            .iter()
            .map(|x| match pool {
                0 => x.outputs.len(),
                1 => x.actions.len(),
                _ => x.ironwood_actions.len(),
            })
            .sum()
    };
    // (case, bad block, what the error must say): an invalid Orchard-shaped commitment (all
    // ones is not a field element) first or last among a block's Ironwood commitments, and for
    // each pool a block with commitments of that pool whose chainMetadata claims a wrong size
    // of it (checked after all the block's commitments are parsed)
    let ki = find(&|b| leaves(b, 2) >= 2);
    let cases = [
        ("first cmx", ki, "invalid ironwood cmx"),
        ("last cmx", ki, "invalid ironwood cmx"),
        (
            "sapling size",
            find(&|b| leaves(b, 0) >= 1),
            "chainMetadata tree sizes",
        ),
        (
            "orchard size",
            find(&|b| leaves(b, 1) >= 1),
            "chainMetadata tree sizes",
        ),
        ("ironwood size", ki, "chainMetadata tree sizes"),
    ];
    for (case, k, what) in cases {
        let mut blocks = clean.clone();
        let b = &mut blocks[k].1;
        match case {
            "first cmx" => {
                let tx = b
                    .vtx
                    .iter_mut()
                    .find(|x| !x.ironwood_actions.is_empty())
                    .unwrap();
                tx.ironwood_actions[0].cmx = vec![0xff; 32];
            }
            "last cmx" => {
                let tx = b
                    .vtx
                    .iter_mut()
                    .rev()
                    .find(|x| !x.ironwood_actions.is_empty())
                    .unwrap();
                tx.ironwood_actions.last_mut().unwrap().cmx = vec![0xff; 32];
            }
            _ => {
                let m = b.chain_metadata.get_or_insert_with(Default::default);
                match case {
                    "sapling size" => m.sapling_commitment_tree_size = u32::MAX,
                    "orchard size" => m.orchard_commitment_tree_size = u32::MAX,
                    _ => m.ironwood_commitment_tree_size = u32::MAX,
                }
            }
        }
        let mut seq = EpochHistory::new_nu8(&s, &o, &i).unwrap();
        for (h, cb) in &clean[..k] {
            seq.append(*h, c.get(*h).unwrap(), cb).unwrap();
        }
        let owned = refs_of(&blocks);
        let refs: Vec<(u32, &BlockHeader, &CompactBlock)> =
            owned.iter().map(|(x, hd, b)| (*x, hd, b)).collect();
        let mut h = EpochHistory::new_nu8(&s, &o, &i).unwrap();
        let (res, err) = h.append_many(&refs, 4);
        assert_eq!(res.len(), k, "{case}");
        assert!(format!("{err:?}").contains(what), "{case}: {err:?}");
        assert_eq!(h.history_root(), seq.history_root(), "{case}");
        // none of block k's commitments went into the trees
        assert_eq!(h.tree_sizes(), seq.tree_sizes(), "{case}");
    }
    let owned = refs_of(&clean);
    let refs: Vec<(u32, &BlockHeader, &CompactBlock)> =
        owned.iter().map(|(x, hd, b)| (*x, hd, b)).collect();
    // and a gap in the heights is refused
    let mut h = EpochHistory::new_nu8(&s, &o, &i).unwrap();
    let gap = [refs[0], refs[2]];
    let (res, err) = h.append_many(&gap, 2);
    assert_eq!(res.len(), 1);
    assert!(err.is_some());
}

#[test]
fn extend_checks_like_push() {
    let hs = headers();
    let cp = H0 + CONTEXT_LEN as u32 - 1;
    let fresh = || {
        HeaderChain::from_checkpoint(cp, hs[CONTEXT_LEN - 1].hash(), hs[..CONTEXT_LEN].to_vec())
            .unwrap()
    };
    let seq = chain();
    for threads in [1, 3, 8] {
        let mut c = fresh();
        c.extend(hs[CONTEXT_LEN..].to_vec(), threads).unwrap();
        assert_eq!(c.tip_height(), seq.tip_height());
        assert_eq!(c.tip().hash(), seq.tip().hash());
    }
    // a broken solution in the 4th new header: the 3 before it stay, the error names it
    let mut bad = hs[CONTEXT_LEN..].to_vec();
    let mut raw = bad[3].raw().to_vec();
    raw[1000] ^= 1;
    bad[3] = BlockHeader::parse(&raw).unwrap();
    let mut c = fresh();
    let e = c.extend(bad.clone(), 4).unwrap_err();
    assert_eq!(c.tip_height(), cp + 3);
    let mut d = fresh();
    let mut e2 = None;
    for h in bad {
        if let Err(x) = d.push(h) {
            e2 = Some(x);
            break;
        }
    }
    assert_eq!(format!("{e}"), format!("{}", e2.unwrap()));
    assert_eq!(d.tip_height(), c.tip_height());
}

#[test]
fn restore_from_a_mark_equals_appending() {
    let c = chain();
    let cbs = compact();
    let (s, o, i) = treestate();
    let blocks: Vec<(u32, CompactBlock)> = cbs.iter().map(|(h, b)| (*h, b.clone())).collect();
    let start = blocks[0].0;
    // reference: one block at a time, with the state (marks, roots, history root) after each
    let mut seq = EpochHistory::new_nu8(&s, &o, &i).unwrap();
    let mut marks = vec![seq.mark()];
    let mut roots = Vec::new();
    let mut after = Vec::new();
    for (h, cb) in &blocks {
        roots.push(seq.append(*h, c.get(*h).unwrap(), cb).unwrap());
        marks.push(seq.mark());
        after.push((seq.history_root(), seq.tree_sizes()));
    }
    let leaves: Vec<(u32, &BlockHeader, &CompactBlock, TreeRoots)> = blocks
        .iter()
        .zip(&roots)
        .map(|((h, cb), r)| (*h, c.get(*h).unwrap(), cb, *r))
        .collect();
    let n = blocks.len();
    // marks[m] is after block m - 1 (marks[0]: the starting tree states)
    for (m, to) in [
        (0, 0),
        (0, 10),
        (5, 5),
        (5, 40),
        (60, 100),
        (n, n - 1),
        (n - 3, n - 1),
    ] {
        let to = to.min(n - 1);
        if m > to + 1 {
            continue;
        }
        let mut r = EpochHistory::restore(start, &marks[m], leaves[..=to].iter().copied()).unwrap();
        assert_eq!(
            (r.history_root(), r.tree_sizes()),
            after[to],
            "mark {m}, to {to}"
        );
        assert_eq!(r.next_height(), start + to as u32 + 1);
        // and it goes on exactly like the original
        if to + 1 < n {
            let rest: Vec<(u32, &BlockHeader, &CompactBlock)> = blocks[to + 1..]
                .iter()
                .map(|(x, b)| (*x, c.get(*x).unwrap(), b))
                .collect();
            let (res, err) = r.append_many(&rest, 3);
            assert!(err.is_none(), "{err:?}");
            let got: Vec<TreeRoots> = res.iter().map(|a| a.roots).collect();
            assert_eq!(got, roots[to + 1..], "mark {m}, to {to}");
            assert_eq!(r.history_root(), seq.history_root());
        }
    }
    // a mark taken after `to`, or frontiers that do not lead to the stored roots, are refused
    assert!(EpochHistory::restore(start, &marks[50], leaves[..=20].iter().copied()).is_err());
    let mut wrong = leaves[..=30].to_vec();
    wrong[30].3.orchard[0] ^= 1;
    assert!(EpochHistory::restore(start, &marks[10], wrong.iter().copied()).is_err());
    // a gap in the heights
    let mut gap = leaves[..=12].to_vec();
    gap.remove(6);
    assert!(EpochHistory::restore(start, &marks[3], gap.into_iter()).is_err());
    // the mark is at the last block (nothing appended): its frontiers are still compared with
    // that block's roots
    assert!(EpochHistory::restore(start, &marks[31], leaves[..=30].iter().copied()).is_ok());
    assert!(EpochHistory::restore(start, &marks[31], wrong.into_iter()).is_err());
    let mut wrong_sapling = leaves[..=30].to_vec();
    wrong_sapling[30].3.sapling[0] ^= 1;
    assert!(EpochHistory::restore(start, &marks[31], wrong_sapling.into_iter()).is_err());
}

/// A commitment of the wrong length (a block that skipped `verify_compact_block`) is an error,
/// not a panic.
#[test]
fn wrong_commitment_length_is_an_error() {
    let c = chain();
    let cbs = compact();
    let (s, o, i) = treestate();
    let (&h, cb) = cbs
        .iter()
        .find(|(_, b)| b.vtx.iter().any(|t| !t.ironwood_actions.is_empty()))
        .unwrap();
    let mut seq = EpochHistory::new_nu8(&s, &o, &i).unwrap();
    for (x, b) in cbs.range(..h) {
        seq.append(*x, c.get(*x).unwrap(), b).unwrap();
    }
    let mut bad = cb.clone();
    bad.vtx
        .iter_mut()
        .flat_map(|t| t.ironwood_actions.iter_mut())
        .next()
        .unwrap()
        .cmx
        .pop();
    let r = seq.append(h, c.get(h).unwrap(), &bad);
    assert!(matches!(r, Err(Error::Mismatch { .. })), "{r:?}");
}

/// A starting tree with one more leaf of the unused-leaf value at its end has the same root
/// but a size one too large; it is refused.
#[test]
fn starting_tree_ending_in_an_uncommitted_leaf_is_refused() {
    use incrementalmerkletree::Hashable;
    use orchard::tree::MerkleHashOrchard;
    use zcash_primitives::merkle_tree::{read_commitment_tree, write_commitment_tree};
    let (s, o, i) = treestate();
    EpochHistory::new_nu8(&s, &o, &i).unwrap();

    let b = hex::decode(&s).unwrap();
    let mut t = read_commitment_tree::<sapling::Node, _, 32>(&b[..]).unwrap();
    let root = t.root();
    t.append(sapling::Node::empty_leaf()).unwrap();
    assert_eq!(t.root(), root, "same root");
    let mut out = Vec::new();
    write_commitment_tree(&t, &mut out).unwrap();
    let r = EpochHistory::new_nu8(&hex::encode(&out), &o, &i);
    assert!(matches!(r, Err(Error::Mismatch { .. })), "sapling");

    for which in [1, 2] {
        let src = if which == 1 { &o } else { &i };
        let b = hex::decode(src).unwrap();
        let mut t = read_commitment_tree::<MerkleHashOrchard, _, 32>(&b[..]).unwrap();
        let root = t.root();
        t.append(MerkleHashOrchard::empty_leaf()).unwrap();
        assert_eq!(t.root(), root, "same root");
        let mut out = Vec::new();
        write_commitment_tree(&t, &mut out).unwrap();
        let e = hex::encode(&out);
        let r = if which == 1 {
            EpochHistory::new_nu8(&s, &e, &i)
        } else {
            EpochHistory::new_nu8(&s, &o, &e)
        };
        assert!(matches!(r, Err(Error::Mismatch { .. })), "pool {which}");
    }
}

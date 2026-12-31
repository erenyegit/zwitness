//! The header file: what is saved loads back verified; damage is cut off, never accepted.
//! The block file: what is saved loads back; a partial or unreadable tail is cut off, files of
//! another start are left alone. The witness file: records load back for their blocks only, stale
//! ones are dropped. (Checking loaded blocks is the syncer's job, see e2e.)

use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;

use prost::Message as _;
use zwitness_core::chain::HeaderChain;
use zwitness_core::compact::CompactBlock;
use zwitness_core::daa::CONTEXT_LEN;
use zwitness_core::header::BlockHeader;
use zwitness_core::history::TreeRoots;
use zwitness_p2p::sync::Checkpoint;
use zwitness_proxy::rpc::TreeState;
use zwitness_proxy::state::{PackedBlock, StoredBlock, Verified};
use zwitness_proxy::store::{BlockFile, HeaderFile, WitnessFile};

const FIX: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../zwitness-core/tests/fixtures"
);
const PREFIX: u64 = 52;
const RECORD: u64 = 1487;

fn headers() -> Vec<BlockHeader> {
    fs::read(format!("{FIX}/headers.bin"))
        .unwrap()
        .chunks(1487)
        .map(|c| BlockHeader::parse(c).unwrap())
        .collect()
}

fn checkpoint() -> Checkpoint {
    let cp = Checkpoint::mainnet_nu8();
    // the fixtures are the NU8 checkpoint's context and a few headers after it
    assert_eq!(headers()[CONTEXT_LEN - 1].hash(), cp.hash);
    cp
}

fn chain() -> HeaderChain {
    let hs = headers();
    let cp = checkpoint();
    let mut c =
        HeaderChain::from_checkpoint(cp.height, cp.hash, hs[..CONTEXT_LEN].to_vec()).unwrap();
    c.extend(hs[CONTEXT_LEN..].to_vec(), 2).unwrap();
    c
}

/// A new empty directory under cargo's temp dir for integration tests.
fn dir(name: &str) -> PathBuf {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("store-{name}-{}-{t}", std::process::id()));
    fs::create_dir_all(&d).unwrap();
    d
}

fn tips(c: &HeaderChain) -> (u32, [u8; 32]) {
    (c.tip_height(), c.tip().hash())
}

#[test]
fn saved_headers_load_back() {
    let d = dir("roundtrip");
    let c = chain();
    let mut f = HeaderFile::new(&d, &checkpoint());
    assert!(f.load().unwrap().is_none());
    assert_eq!(f.save(&c).unwrap(), 120);
    assert_eq!(f.save(&c).unwrap(), 0, "nothing new to write");
    assert_eq!(fs::metadata(f.path()).unwrap().len(), PREFIX + 120 * RECORD);
    let mut g = HeaderFile::new(&d, &checkpoint());
    let l = g.load().unwrap().unwrap();
    assert_eq!(l.dropped, 0);
    assert_eq!(tips(&l.chain), tips(&c));
    for h in c.start_height()..=c.tip_height() {
        assert_eq!(l.chain.get(h).unwrap().hash(), c.get(h).unwrap().hash());
    }
    assert_eq!(g.save(&c).unwrap(), 0);
}

#[test]
fn partial_last_record_is_cut_off() {
    let d = dir("partial");
    let c = chain();
    let mut f = HeaderFile::new(&d, &checkpoint());
    f.save(&c).unwrap();
    fs::OpenOptions::new()
        .append(true)
        .open(f.path())
        .unwrap()
        .write_all(&[7u8; 100])
        .unwrap();
    let mut g = HeaderFile::new(&d, &checkpoint());
    let l = g.load().unwrap().unwrap();
    assert_eq!(l.dropped, 1);
    assert_eq!(tips(&l.chain), tips(&c));
    assert_eq!(fs::metadata(g.path()).unwrap().len(), PREFIX + 120 * RECORD);
}

#[test]
fn damaged_header_drops_it_and_everything_after() {
    let d = dir("damaged");
    let c = chain();
    let mut f = HeaderFile::new(&d, &checkpoint());
    f.save(&c).unwrap();
    // flip a byte of the Equihash solution of record 116 (height start + 116)
    let mut b = fs::read(f.path()).unwrap();
    b[(PREFIX + 116 * RECORD + 900) as usize] ^= 1;
    fs::write(f.path(), &b).unwrap();
    let mut g = HeaderFile::new(&d, &checkpoint());
    let l = g.load().unwrap().unwrap();
    assert_eq!(l.chain.tip_height(), c.start_height() + 115);
    assert_eq!(l.dropped, 4);
    assert_eq!(fs::metadata(g.path()).unwrap().len(), PREFIX + 116 * RECORD);
    // the good chain is written again from there
    assert_eq!(g.save(&c).unwrap(), 4);
    let mut h = HeaderFile::new(&d, &checkpoint());
    assert_eq!(tips(&h.load().unwrap().unwrap().chain), tips(&c));
}

#[test]
fn damaged_context_means_no_chain() {
    let d = dir("context");
    let mut f = HeaderFile::new(&d, &checkpoint());
    f.save(&chain()).unwrap();
    let mut b = fs::read(f.path()).unwrap();
    b[(PREFIX + 5 * RECORD + 4) as usize] ^= 1; // prev hash of context header 5
    fs::write(f.path(), &b).unwrap();
    let mut g = HeaderFile::new(&d, &checkpoint());
    assert!(g.load().unwrap().is_none());
    // the next save rewrites the file from the start
    assert_eq!(g.save(&chain()).unwrap(), 120);
    let mut h = HeaderFile::new(&d, &checkpoint());
    assert_eq!(tips(&h.load().unwrap().unwrap().chain), tips(&chain()));
}

#[test]
fn shorter_chain_cuts_the_file() {
    let d = dir("shorter");
    let c = chain();
    let mut f = HeaderFile::new(&d, &checkpoint());
    f.save(&c).unwrap();
    let mut short = c.clone();
    short.truncate(c.checkpoint_height() + 2).unwrap();
    assert_eq!(f.save(&short).unwrap(), 0);
    let mut g = HeaderFile::new(&d, &checkpoint());
    let l = g.load().unwrap().unwrap();
    assert_eq!(tips(&l.chain), tips(&short));
    assert_eq!(
        fs::metadata(g.path()).unwrap().len(),
        PREFIX + (CONTEXT_LEN as u64 + 2) * RECORD
    );
}

#[test]
fn file_of_another_checkpoint_or_kind_is_left_alone() {
    let d = dir("other");
    let mut f = HeaderFile::new(&d, &checkpoint());
    f.save(&chain()).unwrap();
    let path = f.path().to_path_buf();
    // same file name, but its prefix names another checkpoint hash
    let mut b = fs::read(&path).unwrap();
    b[20] ^= 1;
    fs::write(&path, &b).unwrap();
    let mut g = HeaderFile::new(&d, &checkpoint());
    assert!(g.load().is_err());
    assert_eq!(fs::read(&path).unwrap(), b, "untouched");
    fs::write(&path, b"something else entirely, not headers at all......").unwrap();
    assert!(g.load().is_err());
}

const H0: u32 = 3_685_000;

fn compact_blocks() -> Vec<CompactBlock> {
    let b = fs::read(format!("{FIX}/compact.bin")).unwrap();
    let (mut m, mut i) = (std::collections::BTreeMap::new(), 0);
    while i < b.len() {
        let h = u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let n = u32::from_le_bytes(b[i + 4..i + 8].try_into().unwrap()) as usize;
        m.insert(h, CompactBlock::decode_bytes(&b[i + 8..i + 8 + n]).unwrap());
        i += 8 + n;
    }
    let v: Vec<CompactBlock> = m.into_values().collect();
    assert_eq!(v[0].height, H0 as u64);
    assert!(v.windows(2).all(|w| w[1].height == w[0].height + 1));
    v
}

fn treestate() -> TreeState {
    TreeState {
        network: "main".into(),
        height: (H0 - 1) as u64,
        hash: "00".into(),
        time: 0,
        sapling_tree: "01".into(),
        orchard_tree: "02".into(),
        ironwood_tree: "03".into(),
    }
}

/// What the proxy holds: `bs` stored, the first `checked` of them covered by a checked
/// commitment.
fn verified(bs: &[CompactBlock], checked: usize) -> Verified {
    let zero = [0u8; 32];
    Verified {
        start: H0,
        start_tree: Some(treestate()),
        blocks: bs
            .iter()
            .map(|b| StoredBlock {
                block: Arc::new(PackedBlock::new(b).unwrap()),
                txids: vec![],
                roots: TreeRoots {
                    sapling: zero,
                    orchard: zero,
                    ironwood: zero,
                },
                sizes: (0, 0, 0),
                full_checked: false,
                subtrees: Default::default(),
            })
            .collect(),
        checked_tip: (checked > 0).then(|| H0 + checked as u32 - 1),
        ..Default::default()
    }
}

fn open(bs: &[Arc<PackedBlock>]) -> Vec<CompactBlock> {
    bs.iter().map(|b| b.open()).collect()
}

fn pack(bs: &[CompactBlock]) -> Vec<Arc<PackedBlock>> {
    bs.iter()
        .map(|b| Arc::new(PackedBlock::new(b).unwrap()))
        .collect()
}

fn load_blocks(d: &std::path::Path) -> Vec<CompactBlock> {
    open(&BlockFile::new(d, H0).load().unwrap().unwrap().blocks)
}

/// Start of each record (length field) of a block file: tree state first, then the blocks.
fn record_starts(b: &[u8]) -> Vec<usize> {
    let (mut out, mut i) = (Vec::new(), 20);
    while i + 4 <= b.len() {
        out.push(i);
        i += 4 + u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as usize;
    }
    out
}

#[test]
fn saved_blocks_load_back() {
    let d = dir("blocks-roundtrip");
    let bs = compact_blocks();
    let mut f = BlockFile::new(&d, H0);
    // only blocks covered by the checked tip are written
    assert_eq!(f.save(&verified(&bs[..50], 30)).unwrap(), 30);
    assert_eq!(f.save(&verified(&bs[..50], 30)).unwrap(), 0);
    assert_eq!(f.save(&verified(&bs, bs.len())).unwrap(), bs.len() - 30);
    let mut g = BlockFile::new(&d, H0);
    let l = g.load().unwrap().unwrap();
    assert_eq!(open(&l.blocks), bs);
    assert_eq!(l.start_tree, treestate());
    assert_eq!(l.cut, 0);
    assert_eq!(g.len(), bs.len());
    let bytes = fs::read(g.path()).unwrap();
    assert_eq!(l.bytes, bytes.len() as u64);
    // no starting tree yet (a fresh start before its first round): the file is not touched
    let fresh = Verified {
        start: H0,
        ..Default::default()
    };
    assert_eq!(g.save(&fresh).unwrap(), 0);
    // the proxy holds fewer blocks than the file (the rest waits for its checks): kept
    assert_eq!(g.save(&verified(&bs[..10], 10)).unwrap(), 0);
    assert_eq!(fs::read(g.path()).unwrap(), bytes);
    assert_eq!(load_blocks(&d), bs);
}

#[test]
fn partial_or_unreadable_block_records_are_cut_off() {
    let d = dir("blocks-damage");
    let bs = compact_blocks();
    let mut f = BlockFile::new(&d, H0);
    f.save(&verified(&bs, bs.len())).unwrap();
    let p = f.path().to_path_buf();
    let full = fs::read(&p).unwrap();
    let starts = record_starts(&full);
    assert_eq!(starts.len(), bs.len() + 1);

    // a crash in the middle of writing the last record
    fs::write(&p, &full[..full.len() - 7]).unwrap();
    let l = BlockFile::new(&d, H0).load().unwrap().unwrap();
    assert_eq!(open(&l.blocks), bs[..bs.len() - 1]);
    assert_eq!(l.cut, (full.len() - 7 - starts[bs.len()]) as u64);
    assert_eq!(fs::read(&p).unwrap(), full[..starts[bs.len()]]);

    // an impossible length in the record of block 40: it and everything after it go
    let mut b = full.clone();
    b[starts[41]..starts[41] + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    fs::write(&p, &b).unwrap();
    assert_eq!(load_blocks(&d), bs[..40]);
    assert_eq!(fs::read(&p).unwrap(), full[..starts[41]]);

    // a record that is not a compact block
    let mut b = full[..starts[41]].to_vec();
    b.extend_from_slice(&3u32.to_le_bytes());
    b.extend_from_slice(&[0xff, 0xff, 0xff]);
    b.extend_from_slice(&full[starts[42]..]);
    fs::write(&p, &b).unwrap();
    assert_eq!(load_blocks(&d), bs[..40]);

    // a block for the wrong height (block 42 where block 41 belongs)
    let mut b = full[..starts[42]].to_vec();
    let enc = bs[42].encode_to_vec();
    b.extend_from_slice(&(enc.len() as u32).to_le_bytes());
    b.extend_from_slice(&enc);
    fs::write(&p, &b).unwrap();
    assert_eq!(load_blocks(&d), bs[..41]);
    assert_eq!(fs::read(&p).unwrap(), full[..starts[42]]);

    // an unreadable tree state: nothing usable, the file keeps only its prefix
    let mut b = full[..20].to_vec();
    b.extend_from_slice(&3u32.to_le_bytes());
    b.extend_from_slice(&[0xff, 0xff, 0xff]);
    fs::write(&p, &b).unwrap();
    assert!(BlockFile::new(&d, H0).load().unwrap().is_none());
    assert_eq!(fs::read(&p).unwrap(), full[..20]);
}

#[test]
fn block_file_follows_reorgs_cuts_and_new_tree_states() {
    let d = dir("blocks-reorg");
    let bs = compact_blocks();
    let mut f = BlockFile::new(&d, H0);
    f.save(&verified(&bs, bs.len())).unwrap();
    // another branch from block 60 on: the file is cut there and gets the new blocks
    let mut other = bs[..70].to_vec();
    for b in &mut other[60..] {
        b.hash[0] ^= 1;
    }
    assert_eq!(f.save(&verified(&other, 70)).unwrap(), 10);
    assert_eq!(load_blocks(&d), other);
    // a cut (failed check): the blocks after it are written again by the next save
    f.cut(20).unwrap();
    assert_eq!(load_blocks(&d), other[..20]);
    assert_eq!(f.save(&verified(&other, 70)).unwrap(), 50);
    assert_eq!(load_blocks(&d), other);
    // another starting tree state: the whole file is written again
    let mut v = verified(&bs[..5], 5);
    v.start_tree.as_mut().unwrap().time = 1;
    assert_eq!(f.save(&v).unwrap(), 5);
    let l = BlockFile::new(&d, H0).load().unwrap().unwrap();
    assert_eq!(open(&l.blocks), bs[..5]);
    assert_eq!(l.start_tree.time, 1);
    // cleared (the tree state failed its check): loads as nothing; the next save starts over
    f.clear().unwrap();
    assert!(BlockFile::new(&d, H0).load().unwrap().is_none());
    assert_eq!(f.save(&verified(&bs[..3], 3)).unwrap(), 3);
    assert_eq!(load_blocks(&d), bs[..3]);
}

#[test]
fn foreign_block_files_are_left_alone() {
    let d = dir("blocks-foreign");
    let bs = compact_blocks();
    let mut f = BlockFile::new(&d, H0);
    f.save(&verified(&bs[..5], 5)).unwrap();
    let p = f.path().to_path_buf();
    // a file whose content is for another first height
    let other = d.join(format!("blocks-{}.bin", H0 + 1));
    fs::copy(&p, &other).unwrap();
    let before = fs::read(&other).unwrap();
    assert!(BlockFile::new(&d, H0 + 1).load().is_err());
    assert_eq!(fs::read(&other).unwrap(), before);
    // not a block file at all
    fs::write(&p, b"not the file you are looking for").unwrap();
    assert!(BlockFile::new(&d, H0).load().is_err());
    assert_eq!(fs::read(&p).unwrap(), b"not the file you are looking for");
    // missing: nothing to load
    assert!(
        BlockFile::new(&dir("blocks-none"), H0)
            .load()
            .unwrap()
            .is_none()
    );
}

// ---- witness file ----

/// Records of a witness file: (height, hash, witness bytes); a partial last record is left out.
fn witness_records(b: &[u8]) -> Vec<(u32, [u8; 32], Vec<u8>)> {
    record_starts(b)
        .into_iter()
        .map(|i| {
            let n = u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as usize;
            let r = &b[i + 4..i + 4 + n];
            (
                u32::from_le_bytes(r[..4].try_into().unwrap()),
                r[4..36].try_into().unwrap(),
                r[36..].to_vec(),
            )
        })
        .collect()
}

fn hash_of(b: &CompactBlock) -> [u8; 32] {
    b.hash.as_slice().try_into().unwrap()
}

#[test]
fn witnesses_load_back_for_their_blocks_only() {
    let d = dir("witness-load");
    let bs = compact_blocks();
    let start = bs[0].height as u32;
    let mut wf = WitnessFile::new(&d, start);
    assert!(wf.load(&pack(&bs)).unwrap().witnesses.is_empty());
    let recs: Vec<(u32, [u8; 32], Vec<u8>)> = bs[..5]
        .iter()
        .map(|b| (b.height as u32, hash_of(b), vec![b.height as u8; 40]))
        .collect();
    assert_eq!(wf.append(&recs[..3]).unwrap(), 3);
    assert_eq!(wf.append(&recs[3..]).unwrap(), 2);
    let mut again = WitnessFile::new(&d, start);
    let l = again.load(&pack(&bs)).unwrap();
    assert_eq!(l.witnesses.len(), 5);
    for (h, _, w) in &recs {
        assert_eq!(&l.witnesses[h], w);
    }
    assert_eq!((l.dropped, l.cut), (0, 0));
    // the blocks of the file are fewer now: their witnesses only
    let l = WitnessFile::new(&d, start).load(&pack(&bs[..2])).unwrap();
    assert_eq!(l.witnesses.len(), 2);
    // a later record of a height wins
    let mut wf = WitnessFile::new(&d, start);
    wf.load(&pack(&bs[..2])).unwrap();
    wf.append(&[(start, hash_of(&bs[0]), vec![9; 50])]).unwrap();
    let l = WitnessFile::new(&d, start).load(&pack(&bs[..2])).unwrap();
    assert_eq!(l.witnesses[&start], vec![9; 50]);
}

#[test]
fn witness_of_a_replaced_block_is_dropped_and_the_file_rewritten() {
    let d = dir("witness-stale");
    let bs = compact_blocks();
    let start = bs[0].height as u32;
    let mut wf = WitnessFile::new(&d, start);
    wf.load(&pack(&bs)).unwrap();
    let mut recs: Vec<(u32, [u8; 32], Vec<u8>)> = bs[..8]
        .iter()
        .map(|b| (b.height as u32, hash_of(b), vec![1; 100]))
        .collect();
    // records for blocks that are not the stored ones (a reorg replaced them)
    for r in &mut recs[5..] {
        r.1[0] ^= 1;
    }
    wf.append(&recs).unwrap();
    let path = d.join(format!("witness-{start}.bin"));
    let before = fs::read(&path).unwrap();
    let l = WitnessFile::new(&d, start).load(&pack(&bs)).unwrap();
    let mut hs: Vec<u32> = l.witnesses.keys().copied().collect();
    hs.sort();
    assert_eq!(hs, (start..start + 5).collect::<Vec<_>>());
    assert_eq!(l.dropped, 3);
    let after = fs::read(&path).unwrap();
    assert!(after.len() < before.len());
    let kept = witness_records(&after);
    assert_eq!(kept.len(), 5);
    assert!(
        kept.iter()
            .all(|(h, hash, _)| *hash == hash_of(&bs[(h - start) as usize]))
    );
    // the rewritten file loads back the same and takes appends
    let mut wf = WitnessFile::new(&d, start);
    assert_eq!(wf.load(&pack(&bs)).unwrap().witnesses, l.witnesses);
    wf.append(&[(start + 6, hash_of(&bs[6]), vec![2; 10])])
        .unwrap();
    assert_eq!(
        WitnessFile::new(&d, start)
            .load(&pack(&bs))
            .unwrap()
            .witnesses
            .len(),
        6
    );
    // a few stale records (under a quarter of the file) are left in place
    let mut wf = WitnessFile::new(&d, start);
    wf.load(&pack(&bs)).unwrap();
    let mut stale = hash_of(&bs[7]);
    stale[0] ^= 1;
    wf.append(&[(start + 7, stale, vec![3; 10])]).unwrap();
    let before = fs::read(&path).unwrap();
    let l = WitnessFile::new(&d, start).load(&pack(&bs)).unwrap();
    assert_eq!((l.witnesses.len(), l.dropped), (6, 0));
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn partial_witness_record_is_cut_off_and_foreign_files_are_left_alone() {
    let d = dir("witness-partial");
    let bs = compact_blocks();
    let start = bs[0].height as u32;
    let mut wf = WitnessFile::new(&d, start);
    wf.load(&pack(&bs)).unwrap();
    wf.append(&[
        (start, hash_of(&bs[0]), vec![1; 30]),
        (start + 1, hash_of(&bs[1]), vec![2; 30]),
    ])
    .unwrap();
    let path = d.join(format!("witness-{start}.bin"));
    let good = fs::read(&path).unwrap();
    // a crash while writing the next record
    let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all(&[100, 0, 0, 0, 1, 2, 3]).unwrap();
    drop(f);
    let l = WitnessFile::new(&d, start).load(&pack(&bs)).unwrap();
    assert_eq!((l.witnesses.len(), l.cut), (2, 7));
    assert_eq!(fs::read(&path).unwrap(), good);
    // a record too short to hold height and hash ends the read there
    let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all(&[3, 0, 0, 0, 1, 2, 3]).unwrap();
    drop(f);
    let l = WitnessFile::new(&d, start).load(&pack(&bs)).unwrap();
    assert_eq!((l.witnesses.len(), l.cut), (2, 7));
    assert_eq!(fs::read(&path).unwrap(), good);
    // a witness file for another first height, or another kind of file: left alone
    let other = d.join(format!("witness-{}.bin", start + 1));
    fs::copy(&path, &other).unwrap();
    assert!(WitnessFile::new(&d, start + 1).load(&pack(&bs)).is_err());
    assert_eq!(fs::read(&other).unwrap(), good);
    let blocks_like = b"vlc-blocks-v1\0\0\0rest".to_vec();
    fs::write(&path, &blocks_like).unwrap();
    assert!(WitnessFile::new(&d, start).load(&pack(&bs)).is_err());
    assert_eq!(fs::read(&path).unwrap(), blocks_like);
}

#[test]
fn appending_to_a_witness_file_that_was_not_loaded_starts_it_afresh() {
    let d = dir("witness-fresh");
    let bs = compact_blocks();
    let start = bs[0].height as u32;
    let mut wf = WitnessFile::new(&d, start);
    wf.load(&pack(&bs)).unwrap();
    wf.append(&[(start, hash_of(&bs[0]), vec![1; 300])])
        .unwrap();
    // a second writer that never read the file replaces it instead of writing into it
    let mut fresh = WitnessFile::new(&d, start);
    fresh
        .append(&[(start + 1, hash_of(&bs[1]), vec![2; 10])])
        .unwrap();
    let recs = witness_records(&fs::read(d.join(format!("witness-{start}.bin"))).unwrap());
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].0, start + 1);
}

/// A crash while a file's prefix was first written leaves it shorter than the prefix. Such a
/// file counts as empty and is written afresh (it used to turn persistence off for good); a
/// short file that is not the start of our prefix is still left alone.
#[test]
fn files_cut_inside_their_prefix_count_as_empty() {
    let d = dir("cut-prefix");
    let c = chain();
    let bs = compact_blocks();
    // full files, for their real prefixes
    let mut hf = HeaderFile::new(&d, &checkpoint());
    hf.save(&c).unwrap();
    let mut bf = BlockFile::new(&d, H0);
    bf.save(&verified(&bs, bs.len())).unwrap();
    let mut wf = WitnessFile::new(&d, H0);
    wf.append(&[(H0, hash_of(&bs[0]), vec![1; 40])]).unwrap();
    let (hp, bp, wp) = (
        hf.path().to_path_buf(),
        bf.path().to_path_buf(),
        wf.path().to_path_buf(),
    );
    let (hb, bb, wb) = (
        fs::read(&hp).unwrap(),
        fs::read(&bp).unwrap(),
        fs::read(&wp).unwrap(),
    );
    for n in [1usize, 10, 16, 19] {
        fs::write(&bp, &bb[..n]).unwrap();
        let mut f = BlockFile::new(&d, H0);
        assert!(f.load().unwrap().is_none(), "block file cut at {n}");
        assert_eq!(f.save(&verified(&bs, bs.len())).unwrap(), bs.len());
        assert_eq!(load_blocks(&d), bs);

        fs::write(&wp, &wb[..n]).unwrap();
        let mut f = WitnessFile::new(&d, H0);
        assert!(
            f.load(&pack(&bs)).unwrap().witnesses.is_empty(),
            "witness file cut at {n}"
        );
        f.append(&[(H0, hash_of(&bs[0]), vec![2; 40])]).unwrap();
        let l = WitnessFile::new(&d, H0).load(&pack(&bs)).unwrap();
        assert_eq!(l.witnesses[&H0], vec![2; 40]);
    }
    for n in [0usize, 1, 16, 30, PREFIX as usize - 1] {
        fs::write(&hp, &hb[..n]).unwrap();
        let mut f = HeaderFile::new(&d, &checkpoint());
        assert!(f.load().unwrap().is_none(), "header file cut at {n}");
        assert_eq!(f.save(&c).unwrap(), 120);
        let l = HeaderFile::new(&d, &checkpoint()).load().unwrap().unwrap();
        assert_eq!(tips(&l.chain), tips(&c));
    }
    // short, but not our prefix: an error, and the file stays as it is
    let mut other = bb[..10].to_vec();
    other[3] ^= 1;
    fs::write(&bp, &other).unwrap();
    assert!(BlockFile::new(&d, H0).load().is_err());
    assert_eq!(fs::read(&bp).unwrap(), other);
    let mut other = hb[..30].to_vec();
    other[25] ^= 1; // the checkpoint hash part
    fs::write(&hp, &other).unwrap();
    assert!(HeaderFile::new(&d, &checkpoint()).load().is_err());
    assert_eq!(fs::read(&hp).unwrap(), other);
}

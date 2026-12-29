//! The test data around the end of the NU7 epoch, without a proxy: the real activation block of
//! NU8 fits the history built from it, and no longer does once a byte of the earlier history
//! nodes is changed. So the test-only start inside an epoch relaxes nothing.

use zwitness_core::compact::{CompactBlock, verify_compact_block};
use zwitness_core::fullblock::parse_full_block;
use zwitness_core::header::BlockHeader;
use zwitness_core::history::{EpochHistory, inside_epoch};

const NU8: u32 = 3_685_000;
const FIRST: u32 = NU8 - 11;

fn file(name: &str) -> Vec<u8> {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../zwitness-core/tests/fixtures"
    );
    std::fs::read(format!("{dir}/{name}")).unwrap()
}

/// Whether the activation block fits the epoch that begins with these earlier nodes.
fn fits(nodes: &[u8]) -> bool {
    inside_epoch::allow(FIRST, nodes);
    let ts = String::from_utf8(file(&format!("treestate_{}.json", FIRST - 1))).unwrap();
    let tree = |k: &str| {
        ts.split(&format!("\"{k}\": \""))
            .nth(1)
            .unwrap()
            .split('"')
            .next()
    };
    let mut h = EpochHistory::new_epoch(
        FIRST,
        tree("sapling").unwrap(),
        tree("orchard").unwrap(),
        tree("ironwood").unwrap(),
    )
    .unwrap();
    let headers = file(&format!("headers_{FIRST}.bin"));
    let blocks = file(&format!("compact_{FIRST}.bin"));
    let mut rest = &blocks[..];
    for (x, raw) in (FIRST..NU8).zip(headers.chunks(1487)) {
        let header = BlockHeader::parse(raw).unwrap();
        assert_eq!(rest[..4], x.to_le_bytes());
        let n = u32::from_le_bytes(rest[4..8].try_into().unwrap()) as usize;
        let cb = CompactBlock::decode_bytes(&rest[8..8 + n]).unwrap();
        rest = &rest[8 + n..];
        verify_compact_block(&cb, &header, x).unwrap();
        assert!(!h.at_epoch_end());
        h.append(x, &header, &cb).unwrap();
    }
    assert!(h.at_epoch_end());
    let next = parse_full_block(&file(&format!("full_{NU8}.bin")), NU8).unwrap();
    let ok = h
        .check_next_header(&next.header, next.auth_data_root().unwrap())
        .is_ok();
    assert_eq!(h.next_epoch().unwrap().epoch_start(), NU8);
    ok
}

#[test]
fn the_activation_block_commits_to_the_earlier_history() {
    let nodes = file(&format!("history_{}.bin", FIRST - 1));
    assert!(fits(&nodes));
    // the first byte is part of the first node's subtree commitment
    let mut wrong = nodes.clone();
    wrong[0] ^= 1;
    assert!(!fits(&wrong));
}

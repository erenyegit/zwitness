//! Offline tests of the P2P client against a local fake peer that serves real mainnet headers
//! (zwitness-core fixtures, heights 3,685,000..3,685,119), honestly or with tampering.

use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::thread;
use std::time::Duration;

use zwitness_core::header::BlockHeader;
use zwitness_p2p::codec::{self, read_message};
use zwitness_p2p::peer::Peer;
use zwitness_p2p::sync::{
    Checkpoint, PeerView, bootstrap, compare_with_peer, sync_from_peer, sync_from_peer_for,
};

const FIX: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../zwitness-core/tests/fixtures"
);

fn fixture_headers() -> Vec<BlockHeader> {
    let b = std::fs::read(format!("{FIX}/headers.bin")).unwrap();
    b.chunks(1487)
        .map(|c| BlockHeader::parse(c).unwrap())
        .collect()
}

#[derive(Clone, Copy)]
enum Mode {
    Honest,
    /// flips one byte of the header at this index when serving it
    Corrupt(usize),
    /// answers every `getheaders` with the headers from this index on
    AlwaysFrom(usize),
    /// sends a block with a different hash than requested
    WrongBlock,
    /// after this many answers, is on another chain: the headers after `upto`
    SwitchAfter(usize),
    /// closes the connection instead of giving another answer after this many
    LeaveAfter(usize),
}

/// Starts a fake peer serving `headers[..upto]`. Returns its address.
fn fake_peer(upto: usize, mode: Mode) -> SocketAddr {
    fake_peer_of(fixture_headers(), upto, mode)
}

/// Like Zebra, answers `getheaders` with at most 160 headers after the first locator hash it
/// knows (zebra-state `find_chain_intersection`, `MAX_FIND_BLOCK_HEADERS_RESULTS`).
fn fake_peer_of(all: Vec<BlockHeader>, upto: usize, mode: Mode) -> SocketAddr {
    fake_peer_counting(all, upto, mode, Default::default())
}

/// [`fake_peer_of`], counting the `getheaders` messages.
fn fake_peer_counting(
    all: Vec<BlockHeader>,
    upto: usize,
    mode: Mode,
    asked: Arc<AtomicUsize>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let parent = all[0].prev_hash();
    thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let send = |s: &mut std::net::TcpStream, cmd: &str, p: &[u8]| {
            s.write_all(&codec::encode(cmd, p)).unwrap()
        };
        // handshake
        let (cmd, _) = read_message(&mut s).unwrap().unwrap();
        assert_eq!(cmd, "version");
        send(
            &mut s,
            "version",
            &codec::version_payload(7, 1_800_000_000, "/fake:0/", 3_685_000 + upto as u32),
        );
        send(&mut s, "verack", &[]);
        send(&mut s, "ping", &1u64.to_le_bytes()); // must be answered with pong
        loop {
            let Ok(Ok((cmd, p))) = read_message(&mut s) else {
                return;
            };
            match cmd.as_str() {
                "getheaders" => {
                    let before = asked.fetch_add(1, SeqCst);
                    if matches!(mode, Mode::LeaveAfter(k) if before >= k) {
                        return;
                    }
                    let all = match mode {
                        Mode::SwitchAfter(k) if before >= k => &all[upto..],
                        _ => &all[..upto],
                    };
                    // version(4) + count + hashes + stop
                    let n = p[4] as usize;
                    let loc: Vec<[u8; 32]> = (0..n)
                        .map(|i| p[5 + 32 * i..37 + 32 * i].try_into().unwrap())
                        .collect();
                    let start = loc
                        .iter()
                        .find_map(|h| {
                            if *h == parent {
                                Some(0)
                            } else {
                                all.iter().position(|x| x.hash() == *h).map(|i| i + 1)
                            }
                        })
                        .unwrap_or(0);
                    let start = if let Mode::AlwaysFrom(k) = mode {
                        k
                    } else {
                        start
                    };
                    let end = (start + 160).min(all.len());
                    let mut out = Vec::new();
                    codec::write_compact_size(&mut out, (end - start) as u64);
                    for (i, h) in all[start..end].iter().enumerate() {
                        let mut raw = h.raw().to_vec();
                        if let Mode::Corrupt(k) = mode
                            && start + i == k
                        {
                            raw[1000] ^= 1;
                        }
                        out.extend_from_slice(&raw);
                        out.push(0);
                    }
                    send(&mut s, "headers", &out);
                }
                "getdata" => {
                    let block = std::fs::read(format!("{FIX}/full_3685006.bin")).unwrap();
                    let block = if matches!(mode, Mode::WrongBlock) {
                        std::fs::read(format!("{FIX}/full_3685007.bin")).unwrap()
                    } else {
                        block
                    };
                    send(&mut s, "block", &block);
                }
                _ => {}
            }
        }
    });
    addr
}

fn connect(addr: SocketAddr) -> Peer {
    Peer::connect(addr, Duration::from_secs(10)).unwrap()
}

#[test]
fn honest_peer_bootstrap_and_sync() {
    let mut p = connect(fake_peer(120, Mode::Honest));
    assert_eq!(p.info.user_agent, "/fake:0/");
    let mut chain = bootstrap(&mut p, &Checkpoint::mainnet_nu8()).unwrap();
    let r = sync_from_peer(&mut p, &mut chain).unwrap();
    assert_eq!(chain.tip_height(), 3_685_119);
    assert_eq!(r.added, 0, "bootstrap already took all 120 headers");
    assert_eq!(
        compare_with_peer(&mut p, &chain).unwrap(),
        PeerView::NothingNew
    );
}

#[test]
fn sync_in_steps_and_peer_views() {
    // bootstrap from a peer that only has 115 headers, then catch up from a full peer
    let mut short = connect(fake_peer(115, Mode::Honest));
    let mut chain = bootstrap(&mut short, &Checkpoint::mainnet_nu8()).unwrap();
    assert_eq!(chain.tip_height(), 3_685_114);
    let mut full = connect(fake_peer(120, Mode::Honest));
    assert_eq!(
        compare_with_peer(&mut full, &chain).unwrap(),
        PeerView::Ahead
    );
    let r = sync_from_peer(&mut full, &mut chain).unwrap();
    assert_eq!((r.added, chain.tip_height()), (5, 3_685_119));
    // its tip (3,685,114) is inside our locator, so it answers with no headers
    assert_eq!(
        compare_with_peer(&mut short, &chain).unwrap(),
        PeerView::NothingNew
    );
}

#[test]
fn corrupted_header_is_rejected() {
    // header index 117 = height 3,685,117, after the checkpoint
    let mut p = connect(fake_peer(120, Mode::Corrupt(117)));
    assert!(bootstrap(&mut p, &Checkpoint::mainnet_nu8()).is_err());
    // corruption inside the checkpoint context is rejected too
    let mut q = connect(fake_peer(120, Mode::Corrupt(50)));
    assert!(bootstrap(&mut q, &Checkpoint::mainnet_nu8()).is_err());
}

#[test]
fn wrong_checkpoint_is_rejected() {
    let mut p = connect(fake_peer(120, Mode::Honest));
    let mut cp = Checkpoint::mainnet_nu8();
    cp.hash[0] ^= 1;
    assert!(bootstrap(&mut p, &cp).is_err());
}

#[test]
fn block_download_is_checked_by_caller() {
    use zwitness_core::fullblock::parse_full_block;
    let mut p = connect(fake_peer(120, Mode::Honest));
    let chain = bootstrap(&mut p, &Checkpoint::mainnet_nu8()).unwrap();
    let h = 3_685_006;
    let raw = p.get_block(chain.get(h).unwrap().hash()).unwrap();
    parse_full_block(&raw, h)
        .unwrap()
        .verify_against(chain.get(h).unwrap())
        .unwrap();

    let mut liar = connect(fake_peer(120, Mode::WrongBlock));
    let raw = liar.get_block(chain.get(h).unwrap().hash()).unwrap();
    let fb = parse_full_block(&raw, h).unwrap();
    assert!(fb.verify_against(chain.get(h).unwrap()).is_err());
}

#[test]
fn idle_peer_answers_pings() {
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let (go, wait_go) = std::sync::mpsc::channel::<()>();
    thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let send = |s: &mut std::net::TcpStream, cmd: &str, p: &[u8]| {
            s.write_all(&codec::encode(cmd, p)).unwrap()
        };
        let _ = read_message(&mut s).unwrap().unwrap(); // version
        send(
            &mut s,
            "version",
            &codec::version_payload(7, 1_800_000_000, "/fake:0/", 1),
        );
        send(&mut s, "verack", &[]);
        let _ = read_message(&mut s).unwrap().unwrap(); // verack
        // once the client is idle: gossip, then a ping
        wait_go.recv().unwrap();
        send(&mut s, "inv", &codec::inv_payload(1, &[[9; 32]]));
        send(&mut s, "ping", &77u64.to_le_bytes());
        let (cmd, p) = read_message(&mut s).unwrap().unwrap();
        tx.send((cmd, p)).unwrap();
        // the connection stays open until the test is over
        let _ = wait_go.recv();
    });
    let mut p = Peer::connect(addr, Duration::from_secs(10)).unwrap();
    assert_eq!(p.service_idle().unwrap(), 0, "nothing pending yet");
    go.send(()).unwrap();
    let mut handled = 0;
    let (cmd, payload) = (0..500)
        .find_map(|_| {
            handled += p.service_idle().unwrap();
            rx.recv_timeout(Duration::from_millis(10)).ok()
        })
        .expect("no pong");
    assert_eq!(handled, 2, "inv dropped, ping answered");
    assert_eq!(
        (cmd.as_str(), payload),
        ("pong", 77u64.to_le_bytes().to_vec())
    );
}

/// A peer that answers `getdata` like zebrad: blocks while less than 1,000,000 bytes are
/// queued, then silently nothing for the rest of the request.
#[test]
fn large_blocks_over_the_getdata_byte_limit_are_requested_again() {
    use std::net::TcpListener;
    let hs = fixture_headers();
    // five "blocks" of ~400 KB: a real header followed by padding (get_blocks matches blocks by
    // the header hash only)
    let blocks: Vec<Vec<u8>> = hs[1..6]
        .iter()
        .map(|h| {
            let mut b = h.raw().to_vec();
            b.resize(400_000, 0);
            b
        })
        .collect();
    let hashes: Vec<[u8; 32]> = hs[1..6].iter().map(|h| h.hash()).collect();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let served = blocks.clone();
    let known = hashes.clone();
    thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let send = |s: &mut std::net::TcpStream, cmd: &str, p: &[u8]| {
            s.write_all(&codec::encode(cmd, p)).unwrap()
        };
        let _ = read_message(&mut s).unwrap().unwrap();
        send(
            &mut s,
            "version",
            &codec::version_payload(7, 1_800_000_000, "/fake:0/", 1),
        );
        send(&mut s, "verack", &[]);
        let mut getdatas = 0;
        while let Ok(Ok((cmd, p))) = read_message(&mut s) {
            if cmd == "getdata" {
                getdatas += 1;
                let mut total = 0;
                for (_, h) in codec::parse_inv(&p).unwrap().into_iter().take(16) {
                    if total >= 1_000_000 {
                        break;
                    }
                    let i = known.iter().position(|k| *k == h).unwrap();
                    total += served[i].len();
                    send(&mut s, "block", &served[i]);
                }
                let _ = tx.send(getdatas);
            }
        }
    });
    let mut p = Peer::connect(addr, Duration::from_secs(5)).unwrap();
    let got = p.get_blocks(&hashes).unwrap();
    assert_eq!(got, blocks);
    // 3 x 400 KB in the first answer, the other two after asking again
    let mut n = 0;
    while let Ok(k) = rx.recv_timeout(Duration::from_millis(200)) {
        n = k;
    }
    assert_eq!(n, 2);
}

/// Serves `blocks` (keyed by the hash of their first 1487 bytes) like zebrad: one `getdata` at a
/// time, in order, at most 16 hashes, blocks while less than 1,000,000 bytes are queued, and
/// `notfound` for unknown hashes. Returns its address and the number of `getdata` handled.
fn zebra_like_peer(
    blocks: Vec<Vec<u8>>,
) -> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::net::TcpListener;
    use std::sync::atomic::Ordering::SeqCst;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c2 = count.clone();
    let by_hash: std::collections::HashMap<[u8; 32], Vec<u8>> = blocks
        .into_iter()
        .map(|b| (zwitness_core::util::sha256d(&b[..1487]), b))
        .collect();
    thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let send = |s: &mut std::net::TcpStream, cmd: &str, p: &[u8]| {
            s.write_all(&codec::encode(cmd, p)).unwrap()
        };
        let _ = read_message(&mut s).unwrap().unwrap();
        send(
            &mut s,
            "version",
            &codec::version_payload(7, 1_800_000_000, "/fake:0/", 1),
        );
        send(&mut s, "verack", &[]);
        while let Ok(Ok((cmd, p))) = read_message(&mut s) {
            if cmd != "getdata" {
                continue;
            }
            c2.fetch_add(1, SeqCst);
            let mut total = 0;
            let mut missing = Vec::new();
            for (_, h) in codec::parse_inv(&p).unwrap().into_iter().take(16) {
                if total >= 1_000_000 {
                    break;
                }
                match by_hash.get(&h) {
                    Some(b) => {
                        total += b.len();
                        send(&mut s, "block", b);
                    }
                    None => missing.push(h),
                }
            }
            if !missing.is_empty() {
                send(&mut s, "notfound", &codec::inv_payload(2, &missing));
            }
        }
    });
    (addr, count)
}

/// Blocks of the given sizes, each a real header (so its hash is distinct) plus padding.
fn sized_blocks(sizes: &[usize]) -> (Vec<Vec<u8>>, Vec<[u8; 32]>) {
    let hs = fixture_headers();
    let blocks: Vec<Vec<u8>> = sizes
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let mut b = hs[i].raw().to_vec();
            b.resize((*n).max(1487), 0);
            b
        })
        .collect();
    let hashes = hs[..sizes.len()].iter().map(|h| h.hash()).collect();
    (blocks, hashes)
}

#[test]
fn pipelined_fetch_matches_sequential_with_mixed_sizes() {
    use std::sync::atomic::Ordering::SeqCst;
    // 70 blocks: mostly small, some 300-700 KB so that several getdata answers are cut at 1 MB
    let sizes: Vec<usize> = (0..70)
        .map(|i| {
            if i % 9 == 4 {
                300_000 + (i % 5) * 100_000
            } else {
                2_000 + i * 37
            }
        })
        .collect();
    let (blocks, hashes) = sized_blocks(&sizes);
    for depth in [1, 2, 4] {
        let (addr, count) = zebra_like_peer(blocks.clone());
        let mut p = Peer::connect(addr, Duration::from_secs(5)).unwrap();
        let got = p.fetch_blocks(&hashes, depth).unwrap();
        assert_eq!(got, blocks, "depth {depth}");
        // at least ceil(70 / 16) requests, more when answers were cut
        assert!(count.load(SeqCst) >= 5, "depth {depth}");
        // the connection is still usable afterwards
        assert_eq!(
            p.fetch_blocks(&hashes[..3], depth).unwrap(),
            blocks[..3].to_vec()
        );
    }
}

/// A block that is not wanted any more is not asked for, the answers to earlier requests are still
/// read, and the connection can be used for the next request.
#[test]
fn blocks_that_are_not_wanted_any_more_are_not_asked_for() {
    use std::cell::RefCell;
    use std::sync::atomic::Ordering::SeqCst;
    let sizes: Vec<usize> = (0..70).map(|i| 2_000 + i * 37).collect();
    let (blocks, hashes) = sized_blocks(&sizes);
    for depth in [1, 2] {
        // after this many blocks nothing is wanted; the requests sent by then are 16 blocks each
        for (enough, requests) in [(0, 0), (1, depth), (16, depth), (17, depth + 1)] {
            let (addr, count) = zebra_like_peer(blocks.clone());
            let mut p = Peer::connect(addr, Duration::from_secs(5)).unwrap();
            let got = RefCell::new(Vec::new());
            let wanted = |_: &[u8; 32]| got.borrow().len() < enough;
            let put = |h: [u8; 32], b: Vec<u8>| {
                got.borrow_mut().push((h, b));
                Ok(())
            };
            p.fetch_blocks_into(&hashes, depth, wanted, put).unwrap();
            let all: Vec<_> = hashes.iter().copied().zip(blocks.clone()).collect();
            assert_eq!(got.into_inner(), all[..16 * requests], "{depth}, {enough}");
            assert_eq!(count.load(SeqCst), requests, "depth {depth}, {enough}");
            assert_eq!(p.fetch_blocks(&hashes, depth).unwrap(), blocks);
        }
        // every third block is there already
        let (addr, _) = zebra_like_peer(blocks.clone());
        let mut p = Peer::connect(addr, Duration::from_secs(5)).unwrap();
        let mut got = Vec::new();
        let there: Vec<[u8; 32]> = hashes.iter().copied().step_by(3).collect();
        let put = |h, _| {
            got.push(h);
            Ok(())
        };
        p.fetch_blocks_into(&hashes, depth, |h| !there.contains(h), put)
            .unwrap();
        let rest: Vec<[u8; 32]> = hashes
            .iter()
            .copied()
            .filter(|h| !there.contains(h))
            .collect();
        assert_eq!(got, rest);
        // an error of the receiver ends the fetch
        let bad = |_, _| Err(zwitness_core::Error::Malformed("no".into()));
        assert!(p.fetch_blocks_into(&hashes, depth, |_| true, bad).is_err());
    }
}

#[test]
fn pipelined_fetch_reports_a_missing_block() {
    let (blocks, hashes) = sized_blocks(&[3_000; 40]);
    // the peer lacks block 33
    let mut served = blocks.clone();
    served.remove(33);
    let (addr, _) = zebra_like_peer(served);
    let mut p = Peer::connect(addr, Duration::from_secs(5)).unwrap();
    assert!(p.fetch_blocks(&hashes, 3).is_err());
}

/// A peer that sends its answer one byte at a time, each byte well within the read timeout:
/// the request must still end at its deadline, not one timeout per byte later.
#[test]
fn trickling_peer_hits_the_request_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let send = |s: &mut std::net::TcpStream, cmd: &str, p: &[u8]| {
            s.write_all(&codec::encode(cmd, p)).unwrap()
        };
        let _ = read_message(&mut s).unwrap().unwrap(); // version
        send(
            &mut s,
            "version",
            &codec::version_payload(7, 1_800_000_000, "/fake:0/", 1),
        );
        send(&mut s, "verack", &[]);
        let _ = read_message(&mut s).unwrap().unwrap(); // verack
        let _ = read_message(&mut s).unwrap().unwrap(); // getheaders
        let mut out = Vec::new();
        codec::write_compact_size(&mut out, 0);
        for b in codec::encode("headers", &out).iter().cycle().take(400) {
            if s.write_all(&[*b]).is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
    });
    let mut p = Peer::connect(addr, Duration::from_secs(1)).unwrap();
    let t0 = std::time::Instant::now();
    assert!(p.get_headers(&[[0; 32]]).is_err());
    let took = t0.elapsed();
    assert!(took < Duration::from_millis(2500), "took {took:?}");
}

/// Real mainnet headers 3,685,000..=3,685,310.
fn long_headers() -> Vec<BlockHeader> {
    let b = std::fs::read(format!("{FIX}/headers_long.bin")).unwrap();
    b.chunks(1487)
        .map(|c| BlockHeader::parse(c).unwrap())
        .collect()
}

/// The real chain up to `fork`, then `n` made-up headers with difficulty `bits`.
fn chain_with_branch(fork: u32, n: u32, bits: u32) -> zwitness_core::chain::HeaderChain {
    let hs = long_headers();
    let cp = Checkpoint::mainnet_nu8();
    let ctx = zwitness_core::daa::CONTEXT_LEN;
    let mut c =
        zwitness_core::chain::HeaderChain::from_checkpoint(cp.height, cp.hash, hs[..ctx].to_vec())
            .unwrap();
    let upto = (fork - 3_685_000 + 1) as usize;
    c.extend(hs[ctx..upto].to_vec(), 4).unwrap();
    assert_eq!(c.tip_height(), fork);
    for i in 0..n {
        let mut raw = c.tip().raw().to_vec();
        let prev = c.tip().hash();
        raw[4..36].copy_from_slice(&prev);
        raw[104..108].copy_from_slice(&bits.to_le_bytes());
        raw[108..112].copy_from_slice(&i.to_le_bytes());
        c.push_unchecked(BlockHeader::parse(&raw).unwrap());
    }
    c
}

/// Almost no work per header (the proof-of-work limit).
const EASY: u32 = 0x1f07_ffff;
/// Far more work per header than mainnet has.
const HARD: u32 = 0x1901_0000;

/// An honest peer pulls us off a branch with less work, whatever the branch's length. The peer
/// answers with 160 headers after the newest locator hash it knows; on a long branch that hash
/// is far below the fork, and all 160 are headers we have.
#[test]
fn stale_branches_of_any_length_are_left_for_the_most_work_chain() {
    let real = long_headers();
    let tip = 3_685_310;
    let fork = 3_685_290; // 178 blocks above the checkpoint
    let mut stuck = Vec::new();
    for n in [1, 5, 40, 200, 264, 300, 359, 1000] {
        let mut chain = chain_with_branch(fork, n, EASY);
        let mut p = connect(fake_peer_of(real.clone(), real.len(), Mode::Honest));
        let r = sync_from_peer(&mut p, &mut chain).unwrap();
        if chain.tip().hash() != real.last().unwrap().hash() {
            stuck.push(n);
            continue;
        }
        assert_eq!(chain.tip_height(), tip);
        assert_eq!(r.reorg, Some((fork, fork + n)));
    }
    assert_eq!(
        stuck, [0u32; 0],
        "still on the stale branch of these lengths"
    );
}

/// A turn that is over ends the sync after the batch at hand, keeps it, and another peer goes on
/// from there.
#[test]
fn a_sync_turn_ends_and_the_next_peer_goes_on() {
    let real = long_headers();
    let mut chain = chain_with_branch(3_685_115, 0, EASY);
    let mut a = connect(fake_peer_of(real.clone(), real.len(), Mode::Honest));
    let r = sync_from_peer_for(&mut a, &mut chain, Duration::ZERO).unwrap();
    assert!(r.more && r.added > 0, "{r:?}");
    assert!(a.has_more_headers());
    assert!(chain.tip_height() < 3_685_310);
    let mut b = connect(fake_peer_of(real.clone(), real.len(), Mode::Honest));
    let r = sync_from_peer_for(&mut b, &mut chain, Duration::from_secs(60)).unwrap();
    assert!(!r.more);
    assert!(!b.has_more_headers());
    assert_eq!(chain.tip().hash(), real.last().unwrap().hash());
    sync_from_peer(&mut a, &mut chain).unwrap();
    assert!(!a.has_more_headers(), "asked again, and that was all");
}

/// What a peer had more of is known after its connection breaks, on our branch and on one that
/// replaced it. Headers that fail a check are no sign of more.
#[test]
fn a_peer_that_breaks_off_had_more_headers() {
    let real = long_headers();
    // it answers once; the branch of one easy header is replaced by the first answer
    for branch in [0, 1] {
        let mut chain = chain_with_branch(3_685_115, branch, EASY);
        let mut p = connect(fake_peer_of(real.clone(), real.len(), Mode::LeaveAfter(1)));
        assert!(!p.has_more_headers());
        sync_from_peer(&mut p, &mut chain).unwrap_err();
        assert!(chain.tip_height() > 3_685_116, "the first answer is kept");
        assert!(p.has_more_headers(), "branch of {branch}");
    }
    let mut chain = chain_with_branch(3_685_115, 0, EASY);
    let mut p = connect(fake_peer_of(real.clone(), real.len(), Mode::Corrupt(150)));
    sync_from_peer(&mut p, &mut chain).unwrap_err();
    assert!(!p.has_more_headers());
}

/// A branch that takes longer than a turn: it is not taken while it has less work, what was
/// downloaded is kept with the peer, and it is taken once it has more.
#[test]
fn a_long_branch_goes_on_over_turns_until_it_has_more_work() {
    let real = long_headers();
    // 195 real headers after the fork: two answers; the first one has 160 headers from the checkpoint
    // on, 157 of them after the fork
    let fork = 3_685_115;
    let n = heavier_than(&real, fork, 157);
    let mut chain = chain_with_branch(fork, n, bits_after(&real, fork));
    let before = chain.tip().hash();
    let asked = Arc::new(AtomicUsize::new(0));
    let mut p = connect(fake_peer_counting(
        real.clone(),
        real.len(),
        Mode::Honest,
        asked.clone(),
    ));
    let r = sync_from_peer_for(&mut p, &mut chain, Duration::ZERO).unwrap();
    assert_eq!((r.reorg, r.unfinished_branch), (None, Some((fork, 157))));
    assert_eq!(chain.tip().hash(), before, "less work so far");
    assert_eq!(asked.load(SeqCst), 1);
    let r = sync_from_peer_for(&mut p, &mut chain, Duration::ZERO).unwrap();
    assert_eq!(r.reorg, Some((fork, fork + n)));
    assert_eq!(chain.tip().hash(), real.last().unwrap().hash());
    assert_eq!(asked.load(SeqCst), 2, "nothing is asked for twice");
}

/// A branch that ends with less work than ours is not downloaded again in every round; once
/// the peer has more of it, only that is asked for.
#[test]
fn a_finished_weaker_branch_is_not_downloaded_again() {
    let real = long_headers();
    let fork = 3_685_115;
    let mut chain = chain_with_branch(fork, 300, HARD);
    let before = chain.tip().hash();
    let asked = Arc::new(AtomicUsize::new(0));
    let mut p = connect(fake_peer_counting(
        real.clone(),
        real.len(),
        Mode::Honest,
        asked.clone(),
    ));
    for want in [2, 3, 4] {
        let r = sync_from_peer(&mut p, &mut chain).unwrap();
        assert_eq!(r.rejected_weaker_branch, Some(fork));
        assert_eq!(chain.tip().hash(), before);
        assert_eq!(asked.load(SeqCst), want);
    }
}

/// While a peer's branch is unfinished, our chain changes: another peer's headers make it that
/// same branch, or our chain grows. The kept part is compared with the chain as it is now.
#[test]
fn an_unfinished_branch_is_compared_with_the_chain_of_the_moment() {
    let real = long_headers();
    let fork = 3_685_115;
    let n = heavier_than(&real, fork, 157);
    let start = chain_with_branch(fork, n, bits_after(&real, fork));
    // another peer brought the whole branch meanwhile
    let mut chain = start.clone();
    let mut p = connect(fake_peer_of(real.clone(), real.len(), Mode::Honest));
    let r = sync_from_peer_for(&mut p, &mut chain, Duration::ZERO).unwrap();
    assert!(r.unfinished_branch.is_some());
    let mut chain = chain_with_branch(3_685_310, 0, EASY);
    let r = sync_from_peer(&mut p, &mut chain).unwrap();
    assert_eq!(
        (r.added, r.reorg, r.rejected_weaker_branch),
        (0, None, None)
    );
    assert_eq!(chain.tip().hash(), real.last().unwrap().hash());
    // our chain got more work than the whole branch meanwhile
    let mut p = connect(fake_peer_of(real.clone(), real.len(), Mode::Honest));
    let mut chain = start.clone();
    sync_from_peer_for(&mut p, &mut chain, Duration::ZERO).unwrap();
    let mut chain = chain_with_branch(fork, 300, HARD);
    let before = chain.tip().hash();
    let r = sync_from_peer(&mut p, &mut chain).unwrap();
    assert_eq!((r.reorg, r.rejected_weaker_branch), (None, Some(fork)));
    assert_eq!(chain.tip().hash(), before);
    // our chain changed below the fork: the fork is a lower one now
    let mut p = connect(fake_peer_of(real.clone(), real.len(), Mode::Honest));
    let mut chain = start.clone();
    sync_from_peer_for(&mut p, &mut chain, Duration::ZERO).unwrap();
    let mut chain = chain_with_branch(3_685_113, 1, EASY);
    let r = sync_from_peer(&mut p, &mut chain).unwrap();
    assert_eq!(r.reorg, Some((3_685_113, 3_685_114)));
    assert_eq!(chain.tip().hash(), real.last().unwrap().hash());
}

/// The peer leaves the branch it sent part of and is on our chain when asked again: the kept
/// part is dropped, and the peer is not refused.
#[test]
fn a_peer_that_left_its_branch_is_asked_afresh() {
    let real = long_headers();
    let fork = 3_685_115;
    let mut chain = chain_with_branch(fork, 300, bits_after(&real, fork));
    let before = chain.tip().hash();
    let ours = (chain.start_height()..=chain.tip_height()).map(|h| chain.get(h).unwrap().clone());
    let both: Vec<_> = real.iter().cloned().chain(ours).collect();
    let mut p = connect(fake_peer_of(both, real.len(), Mode::SwitchAfter(1)));
    let r = sync_from_peer_for(&mut p, &mut chain, Duration::ZERO).unwrap();
    assert_eq!(r.unfinished_branch, Some((fork, 157)));
    let r = sync_from_peer(&mut p, &mut chain).unwrap();
    assert_eq!(
        (
            r.added,
            r.reorg,
            r.unfinished_branch,
            r.rejected_weaker_branch
        ),
        (0, None, None, None)
    );
    assert_eq!(chain.tip().hash(), before);
}

/// A bad header in the second answer of a branch: the peer is refused, and the headers before
/// the bad one count only if they have more work than ours.
#[test]
fn a_bad_header_in_a_long_branch() {
    let real = long_headers();
    let fork = 3_685_115;
    let bad = (3_685_290 - 3_685_000) as usize;
    let n = heavier_than(&real, fork, 157);
    for (ours, taken) in [(n, true), (300, false)] {
        let mut chain = chain_with_branch(fork, ours, bits_after(&real, fork));
        let before = chain.tip().hash();
        let mut p = connect(fake_peer_of(real.clone(), real.len(), Mode::Corrupt(bad)));
        assert!(sync_from_peer(&mut p, &mut chain).is_err());
        if taken {
            assert_eq!(chain.tip().hash(), real[bad - 1].hash());
        } else {
            assert_eq!(chain.tip().hash(), before);
        }
    }
}

/// The number of headers with the difficulty of the first real one after `fork` whose work is just above that of the `k` real headers after
/// `fork`.
fn heavier_than(real: &[BlockHeader], fork: u32, k: u32) -> u32 {
    let mut c = chain_with_branch(fork, 0, EASY);
    let i = (fork - 3_685_000 + 1) as usize;
    c.extend(real[i..i + k as usize].to_vec(), 4).unwrap();
    let ours = chain_with_branch(fork, k + 100, bits_after(real, fork));
    (1..k + 100)
        .find(|n| {
            let mut x = ours.clone();
            x.truncate(fork + n).unwrap();
            x.work_after(fork) > c.work_after(fork)
        })
        .unwrap()
}

fn bits_after(real: &[BlockHeader], fork: u32) -> u32 {
    let raw = real[(fork - 3_685_000 + 1) as usize].raw();
    u32::from_le_bytes(raw[104..108].try_into().unwrap())
}

/// A peer's branch with less work than ours is not taken.
#[test]
fn branch_with_less_work_is_not_taken() {
    let real = long_headers();
    let fork = 3_685_290;
    for n in [30, 300] {
        let mut chain = chain_with_branch(fork, n, HARD);
        let before = chain.tip().hash();
        let mut p = connect(fake_peer_of(real.clone(), real.len(), Mode::Honest));
        let r = sync_from_peer(&mut p, &mut chain).unwrap();
        assert_eq!(r.rejected_weaker_branch, Some(fork), "branch of {n}");
        assert_eq!((r.added, r.reorg), (0, None));
        assert_eq!(chain.tip().hash(), before);
    }
}

/// A peer that is far behind us on our own chain is seen as behind (not as an error or a
/// branch), and one that keeps sending the same full answer cannot keep us asking.
#[test]
fn a_peer_far_behind_on_our_chain_is_behind() {
    let real = long_headers();
    let chain = chain_with_branch(3_685_310, 0, EASY);
    // it knows the checkpoint and 3 headers after it, or up to 170 after it
    for upto in [116, 283] {
        let mut p = connect(fake_peer_of(real.clone(), upto, Mode::Honest));
        let mut c = chain.clone();
        let r = sync_from_peer(&mut p, &mut c).unwrap();
        assert_eq!(
            (r.added, r.reorg, r.rejected_weaker_branch),
            (0, None, None)
        );
        assert_eq!(c.tip_height(), 3_685_310);
    }
    let mut p = connect(fake_peer_of(real, 311, Mode::AlwaysFrom(100)));
    let mut c = chain.clone();
    let r = sync_from_peer(&mut p, &mut c).unwrap();
    assert_eq!((r.added, r.reorg), (0, None));
}

/// The fork is found in a few questions however far it is from the newest shared locator hash.
#[test]
fn a_distant_fork_is_found_in_a_few_questions() {
    // nobody mined these headers; `compare_with_peer` only compares hashes
    let theirs = chain_with_branch(3_685_290, 11_000, EASY);
    let all: Vec<BlockHeader> = (3_685_000..=theirs.tip_height())
        .map(|h| theirs.get(h).unwrap().clone())
        .collect();
    // (3_688_123, 23_798): the second answer ends exactly at the fork, one below the lowest
    // hash the peer did not know
    // (3_695_529, 16_392): the peer knows the first hash of the second locator
    for (fork, n) in [
        (3_686_000, 5_000),
        (3_688_123, 23_798),
        (3_695_529, 16_392),
        (3_691_000, 300),
    ] {
        let mut ours = theirs.clone();
        ours.truncate(fork).unwrap();
        for i in 0..n {
            let mut raw = ours.tip().raw().to_vec();
            let prev = ours.tip().hash();
            raw[4..36].copy_from_slice(&prev);
            raw[108..112].copy_from_slice(&(i ^ 0xabcd_0000u32).to_le_bytes());
            ours.push_unchecked(BlockHeader::parse(&raw).unwrap());
        }
        let asked = Arc::new(AtomicUsize::new(0));
        let mut p = connect(fake_peer_counting(
            all.clone(),
            all.len(),
            Mode::Honest,
            asked.clone(),
        ));
        assert_eq!(
            compare_with_peer(&mut p, &ours).unwrap(),
            PeerView::Diverged(fork),
            "branch of {n}"
        );
        assert!(asked.load(SeqCst) <= 4, "{} questions", asked.load(SeqCst));
    }
}

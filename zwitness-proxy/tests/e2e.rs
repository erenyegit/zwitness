//! End-to-end: a wallet client talks to the proxy; the proxy talks to a fake upstream
//! lightwalletd (honest or lying) and a fake P2P peer, both serving real mainnet data from the
//! zwitness-core fixtures (heights 3,685,000..3,685,119, captured 2026-12-26).

use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering::SeqCst};
use std::thread;
use std::time::Instant;

use incrementalmerkletree::Hashable;
use incrementalmerkletree::frontier::CommitmentTree;
use orchard::tree::MerkleHashOrchard;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::transport::{Channel, Server};
use tonic::{Code, Request, Response, Status, Streaming};
use zcash_primitives::merkle_tree::{read_commitment_tree, write_commitment_tree};
use zwitness_core::compact::{CompactBlock, CompactTx};
use zwitness_core::fullblock::parse_full_block;
use zwitness_core::header::BlockHeader;
use zwitness_p2p::codec::{self, read_message};
use zwitness_p2p::sync::Checkpoint;
use zwitness_proxy::health::{self, Clock, ErrorKind, Reason, State, SystemClock};
use zwitness_proxy::rpc::compact_tx_streamer_client::CompactTxStreamerClient;
use zwitness_proxy::rpc::compact_tx_streamer_server::{CompactTxStreamer, CompactTxStreamerServer};
use zwitness_proxy::rpc::*;
use zwitness_proxy::service::ProxyService;
use zwitness_proxy::state::{PackedBlock, Shared, StoredBlock, Verified};
use zwitness_proxy::syncer::Syncer;
use zwitness_proxy::{Config, PeerSource, Start, connect_upstream_with, server_tls};

const FIX: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../zwitness-core/tests/fixtures"
);
const H0: u32 = 3_685_000;
const UP_TIP: u32 = 3_685_118;

/// First of the blocks before `H0` in the fixtures: the last ones of the NU7 epoch.
const NU7_END: u32 = H0 - 11;

fn headers() -> Vec<BlockHeader> {
    read_headers("headers.bin")
}

fn read_headers(file: &str) -> Vec<BlockHeader> {
    std::fs::read(format!("{FIX}/{file}"))
        .unwrap()
        .chunks(1487)
        .map(|c| BlockHeader::parse(c).unwrap())
        .collect()
}

/// The headers from `first` (`H0` or `NU7_END`) on.
fn headers_from(first: u32) -> Vec<BlockHeader> {
    let mut all = Vec::new();
    if first < H0 {
        all = read_headers(&format!("headers_{first}.bin"));
        assert_eq!(all.len() as u32, H0 - first);
    }
    all.extend(headers());
    all
}

fn compact() -> BTreeMap<u32, CompactBlock> {
    read_compact("compact.bin")
}

fn read_compact(file: &str) -> BTreeMap<u32, CompactBlock> {
    let b = std::fs::read(format!("{FIX}/{file}")).unwrap();
    let (mut m, mut i) = (BTreeMap::new(), 0);
    while i < b.len() {
        let h = u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let n = u32::from_le_bytes(b[i + 4..i + 8].try_into().unwrap()) as usize;
        m.insert(h, CompactBlock::decode_bytes(&b[i + 8..i + 8 + n]).unwrap());
        i += 8 + n;
    }
    m
}

fn full_raw(h: u32) -> Option<Vec<u8>> {
    std::fs::read(format!("{FIX}/full_{h}.bin")).ok()
}

fn treestate() -> TreeState {
    read_treestate(H0 - 1)
}

fn read_treestate(height: u32) -> TreeState {
    let s = std::fs::read_to_string(format!("{FIX}/treestate_{height}.json")).unwrap();
    let f = |k: &str| {
        let key = format!("\"{k}\": \"");
        let i = s.find(&key).unwrap() + key.len();
        s[i..i + s[i..].find('"').unwrap()].to_string()
    };
    TreeState {
        network: "main".into(),
        height: height as u64,
        hash: f("hash"),
        time: 0,
        sapling_tree: f("sapling"),
        orchard_tree: f("orchard"),
        ironwood_tree: f("ironwood"),
    }
}

fn read_tree<H: Hashable + Clone + zcash_primitives::merkle_tree::HashSer>(
    s: &str,
) -> CommitmentTree<H, 32> {
    if s.is_empty() {
        CommitmentTree::empty()
    } else {
        read_commitment_tree(&hex::decode(s).unwrap()[..]).unwrap()
    }
}
fn write_tree<H: Hashable + Clone + zcash_primitives::merkle_tree::HashSer>(
    t: &CommitmentTree<H, 32>,
) -> String {
    let mut out = Vec::new();
    write_commitment_tree(t, &mut out).unwrap();
    hex::encode(out)
}

fn orchard_node(c: &[u8]) -> MerkleHashOrchard {
    MerkleHashOrchard::from_bytes(&c.try_into().unwrap()).unwrap()
}

/// The tree state after block `h`: the starting trees with the note commitments of the compact
/// blocks H0..=h appended (and one empty Sapling leaf if `extra_leaf`).
fn tree_state_at(h: u32, extra_leaf: bool) -> TreeState {
    let start = treestate();
    let mut sapling = read_tree::<sapling::Node>(&start.sapling_tree);
    let mut orchard = read_tree::<MerkleHashOrchard>(&start.orchard_tree);
    let mut ironwood = read_tree::<MerkleHashOrchard>(&start.ironwood_tree);
    for b in compact().range(H0..=h).map(|(_, b)| b) {
        for tx in &b.vtx {
            for o in &tx.outputs {
                let n = sapling::Node::from_bytes(o.cmu.as_slice().try_into().unwrap()).unwrap();
                sapling.append(n).unwrap();
            }
            for a in &tx.actions {
                orchard.append(orchard_node(&a.cmx)).unwrap();
            }
            for a in &tx.ironwood_actions {
                ironwood.append(orchard_node(&a.cmx)).unwrap();
            }
        }
    }
    if extra_leaf {
        sapling.append(sapling::Node::empty_leaf()).unwrap();
    }
    let hd = &headers()[(h - H0) as usize];
    let mut disp = hd.hash();
    disp.reverse();
    TreeState {
        network: "main".into(),
        height: h as u64,
        hash: hex::encode(disp),
        time: hd.time(),
        sapling_tree: write_tree(&sapling),
        orchard_tree: write_tree(&orchard),
        ironwood_tree: write_tree(&ironwood),
    }
}

/// A transparent output in H0+1..=H0+20: height, txid, index, output.
fn utxo() -> (u32, Vec<u8>, u32, zwitness_core::compact::TxOut) {
    let c = compact();
    (H0 + 1..=H0 + 20)
        .find_map(|h| {
            c[&h]
                .vtx
                .iter()
                .find_map(|t| Some((h, t.txid.clone(), 0, t.vout.first()?.clone())))
        })
        .expect("fixture has a transparent output")
}

/// A block in H0+1..=H0+30 with two or more transactions and no shielded parts: replacing them
/// by one fake transaction keeps its note commitments and per-pool transaction counts.
fn transparent_only_block() -> Option<u32> {
    let c = compact();
    (H0 + 1..=H0 + 30).find(|h| {
        let b = &c[h];
        b.vtx.len() >= 2
            && b.vtx.iter().all(|t| {
                t.spends.is_empty()
                    && t.outputs.is_empty()
                    && t.actions.is_empty()
                    && t.ironwood_actions.is_empty()
            })
    })
}

fn has_shielded_output(tx: &CompactTx) -> bool {
    !tx.outputs.is_empty() || !tx.actions.is_empty() || !tx.ironwood_actions.is_empty()
}

/// First height in `lo..=hi` with a shielded output.
fn block_with_output(lo: u32, hi: u32) -> u32 {
    let c = compact();
    (lo..=hi)
        .find(|h| c[h].vtx.iter().any(has_shielded_output))
        .expect("fixture has an output block")
}

// ---------------------------------------------------------------- fake P2P peer

/// How a fake peer answers `getdata` (headers are always served honestly).
#[derive(Clone, Copy, PartialEq, Debug)]
enum PeerKind {
    Honest,
    /// waits this many milliseconds before each block
    Slow(u64),
    /// never answers
    Silent,
    /// never answers for this block, waits 100 ms before each other one
    SilentFor(u32),
    /// sends block H0 + 100 for every hash asked
    WrongBlock,
    /// after the handshake sends pings without end and reads nothing
    Flood,
    /// serves blocks, but answers every getheaders with no headers
    NoHeaders,
    /// right header and txids, one byte of auth data changed (see `alter_auth`)
    BadAuth,
    /// right header, one transaction byte changed (does not parse or fails the merkle root)
    BadTxs,
    /// right header, and a transaction that parses but is another one (see `another_tx`)
    AnotherTx,
    /// like `Slow` with these milliseconds, and from this block of a connection on (counted from
    /// 0) like `AnotherTx`
    TurnsBad(u64, usize),
    /// good blocks, in the order that `Order` names
    First(&'static Order),
    /// the same, but from the 19th block of the piece on like `AnotherTx`
    Second(&'static Order),
    /// knows the chain from `NU7_END` on, and does not have the block `HeldBack` names
    FromNu7(&'static HeldBack),
    /// knows more headers than one message holds; closes the connection when it is asked for
    /// the second one, while `HeldBack` names a height
    BreaksOff(&'static HeldBack),
    /// once `Gated` is armed, each block waits until the test lets it go
    Gated(&'static Gated),
    /// answers the first two requests of a piece only when `BothSent` says so
    Two(&'static BothSent),
}

/// The two requests that the proxy sends at once for a piece: whether the peer has read both, and
/// whether the test lets it answer.
#[derive(Debug, Default)]
struct BothSent {
    read: AtomicUsize,
    answer: AtomicUsize,
}

impl PartialEq for BothSent {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

/// What peers were asked for, and which of those blocks they may send.
#[derive(Debug, Default)]
struct Gated {
    armed: AtomicBool,
    /// heights asked for since then
    asked: std::sync::Mutex<Vec<u32>>,
    /// heights let go
    open: std::sync::Mutex<Vec<u32>>,
    /// all are let go
    all: AtomicBool,
}

impl Gated {
    /// Waits, not for ever, until the test lets this block go.
    fn wait(&self, h: u32) -> bool {
        let end = Instant::now() + std::time::Duration::from_secs(30);
        while !self.all.load(SeqCst) && !self.open.lock().unwrap().contains(&h) {
            if Instant::now() > end {
                return false;
            }
            thread::sleep(std::time::Duration::from_millis(1));
        }
        true
    }

    fn asked(&self) -> Vec<u32> {
        let mut a = self.asked.lock().unwrap().clone();
        a.sort();
        a
    }
}

impl PartialEq for Gated {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

/// Lets all blocks go when the test ends, also when it fails: the runtime waits for the checks.
struct OpenAtTheEnd(&'static Gated);

impl Drop for OpenAtTheEnd {
    fn drop(&mut self) {
        self.0.all.store(true, SeqCst);
    }
}

/// Height of a block that peers say they do not have, for as long as the test wants (0: none).
#[derive(Debug, Default)]
struct HeldBack {
    height: AtomicU32,
    /// how often it was asked for
    asked: AtomicUsize,
    /// how often a `FromNu7` peer was asked for headers
    headers: AtomicUsize,
    /// whether a `BreaksOff` peer sent the first headers of a sync
    began: AtomicBool,
    /// a `FromNu7` peer hangs up on whoever connects
    away: AtomicBool,
}

/// Two peers that share a piece of 30 blocks: neither sends a block of it before both were asked
/// for all of it, and `Second` sends no bad block before the proxy has dealt with the other 12 of
/// `First` (it answers a ping after each).
#[derive(Debug, Default)]
struct Order {
    asked: AtomicUsize,
    dealt_with: AtomicUsize,
}

impl PartialEq for Order {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

/// Waits until `n` is `least`; false if that takes too long, and then the test fails.
fn reached(n: &AtomicUsize, least: usize) -> bool {
    let end = Instant::now() + std::time::Duration::from_secs(30);
    while n.load(SeqCst) < least {
        if Instant::now() > end {
            return false;
        }
        thread::sleep(std::time::Duration::from_millis(1));
    }
    true
}

impl PartialEq for HeldBack {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

/// `raw` with one byte of auth data changed: parses, same header and txids, another
/// authDataRoot. v5+ txids do not cover auth data, so any peer can send this.
fn alter_auth(raw: &[u8], h: u32) -> Option<Vec<u8>> {
    let fb = parse_full_block(raw, h).ok()?;
    let adr = fb.auth_data_root().ok()?;
    (1..=200.min(raw.len())).find_map(|back| {
        let mut b = raw.to_vec();
        let i = b.len() - back;
        b[i] ^= 1;
        let f = parse_full_block(&b, h).ok()?;
        (f.header == fb.header && f.txids == fb.txids && f.auth_data_root().ok()? != adr)
            .then_some(b)
    })
}

/// `raw` with one byte of its first transaction changed.
fn alter_txs(raw: &[u8]) -> Vec<u8> {
    let mut b = raw.to_vec();
    b[zwitness_core::params::HEADER_SIZE + 10] ^= 1;
    b
}

/// `raw` with one byte of its first transaction changed so that the block still parses: the same
/// header, another txid. Only the header's merkle root tells it from the real block.
fn another_tx(raw: &[u8], h: u32) -> Vec<u8> {
    let real = parse_full_block(raw, h).unwrap();
    (zwitness_core::params::HEADER_SIZE + 1..raw.len())
        .find_map(|i| {
            let mut b = raw.to_vec();
            b[i] ^= 1;
            let f = parse_full_block(&b, h).ok()?;
            (f.header == real.header && f.txids != real.txids).then_some(b)
        })
        .expect("a byte that changes a txid and nothing else")
}

/// A flag that is set when the test's runtime ends, and then `wake` is called. The tests share one
/// process: a syncer or a fake peer that goes on after its test keeps its connections open.
fn ends_with_the_test(wake: impl FnOnce() + Send + 'static) -> Arc<AtomicBool> {
    struct End<F: FnOnce()>(Arc<AtomicBool>, Option<F>);
    impl<F: FnOnce()> Drop for End<F> {
        fn drop(&mut self) {
            self.0.store(true, SeqCst);
            (self.1.take().unwrap())();
        }
    }
    let stop = Arc::new(AtomicBool::new(false));
    // a runtime drops its tasks when it ends; a test without one has no such end
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        let end = End(stop.clone(), Some(wake));
        rt.spawn(async move {
            let _end = end;
            std::future::pending::<()>().await
        });
    }
    stop
}

fn fake_peer() -> SocketAddr {
    fake_peer_kind(PeerKind::Honest).0
}

/// A fake peer; returns its address and the number of `getdata` messages it received.
fn fake_peer_kind(kind: PeerKind) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let c = count.clone();
    // the listener waits for a connection: it gets one, to see that it is to end
    let stop = ends_with_the_test(move || drop(std::net::TcpStream::connect(addr)));
    thread::spawn(move || {
        for s in listener.incoming() {
            if stop.load(SeqCst) {
                return;
            }
            let Ok(s) = s else { continue };
            let c = c.clone();
            thread::spawn(move || serve_peer(s, kind, c));
        }
    });
    (addr, count)
}

/// `getheaders` messages all fake peers received (for `measure_load`, which runs alone).
static GETHEADERS: AtomicUsize = AtomicUsize::new(0);

fn serve_peer(mut s: std::net::TcpStream, kind: PeerKind, getdata: Arc<AtomicUsize>) {
    if matches!(kind, PeerKind::FromNu7(held) if held.away.load(SeqCst)) {
        return;
    }
    let first = match kind {
        PeerKind::FromNu7(_) => NU7_END,
        _ => H0,
    };
    let all = match kind {
        PeerKind::BreaksOff(_) => read_headers("headers_long.bin"),
        _ => headers_from(first),
    };
    let parent = all[0].prev_hash();
    let send = |s: &mut std::net::TcpStream, cmd: &str, p: &[u8]| {
        let _ = s.write_all(&codec::encode(cmd, p));
    };
    let mut blocks_sent = 0;
    // read before their turn
    let mut early = std::collections::VecDeque::new();
    loop {
        let (cmd, p) = match early.pop_front() {
            Some(m) => m,
            None => match read_message(&mut s) {
                Ok(Ok(m)) => m,
                _ => return,
            },
        };
        match cmd.as_str() {
            "version" => {
                send(
                    &mut s,
                    "version",
                    &codec::version_payload(7, 1_800_000_000, "/fake:0/", H0 + 119),
                );
                send(&mut s, "verack", &[]);
                if kind == PeerKind::Flood {
                    while s
                        .write_all(&codec::encode("ping", &1u64.to_le_bytes()))
                        .is_ok()
                    {}
                    return;
                }
            }
            "getheaders" if kind == PeerKind::NoHeaders => send(&mut s, "headers", &[0]),
            "getheaders" => {
                GETHEADERS.fetch_add(1, SeqCst);
                if let PeerKind::FromNu7(held) = kind {
                    held.headers.fetch_add(1, SeqCst);
                }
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
                if let PeerKind::BreaksOff(held) = kind {
                    if start == 0 {
                        held.began.store(true, SeqCst);
                    } else if held.height.load(SeqCst) > 0 {
                        held.asked.fetch_add(1, SeqCst);
                        return;
                    }
                }
                let end = (start + 160).min(all.len());
                let mut out = Vec::new();
                codec::write_compact_size(&mut out, (end - start) as u64);
                for h in &all[start..end] {
                    out.extend_from_slice(h.raw());
                    out.push(0);
                }
                send(&mut s, "headers", &out);
            }
            "getdata" => {
                getdata.fetch_add(1, SeqCst);
                if kind == PeerKind::Silent {
                    continue;
                }
                let inv = codec::parse_inv(&p).unwrap();
                if let PeerKind::First(o) | PeerKind::Second(o) = kind
                    && inv.len() == codec::GETDATA_MAX_BLOCK_COUNT
                {
                    // two of them are sent at once: this is the rest of the piece
                    if early.is_empty() {
                        let Ok(Ok(rest)) = read_message(&mut s) else {
                            return;
                        };
                        early.push_back(rest);
                    }
                    o.asked.fetch_add(1, SeqCst);
                    if !reached(&o.asked, 2) {
                        return;
                    }
                    blocks_sent = 0; // of this piece
                }
                if let PeerKind::Two(t) = kind
                    && inv.len() == codec::GETDATA_MAX_BLOCK_COUNT
                    && t.read.load(SeqCst) == 0
                {
                    let Ok(Ok(second)) = read_message(&mut s) else {
                        return;
                    };
                    assert_eq!(second.0, "getdata");
                    early.push_back(second);
                    t.read.store(2, SeqCst);
                    if !reached(&t.answer, 1) {
                        return;
                    }
                }
                let mut missing = Vec::new();
                for (_, hash) in inv {
                    if let PeerKind::Slow(ms) | PeerKind::TurnsBad(ms, _) = kind {
                        thread::sleep(std::time::Duration::from_millis(ms));
                    }
                    if let PeerKind::Second(o) = kind
                        && blocks_sent >= 18
                        && !reached(&o.dealt_with, 12)
                    {
                        return;
                    }
                    let h = if kind == PeerKind::WrongBlock {
                        Some(H0 + 100)
                    } else {
                        all.iter()
                            .position(|x| x.hash() == hash)
                            .map(|i| first + i as u32)
                    };
                    if let PeerKind::FromNu7(held) = kind
                        && h == Some(held.height.load(SeqCst))
                    {
                        held.asked.fetch_add(1, SeqCst);
                        missing.push(hash);
                        continue;
                    }
                    if let PeerKind::Gated(g) = kind
                        && g.armed.load(SeqCst)
                        && let Some(h) = h
                    {
                        g.asked.lock().unwrap().push(h);
                        if !g.wait(h) {
                            return;
                        }
                    }
                    if let PeerKind::SilentFor(t) = kind {
                        if h == Some(t) {
                            continue;
                        }
                        thread::sleep(std::time::Duration::from_millis(100));
                    }
                    let raw = h.and_then(|h| {
                        let b = full_raw(h)?;
                        Some(match kind {
                            PeerKind::BadAuth => alter_auth(&b, h).unwrap_or(b),
                            PeerKind::BadTxs => alter_txs(&b),
                            PeerKind::AnotherTx => another_tx(&b, h),
                            PeerKind::TurnsBad(_, n) if blocks_sent >= n => another_tx(&b, h),
                            PeerKind::Second(_) if blocks_sent >= 18 => another_tx(&b, h),
                            _ => b,
                        })
                    });
                    match raw {
                        Some(b) => {
                            send(&mut s, "block", &b);
                            blocks_sent += 1;
                            if let PeerKind::First(o) = kind {
                                send(&mut s, "ping", &[7; 8]);
                                loop {
                                    match read_message(&mut s) {
                                        Ok(Ok((cmd, _))) if cmd == "pong" => break,
                                        Ok(Ok(m)) => early.push_back(m),
                                        _ => return,
                                    }
                                }
                                // blocks sent before the piece do not count
                                if o.asked.load(SeqCst) == 2 {
                                    o.dealt_with.fetch_add(1, SeqCst);
                                }
                            }
                        }
                        None => missing.push(hash),
                    }
                }
                if !missing.is_empty() {
                    send(
                        &mut s,
                        "notfound",
                        &codec::inv_payload(codec::MSG_BLOCK, &missing),
                    );
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------- fake upstream lightwalletd

#[derive(Clone, Copy, PartialEq, Debug)]
enum Mode {
    Honest,
    /// changes one note commitment (cmx/cmu) in this block
    Commitment(u32),
    /// changes one ciphertext byte in this block
    Ciphertext(u32),
    /// like `Ciphertext`, in the first block range that covers this block only
    CiphertextOnce(u32),
    /// tree states (other than the starting one) with one empty Sapling leaf appended: same
    /// roots, sizes one too large
    ExtraEmptyLeaf,
    /// adds an input spending the test UTXO (`utxo()`) to the first transaction of this block
    FakeSpend(u32),
    /// lists a second UTXO mined above the upstream tip
    UtxoAboveTip,
    /// labels the UTXO with another address
    UtxoWrongLabel,
    /// lists the UTXO twice
    UtxoTwice,
    /// lists no UTXO
    UtxoNone,
    /// lists an unspent post-quantum output of [`PQ_ADDR`], or for a request without that address
    /// the UTXO marked as a post-quantum one
    UtxoPq,
    /// address history: ignores the end of the range
    TaddrIgnoreEnd,
    /// address history: adds this transaction at the end
    TaddrExtra([u8; 32]),
    /// replaces the transactions of this block by one whose "txid" is the merkle root
    InnerTxids(u32),
    /// removes the last transaction of this block
    DropTx(u32),
    /// GetTransaction claims height + 1
    TxWrongHeight,
    /// GetTransaction says that every transaction is not mined yet
    TxUnmined,
    /// GetTransaction returns another transaction
    TxSwap,
    /// starting tree state with a different (valid) Sapling tree
    BadTreeState,
    /// the first block range sends this many blocks, then nothing more, without ending
    StallOnce(usize),
    /// the first block range arrives one block every 50 ms
    TrickleOnce,
    /// has the block of the newest header too
    AtHeaderTip,
    /// address history: one transaction, then nothing more, without ending
    TaddrStall,
    /// tree states (other than the starting one) name another block
    OtherBranch,
    /// starting tree state with the right sizes and one Ironwood node changed
    BadTreeNode,
    /// starting tree state that already ends with the first Ironwood commitment of block H0,
    /// and block H0 without that action: the trees after H0 are the real ones
    ShiftedStart,
    /// changes one byte of one Orchard subtree root
    BadSubtreeRoot,
    /// answers nothing (tip, server info, tree state and blocks all fail)
    Down,
    /// names its tip, but ends every block range at the height the test set in the [`Valve`],
    /// and changes one ciphertext byte in the block the test names there
    Limited,
}

/// Address streams of `TaddrStall` the fake upstream has open.
static LIVE: AtomicUsize = AtomicUsize::new(0);

struct Live;

impl Live {
    fn new() -> Self {
        LIVE.fetch_add(1, SeqCst);
        Live
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        LIVE.fetch_sub(1, SeqCst);
    }
}

struct FakeUp {
    mode: Mode,
    /// `CiphertextOnce` has altered its block
    altered: AtomicBool,
    blocks: BTreeMap<u32, CompactBlock>,
    txs: HashMap<[u8; 32], (Vec<u8>, u32)>,
    tip_hash: [u8; 32],
    /// stops tree-state and subtree-root requests until the test lets them go
    hold: Option<Arc<Hold>>,
    valve: Arc<Valve>,
}

/// What the test sets and sees of an upstream in `Limited`.
struct Valve {
    /// highest block sent
    upto: AtomicU32,
    /// newest block named
    tip: AtomicU32,
    /// block ranges ended early so far
    cut: AtomicUsize,
    /// UTXO requests so far, in any mode
    utxo_calls: AtomicUsize,
    /// block to change like `Ciphertext` (0: none)
    bad: AtomicU32,
    /// sends the next address history as the test says, in any mode
    feed: std::sync::Mutex<Option<tokio::sync::mpsc::Receiver<Result<RawTransaction, Status>>>>,
    /// address histories asked for with a `feed`
    fed: AtomicUsize,
    /// holds the sync round when it asks for the newest block, until the test lets it go
    pause: AtomicBool,
    /// rounds held so far
    paused: AtomicUsize,
    /// the next answer to GetTransaction, in any mode
    tx: std::sync::Mutex<Option<RawTransaction>>,
    /// the next answer to GetAddressUtxos, in any mode
    utxos: std::sync::Mutex<Option<Vec<GetAddressUtxosReply>>>,
    /// the answer to GetTreeState, in any mode
    tree: std::sync::Mutex<Option<Result<TreeState, Status>>>,
    /// tree states asked for so far
    tree_calls: AtomicUsize,
    /// the height of the last of them
    tree_at: AtomicU32,
    /// holds the answers to GetTransaction and GetAddressUtxos until the test lets them go
    hold_answers: std::sync::Mutex<Option<Arc<Hold>>>,
}

impl Valve {
    async fn wait_if_held(&self) {
        let hold = self.hold_answers.lock().unwrap().clone();
        if let Some(h) = hold {
            h.arrived.add_permits(1);
            h.go.acquire().await.unwrap().forget();
        }
    }
}

impl Default for Valve {
    fn default() -> Self {
        Valve {
            upto: u32::MAX.into(),
            tip: UP_TIP.into(),
            cut: AtomicUsize::new(0),
            utxo_calls: AtomicUsize::new(0),
            bad: AtomicU32::new(0),
            feed: Default::default(),
            fed: AtomicUsize::new(0),
            pause: AtomicBool::new(false),
            paused: AtomicUsize::new(0),
            tx: Default::default(),
            utxos: Default::default(),
            tree: Default::default(),
            tree_calls: AtomicUsize::new(0),
            tree_at: AtomicU32::new(0),
            hold_answers: Default::default(),
        }
    }
}

struct Hold {
    arrived: tokio::sync::Semaphore,
    go: tokio::sync::Semaphore,
}

impl FakeUp {
    async fn wait_if_held(&self) {
        if let Some(h) = &self.hold {
            h.arrived.add_permits(1);
            h.go.acquire().await.unwrap().forget();
        }
    }
}

fn raw_txs() -> HashMap<[u8; 32], (Vec<u8>, u32)> {
    let mut m = HashMap::new();
    for h in H0..=H0 + 119 {
        if let Some(raw) = full_raw(h) {
            let fb = parse_full_block(&raw, h).unwrap();
            for (tx, id) in fb.txs.iter().zip(&fb.txids) {
                let mut b = Vec::new();
                tx.write(&mut b).unwrap();
                m.insert(*id, (b, h));
            }
        }
    }
    m
}

fn first_ironwood_tx(b: &mut CompactBlock) -> &mut CompactTx {
    let tx = b
        .vtx
        .iter_mut()
        .find(|t| !t.ironwood_actions.is_empty())
        .unwrap();
    assert!(tx.ironwood_actions.len() > 1);
    tx
}

/// The starting tree state as a lying upstream sends it.
fn change_start(mut t: TreeState, mode: Mode) -> TreeState {
    match mode {
        // a valid tree with another size
        Mode::BadTreeState => t.sapling_tree = String::new(),
        Mode::BadTreeNode => {
            let mut b = hex::decode(&t.ironwood_tree).unwrap();
            assert_eq!(b[0], 1, "the tree has a left leaf");
            b[1] ^= 1; // its lowest bit: still a field element
            t.ironwood_tree = hex::encode(b);
        }
        Mode::ShiftedStart => {
            let mut tree = read_tree::<MerkleHashOrchard>(&t.ironwood_tree);
            let first = first_ironwood_tx(&mut compact().remove(&H0).unwrap()).ironwood_actions[0]
                .cmx
                .clone();
            tree.append(orchard_node(&first)).unwrap();
            t.ironwood_tree = write_tree(&tree);
        }
        _ => {}
    }
    t
}

fn tamper(mut b: CompactBlock, mode: Mode) -> CompactBlock {
    let h = b.height as u32;
    match mode {
        Mode::Commitment(t) if t == h => {
            let tx = b.vtx.iter_mut().find(|t| has_shielded_output(t)).unwrap();
            // flipping the lowest bit keeps the field element canonical, so it still parses
            if let Some(a) = tx.actions.first_mut() {
                a.cmx[0] ^= 1;
            } else if let Some(o) = tx.outputs.first_mut() {
                o.cmu[0] ^= 1;
            } else {
                tx.ironwood_actions[0].cmx[0] ^= 1;
            }
        }
        Mode::Ciphertext(t) if t == h => {
            let tx = b.vtx.iter_mut().find(|t| has_shielded_output(t)).unwrap();
            if let Some(a) = tx.actions.first_mut() {
                a.ciphertext[10] ^= 1;
            } else if let Some(o) = tx.outputs.first_mut() {
                o.ciphertext[10] ^= 1;
            } else {
                tx.ironwood_actions[0].ciphertext[10] ^= 1;
            }
        }
        Mode::ShiftedStart if h == H0 => {
            first_ironwood_tx(&mut b).ironwood_actions.remove(0);
        }
        Mode::DropTx(t) if t == h => {
            b.vtx.pop();
        }
        Mode::FakeSpend(t) if t == h => {
            let (_, txid, index, _) = utxo();
            b.vtx[0].vin.push(zwitness_core::compact::CompactTxIn {
                prevout_txid: txid,
                prevout_index: index,
            });
        }
        Mode::InnerTxids(t) if t == h => {
            let root = headers()[(h - H0) as usize].merkle_root();
            b.vtx = vec![CompactTx {
                txid: root.to_vec(),
                ..Default::default()
            }];
        }
        _ => {}
    }
    b
}

type BoxStream<T> = std::pin::Pin<Box<dyn tokio_stream::Stream<Item = Result<T, Status>> + Send>>;

fn nope<T>() -> Result<T, Status> {
    Err(Status::unimplemented("fake"))
}

#[tonic::async_trait]
impl CompactTxStreamer for FakeUp {
    async fn get_latest_block(&self, _: Request<ChainSpec>) -> Result<Response<BlockId>, Status> {
        if self.mode == Mode::Down {
            return Err(Status::unavailable("fake is down"));
        }
        if self.mode == Mode::AtHeaderTip {
            return Ok(Response::new(BlockId {
                height: (UP_TIP + 1) as u64,
                hash: headers()[(UP_TIP + 1 - H0) as usize].hash().to_vec(),
            }));
        }
        if self.valve.pause.load(SeqCst) {
            self.valve.paused.fetch_add(1, SeqCst);
            while self.valve.pause.load(SeqCst) {
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
        }
        if self.mode == Mode::Limited {
            return Ok(Response::new(block_id(self.valve.tip.load(SeqCst))));
        }
        Ok(Response::new(BlockId {
            height: UP_TIP as u64,
            hash: self.tip_hash.to_vec(),
        }))
    }
    async fn get_block(&self, _: Request<BlockId>) -> Result<Response<CompactBlock>, Status> {
        nope()
    }
    async fn get_block_nullifiers(
        &self,
        _: Request<BlockId>,
    ) -> Result<Response<CompactBlock>, Status> {
        nope()
    }
    type GetBlockRangeStream = BoxStream<CompactBlock>;
    async fn get_block_range(
        &self,
        r: Request<BlockRange>,
    ) -> Result<Response<Self::GetBlockRangeStream>, Status> {
        if self.mode == Mode::Down {
            return Err(Status::unavailable("fake is down"));
        }
        let r = r.into_inner();
        let (s, mut e) = (r.start.unwrap().height as u32, r.end.unwrap().height as u32);
        if self.mode == Mode::Limited && self.valve.upto.load(SeqCst) < e {
            self.valve.cut.fetch_add(1, SeqCst);
            e = self.valve.upto.load(SeqCst);
            if e < s {
                return Ok(Response::new(Box::pin(tokio_stream::empty())));
            }
        }
        let mode = match self.mode {
            Mode::CiphertextOnce(t) if (s..=e).contains(&t) && !self.altered.swap(true, SeqCst) => {
                Mode::Ciphertext(t)
            }
            Mode::CiphertextOnce(_) => Mode::Honest,
            Mode::Limited => Mode::Ciphertext(self.valve.bad.load(SeqCst)),
            m => m,
        };
        let v: Vec<Result<CompactBlock, Status>> = self
            .blocks
            .range(s..=e.min(UP_TIP + u32::from(self.mode == Mode::AtHeaderTip)))
            .map(|(_, b)| Ok(tamper(b.clone(), mode)))
            .collect();
        if self.mode == Mode::TrickleOnce && !self.altered.swap(true, SeqCst) {
            let slow = tokio_stream::iter(v).then(|b| async {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                b
            });
            return Ok(Response::new(Box::pin(slow)));
        }
        if let Mode::StallOnce(n) = self.mode
            && !self.altered.swap(true, SeqCst)
        {
            let some = tokio_stream::iter(v.into_iter().take(n));
            return Ok(Response::new(Box::pin(
                some.chain(tokio_stream::pending::<Result<CompactBlock, Status>>()),
            )));
        }
        Ok(Response::new(Box::pin(tokio_stream::iter(v))))
    }
    type GetBlockRangeNullifiersStream = BoxStream<CompactBlock>;
    async fn get_block_range_nullifiers(
        &self,
        _: Request<BlockRange>,
    ) -> Result<Response<Self::GetBlockRangeNullifiersStream>, Status> {
        nope()
    }
    async fn get_transaction(
        &self,
        r: Request<TxFilter>,
    ) -> Result<Response<RawTransaction>, Status> {
        self.valve.wait_if_held().await;
        if let Some(t) = self.valve.tx.lock().unwrap().take() {
            return Ok(Response::new(t));
        }
        let want: [u8; 32] = r.into_inner().hash.try_into().unwrap();
        let (data, h) = self
            .txs
            .get(&want)
            .cloned()
            .ok_or_else(|| Status::not_found("tx"))?;
        Ok(Response::new(match self.mode {
            Mode::TxWrongHeight => RawTransaction {
                data,
                height: (h + 1) as u64,
            },
            Mode::TxUnmined => RawTransaction { data, height: 0 },
            Mode::TxSwap => {
                let other = self
                    .txs
                    .iter()
                    .find(|(k, (_, hh))| **k != want && *hh == h)
                    .unwrap()
                    .1
                    .0
                    .clone();
                RawTransaction {
                    data: other,
                    height: h as u64,
                }
            }
            _ => RawTransaction {
                data,
                height: h as u64,
            },
        }))
    }
    async fn send_transaction(
        &self,
        _: Request<RawTransaction>,
    ) -> Result<Response<SendResponse>, Status> {
        nope()
    }
    type GetTaddressTxidsStream = BoxStream<RawTransaction>;
    async fn get_taddress_txids(
        &self,
        r: Request<TransparentAddressBlockFilter>,
    ) -> Result<Response<Self::GetTaddressTxidsStream>, Status> {
        if self.valve.feed.lock().unwrap().is_none() {
            return nope();
        }
        self.get_taddress_transactions(r).await
    }
    type GetTaddressTransactionsStream = BoxStream<RawTransaction>;
    async fn get_taddress_transactions(
        &self,
        r: Request<TransparentAddressBlockFilter>,
    ) -> Result<Response<Self::GetTaddressTransactionsStream>, Status> {
        if let Some(feed) = self.valve.feed.lock().unwrap().take() {
            self.valve.fed.fetch_add(1, SeqCst);
            return Ok(Response::new(Box::pin(ReceiverStream::new(feed))));
        }
        let f = r.into_inner();
        let range = f.range.unwrap();
        let lo = range.start.unwrap().height as u32;
        let hi = match self.mode {
            Mode::TaddrIgnoreEnd => u32::MAX,
            _ => range.end.unwrap().height as u32,
        };
        let script = zwitness_core::taddr::script_of(&f.address)
            .ok_or_else(|| Status::invalid_argument("fake: address"))?;
        let mut v = history(&self.txs, &script, lo, hi);
        if let Mode::TaddrExtra(id) = self.mode {
            let (d, h) = self.txs[&id].clone();
            v.push((h, d));
        }
        let out: Vec<Result<RawTransaction, Status>> = v
            .into_iter()
            .map(|(h, data)| {
                Ok(RawTransaction {
                    data,
                    height: h as u64,
                })
            })
            .collect();
        if self.mode == Mode::TaddrStall {
            let live = Live::new();
            let some = tokio_stream::iter(out.into_iter().take(1));
            let rest = tokio_stream::pending::<Result<RawTransaction, Status>>();
            return Ok(Response::new(Box::pin(some.chain(rest).map(move |r| {
                let _ = &live;
                r
            }))));
        }
        Ok(Response::new(Box::pin(tokio_stream::iter(out))))
    }
    async fn get_taddress_balance(
        &self,
        _: Request<AddressList>,
    ) -> Result<Response<Balance>, Status> {
        nope()
    }
    async fn get_taddress_balance_stream(
        &self,
        _: Request<Streaming<Address>>,
    ) -> Result<Response<Balance>, Status> {
        nope()
    }
    type GetMempoolTxStream = BoxStream<CompactTx>;
    async fn get_mempool_tx(
        &self,
        _: Request<GetMempoolTxRequest>,
    ) -> Result<Response<Self::GetMempoolTxStream>, Status> {
        nope()
    }
    type GetMempoolStreamStream = BoxStream<RawTransaction>;
    async fn get_mempool_stream(
        &self,
        _: Request<Empty>,
    ) -> Result<Response<Self::GetMempoolStreamStream>, Status> {
        nope()
    }
    async fn get_tree_state(&self, r: Request<BlockId>) -> Result<Response<TreeState>, Status> {
        if self.mode == Mode::Down {
            return Err(Status::unavailable("fake is down"));
        }
        self.valve.tree_calls.fetch_add(1, SeqCst);
        let h = r.into_inner().height as u32;
        self.valve.tree_at.store(h, SeqCst);
        self.wait_if_held().await;
        if let Some(t) = self.valve.tree.lock().unwrap().clone() {
            return t.map(Response::new);
        }
        if (H0..=UP_TIP).contains(&h) {
            let mut t = tree_state_at(h, self.mode == Mode::ExtraEmptyLeaf);
            if self.mode == Mode::OtherBranch {
                t.hash = "00".repeat(32);
            }
            return Ok(Response::new(t));
        }
        if h != H0 - 1 && h != NU7_END - 1 {
            return Err(Status::not_found("fake has no tree state there"));
        }
        Ok(Response::new(change_start(read_treestate(h), self.mode)))
    }
    async fn get_latest_tree_state(
        &self,
        _: Request<Empty>,
    ) -> Result<Response<TreeState>, Status> {
        nope()
    }
    type GetSubtreeRootsStream = BoxStream<SubtreeRoot>;
    async fn get_subtree_roots(
        &self,
        req: Request<GetSubtreeRootsArg>,
    ) -> Result<Response<Self::GetSubtreeRootsStream>, Status> {
        self.wait_if_held().await;
        let arg = req.into_inner();
        let name = ["sapling", "orchard", "ironwood"][arg.shielded_protocol as usize];
        let mut rows = upstream_subtrees(name);
        if self.mode == Mode::BadSubtreeRoot && name == "orchard" {
            rows[100].root_hash[3] ^= 1;
        }
        let n = if arg.max_entries == 0 {
            usize::MAX
        } else {
            arg.max_entries as usize
        };
        let out: Vec<_> = rows
            .into_iter()
            .skip(arg.start_index as usize)
            .take(n)
            .map(Ok)
            .collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(out))))
    }
    async fn get_address_utxos(
        &self,
        r: Request<GetAddressUtxosArg>,
    ) -> Result<Response<GetAddressUtxosReplyList>, Status> {
        self.valve.utxo_calls.fetch_add(1, SeqCst);
        self.valve.wait_if_held().await;
        if let Some(address_utxos) = self.valve.utxos.lock().unwrap().take() {
            return Ok(Response::new(GetAddressUtxosReplyList { address_utxos }));
        }
        let (h, txid, index, out) = utxo();
        let u = GetAddressUtxosReply {
            address: if self.mode == Mode::UtxoWrongLabel {
                OTHER_ADDR.into()
            } else {
                utxo_address()
            },
            txid,
            index: index as i32,
            script: out.script_pub_key,
            value_zat: out.value as i64,
            height: h as u64,
            pq: None,
        };
        let mut address_utxos = match self.mode {
            Mode::UtxoNone => vec![],
            Mode::UtxoPq => {
                let pq = Some(PqOutputData {
                    format: 0,
                    scheme: 1,
                    commitment: hex::decode(PQ_COMMITMENT).unwrap(),
                });
                vec![if r.into_inner().addresses.iter().any(|a| a == PQ_ADDR) {
                    GetAddressUtxosReply {
                        address: PQ_ADDR.into(),
                        script: vec![],
                        pq,
                        ..u.clone()
                    }
                } else {
                    GetAddressUtxosReply { pq, ..u.clone() }
                }]
            }
            _ => vec![u.clone()],
        };
        if self.mode == Mode::UtxoTwice {
            address_utxos.push(u.clone());
        }
        if self.mode == Mode::UtxoAboveTip {
            address_utxos.push(GetAddressUtxosReply {
                height: (UP_TIP + 1) as u64,
                index: 7,
                ..u
            });
        }
        Ok(Response::new(GetAddressUtxosReplyList { address_utxos }))
    }
    type GetAddressUtxosStreamStream = BoxStream<GetAddressUtxosReply>;
    async fn get_address_utxos_stream(
        &self,
        _: Request<GetAddressUtxosArg>,
    ) -> Result<Response<Self::GetAddressUtxosStreamStream>, Status> {
        self.valve.utxo_calls.fetch_add(1, SeqCst);
        nope()
    }
    async fn get_lightd_info(&self, _: Request<Empty>) -> Result<Response<LightdInfo>, Status> {
        if self.mode == Mode::Down {
            return Err(Status::unavailable("fake is down"));
        }
        Ok(Response::new(LightdInfo {
            vendor: "fake".into(),
            chain_name: "main".into(),
            block_height: UP_TIP as u64,
            ..Default::default()
        }))
    }
    async fn get_standard_fee(&self, _: Request<Empty>) -> Result<Response<StandardFee>, Status> {
        nope()
    }
    async fn ping(
        &self,
        _: Request<zwitness_proxy::rpc::Duration>,
    ) -> Result<Response<PingResponse>, Status> {
        nope()
    }
}

// ---------------------------------------------------------------- harness

async fn serve<S>(svc: CompactTxStreamerServer<S>) -> SocketAddr
where
    S: CompactTxStreamer,
{
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(
        Server::builder()
            .add_service(svc)
            .serve_with_incoming(TcpListenerStream::new(l)),
    );
    addr
}

async fn serve_tls<S>(svc: CompactTxStreamerServer<S>) -> SocketAddr
where
    S: CompactTxStreamer,
{
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/tls");
    let tls = server_tls(
        &std::fs::read(format!("{dir}/cert.pem")).unwrap(),
        &std::fs::read(format!("{dir}/key.pem")).unwrap(),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(
        Server::builder()
            .tls_config(tls)
            .unwrap()
            .add_service(svc)
            .serve_with_incoming(TcpListenerStream::new(l)),
    );
    addr
}

async fn start(mode: Mode) -> CompactTxStreamerClient<Channel> {
    start_opts(mode, false).await.0
}

/// Starts fake upstream, fake peer and the proxy; returns a wallet client and the proxy address.
async fn start_opts(mode: Mode, tls: bool) -> (CompactTxStreamerClient<Channel>, SocketAddr) {
    let (w, addr, _) = start_full(mode, tls, false).await;
    (w, addr)
}

/// Freezes the connections a [`Relay`] has so far: they stay open but stop forwarding, like a
/// connection a middlebox dropped silently. Later connections work.
#[derive(Clone)]
struct Relay {
    accepted: Arc<AtomicUsize>,
    frozen_below: Arc<AtomicUsize>,
}

impl Relay {
    fn freeze_existing(&self) {
        self.frozen_below.store(self.accepted.load(SeqCst), SeqCst);
    }
}

async fn relay(to: SocketAddr) -> (SocketAddr, Relay) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let r = Relay {
        accepted: Arc::new(AtomicUsize::new(0)),
        frozen_below: Arc::new(AtomicUsize::new(0)),
    };
    let r2 = r.clone();
    tokio::spawn(async move {
        loop {
            let (a, _) = l.accept().await.unwrap();
            let id = r2.accepted.fetch_add(1, SeqCst);
            let frozen = r2.frozen_below.clone();
            let b = tokio::net::TcpStream::connect(to).await.unwrap();
            let (ar, aw) = a.into_split();
            let (br, bw) = b.into_split();
            for (mut rd, mut wr) in [(ar, bw), (br, aw)] {
                let frozen = frozen.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = vec![0u8; 65536];
                    loop {
                        let n = match rd.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        if id < frozen.load(SeqCst) {
                            // hold everything, keep the socket open
                            std::future::pending::<()>().await;
                        }
                        if wr.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }
    });
    (addr, r)
}

/// Starts fake upstream (optionally behind a [`Relay`]), fake peer and the proxy.
async fn start_full(
    mode: Mode,
    tls: bool,
    via_relay: bool,
) -> (CompactTxStreamerClient<Channel>, SocketAddr, Option<Relay>) {
    let hs = headers();
    let up = FakeUp {
        mode,
        blocks: compact(),
        txs: raw_txs(),
        tip_hash: hs[(UP_TIP - H0) as usize].hash(),
        altered: AtomicBool::new(false),
        hold: None,
        valve: Arc::default(),
    };
    let mut up_addr = serve(CompactTxStreamerServer::new(up)).await;
    let mut rl = None;
    if via_relay {
        let (a, r) = relay(up_addr).await;
        up_addr = a;
        rl = Some(r);
    }
    let mut cfg = Config::mainnet(&format!("http://{up_addr}"), Start::Nu8);
    cfg.peers = PeerSource::Fixed(vec![fake_peer()]);
    cfg.target_peers = 1;
    cfg.poll = std::time::Duration::from_millis(200);
    cfg.peer_timeout = std::time::Duration::from_secs(5);
    let client = connect_upstream_with(&cfg.upstream, std::time::Duration::from_secs(1))
        .await
        .unwrap();
    let shared = Shared::new(cfg);
    let syncer = Syncer::new(
        shared.clone(),
        tokio::runtime::Handle::current(),
        client.clone(),
    );
    let stop = ends_with_the_test(|| ());
    thread::spawn(move || syncer.run_until(stop));
    let svc = CompactTxStreamerServer::new(ProxyService::new(shared, client));
    if !tls {
        let proxy = serve(svc).await;
        return (
            CompactTxStreamerClient::connect(format!("http://{proxy}"))
                .await
                .unwrap(),
            proxy,
            rl,
        );
    }
    let proxy = serve_tls(svc).await;
    let ca = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/tls/ca.pem")).unwrap();
    let ch = tonic::transport::Endpoint::from_shared(format!("https://localhost:{}", proxy.port()))
        .unwrap()
        .tls_config(
            tonic::transport::ClientTlsConfig::new()
                .ca_certificate(tonic::transport::Certificate::from_pem(ca))
                .domain_name("localhost"),
        )
        .unwrap()
        .connect()
        .await
        .unwrap();
    (CompactTxStreamerClient::new(ch), proxy, rl)
}

/// Starts fake upstream, fake peers of the given kinds and the proxy, with full-block pieces of
/// `piece` blocks; returns a wallet client and each peer's `getdata` count.
async fn start_peers(
    mode: Mode,
    kinds: &[PeerKind],
    piece: usize,
) -> (CompactTxStreamerClient<Channel>, Vec<Arc<AtomicUsize>>) {
    start_peers_dir(mode, kinds, piece, None).await
}

/// [`start_peers`] with a data directory for the header file.
async fn start_peers_dir(
    mode: Mode,
    kinds: &[PeerKind],
    piece: usize,
    data_dir: Option<std::path::PathBuf>,
) -> (CompactTxStreamerClient<Channel>, Vec<Arc<AtomicUsize>>) {
    let (w, counts, _) = start_peers_shared(mode, kinds, piece, data_dir).await;
    (w, counts)
}

/// [`start_peers_dir`], also returning the proxy's shared state.
async fn start_peers_shared(
    mode: Mode,
    kinds: &[PeerKind],
    piece: usize,
    data_dir: Option<std::path::PathBuf>,
) -> (
    CompactTxStreamerClient<Channel>,
    Vec<Arc<AtomicUsize>>,
    Arc<Shared>,
) {
    start_peers_with(mode, kinds, piece, data_dir, |_| {}).await
}

/// [`start_peers_shared`] with a last change to the configuration.
async fn start_peers_with(
    mode: Mode,
    kinds: &[PeerKind],
    piece: usize,
    data_dir: Option<std::path::PathBuf>,
    tweak: impl FnOnce(&mut Config),
) -> (
    CompactTxStreamerClient<Channel>,
    Vec<Arc<AtomicUsize>>,
    Arc<Shared>,
) {
    let clock = Box::new(SystemClock::default());
    start_peers_clock(mode, kinds, piece, data_dir, clock, tweak).await
}

/// [`start_peers_with`] with the clock of the health report.
async fn start_peers_clock(
    mode: Mode,
    kinds: &[PeerKind],
    piece: usize,
    data_dir: Option<std::path::PathBuf>,
    clock: Box<dyn Clock>,
    tweak: impl FnOnce(&mut Config),
) -> (
    CompactTxStreamerClient<Channel>,
    Vec<Arc<AtomicUsize>>,
    Arc<Shared>,
) {
    let valve = Arc::default();
    start_peers_valve(mode, kinds, piece, data_dir, clock, valve, tweak).await
}

/// [`start_peers_clock`] with the test's hand on the upstream.
async fn start_peers_valve(
    mode: Mode,
    kinds: &[PeerKind],
    piece: usize,
    data_dir: Option<std::path::PathBuf>,
    clock: Box<dyn Clock>,
    valve: Arc<Valve>,
    tweak: impl FnOnce(&mut Config),
) -> (
    CompactTxStreamerClient<Channel>,
    Vec<Arc<AtomicUsize>>,
    Arc<Shared>,
) {
    let hs = headers();
    let mut blocks = compact();
    blocks.append(&mut read_compact(&format!("compact_{NU7_END}.bin")));
    let up = FakeUp {
        mode,
        blocks,
        txs: raw_txs(),
        tip_hash: hs[(UP_TIP - H0) as usize].hash(),
        altered: AtomicBool::new(false),
        hold: None,
        valve,
    };
    let up_addr = serve(CompactTxStreamerServer::new(up)).await;
    let mut cfg = Config::mainnet(&format!("http://{up_addr}"), Start::Nu8);
    let (addrs, counts): (Vec<SocketAddr>, Vec<Arc<AtomicUsize>>) =
        kinds.iter().map(|k| fake_peer_kind(*k)).unzip();
    cfg.peers = PeerSource::Fixed(addrs);
    cfg.target_peers = kinds.len();
    cfg.full_check_piece = piece;
    cfg.data_dir = data_dir;
    cfg.poll = std::time::Duration::from_millis(200);
    cfg.peer_timeout = std::time::Duration::from_secs(2);
    tweak(&mut cfg);
    let client = connect_upstream_with(&cfg.upstream, std::time::Duration::from_secs(1))
        .await
        .unwrap();
    let shared = Shared::with_clock(cfg, clock);
    let syncer = Syncer::new(
        shared.clone(),
        tokio::runtime::Handle::current(),
        client.clone(),
    );
    let stop = ends_with_the_test(|| ());
    thread::spawn(move || syncer.run_until(stop));
    let svc = CompactTxStreamerServer::new(ProxyService::new(shared.clone(), client));
    let proxy = serve(svc).await;
    (
        CompactTxStreamerClient::connect(format!("http://{proxy}"))
            .await
            .unwrap(),
        counts,
        shared,
    )
}

/// The blocks of a range as they arrive, and the error that ended the stream, if any.
async fn range_partial(
    w: &mut CompactTxStreamerClient<Channel>,
    s: u32,
    e: u32,
) -> (Vec<CompactBlock>, Option<Status>) {
    let r = BlockRange {
        start: Some(BlockId {
            height: s as u64,
            hash: vec![],
        }),
        end: Some(BlockId {
            height: e as u64,
            hash: vec![],
        }),
        pool_types: vec![],
    };
    let mut st = match w.get_block_range(r).await {
        Ok(st) => st.into_inner(),
        Err(e) => return (vec![], Some(e)),
    };
    let mut out = Vec::new();
    loop {
        match st.message().await {
            Ok(Some(b)) => out.push(b),
            Ok(None) => return (out, None),
            Err(e) => return (out, Some(e)),
        }
    }
}

/// Waits until the proxy reports a verified tip (or gives up after `secs`).
async fn tip(w: &mut CompactTxStreamerClient<Channel>, secs: u64) -> Result<BlockId, Status> {
    let end = Instant::now() + std::time::Duration::from_secs(secs);
    loop {
        let r = w
            .get_latest_block(ChainSpec {})
            .await
            .map(|r| r.into_inner());
        if r.is_ok() || Instant::now() > end {
            return r;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

async fn range(
    w: &mut CompactTxStreamerClient<Channel>,
    s: u32,
    e: u32,
    pools: Vec<i32>,
) -> Result<Vec<CompactBlock>, Status> {
    let r = BlockRange {
        start: Some(BlockId {
            height: s as u64,
            hash: vec![],
        }),
        end: Some(BlockId {
            height: e as u64,
            hash: vec![],
        }),
        pool_types: pools,
    };
    let mut st = w.get_block_range(r).await?.into_inner();
    let mut out = Vec::new();
    while let Some(b) = st.message().await? {
        out.push(b);
    }
    Ok(out)
}

// ---------------------------------------------------------------- tests

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn honest_upstream_full_flow() {
    let mut w = start(Mode::Honest).await;
    let hs = headers();
    let c = compact();
    // header tip 3,685,119; upstream tip 3,685,118; the history check at 119 makes 118 servable
    let t = tip(&mut w, 60).await.unwrap();
    assert_eq!(t.height, UP_TIP as u64);
    assert_eq!(t.hash, hs[(UP_TIP - H0) as usize].hash().to_vec());

    // default (shielded) range: hashes from the verified headers, no transparent parts, no fee
    let bs = range(&mut w, H0 + 1, H0 + 30, vec![]).await.unwrap();
    assert_eq!(bs.len(), 30);
    for b in &bs {
        let h = b.height as u32;
        assert_eq!(b.hash, hs[(h - H0) as usize].hash().to_vec());
        assert!(
            b.vtx.iter().all(|t| t.vin.is_empty()
                && t.vout.is_empty()
                && t.fee == 0
                && t.pq_vout.is_empty())
        );
        let m = b.chain_metadata.clone().unwrap();
        assert!(m.orchard_commitment_tree_size > 0 && m.sapling_commitment_tree_size > 0);
    }
    // all non-PQ pools: every transaction except PQ-only ones (lightwalletd FilterTxPool rule);
    // 3,685,005 has one tx with only pqVin/pqVout, which is not served (pqCompactSupport = false)
    let all = range(&mut w, H0 + 5, H0 + 5, vec![1, 2, 3, 4])
        .await
        .unwrap();
    let non_pq = |b: &CompactBlock| {
        b.vtx
            .iter()
            .filter(|t| {
                !(t.vin.is_empty()
                    && t.vout.is_empty()
                    && t.spends.is_empty()
                    && t.outputs.is_empty()
                    && t.actions.is_empty()
                    && t.ironwood_actions.is_empty())
            })
            .count()
    };
    assert_eq!(c[&(H0 + 5)].vtx.len(), 5);
    assert_eq!(all[0].vtx.len(), non_pq(&c[&(H0 + 5)]));
    assert_eq!(all[0].vtx.len(), 4);
    // backward order
    let back = range(&mut w, H0 + 10, H0 + 1, vec![]).await.unwrap();
    assert_eq!(
        back.iter().map(|b| b.height as u32).collect::<Vec<_>>(),
        (H0 + 1..=H0 + 10).rev().collect::<Vec<_>>()
    );
    // GetBlock gives every transaction (the PQ-only one with its PQ fields removed)
    let one = w
        .get_block(BlockId {
            height: (H0 + 5) as u64,
            hash: vec![],
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(one.vtx.len(), 5);
    assert!(
        one.vtx
            .iter()
            .all(|t| t.pq_vin.is_empty() && t.pq_vout.is_empty())
    );

    // blocks whose full block no peer has cannot be fully checked: refused (retryable), not
    // served
    let e = range(&mut w, H0 + 31, H0 + 32, vec![]).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable, "{e}");

    // range checks
    assert_eq!(
        range(&mut w, H0 - 1, H0 + 1, vec![])
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        range(&mut w, UP_TIP, UP_TIP + 1, vec![])
            .await
            .unwrap_err()
            .code(),
        Code::OutOfRange
    );
    assert_eq!(
        range(&mut w, H0 + 1, H0 + 2, vec![5])
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );

    // tree state at activation - 1 (the verified start)
    let ts = w
        .get_tree_state(BlockId {
            height: (H0 - 1) as u64,
            hash: vec![],
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ts.sapling_tree, treestate().sapling_tree);

    // transaction lookup: height from the verified chain
    let (id, h) = raw_txs()
        .into_iter()
        .map(|(k, (_, h))| (k, h))
        .find(|(_, h)| *h == H0 + 6)
        .unwrap();
    let tx = w
        .get_transaction(TxFilter {
            block: None,
            index: 0,
            hash: id.to_vec(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(tx.height, h as u64);

    // info reflects the verified tip; unverifiable methods are refused
    let info = w.get_lightd_info(Empty {}).await.unwrap().into_inner();
    assert_eq!(
        (info.block_height, info.pq_compact_support),
        (UP_TIP as u64, false)
    );
    assert!(info.vendor.contains("zwitness"));
    assert_eq!(
        w.get_mempool_stream(Empty {}).await.unwrap_err().code(),
        Code::Unimplemented
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn altered_note_commitment_is_never_served() {
    let t = block_with_output(H0 + 40, H0 + 110);
    let mut w = start(Mode::Commitment(t)).await;
    let e = tip(&mut w, 8).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable);
    assert!(e.message().contains("hashBlockCommitments"), "{e}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn altered_ciphertext_is_caught_by_full_block_check() {
    let t = block_with_output(H0 + 1, H0 + 30);
    let mut w = start(Mode::Ciphertext(t)).await;
    // the history check does not cover ciphertexts, so blocks become servable ...
    assert_eq!(tip(&mut w, 60).await.unwrap().height, UP_TIP as u64);
    // ... a neighbour passes its full-block check (asked first: once the altered block is
    // refused, the syncer drops it and the blocks after it, a neighbour above included, until
    // upstream sends them again) ...
    let other = if t == H0 + 1 { H0 + 2 } else { H0 + 1 };
    let id = |h: u32| BlockId {
        height: h as u64,
        hash: vec![],
    };
    w.get_block(id(other)).await.unwrap();
    // ... the altered block is refused ...
    let e = w.get_block(id(t)).await.unwrap_err();
    assert_eq!(e.code(), Code::DataLoss);
    assert!(
        e.message().contains("differs from the P2P full block"),
        "{e}"
    );
    // ... and never served while upstream keeps altering it (dropped, fetched again, refused)
    for _ in 0..20 {
        assert!(w.get_block(id(t)).await.is_err());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropped_transaction_stops_at_the_last_good_block() {
    let (mut w, _, shared) =
        start_peers_shared(Mode::DropTx(H0 + 10), &[PeerKind::Honest], 64, None).await;
    // blocks before the bad one are stored; the check at 3,685,010 (full block from P2P) covers them
    wait_state(&shared, "checked the good blocks", |v| {
        v.checked_tip == Some(H0 + 9)
    })
    .await;
    // they can be asked for, and nothing above them, for as long as upstream stays wrong
    for _ in 0..10 {
        w.get_block(block_id(H0 + 9)).await.unwrap();
        let e = w.get_block(block_id(H0 + 10)).await.unwrap_err();
        assert_eq!(e.code(), Code::Unavailable, "{e}");
        // and no wallet is told that the chain ends there; it is told what went wrong
        let e = w.get_latest_block(ChainSpec {}).await.unwrap_err();
        assert_eq!(e.code(), Code::Unavailable, "{e}");
        assert!(e.message().contains("still catching up"), "{e}");
        assert_eq!(shared.v.read().unwrap().checked_tip, Some(H0 + 9));
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let e = w.get_latest_block(ChainSpec {}).await.unwrap_err();
    assert!(e.message().contains("UPSTREAM DATA REJECTED"), "{e}");
}

/// A wrong starting tree state gets nothing served: neither blocks nor the tree state itself,
/// with and without the full-block check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_starting_tree_state_is_never_served() {
    for mode in [Mode::BadTreeState, Mode::BadTreeNode, Mode::ShiftedStart] {
        for full in [true, false] {
            let (mut w, _, shared) =
                start_peers_with(mode, &[PeerKind::Honest; 2], 64, None, |c| {
                    c.full_block_check = full
                })
                .await;
            let end = Instant::now() + std::time::Duration::from_secs(60);
            // seen, judged and dropped at least twice (each round asks for it again)
            loop {
                if let Ok(b) = w.get_latest_block(ChainSpec {}).await {
                    panic!(
                        "{mode:?} full {full}: serving up to {}",
                        b.into_inner().height
                    );
                }
                if shared.v.read().unwrap().start_rejections >= 2 {
                    break;
                }
                assert!(Instant::now() < end, "{mode:?} full {full}: never rejected");
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            if mode == Mode::ShiftedStart {
                // it passes every other check
                let v = shared.v.read().unwrap();
                let e = v.last_error.clone().unwrap_or_default();
                assert!(e.contains("do not fit the P2P full block"), "{e}");
            }
            let e = w
                .get_tree_state(BlockId {
                    height: (H0 - 1) as u64,
                    hash: vec![],
                })
                .await
                .unwrap_err();
            assert_eq!(e.code(), Code::Unavailable, "{mode:?} full {full}: {e}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transaction_lookup_lies() {
    let (id, h) = raw_txs()
        .into_iter()
        .map(|(k, (_, h))| (k, h))
        .find(|(_, h)| *h == H0 + 6)
        .unwrap();
    let mut w = start(Mode::TxWrongHeight).await;
    tip(&mut w, 60).await.unwrap();
    let tx = w
        .get_transaction(TxFilter {
            block: None,
            index: 0,
            hash: id.to_vec(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        tx.height, h as u64,
        "the verified height replaces the claimed one"
    );

    let mut w2 = start(Mode::TxSwap).await;
    tip(&mut w2, 60).await.unwrap();
    let e = w2
        .get_transaction(TxFilter {
            block: None,
            index: 0,
            hash: id.to_vec(),
        })
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::DataLoss);
}

#[test]
fn fixtures_have_what_the_tests_need() {
    let c = compact();
    assert_eq!(
        (c.keys().next().copied(), c.keys().last().copied()),
        (Some(H0), Some(H0 + 119))
    );
    assert!(
        full_raw(UP_TIP + 1).is_some(),
        "full block for the commitment check"
    );
    assert!(full_raw(H0 + 10).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_listener_for_wallets_that_require_it() {
    let (mut w, addr) = start_opts(Mode::Honest, true).await;
    assert_eq!(tip(&mut w, 60).await.unwrap().height, UP_TIP as u64);
    let bs = range(&mut w, H0 + 1, H0 + 3, vec![]).await.unwrap();
    assert_eq!(bs.len(), 3);
    // a plaintext client gets nothing from the TLS listener
    let plain = CompactTxStreamerClient::connect(format!("http://{addr}")).await;
    let failed = match plain {
        Err(_) => true,
        Ok(mut c) => c.get_latest_block(ChainSpec {}).await.is_err(),
    };
    assert!(failed);
}

/// zec.rocks `GetSubtreeRoots` answers saved in the core fixtures (all entries, also those
/// completed after the fake chain's tip).
fn upstream_subtrees(name: &str) -> Vec<SubtreeRoot> {
    let b = std::fs::read(format!("{FIX}/subtrees_{name}.bin")).unwrap();
    b.chunks(68)
        .map(|c| SubtreeRoot {
            root_hash: c[..32].to_vec(),
            completing_block_hash: c[32..64].to_vec(),
            completing_block_height: u32::from_le_bytes(c[64..].try_into().unwrap()) as u64,
        })
        .collect()
}

async fn subtree_roots(
    w: &mut CompactTxStreamerClient<Channel>,
    protocol: i32,
    start_index: u32,
    max_entries: u32,
) -> Result<Vec<SubtreeRoot>, Status> {
    let mut s = w
        .get_subtree_roots(GetSubtreeRootsArg {
            start_index,
            shielded_protocol: protocol,
            max_entries,
        })
        .await?
        .into_inner();
    let mut out = Vec::new();
    while let Some(r) = s.message().await? {
        out.push(r);
    }
    Ok(out)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subtree_roots_are_served_after_checking_them() {
    let mut w = start(Mode::Honest).await;
    tip(&mut w, 60).await.unwrap();
    for (p, name) in [(0, "sapling"), (1, "orchard"), (2, "ironwood")] {
        let want: Vec<SubtreeRoot> = upstream_subtrees(name)
            .into_iter()
            .filter(|r| r.completing_block_height < H0 as u64)
            .collect();
        let got = subtree_roots(&mut w, p, 0, 0).await.unwrap();
        // the fake chain (3,685,000..=3,685,118) completes no subtree, so exactly the prior ones
        assert_eq!(got, want, "{name}");
        let page = subtree_roots(&mut w, p, 3, 2).await.unwrap();
        assert_eq!(page, want[3..5].to_vec(), "{name} paging");
    }
    let e = subtree_roots(&mut w, 7, 0, 0).await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::InvalidArgument);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_subtree_root_is_rejected() {
    let mut w = start(Mode::BadSubtreeRoot).await;
    tip(&mut w, 60).await.unwrap();
    let e = subtree_roots(&mut w, 1, 0, 0).await.unwrap_err();
    assert_eq!(e.code(), tonic::Code::DataLoss, "{e:?}");
    // the other pools are unaffected
    assert!(!subtree_roots(&mut w, 0, 0, 0).await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silently_dropped_upstream_connection_does_not_hang_the_proxy() {
    let (mut w, _, rl) = start_full(Mode::Honest, false, true).await;
    let rl = rl.unwrap();
    tip(&mut w, 60).await.unwrap();
    let before = rl.accepted.load(SeqCst);
    rl.freeze_existing();
    // GetTreeState asks upstream; on the frozen connection it would wait for the 600 s request
    // timeout. With keepalive (1 s here) the dead connection is noticed and the channel
    // reconnects through a fresh connection.
    // the first call after the drop already succeeds: it is retried once after the transport
    // failure, on a fresh connection
    let first = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        w.get_tree_state(BlockId {
            height: (H0 - 1) as u64,
            hash: vec![],
        }),
    )
    .await
    .expect("GetTreeState hung on the dropped upstream connection");
    assert!(first.is_ok(), "{first:?}");
    let t = Instant::now();
    let mut ok = false;
    while t.elapsed() < std::time::Duration::from_secs(20) {
        let r = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            w.get_tree_state(BlockId {
                height: (H0 - 1) as u64,
                hash: vec![],
            }),
        )
        .await
        .expect("GetTreeState hung on the dropped upstream connection");
        match r {
            Ok(_) => {
                ok = true;
                break;
            }
            Err(e) => eprintln!(
                "[test] {:.1?} accepted {}: {:?} {}",
                t.elapsed(),
                rl.accepted.load(SeqCst),
                e.code(),
                e.message()
            ),
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(ok, "proxy never recovered");
    assert!(
        rl.accepted.load(SeqCst) > before,
        "a new upstream connection was made"
    );
    // and syncing goes on
    assert_eq!(tip(&mut w, 30).await.unwrap().height, UP_TIP as u64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn block_no_peer_can_deliver_is_unavailable_not_corrupt() {
    // the fake peer has no full block for H0 + 50 and answers notfound: the proxy must not
    // serve the block, and must say "try again" (wallets retry) rather than "data loss"
    let mut w = start(Mode::Honest).await;
    tip(&mut w, 60).await.unwrap();
    let e = w
        .get_block(BlockId {
            height: (H0 + 50) as u64,
            hash: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::Unavailable, "{e}");
    assert!(e.message().contains("unavailable"), "{e}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_blocks_from_several_peers_stream_in_order() {
    // 30 blocks in pieces of 4 over 3 peers, first in reverse order, then forward
    let (mut w, counts) = start_peers(Mode::Honest, &[PeerKind::Honest; 3], 4).await;
    tip(&mut w, 60).await.unwrap();
    let hs = headers();
    let rev = range(&mut w, H0 + 30, H0 + 1, vec![]).await.unwrap();
    let got: Vec<u64> = rev.iter().map(|b| b.height).collect();
    let want: Vec<u64> = (H0 + 1..=H0 + 30).rev().map(u64::from).collect();
    assert_eq!(got, want);
    for b in &rev {
        assert_eq!(b.hash, hs[(b.height as u32 - H0) as usize].hash().to_vec());
    }
    let fwd = range(&mut w, H0 + 1, H0 + 30, vec![]).await.unwrap();
    let got: Vec<u64> = fwd.iter().map(|b| b.height).collect();
    assert_eq!(got, (H0 + 1..=H0 + 30).map(u64::from).collect::<Vec<_>>());
    // the pieces were spread over more than one peer
    let used = counts.iter().filter(|c| c.load(SeqCst) > 0).count();
    assert!(used >= 2, "getdata per peer: {counts:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_silent_and_wrong_peers_do_not_stop_a_range() {
    let kinds = [
        PeerKind::Silent,
        PeerKind::WrongBlock,
        PeerKind::Slow(150),
        PeerKind::Honest,
    ];
    let (mut w, counts) = start_peers(Mode::Honest, &kinds, 4).await;
    tip(&mut w, 60).await.unwrap();
    let t = Instant::now();
    let bs = range(&mut w, H0 + 1, H0 + 30, vec![]).await.unwrap();
    let got: Vec<u64> = bs.iter().map(|b| b.height).collect();
    assert_eq!(got, (H0 + 1..=H0 + 30).map(u64::from).collect::<Vec<_>>());
    assert!(
        t.elapsed() < std::time::Duration::from_secs(30),
        "took {:?}",
        t.elapsed()
    );
    // the honest peer did work
    assert!(counts[3].load(SeqCst) > 0, "getdata per peer: {counts:?}");
}

/// Two peers fetch the last pieces of a range from both ends. What one of them has sent is not
/// asked from the other, a slow one does not hold the piece up, and both stay connected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_peers_share_the_last_piece_of_a_range() {
    // A piece of 35 blocks, which is three getdata of at most 16 with two of them sent at once,
    // and a piece of one block, which is one getdata. Whichever peer began with the large piece,
    // the other one joins it after the small one. Two whole copies would be 1 + 3 + 3.
    for (kinds, least, most) in [
        // equally fast: when the first two are answered, the rest has come from the other peer
        ([PeerKind::Slow(80), PeerKind::Slow(80)], 5, 1 + 2 + 2),
        // one is slow: the other one also asks for what the slow one was asked for
        ([PeerKind::Slow(150), PeerKind::Slow(10)], 4, 1 + 2 + 3),
    ] {
        let (mut w, counts, shared) = start_peers_shared(Mode::Honest, &kinds, 35, None).await;
        wait_tip(&mut w, UP_TIP).await;
        let heights: Vec<u32> = (H0 + 1..=H0 + 30).chain(H0 + 113..=H0 + 118).collect();
        let asked = || counts.iter().map(|c| c.load(SeqCst)).sum::<usize>();
        for _ in 0..2 {
            for b in &mut shared.v.write().unwrap().blocks {
                b.full_checked = false;
            }
            let before = asked();
            let (s, hs) = (shared.clone(), heights.clone());
            tokio::task::spawn_blocking(move || {
                let cancel = AtomicBool::new(false);
                zwitness_proxy::state::ensure_full_checked_at(&s, None, hs, &cancel)
            })
            .await
            .unwrap()
            .unwrap();
            let getdata = asked() - before;
            // 4: the other peer came too late to join in, which only happens next to a fast one
            assert!(
                (least..=most).contains(&getdata),
                "{kinds:?}: {getdata} getdata"
            );
            let v = shared.v.read().unwrap();
            assert!(heights.iter().all(|h| v.served(*h).unwrap().full_checked));
            assert_eq!(shared.peers.connected(), 2);
        }
    }
}

/// Peers of these kinds and a state with every block up to the tip, without a wallet and without a
/// syncer that goes on: nothing but the peers' listeners is left of it after the test.
async fn synced_once(kinds: &[PeerKind], piece: usize) -> (Arc<Shared>, Vec<Arc<AtomicUsize>>) {
    let up = serve(CompactTxStreamerServer::new(FakeUp {
        mode: Mode::Honest,
        blocks: compact(),
        txs: raw_txs(),
        tip_hash: headers()[(UP_TIP - H0) as usize].hash(),
        altered: AtomicBool::new(false),
        hold: None,
        valve: Arc::default(),
    }))
    .await;
    let (peers, counts) = kinds.iter().map(|k| fake_peer_kind(*k)).unzip();
    let mut cfg = Config::mainnet(&format!("http://{up}"), Start::Nu8);
    cfg.peers = PeerSource::Fixed(peers);
    cfg.target_peers = kinds.len();
    cfg.full_check_piece = piece;
    let client = connect_upstream_with(&cfg.upstream, std::time::Duration::from_secs(1))
        .await
        .unwrap();
    let shared = Shared::new(cfg);
    let mut syncer = Syncer::new(shared.clone(), tokio::runtime::Handle::current(), client);
    tokio::task::spawn_blocking(move || syncer.round().unwrap_or_else(|e| panic!("{}", e.msg)))
        .await
        .unwrap();
    (shared, counts)
}

/// Full-checks the 35 blocks with full-block data that `two_peers_share_the_last_piece_of_a_range`
/// uses, or the first `n` of them and one more, as if none of them had been checked before.
async fn check_again(
    shared: &Arc<Shared>,
    n: usize,
    cancel: Arc<AtomicBool>,
) -> Result<(), zwitness_proxy::state::FullCheckError> {
    for b in &mut shared.v.write().unwrap().blocks {
        b.full_checked = false;
    }
    let all = (H0 + 1..=H0 + 30).chain(H0 + 113..=H0 + 117);
    let heights = all.take(n).chain((n < 35).then_some(H0 + 118)).collect();
    let s = shared.clone();
    tokio::task::spawn_blocking(move || {
        zwitness_proxy::state::ensure_full_checked_at(&s, None, heights, &cancel)
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_copy_does_not_replace_the_block_that_was_checked() {
    // 30 blocks, all asked of both peers at once, from opposite ends. The bad ones that the second
    // peer sends are copies of blocks that have arrived from the first one, whichever began.
    static ORDER: Order = Order {
        asked: AtomicUsize::new(0),
        dealt_with: AtomicUsize::new(0),
    };
    let kinds = [PeerKind::First(&ORDER), PeerKind::Second(&ORDER)];
    let (shared, counts) = synced_once(&kinds, 30).await;
    let asked = || counts.iter().map(|c| c.load(SeqCst)).sum::<usize>();
    let before = asked();
    let r = check_again(&shared, 30, Arc::default()).await;
    assert!(r.is_ok(), "{r:?}");
    // the last block alone, and the 30 of each peer
    assert_eq!(asked() - before, 1 + 2 + 2);
    // nobody looked at the bad copies
    assert_eq!(shared.peers.connected(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_peer_sent_before_it_failed_is_not_asked_for_again() {
    let kinds = [PeerKind::Honest, PeerKind::TurnsBad(0, 18)];
    let (shared, counts) = synced_once(&kinds, 35).await;
    let asked = |i: usize| counts[i].load(SeqCst);
    // one piece, so one peer at a time; which one begins is not fixed
    for _ in 0..50 {
        let before = [asked(0), asked(1)];
        let r = check_again(&shared, 35, Arc::default()).await;
        assert!(r.is_ok(), "{r:?}");
        if asked(1) > before[1] {
            // 18 blocks were good; the other 17 are two getdata, and all 35 would be three
            assert_eq!(asked(0) - before[0], 2);
            return;
        }
        assert_eq!(asked(0) - before[0], 3);
    }
    panic!("the peer that fails was never asked");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_check_that_is_no_longer_wanted_asks_for_no_more_blocks() {
    // 35 blocks are three requests, and two of them are sent at once. The check is ended when the
    // peer has read both and answered neither, so that only the third one can still be left out.
    static SENT: BothSent = BothSent {
        read: AtomicUsize::new(0),
        answer: AtomicUsize::new(0),
    };
    let (shared, counts) = synced_once(&[PeerKind::Two(&SENT)], 35).await;
    let before = counts[0].load(SeqCst);
    let cancel = Arc::new(AtomicBool::new(false));
    let c = cancel.clone();
    let stop = tokio::task::spawn_blocking(move || {
        let both = reached(&SENT.read, 2);
        c.store(true, SeqCst);
        SENT.answer.store(1, SeqCst);
        both
    });
    let r = check_again(&shared, 35, cancel).await;
    assert!(stop.await.unwrap(), "two requests were never sent at once");
    assert!(r.is_ok(), "{r:?}");
    // the third one is for the last three blocks
    assert_eq!(counts[0].load(SeqCst) - before, 2);
    // the answers to both were read, so the connection is kept
    assert_eq!(shared.peers.connected(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn altered_block_in_a_parallel_range_ends_the_stream_before_it() {
    let t = block_with_output(H0 + 10, H0 + 30);
    let (mut w, _) = start_peers(Mode::Ciphertext(t), &[PeerKind::Honest; 3], 4).await;
    tip(&mut w, 60).await.unwrap();
    let (bs, e) = range_partial(&mut w, H0 + 1, H0 + 30).await;
    let e = e.expect("the stream must end with an error");
    assert_eq!(e.code(), Code::DataLoss, "{e}");
    assert!(
        e.message().contains("differs from the P2P full block"),
        "{e}"
    );
    // what came before the error is a gap-free prefix that stops before the altered block
    let got: Vec<u32> = bs.iter().map(|b| b.height as u32).collect();
    assert_eq!(got, (H0 + 1..H0 + 1 + got.len() as u32).collect::<Vec<_>>());
    assert!(got.iter().all(|h| *h < t), "served {got:?}, altered {t}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pieces_finishing_out_of_order_are_streamed_in_order() {
    // slow and fast peers finish pieces out of order; blocks may only go out once every block
    // before them is checked (the last guard would refuse an unchecked one)
    let kinds = [PeerKind::Slow(120), PeerKind::Honest, PeerKind::Slow(120)];
    let (mut w, _) = start_peers(Mode::Honest, &kinds, 2).await;
    tip(&mut w, 60).await.unwrap();
    for (s, e) in [(H0 + 1, H0 + 30), (H0 + 113, H0 + 118)] {
        let bs = range(&mut w, s, e, vec![]).await.unwrap();
        let got: Vec<u64> = bs.iter().map(|b| b.height).collect();
        assert_eq!(got, (s..=e).map(u64::from).collect::<Vec<_>>());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn headers_kept_on_disk_are_used_after_a_restart() {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("e2e-restart-{}-{t}", std::process::id()));
    let (mut w1, _) = start_peers_dir(Mode::Honest, &[PeerKind::Honest], 64, Some(d.clone())).await;
    assert_eq!(tip(&mut w1, 60).await.unwrap().height, UP_TIP as u64);
    let file = d.join(format!("headers-{}.bin", H0 + 112));
    assert_eq!(std::fs::metadata(&file).unwrap().len(), 52 + 120 * 1487);
    // a second proxy whose only peer has no headers for it: they can only come from the file
    let d2 = copied(&d, "restart-2");
    let (mut w2, _) = start_peers_dir(Mode::Honest, &[PeerKind::NoHeaders], 64, Some(d2)).await;
    assert_eq!(tip(&mut w2, 60).await.unwrap().height, UP_TIP as u64);
    let bs = range(&mut w2, H0 + 1, H0 + 30, vec![]).await.unwrap();
    assert_eq!(bs.len(), 30);
    // control: without the file the same setup cannot start
    let (mut w3, _) = start_peers_dir(Mode::Honest, &[PeerKind::NoHeaders], 64, None).await;
    assert!(tip(&mut w3, 8).await.is_err());
}

/// A new directory for a data dir under cargo's temp dir for integration tests.
fn data_dir(name: &str) -> std::path::PathBuf {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("e2e-{name}-{}-{t}", std::process::id()))
}

/// A copy of data dir `d` for the next proxy of a restart test. The one before it is still
/// running (the syncer has no stop), and must not write to the files under test.
fn copied(d: &std::path::Path, name: &str) -> std::path::PathBuf {
    let to = data_dir(name);
    std::fs::create_dir(&to).unwrap();
    for f in std::fs::read_dir(d).unwrap() {
        let f = f.unwrap();
        std::fs::copy(f.path(), to.join(f.file_name())).unwrap();
    }
    to
}

/// (offset, length) of each record of a block file: the tree state, then one per block.
/// Read only, the proxy may be writing the file; a partial last record is left out.
fn block_records(b: &[u8]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 20;
    while i + 4 <= b.len() {
        let n = u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as usize;
        if i + 4 + n > b.len() {
            break;
        }
        out.push((i + 4, n));
        i += 4 + n;
    }
    out
}

/// Waits until the block file holds `n` blocks; returns its bytes.
async fn wait_block_file(p: &std::path::Path, n: usize) -> Vec<u8> {
    let end = Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let b = std::fs::read(p).unwrap_or_default();
        if block_records(&b).len() == n + 1 {
            return b;
        }
        assert!(Instant::now() < end, "block file never reached {n} blocks");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Waits until the file at `p` has exactly the bytes `want`.
async fn wait_file_equal(p: &std::path::Path, want: &[u8]) {
    let end = Instant::now() + std::time::Duration::from_secs(60);
    while std::fs::read(p).unwrap_or_default() != want {
        assert!(Instant::now() < end, "{} was not repaired", p.display());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

const STORED: usize = (UP_TIP - H0 + 1) as usize;
/// Last height of the first run of full blocks the fake peer has (from H0 + 1).
const FULL_TO: u32 = H0 + 30;

/// Waits until the proxy serves up to `h` (a partly checked restart serves less at first).
async fn wait_tip(w: &mut CompactTxStreamerClient<Channel>, h: u32) {
    let end = Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let r = w.get_latest_block(ChainSpec {}).await;
        let r = r.map(|r| r.into_inner().height);
        if r.as_ref().is_ok_and(|n| *n == h as u64) {
            return;
        }
        assert!(
            Instant::now() < end,
            "proxy never served up to {h}, but {r:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocks_kept_on_disk_are_served_after_a_restart_without_upstream() {
    let d = data_dir("blocks-restart");
    let (mut w1, _) = start_peers_dir(Mode::Honest, &[PeerKind::Honest], 64, Some(d.clone())).await;
    assert_eq!(tip(&mut w1, 60).await.unwrap().height, UP_TIP as u64);
    wait_block_file(&d.join(format!("blocks-{H0}.bin")), STORED).await;
    // upstream is down for the second proxy: the tree state and the blocks can only come from
    // the file, and still go through the history and full-block checks before being served
    let d2 = copied(&d, "blocks-restart-2");
    let (mut w2, _) = start_peers_dir(Mode::Down, &[PeerKind::Honest], 64, Some(d2)).await;
    wait_tip(&mut w2, UP_TIP).await;
    let got = range(&mut w2, H0 + 1, FULL_TO, vec![]).await.unwrap();
    let want = range(&mut w1, H0 + 1, FULL_TO, vec![]).await.unwrap();
    assert_eq!(got.len(), 30);
    assert_eq!(got, want);
    // control: without the file the same setup serves nothing
    let (mut w3, _) = start_peers_dir(Mode::Down, &[PeerKind::Honest], 64, None).await;
    assert!(tip(&mut w3, 8).await.is_err());
}

/// The block file `good` with block `t` changed by `f` (same length, same place).
fn with_block(good: &[u8], t: u32, f: impl FnOnce(&mut CompactBlock)) -> Vec<u8> {
    use prost::Message as _;
    let (off, n) = block_records(good)[1 + (t - H0) as usize];
    let mut cb = CompactBlock::decode(&good[off..off + n]).unwrap();
    assert_eq!(cb.height, t as u64);
    f(&mut cb);
    let enc = cb.encode_to_vec();
    assert_eq!(enc.len(), n);
    let mut bad = good.to_vec();
    bad[off..off + n].copy_from_slice(&enc);
    bad
}

fn change_txid(good: &[u8], t: u32) -> Vec<u8> {
    with_block(good, t, |cb| cb.vtx.last_mut().unwrap().txid[5] ^= 1)
}

fn change_commitment(good: &[u8], t: u32) -> Vec<u8> {
    with_block(good, t, |cb| *cb = tamper(cb.clone(), Mode::Commitment(t)))
}

/// The starting tree state swapped for another valid one.
fn change_tree_size(good: &[u8], _: u32) -> Vec<u8> {
    with_start_tree(good, Mode::BadTreeState)
}

fn change_tree_node(good: &[u8], _: u32) -> Vec<u8> {
    with_start_tree(good, Mode::BadTreeNode)
}

/// Starting tree state and first block changed together.
fn shift_start(good: &[u8], _: u32) -> Vec<u8> {
    use prost::Message as _;
    // record 0 is the tree state, record 1 the first block
    let bad = with_record(good, 1, |b| {
        tamper(CompactBlock::decode_bytes(b).unwrap(), Mode::ShiftedStart).encode_to_vec()
    });
    with_start_tree(&bad, Mode::ShiftedStart)
}

fn with_start_tree(good: &[u8], mode: Mode) -> Vec<u8> {
    use prost::Message as _;
    with_record(good, 0, |b| {
        change_start(TreeState::decode(b).unwrap(), mode).encode_to_vec()
    })
}

/// The block file with record `i` replaced (its length may change).
fn with_record(good: &[u8], i: usize, change: impl FnOnce(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let (off, n) = block_records(good)[i];
    let enc = change(&good[off..off + n]);
    let mut bad = good[..off - 4].to_vec();
    bad.extend_from_slice(&(enc.len() as u32).to_le_bytes());
    bad.extend_from_slice(&enc);
    bad.extend_from_slice(&good[off + n..]);
    bad
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changed_blocks_on_disk_are_rejected_and_replaced() {
    let t = block_with_output(H0 + 5, FULL_TO);
    // A txid fails the block's own check (merkle root), a starting tree of another size the
    // first block's tree sizes. A note commitment or a tree of the right size only fail the
    // history check at the tip, which drops everything after the last checked block (here: all
    // of it, and the tree state). The shifted start passes that too and fails the comparison
    // of the first block with its full block.
    for (name, change) in [
        ("txid", change_txid as fn(&[u8], u32) -> Vec<u8>),
        ("commitment", change_commitment),
        ("tree-size", change_tree_size),
        ("tree-node", change_tree_node),
        ("shifted-start", shift_start),
    ] {
        let d = data_dir(&format!("blocks-{name}"));
        let file = d.join(format!("blocks-{H0}.bin"));
        let (mut w1, _) =
            start_peers_dir(Mode::Honest, &[PeerKind::Honest], 64, Some(d.clone())).await;
        assert_eq!(tip(&mut w1, 60).await.unwrap().height, UP_TIP as u64);
        let good = wait_block_file(&file, STORED).await;
        let bad = change(&good, t);
        assert_ne!(bad, good);
        let d2 = copied(&d, &format!("blocks-{name}-2"));
        let file = d2.join(format!("blocks-{H0}.bin"));
        std::fs::write(&file, &bad).unwrap();

        let (mut w2, _) = start_peers_dir(Mode::Honest, &[PeerKind::Honest], 64, Some(d2)).await;
        wait_tip(&mut w2, UP_TIP).await;
        let got = range(&mut w2, H0 + 1, FULL_TO, vec![]).await.unwrap();
        let want = range(&mut w1, H0 + 1, FULL_TO, vec![]).await.unwrap();
        assert_eq!(got, want, "{name}: served blocks are the honest ones");
        // the file is repaired with the blocks from upstream
        wait_file_equal(&file, &good).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaced_blocks_restore_the_history_without_a_full_rebuild() {
    let (mut w, _, shared) = start_peers_shared(Mode::Honest, &[PeerKind::Honest], 64, None).await;
    wait_tip(&mut w, UP_TIP).await;
    let before = range(&mut w, H0 + 1, FULL_TO, vec![]).await.unwrap();
    for (k, depth) in [3usize, 100].into_iter().enumerate() {
        // the top `depth` stored blocks now look like another branch's: the syncer drops them,
        // restores the history below and stores the real blocks again; the commitment check
        // at the tip passes only if the restored history is right
        {
            let mut v = shared.v.write().unwrap();
            let n = v.blocks.len();
            for b in &mut v.blocks[n - depth..] {
                change(b, |b| b.hash[0] ^= 1);
            }
        }
        let end = Instant::now() + std::time::Duration::from_secs(60);
        loop {
            let (restores, checked) = {
                let v = shared.v.read().unwrap();
                (v.history_restores, v.checked_tip)
            };
            if restores.0 == k as u32 + 1 && checked == Some(UP_TIP) {
                break;
            }
            assert!(
                Instant::now() < end,
                "depth {depth}: {restores:?}, checked {checked:?}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
    {
        let v = shared.v.read().unwrap();
        assert_eq!(v.history_restores, (2, 0), "restored twice, never rebuilt");
        let e = v.last_error.as_deref().unwrap_or("");
        assert!(!e.contains("REJECTED"), "{e}");
    }
    let after = range(&mut w, H0 + 1, FULL_TO, vec![]).await.unwrap();
    assert_eq!(after, before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tree_states_are_checked_by_roots_and_sizes() {
    let h = H0 + 40;
    let mut w = start(Mode::Honest).await;
    tip(&mut w, 60).await.unwrap();
    let ts = w
        .get_tree_state(BlockId {
            height: h as u64,
            hash: vec![],
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ts, tree_state_at(h, false));
    let latest = w
        .get_latest_tree_state(Empty {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(latest, tree_state_at(UP_TIP, false));
    // an extra empty leaf leaves the roots as they are and moves the size
    let mut w = start(Mode::ExtraEmptyLeaf).await;
    tip(&mut w, 60).await.unwrap();
    let e = w
        .get_tree_state(BlockId {
            height: h as u64,
            hash: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::DataLoss, "{e}");
    assert!(e.message().contains("sizes differ"), "{e}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn block_that_failed_the_full_block_check_is_fetched_again() {
    let t = block_with_output(H0 + 1, H0 + 30);
    let mut w = start(Mode::CiphertextOnce(t)).await;
    assert_eq!(tip(&mut w, 60).await.unwrap().height, UP_TIP as u64);
    let get = |w: &mut CompactTxStreamerClient<Channel>| {
        let mut w = w.clone();
        async move {
            w.get_block(BlockId {
                height: t as u64,
                hash: vec![],
            })
            .await
        }
    };
    let e = get(&mut w).await.unwrap_err();
    assert_eq!(e.code(), Code::DataLoss, "{e}");
    // dropped and fetched again; upstream's second copy is right
    let end = Instant::now() + std::time::Duration::from_secs(30);
    let b = loop {
        match get(&mut w).await {
            Ok(b) => break b.into_inner(),
            // until the syncer drops it (next round) the stored copy still fails
            Err(_) if Instant::now() < end => {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await
            }
            Err(e) => panic!("{e}"),
        }
    };
    assert_eq!(b.hash, headers()[(t - H0) as usize].hash().to_vec());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_with_bad_transactions_is_skipped_not_blamed_on_upstream() {
    for h in [H0 + 1, H0 + 2] {
        let bad = alter_txs(&full_raw(h).unwrap());
        let ok = parse_full_block(&bad, h)
            .and_then(|f| f.verify_against(&headers()[(h - H0) as usize]))
            .is_ok();
        assert!(!ok, "altered block {h} still passes");
    }
    for kind in [PeerKind::BadTxs, PeerKind::AnotherTx] {
        let (mut w, counts) = start_peers(Mode::Honest, &[kind, PeerKind::Honest], 4).await;
        tip(&mut w, 60).await.unwrap();
        let bs = range(&mut w, H0 + 1, H0 + 30, vec![]).await.unwrap();
        assert_eq!(bs.len(), 30);
        assert!(
            counts[0].load(SeqCst) > 0,
            "the bad peer was never asked: {counts:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_with_altered_auth_data_does_not_make_the_proxy_drop_blocks() {
    // the commitment check after the tip uses block UP_TIP + 1
    assert!(
        alter_auth(&full_raw(UP_TIP + 1).unwrap(), UP_TIP + 1).is_some(),
        "fixture block {} has no auth data byte to alter",
        UP_TIP + 1
    );
    let (mut w, counts, shared) = start_peers_shared(
        Mode::Honest,
        &[PeerKind::BadAuth, PeerKind::Honest],
        64,
        None,
    )
    .await;
    wait_tip(&mut w, UP_TIP).await;
    // Each check asks peers in pool order; make the proxy check again (top block replaced)
    // until the lying peer was asked first at least once.
    let end = Instant::now() + std::time::Duration::from_secs(60);
    for round in 1.. {
        let asked = counts[0].load(SeqCst) > 0;
        let (rejections, checked) = {
            let v = shared.v.read().unwrap();
            (v.commitment_rejections, v.checked_tip)
        };
        assert_eq!(
            rejections, 0,
            "stored blocks dropped after a lying peer's copy"
        );
        if asked && checked == Some(UP_TIP) {
            break;
        }
        assert!(
            Instant::now() < end,
            "lying peer never asked ({round} checks)"
        );
        if checked == Some(UP_TIP) {
            let mut v = shared.v.write().unwrap();
            let n = v.blocks.len();
            change(&mut v.blocks[n - 1], |b| b.hash[0] ^= 1);
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn utxos_above_the_tip_are_left_out_and_spends_need_a_checked_block() {
    let (h, txid, _, _) = utxo();
    let arg = GetAddressUtxosArg {
        addresses: vec![utxo_address()],
        ..Default::default()
    };
    let mut w = start(Mode::UtxoAboveTip).await;
    tip(&mut w, 60).await.unwrap();
    let l = w
        .get_address_utxos(arg.clone())
        .await
        .unwrap()
        .into_inner()
        .address_utxos;
    assert_eq!(l.len(), 1, "{l:?}");
    assert_eq!((l[0].height, &l[0].txid), (h as u64, &txid));
    // a made-up input in a later block must not make the UTXO "spent": that block fails its
    // full-block check instead
    let mut w = start(Mode::FakeSpend(H0 + 25)).await;
    tip(&mut w, 60).await.unwrap();
    let e = w.get_address_utxos(arg).await.unwrap_err();
    assert_eq!(e.code(), Code::DataLoss, "{e}");
    assert!(
        e.message().contains("differs from the P2P full block"),
        "{e}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transaction_missing_from_a_forged_txid_list_blames_the_block() {
    let t =
        transparent_only_block().expect("fixture has a block with transparent transactions only");
    let (id, _) = raw_txs().into_iter().find(|(_, (_, h))| *h == t).unwrap();
    let mut w = start(Mode::InnerTxids(t)).await;
    // one fake transaction whose "txid" is the merkle root passes the root check and the
    // history check (no shielded parts)
    assert_eq!(tip(&mut w, 60).await.unwrap().height, UP_TIP as u64);
    let e = w
        .get_transaction(TxFilter {
            block: None,
            index: 0,
            hash: id.to_vec(),
        })
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::DataLoss, "{e}");
    assert!(
        e.message().contains("differs from the P2P full block"),
        "{e}"
    );
}

/// Heights of the records of a witness file, read like `block_records` (same 20-byte prefix).
fn witness_heights(b: &[u8]) -> Vec<u32> {
    block_records(b)
        .iter()
        .map(|&(off, _)| u32::from_le_bytes(b[off..off + 4].try_into().unwrap()))
        .collect()
}

/// Waits until the witness file holds `n` records; returns its bytes.
async fn wait_witness_file(p: &std::path::Path, n: usize) -> Vec<u8> {
    let end = Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let b = std::fs::read(p).unwrap_or_default();
        if witness_heights(&b).len() == n {
            return b;
        }
        assert!(
            Instant::now() < end,
            "witness file never reached {n} records"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Changes a stored block.
fn change(b: &mut StoredBlock, f: impl FnOnce(&mut CompactBlock)) {
    let mut cb = b.block.open();
    f(&mut cb);
    b.block = Arc::new(PackedBlock::new(&cb).unwrap());
}

/// Heights of the stored blocks that count as compared with their full block.
fn full_checked(shared: &Shared) -> Vec<u32> {
    let v = shared.v.read().unwrap();
    v.blocks
        .iter()
        .filter(|b| b.full_checked)
        .map(|b| b.block.open().height as u32)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn witnesses_on_disk_stand_in_for_full_blocks_after_a_restart() {
    let d = data_dir("witness-restart");
    let (mut w1, _) = start_peers_dir(Mode::Honest, &[PeerKind::Honest], 64, Some(d.clone())).await;
    assert_eq!(tip(&mut w1, 60).await.unwrap().height, UP_TIP as u64);
    let want = range(&mut w1, H0 + 1, FULL_TO, vec![]).await.unwrap();
    assert_eq!(want.len(), 30);
    wait_block_file(&d.join(format!("blocks-{H0}.bin")), STORED).await;
    let wpath = d.join(format!("witness-{H0}.bin"));
    let good = wait_witness_file(&wpath, 30).await;
    let mut hs = witness_heights(&good);
    hs.sort_unstable();
    assert_eq!(hs, (H0 + 1..=FULL_TO).collect::<Vec<_>>());

    // Upstream is down for the second proxy, so the blocks come from the block file; their
    // witnesses stand in for the full blocks: no full block is fetched for the range.
    let d2 = copied(&d, "witness-restart-2");
    let wpath = d2.join(format!("witness-{H0}.bin"));
    let (mut w2, counts, shared) =
        start_peers_shared(Mode::Down, &[PeerKind::Honest], 64, Some(d2.clone())).await;
    wait_tip(&mut w2, UP_TIP).await;
    assert_eq!(
        full_checked(&shared),
        (H0 + 1..=FULL_TO).collect::<Vec<_>>()
    );
    let before = counts[0].load(SeqCst);
    assert_eq!(range(&mut w2, H0 + 1, FULL_TO, vec![]).await.unwrap(), want);
    assert_eq!(counts[0].load(SeqCst), before, "a full block was fetched");
    // nothing new to write
    assert_eq!(std::fs::read(&wpath).unwrap(), good);

    // One changed byte in the witness of block t: that block is fetched from the peer and
    // compared again, the others are not.
    let t = H0 + 5;
    let (off, _) =
        block_records(&good)[witness_heights(&good).iter().position(|&h| h == t).unwrap()];
    let mut bad = good.clone();
    // record: height, block hash, then the witnesses: count, version, flags, header digest
    bad[off + 36 + 4 + 2 + 7] ^= 1;
    let d3 = copied(&d2, "witness-restart-3");
    let wpath = d3.join(format!("witness-{H0}.bin"));
    std::fs::write(&wpath, &bad).unwrap();
    let (mut w3, counts, shared) =
        start_peers_shared(Mode::Down, &[PeerKind::Honest], 64, Some(d3)).await;
    wait_tip(&mut w3, UP_TIP).await;
    let mut others: Vec<u32> = (H0 + 1..=FULL_TO).collect();
    others.retain(|&h| h != t);
    assert_eq!(full_checked(&shared), others);
    let before = counts[0].load(SeqCst);
    assert_eq!(range(&mut w3, H0 + 1, FULL_TO, vec![]).await.unwrap(), want);
    assert!(counts[0].load(SeqCst) > before);
    assert!(full_checked(&shared).contains(&t));
    // and its new witness is written
    let b = wait_witness_file(&wpath, 31).await;
    assert_eq!(*witness_heights(&b).last().unwrap(), t);
}

/// Two peers sending the same altered auth data (they agree with each other) must not make
/// the proxy drop honest blocks while a third peer's copy passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_agreeing_lying_peers_do_not_make_the_proxy_drop_blocks() {
    let (mut w, counts, shared) = start_peers_shared(
        Mode::Honest,
        &[PeerKind::BadAuth, PeerKind::BadAuth, PeerKind::Honest],
        64,
        None,
    )
    .await;
    wait_tip(&mut w, UP_TIP).await;
    let end = Instant::now() + std::time::Duration::from_secs(90);
    for round in 1.. {
        let asked = counts[0].load(SeqCst) > 0 && counts[1].load(SeqCst) > 0;
        let (rejections, checked) = {
            let v = shared.v.read().unwrap();
            (v.commitment_rejections, v.checked_tip)
        };
        assert_eq!(
            rejections, 0,
            "stored blocks dropped after two lying peers' copies"
        );
        if asked && checked == Some(UP_TIP) {
            break;
        }
        assert!(
            Instant::now() < end,
            "lying peers not both asked ({round} checks, {counts:?})"
        );
        if checked == Some(UP_TIP) {
            let mut v = shared.v.write().unwrap();
            let n = v.blocks.len();
            change(&mut v.blocks[n - 1], |b| b.hash[0] ^= 1);
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
}

/// Upstream data that really fails the commitment check is still rejected when several
/// (honest) peers are connected: every one of them sends a failing copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn altered_note_commitment_is_rejected_with_several_peers() {
    let t = block_with_output(H0 + 40, H0 + 110);
    let (mut w, _, shared) = start_peers_shared(
        Mode::Commitment(t),
        &[PeerKind::Honest, PeerKind::Honest],
        64,
        None,
    )
    .await;
    let end = Instant::now() + std::time::Duration::from_secs(60);
    while shared.v.read().unwrap().commitment_rejections == 0 {
        assert!(Instant::now() < end, "never rejected");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let e = tip(&mut w, 1).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable);
    assert!(e.message().contains("hashBlockCommitments"), "{e}");
}

/// Request forms lightwalletd accepts, answered the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(deprecated)] // GetBlockRangeNullifiers
async fn lightwalletd_request_forms() {
    let mut w = start(Mode::Honest).await;
    tip(&mut w, 60).await.unwrap();
    // consensus.chaintip: the branch of the tip block
    let info = w.get_lightd_info(Empty {}).await.unwrap().into_inner();
    assert_eq!(info.consensus_branch_id, "42e13092");
    // GetBlockRangeNullifiers ignores PQ_TRANSPARENT (and TRANSPARENT)
    let r = BlockRange {
        start: Some(BlockId {
            height: (H0 + 1) as u64,
            hash: vec![],
        }),
        end: Some(BlockId {
            height: (H0 + 3) as u64,
            hash: vec![],
        }),
        pool_types: vec![5, 1, 3],
    };
    let mut st = w.get_block_range_nullifiers(r).await.unwrap().into_inner();
    let mut n = 0;
    while st.message().await.unwrap().is_some() {
        n += 1;
    }
    assert_eq!(n, 3);
    // GetTreeState: the height wins over a hash; neither is an invalid argument
    let ts = w
        .get_tree_state(BlockId {
            height: (H0 + 5) as u64,
            hash: vec![7; 32],
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ts.height, (H0 + 5) as u64);
    let e = w.get_tree_state(BlockId::default()).await.unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument, "{e}");
    // GetTaddressTxids: an unset or zero End means the tip (the fake upstream then refuses)
    for end in [None, Some(0)] {
        let f = TransparentAddressBlockFilter {
            address: utxo_address(),
            range: Some(BlockRange {
                start: Some(BlockId {
                    height: (H0 + 1) as u64,
                    hash: vec![],
                }),
                end: end.map(|height| BlockId {
                    height,
                    hash: vec![],
                }),
                pool_types: vec![],
            }),
        };
        let e = w.get_taddress_txids(f).await.unwrap_err();
        assert_eq!(
            (e.code(), e.message()),
            (Code::Unimplemented, "fake"),
            "{end:?}"
        );
    }
}

/// A valid mainnet address that the fixtures never pay (ZIP 320 test vector).
const OTHER_ADDR: &str = "t1VmmGiyjVNeCjxDZzg7vZmd99WyzVby9yC";

fn utxo_address() -> String {
    zwitness_core::taddr::address_of(&utxo().3.script_pub_key).expect("standard output script")
}

fn io(
    txs: &HashMap<[u8; 32], (Vec<u8>, u32)>,
    id: &[u8; 32],
) -> (Vec<zwitness_core::txcheck::Prevout>, Vec<Vec<u8>>) {
    let (d, h) = &txs[id];
    zwitness_core::txcheck::transparent_io(d, *h).unwrap()
}

/// Whether a fixture transaction pays `script` or spends a fixture output that paid it.
fn involves(txs: &HashMap<[u8; 32], (Vec<u8>, u32)>, id: &[u8; 32], script: &[u8]) -> bool {
    let (ins, outs) = io(txs, id);
    outs.iter().any(|s| s == script)
        || ins.iter().any(|(t, i)| {
            txs.contains_key(t) && io(txs, t).1.get(*i as usize).is_some_and(|s| s == script)
        })
}

/// What an honest node lists for `script` in `lo..=hi`, by height.
fn history(
    txs: &HashMap<[u8; 32], (Vec<u8>, u32)>,
    script: &[u8],
    lo: u32,
    hi: u32,
) -> Vec<(u32, Vec<u8>)> {
    let mut v: Vec<(u32, Vec<u8>)> = txs
        .iter()
        .filter(|(id, (_, h))| (lo..=hi).contains(h) && involves(txs, id, script))
        .map(|(_, (d, h))| (*h, d.clone()))
        .collect();
    v.sort();
    v
}

fn taddr_filter(addr: &str, lo: u32, hi: u32) -> TransparentAddressBlockFilter {
    TransparentAddressBlockFilter {
        address: addr.into(),
        range: Some(BlockRange {
            start: Some(BlockId {
                height: lo as u64,
                hash: vec![],
            }),
            end: Some(BlockId {
                height: hi as u64,
                hash: vec![],
            }),
            pool_types: vec![],
        }),
    }
}

/// The transactions streamed, and the error that ended the stream (if any).
async fn taddr_txs(
    w: &mut CompactTxStreamerClient<Channel>,
    f: TransparentAddressBlockFilter,
) -> (Vec<(u32, Vec<u8>)>, Option<Status>) {
    let mut s = w.get_taddress_transactions(f).await.unwrap().into_inner();
    let mut got = Vec::new();
    loop {
        match s.message().await {
            Ok(Some(t)) => got.push((t.height as u32, t.data)),
            Ok(None) => return (got, None),
            Err(e) => return (got, Some(e)),
        }
    }
}

/// GetTaddressTransactions lists what pays the address and what spends its outputs; each
/// transaction is sent once checked, and one outside the range or not involving the address
/// ends the stream after the good ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn taddress_history_is_bound_to_the_address() {
    let txs = raw_txs();
    let (lo, hi) = (H0 + 1, UP_TIP);
    let a = utxo_address();
    let sa = zwitness_core::taddr::script_of(&a).unwrap();
    let want = history(&txs, &sa, lo, hi);
    assert!(!want.is_empty());
    let mut w = start(Mode::Honest).await;
    wait_tip(&mut w, UP_TIP).await;
    let (got, e) = taddr_txs(&mut w, taddr_filter(&a, lo, hi)).await;
    assert!(e.is_none(), "{e:?}");
    assert_eq!(got, want);

    // a transaction listed only through its input: it spends an output paid in the range to
    // a standard script and pays nothing back to it
    let (x, spender) = txs
        .iter()
        .filter(|(_, (_, h))| (lo..=hi).contains(h))
        .find_map(|(id, _)| {
            let (ins, outs) = io(&txs, id);
            ins.iter().find_map(|(t, i)| {
                let s = io(&txs, txs.get_key_value(t)?.0)
                    .1
                    .get(*i as usize)?
                    .clone();
                let x = zwitness_core::taddr::address_of(&s)?;
                (!outs.contains(&s) && txs[t].1 >= lo).then_some((x, *id))
            })
        })
        .expect("fixture has a spend of an output paid in the range");
    let want_x = history(&txs, &zwitness_core::taddr::script_of(&x).unwrap(), lo, hi);
    assert!(want_x.iter().any(|(_, d)| *d == txs[&spender].0));
    let (got, e) = taddr_txs(&mut w, taddr_filter(&x, lo, hi)).await;
    assert!(e.is_none(), "{e:?}");
    assert_eq!(got, want_x);

    // the end of the range is kept: the history up to the first height, then the error
    let first = want_x[0].0;
    assert!(
        want_x.iter().any(|(h, _)| *h > first),
        "{x} has one height only"
    );
    let mut w = start(Mode::TaddrIgnoreEnd).await;
    wait_tip(&mut w, UP_TIP).await;
    let (got, e) = taddr_txs(&mut w, taddr_filter(&x, lo, first)).await;
    let e = e.expect("an error");
    assert_eq!(
        got,
        history(
            &txs,
            &zwitness_core::taddr::script_of(&x).unwrap(),
            lo,
            first
        )
    );
    assert_eq!(e.code(), Code::DataLoss, "{e}");
    assert!(
        e.message().contains("not mined in the verified range"),
        "{e}"
    );

    // a real transaction of the range that does not involve the address: a coinbase that pays
    // someone else (no input to look up)
    let other = txs
        .iter()
        .filter(|(id, (_, h))| {
            (lo..=hi).contains(h)
                && io(&txs, id)
                    .0
                    .iter()
                    .all(|(t, i)| *t == [0; 32] && *i == u32::MAX)
        })
        .find(|(id, _)| !involves(&txs, id, &sa))
        .map(|(id, _)| *id)
        .expect("fixture has a coinbase paying someone else");
    let mut w = start(Mode::TaddrExtra(other)).await;
    wait_tip(&mut w, UP_TIP).await;
    let (got, e) = taddr_txs(&mut w, taddr_filter(&a, lo, hi)).await;
    let e = e.expect("an error");
    assert_eq!(got, want);
    assert_eq!(e.code(), Code::DataLoss, "{e}");
    assert!(e.message().contains("neither pays nor spends"), "{e}");

    // one that spends outputs from before the verified range cannot be tied to the address
    let verified: std::collections::HashSet<Vec<u8>> = compact()
        .values()
        .flat_map(|b| b.vtx.iter().map(|t| t.txid.clone()))
        .collect();
    let old = txs
        .iter()
        .filter(|(id, (_, h))| (lo..=hi).contains(h) && !involves(&txs, id, &sa))
        .find(|(id, _)| {
            io(&txs, id)
                .0
                .iter()
                .any(|(t, _)| *t != [0; 32] && !verified.contains(t.as_slice()))
        })
        .map(|(id, _)| *id)
        .expect("fixture has a spend of an older output");
    let mut w = start(Mode::TaddrExtra(old)).await;
    wait_tip(&mut w, UP_TIP).await;
    let (_, e) = taddr_txs(&mut w, taddr_filter(&a, lo, hi)).await;
    let e = e.expect("an error");
    assert_eq!(e.code(), Code::FailedPrecondition, "{e}");
    assert!(e.message().contains("before the verified range"), "{e}");

    // an address the proxy cannot decode is refused before upstream is asked
    let e = w
        .get_taddress_transactions(taddr_filter("t1fake", lo, hi))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument, "{e}");
}

/// GetAddressUtxos answers must be outputs of the requested addresses, labelled with them,
/// once each, within startHeight and maxEntries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn utxo_answers_are_bound_to_the_request() {
    let (h, _, _, _) = utxo();
    let arg = |addrs: &[&str], start: u64, max: u32| GetAddressUtxosArg {
        addresses: addrs.iter().map(|a| a.to_string()).collect(),
        start_height: start,
        max_entries: max,
    };
    let a = utxo_address();
    let mut w = start(Mode::Honest).await;
    tip(&mut w, 60).await.unwrap();
    let l = w
        .get_address_utxos(arg(&[&a], h as u64, 1))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        (l.address_utxos.len(), &l.address_utxos[0].address),
        (1, &a)
    );
    let refused = |e: Status, what: &str| {
        assert_eq!(e.code(), Code::DataLoss, "{e}");
        assert!(e.message().contains(what), "{e}");
    };
    // the fake answers for the fixture address whatever is asked
    refused(
        w.get_address_utxos(arg(&[OTHER_ADDR], 0, 0))
            .await
            .unwrap_err(),
        "not an output of a requested address",
    );
    refused(
        w.get_address_utxos(arg(&[&a], h as u64 + 1, 0))
            .await
            .unwrap_err(),
        "below the requested start height",
    );
    let mut w = start(Mode::UtxoWrongLabel).await;
    tip(&mut w, 60).await.unwrap();
    refused(
        w.get_address_utxos(arg(&[&a, OTHER_ADDR], 0, 0))
            .await
            .unwrap_err(),
        "not an output of a requested address",
    );
    let mut w = start(Mode::UtxoTwice).await;
    tip(&mut w, 60).await.unwrap();
    refused(
        w.get_address_utxos(arg(&[&a], 0, 0)).await.unwrap_err(),
        "twice",
    );
    let mut w = start(Mode::UtxoAboveTip).await;
    tip(&mut w, 60).await.unwrap();
    refused(
        w.get_address_utxos(arg(&[&a], 0, 1)).await.unwrap_err(),
        "maxEntries",
    );
}

/// Mainnet post-quantum lookup addresses from the test vectors of the draft light client ZIP
/// (zcash/zips pull request 1530, commit 2fa3f0f5, MIT): an address, the same one with an expiry
/// height, and one of another signature scheme (255).
const PQ_ADDR: &str =
    "tu1xutrwp58eyuhxztt0ek2vhlpna77cnrwuapna83lrhsmxcfrs58zzy89t2sk0c0d2t2est09d8neuh864u0adx2g";
const PQ_ADDR_EXPIRY: &str = "tu1spvls8weghwmln9qn7j5wfum72w7ptww40wwgvfrt02gwlj6kh8x9n4mlyywf9zd3q0uh9uaqg4hejn9fatwuvpmr54qaqzult";
const PQ_ADDR_SCHEME_255: &str =
    "tu1m35t0v5fz7vsu0tzlcd0mgfh6y44lfxf86xey96lm2tsaj9d5qlrnvq2mtc4y2gdhs9z4ufpupckn7ezev93nsen";
const PQ_COMMITMENT: &str = "17dd8d3d7131697cd5ed50ee385fa59086385a1ae1297a4c4f90edd7b0608ac2";
/// The receiver of `PQ_ADDR` on Testnet, and together with an Orchard receiver.
const PQ_ADDR_TESTNET: &str = "tutest12qh6pvgs62udvmgmlfv782s00v5zgjdn8zezxnmeslhwcew2k4xkfac3gtvrpdvs948m9njpyn09lx5w7c5c2tka";
const PQ_ADDR_ORCHARD: &str = "tu18rdd96dqsvt5g4nycvnja9c7sqrxcyytf73cr9u37m6wetnpph9q7gzl6mgvrmp6ne5t9r3069hk4runwr4gzsmc6pzraftkwxuk6n9szxf7dghwq656j0veqw0akagz8wkzfmvdgcj35nxx8varc8qcac9vh2md";

/// Whether an address can be answered for does not depend on what upstream says: a valid
/// post-quantum address, alone or among others, is refused as unsupported, a broken one or one
/// of another network as invalid, by both UTXO calls and without asking upstream. An empty list
/// from upstream must not become "no unspent outputs".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn utxo_requests_with_addresses_that_cannot_be_answered_are_refused() {
    let t = utxo_address();
    let upper = PQ_ADDR.to_uppercase();
    let one_upper = PQ_ADDR.replacen('t', "T", 1);
    let other_letter = PQ_ADDR.replace("tu1x", "tu1q");
    let (space, long) = (format!("{PQ_ADDR} "), format!("tu1{}", "q".repeat(300)));
    let bad_t = OTHER_ADDR.replace("t1V", "t1W");
    let mut cases: Vec<(Vec<&str>, Code)> = vec![
        (vec![PQ_ADDR], Code::Unimplemented),
        (vec![&upper], Code::Unimplemented),
        (vec![PQ_ADDR_EXPIRY], Code::Unimplemented),
        (vec![PQ_ADDR_SCHEME_255], Code::Unimplemented),
        (vec![&t, PQ_ADDR], Code::Unimplemented),
        (vec![PQ_ADDR, &t], Code::Unimplemented),
    ];
    for bad in [
        &one_upper,
        &other_letter,
        &space,
        &long,
        PQ_ADDR_TESTNET,
        PQ_ADDR_ORCHARD,
        // Testnet t-address (zebra-chain `pubkey_testnet`), a wrong checksum, no address
        "tmTc6trRhbv96kGfA99i7vrFwb5p7BVFwc3",
        &bad_t,
        "",
    ] {
        cases.push((vec![bad], Code::InvalidArgument));
        cases.push((vec![&t, bad], Code::InvalidArgument));
        cases.push((vec![PQ_ADDR, bad], Code::InvalidArgument));
    }
    let mut wrong = Vec::new();
    for mode in [Mode::UtxoNone, Mode::UtxoPq, Mode::Honest] {
        let valve: Arc<Valve> = Arc::default();
        let (mut w, _, _) = start_peers_valve(
            mode,
            &[PeerKind::Honest],
            64,
            None,
            Box::new(SystemClock::default()),
            valve.clone(),
            |_| {},
        )
        .await;
        wait_tip(&mut w, UP_TIP).await;
        for (addresses, code) in &cases {
            let arg = GetAddressUtxosArg {
                addresses: addresses.iter().map(|a| a.to_string()).collect(),
                ..Default::default()
            };
            let one = w.get_address_utxos(arg.clone()).await;
            let one = one.map(|l| l.into_inner().address_utxos.len());
            let stream = async {
                let mut s = w.get_address_utxos_stream(arg).await?.into_inner();
                let mut n = 0;
                while s.message().await?.is_some() {
                    n += 1;
                }
                Ok::<usize, Status>(n)
            };
            for (call, r) in [("list", one), ("stream", stream.await)] {
                if r.as_ref().err().map(Status::code) != Some(*code) {
                    let got = r.map_err(|e| e.code());
                    wrong.push(format!(
                        "{mode:?} {call} {addresses:?}: {got:?}, not {code:?}"
                    ));
                }
            }
        }
        let asked = valve.utxo_calls.load(SeqCst);
        if asked > 0 {
            wrong.push(format!("{mode:?}: upstream asked {asked} times"));
        }

        // t1 and t3 addresses are asked for and answered as before
        let t3 = "t3Vz22vK5z2LcKEdg16Yv4FFneEL1zg9ojd";
        let arg = GetAddressUtxosArg {
            addresses: vec![t.clone(), t3.into()],
            ..Default::default()
        };
        let n = w.get_address_utxos(arg).await;
        let n = n.map(|l| l.into_inner().address_utxos.len());
        let n = n.map_err(|e| e.code());
        let want = match mode {
            Mode::UtxoNone => Ok(0),
            Mode::Honest => Ok(1),
            // marked as an output that no t1 or t3 address can have
            _ => Err(Code::DataLoss),
        };
        if n != want {
            wrong.push(format!("{mode:?} t1 and t3: {n:?}, not {want:?}"));
        }
        assert_eq!(valve.utxo_calls.load(SeqCst), asked + 1, "{mode:?}");
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// GetLightdInfo: the served tip as the block height, the P2P header tip as the estimate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lightd_info_estimate_is_the_header_tip() {
    let (mut w, _, shared) = start_peers_shared(Mode::Honest, &[PeerKind::Honest], 64, None).await;
    wait_tip(&mut w, UP_TIP).await;
    let header_tip = shared
        .v
        .read()
        .unwrap()
        .chain
        .as_ref()
        .unwrap()
        .tip_height();
    let info = w.get_lightd_info(Empty {}).await.unwrap().into_inner();
    assert_eq!(
        (info.block_height, info.estimated_height),
        (UP_TIP as u64, header_tip.max(UP_TIP) as u64)
    );
    println!("header tip {header_tip}, served tip {UP_TIP}");
}

/// Wallets syncing the same blocks at the same time share the full-block fetches: four
/// concurrent identical ranges ask the peers about as often as one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_share_full_block_fetches() {
    let kinds = [PeerKind::Slow(3), PeerKind::Slow(3), PeerKind::Slow(3)];
    let mut getdata = Vec::new();
    for n in [1usize, 4] {
        let (mut w, counts) = start_peers(Mode::Honest, &kinds, 4).await;
        tip(&mut w, 60).await.unwrap();
        let mut js = Vec::new();
        for _ in 0..n {
            let mut c = w.clone();
            js.push(tokio::spawn(async move {
                range(&mut c, H0 + 1, H0 + 30, vec![]).await.unwrap().len()
            }));
        }
        for j in js {
            assert_eq!(j.await.unwrap(), 30);
        }
        getdata.push(counts.iter().map(|c| c.load(SeqCst)).sum::<usize>());
    }
    // one range sends one getdata per piece (plus a few more for the last pieces); four
    // that fetched the blocks in flight separately send about twice as many (measured 19 to
    // 23 against 10 to 11), four that started apart about four times as many
    assert!(
        2 * getdata[1] <= 3 * getdata[0],
        "getdata for 1 and 4 ranges: {getdata:?}"
    );
}

/// A block that does not link to the one sent before it (what a reorg between two sends leaves)
/// ends a stream, in both directions, instead of joining two branches.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streams_refuse_blocks_that_do_not_link() {
    // without the full-block check every verified block is served (the peers' full blocks
    // cover only part of the range)
    let (mut w, _, shared) = start_peers_with(Mode::Honest, &[PeerKind::Honest], 64, None, |c| {
        c.full_block_check = false
    })
    .await;
    wait_tip(&mut w, UP_TIP).await;
    let t = H0 + 60;
    {
        let mut v = shared.v.write().unwrap();
        let k = (t - v.start) as usize;
        change(&mut v.blocks[k], |b| b.prev_hash[0] ^= 1);
    }
    let (got, e) = range_partial(&mut w, H0 + 1, UP_TIP).await;
    let e = e.expect("an error");
    assert_eq!(e.code(), Code::Unavailable, "{e}");
    assert!(e.message().contains("changed meanwhile"), "{e}");
    let hs: Vec<u64> = got.iter().map(|b| b.height).collect();
    assert_eq!(hs, (H0 + 1..t).map(u64::from).collect::<Vec<_>>());
    // downwards, block t is sent (its successor names its real hash), the block below it is not
    let (got, e) = range_partial(&mut w, UP_TIP, H0 + 1).await;
    let e = e.expect("an error");
    assert!(e.message().contains("changed meanwhile"), "{e}");
    let hs: Vec<u64> = got.iter().map(|b| b.height).collect();
    assert_eq!(hs, (t..=UP_TIP).rev().map(u64::from).collect::<Vec<_>>());
}

/// Starts `ensure_full_checked(h, h)` on a thread once the slow peer got the request, then
/// changes the stored blocks with `change`; returns the check's result (it must end).
async fn check_while_changing(
    change: impl FnOnce(&mut zwitness_proxy::state::Verified, u32),
) -> Result<(), zwitness_proxy::state::FullCheckError> {
    let (mut w, counts, shared) =
        start_peers_shared(Mode::Honest, &[PeerKind::Slow(150)], 1, None).await;
    wait_tip(&mut w, UP_TIP).await;
    let h = H0 + 1;
    let before = counts[0].load(SeqCst);
    let (tx, rx) = tokio::sync::oneshot::channel();
    let s = shared.clone();
    thread::spawn(move || {
        let _ = tx.send(zwitness_proxy::state::ensure_full_checked(&s, h, h));
    });
    let end = Instant::now() + std::time::Duration::from_secs(5);
    while counts[0].load(SeqCst) == before {
        assert!(Instant::now() < end, "the block was never requested");
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    change(&mut shared.v.write().unwrap(), h);
    tokio::time::timeout(std::time::Duration::from_secs(5), rx)
        .await
        .expect("the check of the replaced block never ended")
        .unwrap()
}

/// A block replaced while its full-block check runs (a reorg): the check of the old block ends
/// with a retryable error instead of fetching it again and again. Found by a review (its test,
/// with the block replaced the same way).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn check_of_a_replaced_block_ends() {
    let r = check_while_changing(|v, h| {
        let k = (h - v.start) as usize;
        change(&mut v.blocks[k], |b| b.time += 1);
    })
    .await;
    match r {
        Err(zwitness_proxy::state::FullCheckError::Unavailable(m)) => {
            assert!(m.contains("changed meanwhile"), "{m}")
        }
        r => panic!("{r:?}"),
    }
}

/// Blocks dropped while their check runs (the syncer stores them again from upstream): the
/// check ends, with the block checked or with a retryable error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn check_of_a_dropped_block_ends() {
    let r = check_while_changing(|v, h| v.truncate(h - 1)).await;
    assert!(
        matches!(
            r,
            Ok(()) | Err(zwitness_proxy::state::FullCheckError::Unavailable(_))
        ),
        "{r:?}"
    );
}

/// A block replaced while a fully checked range is being streamed ends the stream with a
/// retryable error; the blocks before it arrive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn block_replaced_during_a_checked_stream_ends_it() {
    let (mut w, _, shared) =
        start_peers_shared(Mode::Honest, &[PeerKind::Slow(100)], 4, None).await;
    wait_tip(&mut w, UP_TIP).await;
    let t = H0 + 20;
    let r = BlockRange {
        start: Some(BlockId {
            height: (H0 + 1) as u64,
            hash: vec![],
        }),
        end: Some(BlockId {
            height: (H0 + 30) as u64,
            hash: vec![],
        }),
        pool_types: vec![],
    };
    let mut s = w.get_block_range(r).await.unwrap().into_inner();
    let first = s.message().await.unwrap().unwrap();
    assert_eq!(first.height, (H0 + 1) as u64);
    {
        // what a reorg leaves: another block at t, not checked yet
        let mut v = shared.v.write().unwrap();
        let k = (t - v.start) as usize;
        change(&mut v.blocks[k], |b| b.time += 1);
        v.blocks[k].full_checked = false;
    }
    let mut last = first.height;
    let e = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            match s.message().await {
                Ok(Some(b)) => last = b.height,
                Ok(None) => panic!("the stream ended without an error"),
                Err(e) => break e,
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        // a check stuck on the replaced block would also keep the runtime from shutting down
        // (it waits for blocking tasks): end the test binary instead of hanging
        eprintln!("block_replaced_during_a_checked_stream_ends_it: the stream never ended");
        std::process::exit(1)
    });
    assert_eq!(e.code(), Code::Unavailable, "{e}");
    assert!(last < t as u64, "block {last} sent");
}

/// An upstream that stops in the middle of a block stream without ending it (the connection
/// stays alive) holds the syncer only for `upstream_stall`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_upstream_does_not_stop_the_syncer() {
    let (mut w, _, _) = start_peers_with(Mode::StallOnce(20), &[PeerKind::Honest], 64, None, |c| {
        c.upstream_stall = std::time::Duration::from_secs(1);
    })
    .await;
    wait_tip(&mut w, UP_TIP).await;
}

/// An upstream that sends a block now and then, never slow enough to count as stalled, does not
/// hold the syncer for the whole range: what arrived is stored and checked meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trickling_upstream_does_not_hold_the_syncer() {
    let (mut w, _, shared) =
        start_peers_with(Mode::TrickleOnce, &[PeerKind::Honest], 64, None, |c| {
            c.upstream_stall = std::time::Duration::from_secs(1);
        })
        .await;
    // the first range arrives over 6 s and is cut after 1 s, with at most 20 blocks (the fake
    // peer has the full blocks up to H0 + 30, which the check at that tip needs). What counts is
    // that the first checked tip is below the end of the range, not how fast this machine is.
    wait_state(&shared, "checked anything", |v| v.checked_tip.is_some()).await;
    let first = shared.v.read().unwrap().checked_tip.unwrap();
    assert!(first < UP_TIP, "{first}");
    // and a wallet is not told that this is the end of the chain
    loop {
        match soon(w.get_latest_block(ChainSpec {})).await {
            Ok(b) => {
                assert_eq!(b.into_inner().height, UP_TIP as u64);
                break;
            }
            Err(e) => assert_eq!(e.code(), Code::Unavailable, "{e}"),
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// A wallet that leaves an address stream upstream is slow with ends the upstream call too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wallet_that_leaves_ends_the_upstream_address_stream() {
    let mut w = start(Mode::TaddrStall).await;
    wait_tip(&mut w, UP_TIP).await;
    let mut st = w
        .get_taddress_transactions(TransparentAddressBlockFilter {
            address: utxo_address(),
            range: Some(BlockRange {
                start: Some(BlockId {
                    height: H0 as u64,
                    hash: vec![],
                }),
                end: Some(BlockId {
                    height: FULL_TO as u64,
                    hash: vec![],
                }),
                pool_types: vec![],
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(st.message().await.unwrap().is_some());
    assert_eq!(LIVE.load(SeqCst), 1);
    drop(st);
    let end = Instant::now() + std::time::Duration::from_secs(10);
    while LIVE.load(SeqCst) > 0 {
        assert!(Instant::now() < end, "upstream stream still open");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// A proxy that has caught up, with two gated peers and pieces of one block. Its syncer is held
/// between two steps, so only a wallet's request asks for blocks. Then exactly four hold `Shared`:
/// the test, the service, the syncer and its thread that keeps idle peers.
async fn start_gated(gate: &'static Gated) -> (CompactTxStreamerClient<Channel>, Arc<Shared>) {
    let valve: Arc<Valve> = Arc::default();
    let clock = Box::new(SystemClock::default());
    let kinds = [PeerKind::Gated(gate); 2];
    let (mut w, _, shared) =
        start_peers_valve(Mode::Honest, &kinds, 1, None, clock, valve.clone(), |c| {
            // longer than a peer waits for the test
            c.peer_timeout = std::time::Duration::from_secs(60);
        })
        .await;
    wait_tip(&mut w, UP_TIP).await;
    valve.pause.store(true, SeqCst);
    wait_state(&shared, "held a round", |_| valve.paused.load(SeqCst) == 1).await;
    gate.armed.store(true, SeqCst);
    wait_gated(gate, &[], "four hold it", || {
        Arc::strong_count(&shared) == 4
    })
    .await;
    (w, shared)
}

/// Waits until `f`; meanwhile no block is asked for but `asked`.
async fn wait_gated(gate: &Gated, asked: &[u32], what: &str, f: impl Fn() -> bool) {
    let end = Instant::now() + std::time::Duration::from_secs(20);
    loop {
        // in this order: what was asked for before `f` came true is seen
        let done = f();
        let new = gate.asked();
        assert!(
            new.iter().all(|h| asked.contains(h)),
            "asked for {new:?}, not only {asked:?}, until: {what}"
        );
        if done {
            return;
        }
        assert!(Instant::now() < end, "never: {what}");
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
}

fn gated_range() -> BlockRange {
    BlockRange {
        start: Some(block_id(H0 + 1)),
        end: Some(block_id(FULL_TO)),
        pool_types: vec![],
    }
}

/// A wallet that leaves a block stream before its first block stops the full-block checks. Two
/// blocks were asked for by then, one of each peer. They still come, and no other is asked for,
/// neither while one is still missing nor after that, when nobody works for the wallet any more.
///
/// The task that sends the stream holds `Shared`, and so does the check. The first ends once it
/// has seen that the wallet left and has told the check: that is how the test knows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wallet_that_leaves_stops_the_checks_of_its_range() {
    let gate: &'static Gated = Box::leak(Box::default());
    let _open = OpenAtTheEnd(gate);
    let (mut w, shared) = start_gated(gate).await;
    let holders = || Arc::strong_count(&shared);
    let load = || shared.checks.load();

    let st = soon(w.get_block_range(gated_range())).await.unwrap();
    let first = [H0 + 1, H0 + 2];
    wait_gated(gate, &first, "both peers were asked", || {
        gate.asked().len() == 2
    })
    .await;
    assert_eq!(gate.asked(), first);
    assert_eq!((load().checks, load().active, holders()), (1, 2, 6));

    drop(st);
    wait_gated(gate, &first, "the server saw that the wallet left", || {
        holders() == 5
    })
    .await;
    // what was begun before goes on
    assert_eq!((load().checks, load().active), (1, 2));

    gate.open.lock().unwrap().push(H0 + 2);
    wait_gated(gate, &first, "one of the two is done", || {
        load().active == 1
    })
    .await;
    gate.open.lock().unwrap().push(H0 + 1);
    wait_gated(gate, &first, "nobody works for the wallet", || {
        holders() == 4
    })
    .await;
    assert_eq!((load().checks, load().active, load().waiting), (0, 0, 0));
    assert_eq!(gate.asked(), first, "asked for after the wallet left");
    assert_eq!(shared.peers.connected(), 2);
    gate.open.lock().unwrap().push(H0 + 3);
    let b = soon(w.get_block(block_id(H0 + 3))).await.unwrap();
    assert_eq!(b.into_inner().height, (H0 + 3) as u64);
}

/// The same when the wallet leaves before any block was asked for, because no peer was free:
/// none is asked for when the peers are back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wallet_that_leaves_first_has_nothing_asked_for() {
    let gate: &'static Gated = Box::leak(Box::default());
    let _open = OpenAtTheEnd(gate);
    let (mut w, shared) = start_gated(gate).await;
    let limit = std::time::Duration::from_secs(10);
    let busy: Vec<_> = (0..2).map(|_| shared.peers.take(limit).unwrap()).collect();
    let st = soon(w.get_block_range(gated_range())).await.unwrap();
    let holders = || Arc::strong_count(&shared);
    wait_gated(gate, &[], "both pieces want a peer", || {
        shared.checks.load().active == 2
    })
    .await;
    assert_eq!(holders(), 6);
    drop(st);
    wait_gated(gate, &[], "the server saw that the wallet left", || {
        holders() == 5
    })
    .await;
    for p in busy {
        shared.peers.put(p);
    }
    wait_gated(gate, &[], "nobody works for the wallet", || holders() == 4).await;
    assert_eq!(shared.checks.load().checks, 0);
    assert_eq!(shared.peers.connected(), 2);
}

/// Upstream on another branch at the tip is a passing state, not corrupt data.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tree_state_of_another_branch_is_unavailable() {
    let mut w = start(Mode::OtherBranch).await;
    wait_tip(&mut w, UP_TIP).await;
    let e = w.get_latest_tree_state(Empty {}).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable, "{e}");
}

/// Peers that never stop sending do not keep the others out of the pool.
#[test]
fn flooding_peers_do_not_hold_up_the_idle_ones() {
    let t = std::time::Duration::from_secs(3);
    let kinds = [PeerKind::Honest, PeerKind::Flood, PeerKind::Flood];
    let addrs: Vec<SocketAddr> = kinds.iter().map(|k| fake_peer_kind(*k).0).collect();
    let pool = zwitness_proxy::peers::PeerPool::new(PeerSource::Fixed(addrs.clone()), 3, t);
    assert_eq!(pool.refill(), 3);
    let mut all: Vec<_> = (0..3).map(|_| pool.take(t).unwrap()).collect();
    // `put` inserts in front: the flooding peers are serviced first
    all.sort_by_key(|p| p.addr != addrs[0]);
    for p in all {
        pool.put(p);
    }
    thread::scope(|s| {
        s.spawn(|| pool.keepalive());
        thread::sleep(std::time::Duration::from_millis(300));
        let t0 = Instant::now();
        let p = pool.take_except(&addrs[1..], t).expect("honest peer");
        assert!(t0.elapsed() < std::time::Duration::from_secs(1));
        assert_eq!(p.addr, addrs[0]);
        pool.put(p);
    });
}

/// If the history of the stored blocks can neither be restored nor rebuilt (not expected:
/// both repeat work that succeeded before), the proxy starts over, and does not blame
/// upstream. The failure is made by damaging the in-memory state both work from.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_history_rebuild_starts_over_without_blaming_upstream() {
    let d = data_dir("rebuild");
    let (mut w, _, shared) =
        start_peers_shared(Mode::Honest, &[PeerKind::Honest], 64, Some(d.clone())).await;
    wait_tip(&mut w, UP_TIP).await;
    let want = range(&mut w, H0 + 1, FULL_TO, vec![]).await.unwrap();
    let good = wait_block_file(&d.join(format!("blocks-{H0}.bin")), STORED).await;
    {
        let mut v = shared.v.write().unwrap();
        // restore compares its result with the stored roots; rebuild parses the start tree
        for b in &mut v.blocks {
            b.roots.sapling[0] ^= 1;
        }
        v.start_tree.as_mut().unwrap().sapling_tree = "zz".into();
        // and a reason to restore: the last blocks look like another branch's
        let n = v.blocks.len();
        for b in &mut v.blocks[n - 3..] {
            change(b, |b| b.hash[0] ^= 1);
        }
    }
    let end = Instant::now() + std::time::Duration::from_secs(60);
    loop {
        {
            let v = shared.v.read().unwrap();
            assert_eq!(v.commitment_rejections, 0, "{:?}", v.last_error);
            let e = v.last_error.as_deref().unwrap_or("");
            assert!(!e.contains("REJECTED"), "{e}");
            if v.history_restores.1 == 1 && v.checked_tip == Some(UP_TIP) {
                break;
            }
        }
        assert!(Instant::now() < end, "never recovered");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(range(&mut w, H0 + 1, FULL_TO, vec![]).await.unwrap(), want);
    wait_file_equal(&d.join(format!("blocks-{H0}.bin")), &good).await;
}

/// The block of the newest header cannot be checked before the next header is known. It must
/// not hold up the ones below it, which can.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocks_below_the_newest_header_are_served_without_waiting_for_the_next() {
    assert!(compact().contains_key(&(UP_TIP + 1)));
    let mut w = start(Mode::AtHeaderTip).await;
    assert_eq!(tip(&mut w, 10).await.unwrap().height, UP_TIP as u64);
}

/// The service on a copy of verified state that only the test changes (no syncer), with an
/// upstream that holds tree-state and subtree-root requests until the test lets them go.
async fn service_without_syncer(
    mode: Mode,
    full: bool,
) -> (Arc<ProxyService>, Arc<Shared>, Arc<Hold>) {
    service_without_syncer_with(mode, Arc::default(), |c| c.full_block_check = full).await
}

/// [`service_without_syncer`] with the test's hand on the upstream and the configuration.
async fn service_without_syncer_with(
    mode: Mode,
    valve: Arc<Valve>,
    tweak: impl FnOnce(&mut Config),
) -> (Arc<ProxyService>, Arc<Shared>, Arc<Hold>) {
    let (mut w, _, from) = start_peers_shared(Mode::Honest, &[PeerKind::Honest], 64, None).await;
    wait_tip(&mut w, UP_TIP).await;
    let hold = Arc::new(Hold {
        arrived: tokio::sync::Semaphore::new(0),
        go: tokio::sync::Semaphore::new(0),
    });
    let up = FakeUp {
        mode,
        blocks: compact(),
        txs: raw_txs(),
        tip_hash: headers()[(UP_TIP - H0) as usize].hash(),
        altered: AtomicBool::new(false),
        hold: Some(hold.clone()),
        valve,
    };
    let up = format!("http://{}", serve(CompactTxStreamerServer::new(up)).await);
    let mut cfg = Config::mainnet(&up, Start::Nu8);
    cfg.peers = PeerSource::Fixed(vec![]);
    tweak(&mut cfg);
    let client = connect_upstream_with(&up, std::time::Duration::from_secs(1))
        .await
        .unwrap();
    let shared = Shared::new(cfg);
    {
        let v = from.v.read().unwrap();
        let mut c = shared.v.write().unwrap();
        c.start = v.start;
        c.chain = v.chain.clone();
        c.start_tree = v.start_tree.clone();
        c.checked_tip = v.checked_tip;
        c.caught_up = v.caught_up;
        for b in &v.blocks {
            c.push(b.clone(), &b.block.open());
        }
    }
    let svc = Arc::new(ProxyService::new(shared.clone(), client));
    (svc, shared, hold)
}

/// A wallet connection to this service.
async fn serve_service(svc: Arc<ProxyService>) -> CompactTxStreamerClient<Channel> {
    let addr = serve(CompactTxStreamerServer::from_arc(svc)).await;
    CompactTxStreamerClient::connect(format!("http://{addr}"))
        .await
        .unwrap()
}

/// Waits until no request holds the shared state any more: its tasks and threads are gone.
async fn wait_released(shared: &Arc<Shared>, before: usize) {
    let end = Instant::now() + std::time::Duration::from_secs(10);
    while Arc::strong_count(shared) > before {
        assert!(Instant::now() < end, "a request is still running");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// The starting tree state is dropped, or replaced by one no check has covered yet, while
/// upstream is asked for it: the request ends with a retryable error, also when upstream's
/// answer equals the unchecked one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn starting_tree_state_that_changes_during_a_request_is_not_served() {
    #[derive(Debug, PartialEq)]
    enum Change {
        None,
        Dropped,
        ReplacedUnchecked,
    }
    let forged = change_start(treestate(), Mode::ShiftedStart);
    assert_ne!(forged, treestate());
    for change in [Change::None, Change::Dropped, Change::ReplacedUnchecked] {
        let mode = if change == Change::ReplacedUnchecked {
            Mode::ShiftedStart
        } else {
            Mode::Honest
        };
        let (svc, shared, hold) = service_without_syncer(mode, true).await;
        let before = Arc::strong_count(&shared);
        let call = tokio::spawn({
            let svc = svc.clone();
            async move {
                svc.get_tree_state(Request::new(BlockId {
                    height: (H0 - 1) as u64,
                    hash: vec![],
                }))
                .await
            }
        });
        // the request passed its first checks: it is waiting for upstream now
        hold.arrived.acquire().await.unwrap().forget();
        assert!(!call.is_finished());
        if change != Change::None {
            let mut v = shared.v.write().unwrap();
            v.truncate(H0 - 1);
            assert_eq!(v.checked_tip, None);
            v.start_tree = (change == Change::ReplacedUnchecked).then(|| forged.clone());
        }
        hold.go.add_permits(1);
        let r = tokio::time::timeout(std::time::Duration::from_secs(10), call)
            .await
            .expect("the request ends")
            .unwrap();
        match change {
            Change::None => assert_eq!(r.unwrap().into_inner(), treestate()),
            _ => assert_eq!(r.unwrap_err().code(), Code::Unavailable, "{change:?}"),
        }
        wait_released(&shared, before).await;
    }
}

/// Verified blocks are dropped while upstream is asked for the earlier subtree roots: the
/// answer is a retryable error, not a list that silently ends early.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocks_dropped_during_a_subtree_request_end_it() {
    for drop_to in [None, Some(H0 - 1), Some(H0 + 5)] {
        let (svc, shared, hold) = service_without_syncer(Mode::Honest, true).await;
        let before = Arc::strong_count(&shared);
        let call = tokio::spawn({
            let svc = svc.clone();
            async move {
                svc.get_subtree_roots(Request::new(GetSubtreeRootsArg {
                    start_index: 0,
                    shielded_protocol: 1,
                    max_entries: 0,
                }))
                .await
            }
        });
        hold.arrived.acquire().await.unwrap().forget();
        assert!(!call.is_finished());
        if let Some(h) = drop_to {
            shared.v.write().unwrap().truncate(h);
        }
        hold.go.add_permits(1);
        let r = tokio::time::timeout(std::time::Duration::from_secs(10), call)
            .await
            .expect("the request ends")
            .unwrap();
        match drop_to {
            None => assert!(r.is_ok()),
            Some(_) => assert_eq!(
                r.err().map(|e| e.code()),
                Some(Code::Unavailable),
                "{drop_to:?}"
            ),
        }
        wait_released(&shared, before).await;
    }
}

/// A reorg lowers the tip while a range is being sent: the blocks the stream had not read yet
/// are gone, and it ends with a retryable error. The wallet reads only the first block before
/// the change, so the stream, which holds at most 64 blocks and one more being sent, still has
/// blocks to read afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tip_lowered_during_a_range_ends_the_stream() {
    let (svc, shared, _) = service_without_syncer(Mode::Honest, false).await;
    let before = Arc::strong_count(&shared);
    let at = |h: u32| {
        Some(BlockId {
            height: h as u64,
            hash: vec![],
        })
    };
    let mut s = svc
        .get_block_range(Request::new(BlockRange {
            start: at(H0),
            end: at(UP_TIP),
            pool_types: vec![],
        }))
        .await
        .unwrap()
        .into_inner();
    let mut got = vec![s.next().await.unwrap().unwrap()];
    shared.v.write().unwrap().truncate(H0);
    let e = loop {
        match tokio::time::timeout(std::time::Duration::from_secs(10), s.next())
            .await
            .expect("the stream goes on or ends")
            .expect("it does not end without an error")
        {
            Ok(b) => got.push(b),
            Err(e) => break e,
        }
    };
    assert_eq!(e.code(), Code::Unavailable, "{e}");
    assert!(got.len() <= 67, "{}", got.len());
    for (i, b) in got.iter().enumerate() {
        assert_eq!(b.height, (H0 + i as u32) as u64);
    }
    assert!(s.next().await.is_none());
    drop(s);
    wait_released(&shared, before).await;
}

// ---------------------------------------------------------------- one chain per address history

/// Two transactions that no chain can both hold: a real one of the fixtures, and a copy that
/// pays one zatoshi less to the same address, so it spends the same outputs under another id.
/// Nobody signed the copy; the proxy does not check signatures (SCOPE.txt).
struct Conflict {
    addr: String,
    height: u32,
    real: ([u8; 32], Vec<u8>),
    other: ([u8; 32], Vec<u8>),
}

fn conflict() -> Conflict {
    let txs = raw_txs();
    let mut ids: Vec<_> = txs.keys().copied().collect();
    ids.sort();
    for id in ids {
        let (raw, height) = &txs[&id];
        let (ins, outs) = io(&txs, &id);
        if *height <= H0 + 5 || *height > FULL_TO || ins.iter().all(|(t, _)| *t == [0; 32]) {
            continue;
        }
        for script in outs {
            let Some(addr) = zwitness_core::taddr::address_of(&script) else {
                continue;
            };
            // in the raw transaction: the value (8 bytes), the length of the script, the script
            let mut out = vec![script.len() as u8];
            out.extend_from_slice(&script);
            let Some(at) = raw.windows(out.len()).position(|w| w == out) else {
                continue;
            };
            let mut other = raw.clone();
            let value = u64::from_le_bytes(raw[at - 8..at].try_into().unwrap());
            other[at - 8..at].copy_from_slice(&(value - 1).to_le_bytes());
            let oid = zwitness_core::txcheck::parse_txid(&other, *height).unwrap();
            assert_ne!(oid, id);
            let io = |d: &[u8]| zwitness_core::txcheck::transparent_io(d, *height).unwrap();
            assert_eq!(io(raw), io(&other));
            return Conflict {
                addr,
                height: *height,
                real: (id, raw.clone()),
                other: (oid, other),
            };
        }
    }
    panic!("fixtures have a spend that pays a standard address");
}

/// Another branch as the proxy would store it, made up from the real blocks: other hashes from
/// `from` on, and with `swap` the other one of the two transactions at its height.
fn other_branch(real: &[StoredBlock], from: u32, swap: Option<&Conflict>) -> Vec<StoredBlock> {
    let mut out = real.to_vec();
    for (b, h) in out.iter_mut().zip(H0..) {
        if h < from {
            continue;
        }
        let mut block = b.block.open();
        block.hash[0] ^= 1;
        if h > from {
            block.prev_hash[0] ^= 1;
        }
        if let Some(c) = swap
            && h == c.height
        {
            let k = b.txids.iter().position(|t| *t == c.real.0).unwrap();
            b.txids[k] = c.other.0;
            block.vtx[k].txid = c.other.0.to_vec();
        }
        b.block = Arc::new(PackedBlock::new(&block).unwrap());
    }
    out
}

/// What the syncer leaves behind when it replaced the blocks from `from` on.
fn replace_blocks(shared: &Shared, from: u32, by: &[StoredBlock]) {
    let mut v = shared.v.write().unwrap();
    v.truncate(from - 1);
    for b in &by[(from - H0) as usize..] {
        v.push(b.clone(), &b.block.open());
    }
    v.checked_tip = v.store_tip();
}

fn mined(tx: &([u8; 32], Vec<u8>), h: u32) -> Result<RawTransaction, Status> {
    Ok(RawTransaction {
        data: tx.1.clone(),
        height: h as u64,
    })
}

type History = Streaming<RawTransaction>;

/// Asks for the history of `c.addr` up to `hi`, once upstream was asked for it.
async fn fed_history(
    w: &mut CompactTxStreamerClient<Channel>,
    valve: &Valve,
    c: &Conflict,
    hi: u32,
    txids: bool,
) -> (
    tokio::sync::mpsc::Sender<Result<RawTransaction, Status>>,
    History,
) {
    let (feed, rx) = tokio::sync::mpsc::channel(8);
    *valve.feed.lock().unwrap() = Some(rx);
    let n = valve.fed.load(SeqCst);
    let f = taddr_filter(&c.addr, H0 + 1, hi);
    let s = if txids {
        soon(w.get_taddress_txids(f)).await
    } else {
        soon(w.get_taddress_transactions(f)).await
    };
    assert_eq!(valve.fed.load(SeqCst), n + 1);
    (feed, s.unwrap().into_inner())
}

/// The rest of a history: the transactions, and how the call ended.
async fn rest(s: &mut History) -> (Vec<Vec<u8>>, Code) {
    let mut got = Vec::new();
    loop {
        match soon(s.message()).await {
            Ok(Some(t)) => got.push(t.data),
            Ok(None) => return (got, Code::Ok),
            Err(e) => return (got, e.code()),
        }
    }
}

/// An address history belongs to one chain. The blocks of its range are replaced after the
/// first transaction was sent, by the proxy's own sync rounds: it stored a branch the headers do
/// not name, drops it and fetches the real blocks. The second transaction is in the real
/// branch and spends the same outputs as the first. The call must not end in success.
///
/// The branch that is dropped is made up in memory; the headers of the peers do not change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_history_does_not_join_two_chains() {
    let c = conflict();
    for txids in [false, true] {
        let valve: Arc<Valve> = Arc::default();
        let clock = Box::new(SystemClock::default());
        let kinds = [PeerKind::Honest];
        let (mut w, _, shared) = start_peers_valve(
            Mode::Limited,
            &kinds,
            64,
            None,
            clock,
            valve.clone(),
            |_| {},
        )
        .await;
        wait_tip(&mut w, UP_TIP).await;
        // stop the sync between two rounds' looks at the stored blocks
        valve.pause.store(true, SeqCst);
        wait_state(&shared, "held a round", |_| valve.paused.load(SeqCst) == 1).await;
        let real = shared.v.read().unwrap().blocks.clone();
        replace_blocks(&shared, c.height, &other_branch(&real, c.height, Some(&c)));

        let (feed, mut s) = fed_history(&mut w, &valve, &c, UP_TIP, txids).await;
        feed.send(mined(&c.other, c.height)).await.unwrap();
        let first = soon(s.message()).await.unwrap().unwrap();
        assert_eq!(first.data, c.other.1);

        valve.pause.store(false, SeqCst);
        let hash = real[(UP_TIP - H0) as usize].block.hash();
        wait_state(&shared, "back on the real branch", |v| {
            v.served(UP_TIP).is_some_and(|b| b.block.hash() == hash)
        })
        .await;
        let _ = feed.send(mined(&c.real, c.height)).await;
        drop(feed);
        let (got, end) = rest(&mut s).await;
        assert_eq!(
            (got.contains(&c.real.1), end),
            (false, Code::Unavailable),
            "two transactions that spend the same outputs in one answer"
        );
    }
}

/// What a change of the stored blocks means for a history that is under way. No syncer runs;
/// the test puts the blocks there itself, at a moment it chooses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_history_ends_in_success_only_on_the_chain_it_began_on() {
    let c = conflict();
    let hi = c.height + 10;
    let valve: Arc<Valve> = Arc::default();
    let (svc, shared, _) = service_without_syncer_with(Mode::Honest, valve.clone(), |c| {
        c.upstream_stall = std::time::Duration::from_secs(1)
    })
    .await;
    let mut w = serve_service(svc).await;
    let real = shared.v.read().unwrap().blocks.clone();
    let swapped = other_branch(&real, c.height, Some(&c));
    let above = other_branch(&real, hi + 1, None);
    let last_only = other_branch(&real, hi, None);
    let mut wrong = Vec::new();
    let mut check = |what: &str, got: (Vec<Vec<u8>>, Code), want: (Vec<Vec<u8>>, Code)| {
        if got != want {
            wrong.push(format!(
                "{what}: {} more and {:?}, not {} and {:?}",
                got.0.len(),
                got.1,
                want.0.len(),
                want.1
            ));
        }
    };
    let none = Vec::<Vec<u8>>::new;

    // before the first transaction is sent
    replace_blocks(&shared, c.height, &swapped);
    let (feed, mut s) = fed_history(&mut w, &valve, &c, hi, false).await;
    replace_blocks(&shared, c.height, &real);
    feed.send(mined(&c.real, c.height)).await.unwrap();
    drop(feed);
    check(
        "before the first",
        rest(&mut s).await,
        (none(), Code::Unavailable),
    );

    // after the last one is sent, before the end; also when no transaction moved
    for (what, by, from) in [
        ("before the end", &swapped, c.height),
        ("before the end, last block only", &last_only, hi),
    ] {
        replace_blocks(&shared, c.height, &real);
        let (feed, mut s) = fed_history(&mut w, &valve, &c, hi, false).await;
        feed.send(mined(&c.real, c.height)).await.unwrap();
        assert_eq!(soon(s.message()).await.unwrap().unwrap().data, c.real.1);
        replace_blocks(&shared, from, by);
        drop(feed);
        check(what, rest(&mut s).await, (none(), Code::Unavailable));
    }

    // to another branch and back: what the other one held must not stay in the answer
    replace_blocks(&shared, c.height, &real);
    let (feed, mut s) = fed_history(&mut w, &valve, &c, hi, false).await;
    feed.send(mined(&c.real, c.height)).await.unwrap();
    assert_eq!(soon(s.message()).await.unwrap().unwrap().data, c.real.1);
    replace_blocks(&shared, c.height, &swapped);
    feed.send(mined(&c.other, c.height)).await.unwrap();
    let next = soon(s.message()).await;
    replace_blocks(&shared, c.height, &real);
    drop(feed);
    let got = match next {
        Err(e) => (none(), e.code()),
        Ok(t) => (vec![t.unwrap().data], rest(&mut s).await.1),
    };
    check("there and back", got, (none(), Code::Unavailable));

    // the range is gone and not filled again yet
    replace_blocks(&shared, c.height, &real);
    let (feed, mut s) = fed_history(&mut w, &valve, &c, hi, false).await;
    shared.v.write().unwrap().truncate(hi - 1);
    drop(feed);
    check("dropped", rest(&mut s).await, (none(), Code::Unavailable));

    // Gone, and the same blocks are back before anything is looked at again: the answer goes on.
    // All of it is still on the one chain, before and after; nothing of another one was sent.
    for (what, by) in [
        ("gone and back", None),
        ("replaced and back", Some(&swapped)),
    ] {
        for more in [false, true] {
            replace_blocks(&shared, c.height, &real);
            let (feed, mut s) = fed_history(&mut w, &valve, &c, hi, false).await;
            feed.send(mined(&c.real, c.height)).await.unwrap();
            assert_eq!(soon(s.message()).await.unwrap().unwrap().data, c.real.1);
            match by {
                None => shared.v.write().unwrap().truncate(hi - 1),
                Some(by) => replace_blocks(&shared, c.height, by),
            }
            let at_hi = |v: &Verified| v.served(hi).map(|b| b.block.hash());
            let real_hash = Some(real[(hi - H0) as usize].block.hash());
            assert_ne!(at_hi(&shared.v.read().unwrap()), real_hash);
            replace_blocks(&shared, c.height, &real);
            assert_eq!(at_hi(&shared.v.read().unwrap()), real_hash);
            let mut want = none();
            if more {
                feed.send(mined(&c.real, c.height)).await.unwrap();
                want.push(c.real.1.clone());
            }
            drop(feed);
            check(what, rest(&mut s).await, (want, Code::Ok));
        }
    }

    // above the range: replaced, dropped, and only new blocks
    for what in ["replaced above", "dropped above", "new blocks above"] {
        replace_blocks(&shared, hi - 1, &real);
        if what == "new blocks above" {
            shared.v.write().unwrap().truncate(hi);
        }
        let (feed, mut s) = fed_history(&mut w, &valve, &c, hi, false).await;
        match what {
            "replaced above" => replace_blocks(&shared, hi + 1, &above),
            "dropped above" => shared.v.write().unwrap().truncate(hi),
            _ => replace_blocks(&shared, hi + 1, &real),
        }
        feed.send(mined(&c.real, c.height)).await.unwrap();
        drop(feed);
        check(what, rest(&mut s).await, (vec![c.real.1.clone()], Code::Ok));
    }

    // an upstream that falls silent does not end in success either
    replace_blocks(&shared, c.height, &real);
    let (feed, mut s) = fed_history(&mut w, &valve, &c, hi, false).await;
    feed.send(mined(&c.real, c.height)).await.unwrap();
    let got = rest(&mut s).await;
    check("silent", got, (vec![c.real.1.clone()], Code::Unavailable));
    drop(feed);

    // a wallet that leaves ends the upstream call, also after a change
    let (feed, s) = fed_history(&mut w, &valve, &c, hi, false).await;
    replace_blocks(&shared, c.height, &swapped);
    drop(s);
    soon(feed.closed()).await;

    assert!(wrong.is_empty(), "{wrong:#?}");
}

// ---------------------------------------------------------------- upstream on another branch

/// The branch the proxy still has while upstream is on the real one: other hashes from the block
/// of `utxo()` on, that block without the transaction of `utxo()`, block `c.height` with the
/// other transaction, all of them as after their full-block check. Made up in memory.
fn branch_before(real: &[StoredBlock], c: &Conflict) -> Vec<StoredBlock> {
    let (uh, id, ..) = utxo();
    assert!(uh < c.height);
    let mut old = other_branch(real, uh, Some(c));
    let b = &mut old[(uh - H0) as usize];
    let k = b.txids.iter().position(|t| t[..] == id[..]).unwrap();
    b.txids[k][0] ^= 1;
    change(b, |b| b.vtx[k].txid[0] ^= 1);
    for b in &mut old {
        b.full_checked = true;
    }
    old
}

/// The calls whose answers from upstream are compared with the blocks of the proxy.
async fn calls_about_mined_transactions(
    w: &mut CompactTxStreamerClient<Channel>,
    valve: &Valve,
    c: &Conflict,
) -> Vec<(&'static str, Result<usize, Status>)> {
    let mut out = Vec::new();
    let f = TxFilter {
        block: None,
        index: 0,
        hash: c.real.0.to_vec(),
    };
    let r = soon(w.get_transaction(f)).await.map(|t| {
        let t = t.into_inner();
        assert_eq!((t.data, t.height), (c.real.1.clone(), c.height as u64));
        1
    });
    out.push(("GetTransaction", r));
    for (name, txids) in [
        ("GetTaddressTransactions", false),
        ("GetTaddressTxids", true),
    ] {
        let (feed, mut s) = fed_history(w, valve, c, FULL_TO, txids).await;
        feed.send(mined(&c.real, c.height)).await.unwrap();
        drop(feed);
        let mut n = 0;
        let r = loop {
            match soon(s.message()).await {
                Ok(Some(t)) => {
                    assert_eq!(t.data, c.real.1);
                    n += 1;
                }
                Ok(None) => break Ok(n),
                Err(e) => {
                    assert_eq!(n, 0, "{name} sent a transaction the proxy does not have");
                    break Err(e);
                }
            }
        };
        out.push((name, r));
    }
    let arg = GetAddressUtxosArg {
        addresses: vec![utxo_address()],
        ..Default::default()
    };
    let r = soon(w.get_address_utxos(arg)).await;
    out.push((
        "GetAddressUtxos",
        r.map(|l| l.into_inner().address_utxos.len()),
    ));
    out
}

/// An honest upstream is on another branch before the proxy is. What it says is true there, so
/// it is no lost data: the calls end with a retryable error, and the same ones are answered
/// once the proxy's own sync has fetched that branch.
///
/// The branch the proxy has first is made up in memory; the headers of the peers do not change.
/// So this is not a reorg among peers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstream_that_is_ahead_in_a_reorg_did_not_lose_data() {
    let c = conflict();
    let valve: Arc<Valve> = Arc::default();
    let (mut w, _, shared) = start_peers_valve(
        Mode::Limited,
        &[PeerKind::Honest],
        64,
        None,
        Box::new(SystemClock::default()),
        valve.clone(),
        |_| {},
    )
    .await;
    wait_tip(&mut w, UP_TIP).await;
    valve.pause.store(true, SeqCst);
    wait_state(&shared, "held a round", |_| valve.paused.load(SeqCst) == 1).await;
    let real = shared.v.read().unwrap().blocks.clone();
    let at = |b: &[StoredBlock], h: u32| b[(h - H0) as usize].block.hash();
    let old = branch_before(&real, &c);
    for h in [utxo().0, c.height, UP_TIP] {
        assert_ne!(at(&old, h), at(&real, h));
        let mut disp = at(&real, h);
        disp.reverse();
        assert_eq!(tree_state_at(h, false).hash, hex::encode(disp), "upstream");
    }
    replace_blocks(&shared, utxo().0, &old);
    let before = calls_about_mined_transactions(&mut w, &valve, &c).await;

    valve.pause.store(false, SeqCst);
    let hash = at(&real, UP_TIP);
    wait_state(&shared, "on the branch of upstream", |v| {
        v.served(UP_TIP).is_some_and(|b| b.block.hash() == hash)
    })
    .await;
    let after = calls_about_mined_transactions(&mut w, &valve, &c).await;
    for ((name, b), (_, a)) in before.iter().zip(&after) {
        println!("{name}: {b:?}, then {a:?}");
    }
    for (name, r) in after {
        assert_eq!(r.unwrap(), 1, "{name} once both are on one branch");
    }
    let codes: Vec<_> = before
        .into_iter()
        .map(|(name, r)| (name, r.unwrap_err().code()))
        .collect();
    assert!(
        codes.iter().all(|(_, c)| *c == Code::Unavailable),
        "{codes:?}"
    );
}

/// The service on the real blocks, all of them as after their full-block check, and an upstream
/// whose answers the test chooses. No syncer runs.
async fn mined_service(
    valve: &Arc<Valve>,
    tweak: impl FnOnce(&mut Config),
) -> (
    CompactTxStreamerClient<Channel>,
    Arc<Shared>,
    Vec<StoredBlock>,
    Arc<Hold>,
) {
    let (svc, shared, hold) = service_without_syncer_with(Mode::Honest, valve.clone(), tweak).await;
    let mut real = shared.v.read().unwrap().blocks.clone();
    for b in &mut real {
        b.full_checked = true;
    }
    replace_blocks(&shared, H0 + 1, &real);
    (serve_service(svc).await, shared, real, hold)
}

const EVER: usize = 1 << 20;

fn utxo_reply() -> GetAddressUtxosReply {
    let (h, txid, index, out) = utxo();
    GetAddressUtxosReply {
        address: utxo_address(),
        txid,
        index: index as i32,
        script: out.script_pub_key,
        value_zat: out.value as i64,
        height: h as u64,
        pq: None,
    }
}

/// What upstream says in a test: the name of the case, and the answer.
#[derive(Clone)]
enum Says {
    Tx(RawTransaction),
    History(bool, RawTransaction),
    /// in a history up to this height
    HistoryTo(u32, RawTransaction),
    Utxo(GetAddressUtxosReply),
}

/// The error of the call that gets this answer, which must send no transaction or output.
async fn refused(
    w: &mut CompactTxStreamerClient<Channel>,
    valve: &Valve,
    c: &Conflict,
    says: Says,
) -> Status {
    match says {
        Says::Tx(t) => {
            let hash = c.other.0.to_vec();
            *valve.tx.lock().unwrap() = Some(t);
            let f = TxFilter {
                block: None,
                index: 0,
                hash,
            };
            soon(w.get_transaction(f)).await.unwrap_err()
        }
        Says::History(..) | Says::HistoryTo(..) => {
            let (to, txids, t) = match says {
                Says::History(txids, t) => (FULL_TO, txids, t),
                Says::HistoryTo(to, t) => (to, false, t),
                _ => unreachable!(),
            };
            let (feed, mut s) = fed_history(w, valve, c, to, txids).await;
            feed.send(Ok(t)).await.unwrap();
            soon(s.message()).await.unwrap_err()
        }
        Says::Utxo(u) => {
            *valve.utxos.lock().unwrap() = Some(vec![u]);
            let arg = GetAddressUtxosArg {
                addresses: vec![utxo_address()],
                ..Default::default()
            };
            soon(w.get_address_utxos(arg)).await.unwrap_err()
        }
    }
}

/// An answer that does not fit our blocks is lost data when upstream has the same block there,
/// and retryable when it names another one or none. What is wrong on every branch stays lost
/// data without a question to upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_an_answer_about_the_same_block_is_lost_data() {
    let c = conflict();
    let valve: Arc<Valve> = Arc::default();
    let (mut w, shared, real, hold) = mined_service(&valve, |_| {}).await;
    hold.go.add_permits(EVER);
    // block `spent_at` of ours spends the output of `utxo()`; its hash is that of upstream
    let spent_at = H0 + 25;
    let mut ours = real.clone();
    let (_, txid, index, _) = utxo();
    change(&mut ours[(spent_at - H0) as usize], |b| {
        b.vtx[0].vin.push(zwitness_core::compact::CompactTxIn {
            prevout_txid: txid,
            prevout_index: index,
        })
    });
    replace_blocks(&shared, H0 + 1, &ours);

    let not_ours = |height: u64| RawTransaction {
        data: c.other.1.clone(),
        height,
    };
    let there = c.height as u64;
    let mut elsewhere = utxo_reply();
    elsewhere.txid[0] ^= 1;
    // the case, what upstream says, and the height it is asked about then
    let on_a_branch = [
        ("transaction", Says::Tx(not_ours(there)), c.height),
        ("history", Says::History(false, not_ours(there)), c.height),
        (
            "old history",
            Says::History(true, not_ours(there)),
            c.height,
        ),
        (
            "history, in the mempool",
            Says::History(false, not_ours(0)),
            FULL_TO,
        ),
        (
            "history, on a fork",
            Says::History(false, not_ours(u64::MAX)),
            FULL_TO,
        ),
        (
            "output",
            Says::Utxo(elsewhere.clone()),
            elsewhere.height as u32,
        ),
        ("spent output", Says::Utxo(utxo_reply()), spent_at),
        (
            "history, ours has it above the range",
            Says::HistoryTo(c.height - 1, mined(&c.real, c.height - 3).unwrap()),
            c.height - 3,
        ),
    ];
    let mut broken = c.other.1.clone();
    broken.truncate(broken.len() / 2);
    let broken = |height| RawTransaction {
        data: broken.clone(),
        height,
    };
    let other_value = GetAddressUtxosReply {
        value_zat: utxo_reply().value_zat + 1,
        ..utxo_reply()
    };
    let coinbase = raw_txs()
        .into_iter()
        .find(|(id, (_, h))| {
            let (ins, outs) = io(&raw_txs(), id);
            let pays = |s: &Vec<u8>| zwitness_core::taddr::address_of(s) == Some(c.addr.clone());
            *h == c.height && ins.iter().all(|(t, _)| *t == [0; 32]) && !outs.iter().any(pays)
        })
        .unwrap()
        .1;
    let never = [
        (
            "another transaction",
            Says::Tx(mined(&c.real, c.height).unwrap()),
        ),
        ("broken transaction", Says::Tx(broken(there))),
        ("broken history", Says::History(false, broken(there))),
        (
            "history of someone else",
            Says::History(
                false,
                RawTransaction {
                    data: coinbase.0,
                    height: there,
                },
            ),
        ),
        ("output with another value", Says::Utxo(other_value)),
    ];

    let named = |h: u32, hash: String| {
        let mut t = tree_state_at(h, false);
        t.hash = hash;
        Some(Ok(t))
    };
    let mut wrong = Vec::new();
    for (name, says, h) in on_a_branch {
        let other_height = TreeState {
            height: h as u64 + 1,
            ..tree_state_at(h, false)
        };
        let deadline = Status::deadline_exceeded("");
        // the hash as the fake upstream writes it (display order, small letters)
        let same = tree_state_at(h, false).hash;
        let mut mixed = same.clone();
        let letter = same.find(|c: char| c.is_ascii_alphabetic()).unwrap();
        mixed[letter..=letter].make_ascii_uppercase();
        assert!(mixed != same && mixed != same.to_uppercase());
        let mut last = same.clone();
        last.replace_range(63.., if same.ends_with('0') { "1" } else { "0" });
        // the bytes in the order our own blocks have them
        let turned = {
            let mut b = hex::decode(&same).unwrap();
            b.reverse();
            assert_eq!(b, ours[(h - H0) as usize].block.hash());
            hex::encode(b)
        };
        for (tree, answer, want) in [
            ("same block", None, Code::DataLoss),
            (
                "same block, capitals",
                named(h, same.to_uppercase()),
                Code::DataLoss,
            ),
            ("same block, mixed", named(h, mixed), Code::DataLoss),
            ("one digit differs", named(h, last), Code::Unavailable),
            ("other byte order", named(h, turned), Code::Unavailable),
            (
                "another block",
                named(h, "ab".repeat(32)),
                Code::Unavailable,
            ),
            (
                "no such block",
                Some(Err(Status::not_found(""))),
                Code::Unavailable,
            ),
            ("no answer", Some(Err(deadline)), Code::Unavailable),
            ("too short", named(h, "ab".repeat(31)), Code::DataLoss),
            ("too long", named(h, "ab".repeat(33)), Code::DataLoss),
            ("not hex", named(h, "xy".repeat(32)), Code::DataLoss),
            (
                "a prefix",
                named(h, format!("0x{}", &same[2..])),
                Code::DataLoss,
            ),
            ("no hash", named(h, String::new()), Code::DataLoss),
            ("another height", Some(Ok(other_height)), Code::DataLoss),
        ] {
            *valve.tree.lock().unwrap() = answer;
            let asked = valve.tree_calls.load(SeqCst);
            let e = refused(&mut w, &valve, &c, says.clone()).await;
            let asked = valve.tree_calls.load(SeqCst) - asked;
            let at = valve.tree_at.load(SeqCst);
            if (e.code(), asked, at) != (want, 1, h) {
                wrong.push(format!("{name}, {tree}: {asked} questions, at {at}, {e}"));
            }
        }
    }
    for (name, says) in never {
        let asked = valve.tree_calls.load(SeqCst);
        *valve.tree.lock().unwrap() = named(c.height, "ab".repeat(32));
        let e = refused(&mut w, &valve, &c, says).await;
        let asked = valve.tree_calls.load(SeqCst) - asked;
        if (e.code(), asked) != (Code::DataLoss, 0) {
            wrong.push(format!("{name}: {asked} questions, {e}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// From `retryable_depth` on, an answer that does not fit our block is called lost data without
/// asking upstream for its block. Here upstream would name another one, as an honest server on
/// another branch does: the limit is a choice, not a proof. Neither answer is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn from_the_chosen_depth_on_a_contradiction_is_called_lost_data() {
    let c = conflict();
    let depth = UP_TIP - c.height;
    for (limit, want) in [
        (depth, (Code::DataLoss, 0)),
        (depth + 1, (Code::Unavailable, 1)),
    ] {
        let valve: Arc<Valve> = Arc::default();
        let (mut w, _, _, hold) = mined_service(&valve, |c| c.retryable_depth = limit).await;
        hold.go.add_permits(EVER);
        let mut t = tree_state_at(c.height, false);
        t.hash = "ab".repeat(32);
        *valve.tree.lock().unwrap() = Some(Ok(t));
        let says = Says::Tx(mined(&c.other, c.height).unwrap());
        let e = refused(&mut w, &valve, &c, says).await;
        assert_eq!((e.code(), valve.tree_calls.load(SeqCst)), want, "{e}");
    }
}

/// The question which block upstream has: it is asked once per request, ends after a while when
/// upstream is silent, and ends with the request when the wallet goes away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_question_about_the_branch_ends() {
    let c = conflict();
    let get = |w: &CompactTxStreamerClient<Channel>, valve: &Valve| {
        *valve.tx.lock().unwrap() = Some(mined(&c.other, c.height).unwrap());
        let f = TxFilter {
            block: None,
            index: 0,
            hash: c.other.0.to_vec(),
        };
        let mut w = w.clone();
        tokio::spawn(async move { w.get_transaction(f).await })
    };
    let arrived =
        async |hold: &Hold, n: u32| soon(hold.arrived.acquire_many(n)).await.unwrap().forget();

    // a silent upstream
    let valve: Arc<Valve> = Arc::default();
    let (w, _, _, _hold) = mined_service(&valve, |c| {
        c.upstream_stall = std::time::Duration::from_secs(1)
    })
    .await;
    let e = soon(get(&w, &valve)).await.unwrap().unwrap_err();
    assert_eq!(e.code(), Code::Unavailable, "{e}");

    // wallets that go away, from a single call and from a history
    let valve: Arc<Valve> = Arc::default();
    let (mut w, shared, _, hold) = mined_service(&valve, |_| {}).await;
    let before = Arc::strong_count(&shared);
    let call = get(&w, &valve);
    arrived(&hold, 1).await;
    call.abort();
    wait_released(&shared, before).await;
    let (feed, s) = fed_history(&mut w, &valve, &c, FULL_TO, false).await;
    feed.send(mined(&c.other, c.height)).await.unwrap();
    arrived(&hold, 1).await;
    assert!(Arc::strong_count(&shared) > before, "a history under way");
    drop(s);
    wait_released(&shared, before).await;

    // many at once: one question each, and none after the answer
    let asked = valve.tree_calls.load(SeqCst);
    let mut calls = Vec::new();
    for _ in 0..30 {
        calls.push(get(&w, &valve));
        // the next answer is set only when this one was taken
        arrived(&hold, 1).await;
    }
    hold.go.add_permits(EVER);
    for call in calls {
        let e = soon(call).await.unwrap().unwrap_err();
        assert_eq!(e.code(), Code::DataLoss, "{e}");
    }
    assert_eq!(valve.tree_calls.load(SeqCst) - asked, 30);
    wait_released(&shared, before).await;
}

/// Our own blocks change while upstream answers, or while it is asked about its branch. Its
/// answer was right for the branch we had, and it has the block we have now: no lost data.
/// New blocks alone change nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn our_own_reorg_during_a_request_is_no_lost_data() {
    let c = conflict();
    let valve: Arc<Valve> = Arc::default();
    let (w, shared, real, hold) = mined_service(&valve, |_| {}).await;
    let old = branch_before(&real, &c);
    let first = utxo().0;
    let mut gone = utxo_reply();
    gone.txid[0] ^= 1; // what `branch_before` has instead of the real output
    let call = |says: Says| {
        let (mut w, valve, c) = (w.clone(), valve.clone(), conflict());
        tokio::spawn(async move { refused(&mut w, &valve, &c, says).await })
    };
    let arrived = async |hold: &Hold| soon(hold.arrived.acquire()).await.unwrap().forget();
    let answers = Arc::new(Hold {
        arrived: tokio::sync::Semaphore::new(0),
        go: tokio::sync::Semaphore::new(0),
    });

    // while upstream answers: the question is not even asked
    *valve.hold_answers.lock().unwrap() = Some(answers.clone());
    for says in [
        Says::Tx(mined(&c.other, c.height).unwrap()),
        Says::Utxo(gone.clone()),
    ] {
        replace_blocks(&shared, first, &old);
        let call = call(says);
        arrived(&answers).await;
        replace_blocks(&shared, first, &real);
        answers.go.add_permits(1);
        let e = soon(call).await.unwrap();
        assert_eq!(e.code(), Code::Unavailable, "{e}");
    }
    assert_eq!(valve.tree_calls.load(SeqCst), 0);

    // only new blocks meanwhile: a true answer is served, a false one is still lost data
    hold.go.add_permits(1);
    for (tx, want) in [(&c.real, None), (&c.other, Some(Code::DataLoss))] {
        shared.v.write().unwrap().truncate(UP_TIP - 5);
        *valve.tx.lock().unwrap() = Some(mined(tx, c.height).unwrap());
        let f = TxFilter {
            block: None,
            index: 0,
            hash: tx.0.to_vec(),
        };
        let mut w = w.clone();
        let call = tokio::spawn(async move { w.get_transaction(f).await });
        arrived(&answers).await;
        replace_blocks(&shared, UP_TIP - 4, &real);
        answers.go.add_permits(1);
        let r = soon(call).await.unwrap();
        assert_eq!(r.err().map(|e| e.code()), want);
    }
    arrived(&hold).await;
    *valve.hold_answers.lock().unwrap() = None;

    // while upstream is asked about its branch: it names the block we have by then
    for says in [
        Says::Tx(mined(&c.real, c.height).unwrap()),
        Says::History(false, mined(&c.real, c.height).unwrap()),
        Says::Utxo(utxo_reply()),
    ] {
        replace_blocks(&shared, first, &old);
        let call = match says {
            Says::Tx(_) => {
                let f = TxFilter {
                    block: None,
                    index: 0,
                    hash: c.real.0.to_vec(),
                };
                let mut w = w.clone();
                tokio::spawn(async move { w.get_transaction(f).await.unwrap_err() })
            }
            says => call(says),
        };
        arrived(&hold).await;
        replace_blocks(&shared, first, &real);
        hold.go.add_permits(1);
        let e = soon(call).await.unwrap();
        assert_eq!(e.code(), Code::Unavailable, "{e}");
        assert!(e.message().contains("changed meanwhile"), "{e}");
    }
}

// ---------------------------------------------------------------- load

/// Another wallet connection to a proxy with the same shared state.
async fn another_wallet(shared: &Arc<Shared>) -> CompactTxStreamerClient<Channel> {
    let up = connect_upstream_with(&shared.cfg.upstream, std::time::Duration::from_secs(1))
        .await
        .unwrap();
    let svc = CompactTxStreamerServer::new(ProxyService::new(shared.clone(), up));
    CompactTxStreamerClient::connect(format!("http://{}", serve(svc).await))
        .await
        .unwrap()
}

fn block_id(h: u32) -> BlockId {
    BlockId {
        height: h as u64,
        hash: vec![],
    }
}

/// Threads of this process (Linux; 0 elsewhere).
fn threads() -> usize {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("Threads:"))
                .and_then(|v| v.trim().parse().ok())
        })
        .unwrap_or(0)
}

/// Runs `jobs` at once; returns seconds, answers, errors by code and the most extra threads.
async fn load<T: Send + 'static>(
    jobs: Vec<impl Future<Output = Result<T, Status>> + Send + 'static>,
) -> String {
    let base = threads();
    let t0 = Instant::now();
    let js: Vec<_> = jobs.into_iter().map(tokio::spawn).collect();
    let (mut most, mut ok, mut errs) = (0, 0, BTreeMap::<String, usize>::new());
    for j in js {
        let mut j = j;
        let r = loop {
            most = most.max(threads());
            tokio::select! {
                r = &mut j => break r.unwrap(),
                () = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
            }
        };
        match r {
            Ok(_) => ok += 1,
            Err(e) => *errs.entry(format!("{:?}", e.code())).or_default() += 1,
        }
    }
    format!(
        "{:.2} s, {ok} answered, errors {errs:?}, up to {} more threads",
        t0.elapsed().as_secs_f64(),
        most.saturating_sub(base)
    )
}

/// What many requests at once cost; prints, asserts nothing. Run alone:
/// `cargo test -p zwitness-proxy --test e2e measure_load -- --ignored --nocapture`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement, not a check"]
async fn measure_load() {
    // header requests while wallets keep every peer busy (first: the counter covers every
    // proxy in the process)
    {
        let (mut w, _, shared) =
            start_peers_shared(Mode::Honest, &[PeerKind::Slow(150); 2], 1, None).await;
        wait_tip(&mut w, UP_TIP).await;
        let ask = async |secs: u64| {
            let a = GETHEADERS.load(SeqCst);
            tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
            GETHEADERS.load(SeqCst) - a
        };
        let idle = ask(3).await;
        let stop = Arc::new(AtomicBool::new(false));
        for _ in 0..12 {
            let (mut c, stop, shared) = (w.clone(), stop.clone(), shared.clone());
            tokio::spawn(async move {
                while !stop.load(SeqCst) {
                    let _ = range(&mut c, H0 + 1, H0 + 30, vec![]).await;
                    // the same blocks again: forget that they were checked
                    for b in &mut shared.v.write().unwrap().blocks {
                        b.full_checked = false;
                    }
                }
            });
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let busy = ask(6).await;
        stop.store(true, SeqCst);
        println!(
            "LOAD getheaders per second: idle {:.1}, 2 peers and 12 wallets {:.1}",
            idle as f64 / 3.0,
            busy as f64 / 6.0
        );
    }
    let slow = [PeerKind::Slow(50); 4];
    for (name, n, same) in [
        ("1 wallet, 30 blocks", 1u32, true),
        ("8 wallets, the same 30 blocks", 8, true),
        ("30 wallets, another block each", 30, false),
    ] {
        let (mut w, counts, _) = start_peers_shared(Mode::Honest, &slow, 1, None).await;
        wait_tip(&mut w, UP_TIP).await;
        let before = counts.iter().map(|c| c.load(SeqCst)).sum::<usize>();
        let jobs = (0..n)
            .map(|k| {
                let mut c = w.clone();
                let (lo, hi) = if same {
                    (H0 + 1, H0 + 30)
                } else {
                    (H0 + 1 + k, H0 + 1 + k)
                };
                async move { range(&mut c, lo, hi, vec![]).await }
            })
            .collect();
        let r = load(jobs).await;
        let g = counts.iter().map(|c| c.load(SeqCst)).sum::<usize>() - before;
        println!("LOAD {name}: {r}, {g} getdata");
    }
    // many requests that wait for a block no peer sends, and one that needs nothing
    {
        let t = H0 + 20;
        let (mut w, counts, shared) =
            start_peers_with(Mode::Honest, &[PeerKind::SilentFor(t); 3], 1, None, |c| {
                c.peer_timeout = std::time::Duration::from_secs(5);
            })
            .await;
        wait_tip(&mut w, UP_TIP).await;
        w.get_block(block_id(H0 + 2)).await.unwrap();
        let base = threads();
        let mut js = Vec::new();
        for _ in 0..4 {
            let c = another_wallet(&shared).await;
            for _ in 0..150 {
                let mut c = c.clone();
                js.push(tokio::spawn(async move { c.get_block(block_id(t)).await }));
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        let more = threads() - base;
        let refused = js.iter().filter(|j| j.is_finished()).count();
        let t0 = Instant::now();
        let r = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            w.get_block(block_id(H0 + 2)),
        )
        .await;
        println!(
            "LOAD 600 requests for a block no peer sends: {more} more threads, {refused} ended within 1 s; a checked block then took {:.2} s ({})",
            t0.elapsed().as_secs_f64(),
            match r {
                Ok(Ok(_)) => "answered".to_string(),
                Ok(Err(e)) => format!("{:?}", e.code()),
                Err(_) => "no answer".to_string(),
            }
        );
        let a = counts.iter().map(|c| c.load(SeqCst)).sum::<usize>();
        for j in js {
            j.abort();
        }
        tokio::time::sleep(std::time::Duration::from_secs(8)).await;
        println!(
            "LOAD every one of them left: {} getdata and {} more threads 8 s later",
            counts.iter().map(|c| c.load(SeqCst)).sum::<usize>() - a,
            threads().saturating_sub(base)
        );
        // blocking tasks still running would keep the test from ending
        std::process::exit(0);
    }
}

/// Waits until no full-block check is under way.
async fn wait_no_checks(shared: &Arc<Shared>) {
    let end = Instant::now() + std::time::Duration::from_secs(30);
    while shared.checks.load().checks > 0 {
        assert!(Instant::now() < end, "a check is still under way");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// Waits until `n` requests have a check under way.
async fn wait_checks(shared: &Arc<Shared>, n: usize) {
    let end = Instant::now() + std::time::Duration::from_secs(10);
    while shared.checks.load().checks < n {
        assert!(Instant::now() < end, "{:?}", shared.checks.load());
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// More requests than places, all for a block no peer sends: those without a place get a
/// retryable error that says why, and a request that needs no check is answered meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn too_many_checks_are_refused_and_do_not_stop_other_requests() {
    let t = H0 + 20;
    let (mut w, _, shared) =
        start_peers_with(Mode::Honest, &[PeerKind::SilentFor(t); 2], 1, None, |c| {
            c.peer_timeout = std::time::Duration::from_secs(5);
            (c.max_checks, c.max_checks_per_client) = (3, 2);
            c.max_checks_waiting = 4;
            c.check_wait = std::time::Duration::from_millis(200);
        })
        .await;
    wait_tip(&mut w, UP_TIP).await;
    w.get_block(block_id(H0 + 2)).await.unwrap();
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut c = w.clone();
        held.push(tokio::spawn(async move { c.get_block(block_id(t)).await }));
    }
    wait_checks(&shared, 2).await;
    // this connection has all it may have: single requests and ranges
    let e = w.get_block(block_id(t)).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable, "{e}");
    assert!(e.message().contains("2 requests of this connection"), "{e}");
    let (got, e) = range_partial(&mut w, t, t + 1).await;
    let e = e.expect("an error");
    assert!(got.is_empty());
    assert_eq!(e.code(), Code::Unavailable, "{e}");
    assert!(e.message().contains("busy"), "{e}");
    // another connection still gets a place; after that nobody does
    let mut other = another_wallet(&shared).await;
    let mut o = other.clone();
    held.push(tokio::spawn(async move { o.get_block(block_id(t)).await }));
    wait_checks(&shared, 3).await;
    let e = other.get_block(block_id(t)).await.unwrap_err();
    assert!(e.message().contains("3 requests are having"), "{e}");
    // what is checked already needs no place
    let b = w.get_block(block_id(H0 + 2)).await.unwrap().into_inner();
    assert_eq!(b.height, (H0 + 2) as u64);
    assert_eq!(shared.checks.load().refused, 3);
    assert!(held.iter().all(|j| !j.is_finished()));
    for j in held {
        j.abort();
    }
    wait_no_checks(&shared).await;
}

/// More requests than places, with peers that answer: they wait for their turn and all of
/// them are answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn requests_over_the_limit_wait_for_a_place() {
    let (mut w, _, shared) =
        start_peers_with(Mode::Honest, &[PeerKind::Slow(20); 2], 1, None, |c| {
            (c.max_checks, c.max_checks_per_client) = (2, 1);
            c.check_wait = std::time::Duration::from_secs(60);
        })
        .await;
    wait_tip(&mut w, UP_TIP).await;
    let mut js = Vec::new();
    for h in H0 + 1..=H0 + 12 {
        let mut c = w.clone();
        js.push(tokio::spawn(async move { c.get_block(block_id(h)).await }));
    }
    for (j, h) in js.into_iter().zip(H0 + 1..) {
        assert_eq!(j.await.unwrap().unwrap().into_inner().height, h as u64);
    }
    wait_no_checks(&shared).await;
    assert_eq!(shared.checks.load(), Default::default());
}

/// `check_wait` is the wait for a place, not a deadline: a check that takes longer is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_wait_for_a_place_is_no_deadline_for_the_check() {
    let wait = std::time::Duration::from_millis(50);
    let (mut w, _, _) = start_peers_with(Mode::Honest, &[PeerKind::Slow(300); 2], 1, None, |c| {
        c.check_wait = wait;
    })
    .await;
    wait_tip(&mut w, UP_TIP).await;
    let t = std::time::Instant::now();
    let b = w.get_block(block_id(H0 + 3)).await.unwrap().into_inner();
    assert_eq!(b.height, (H0 + 3) as u64);
    assert!(t.elapsed() > wait, "the peer answers after 300 ms");
}

/// A wallet that leaves while a single block is being checked for it ends the check: the
/// request under way is not repeated with other peers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wallet_that_leaves_ends_the_check_of_a_single_request() {
    let t = H0 + 20;
    let (mut w, counts, shared) =
        start_peers_shared(Mode::Honest, &[PeerKind::SilentFor(t); 3], 1, None).await;
    wait_tip(&mut w, UP_TIP).await;
    let total = || counts.iter().map(|c| c.load(SeqCst)).sum::<usize>();
    let before = total();
    let mut c = w.clone();
    let j = tokio::spawn(async move { c.get_block(block_id(t)).await });
    while total() == before {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    j.abort();
    wait_no_checks(&shared).await;
    // `FULL_BLOCK_ATTEMPTS` requests (6) when nobody stops it
    assert_eq!(total() - before, 1);
}

/// Two wallets wait for the same block, one fetch for both. The one whose request fetches it
/// leaves: the other is still answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wallet_that_leaves_does_not_end_a_check_another_waits_for() {
    let (mut w, counts, shared) =
        start_peers_shared(Mode::Honest, &[PeerKind::Slow(300); 2], 1, None).await;
    wait_tip(&mut w, UP_TIP).await;
    let mut other = another_wallet(&shared).await;
    let total = || counts.iter().map(|c| c.load(SeqCst)).sum::<usize>();
    for h in H0 + 3..H0 + 6 {
        let before = total();
        let mut c = w.clone();
        let j = tokio::spawn(async move { c.get_block(block_id(h)).await });
        while total() == before {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        let mut o = other.clone();
        let second = tokio::spawn(async move { o.get_block(block_id(h)).await });
        wait_checks(&shared, 2).await;
        j.abort();
        let b = second.await.unwrap().unwrap().into_inner();
        assert_eq!(b.height, h as u64);
        wait_no_checks(&shared).await;
    }
    // and a range, whose first piece the wallet that left had claimed
    assert_eq!(
        range(&mut other, H0 + 3, H0 + 6, vec![])
            .await
            .unwrap()
            .len(),
        4
    );
}

/// The same for an address stream: the transaction it is at needs the full-block check of an
/// earlier block, which no peer sends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wallet_that_leaves_ends_the_checks_of_an_address_stream() {
    let txs = raw_txs();
    let (lo, hi) = (H0 + 1, UP_TIP);
    // a transaction that spends an output of an address and pays nothing back to it, in the
    // first height of the address's history
    let (addr, paid_at) = txs
        .iter()
        .filter(|(_, (_, h))| (lo..=hi).contains(h))
        .find_map(|(id, (_, h))| {
            let (ins, outs) = io(&txs, id);
            ins.iter().find_map(|(t, i)| {
                let s = io(&txs, txs.get_key_value(t)?.0)
                    .1
                    .get(*i as usize)?
                    .clone();
                let x = zwitness_core::taddr::address_of(&s)?;
                let at = txs[t].1;
                (!outs.contains(&s) && at >= lo && at < *h).then_some((x, at))
            })
        })
        .expect("fixture has a spend of an output paid in the range");
    let (mut w, counts, shared) =
        start_peers_shared(Mode::Honest, &[PeerKind::SilentFor(paid_at); 3], 1, None).await;
    wait_tip(&mut w, UP_TIP).await;
    let total = || counts.iter().map(|c| c.load(SeqCst)).sum::<usize>();
    let before = total();
    let st = w
        .get_taddress_transactions(taddr_filter(&addr, lo, hi))
        .await
        .unwrap();
    wait_checks(&shared, 1).await;
    while total() == before {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    drop(st);
    wait_no_checks(&shared).await;
    assert_eq!(total() - before, 1);
}

/// The syncer gets the next peer that comes back, also when a check asked before it. With
/// only the checks' own order, wallets that keep every peer busy stop the header sync.
#[test]
fn the_syncer_gets_a_peer_before_waiting_checks() {
    let t = std::time::Duration::from_secs(5);
    let addr = fake_peer();
    let pool = zwitness_proxy::peers::PeerPool::new(PeerSource::Fixed(vec![addr]), 1, t);
    assert_eq!(pool.refill(), 1);
    let busy = pool.take(t).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::scope(|s| {
        for _ in 0..4 {
            let (tx, pool) = (tx.clone(), &pool);
            s.spawn(move || {
                let p = pool.take(t).expect("a peer");
                tx.send("check").unwrap();
                pool.put(p);
            });
        }
        thread::sleep(std::time::Duration::from_millis(50));
        s.spawn(|| {
            let p = pool.take_first(&[], t).expect("a peer");
            tx.send("syncer").unwrap();
            pool.put(p);
        });
        while !pool.syncer_waits() {
            thread::yield_now();
        }
        pool.put(busy);
    });
    drop(tx);
    let order: Vec<&str> = rx.into_iter().collect();
    assert_eq!(order, ["syncer", "check", "check", "check", "check"]);
}

/// The syncer waits for the peer it has not asked yet. The other one is of no use to it, and a
/// check gets that one meanwhile.
#[test]
fn a_peer_the_syncer_does_not_want_is_not_kept_for_it() {
    let t = std::time::Duration::from_secs(5);
    let source = PeerSource::Fixed(vec![fake_peer(), fake_peer()]);
    let pool = zwitness_proxy::peers::PeerPool::new(source, 2, t);
    assert_eq!(pool.refill(), 2);
    let [busy, asked] = [(); 2].map(|()| pool.take(t).unwrap());
    let (busy_addr, asked_addr) = (busy.addr, asked.addr);
    thread::scope(|s| {
        let syncer = s.spawn(|| pool.take_first(&[asked_addr], t).map(|p| p.addr));
        while !pool.syncer_waits() {
            thread::yield_now();
        }
        pool.put(asked);
        let got = pool.take(std::time::Duration::ZERO);
        assert_eq!(got.map(|p| p.addr), Some(asked_addr));
        // and the one it waits for goes to the syncer
        pool.put(busy);
        assert!(pool.take(std::time::Duration::ZERO).is_none());
        assert_eq!(syncer.join().unwrap(), Some(busy_addr));
    });
}

// ---------------------------------------------------------------- catching up after a start

/// The last of the stored blocks in [`cut_blocks`].
const CUT: u32 = H0 + 20;

/// A data dir as a proxy leaves it that stopped at block `CUT`, with later headers.
async fn stopped_at_cut(name: &str) -> std::path::PathBuf {
    let d = data_dir(name);
    let (mut w, _) = start_peers_dir(Mode::Honest, &[PeerKind::Honest], 64, Some(d.clone())).await;
    wait_tip(&mut w, UP_TIP).await;
    let good = wait_block_file(&d.join(format!("blocks-{H0}.bin")), STORED).await;
    let d2 = copied(&d, &format!("{name}-cut"));
    // the tree state, then the blocks H0..=CUT
    let (at, n) = block_records(&good)[(CUT - H0 + 1) as usize];
    std::fs::write(d2.join(format!("blocks-{H0}.bin")), &good[..at + n]).unwrap();
    d2
}

/// Waits (at most a minute) until `f` holds for the proxy's state.
async fn wait_state(shared: &Shared, what: &str, f: impl Fn(&Verified) -> bool) {
    let end = Instant::now() + std::time::Duration::from_secs(60);
    loop {
        {
            let v = shared.v.read().unwrap();
            if f(&v) {
                return;
            }
            assert!(
                Instant::now() < end,
                "never {what}: checked {:?}, {:?}",
                v.checked_tip,
                v.last_error
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

async fn soon<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(20), f)
        .await
        .expect("an answer within 20 s")
}

/// Every call whose answer depends on what the newest block is: name, and the code of the error.
async fn calls_about_the_tip(
    w: &mut CompactTxStreamerClient<Channel>,
) -> Vec<(&'static str, Option<Code>)> {
    async fn drain<T>(
        r: Result<tonic::Response<tonic::Streaming<T>>, Status>,
    ) -> Result<(), Status> {
        let mut s = r?.into_inner();
        while s.message().await?.is_some() {}
        Ok(())
    }
    let utxos = GetAddressUtxosArg {
        addresses: vec![utxo_address()],
        ..Default::default()
    };
    let mut open_end = taddr_filter(&utxo_address(), H0 + 1, FULL_TO);
    open_end.range.as_mut().unwrap().end = None;
    let mut out = Vec::new();
    let mut add = |name, r: Result<(), Status>| out.push((name, r.err().map(|e| e.code())));
    add(
        "GetLatestBlock",
        soon(w.get_latest_block(ChainSpec {})).await.map(drop),
    );
    add(
        "GetLightdInfo",
        soon(w.get_lightd_info(Empty {})).await.map(drop),
    );
    add(
        "GetLatestTreeState",
        soon(w.get_latest_tree_state(Empty {})).await.map(drop),
    );
    add(
        "GetSubtreeRoots",
        soon(async {
            drain(
                w.get_subtree_roots(GetSubtreeRootsArg {
                    start_index: 0,
                    shielded_protocol: 2,
                    max_entries: 0,
                })
                .await,
            )
            .await
        })
        .await,
    );
    add(
        "GetAddressUtxos",
        soon(w.get_address_utxos(utxos.clone())).await.map(drop),
    );
    add(
        "GetAddressUtxosStream",
        soon(async { drain(w.get_address_utxos_stream(utxos).await).await }).await,
    );
    add(
        "GetTaddressTransactions, no end",
        soon(async { drain(w.get_taddress_transactions(open_end).await).await }).await,
    );
    out
}

/// A proxy with an upstream that sends blocks up to `upto` only, until the test changes that.
async fn start_limited(
    data_dir: Option<std::path::PathBuf>,
    upto: u32,
) -> (CompactTxStreamerClient<Channel>, Arc<Shared>, Arc<Valve>) {
    let valve = Arc::new(Valve {
        upto: upto.into(),
        ..Default::default()
    });
    let (w, _, shared) = start_peers_valve(
        Mode::Limited,
        &[PeerKind::Honest; 2],
        64,
        data_dir,
        Box::new(SystemClock::default()),
        valve.clone(),
        |_| {},
    )
    .await;
    (w, shared, valve)
}

/// A proxy that starts with stored blocks up to `CUT` and cannot get the later ones yet, though
/// it knows their headers and upstream names a higher tip. `CUT` must not be given out as the
/// newest block: a wallet would take its sync for finished there. The rest of the way is held
/// by the test, not by time. Afterwards the newest block is given out, with its own hash.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_height_on_the_way_is_not_given_out_as_the_newest_block() {
    let d = stopped_at_cut("on-the-way").await;
    let (mut w, shared, valve) = start_limited(Some(d), CUT).await;
    // wallets that ask all the time, from the start on, each on its own connection
    let done = Arc::new(AtomicBool::new(false));
    let mut wallets = Vec::new();
    for _ in 0..4 {
        let (mut w, done) = (another_wallet(&shared).await, done.clone());
        wallets.push(tokio::spawn(async move {
            let (mut tips, mut refused) = (Vec::new(), 0);
            while !done.load(SeqCst) {
                match soon(w.get_latest_block(ChainSpec {})).await {
                    Ok(b) => tips.push(b.into_inner()),
                    Err(e) => {
                        assert_eq!(e.code(), Code::Unavailable, "{e}");
                        refused += 1;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
            (tips, refused)
        }));
    }
    // the stored blocks are checked, and at least one whole round after that got no further
    wait_state(&shared, "checked the stored blocks", |v| {
        v.checked_tip == Some(CUT)
    })
    .await;
    let n = valve.cut.load(SeqCst);
    wait_state(&shared, "tried again", |_| valve.cut.load(SeqCst) >= n + 2).await;

    let e = soon(w.get_latest_block(ChainSpec {}))
        .await
        .map(|b| b.into_inner().height)
        .expect_err("a height on the way was given out as the newest block");
    assert_eq!(e.code(), Code::Unavailable, "{e}");
    for (name, code) in calls_about_the_tip(&mut w).await {
        assert_eq!(code, Some(Code::Unavailable), "{name}");
    }
    let r = health::report(&shared);
    assert!(r.reasons.contains(&Reason::CatchingUp), "{r:?}");
    // the blocks checked so far can be asked for
    let got = soon(range(&mut w, H0 + 1, CUT, vec![])).await.unwrap();
    assert_eq!(got.len(), (CUT - H0) as usize);

    valve.upto.store(u32::MAX, SeqCst);
    wait_tip(&mut w, UP_TIP).await;
    for (name, code) in calls_about_the_tip(&mut w).await {
        assert_eq!(code, None, "{name}");
    }
    done.store(true, SeqCst);
    let hash = headers()[(UP_TIP - H0) as usize].hash().to_vec();
    for t in wallets {
        let (tips, refused) = soon(t).await.unwrap();
        assert!(refused > 0, "asked during the start");
        for t in tips {
            assert_eq!((t.height, &t.hash), (UP_TIP as u64, &hash));
        }
    }
}

/// A proxy that caught up once goes on naming its newest checked block when it falls behind
/// (here: blocks are dropped and upstream does not send them again).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_that_falls_behind_later_still_names_its_newest_block() {
    let (mut w, shared, valve) = start_limited(None, u32::MAX).await;
    wait_tip(&mut w, UP_TIP).await;
    valve.upto.store(CUT, SeqCst);
    {
        let mut v = shared.v.write().unwrap();
        for b in &mut v.blocks[(CUT + 1 - H0) as usize..] {
            change(b, |b| b.hash[0] ^= 1);
        }
    }
    wait_tip(&mut w, CUT).await;
    let n = valve.cut.load(SeqCst);
    wait_state(&shared, "tried again", |_| valve.cut.load(SeqCst) >= n + 2).await;
    assert_eq!(tip(&mut w, 1).await.unwrap().height, CUT as u64);
    for (name, code) in calls_about_the_tip(&mut w).await {
        assert_eq!(code, None, "{name}");
    }
    valve.upto.store(u32::MAX, SeqCst);
    wait_tip(&mut w, UP_TIP).await;
}

/// A proxy that lost every block and starts over is on the way again, though it had caught up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sync_that_starts_over_is_on_the_way_again() {
    let (mut w, shared, valve) = start_limited(None, u32::MAX).await;
    wait_tip(&mut w, UP_TIP).await;
    valve.upto.store(CUT, SeqCst);
    {
        // neither restoring nor rebuilding the history works
        // (see `failed_history_rebuild_starts_over_without_blaming_upstream`)
        let mut v = shared.v.write().unwrap();
        for b in &mut v.blocks {
            b.roots.sapling[0] ^= 1;
        }
        v.start_tree.as_mut().unwrap().sapling_tree = "zz".into();
        let n = v.blocks.len();
        change(&mut v.blocks[n - 1], |b| b.hash[0] ^= 1);
    }
    wait_state(&shared, "started over", |v| {
        v.history_restores.1 == 1 && v.checked_tip == Some(CUT)
    })
    .await;
    let n = valve.cut.load(SeqCst);
    wait_state(&shared, "tried again", |_| valve.cut.load(SeqCst) >= n + 2).await;
    let e = w.get_latest_block(ChainSpec {}).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable, "{e}");
    valve.upto.store(u32::MAX, SeqCst);
    wait_tip(&mut w, UP_TIP).await;
}

/// Headers read from disk, or from an earlier round, are as old as that. A round in which no
/// peer answered a request for headers (here: the only peer is busy) does not make the proxy
/// caught up, though upstream names no newer block than the checked one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_headers_from_a_peer_a_round_does_not_count() {
    let valve = Arc::new(Valve {
        upto: CUT.into(),
        ..Default::default()
    });
    let up = FakeUp {
        mode: Mode::Limited,
        blocks: compact(),
        txs: HashMap::new(),
        tip_hash: [0; 32],
        altered: AtomicBool::new(false),
        hold: None,
        valve: valve.clone(),
    };
    let up = format!("http://{}", serve(CompactTxStreamerServer::new(up)).await);
    let mut cfg = Config::mainnet(&up, Start::Nu8);
    cfg.peers = PeerSource::Fixed(vec![fake_peer()]);
    cfg.target_peers = 1;
    cfg.peer_timeout = std::time::Duration::from_secs(1);
    let client = connect_upstream_with(&up, std::time::Duration::from_secs(1))
        .await
        .unwrap();
    let shared = Shared::new(cfg);
    let mut syncer = Syncer::new(shared.clone(), tokio::runtime::Handle::current(), client);
    let rounds = tokio::task::spawn_blocking(move || {
        let state = || {
            let v = shared.v.read().unwrap();
            (v.checked_tip, v.caught_up)
        };
        // upstream names UP_TIP and sends less
        assert!(syncer.round().is_err());
        assert_eq!(state(), (Some(CUT), false));
        // now it names the block the proxy has, but the peer is in use
        valve.tip.store(CUT, SeqCst);
        let peer = shared
            .peers
            .take(std::time::Duration::from_secs(5))
            .unwrap();
        syncer.round().map_err(|e| e.msg).unwrap();
        assert_eq!(state(), (Some(CUT), false));
        // the peer answers, and upstream has nothing newer: that is what the proxy goes by
        shared.peers.put(peer);
        syncer.round().map_err(|e| e.msg).unwrap();
        assert_eq!(state(), (Some(CUT), true));
    });
    tokio::time::timeout(std::time::Duration::from_secs(60), rounds)
        .await
        .expect("the rounds end")
        .unwrap();
}

/// The state at the end of an epoch during a start: later blocks are stored, but only those up
/// to `CUT` are checked. Every call, one by one. Refused calls ask upstream for nothing about
/// the tip and leave no work behind, also when the wallet has gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_while_only_a_part_is_checked() {
    let (svc, shared, hold) = service_without_syncer(Mode::Honest, false).await;
    {
        let mut v = shared.v.write().unwrap();
        v.checked_tip = Some(CUT);
        v.caught_up = false;
    }
    let mut w = serve_service(svc.clone()).await;
    let while_served = Arc::strong_count(&shared);
    for (name, code) in calls_about_the_tip(&mut w).await {
        assert_eq!(code, Some(Code::Unavailable), "{name}");
    }
    assert_eq!(hold.arrived.available_permits(), 0, "upstream was asked");

    // by height: what is checked is served, what is above may exist
    let b = soon(w.get_block(block_id(CUT))).await.unwrap();
    assert_eq!(b.into_inner().height, CUT as u64);
    let above = soon(w.get_block(block_id(CUT + 1))).await.unwrap_err();
    assert_eq!(above.code(), Code::Unavailable, "{above}");
    let above = soon(range(&mut w, CUT, CUT + 1, vec![])).await.unwrap_err();
    assert_eq!(above.code(), Code::Unavailable, "{above}");
    let above = soon(w.get_tree_state(block_id(CUT + 1))).await.unwrap_err();
    assert_eq!(above.code(), Code::Unavailable, "{above}");

    // a transaction that is mined above must not look like one that is not mined
    let txs = raw_txs();
    let of = |hs: std::ops::RangeInclusive<u32>| {
        let (id, (_, h)) = txs.iter().find(|(_, (_, h))| hs.contains(h)).unwrap();
        (id.to_vec(), *h as u64)
    };
    let get = |id: &[u8]| TxFilter {
        block: None,
        index: 0,
        hash: id.to_vec(),
    };
    let (low, low_h) = of(H0 + 1..=CUT);
    let (high, _) = of(CUT + 1..=UP_TIP);
    let r = soon(w.get_transaction(get(&low))).await.unwrap();
    assert_eq!(r.into_inner().height, low_h);
    let e = soon(w.get_transaction(get(&high))).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable, "{e}");
    // the same when its block is not even stored
    shared.v.write().unwrap().truncate(CUT);
    let e = soon(w.get_transaction(get(&high))).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable, "{e}");
    // nor when upstream says that it is not mined, or that there is no such transaction
    let (svc0, shared0, _hold) = service_without_syncer(Mode::TxUnmined, false).await;
    let mut w0 = serve_service(svc0).await;
    shared0.v.write().unwrap().truncate(CUT);
    shared0.v.write().unwrap().caught_up = false;
    let e = soon(w0.get_transaction(get(&high))).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable, "{e}");
    let r = soon(w0.get_transaction(get(&low))).await.unwrap();
    assert_eq!(r.into_inner().height, low_h, "known better here");
    let e = soon(w.get_transaction(get(&[7; 32]))).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable, "{e}");
    // a block hash that is not known may be that of a newer block
    let by_hash = BlockId {
        height: 0,
        hash: vec![7; 32],
    };
    let e = soon(w.get_tree_state(by_hash.clone())).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable, "{e}");

    // a wallet leaves in the middle of a range of checked blocks
    let r = BlockRange {
        start: Some(block_id(H0)),
        end: Some(block_id(CUT)),
        pool_types: vec![],
    };
    let mut s = w.get_block_range(r).await.unwrap().into_inner();
    s.message().await.unwrap().unwrap();
    drop(s);
    wait_released(&shared, while_served).await;

    // caught up, at the same height: the answers from before
    shared.v.write().unwrap().caught_up = true;
    let b = soon(w.get_latest_block(ChainSpec {})).await.unwrap();
    assert_eq!(b.into_inner().height, CUT as u64);
    let above = soon(w.get_block(block_id(CUT + 1))).await.unwrap_err();
    assert_eq!(above.code(), Code::OutOfRange, "{above}");
    let r = soon(w.get_transaction(get(&high))).await.unwrap();
    assert_eq!(r.into_inner().height, 0);
    shared0.v.write().unwrap().caught_up = true;
    let r = soon(w0.get_transaction(get(&high))).await.unwrap();
    assert_eq!(r.into_inner().height, 0);
    let e = soon(w.get_transaction(get(&[7; 32]))).await.unwrap_err();
    assert_eq!(e.code(), Code::NotFound, "{e}");
    let e = soon(w.get_tree_state(by_hash)).await.unwrap_err();
    assert_eq!(e.code(), Code::NotFound, "{e}");
}

/// A peer sends a full message of headers and breaks off when it is asked for the next one; the
/// peer that is left knows of nothing newer. The proxy knows that there was more, so the height
/// it got to is one on the way, however many rounds pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn headers_that_broke_off_in_the_middle_do_not_count_as_all_of_them() {
    let held: &'static HeldBack = Box::leak(Box::default());
    held.height.store(1, SeqCst);
    let kinds = [PeerKind::BreaksOff(held), PeerKind::NoHeaders];
    let (mut w, _, shared) = start_peers_with(Mode::Honest, &kinds, 64, None, |_| {}).await;
    wait_state(&shared, "checked all blocks upstream has", |v| {
        v.checked_tip == Some(UP_TIP)
    })
    .await;
    let n = held.asked.load(SeqCst);
    wait_state(&shared, "tried again", |_| held.asked.load(SeqCst) >= n + 3).await;
    let e = soon(w.get_latest_block(ChainSpec {})).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable, "{e}");
    held.height.store(0, SeqCst);
    wait_tip(&mut w, UP_TIP).await;
}

/// The peer that broke off does not have to come back: headers after that height from any other
/// peer, up to the end of what it has, do as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_peer_can_go_on_where_one_broke_off() {
    let held: [&'static HeldBack; 2] = std::array::from_fn(|_| &*Box::leak(Box::default()));
    for h in held {
        h.height.store(1, SeqCst);
    }
    let kinds = [
        PeerKind::BreaksOff(held[0]),
        PeerKind::BreaksOff(held[1]),
        PeerKind::NoHeaders,
    ];
    let (mut w, _, shared) = start_peers_with(Mode::Honest, &kinds, 64, None, |_| {}).await;
    wait_state(&shared, "asked both for more", |v| {
        v.checked_tip == Some(UP_TIP) && held.iter().all(|h| h.asked.load(SeqCst) >= 2)
    })
    .await;
    assert!(!shared.v.read().unwrap().caught_up);
    let other = held
        .iter()
        .find(|h| !h.began.load(SeqCst))
        .expect("one of them sent the first headers");
    other.height.store(0, SeqCst);
    wait_tip(&mut w, UP_TIP).await;
}

// ---------------------------------------------------------------- the end of an epoch

/// A proxy whose blocks begin 11 blocks before NU8, inside the NU7 epoch (see
/// `history::inside_epoch`), with real blocks on both sides of the activation.
async fn start_before_nu8(
    mode: Mode,
    held: &'static HeldBack,
    data_dir: Option<std::path::PathBuf>,
) -> (CompactTxStreamerClient<Channel>, Arc<Shared>) {
    start_before_nu8_valve(mode, held, data_dir, Arc::default()).await
}

/// [`start_before_nu8`] with the test's hand on the upstream.
async fn start_before_nu8_valve(
    mode: Mode,
    held: &'static HeldBack,
    data_dir: Option<std::path::PathBuf>,
    valve: Arc<Valve>,
) -> (CompactTxStreamerClient<Channel>, Arc<Shared>) {
    let piece = Config::mainnet("", Start::Nu8).disk_piece;
    start_before_nu8_pieces(mode, held, data_dir, valve, 2, piece).await
}

/// [`start_before_nu8_valve`] with this many peers, and blocks from the data dir stored in pieces
/// of `disk_piece`.
async fn start_before_nu8_pieces(
    mode: Mode,
    held: &'static HeldBack,
    data_dir: Option<std::path::PathBuf>,
    valve: Arc<Valve>,
    peers: usize,
    disk_piece: usize,
) -> (CompactTxStreamerClient<Channel>, Arc<Shared>) {
    let nodes = std::fs::read(format!("{FIX}/history_{}.bin", NU7_END - 1)).unwrap();
    zwitness_core::history::inside_epoch::allow(NU7_END, &nodes);
    let hs = headers_from(NU7_END);
    let last = zwitness_core::daa::CONTEXT_LEN - 1;
    let kinds = vec![PeerKind::FromNu7(held); peers];
    let clock = Box::new(SystemClock::default());
    let (w, _, shared) = start_peers_valve(mode, &kinds, 64, data_dir, clock, valve, |c| {
        c.checkpoint = Checkpoint {
            height: NU7_END + last as u32,
            hash: hs[last].hash(),
            context_parent: hs[0].prev_hash(),
        };
        c.disk_piece = disk_piece;
    })
    .await;
    (w, shared)
}

/// Waits for the end of the next round that fails, and takes its error. The round must not go on
/// waiting for a peer when none is connected and no search is under way: 10 s is far more than
/// the rest of such a round takes here, and far less than what a check waits for a busy peer.
async fn round_without_peers(shared: &Shared, held: &HeldBack) -> String {
    let (begin, asked) = (Instant::now(), held.asked.load(SeqCst));
    loop {
        if let Some(e) = shared.v.write().unwrap().last_error.take() {
            return e;
        }
        assert!(
            begin.elapsed() < std::time::Duration::from_secs(10),
            "the round does not end: it waits for a peer: {}, connected: {}, asked since: {}",
            shared.peers.syncer_waits(),
            shared.peers.connected(),
            held.asked.load(SeqCst) - asked,
        );
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
}

/// Blocks up to the end of the epoch are stored, not checked, and not given out.
async fn assert_waits_for_the_epoch_end(
    w: &mut CompactTxStreamerClient<Channel>,
    shared: &Shared,
    error: &str,
) {
    let want = format!("commitment check of block {H0} not settled (no copy passed; 0 of 0 ");
    assert!(error.starts_with(&want), "{error}");
    let kind = health::report(shared).last_error.map(|(kind, _)| kind);
    assert_eq!(kind, Some(ErrorKind::NoPeer));
    {
        let v = shared.v.read().unwrap();
        assert_eq!((v.store_tip(), v.checked_tip), (Some(H0 - 1), None));
        assert!(!v.caught_up);
    }
    for h in [NU7_END, H0 - 1] {
        let e = soon(w.get_block(block_id(h))).await.unwrap_err();
        assert_eq!(e.code(), Code::Unavailable, "{h}: {e}");
    }
    let e = soon(w.get_latest_block(ChainSpec {})).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable, "{e}");
}

/// No peer has the block that checks the end of the epoch: both are asked and dropped. The round
/// ends then, and does not wait for a peer that nobody looks for. The next rounds connect again,
/// and once a peer has the block, all goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_round_ends_when_its_last_peer_is_gone() {
    let held: &'static HeldBack = Box::leak(Box::default());
    held.height.store(H0, SeqCst);
    let (mut w, shared) = start_before_nu8(Mode::Honest, held, None).await;
    wait_state(&shared, "asked both peers", |_| {
        held.asked.load(SeqCst) >= 2
    })
    .await;
    let e = round_without_peers(&shared, held).await;
    assert_waits_for_the_epoch_end(&mut w, &shared, &e).await;
    held.height.store(0, SeqCst);
    wait_tip(&mut w, UP_TIP).await;
}

/// A restart with blocks on disk while every peer hangs up: each round ends without waiting for
/// one, nothing unchecked is given out, and the round after the peers are back goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_without_peers_does_not_wait_in_each_round() {
    let d = data_dir("no-peers");
    let held = Box::leak(Box::default());
    let (mut w, _) = start_before_nu8(Mode::Honest, held, Some(d.clone())).await;
    wait_tip(&mut w, UP_TIP).await;
    let stored = (UP_TIP - NU7_END + 1) as usize;
    wait_block_file(&d.join(format!("blocks-{NU7_END}.bin")), stored).await;

    let held: &'static HeldBack = Box::leak(Box::default());
    held.away.store(true, SeqCst);
    let d = copied(&d, "no-peers-restart");
    let (mut w, shared) = start_before_nu8(Mode::Honest, held, Some(d)).await;
    wait_state(
        &shared,
        "stored the blocks up to the end of the epoch",
        |v| v.store_tip() == Some(H0 - 1),
    )
    .await;
    for _ in 0..3 {
        let e = round_without_peers(&shared, held).await;
        assert_waits_for_the_epoch_end(&mut w, &shared, &e).await;
    }
    assert_eq!(held.asked.load(SeqCst), 0);
    held.away.store(false, SeqCst);
    wait_tip(&mut w, UP_TIP).await;
}

/// Upstream breaks off: the blocks that were stored before that are checked in the same round.
/// There is no second round in this test.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocks_stored_before_upstream_breaks_off_are_checked_in_that_round() {
    let valve = Arc::new(Valve {
        upto: CUT.into(),
        ..Default::default()
    });
    let clock = Box::new(SystemClock::default());
    let peers = [PeerKind::Honest; 2];
    let (mut w, _, shared) =
        start_peers_valve(Mode::Limited, &peers, 64, None, clock, valve.clone(), |c| {
            c.poll = std::time::Duration::from_secs(600)
        })
        .await;
    wait_state(&shared, "ended the round", |v| v.last_error.is_some()).await;
    assert_eq!(valve.cut.load(SeqCst), 1);
    {
        let v = shared.v.read().unwrap();
        let e = v.last_error.as_ref().unwrap();
        assert!(e.contains("upstream GetBlockRange"), "{e}");
        assert_eq!((v.store_tip(), v.checked_tip), (Some(CUT), Some(CUT)));
    }
    let got = soon(range(&mut w, H0, CUT, vec![])).await.unwrap();
    assert_eq!(got.len() as u32, CUT - H0 + 1);
}

/// Two proxies hold the same blocks in the same order, and the same of everything made from them.
fn assert_same_blocks(a: &Shared, b: &Shared) {
    let (a, b) = (a.v.read().unwrap(), b.v.read().unwrap());
    assert_eq!((a.start, a.blocks.len()), (b.start, b.blocks.len()));
    for (i, (x, y)) in a.blocks.iter().zip(&b.blocks).enumerate() {
        let h = a.start + i as u32;
        assert_eq!(x.block.open().height, h as u64);
        assert!(x.block == y.block, "block {h}");
        assert_eq!(x.txids, y.txids, "{h}");
        assert_eq!((x.roots, x.sizes), (y.roots, y.sizes), "{h}");
        assert_eq!(x.subtrees, y.subtrees, "{h}");
    }
    assert!(a.txid_index == b.txid_index);
    // with every height only once
    assert!(a.spent == b.spent);
    assert!(a.start_tree == b.start_tree);
    assert_eq!((a.checked_tip, a.caught_up), (b.checked_tip, b.caught_up));
    let stopped = |v: &Verified| (v.commitment_rejections, v.start_rejections);
    assert_eq!((stopped(&a), stopped(&b)), ((0, 0), (0, 0)));
}

/// What a wallet gets for the blocks from H0 to FULL_TO, call by call, in a form to compare.
async fn answers(w: &mut CompactTxStreamerClient<Channel>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let blocks = range(w, H0, FULL_TO, vec![]).await.unwrap();
    assert_eq!(blocks.len() as u32, FULL_TO - H0 + 1);
    let part = BlockRange {
        start: Some(block_id(H0)),
        end: Some(block_id(FULL_TO)),
        ..Default::default()
    };
    #[allow(deprecated)] // wallets may still use it
    let r = w.get_block_range_nullifiers(part).await.unwrap();
    let r: Vec<_> = r.into_inner().collect::<Result<_, _>>().await.unwrap();
    assert_eq!(r.len(), blocks.len());
    out.push(("nullifiers".into(), format!("{r:?}")));
    for b in &blocks {
        let h = b.height;
        let t = w.get_tree_state(block_id(h as u32)).await.unwrap();
        out.push((format!("trees {h}"), format!("{:?}", t.into_inner())));
        // (some have none that a wallet is sent)
        for tx in b.vtx.first().into_iter().chain(b.vtx.last()) {
            let id = TxFilter {
                hash: tx.txid.clone(),
                ..Default::default()
            };
            let t = w.get_transaction(id).await.unwrap().into_inner();
            assert_eq!(t.height, h);
            out.push((format!("transaction in {h}"), format!("{t:?}")));
        }
    }
    let asked = out.iter().filter(|(k, _)| k.starts_with("transaction"));
    assert!(asked.count() >= 20);
    out.push(("blocks".into(), format!("{blocks:?}")));
    for pool in 0..3 {
        let arg = GetSubtreeRootsArg {
            shielded_protocol: pool,
            ..Default::default()
        };
        let r = w.get_subtree_roots(arg).await.unwrap();
        let r: Vec<_> = r.into_inner().collect::<Result<_, _>>().await.unwrap();
        out.push((format!("subtrees {pool}"), format!("{r:?}")));
    }
    let tip = w.get_latest_block(ChainSpec {}).await.unwrap();
    out.push(("newest block".into(), format!("{:?}", tip.into_inner())));
    out
}

fn assert_same_answers(a: &[(String, String)], b: &[(String, String)]) {
    assert_eq!(a.len(), b.len());
    for (a, b) in a.iter().zip(b) {
        assert!(a == b, "{} is not the same as {}", a.0, b.0);
    }
}

/// The blocks from disk stop in the middle of a piece, with the next one already open: no peer
/// has the block that checks the end of the epoch. Once one has it, the same proxy goes on from
/// there and ends with what a proxy holds that was not stopped, without a block from upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocks_from_disk_go_on_where_they_stopped() {
    let d = data_dir("disk-stop");
    let (mut w, _) =
        start_before_nu8(Mode::Honest, Box::leak(Box::default()), Some(d.clone())).await;
    wait_tip(&mut w, UP_TIP).await;
    let full: Vec<u32> = (H0..=FULL_TO).collect();
    range(&mut w, H0, FULL_TO, vec![]).await.unwrap();
    let file = format!("blocks-{NU7_END}.bin");
    let stored = (UP_TIP - NU7_END + 1) as usize;
    let good = wait_block_file(&d.join(&file), stored).await;
    wait_witness_file(&d.join(format!("witness-{NU7_END}.bin")), full.len()).await;

    // an upstream that names its tip and has no block; it counts the ranges it is asked for
    let no_blocks = || {
        Arc::new(Valve {
            upto: 0.into(),
            ..Default::default()
        })
    };
    let (d1, d2) = (copied(&d, "disk-whole"), copied(&d, "disk-stopped"));
    let held = Box::leak(Box::default());
    let (mut w1, whole) = start_before_nu8_valve(Mode::Limited, held, Some(d1), no_blocks()).await;
    wait_tip(&mut w1, UP_TIP).await;
    assert_eq!(full_checked(&whole), full);

    // the first piece reaches 5 blocks into the next epoch
    let piece = (H0 - NU7_END) as usize + 5;
    let held: &'static HeldBack = Box::leak(Box::default());
    held.height.store(H0, SeqCst);
    let valve = no_blocks();
    // the round asks all four peers, which are dropped, and then waits 30 s for another one
    let d2c = Some(d2.clone());
    let (mut w2, shared) =
        start_before_nu8_pieces(Mode::Limited, held, d2c, valve.clone(), 4, piece).await;
    wait_state(&shared, "stopped at the end of the epoch", |v| {
        v.store_tip() == Some(H0 - 1) && v.last_error.is_some()
    })
    .await;
    let n = held.asked.load(SeqCst);
    wait_state(&shared, "tried again", |_| held.asked.load(SeqCst) >= n + 3).await;
    {
        let v = shared.v.read().unwrap();
        assert_eq!((v.store_tip(), v.checked_tip), (Some(H0 - 1), None));
        assert!(!v.caught_up);
        let e = v.last_error.clone().unwrap();
        assert!(
            e.starts_with(&format!("commitment check of block {H0} not settled")),
            "{e}"
        );
        assert!(v.txid_index.values().all(|h| *h < H0));
    }
    let e = health::report(&shared).last_error.map(|(kind, _)| kind);
    assert_eq!(e, Some(ErrorKind::NoPeer));
    for h in [NU7_END, H0 - 1, H0] {
        let e = soon(w2.get_block(block_id(h))).await.unwrap_err();
        assert_eq!(e.code(), Code::Unavailable, "{h}: {e}");
    }
    let e = soon(w2.get_latest_block(ChainSpec {})).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable, "{e}");
    // the blocks that wait are still in the file
    assert!(std::fs::read(d2.join(&file)).unwrap() == good);

    held.height.store(0, SeqCst);
    wait_state(&shared, "went on to the end", |v| {
        v.checked_tip == Some(UP_TIP)
    })
    .await;
    wait_tip(&mut w2, UP_TIP).await;
    assert_same_blocks(&shared, &whole);
    assert_eq!(full_checked(&shared), full);
    assert_eq!(shared.v.read().unwrap().history_restores, (0, 0));
    assert_eq!(valve.cut.load(SeqCst), 0, "asked upstream for blocks");
    assert!(std::fs::read(d2.join(&file)).unwrap() == good);
    let (want, got) = tokio::join!(answers(&mut w1), answers(&mut w2));
    assert_same_answers(&got, &want);

    // The trees and the history are right too: they are restored below blocks that were replaced,
    // and the check of the newest block holds for what is stored on them.
    valve.upto.store(u32::MAX, SeqCst);
    for b in shared.v.write().unwrap().blocks.iter_mut().rev().take(100) {
        change(b, |b| b.hash[0] ^= 1);
    }
    wait_state(&shared, "stored them again", |v| {
        v.history_restores.0 == 1 && v.checked_tip == Some(UP_TIP)
    })
    .await;
    assert_same_blocks(&shared, &whole);
    assert_eq!(shared.v.read().unwrap().history_restores, (1, 0));
    wait_file_equal(&d2.join(&file), &good).await;
    wait_tip(&mut w2, UP_TIP).await;
    assert_same_answers(&answers(&mut w2).await, &want);
}

/// A proxy that ended before its last witnesses were written does not count those blocks as
/// compared with their full blocks: they are fetched again when they are asked for, are not
/// served while no peer has them, and their witnesses are written then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn witnesses_that_were_not_written_are_made_again() {
    let d = data_dir("witness-lost");
    let (mut w, _) =
        start_before_nu8(Mode::Honest, Box::leak(Box::default()), Some(d.clone())).await;
    wait_tip(&mut w, UP_TIP).await;
    let want = range(&mut w, H0, FULL_TO, vec![]).await.unwrap();
    let stored = (UP_TIP - NU7_END + 1) as usize;
    wait_block_file(&d.join(format!("blocks-{NU7_END}.bin")), stored).await;
    let file = format!("witness-{NU7_END}.bin");
    let good = wait_witness_file(&d.join(&file), want.len()).await;
    let all: Vec<u32> = (H0..=FULL_TO).collect();

    // the last five were not written
    let kept = want.len() - 5;
    let d2 = copied(&d, "witness-lost-2");
    std::fs::write(d2.join(&file), &good[..block_records(&good)[kept].0 - 4]).unwrap();
    let mut left = witness_heights(&good)[..kept].to_vec();
    left.sort_unstable();
    // (block H0 is needed for the end of the epoch before it)
    let t = *all.iter().find(|h| **h != H0 && !left.contains(h)).unwrap();
    let held: &'static HeldBack = Box::leak(Box::default());
    held.height.store(t, SeqCst);
    let (mut w, shared) = start_before_nu8(Mode::Down, held, Some(d2.clone())).await;
    wait_tip(&mut w, UP_TIP).await;
    assert_eq!(full_checked(&shared), left);
    let e = w.get_block(block_id(t)).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable, "{e}");
    assert!(held.asked.load(SeqCst) > 0);
    assert_eq!(full_checked(&shared), left);

    held.height.store(0, SeqCst);
    assert_eq!(range(&mut w, H0, FULL_TO, vec![]).await.unwrap(), want);
    assert_eq!(full_checked(&shared), all);
    let b = wait_witness_file(&d2.join(&file), all.len()).await;
    let mut now = witness_heights(&b);
    now.sort_unstable();
    assert_eq!(now, all);

    // so the next start has all of them
    let d3 = copied(&d2, "witness-lost-3");
    let held = Box::leak(Box::default());
    let (mut w, shared) = start_before_nu8(Mode::Down, held, Some(d3)).await;
    wait_tip(&mut w, UP_TIP).await;
    assert_eq!(full_checked(&shared), all);
}

/// The last block of an epoch is checked on its own, by the block that activates the next one.
/// At a start this happens in the middle of the stored blocks. The peers do not have the block
/// that is needed to check the rest until the test lets them, so the proxy stays there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_of_an_epoch_is_not_given_out_as_the_newest_block() {
    let held: &'static HeldBack = Box::leak(Box::default());
    let d = data_dir("epoch-end");
    let (mut w, _) = start_before_nu8(Mode::Honest, held, Some(d.clone())).await;
    wait_tip(&mut w, UP_TIP).await;
    let stored = (UP_TIP - NU7_END + 1) as usize;
    wait_block_file(&d.join(format!("blocks-{NU7_END}.bin")), stored).await;

    let held: &'static HeldBack = Box::leak(Box::default());
    held.height.store(UP_TIP + 1, SeqCst);
    let d = copied(&d, "epoch-end-again");
    let (mut w, shared) = start_before_nu8(Mode::Honest, held, Some(d)).await;
    let done = Arc::new(AtomicBool::new(false));
    let asking = {
        let (mut w, done) = (another_wallet(&shared).await, done.clone());
        tokio::spawn(async move {
            let mut tips = Vec::new();
            while !done.load(SeqCst) {
                match soon(w.get_latest_block(ChainSpec {})).await {
                    Ok(b) => tips.push(b.into_inner()),
                    Err(e) => assert_eq!(e.code(), Code::Unavailable, "{e}"),
                }
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
            tips
        })
    };
    wait_state(&shared, "checked the epoch and stored the rest", |v| {
        v.checked_tip == Some(H0 - 1) && v.store_tip() == Some(UP_TIP)
    })
    .await;
    let n = held.asked.load(SeqCst);
    wait_state(&shared, "tried again", |_| held.asked.load(SeqCst) >= n + 3).await;
    assert_eq!(shared.v.read().unwrap().checked_tip, Some(H0 - 1));
    let e = soon(w.get_latest_block(ChainSpec {}))
        .await
        .map(|b| b.into_inner().height)
        .expect_err("the end of the epoch was given out as the newest block");
    assert_eq!(e.code(), Code::Unavailable, "{e}");
    for (name, code) in calls_about_the_tip(&mut w).await {
        assert_eq!(code, Some(Code::Unavailable), "{name}");
    }

    held.height.store(0, SeqCst);
    wait_tip(&mut w, UP_TIP).await;
    done.store(true, SeqCst);
    let hash = headers()[(UP_TIP - H0) as usize].hash().to_vec();
    for t in soon(asking).await.unwrap() {
        assert_eq!((t.height, &t.hash), (UP_TIP as u64, &hash));
    }
}

/// A block that was served fails its full-block check, and upstream holds back the right copy. The
/// proxy drops the blocks from there on; the height left (here 3,684,999, the end of the epoch)
/// must not be given out as the newest block, neither while upstream sends nothing nor when it
/// names that height as its tip. The headers still lead to the old one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rejected_block_does_not_lower_the_newest_block() {
    for named in [UP_TIP, H0 - 1] {
        let held: &'static HeldBack = Box::leak(Box::default());
        let valve = Arc::new(Valve {
            bad: H0.into(),
            ..Default::default()
        });
        let (mut w, shared) =
            start_before_nu8_valve(Mode::Limited, held, None, valve.clone()).await;
        wait_tip(&mut w, UP_TIP).await;
        let done = Arc::new(AtomicBool::new(false));
        let asking = {
            let (mut w, done) = (another_wallet(&shared).await, done.clone());
            tokio::spawn(async move {
                let mut tips = Vec::new();
                while !done.load(SeqCst) {
                    match soon(w.get_latest_block(ChainSpec {})).await {
                        Ok(b) => tips.push(b.into_inner().height),
                        Err(e) => assert_eq!(e.code(), Code::Unavailable, "{e}"),
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                }
                tips
            })
        };

        valve.upto.store(H0 - 1, SeqCst);
        valve.tip.store(named, SeqCst);
        let e = soon(w.get_block(block_id(H0))).await.unwrap_err();
        assert_eq!(e.code(), Code::DataLoss, "{e}");
        wait_state(&shared, "dropped the block and those after it", |v| {
            v.store_tip() == Some(H0 - 1) && v.checked_tip == Some(H0 - 1)
        })
        .await;
        // whole rounds with nothing new from upstream; each begins with a question for headers
        let n = held.headers.load(SeqCst);
        wait_state(&shared, "tried again", |_| {
            held.headers.load(SeqCst) >= n + 6
        })
        .await;
        let mut wrong = Vec::new();
        for (name, code) in calls_about_the_tip(&mut w).await {
            if code != Some(Code::Unavailable) {
                wrong.push(format!("{name}: {code:?}"));
            }
        }
        if let Ok(b) = w.get_latest_block(ChainSpec {}).await {
            wrong.push(format!("newest block {}", b.into_inner().height));
        }
        assert!(wrong.is_empty(), "upstream names {named}: {wrong:?}");
        let r = health::report(&shared);
        assert!(r.reasons.contains(&Reason::CatchingUp), "{r:?}");

        valve.bad.store(0, SeqCst);
        valve.upto.store(u32::MAX, SeqCst);
        valve.tip.store(UP_TIP, SeqCst);
        wait_tip(&mut w, UP_TIP).await;
        // the right copy is served
        soon(w.get_block(block_id(H0))).await.unwrap();
        done.store(true, SeqCst);
        let tips = soon(asking).await.unwrap();
        assert!(tips.iter().all(|t| *t == UP_TIP as u64), "{tips:?}");
    }
}

/// The block that activates an upgrade commits to the whole epoch before it: a note commitment
/// changed in that epoch stops the sync there, and nothing of it is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_commitment_is_found_at_the_end_of_its_epoch() {
    let h = read_compact(&format!("compact_{NU7_END}.bin"))
        .into_iter()
        .find(|(h, b)| *h > NU7_END && b.vtx.iter().any(has_shielded_output))
        .expect("an output before NU8")
        .0;
    let held: &'static HeldBack = Box::leak(Box::default());
    let (mut w, shared) = start_before_nu8(Mode::Commitment(h), held, None).await;
    wait_state(&shared, "refused the blocks", |v| {
        v.commitment_rejections > 1
    })
    .await;
    {
        let v = shared.v.read().unwrap();
        assert_eq!(v.checked_tip, None);
        let e = v.last_error.clone().unwrap_or_default();
        assert!(e.contains(&format!("commitments in block {H0} ")), "{e}");
    }
    let e = soon(w.get_block(block_id(NU7_END))).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable, "{e}");
}

// ---------------------------------------------------------------- health

/// Seconds of the monotonic and the wall clock, set by the test.
#[derive(Clone)]
struct TestClock(Arc<std::sync::Mutex<(u64, i64)>>);

impl Clock for TestClock {
    fn monotonic(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.0.lock().unwrap().0)
    }
    fn unix(&self) -> i64 {
        self.0.lock().unwrap().1
    }
}

/// One HTTP request to the health listener: status line and body.
async fn http(addr: SocketAddr, req: &str) -> (String, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut r = String::new();
    s.read_to_string(&mut r).await.unwrap();
    let (head, body) = r.split_once("\r\n\r\n").expect("an HTTP answer");
    (head.lines().next().unwrap().into(), body.into())
}

/// The whole way from the syncer to the HTTP answer, with a clock the test sets: a synced
/// proxy is `working`; the same proxy is not once its newest header is old, or once upstream
/// fails; and what it serves is the same in all of these.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn health_follows_the_sync_and_does_not_change_what_is_served() {
    let newest = headers().last().unwrap().time() as i64;
    let clock = TestClock(Arc::new(std::sync::Mutex::new((50, newest + 30))));
    let (mut w, _, shared) = start_peers_clock(
        Mode::Honest,
        &[PeerKind::Honest; 2],
        64,
        None,
        Box::new(clock.clone()),
        |_| {},
    )
    .await;
    wait_tip(&mut w, UP_TIP).await;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(health::serve(l, shared.clone()));
    let get = format!("GET /health HTTP/1.1\r\nHost: {addr}\r\n\r\n");

    // the round that served the last block may not have ended yet
    let end = Instant::now() + std::time::Duration::from_secs(10);
    while health::report(&shared).state != State::Working {
        assert!(Instant::now() < end, "{:?}", health::report(&shared));
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let (status, body) = http(addr, &get).await;
    assert_eq!(status, "HTTP/1.1 200 OK");
    assert_eq!(
        body,
        format!(
            "{{\"state\":\"working\",\"reasons\":[],\"header_tip\":{},\"served_tip\":{UP_TIP},\
             \"behind\":1,\"newest_header_age_s\":30,\"header_tip_unchanged_s\":0,\
             \"served_tip_unchanged_s\":0,\"peers_connected\":2,\"peers_usable\":2,\
             \"last_error\":null,\"checks\":{{\"requests\":0,\"requests_waiting\":0,\"pieces\":0,\
             \"pieces_waiting\":0,\"refused\":0}}}}",
            UP_TIP + 1
        )
    );
    let served = range(&mut w, H0 + 1, FULL_TO, vec![]).await.unwrap();

    // the peers go on answering, without a new header
    *clock.0.lock().unwrap() = (50 + 601, newest + 631);
    let want = [Reason::NewestHeaderOld, Reason::HeaderTipUnchanged];
    let end = Instant::now() + std::time::Duration::from_secs(10);
    loop {
        // until the next header round, the last answers are too old to count as well
        let r = health::report(&shared);
        assert_eq!(r.state, State::Lagging);
        if r.reasons == want {
            break;
        }
        assert!(Instant::now() < end, "{r:?}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(tip(&mut w, 1).await.unwrap().height, UP_TIP as u64);
    assert_eq!(
        range(&mut w, H0 + 1, FULL_TO, vec![]).await.unwrap(),
        served
    );
}

/// A failing upstream shows as its kind only: no address, no message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn health_names_the_kind_of_an_error_only() {
    let (_, _, shared) = start_peers_shared(Mode::Down, &[PeerKind::Honest], 64, None).await;
    let end = Instant::now() + std::time::Duration::from_secs(20);
    let r = loop {
        let r = health::report(&shared);
        if r.last_error.is_some() {
            break r;
        }
        assert!(Instant::now() < end, "{r:?}");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_eq!(r.state, State::Error);
    assert_eq!(r.last_error.unwrap().0, ErrorKind::UpstreamUnavailable);
    assert_eq!(r.served_tip, None);
    let j = r.json();
    assert!(!j.contains("127.0.0.1") && !j.contains("http"), "{j}");
    assert!(
        !j.contains("GetLatestBlock") && !j.contains("GetTreeState"),
        "{j}"
    );
}

/// Callers that send nothing do not keep the health answer from others for long, and other
/// machines cannot be given access by a wrong address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_health_listener_is_local_and_survives_silent_callers() {
    let (_, _, shared) = start_peers_shared(Mode::Down, &[PeerKind::Honest], 64, None).await;
    let open = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let e = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        health::serve(open, shared.clone()),
    )
    .await
    .expect("refused at once")
    .unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
    let r = std::process::Command::new(env!("CARGO_BIN_EXE_zwitness"))
        .args(["--health", "0.0.0.0:0"])
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(2), "{r:?}");

    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(health::serve(l, shared));
    let mut silent = Vec::new();
    for _ in 0..20 {
        silent.push(tokio::net::TcpStream::connect(addr).await.unwrap());
    }
    let get = "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let r = tokio::time::timeout(std::time::Duration::from_secs(30), http(addr, get)).await;
    assert_eq!(r.expect("an answer").0, "HTTP/1.1 200 OK");
    let (status, _) = http(addr, "GET /health HTTP/1.1\r\nHost: x.example\r\n\r\n").await;
    assert_eq!(status, "HTTP/1.1 403 Forbidden");
}

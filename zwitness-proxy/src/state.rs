//! What the proxy has verified, shared between the syncer and the gRPC service.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use prost::Message;
use zwitness_core::chain::HeaderChain;
use zwitness_core::compact::{ChainMetadata, CompactBlock};
use zwitness_core::fullblock::{FullBlock, compare_compact, parse_full_block};
use zwitness_core::history::TreeRoots;
use zwitness_core::txwitness::block_witness;

use crate::Config;
use crate::health::{Clock, Health, SystemClock};
use crate::limits::{Check, Gate, Refused};
use crate::peers::PeerPool;
use crate::rpc::TreeState;

/// The transaction digest witnesses of one block that passed the full-block check: height,
/// block hash (protocol order), encoded witnesses (`zwitness_core::txwitness::encode_block`).
pub type WitnessRecord = (u32, [u8; 32], Vec<u8>);

/// A compact block as it is kept: its hash and its encoding. Every field of an open block has its
/// own allocation, together about four times the size of the encoding. A block is opened for as
/// long as somebody reads it.
///
/// The encoding is always made here, never taken from outside, so two of these are equal exactly
/// when their blocks are.
#[derive(Clone, PartialEq, Eq)]
pub struct PackedBlock {
    hash: [u8; 32],
    bytes: Box<[u8]>,
}

impl PackedBlock {
    /// `None` if the hash of `cb` is not 32 bytes long.
    pub fn new(cb: &CompactBlock) -> Option<Self> {
        Some(PackedBlock {
            hash: cb.hash.as_slice().try_into().ok()?,
            bytes: cb.encode_to_vec().into_boxed_slice(),
        })
    }

    /// Block hash, protocol byte order.
    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }

    /// The encoding of the block (protobuf).
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn open(&self) -> CompactBlock {
        CompactBlock::decode(&*self.bytes).expect("encoded by `new`")
    }
}

/// One verified block and what the proxy derived from it.
#[derive(Clone)]
pub struct StoredBlock {
    /// Shared: a full-block check holds the blocks it compares without copying them.
    pub block: Arc<PackedBlock>,
    pub txids: Vec<[u8; 32]>,
    pub roots: TreeRoots,
    /// Tree sizes after this block (Sapling, Orchard, Ironwood), computed by the proxy.
    pub sizes: (u32, u32, u32),
    /// Compared field by field with the P2P full block.
    pub full_checked: bool,
    /// Roots of the subtrees (Sapling, Orchard, Ironwood) this block completed, computed by
    /// the proxy.
    pub subtrees: [Vec<[u8; 32]>; 3],
}

#[derive(Default)]
pub struct Verified {
    /// First verified height (activation of the starting epoch).
    pub start: u32,
    /// Snapshot of the verified header chain.
    pub chain: Option<Arc<HeaderChain>>,
    /// Upstream `TreeState` at activation - 1, the starting point of the note trees. Trusted
    /// only through the history check (a wrong one fails it).
    pub start_tree: Option<TreeState>,
    /// Blocks from activation, passed the transaction-list check and appended to the history.
    pub blocks: Vec<StoredBlock>,
    /// txid -> height, for stored blocks.
    pub txid_index: HashMap<[u8; 32], u32>,
    /// Transparent outpoints spent by stored blocks, with the heights of the blocks whose
    /// compact `vin` spends them. Taken from compact `vin`, which only the full-block check
    /// verifies: check that block before relying on an entry. All heights are kept: a block
    /// whose `vin` was forged to claim an outpoint must not hide the block that really spends
    /// it once the forged one is dropped.
    pub spent: HashMap<([u8; 32], u32), Vec<u32>>,
    /// Highest height whose block, and every block before it, is covered by a checked
    /// `hashBlockCommitments`. Only blocks up to here are served.
    pub checked_tip: Option<u32>,
    /// Whether `checked_tip` may be given out as the newest block. After a start it is only a
    /// height on the way: at the end of each epoch, and after a round that failed half way.
    /// A wallet that is told such a height takes its sync for finished there.
    ///
    /// Set by the syncer when a round got to the end of what the peers and upstream offered in
    /// that round (`Syncer::note_caught_up`); that is no proof of the network's tip. It stays
    /// set when the proxy falls behind later or the chain changes, and is taken back only when a
    /// block that was served fails its full-block check (see `served_before`), or when no checked
    /// block is left and the sync starts over.
    pub caught_up: bool,
    /// Set when blocks were dropped because one failed its full-block check: the height served
    /// before. The headers did not change, so there are blocks up to it, and a lower height is
    /// known to be old, also when upstream then names that as its tip.
    pub served_before: Option<u32>,
    /// Last problem seen, for logs and `Unavailable` answers.
    pub last_error: Option<String>,
    /// How often the history was restored from a mark after blocks were dropped (a reorg, a
    /// failed check), and how often it had to be rebuilt from the start (for logs and tests).
    pub history_restores: (u32, u32),
    /// How often stored blocks were dropped because a commitment check failed (for logs and
    /// tests).
    pub commitment_rejections: u32,
    /// How many times the starting tree state was dropped as wrong (with the blocks on it).
    pub start_rejections: u32,
    /// A stored block that failed the full-block check (height and the block as compared): the
    /// syncer drops it and fetches it again.
    pub bad_block: Option<(u32, PackedBlock)>,
}

impl Verified {
    pub fn store_tip(&self) -> Option<u32> {
        if self.blocks.is_empty() {
            None
        } else {
            Some(self.start + self.blocks.len() as u32 - 1)
        }
    }

    /// A stored block that may be served (covered by a checked commitment).
    pub fn served(&self, h: u32) -> Option<&StoredBlock> {
        let tip = self.checked_tip?;
        if h < self.start || h > tip {
            return None;
        }
        self.blocks.get((h - self.start) as usize)
    }

    /// Stores the next block; `cb` is the block in `b`.
    pub fn push(&mut self, b: StoredBlock, cb: &CompactBlock) {
        debug_assert!(PackedBlock::new(cb).as_ref() == Some(&*b.block));
        let h = self.start + self.blocks.len() as u32;
        for (tx, id) in cb.vtx.iter().zip(&b.txids) {
            self.txid_index.insert(*id, h);
            for i in &tx.vin {
                if let Ok(t) = <[u8; 32]>::try_from(i.prevout_txid.as_slice()) {
                    self.spent.entry((t, i.prevout_index)).or_default().push(h);
                }
            }
        }
        self.blocks.push(b);
    }

    /// Drops stored blocks above `h` (all of them if `h < activation`).
    pub fn truncate(&mut self, h: u32) {
        let keep = (h + 1).saturating_sub(self.start) as usize;
        if keep >= self.blocks.len() {
            return;
        }
        let first = self.start + keep as u32;
        for (k, b) in self.blocks.drain(keep..).enumerate() {
            let bh = first + k as u32;
            for (tx, id) in b.block.open().vtx.iter().zip(&b.txids) {
                if self.txid_index.get(id) == Some(&bh) {
                    self.txid_index.remove(id);
                }
                for i in &tx.vin {
                    let Ok(t) = <[u8; 32]>::try_from(i.prevout_txid.as_slice()) else {
                        continue;
                    };
                    let key = (t, i.prevout_index);
                    if let Some(hs) = self.spent.get_mut(&key) {
                        hs.retain(|x| *x < first);
                        if hs.is_empty() {
                            self.spent.remove(&key);
                        }
                    }
                }
            }
        }
        if self.checked_tip.is_some_and(|c| c > h) {
            self.checked_tip = if h >= self.start { Some(h) } else { None };
        }
    }
}

/// Upstream subtree roots completed before the verified range, per pool, with the starting
/// tree they were checked against.
pub type PriorSubtrees = [Option<(String, Vec<crate::rpc::SubtreeRoot>)>; 3];

/// Blocks that full-block checks are fetching right now (block hash -> the check and how many
/// of its fetches hold the block). Concurrent checks of the same blocks (wallets syncing at
/// the same time) leave a block to the check that claimed it first and wait for its result,
/// instead of fetching it again.
#[derive(Default)]
pub struct InFlight {
    claims: Mutex<HashMap<[u8; 32], (u64, usize)>>,
    released: Condvar,
    next_check: AtomicU64,
}

impl InFlight {
    fn new_check(&self) -> u64 {
        self.next_check.fetch_add(1, Ordering::Relaxed)
    }

    /// Claims for `check` the blocks no other check is fetching; returns the blocks `check`
    /// now holds (claimed here, or already its own) with a guard that releases them.
    fn claim<'a, 'b>(
        &'a self,
        check: u64,
        blocks: &[(u32, &'b PackedBlock)],
    ) -> (Vec<(u32, &'b PackedBlock)>, Claims<'a>) {
        let mut m = self.claims.lock().unwrap();
        let mut mine = Vec::new();
        let mut keys = Vec::new();
        for &(h, cb) in blocks {
            let e = m.entry(cb.hash()).or_insert((check, 0));
            if e.0 == check {
                e.1 += 1;
                mine.push((h, cb));
                keys.push(cb.hash());
            }
        }
        (
            mine,
            Claims {
                f: self,
                check,
                keys,
            },
        )
    }

    /// Waits until some check releases blocks, or `d` passes.
    fn wait(&self, d: Duration) {
        let m = self.claims.lock().unwrap();
        let _ = self.released.wait_timeout(m, d).unwrap();
    }
}

/// Blocks claimed by one fetch; released when dropped (after the fetch passed, failed or was
/// given up).
struct Claims<'a> {
    f: &'a InFlight,
    check: u64,
    keys: Vec<[u8; 32]>,
}

impl Drop for Claims<'_> {
    fn drop(&mut self) {
        if self.keys.is_empty() {
            return;
        }
        let mut m = self.f.claims.lock().unwrap();
        for k in &self.keys {
            if let Some(e) = m.get_mut(k)
                && e.0 == self.check
            {
                e.1 -= 1;
                if e.1 == 0 {
                    m.remove(k);
                }
            }
        }
        drop(m);
        self.f.released.notify_all();
    }
}

pub struct Shared {
    pub v: RwLock<Verified>,
    pub prior_subtrees: std::sync::Mutex<PriorSubtrees>,
    /// Transaction digest witnesses of blocks that just passed the full-block check (height,
    /// block hash, encoded witnesses), for the syncer to write to the witness file. Only
    /// collected when there is a data dir.
    pub new_witnesses: std::sync::Mutex<Vec<WitnessRecord>>,
    /// Blocks full-block checks are fetching right now.
    pub in_flight: InFlight,
    pub peers: PeerPool,
    /// Limits the full-block checks of all wallet requests together.
    pub checks: Arc<Gate>,
    pub health: Health,
    pub cfg: Config,
}

impl Shared {
    pub fn new(cfg: Config) -> Arc<Self> {
        Self::with_clock(cfg, Box::new(SystemClock::default()))
    }

    /// [`Self::new`] with the clock the health report uses.
    pub fn with_clock(cfg: Config, clock: Box<dyn Clock>) -> Arc<Self> {
        Arc::new(Shared {
            v: RwLock::new(Verified {
                start: cfg.start_height(),
                ..Default::default()
            }),
            prior_subtrees: Default::default(),
            new_witnesses: Default::default(),
            in_flight: Default::default(),
            peers: PeerPool::new(cfg.peers.clone(), cfg.target_peers, cfg.peer_timeout),
            checks: Gate::new(
                cfg.max_checks,
                cfg.max_checks_per_client,
                cfg.max_checks_waiting,
            ),
            health: Health::new(clock),
            cfg,
        })
    }
}

/// The block as served to wallets: the proxy's own tree sizes, no unverifiable fields.
pub fn servable(b: &StoredBlock) -> CompactBlock {
    let mut cb = b.block.open();
    cb.chain_metadata = Some(ChainMetadata {
        sapling_commitment_tree_size: b.sizes.0,
        orchard_commitment_tree_size: b.sizes.1,
        ironwood_commitment_tree_size: b.sizes.2,
    });
    for tx in &mut cb.vtx {
        tx.fee = 0;
        tx.pq_vin.clear();
        tx.pq_vout.clear();
    }
    cb
}

/// Why a full-block check did not pass.
#[derive(Debug)]
pub enum FullCheckError {
    /// No P2P peer delivered the blocks (try again later).
    Unavailable(String),
    /// The upstream compact block differs from the P2P full block, or the full block is bad.
    Mismatch(String),
}

/// P2P attempts per piece of blocks; the pool is refilled when it runs dry.
const FULL_BLOCK_ATTEMPTS: usize = 6;
/// `getdata` messages outstanding per peer (see `Peer::fetch_blocks`).
const PIPELINE_DEPTH: usize = 2;

/// Makes sure every block in `lo..=hi` was compared with its P2P full block. Blocking.
/// Returns an error naming the first block that could not be checked or did not match.
pub fn ensure_full_checked(shared: &Shared, lo: u32, hi: u32) -> Result<(), FullCheckError> {
    ensure_full_checked_at(shared, None, (lo..=hi).collect(), &AtomicBool::new(false))
}

/// Like [`ensure_full_checked`], for a stream. The range is split into pieces of
/// `full_check_piece` blocks in stream order (descending when `reverse`), fetched by up to
/// `target_peers` peers in parallel; a piece is not given again to a peer that failed it. `progress(n)` is called with the number of blocks, in stream order, that are
/// checked without a gap; it only grows, and reaches `hi - lo + 1` when this returns `Ok`.
/// Setting `cancel` stops the work after the pieces in flight (returns `Ok` early).
///
/// `place` is the request's place among the checks under way (`limits`). Without one, this
/// takes one if a block needs checking, or fails with a retryable error when there is none.
pub fn ensure_full_checked_ordered(
    shared: &Shared,
    place: Option<Check>,
    lo: u32,
    hi: u32,
    reverse: bool,
    cancel: &AtomicBool,
    progress: impl Fn(u32) + Sync,
) -> Result<(), FullCheckError> {
    let heights: Vec<u32> = if reverse {
        (lo..=hi).rev().collect()
    } else {
        (lo..=hi).collect()
    };
    full_check_heights(shared, place, heights, cancel, progress)
}

/// Like [`ensure_full_checked`], for any set of verified heights (in any order, repeats
/// allowed): all of them in one go, fetched by up to `target_peers` peers in parallel.
pub fn ensure_full_checked_at(
    shared: &Shared,
    place: Option<Check>,
    mut heights: Vec<u32>,
    cancel: &AtomicBool,
) -> Result<(), FullCheckError> {
    heights.sort_unstable();
    heights.dedup();
    full_check_heights(shared, place, heights, cancel, |_| {})
}

/// The error of a request that gets no place among the checks under way.
pub fn no_place(e: &Refused) -> FullCheckError {
    FullCheckError::Unavailable(format!("zwitness is busy: {e}; try again"))
}

/// True if a full-block check of these heights has something to do.
pub fn needs_full_check(shared: &Shared, mut heights: impl Iterator<Item = u32>) -> bool {
    let v = shared.v.read().unwrap();
    shared.cfg.full_block_check && heights.any(|h| v.served(h).is_some_and(|b| !b.full_checked))
}

/// Write access without `write()`: a writer waiting on the lock would stop every new reader
/// (wallet requests) until the syncer releases a long read (a history rebuild, a file write).
fn write_between_readers(shared: &Shared) -> std::sync::RwLockWriteGuard<'_, Verified> {
    loop {
        match shared.v.try_write() {
            Ok(v) => return v,
            Err(std::sync::TryLockError::WouldBlock) => {
                std::thread::sleep(Duration::from_millis(5))
            }
            Err(std::sync::TryLockError::Poisoned(e)) => panic!("{e}"),
        }
    }
}

/// The work of [`ensure_full_checked_ordered`] over `heights` (no repeats), in that order;
/// `progress` counts positions in `heights`.
fn full_check_heights(
    shared: &Shared,
    place: Option<Check>,
    heights: Vec<u32>,
    cancel: &AtomicBool,
    progress: impl Fn(u32) + Sync,
) -> Result<(), FullCheckError> {
    use FullCheckError::{Mismatch, Unavailable};
    let total = heights.len();
    if !shared.cfg.full_block_check || total == 0 {
        progress(total as u32);
        return Ok(());
    }
    // the blocks are shared with the verified state, not copied
    let (chain, blocks): (Arc<HeaderChain>, Vec<Option<Arc<PackedBlock>>>) = {
        let v = shared.v.read().unwrap();
        let chain = v
            .chain
            .clone()
            .ok_or_else(|| Unavailable("no header chain yet".into()))?;
        let mut blocks = Vec::with_capacity(total);
        for &h in &heights {
            let b = v
                .served(h)
                .ok_or_else(|| Unavailable(format!("block {h} is not verified yet")))?;
            // None: already checked
            blocks.push((!b.full_checked).then(|| b.block.clone()));
        }
        (chain, blocks)
    };
    let piece = shared.cfg.full_check_piece.max(1);
    let n_pieces = total.div_ceil(piece);
    let piece_range = |i: usize| i * piece..((i + 1) * piece).min(total);

    struct Work {
        queue: VecDeque<usize>,
        attempts: Vec<usize>,
        done: Vec<bool>,
        /// pieces done without a gap, from the first
        frontier: usize,
        err: Option<FullCheckError>,
        last: String,
        /// fetches of each piece in progress, and when the first one started
        running: Vec<usize>,
        started: Vec<Option<Instant>>,
        /// peers that failed each piece
        failed_by: Vec<Vec<SocketAddr>>,
        /// blocks of each piece not done yet that arrived and match their headers, by hash
        arrived: Vec<HashMap<[u8; 32], Arc<FullBlock>>>,
        /// blocks and bytes fetched, per peer
        fetched: HashMap<SocketAddr, (usize, usize)>,
    }
    let mut w = Work {
        queue: VecDeque::new(),
        running: vec![0; n_pieces],
        started: vec![None; n_pieces],
        failed_by: vec![Vec::new(); n_pieces],
        arrived: vec![HashMap::new(); n_pieces],
        fetched: HashMap::new(),
        attempts: vec![0; n_pieces],
        done: vec![false; n_pieces],
        frontier: 0,
        err: None,
        last: String::from("no P2P peer available"),
    };
    for i in 0..n_pieces {
        if blocks[piece_range(i)].iter().all(Option::is_none) {
            w.done[i] = true;
        } else {
            w.queue.push_back(i);
        }
    }
    let advance = |w: &mut Work| {
        let before = w.frontier;
        while w.frontier < n_pieces && w.done[w.frontier] {
            w.frontier += 1;
        }
        if w.frontier != before {
            progress((w.frontier * piece).min(total) as u32);
        }
    };
    let finish = |w: &mut Work, i: usize| {
        if !w.done[i] {
            w.done[i] = true;
            w.arrived[i] = HashMap::new();
            advance(w);
        }
    };
    advance(&mut w);
    if w.queue.is_empty() {
        return Ok(()); // all checked before: costs no peer, so it is not limited
    }
    let place = match place {
        Some(p) => p,
        None => shared.checks.try_admit(None).map_err(|e| no_place(&e))?,
    };
    let workers = w.queue.len().min(shared.cfg.target_peers.max(1));
    let started = Instant::now();
    let check = shared.in_flight.new_check();
    // The blocks of a piece not checked yet (by this check or another one). `None` when one of
    // them is no longer the verified block at its height (replaced or dropped by a reorg since
    // this check started): a check of the old block could never mark it, so the check ends.
    let unchecked = |i: usize| -> Option<Vec<(u32, &PackedBlock)>> {
        let v = shared.v.read().unwrap();
        let mut left = Vec::new();
        for k in piece_range(i) {
            let Some(cb) = blocks[k].as_ref() else {
                continue;
            };
            let b = v
                .served(heights[k])
                .filter(|b| Arc::ptr_eq(&b.block, cb) || *b.block == **cb)?;
            if !b.full_checked {
                left.push((heights[k], &**cb));
            }
        }
        Some(left)
    };
    let changed = || Unavailable("verified blocks changed meanwhile (reorg); try again".into());
    let work = Mutex::new(w);
    // a mismatch wins over an unavailable piece: it is the finding that matters
    let fail = |w: &mut Work, e: FullCheckError| {
        if !matches!(w.err, Some(Mismatch(_))) {
            w.err = Some(e);
        }
    };

    let worker = || {
        loop {
            let (i, second, avoid) = {
                let mut w = work.lock().unwrap();
                if w.err.is_some() || cancel.load(Ordering::Relaxed) {
                    return;
                }
                let i = match w.queue.pop_front() {
                    Some(i) => i,
                    // Nothing left to hand out: help with the oldest piece still in progress, so
                    // a slow peer does not hold up the end of the range. The second peer begins
                    // at the other end, and neither is asked for a block that has arrived from
                    // the other one: only what both were already asked for comes twice.
                    None => match (0..n_pieces)
                        .filter(|&k| !w.done[k] && w.running[k] == 1)
                        .min_by_key(|&k| w.started[k])
                    {
                        Some(k) => k,
                        None => return,
                    },
                };
                w.running[i] += 1;
                w.started[i].get_or_insert_with(Instant::now);
                (i, w.running[i] == 2, w.failed_by[i].clone())
            };
            // Blocks another check is fetching are left to it: wait for its result, and fetch
            // them here only if it gives them up.
            let (todo, claims) = loop {
                let Some(left) = unchecked(i) else {
                    let mut w = work.lock().unwrap();
                    w.running[i] -= 1;
                    fail(&mut w, changed());
                    return;
                };
                let (mine, claims) = shared.in_flight.claim(check, &left);
                if !mine.is_empty() || left.is_empty() {
                    break (mine, claims);
                }
                drop(claims);
                let stop = work.lock().unwrap().err.is_some() || cancel.load(Ordering::Relaxed);
                if stop {
                    work.lock().unwrap().running[i] -= 1;
                    return;
                }
                shared.in_flight.wait(Duration::from_millis(500));
            };
            if todo.is_empty() {
                // every block was checked meanwhile
                let mut w = work.lock().unwrap();
                w.running[i] -= 1;
                finish(&mut w, i);
                continue;
            }
            // Taken after the claims, and nothing below waits for another check: a check that
            // waits for blocks claimed here holds no turn.
            let turn = place.turn(
                || shared.peers.connected().min(shared.cfg.target_peers),
                || {
                    let w = work.lock().unwrap();
                    w.err.is_some() || w.done[i] || cancel.load(Ordering::Relaxed)
                },
            );
            let Some(_turn) = turn else {
                // the other copy of the piece arrived, or the check ends (seen above)
                work.lock().unwrap().running[i] -= 1;
                continue;
            };
            let (a, b) = (todo[0].0, todo.last().unwrap().0);
            let peer = shared
                .peers
                .take_except(&avoid, Duration::from_secs(10))
                .or_else(|| {
                    // peers dropped after errors: reconnect now instead of waiting for the
                    // syncer's next round
                    shared.peers.refill();
                    shared.peers.take_except(&avoid, Duration::from_secs(5))
                })
                // every peer we have failed this piece: try them again
                .or_else(|| shared.peers.take(Duration::from_secs(5)));
            let addr = peer.as_ref().map(|p| p.addr);
            let at: HashMap<[u8; 32], u32> = todo
                .iter()
                .map(|(h, _)| (chain.get(*h).unwrap().hash(), *h))
                .collect();
            let wanted = |hash: &[u8; 32]| {
                let w = work.lock().unwrap();
                let ends = w.err.is_some() || w.done[i] || cancel.load(Ordering::Relaxed);
                !ends && !w.arrived[i].contains_key(hash)
            };
            let fetched = match peer {
                None => Err(String::from("no P2P peer available")),
                Some(mut p) => {
                    let mut hashes: Vec<[u8; 32]> = todo
                        .iter()
                        .map(|(h, _)| chain.get(*h).unwrap().hash())
                        .collect();
                    if second {
                        hashes.reverse();
                    }
                    let (mut blocks, mut bytes) = (0, 0);
                    // A block that does not parse or does not match its verified header (txid
                    // merkle root) is the peer's fault, not upstream's: the rest of the piece
                    // goes to another peer.
                    let mut bad = None;
                    let put = |hash: [u8; 32], raw: Vec<u8>| {
                        blocks += 1;
                        bytes += raw.len();
                        if !wanted(&hash) {
                            return Ok(()); // the other peer was faster
                        }
                        let h = at[&hash];
                        let fb = parse_full_block(&raw, h)
                            .and_then(|fb| fb.verify_against(chain.get(h).unwrap()).map(|_| fb))
                            .inspect_err(|e| bad = Some(format!("full block {h}: {e}")))?;
                        let mut w = work.lock().unwrap();
                        if !w.done[i] {
                            w.arrived[i].insert(hash, Arc::new(fb));
                        }
                        Ok(())
                    };
                    let r = p.fetch_blocks_into(&hashes, PIPELINE_DEPTH, wanted, put);
                    if blocks > 0 {
                        let mut w = work.lock().unwrap();
                        let e = w.fetched.entry(p.addr).or_insert((0, 0));
                        e.0 += blocks;
                        e.1 += bytes;
                    }
                    match r {
                        Ok(()) => {
                            shared.peers.put(p);
                            Ok(())
                        }
                        Err(e) => {
                            let e = bad.unwrap_or_else(|| e.to_string());
                            let m = format!("peer {}: {e}", p.addr);
                            shared.peers.drop_peer(p);
                            Err(m)
                        }
                    }
                }
            };
            let fbs: Vec<Arc<FullBlock>> = match fetched {
                Ok(()) => {
                    let mut w = work.lock().unwrap();
                    w.running[i] -= 1;
                    // every block of the piece is there, from this peer or the other one, unless
                    // the piece is done or the check ends (seen above)
                    let all = todo
                        .iter()
                        .map(|(h, _)| w.arrived[i].get(&chain.get(*h).unwrap().hash()).cloned());
                    match all.collect() {
                        Some(fbs) => fbs,
                        None => continue,
                    }
                }
                Err(m) => {
                    let mut w = work.lock().unwrap();
                    w.running[i] -= 1;
                    w.attempts[i] += 1;
                    if let Some(a) = addr {
                        w.failed_by[i].push(a);
                    }
                    if w.done[i] || w.running[i] > 0 {
                        // the other copy arrived, or is still on its way
                        w.last = m;
                        continue;
                    }
                    w.started[i] = None;
                    if w.attempts[i] >= FULL_BLOCK_ATTEMPTS {
                        let e = Unavailable(format!(
                            "full blocks {}..{} unavailable: {m}",
                            a.min(b),
                            a.max(b)
                        ));
                        fail(&mut w, e);
                        return;
                    }
                    w.last = m;
                    // to the front: the stream waits for the earliest pieces
                    w.queue.push_front(i);
                    continue;
                }
            };
            // Every compared field is covered by the txids, which the full block's merkle
            // root check tied to the header: a difference is upstream's.
            let open: Vec<CompactBlock> = todo.iter().map(|(_, cb)| cb.open()).collect();
            for (((h, cb), open), fb) in todo.iter().zip(&open).zip(&fbs) {
                if let Err(e) = compare_compact(open, fb) {
                    write_between_readers(shared).bad_block = Some((*h, (*cb).clone()));
                    let m =
                        format!("upstream compact block {h} differs from the P2P full block: {e}");
                    fail(&mut work.lock().unwrap(), Mismatch(m));
                    return;
                }
            }
            // what a restart needs to repeat this check without the full blocks
            let mut witnesses: Vec<Option<Vec<u8>>> = if shared.cfg.data_dir.is_some() {
                open.iter()
                    .zip(&fbs)
                    .map(|(cb, fb)| block_witness(cb, fb))
                    .collect()
            } else {
                Vec::new()
            };
            let mut new_witnesses = Vec::new();
            {
                let mut v = write_between_readers(shared);
                for (j, (h, cb)) in todo.iter().enumerate() {
                    let k = (*h - v.start) as usize;
                    // only mark the exact block we compared (a reorg may have replaced it
                    // meanwhile)
                    if let Some(b) = v.blocks.get_mut(k)
                        && *b.block == **cb
                    {
                        b.full_checked = true;
                        if let Some(Some(wb)) = witnesses.get_mut(j).map(Option::take) {
                            new_witnesses.push((*h, cb.hash(), wb));
                        }
                    }
                }
            }
            if !new_witnesses.is_empty() {
                shared.new_witnesses.lock().unwrap().extend(new_witnesses);
            }
            drop(claims);
            // blocks of the piece left to another check may still be on their way
            let Some(left) = unchecked(i) else {
                fail(&mut work.lock().unwrap(), changed());
                return;
            };
            let all_checked = left.is_empty();
            let mut w = work.lock().unwrap();
            if !w.done[i] {
                if all_checked {
                    finish(&mut w, i);
                } else if w.running[i] == 0 {
                    w.queue.push_front(i);
                }
            }
        }
    };
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(worker);
        }
    });
    let w = work.into_inner().unwrap();
    let (n, bytes) = w
        .fetched
        .values()
        .fold((0, 0), |(n, b), (x, y)| (n + x, b + y));
    if n >= 1000 {
        let mut per: Vec<(usize, SocketAddr)> =
            w.fetched.iter().map(|(a, (x, _))| (*x, *a)).collect();
        per.sort_by(|x, y| y.cmp(x));
        let (lo, hi) = (heights.iter().min().unwrap(), heights.iter().max().unwrap());
        let per: Vec<String> = per.iter().map(|(x, a)| format!("{a} {x}")).collect();
        eprintln!(
            "[check] {lo}..={hi}: {n} full blocks, {:.1} MB in {:.1} s from {} peers ({})",
            bytes as f64 / 1e6,
            started.elapsed().as_secs_f64(),
            w.fetched.len(),
            per.join(", ")
        );
    }
    if let Some(e) = w.err {
        return Err(e);
    }
    if cancel.load(Ordering::Relaxed) {
        return Ok(());
    }
    if w.frontier < n_pieces {
        return Err(Unavailable(format!("full blocks unavailable: {}", w.last)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zwitness_core::compact::{CompactTx, CompactTxIn};

    fn push(v: &mut Verified, h: u32, spends: &[([u8; 32], u32)]) {
        let tx = CompactTx {
            index: 0,
            txid: vec![h as u8; 32],
            vin: spends
                .iter()
                .map(|(t, i)| CompactTxIn {
                    prevout_txid: t.to_vec(),
                    prevout_index: *i,
                })
                .collect(),
            ..Default::default()
        };
        let z = [0u8; 32];
        let cb = CompactBlock {
            height: h as u64,
            hash: vec![h as u8; 32],
            vtx: vec![tx],
            ..Default::default()
        };
        let b = StoredBlock {
            block: Arc::new(PackedBlock::new(&cb).unwrap()),
            txids: vec![[h as u8; 32]],
            roots: TreeRoots {
                sapling: z,
                orchard: z,
                ironwood: z,
            },
            sizes: (0, 0, 0),
            full_checked: false,
            subtrees: Default::default(),
        };
        v.push(b, &cb);
    }

    /// Block 101 really spends `o`; block 103 (from upstream, not yet full-checked) claims
    /// the same outpoint in a forged `vin`. Dropping 103 must leave the real spend in place.
    #[test]
    fn dropping_a_forged_spend_keeps_the_real_one() {
        let o = ([7u8; 32], 1);
        let mut v = Verified {
            start: 100,
            ..Default::default()
        };
        push(&mut v, 100, &[]);
        push(&mut v, 101, &[o]);
        push(&mut v, 102, &[]);
        push(&mut v, 103, &[o]);
        assert_eq!(v.spent.get(&o), Some(&vec![101, 103]));
        v.truncate(102);
        assert_eq!(v.spent.get(&o), Some(&vec![101]));
        v.truncate(100);
        assert_eq!(v.spent.get(&o), None);
        assert!(v.spent.is_empty() && v.txid_index.len() == 1);
    }

    /// What is kept of a real block gives that block back, and is equal to nothing else.
    #[test]
    fn a_packed_block_is_the_block() {
        let file = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../zwitness-core/tests/fixtures/compact.bin"
        );
        let (raw, mut at, mut seen) = (std::fs::read(file).unwrap(), 0, Vec::new());
        while at < raw.len() {
            let n = u32::from_le_bytes(raw[at + 4..at + 8].try_into().unwrap()) as usize;
            let cb = CompactBlock::decode_bytes(&raw[at + 8..at + 8 + n]).unwrap();
            at += 8 + n;
            let packed = PackedBlock::new(&cb).unwrap();
            assert!(packed.open() == cb && packed.hash()[..] == cb.hash[..]);
            assert_eq!(packed.bytes(), cb.encode_to_vec());
            // the same block written in another way (a field nobody knows at its end)
            let odd = [packed.bytes(), &[0xc0, 0x3e, 1]].concat();
            let odd = CompactBlock::decode_bytes(&odd).unwrap();
            assert!(PackedBlock::new(&odd).unwrap() == packed);
            let mut other = cb.clone();
            other.vtx.last_mut().unwrap().fee += 1;
            assert!(packed != PackedBlock::new(&other).unwrap());
            seen.push(packed);
        }
        assert!(seen.len() > 100);
        for (i, a) in seen.iter().enumerate() {
            assert_eq!(seen.iter().position(|b| a == b), Some(i));
        }
        let no_hash = CompactBlock {
            hash: vec![1; 31],
            ..Default::default()
        };
        assert!(PackedBlock::new(&no_hash).is_none());
    }
}

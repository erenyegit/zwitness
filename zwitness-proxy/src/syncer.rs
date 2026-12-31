//! Background sync: headers from P2P, compact blocks from upstream, verification, history check.
//!
//! One round:
//! 1. keep enough P2P peers; bootstrap the header chain from the checkpoint once; let every peer
//!    offer newer or competing headers (most work wins, see `zwitness_p2p::sync`);
//! 2. if the chain reorganised below the stored blocks, drop the replaced blocks and rebuild
//!    the history tree;
//! 3. check `hashBlockCommitments` of the header right after the last stored block (full block
//!    from P2P for its authDataRoot) -> everything stored so far becomes servable;
//! 4. fetch new compact blocks from upstream (all pool types), check each against its header,
//!    append it to the note trees and the history tree, store it;
//! 5. repeat step 3.
//!
//! A failed history check means upstream served wrong note commitments (or a wrong starting
//! tree state) somewhere after the last checked block: those blocks are dropped and nothing new
//! is served until a later round passes.
//!
//! With `data_dir` set, the header chain and the checked blocks (with the starting tree state)
//! are also written to disk (`store`). After a restart they are read back and go through the
//! same steps as data from the network: headers through `HeaderChain`, the tree state through
//! the checks of an upstream answer, blocks through step 4 and then step 3. Nothing read from
//! disk is served before those checks pass; a block that fails is cut from the file.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use tokio::runtime::Handle;
use tonic::transport::Channel;
use zwitness_core::chain::HeaderChain;
use zwitness_core::compact::{CompactBlock, verify_compact_block};
use zwitness_core::fullblock::{compare_compact, parse_full_block};
use zwitness_core::header::BlockHeader;
use zwitness_core::history::{EpochHistory, TreeMark};
use zwitness_core::params::{branch_id_at, epoch_start};
use zwitness_core::txwitness::check_block_witness;
use zwitness_core::util::verify_threads;
use zwitness_p2p::Peer;
use zwitness_p2p::sync::{MAX_BRANCH_LEN, bootstrap, sync_from_peer_for};

use crate::health::{BEHIND, ErrorKind};
use crate::rpc::compact_tx_streamer_client::CompactTxStreamerClient;
use crate::rpc::{BlockId, BlockRange, ChainSpec, Empty, TreeState};
use crate::state::{PackedBlock, Shared, StoredBlock};
use crate::store::{BlockFile, HeaderFile, WitnessFile};

type Client = CompactTxStreamerClient<Channel>;

pub struct Syncer {
    shared: Arc<Shared>,
    rt: Handle,
    client: Client,
    chain: Option<HeaderChain>,
    history: Option<EpochHistory>,
    /// First verified height (activation of the starting epoch).
    start: u32,
    /// Header file, when `data_dir` is set.
    store: Option<HeaderFile>,
    /// Block file, when `data_dir` is set.
    block_file: Option<BlockFile>,
    /// Whether the block file was read (once, in the first round).
    block_file_read: bool,
    /// Witness file, when `data_dir` is set.
    witness_file: Option<WitnessFile>,
    /// Witnesses read from the witness file for blocks in `disk`, not checked yet. A block
    /// from `disk` whose witness passes `check_block_witness` counts as full-block checked.
    disk_witness: HashMap<u32, Vec<u8>>,
    /// Blocks from `disk` marked full-block checked by their witness, and witnesses that did
    /// not pass (for logs).
    witness_used: (u64, u64),
    /// Blocks from the block file stored so far, and when that started: the totals of the
    /// summary line, kept across calls of `store_from_disk` that stopped to retry.
    disk_progress: (u64, Option<Instant>),
    /// Starting tree state read from the block file, not checked yet.
    disk_tree: Option<TreeState>,
    /// Blocks read from the block file, not checked yet; they are checked and stored before
    /// anything new is asked from upstream.
    disk: DiskBlocks,
    /// Note tree frontiers after some stored blocks (oldest first), taken from `history`
    /// while it matched the stored blocks: dropping blocks restores the history from the
    /// newest one below instead of recomputing every root since the epoch start.
    marks: Vec<TreeMark>,
    /// Whether upstream's tip was last seen `BEHIND` or more blocks behind the P2P
    /// header tip (logged when this changes).
    upstream_behind: bool,
    /// In the last turn of this round's header sync a peer answered, and no peer is known to
    /// have more (`more_after`).
    headers_answered: bool,
    /// A peer that had more headers after this height when it was last heard of. Its connection
    /// may have broken since, and the peers that are left may be behind it.
    more_after: Option<(SocketAddr, u32)>,
    /// How often the header sync waited for its search although nobody has more, so that tests
    /// can tell that from a sync that has ended.
    #[cfg(test)]
    waits: Arc<std::sync::atomic::AtomicUsize>,
}

/// Least number of peers asked for the block a commitment check needs (see
/// `check_commitments`); the target number of peers when that is larger.
const COMMITMENT_PEERS: usize = 4;

/// Marks kept at every height; older ones are thinned to one per `MARK_SPACING` heights.
const RECENT_MARKS: usize = 64;

/// After this time the fastest peer, or one with a branch of its own, is asked for no further
/// headers and the next pass over all peers begins. Not a deadline: see `sync_from_peer_for` for
/// what may still be under way then.
const HEADER_TURN: Duration = Duration::from_secs(5);

/// Bytes of upstream compact blocks read before they are checked and stored (1000 ordinary
/// blocks are about 1 MB).
const STREAM_BATCH_BYTES: usize = 64 << 20;
const MARK_SPACING: u32 = 1_000;

/// Where blocks being stored came from (for messages).
#[derive(Clone, Copy, PartialEq)]
enum Source {
    Upstream,
    Disk,
}

impl Source {
    fn rejected(self) -> &'static str {
        match self {
            Source::Upstream => "UPSTREAM DATA REJECTED",
            Source::Disk => "DATA DIR BLOCK REJECTED",
        }
    }
}

/// Why a sync round stopped: the message for the log, and its kind for the health report.
#[derive(Debug)]
pub struct SyncError {
    pub kind: ErrorKind,
    pub msg: String,
}

impl SyncError {
    fn new(kind: ErrorKind, msg: impl Into<String>) -> Self {
        SyncError {
            kind,
            msg: msg.into(),
        }
    }
}

/// Upstream did not answer.
fn no_answer(msg: String) -> SyncError {
    SyncError::new(ErrorKind::UpstreamUnavailable, msg)
}

/// Data failed a check.
fn rejected(msg: String) -> SyncError {
    SyncError::new(ErrorKind::DataRejected, msg)
}

/// What is neither upstream's, a peer's nor the data's doing.
fn internal(msg: impl Into<String>) -> SyncError {
    SyncError::new(ErrorKind::Internal, msg)
}

/// Why storing a batch stopped.
enum StoreStop {
    /// A block failed a check (it and everything after it were not stored).
    Rejected(String),
    /// Anything else (no peer for a commitment check, ...); try again later.
    Other(SyncError),
}

fn display_hex(h: [u8; 32]) -> String {
    let mut r = h;
    r.reverse();
    hex::encode(r)
}

/// Whether a round got to the end of what was offered in it.
///
/// `headers_answered`: the headers come from a peer that answered in this round until it had no
/// more, and no peer broke off with more to come. Those read from disk are as old as the last
/// run. `fetched`: everything from disk and
/// upstream is stored, up to upstream's tip or the block below the newest header, whichever is
/// lower. Without that, for example with upstream down, the checked blocks must reach the block
/// below the newest header. `served_before`: see [`Verified::served_before`].
fn caught_up(
    headers_answered: bool,
    fetched: bool,
    stored: Option<u32>,
    checked: Option<u32>,
    header_tip: u32,
    served_before: Option<u32>,
) -> bool {
    let Some(checked) = checked else { return false };
    headers_answered
        && (checked + 1 >= header_tip
            || fetched
                && stored == Some(checked)
                && served_before.is_none_or(|before| checked >= before))
}

/// Blocks read from the block file, in order. They stay packed: what is stored later is the same
/// packed block, and only the ones being checked are open.
#[derive(Default)]
struct DiskBlocks {
    blocks: VecDeque<Arc<PackedBlock>>,
    /// Opens the blocks that come next, from the first call that has some until the last one.
    opener: Option<Opener>,
}

/// One thread that opens a piece of blocks at a time. A thread for each piece would allocate in
/// whichever of the allocator's arenas is unused at that moment, and each of those keeps the room
/// afterwards. The thread ends when this is dropped, or after the piece it is at then.
struct Opener {
    pieces: SyncSender<Vec<Arc<PackedBlock>>>,
    opened: Receiver<VecDeque<CompactBlock>>,
    /// The piece that was sent and whose answer was not taken yet.
    ahead: Option<Vec<Arc<PackedBlock>>>,
}

impl Opener {
    fn start(
        open: impl Fn(&[Arc<PackedBlock>]) -> VecDeque<CompactBlock> + Send + 'static,
    ) -> Self {
        let (pieces, todo) = sync_channel::<Vec<Arc<PackedBlock>>>(1);
        let (done, opened) = sync_channel(1);
        thread::spawn(move || {
            for piece in todo {
                if done.send(open(&piece)).is_err() {
                    return;
                }
            }
        });
        Opener {
            pieces,
            opened,
            ahead: None,
        }
    }

    /// Begins with the next piece. The answer to the one before must have been taken.
    fn open(&mut self, piece: Vec<Arc<PackedBlock>>) {
        assert!(self.ahead.is_none());
        self.pieces.send(piece.clone()).expect("ends after this");
        self.ahead = Some(piece);
    }

    /// The piece it was given, packed and open.
    fn take(&mut self) -> Option<(Vec<Arc<PackedBlock>>, VecDeque<CompactBlock>)> {
        let piece = self.ahead.take()?;
        Some((piece, self.opened.recv().expect("opens what was packed")))
    }
}

fn open(blocks: &[Arc<PackedBlock>]) -> VecDeque<CompactBlock> {
    blocks.iter().map(|b| b.open()).collect()
}

impl DiskBlocks {
    /// The first `n` blocks, packed and open. They stay here until [`Self::stored`]. Up to `then`
    /// blocks after them are opened meanwhile, for the next call.
    fn next(&mut self, n: usize, then: usize) -> (Vec<Arc<PackedBlock>>, VecDeque<CompactBlock>) {
        let packed: Vec<_> = self.blocks.iter().take(n).cloned().collect();
        let same = |a: &[Arc<PackedBlock>]| {
            a.len() == packed.len() && a.iter().zip(&packed).all(|(a, b)| Arc::ptr_eq(a, b))
        };
        let opened = match self.opener.as_mut().and_then(Opener::take) {
            Some((a, blocks)) if same(&a) => blocks,
            _ => open(&packed),
        };
        let after: Vec<_> = self.blocks.iter().skip(n).take(then).cloned().collect();
        if after.is_empty() {
            self.opener = None;
        } else {
            let opener = self.opener.get_or_insert_with(|| Opener::start(open));
            opener.open(after);
        }
        (packed, opened)
    }

    /// Drops all of them, and the blocks opened ahead: no later call would come for those.
    fn clear(&mut self) {
        *self = Self::default();
    }

    /// The first `n` are stored (fewer are left if everything was dropped, to start over).
    fn stored(&mut self, n: usize) {
        self.blocks.drain(..n.min(self.blocks.len()));
    }
}

impl Syncer {
    pub fn new(shared: Arc<Shared>, rt: Handle, client: Client) -> Self {
        let start = shared.cfg.start_height();
        let dir = shared
            .cfg
            .data_dir
            .as_ref()
            .and_then(|d| match std::fs::create_dir_all(d) {
                Ok(()) => Some(d.clone()),
                Err(e) => {
                    eprintln!("[store] {}: {e}; nothing will be kept on disk", d.display());
                    None
                }
            });
        let store = dir
            .as_ref()
            .map(|d| HeaderFile::new(d, &shared.cfg.checkpoint));
        let block_file = dir.as_ref().map(|d| BlockFile::new(d, start));
        let witness_file = dir.as_ref().map(|d| WitnessFile::new(d, start));
        Syncer {
            shared,
            rt,
            client,
            chain: None,
            history: None,
            start,
            store,
            block_file,
            block_file_read: false,
            witness_file,
            disk_witness: HashMap::new(),
            witness_used: (0, 0),
            disk_progress: (0, None),
            disk_tree: None,
            disk: DiskBlocks::default(),
            marks: Vec::new(),
            upstream_behind: false,
            headers_answered: false,
            more_after: None,
            #[cfg(test)]
            waits: Arc::default(),
        }
    }

    /// Runs rounds forever (call from a plain thread, not from the async runtime).
    pub fn run(self) {
        self.run_until(Arc::default());
    }

    /// [`Self::run`] until `stop` is set, which is looked at between rounds. For tests: many of
    /// them share one process.
    #[doc(hidden)]
    pub fn run_until(mut self, stop: Arc<AtomicBool>) {
        // idle P2P connections must answer pings within 20 s, also during long verification work
        let (shared, end) = (self.shared.clone(), stop.clone());
        thread::spawn(move || {
            while !end.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_secs(5));
                shared.peers.keepalive();
            }
        });
        while !stop.load(Ordering::Relaxed) {
            if let Err(e) = self.round() {
                eprintln!("[sync] {}", e.msg);
                self.shared.v.write().unwrap().last_error = Some(e.msg);
            }
            thread::sleep(self.shared.cfg.poll);
        }
    }

    pub fn round(&mut self) -> Result<(), SyncError> {
        let r = self.round_inner();
        let kind = r.as_ref().map(|_| ()).map_err(|e| e.kind);
        self.shared.health.round_ended(kind);
        self.save_blocks();
        r
    }

    fn round_inner(&mut self) -> Result<(), SyncError> {
        self.read_block_file();
        self.sync_headers()?;
        self.handle_reorg()?;
        self.drop_bad_block()?;
        self.ensure_history()?;
        self.check_commitments()?;
        let fetched = self.fetch_blocks();
        self.check_commitments()?;
        self.note_caught_up(fetched.is_ok());
        fetched?;
        self.shared.v.write().unwrap().last_error = None;
        Ok(())
    }

    /// Lets wallets be told the checked tip as the newest block (`Verified::caught_up`) if this
    /// round caught up. Called after the round's last commitment check.
    fn note_caught_up(&mut self, fetched: bool) {
        let header_tip = self.chain.as_ref().unwrap().tip_height();
        let mut v = self.shared.v.write().unwrap();
        let (stored, checked) = (v.store_tip(), v.checked_tip);
        if v.caught_up
            || !caught_up(
                self.headers_answered,
                fetched,
                stored,
                checked,
                header_tip,
                v.served_before,
            )
        {
            return;
        }
        v.caught_up = true;
        v.served_before = None;
        drop(v);
        eprintln!(
            "[sync] caught up: wallets are told {} as the newest block from now on",
            checked.unwrap_or_default()
        );
    }

    /// Reads the block file once. Its tree state and blocks are only queued here; they are
    /// checked like upstream data before anything is stored (`ensure_history`,
    /// `store_from_disk`).
    fn read_block_file(&mut self) {
        if self.block_file_read {
            return;
        }
        self.block_file_read = true;
        let Some(bf) = self.block_file.as_mut() else {
            return;
        };
        let t0 = Instant::now();
        match bf.load() {
            Ok(Some(l)) => {
                eprintln!(
                    "[store] {} blocks ({:.0} MB) read from {} in {:.1} s; checking them again{}",
                    l.blocks.len(),
                    l.bytes as f64 / 1e6,
                    bf.path().display(),
                    t0.elapsed().as_secs_f64(),
                    if l.cut > 0 {
                        format!(
                            "; {} bytes of a partial or unreadable record cut off",
                            l.cut
                        )
                    } else {
                        String::new()
                    }
                );
                self.disk_tree = Some(l.start_tree);
                self.disk.blocks = l.blocks.into();
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("[store] {e}; blocks will not be kept on disk");
                self.block_file = None;
            }
        }
        self.read_witness_file();
    }

    /// Reads the witnesses of the blocks read from the block file (after them). They are only
    /// used for exactly those blocks, after `check_block_witness` (`store_queue`).
    fn read_witness_file(&mut self) {
        let Some(wf) = self.witness_file.as_mut() else {
            return;
        };
        let t0 = Instant::now();
        let blocks = self.disk.blocks.make_contiguous();
        match wf.load(blocks) {
            Ok(l) => {
                if l.bytes > 0 {
                    eprintln!(
                        "[store] witnesses of {} blocks ({:.0} MB) read from {} in {:.1} s{}{}",
                        l.witnesses.len(),
                        l.bytes as f64 / 1e6,
                        wf.path().display(),
                        t0.elapsed().as_secs_f64(),
                        if l.dropped > 0 {
                            format!("; {} records for no stored block dropped", l.dropped)
                        } else {
                            String::new()
                        },
                        if l.cut > 0 {
                            format!(
                                "; {} bytes of a partial or unreadable record cut off",
                                l.cut
                            )
                        } else {
                            String::new()
                        }
                    );
                }
                self.disk_witness = l.witnesses;
            }
            Err(e) => {
                eprintln!("[store] {e}; witnesses will not be kept on disk");
                self.witness_file = None;
            }
        }
    }

    /// Writes newly checked blocks to the block file.
    fn save_blocks(&mut self) {
        let Some(bf) = self.block_file.as_mut() else {
            return;
        };
        let t0 = Instant::now();
        let v = self.shared.v.read().unwrap();
        match bf.save(&v) {
            Ok(n) if n >= 1_000 => eprintln!(
                "[store] {n} blocks written to {} in {:.1} s",
                bf.path().display(),
                t0.elapsed().as_secs_f64()
            ),
            Ok(_) => {}
            Err(e) => eprintln!("[store] {e}"),
        }
        drop(v);
        self.save_witnesses();
    }

    /// Writes the witnesses of blocks that passed the full-block check since the last call.
    fn save_witnesses(&mut self) {
        let recs = std::mem::take(&mut *self.shared.new_witnesses.lock().unwrap());
        let Some(wf) = self.witness_file.as_mut() else {
            return;
        };
        match wf.append(&recs) {
            Ok(n) if n >= 1_000 => {
                eprintln!(
                    "[store] witnesses of {n} blocks written to {}",
                    wf.path().display()
                )
            }
            Ok(_) => {}
            Err(e) => eprintln!("[store] {e}"),
        }
    }

    /// Drops blocks from height `h` on from the block file and from the queue of blocks read
    /// from it (they failed a check or were replaced).
    fn forget_disk_blocks_from(&mut self, h: u32) {
        self.disk.clear();
        self.disk_witness.clear();
        if let Some(bf) = self.block_file.as_mut()
            && let Err(e) = bf.cut(h.saturating_sub(self.start) as usize)
        {
            eprintln!("[store] {e}");
        }
    }

    /// Runs a call to upstream, for at most `upstream_stall`.
    fn wait_upstream<T>(
        &self,
        call: impl Future<Output = Result<T, tonic::Status>>,
    ) -> Result<T, tonic::Status> {
        let d = self.shared.cfg.upstream_stall;
        self.rt
            .block_on(async { tokio::time::timeout(d, call).await })
            .unwrap_or_else(|_| {
                Err(tonic::Status::deadline_exceeded(format!(
                    "nothing received for {} s",
                    d.as_secs()
                )))
            })
    }

    fn sync_headers(&mut self) -> Result<(), SyncError> {
        if self.chain.is_none()
            && let Some(store) = self.store.as_mut()
        {
            let t0 = Instant::now();
            match store.load() {
                Ok(Some(l)) => {
                    let c = &l.chain;
                    eprintln!(
                        "[store] {} headers up to {} read from {} and verified again in {:.1} s{}",
                        c.tip_height() - c.start_height() + 1,
                        c.tip_height(),
                        store.path().display(),
                        t0.elapsed().as_secs_f64(),
                        if l.dropped > 0 {
                            format!("; {} damaged or partial records cut off", l.dropped)
                        } else {
                            String::new()
                        }
                    );
                    self.chain = Some(l.chain);
                }
                Ok(None) => {}
                Err(e) => {
                    eprintln!("[store] {e}; headers will not be kept on disk");
                    self.store = None;
                }
            }
        }
        // A peer is used as soon as it is connected: one silent address keeps the search going
        // for the whole peer timeout, and longer. The thread ends when every search from before
        // and one that began now have ended, or when enough peers are connected.
        let shared = self.shared.clone();
        let pool = &shared.peers;
        let search = {
            let shared = shared.clone();
            thread::spawn(move || shared.peers.refill())
        };
        let searched = || search.is_finished() || pool.connected() >= shared.cfg.target_peers;
        while pool.connected() == 0 && !searched() {
            thread::sleep(Duration::from_millis(10));
        }
        let mut failed: Vec<SocketAddr> = Vec::new();
        if self.chain.is_none() {
            let cp = shared.cfg.checkpoint;
            loop {
                let last = searched();
                let Some(mut p) = pool.take_first(&[], Duration::from_secs(1)) else {
                    if last {
                        break;
                    }
                    continue;
                };
                match bootstrap(&mut p, &cp) {
                    Ok(c) => {
                        eprintln!(
                            "[sync] header chain bootstrapped from {} at checkpoint {}",
                            p.addr, cp.height
                        );
                        pool.put(p);
                        self.chain = Some(c);
                        break;
                    }
                    Err(e) => {
                        eprintln!("[sync] bootstrap from {} failed: {e}", p.addr);
                        failed.push(p.addr);
                        pool.drop_peer(p);
                    }
                }
            }
        }
        if self.chain.is_none() {
            return Err(SyncError::new(
                ErrorKind::NoPeer,
                "no P2P peer could provide the checkpoint headers",
            ));
        }
        // Every peer is asked one question in each pass, so that each one can show another branch
        // or the end of its headers, and the fastest one goes on for a turn before the next pass.
        // The last pass, in which nobody has more, asks everyone the search above brought.
        let mut looked = Instant::now();
        loop {
            self.headers_answered = false;
            let last = searched();
            let mut fastest: Option<(f64, SocketAddr)> = None;
            let mut asked: Vec<SocketAddr> = Vec::new();
            // busy peers come back after a piece of a full-block check
            while let Some(p) = pool.take_first(&asked, shared.cfg.peer_timeout) {
                let addr = p.addr;
                asked.push(addr);
                match self.ask_for_headers(p, Duration::ZERO) {
                    Some((true, speed)) if fastest.is_none_or(|(s, _)| speed > s) => {
                        fastest = Some((speed, addr));
                    }
                    Some(_) => {}
                    None => failed.push(addr),
                }
            }
            let Some((_, addr)) = fastest else {
                // Nobody has more. If the search went on meanwhile, whoever it still brings is
                // asked too. Once only: a peer can be in use elsewhere for as long as it likes.
                while !searched() {
                    #[cfg(test)]
                    self.waits.fetch_add(1, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(10));
                }
                if last || pool.addresses().iter().all(|a| asked.contains(a)) {
                    break;
                }
                continue;
            };
            // A long sync does not stay with the peers it began with. One that failed is left out
            // until the next round: a silent one would cost its timeout each time.
            if looked.elapsed() >= shared.cfg.poll && pool.connected() < shared.cfg.target_peers {
                looked = Instant::now();
                let (shared, failed) = (shared.clone(), failed.clone());
                thread::spawn(move || shared.peers.refill_except(&failed));
            }
            let mut others = pool.addresses();
            others.retain(|a| *a != addr);
            if let Some(p) = pool.take_first(&others, shared.cfg.peer_timeout)
                && self.ask_for_headers(p, HEADER_TURN).is_none()
            {
                failed.push(addr);
            }
        }
        let chain = self.chain.as_mut().unwrap();
        // answered by any later header: whoever sent it went on to the end of its own
        if self.more_after.is_some_and(|(_, h)| h < chain.tip_height()) {
            self.more_after = None;
        }
        self.headers_answered &= self.more_after.is_none();
        if let Some(store) = self.store.as_mut()
            && let Err(e) = store.save(chain)
        {
            eprintln!("[store] {e}");
        }
        self.shared.health.header_tip(chain.tip().hash());
        let snapshot = Arc::new(chain.clone());
        let start = self.start;
        let mut v = self.shared.v.write().unwrap();
        // Blocks a reorg replaced stop being served with the same write that publishes the new
        // chain, so no full-block check pairs an old block with the new chain's header
        // (`handle_reorg` drops them right after).
        while let Some(c) = v.checked_tip {
            let same = snapshot
                .get(c)
                .is_some_and(|hd| hd.hash() == v.blocks[(c - start) as usize].block.hash());
            if same {
                break;
            }
            v.checked_tip = (c > start).then(|| c - 1);
        }
        v.chain = Some(snapshot);
        Ok(())
    }

    /// One turn of header sync with `p`, which goes back to the pool unless it failed. Returns
    /// whether it has more on top of our tip, and how many headers we got further by per second of
    /// waiting for it.
    ///
    /// A peer with a competing branch always gets a whole [`HEADER_TURN`]: its branch has to
    /// overtake ours within a limited number of headers, so it must not fall behind the others.
    fn ask_for_headers(&mut self, mut p: Peer, turn: Duration) -> Option<(bool, f64)> {
        let shared = self.shared.clone();
        let chain = self.chain.as_mut()?;
        let (t0, waited) = (Instant::now(), p.waited_for_headers());
        let before = chain.tip_height();
        let mut r = sync_from_peer_for(&mut p, chain, turn);
        if turn < HEADER_TURN && matches!(&r, Ok(r) if r.unfinished_branch.is_some()) {
            r = sync_from_peer_for(&mut p, chain, HEADER_TURN);
        }
        if p.has_more_headers() {
            self.more_after = Some((p.addr, chain.tip_height()));
        } else if r.is_ok() && self.more_after.is_some_and(|(a, _)| a == p.addr) {
            self.more_after = None; // that was all it had
        }
        match r {
            Ok(r) => {
                shared.health.peer_answered(p.addr);
                self.headers_answered = true;
                let s = t0.elapsed().as_secs_f64();
                let further = chain.tip_height().saturating_sub(before);
                if r.added >= 1_000 {
                    eprintln!(
                        "[sync] {} headers from {} verified in {:.1} s",
                        r.added, p.addr, s
                    );
                }
                if let Some((fork, old)) = r.reorg {
                    eprintln!(
                        "[sync] reorg from {}: fork at {fork}, old tip {old}, new tip {}",
                        p.addr,
                        chain.tip_height()
                    );
                }
                if let Some((fork, n)) = r.unfinished_branch {
                    eprintln!(
                        "[sync] {} has another branch from {fork}, with less work than ours after {n} headers; the rest in the next round",
                        p.addr
                    );
                }
                if r.branch_limit {
                    eprintln!(
                        "[sync] WARNING: {} has another branch from {}, given up after {MAX_BRANCH_LEN} headers with less work than ours; its later headers were not looked at",
                        p.addr,
                        r.rejected_weaker_branch.unwrap_or_default()
                    );
                }
                let waited = p.waited_for_headers() - waited;
                shared.peers.put(p);
                Some((r.more, f64::from(further) / waited.as_secs_f64()))
            }
            Err(e) => {
                eprintln!("[sync] peer {} dropped: {e}", p.addr);
                shared.peers.drop_peer(p);
                None
            }
        }
    }

    /// Drops a stored block that failed the full-block check (and the blocks after it), so it
    /// is fetched from upstream again instead of failing every request that covers it.
    fn drop_bad_block(&mut self) -> Result<(), SyncError> {
        let start = self.start;
        let bad = {
            let mut v = self.shared.v.write().unwrap();
            match v.bad_block.take() {
                Some((h, cb))
                    if h >= start
                        && v.blocks
                            .get((h - start) as usize)
                            .is_some_and(|b| *b.block == cb) =>
                {
                    // A reorg lowers the tip because the chain changed; here only a copy of a
                    // block was wrong. In one step with the drop, so that no wallet is told the
                    // lower height as the newest block.
                    let before = v.checked_tip;
                    v.truncate(h - 1);
                    if v.checked_tip < before {
                        v.caught_up = false;
                        v.served_before = v.served_before.max(before);
                    }
                    Some(h)
                }
                _ => None,
            }
        };
        let Some(h) = bad else { return Ok(()) };
        eprintln!(
            "[sync] block {h} failed the full-block check: dropped from {h} on, fetching it again"
        );
        self.forget_disk_blocks_from(h);
        self.restore_history()
    }

    fn handle_reorg(&mut self) -> Result<(), SyncError> {
        let start = self.start;
        let chain = self.chain.as_ref().unwrap();
        let fork = {
            let v = self.shared.v.read().unwrap();
            let Some(tip) = v.store_tip() else {
                return Ok(());
            };
            let same = |h: u32| {
                chain
                    .get(h)
                    .is_some_and(|hd| hd.hash() == v.blocks[(h - start) as usize].block.hash())
            };
            if same(tip) {
                return Ok(());
            }
            let mut h = tip;
            while h >= start && !same(h) {
                if h == start {
                    break;
                }
                h -= 1;
            }
            if same(h) { h } else { start - 1 }
        };
        eprintln!("[sync] stored blocks replaced by a reorg above {fork}");
        self.shared.v.write().unwrap().truncate(fork);
        self.forget_disk_blocks_from(fork + 1);
        self.restore_history()
    }

    /// Starts the note trees and the history from the upstream tree state at activation - 1.
    fn ensure_history(&mut self) -> Result<(), SyncError> {
        if self.history.is_some() {
            return Ok(());
        }
        let a = self.start;
        // the copy in the block file gets exactly the checks an upstream answer gets
        let (ts, src) = match self.disk_tree.take() {
            Some(ts) => (ts, "data dir"),
            None => {
                let ts = self
                    .wait_upstream(self.client.clone().get_tree_state(BlockId {
                        height: (a - 1) as u64,
                        hash: vec![],
                    }))
                    .map_err(|e| no_answer(format!("upstream GetTreeState({}): {e}", a - 1)))?
                    .into_inner();
                (ts, "upstream")
            }
        };
        let chain = self.chain.as_ref().unwrap();
        let parent = display_hex(
            chain
                .get(a)
                .ok_or_else(|| internal("activation header missing"))?
                .prev_hash(),
        );
        let checked = if ts.network != "main" || ts.height != (a - 1) as u64 || ts.hash != parent {
            Err(format!(
                "{src} TreeState at {} does not name the parent of the verified activation block (network {}, height {}, hash {})",
                a - 1,
                ts.network,
                ts.height,
                ts.hash
            ))
        } else {
            EpochHistory::new_epoch(a, &ts.sapling_tree, &ts.orchard_tree, &ts.ironwood_tree)
                .map_err(|e| format!("{src} TreeState at {}: {e}", a - 1))
        };
        let h = match checked {
            Ok(h) => h,
            Err(e) => {
                if src == "data dir" {
                    // its blocks were built on it: drop the whole file
                    self.disk.clear();
                    if let Some(bf) = self.block_file.as_mut()
                        && let Err(e) = bf.clear()
                    {
                        eprintln!("[store] {e}");
                    }
                }
                return Err(rejected(e));
            }
        };
        self.marks = vec![h.mark()];
        self.history = Some(h);
        self.shared.v.write().unwrap().start_tree = Some(ts);
        Ok(())
    }

    /// Records the frontiers after the last appended block (see `marks`).
    fn push_mark(&mut self) {
        let Some(h) = self.history.as_ref() else {
            return;
        };
        let m = h.mark();
        if self.marks.last().is_some_and(|l| l.height() >= m.height()) {
            return;
        }
        self.marks.push(m);
        if self.marks.len() > RECENT_MARKS {
            let old = self.marks.len() - RECENT_MARKS;
            let mut kept: Vec<TreeMark> = Vec::with_capacity(self.marks.len());
            for m in self.marks.drain(..old) {
                if kept
                    .last()
                    .is_none_or(|k| k.height() / MARK_SPACING != m.height() / MARK_SPACING)
                {
                    kept.push(m);
                }
            }
            kept.append(&mut self.marks);
            self.marks = kept;
        }
    }

    /// Makes the history match the stored blocks again after blocks were dropped: restored
    /// from the newest mark at or below the store tip, appending again only the commitments of
    /// the blocks after it (the roots of earlier blocks are the stored ones, computed when they
    /// were appended); rebuilt from the start when no mark fits or the restore fails. Either way
    /// the result is the history of the stored blocks, which the next commitment check covers.
    fn restore_history(&mut self) -> Result<(), SyncError> {
        let t0 = Instant::now();
        let start = self.start;
        let restored = {
            let v = self.shared.v.read().unwrap();
            let tip = v.store_tip().unwrap_or(start - 1);
            self.marks.retain(|m| m.height() <= tip);
            let es = if tip < start {
                start
            } else {
                epoch_start(tip).max(start)
            };
            let chain = self.chain.as_ref().unwrap();
            match self.marks.iter().rev().find(|m| m.height() + 1 >= es) {
                Some(mark) if v.start_tree.is_some() => {
                    let leaves = (es..tip + 1).map(|x| {
                        let b = &v.blocks[(x - start) as usize];
                        (x, chain.get(x).unwrap(), b.block.open(), b.roots)
                    });
                    let from = mark.height();
                    EpochHistory::restore(es, mark, leaves)
                        .map(|h| (h, from, tip))
                        .map_err(|e| e.to_string())
                }
                _ => Err("no mark in this epoch".to_string()),
            }
        };
        match restored {
            Ok((h, from, tip)) => {
                self.history = Some(h);
                self.shared.v.write().unwrap().history_restores.0 += 1;
                eprintln!(
                    "[sync] history restored up to {tip} from the trees after {from} in {:.2} s",
                    t0.elapsed().as_secs_f64()
                );
                Ok(())
            }
            Err(e) => {
                eprintln!("[sync] history restore not possible ({e}); rebuilding from the start");
                self.shared.v.write().unwrap().history_restores.1 += 1;
                self.rebuild_history().map_err(|e| {
                    // The stored blocks were appended once already, so this is not expected.
                    // Blocks without a history must not stay: a new history would start below
                    // them, fail the next check, and upstream would be blamed. Start over.
                    self.shared.v.write().unwrap().truncate(start - 1);
                    self.shared.v.write().unwrap().start_tree = None;
                    self.disk.clear();
                    self.disk_witness.clear();
                    if let Some(bf) = self.block_file.as_mut()
                        && let Err(e) = bf.clear()
                    {
                        eprintln!("[store] {e}");
                    }
                    internal(format!(
                        "{}; stored blocks and starting tree state dropped, starting over",
                        e.msg
                    ))
                })
            }
        }
    }

    /// Rebuilds the history from the start tree and the stored blocks.
    fn rebuild_history(&mut self) -> Result<(), SyncError> {
        // on any error below there is no history (the old one no longer fits the blocks)
        self.history = None;
        self.marks.clear();
        let v = self.shared.v.read().unwrap();
        let Some(ts) = v.start_tree.clone() else {
            return Ok(());
        };
        let mut h = EpochHistory::new_epoch(
            self.start,
            &ts.sapling_tree,
            &ts.orchard_tree,
            &ts.ironwood_tree,
        )
        .map_err(|e| internal(e.to_string()))?;
        let chain = self.chain.as_ref().unwrap();
        let mut marks = vec![h.mark()];
        let mut i = 0;
        while i < v.blocks.len() {
            let height = self.start + i as u32;
            if h.at_epoch_end() {
                // the boundary was checked when these blocks were first stored
                h = h.next_epoch().map_err(|e| internal(e.to_string()))?;
                marks = vec![h.mark()];
            }
            let branch = branch_id_at(height);
            let mut open: Vec<(u32, CompactBlock)> = Vec::new();
            while i < v.blocks.len() && open.len() < 1000 {
                let x = self.start + i as u32;
                if branch_id_at(x) != branch {
                    break;
                }
                open.push((x, v.blocks[i].block.open()));
                i += 1;
            }
            let refs: Vec<(u32, &BlockHeader, &CompactBlock)> = open
                .iter()
                .map(|(x, cb)| (*x, chain.get(*x).unwrap(), cb))
                .collect();
            let (res, err) = h.append_many(&refs, verify_threads());
            if let Some(e) = err {
                let at = refs.get(res.len()).map_or(height, |r| r.0);
                return Err(internal(format!("rebuild at {at}: {e}")));
            }
            marks.push(h.mark());
        }
        drop(v);
        self.history = Some(h);
        for m in marks {
            self.marks.push(m);
        }
        Ok(())
    }

    /// Compares the first block of the range with its full block from a peer. Needed before
    /// anything is served, with or without `full_block_check`: the history fixes the trees
    /// after each block, and with them every block's note commitments, except where the first
    /// block's begin. A starting tree that already ends with the first commitment of that
    /// block, and the block without it, give the same trees from there on.
    ///
    /// `Ok(Err)`: the block differs (the compared fields are bound by the txids, so that is
    /// not the peer's doing). `Err`: no peer delivered the full block.
    fn check_first_block(&self) -> Result<zwitness_core::error::Result<()>, String> {
        let h = self.start;
        let cb = {
            let v = self.shared.v.read().unwrap();
            let b = v.blocks.first().ok_or("no first block stored")?;
            if b.full_checked {
                return Ok(Ok(())); // by its witness from the data dir
            }
            b.block.open()
        };
        let header = self
            .chain
            .as_ref()
            .and_then(|c| c.get_arc(h))
            .ok_or("no header of the first block")?;
        let mut tried: Vec<SocketAddr> = Vec::new();
        let mut last = String::from("no P2P peer available");
        for _ in 0..COMMITMENT_PEERS.max(self.shared.cfg.target_peers) {
            let Some(mut p) = self
                .shared
                .peers
                .take_first(&tried, Duration::from_secs(30))
            else {
                break;
            };
            tried.push(p.addr);
            let full = p
                .get_blocks(&[header.hash()])
                .and_then(|mut r| parse_full_block(&r.remove(0), h))
                .and_then(|fb| fb.verify_against(&header).map(|_| fb));
            match full {
                Ok(fb) => {
                    self.shared.peers.put(p);
                    return Ok(compare_compact(&cb, &fb));
                }
                Err(e) => {
                    last = format!("peer {}: full block {h}: {e}", p.addr);
                    self.shared.peers.drop_peer(p);
                }
            }
        }
        Err(format!("first block {h} not compared yet: {last}"))
    }

    /// Checks the header right after the last stored block against the history (and, before
    /// anything is served, the first block: [`Self::check_first_block`]).
    fn check_commitments(&mut self) -> Result<(), SyncError> {
        let chain = self.chain.as_ref().unwrap();
        let (tip, checked) = {
            let v = self.shared.v.read().unwrap();
            (v.store_tip(), v.checked_tip)
        };
        let Some(tip) = tip else { return Ok(()) };
        if checked == Some(tip) {
            return Ok(());
        }
        let Some(next) = chain.get(tip + 1) else {
            return Ok(());
        }; // wait for the next header
        let hash = next.hash();
        let history = self
            .history
            .as_ref()
            .ok_or_else(|| internal("history not started"))?;
        // The authDataRoot comes from a peer's copy of block tip + 1, and v5+ txids do not
        // cover auth data (signatures, proofs, scripts): a peer can send the right header and
        // txids with altered auth data. So a copy that makes the check pass settles it (no
        // peer can fake that: it takes a hashBlockCommitments preimage). A failing copy may be
        // such a forgery, so the stored blocks count as wrong only when the copy of every
        // connected peer fails (the "at least one honest peer" assumption of the header
        // sync), from at least two peers, or from the only connected one. Peers whose copy
        // fails while another peer's passes are dropped.
        let attempts = COMMITMENT_PEERS.max(self.shared.cfg.target_peers);
        let mut tried: Vec<SocketAddr> = Vec::new();
        let mut failed: Vec<Peer> = Vec::new();
        let mut last = String::from("no P2P peer available");
        let mut last_err = None;
        let mut passed = false;
        for _ in 0..attempts {
            let Some(mut p) = self
                .shared
                .peers
                .take_first_if_any(&tried, Duration::from_secs(30))
            else {
                break;
            };
            tried.push(p.addr);
            let adr = p
                .get_blocks(&[hash])
                .and_then(|mut r| parse_full_block(&r.remove(0), tip + 1))
                .and_then(|fb| fb.verify_against(next).map(|_| fb))
                .and_then(|fb| fb.auth_data_root());
            match adr.map(|adr| history.check_next_header(next, adr)) {
                Err(e) => {
                    last = format!("peer {}: full block {}: {e}", p.addr, tip + 1);
                    self.shared.peers.drop_peer(p);
                }
                Ok(Ok(())) => {
                    self.shared.peers.put(p);
                    passed = true;
                    break;
                }
                Ok(Err(e)) => {
                    last = format!("peer {}: {e}", p.addr);
                    last_err = Some(e);
                    failed.push(p);
                }
            }
            // peers held here must keep answering pings (Zebra closes a connection after 20 s)
            failed = self.shared.peers.service_held(failed);
        }
        let connected = self.shared.peers.connected();
        let verdict = if passed {
            Some(Ok(()))
        } else if !failed.is_empty()
            && failed.len() >= connected
            && (failed.len() >= 2 || connected <= 1)
        {
            Some(Err(if connected <= 1 {
                zwitness_core::Error::Mismatch {
                    height: tip + 1,
                    what: "hashBlockCommitments (note trees or history tree differ; one peer only)",
                }
            } else {
                last_err.expect("every failing copy sets it")
            }))
        } else {
            None
        };
        let n_failed = failed.len();
        for p in failed {
            if passed {
                eprintln!(
                    "[sync] peer {} sent block {} with auth data that fails the commitment check another peer's copy passes; dropped",
                    p.addr,
                    tip + 1
                );
                self.shared.peers.drop_peer(p);
            } else {
                self.shared.peers.put(p);
            }
        }
        let Some(verdict) = verdict else {
            let kind = if n_failed == 0 {
                ErrorKind::NoPeer
            } else {
                ErrorKind::CheckUnsettled
            };
            return Err(SyncError::new(
                kind,
                format!(
                    "commitment check of block {} not settled (no copy passed; {n_failed} of {connected} connected peers sent one that fails): {last}",
                    tip + 1
                ),
            ));
        };
        let (verdict, what) = match verdict {
            Ok(()) if checked.is_none() => (
                self.check_first_block()
                    .map_err(|e| SyncError::new(ErrorKind::NoPeer, e))?,
                format!("do not fit the P2P full block {}", self.start),
            ),
            v => (
                v,
                format!(
                    "do not give the commitments in block {} as every connected peer ({n_failed}) sent it",
                    tip + 1
                ),
            ),
        };
        match verdict {
            Ok(()) => {
                {
                    let mut v = self.shared.v.write().unwrap();
                    if checked.is_none() {
                        // the first blocks of a sync, or of one that starts over
                        v.caught_up = false;
                    }
                    v.checked_tip = Some(tip);
                }
                self.shared.health.served_advanced();
                Ok(())
            }
            Err(e) => {
                let back = checked.unwrap_or(self.start - 1);
                {
                    let mut v = self.shared.v.write().unwrap();
                    v.commitment_rejections += 1;
                    v.truncate(back);
                    if checked.is_none() {
                        v.start_tree = None;
                        v.start_rejections += 1;
                    }
                }
                // the same blocks (and tree state) may sit in the block file
                self.forget_disk_blocks_from(back + 1);
                if checked.is_none() {
                    if let Some(bf) = self.block_file.as_mut()
                        && let Err(e) = bf.clear()
                    {
                        eprintln!("[store] {e}");
                    }
                    self.history = None;
                    self.marks.clear();
                } else {
                    self.restore_history()?;
                }
                Err(rejected(format!(
                    "UPSTREAM DATA REJECTED: {e}. Blocks {}..={tip} (from upstream or the data dir), or the starting tree state, {what}; dropped, serving stays at {checked:?}",
                    back + 1
                )))
            }
        }
    }

    /// Fetches, verifies and stores new compact blocks up to the upstream tip or the block below
    /// the newest header, whichever is lower.
    /// Blocks read from the block file come first and get exactly the same checks.
    fn fetch_blocks(&mut self) -> Result<(), SyncError> {
        if !self.disk.blocks.is_empty() {
            self.store_from_disk()?;
        }
        let mut client = self.client.clone();
        let latest = self
            .wait_upstream(client.get_latest_block(ChainSpec {}))
            .map_err(|e| no_answer(format!("upstream GetLatestBlock: {e}")))?
            .into_inner();
        let info = self
            .wait_upstream(client.get_lightd_info(Empty {}))
            .map_err(|e| no_answer(format!("upstream GetLightdInfo: {e}")))?
            .into_inner();
        if info.chain_name != "main" {
            return Err(rejected(format!(
                "upstream serves chain {:?}, not mainnet",
                info.chain_name
            )));
        }
        let header_tip = self.chain.as_ref().unwrap().tip_height();
        // Blocks come from upstream only: when it lags, the proxy stays at its last verified
        // block (GetLightdInfo shows the header tip as the estimated height).
        let behind = header_tip.saturating_sub(latest.height as u32);
        if (behind >= BEHIND) != self.upstream_behind {
            self.upstream_behind = !self.upstream_behind;
            if self.upstream_behind {
                eprintln!(
                    "[sync] upstream tip {} is {behind} blocks behind the P2P header tip {header_tip}; blocks above it wait for upstream",
                    latest.height
                );
            } else {
                eprintln!("[sync] upstream caught up with the P2P header tip {header_tip}");
            }
        }
        // The newest block waits for the header after it, which commits to it. Stored now, it
        // would also hold up the blocks below it: the check covers the last stored block.
        let target = (latest.height as u32).min(header_tip - 1);
        let next = self
            .shared
            .v
            .read()
            .unwrap()
            .store_tip()
            .map_or(self.start, |t| t + 1);
        if target < next {
            return Ok(());
        }
        let mut pools = vec![1, 2, 3, 4];
        if info.pq_compact_support {
            pools.push(5);
        }
        let mut h = next;
        let mut t = Timing::default();
        while h <= target {
            let end = (h + 999).min(target);
            let range = BlockRange {
                start: Some(BlockId {
                    height: h as u64,
                    hash: vec![],
                }),
                end: Some(BlockId {
                    height: end as u64,
                    hash: vec![],
                }),
                pool_types: pools.clone(),
            };
            // Read at most the blocks asked for, and store them whenever STREAM_BATCH_BYTES
            // have arrived: a misbehaving upstream cannot make the proxy hold more than that.
            let first = h;
            let up_err = move |e: tonic::Status| {
                no_answer(format!("upstream GetBlockRange({first}..={end}): {e}"))
            };
            let t0 = Instant::now();
            let mut s = self
                .wait_upstream(client.get_block_range(range))
                .map_err(up_err)?
                .into_inner();
            t.download += t0.elapsed();
            loop {
                let t0 = Instant::now();
                let mut queue: VecDeque<CompactBlock> = VecDeque::new();
                let mut bytes = 0;
                let mut ended = false;
                let mut slow = false;
                // one limit for the whole batch, not per message: an upstream that sends a
                // block now and then must not keep the headers and the checks waiting
                let until = tokio::time::Instant::now() + self.shared.cfg.upstream_stall;
                while h + (queue.len() as u32) <= end && bytes < STREAM_BATCH_BYTES {
                    let next = self
                        .rt
                        .block_on(async { tokio::time::timeout_at(until, s.message()).await });
                    let Ok(next) = next else {
                        slow = true;
                        break;
                    };
                    match next.map_err(up_err)? {
                        Some(b) => {
                            bytes += prost::Message::encoded_len(&b);
                            queue.push_back(b);
                        }
                        None => {
                            ended = true;
                            break;
                        }
                    }
                }
                t.download += t0.elapsed();
                self.store_queue(&mut h, end, &mut queue, &[], Source::Upstream, &mut t)
                    .map_err(|s| match s {
                        StoreStop::Rejected(m) => rejected(m),
                        StoreStop::Other(e) => e,
                    })?;
                if slow && h <= end {
                    return Err(no_answer(format!(
                        "upstream GetBlockRange({first}..={end}) is slow: at {h} after {} s; the rest in the next round",
                        self.shared.cfg.upstream_stall.as_secs()
                    )));
                }
                if ended || h > end {
                    break;
                }
            }
            if h <= end {
                return Err(no_answer(format!(
                    "upstream GetBlockRange stopped early at {h} (asked up to {end})"
                )));
            }
            if t.blocks >= 20_000 || (h > target && t.blocks >= 1_000) {
                eprintln!(
                    "[sync] stored up to {}: {} blocks, upstream download {:.1} s, block checks {:.1} s, trees and history {:.1} s",
                    h - 1,
                    t.blocks,
                    t.download.as_secs_f64(),
                    t.verify.as_secs_f64(),
                    t.append.as_secs_f64()
                );
                t = Timing::default();
            }
        }
        Ok(())
    }

    /// Checks and stores the blocks read from the block file, in pieces of `disk_piece`, with the
    /// same code as blocks from upstream. A block that fails a check is cut from the file with
    /// everything after it; those heights then come from upstream.
    fn store_from_disk(&mut self) -> Result<(), SyncError> {
        let t_all = *self.disk_progress.1.get_or_insert_with(Instant::now);
        let mut t = Timing::default();
        loop {
            let next = self
                .shared
                .v
                .read()
                .unwrap()
                .store_tip()
                .map_or(self.start, |t| t + 1);
            let Some(first) = self.disk.blocks.front() else {
                break;
            };
            if first.open().height != next as u64 {
                // the queue no longer continues the stored blocks (a reorg or a failed check
                // dropped some); the rest comes from upstream
                self.disk.clear();
                self.disk_witness.clear();
                break;
            }
            // only heights below the newest header can be checked (see `fetch_blocks`)
            let room = self
                .chain
                .as_ref()
                .unwrap()
                .tip_height()
                .saturating_sub(next);
            let piece = self.shared.cfg.disk_piece.max(1);
            let take = self.disk.blocks.len().min(piece).min(room as usize);
            if take == 0 {
                self.disk.clear();
                self.disk_witness.clear();
                break;
            }
            let (packed, mut piece) = self.disk.next(take, (room as usize - take).min(piece));
            let end = next + take as u32 - 1;
            let mut h = next;
            let r = self.store_queue(&mut h, end, &mut piece, &packed, Source::Disk, &mut t);
            self.disk.stored((h - next) as usize);
            self.disk_progress.0 += (h - next) as u64;
            match r {
                Ok(()) => {}
                Err(StoreStop::Rejected(m)) => {
                    self.forget_disk_blocks_from(h);
                    return Err(rejected(format!(
                        "{m}; from here on blocks come from upstream"
                    )));
                }
                Err(StoreStop::Other(m)) => {
                    // the rest is tried again next round
                    return Err(m);
                }
            }
            if t.blocks >= 20_000 || (self.disk.blocks.is_empty() && t.blocks >= 1_000) {
                eprintln!(
                    "[store] checked again up to {}: {} blocks from the data dir, block checks {:.1} s, trees and history {:.1} s",
                    h - 1,
                    t.blocks,
                    t.verify.as_secs_f64(),
                    t.append.as_secs_f64()
                );
                t = Timing::default();
            }
        }
        let (stored, _) = std::mem::take(&mut self.disk_progress);
        if stored > 0 {
            let (used, failed) = std::mem::take(&mut self.witness_used);
            eprintln!(
                "[store] {stored} blocks from the data dir checked and stored in {:.1} s; {used} of them full-block checked by their witness{}",
                t_all.elapsed().as_secs_f64(),
                if failed > 0 {
                    format!(" ({failed} witnesses did not fit their block)")
                } else {
                    String::new()
                }
            );
        }
        if self.disk.blocks.is_empty() {
            self.disk_witness = HashMap::new();
        }
        Ok(())
    }

    /// Checks the blocks in `queue` against their headers (heights `*h..=end`), appends them
    /// to the note trees and the history, and stores them. Stops at the first block that fails;
    /// the blocks before it are stored and `*h` is left at the failing height. Blocks still in
    /// `queue` afterwards were not stored. `packed`: the blocks of `queue` as they are kept, if
    /// they already are.
    fn store_queue(
        &mut self,
        h: &mut u32,
        end: u32,
        queue: &mut VecDeque<CompactBlock>,
        packed: &[Arc<PackedBlock>],
        src: Source,
        t: &mut Timing,
    ) -> Result<(), StoreStop> {
        let more = |h: u32| match src {
            Source::Upstream => format!("upstream sent more blocks than asked for ({h}..={end})"),
            Source::Disk => format!("more data dir blocks than heights ({h}..={end})"),
        };
        let mut batch = Vec::with_capacity(queue.len());
        let mut packed = packed.iter();
        let mut failure = None;
        let mut tree_suspect = false;
        while !queue.is_empty() && failure.is_none() {
            if *h > end {
                failure = Some(more(*h));
                break;
            }
            if self.history.as_ref().unwrap().at_epoch_end() {
                // Block h activates a network upgrade and commits to the whole epoch that
                // ends at h - 1 (zips#1420): store what we have, check that commitment with
                // the ending epoch's history, and only then start the next epoch.
                {
                    let mut v = self.shared.v.write().unwrap();
                    for (b, cb) in batch.drain(..) {
                        v.push(b, &cb);
                    }
                }
                self.check_commitments().map_err(StoreStop::Other)?;
                if self.shared.v.read().unwrap().checked_tip != Some(*h - 1) {
                    return Err(StoreStop::Other(internal(format!(
                        "epoch ending at {} is not checked yet",
                        *h - 1
                    ))));
                }
                let next = self
                    .history
                    .as_ref()
                    .unwrap()
                    .next_epoch()
                    .map_err(|e| StoreStop::Other(internal(e.to_string())))?;
                eprintln!(
                    "[sync] epoch ending at {} matches the commitment in activation block {}; next epoch starts",
                    *h - 1,
                    *h
                );
                self.marks = vec![next.mark()];
                self.history = Some(next);
            }
            // The blocks of this epoch: each is checked against its header, then they are
            // added to the trees and the history together (roots on several threads).
            let branch = branch_id_at(*h);
            let t1 = Instant::now();
            let mut run: Vec<CheckedBlock> = Vec::new();
            let mut bad = None;
            while let Some(cb) = queue.pop_front() {
                let x = *h + run.len() as u32;
                if x > end {
                    bad = Some(more(*h));
                    break;
                }
                if branch_id_at(x) != branch {
                    queue.push_front(cb);
                    break;
                }
                let header = self.chain.as_ref().unwrap().get_arc(x).unwrap();
                match verify_compact_block(&cb, &header, x) {
                    Ok(txids) => run.push((x, header, cb, txids)),
                    Err(e) => {
                        bad = Some(format!("{} at {x}: {e}", src.rejected()));
                        break;
                    }
                }
            }
            t.verify += t1.elapsed();
            let t2 = Instant::now();
            let refs: Vec<(u32, &BlockHeader, &CompactBlock)> = run
                .iter()
                .map(|(x, hd, cb, _)| (*x, hd.as_ref(), cb))
                .collect();
            let (res, err) = self
                .history
                .as_mut()
                .unwrap()
                .append_many(&refs, verify_threads());
            drop(refs);
            t.append += t2.elapsed();
            if err.is_none() && !res.is_empty() {
                self.push_mark();
            }
            for ((x, _, cb, txids), r) in run.into_iter().zip(res) {
                // A block from the data dir whose witness reproduces every txid from its
                // compact fields: the same fields `compare_compact` checks are bound by the
                // txids, which `verify_compact_block` tied to the header.
                let by_witness = src == Source::Disk
                    && self.disk_witness.remove(&x).is_some_and(|w| {
                        let ok = check_block_witness(&cb, x, &w).is_ok();
                        if ok {
                            self.witness_used.0 += 1;
                        } else {
                            self.witness_used.1 += 1;
                        }
                        ok
                    });
                let block = packed.next().cloned().unwrap_or_else(|| {
                    Arc::new(PackedBlock::new(&cb).expect("the hash was compared"))
                });
                let b = StoredBlock {
                    block,
                    txids,
                    roots: r.roots,
                    sizes: (r.sizes.0 as u32, r.sizes.1 as u32, r.sizes.2 as u32),
                    full_checked: by_witness,
                    subtrees: r.completed,
                };
                batch.push((b, cb));
                t.blocks += 1;
                *h = x + 1;
            }
            if let Some(e) = err {
                failure = Some(format!("{} at {}: {e}", src.rejected(), *h));
                // the trees may be ahead of the history: rebuild after storing the batch
                self.history = None;
                // the first block does not fit the starting tree state: the tree state is as
                // suspect as the block
                tree_suspect = *h == self.start;
            } else if bad.is_some() {
                failure = bad;
            }
        }
        {
            let mut v = self.shared.v.write().unwrap();
            for (b, cb) in batch {
                v.push(b, &cb);
            }
        }
        if let Some(f) = failure {
            if tree_suspect {
                // Nothing is stored yet. Start again from a fresh tree state from upstream in
                // the next round (a copy in the block file goes with its blocks).
                {
                    let mut v = self.shared.v.write().unwrap();
                    v.start_tree = None;
                    v.start_rejections += 1;
                }
                self.marks.clear();
                self.disk.clear();
                self.disk_witness.clear();
                if let Some(bf) = self.block_file.as_mut()
                    && let Err(e) = bf.clear()
                {
                    eprintln!("[store] {e}");
                }
                return Err(StoreStop::Rejected(format!(
                    "{f}; the starting tree state is dropped too"
                )));
            }
            if self.history.is_none() {
                self.restore_history().map_err(StoreStop::Other)?;
            }
            return Err(StoreStop::Rejected(f));
        }
        Ok(())
    }
}

/// Where the time of storing blocks goes (logged during the first sync).
#[derive(Default)]
struct Timing {
    download: Duration,
    verify: Duration,
    append: Duration,
    blocks: u64,
}

/// A compact block that passed `verify_compact_block`: height, header, block, txids.
type CheckedBlock = (u32, Arc<BlockHeader>, CompactBlock, Vec<[u8; 32]>);

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::Write;
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::Duration;

    use zwitness_core::chain::HeaderChain;
    use zwitness_core::compact::CompactBlock;
    use zwitness_core::daa::CONTEXT_LEN;
    use zwitness_core::header::BlockHeader;
    use zwitness_p2p::codec;

    use super::{DiskBlocks, Opener, PackedBlock, Syncer, caught_up, open};
    use crate::state::Shared;
    use crate::{Config, PeerSource, Start, connect_upstream_with};

    /// 785 mainnet headers from the NU8 activation block on.
    fn real() -> Vec<BlockHeader> {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../zwitness-core/tests/fixtures"
        );
        ["headers_long.bin", "headers_more.bin"]
            .iter()
            .flat_map(|f| {
                let b = std::fs::read(format!("{dir}/{f}")).unwrap();
                let hs = b.chunks(1487).map(|c| BlockHeader::parse(c).unwrap());
                hs.collect::<Vec<_>>()
            })
            .collect()
    }

    /// Sends real headers to one connection, each answer after `wait`, the handshake too.
    /// `first` runs before the first answer.
    fn send_headers(
        l: TcpListener,
        wait: Duration,
        asked: Arc<AtomicUsize>,
        first: impl Fn() + Send + 'static,
    ) {
        let n = asked.clone();
        send_up_to(785, l, wait, asked, move |cmd| {
            if cmd == "getheaders" && n.load(SeqCst) == 1 {
                first();
            }
        });
    }

    /// Like [`send_headers`], with only the first `n` headers. `before` runs before each answer.
    fn send_up_to(
        n: usize,
        l: TcpListener,
        wait: Duration,
        asked: Arc<AtomicUsize>,
        before: impl Fn(&str) + Send + 'static,
    ) {
        thread::spawn(move || {
            let mut hs = real();
            hs.truncate(n);
            let at: HashMap<[u8; 32], usize> = hs.iter().map(|h| h.hash()).zip(1..).collect();
            let mut s: TcpStream = l.accept().unwrap().0;
            while let Ok(Ok((cmd, p))) = codec::read_message(&mut s) {
                if cmd == "getheaders" {
                    asked.fetch_add(1, SeqCst);
                }
                before(&cmd);
                let answer = match cmd.as_str() {
                    "version" => {
                        let v = codec::version_payload(7, 1_800_000_000, "/fake:0/", 3_685_784);
                        [codec::encode("version", &v), codec::encode("verack", &[])].concat()
                    }
                    "getheaders" => {
                        // version, count, then the locator, newest first
                        let from = p[5..5 + 32 * p[4] as usize]
                            .chunks(32)
                            .find_map(|h| at.get(h).copied())
                            .unwrap_or(0);
                        let some = &hs[from..(from + 160).min(hs.len())];
                        let mut out = vec![some.len() as u8];
                        for h in some {
                            out.extend_from_slice(h.raw());
                            out.push(0);
                        }
                        codec::encode("headers", &out)
                    }
                    _ => continue,
                };
                thread::sleep(wait);
                if s.write_all(&answer).is_err() {
                    return;
                }
            }
        });
    }

    fn listen() -> (TcpListener, SocketAddr) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        (l, a)
    }

    /// The header sync of `s`; the height it ends at. `released` becomes true when it waits for
    /// its search although nobody has more, or when it has ended.
    fn end_of_headers(s: &mut Syncer, released: &AtomicBool) -> u32 {
        let (waits, done) = (s.waits.clone(), AtomicBool::new(false));
        let r = thread::scope(|t| {
            t.spawn(|| {
                while waits.load(SeqCst) == 0 && !done.load(SeqCst) {
                    thread::sleep(Duration::from_millis(1));
                }
                released.store(true, SeqCst);
            });
            let r = s.sync_headers();
            done.store(true, SeqCst);
            r
        });
        r.map_err(|e| e.msg).unwrap();
        s.chain.as_ref().unwrap().tip_height()
    }

    /// A peer with 311 headers, and one with all 785 that answers the handshake when `released`
    /// is true, after it has said on the channel that it was asked for it.
    fn short_and_late(released: &Arc<AtomicBool>) -> (Vec<SocketAddr>, mpsc::Receiver<()>) {
        let ((short, a), (long, b)) = (listen(), listen());
        send_up_to(311, short, Duration::ZERO, Arc::default(), |_| ());
        let (tx, rx) = mpsc::channel();
        let released = released.clone();
        send_up_to(785, long, Duration::ZERO, Arc::default(), move |cmd| {
            if cmd == "version" {
                let _ = tx.send(());
                while !released.load(SeqCst) {
                    thread::sleep(Duration::from_millis(1));
                }
            }
        });
        (vec![a, b], rx)
    }

    /// A syncer with these peers and an upstream that is never asked.
    fn syncer(rt: &tokio::runtime::Runtime, peers: Vec<SocketAddr>) -> Syncer {
        syncer_with(rt, peers, Duration::from_secs(10))
    }

    fn syncer_with(
        rt: &tokio::runtime::Runtime,
        peers: Vec<SocketAddr>,
        peer_timeout: Duration,
    ) -> Syncer {
        let (_l, up) = listen();
        let mut cfg = Config::mainnet(&format!("http://{up}"), Start::Nu8);
        cfg.target_peers = peers.len();
        cfg.peers = PeerSource::Fixed(peers);
        cfg.poll = Duration::ZERO;
        cfg.peer_timeout = peer_timeout;
        let client = rt
            .block_on(connect_upstream_with(&cfg.upstream, Duration::from_secs(1)))
            .unwrap();
        Syncer::new(Shared::new(cfg), rt.handle().clone(), client)
    }

    #[test]
    fn slow_peers_do_not_get_the_long_turns() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        // the pool gives out the peer that connected last first: the slow one
        let waits = [0, 1_000];
        let (ls, addrs): (Vec<_>, Vec<_>) = waits.iter().map(|_| listen()).unzip();
        let asked: [Arc<AtomicUsize>; 2] = Default::default();
        for ((l, ms), a) in ls.into_iter().zip(waits).zip(&asked) {
            send_headers(l, Duration::from_millis(ms), a.clone(), || ());
        }
        let mut s = syncer(&rt, addrs);
        s.shared.peers.refill(); // both are connected before the sync begins
        s.sync_headers().map_err(|e| e.msg).unwrap();
        assert_eq!(s.chain.unwrap().tip_height(), 3_685_784);
        // Five answers have headers: the one the chain begins with, one from each peer, and two
        // from the fastest. In the last pass both say that there is no more.
        let n = asked[1].load(SeqCst);
        assert!((2..=3).contains(&n), "the slow peer was asked {n} times");
    }

    #[test]
    fn the_first_question_does_not_wait_for_a_silent_address() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (ready, a) = listen();
        let (silent, b) = listen();
        let (tx, rx) = mpsc::channel();
        send_headers(ready, Duration::ZERO, Arc::default(), move || {
            let _ = tx.send(());
        });
        // takes the connection and says nothing until the other peer was asked for headers. The
        // proxy itself would give up on it after 10 s
        let silent = thread::spawn(move || {
            let _held = silent.accept().unwrap();
            rx.recv_timeout(Duration::from_secs(8)).is_ok()
        });
        let mut s = syncer(&rt, vec![a, b]);
        s.sync_headers().map_err(|e| e.msg).unwrap();
        assert_eq!(s.chain.unwrap().tip_height(), 3_685_784);
        assert!(silent.join().unwrap(), "no question while one was silent");
    }

    /// One peer alone does not say where the headers end while others are still connecting.
    #[test]
    fn headers_do_not_end_before_the_first_search_has_ended() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let released: Arc<AtomicBool> = Arc::default();
        let (peers, _) = short_and_late(&released);
        let mut s = syncer(&rt, peers);
        assert_eq!(end_of_headers(&mut s, &released), 3_685_784);
    }

    /// The same when the search began before, for somebody else.
    #[test]
    fn headers_do_not_end_before_an_earlier_search_has_ended() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let released: Arc<AtomicBool> = Arc::default();
        let (peers, asked) = short_and_late(&released);
        let mut s = syncer(&rt, peers);
        let shared = s.shared.clone();
        let earlier = thread::spawn(move || shared.peers.refill_except(&[]));
        asked.recv().unwrap();
        while s.shared.peers.connected() == 0 {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(end_of_headers(&mut s, &released), 3_685_784);
        assert_eq!(earlier.join().unwrap(), 2);
    }

    /// A search that brings nobody ends the round, and the next round begins another one.
    #[test]
    fn a_sync_without_peers_ends_and_the_next_one_finds_them() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (l, a) = listen();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            drop(l.accept().unwrap()); // no handshake
            send_headers(l, Duration::ZERO, Arc::default(), || ());
            tx.send(()).unwrap();
        });
        let mut s = syncer(&rt, vec![a]);
        assert!(s.sync_headers().is_err());
        rx.recv().unwrap();
        assert_eq!(end_of_headers(&mut s, &AtomicBool::new(false)), 3_685_784);
    }

    /// A full-block check can use a peer for longer than the header sync waits for it.
    #[test]
    fn a_peer_in_use_elsewhere_does_not_keep_the_header_sync_going() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let ((good, a), (busy, b), (_silent, c)) = (listen(), listen(), listen());
        send_headers(good, Duration::ZERO, Arc::default(), || ());
        send_headers(busy, Duration::ZERO, Arc::default(), || ());
        let mut s = syncer_with(&rt, vec![a, b, c], Duration::from_secs(2));
        let shared = s.shared.clone();
        shared.peers.refill();
        let _held = shared.peers.take_except(&[a], Duration::ZERO).unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || tx.send(s.sync_headers().is_ok()));
        assert_eq!(rx.recv_timeout(Duration::from_secs(30)), Ok(true));
    }

    #[test]
    fn a_useless_first_peer_leaves_the_checkpoint_to_the_next_one() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let ((useless, a), (good, b)) = (listen(), listen());
        let asked: Arc<AtomicUsize> = Arc::default();
        send_up_to(0, useless, Duration::ZERO, asked.clone(), |_| ());
        send_up_to(785, good, Duration::ZERO, Arc::default(), move |cmd| {
            while cmd == "version" && asked.load(SeqCst) < 1 {
                thread::sleep(Duration::from_millis(5));
            }
            if cmd == "version" {
                thread::sleep(Duration::from_millis(1_500));
            }
        });
        let mut s = syncer(&rt, vec![a, b]);
        s.sync_headers().map_err(|e| e.msg).unwrap();
        assert_eq!(s.chain.unwrap().tip_height(), 3_685_784);
    }

    #[test]
    fn a_long_header_sync_takes_in_peers_that_come_later() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (slow, a) = listen();
        // refuses connections until the slow peer is asked for the first time
        let (closed, b) = listen();
        drop(closed);
        let late = Arc::new(AtomicUsize::new(0));
        let l = late.clone();
        send_headers(
            slow,
            Duration::from_millis(200),
            Arc::default(),
            move || {
                send_headers(
                    TcpListener::bind(b).unwrap(),
                    Duration::ZERO,
                    l.clone(),
                    || (),
                );
            },
        );
        let mut s = syncer(&rt, vec![a, b]);
        s.sync_headers().map_err(|e| e.msg).unwrap();
        assert_eq!(s.chain.as_ref().unwrap().tip_height(), 3_685_784);
        assert!(late.load(SeqCst) > 0);
        assert_eq!(s.shared.peers.connected(), 2);
    }

    #[test]
    fn a_peer_that_failed_is_not_looked_for_again_in_the_same_sync() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (good, a) = listen();
        send_headers(good, Duration::from_millis(100), Arc::default(), || ());
        let (bad, b) = listen();
        let connected = Arc::new(AtomicUsize::new(0));
        let n = connected.clone();
        thread::spawn(move || {
            // ends each connection when it is asked for headers
            for s in bad.incoming() {
                n.fetch_add(1, SeqCst);
                let mut s = s.unwrap();
                while let Ok(Ok((cmd, _))) = codec::read_message(&mut s) {
                    if cmd == "getheaders" {
                        break;
                    }
                    if cmd == "version" {
                        let v = codec::version_payload(7, 1_800_000_000, "/fake:0/", 3_685_784);
                        s.write_all(&codec::encode("version", &v)).unwrap();
                        s.write_all(&codec::encode("verack", &[])).unwrap();
                    }
                }
            }
        });
        let mut s = syncer(&rt, vec![a, b]);
        s.sync_headers().map_err(|e| e.msg).unwrap();
        assert_eq!(s.chain.as_ref().unwrap().tip_height(), 3_685_784);
        assert_eq!(connected.load(SeqCst), 1);
        // the next round tries it again
        s.sync_headers().map_err(|e| e.msg).unwrap();
        assert_eq!(connected.load(SeqCst), 2);
    }

    /// Between two questions the pool can return its idle peers in another order.
    #[test]
    fn each_pass_asks_every_peer_once() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let (ls, addrs): (Vec<_>, Vec<_>) = (0..4).map(|_| listen()).unzip();
        let asked: [Arc<AtomicUsize>; 4] = Default::default();
        for (l, a) in ls.into_iter().zip(&asked) {
            send_headers(l, Duration::from_millis(30), a.clone(), || ());
        }
        let mut s = syncer(&rt, addrs);
        s.sync_headers().map_err(|e| e.msg).unwrap();
        let shared = s.shared.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let end = stop.clone();
        let shuffle = thread::spawn(move || {
            while !end.load(SeqCst) {
                shared.peers.keepalive();
            }
        });
        let count = || asked.each_ref().map(|a| a.load(SeqCst));
        for _ in 0..10 {
            // nobody has more: one pass
            let before = count();
            s.sync_headers().map_err(|e| e.msg).unwrap();
            assert_eq!(count(), before.map(|n| n + 1));
        }
        stop.store(true, SeqCst);
        shuffle.join().unwrap();
    }

    /// A peer with another branch is not held to one question a pass: its branch must overtake
    /// ours within `MAX_BRANCH_LEN` headers, and ours goes on meanwhile.
    #[test]
    fn a_peer_with_another_branch_gets_a_whole_turn() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let hs = real();
        let cp = Config::mainnet("http://127.0.0.1:1", Start::Nu8).checkpoint;
        let mut chain =
            HeaderChain::from_checkpoint(cp.height, cp.hash, hs[..CONTEXT_LEN].to_vec()).unwrap();
        // as much work per header as mainnet has, and longer than what one answer brings
        for i in 0..200u32 {
            let mut raw = hs[CONTEXT_LEN].raw().to_vec();
            raw[4..36].copy_from_slice(&chain.tip().hash());
            raw[108..112].copy_from_slice(&i.to_le_bytes());
            chain.push_unchecked(BlockHeader::parse(&raw).unwrap());
        }
        let (l, a) = listen();
        let asked = Arc::new(AtomicUsize::new(0));
        send_headers(l, Duration::ZERO, asked.clone(), || ());
        let mut s = syncer(&rt, vec![a]);
        s.chain = Some(chain);
        s.shared.peers.refill();
        let p = s.shared.peers.take(Duration::from_secs(5)).unwrap();
        s.ask_for_headers(p, Duration::ZERO).unwrap();
        let hash = |c: &HeaderChain| c.get(cp.height + 1).unwrap().hash();
        assert_eq!(hash(s.chain.as_ref().unwrap()), hs[CONTEXT_LEN].hash());
        assert!(asked.load(SeqCst) > 1);
    }

    #[test]
    fn caught_up_needs_answers_of_this_round() {
        let (low, top) = (Some(50), Some(99));
        // everything offered is stored and checked: at the headers, or at a lower upstream tip
        assert!(caught_up(true, true, top, top, 100, None));
        assert!(caught_up(true, true, low, low, 100, None));
        // after a rejected block: not below the height served before, whatever upstream names,
        // unless the headers now end there (a reorg to fewer blocks)
        assert!(!caught_up(true, true, low, low, 100, Some(51)));
        assert!(caught_up(true, true, low, low, 100, Some(50)));
        assert!(caught_up(true, true, low, low, 51, Some(80)));
        // upstream did not answer, but the headers show that nothing is missing
        assert!(caught_up(true, false, top, top, 100, None));
        // upstream failed on the way
        assert!(!caught_up(true, false, low, low, 100, None));
        // blocks above the checked ones are stored and not checked yet
        assert!(!caught_up(true, true, top, low, 100, None));
        // no peer answered: the header tip may be as old as the last run
        assert!(!caught_up(false, true, top, top, 100, None));
        assert!(!caught_up(false, false, top, top, 100, None));
        // nothing checked
        assert!(!caught_up(true, true, None, None, 100, None));
        assert!(!caught_up(true, true, top, None, 100, None));
    }

    /// Blocks from disk come piece by piece and stay queued until they are stored, also when only
    /// a part of a piece was.
    #[test]
    fn blocks_from_disk_stay_queued_until_they_are_stored() {
        let block = |h: u64| CompactBlock {
            height: h,
            hash: vec![h as u8; 32],
            ..Default::default()
        };
        let packed = (0..12).map(|h| Arc::new(PackedBlock::new(&block(h)).unwrap()));
        let mut disk = DiskBlocks {
            blocks: packed.collect(),
            opener: None,
        };
        // asked for, blocks that come, blocks opened ahead, stored of them
        for (n, then, comes, ahead, stored) in [
            (4, 4, 0..4, 4..8, 4),
            (4, 4, 4..8, 8..12, 1),
            (4, 1, 5..9, 9..10, 4),
            (3, 0, 9..12, 0..0, 3),
            (1, 1, 0..0, 0..0, 0),
        ] {
            let (packed, open) = disk.next(n, then);
            assert_eq!(open, comes.clone().map(block).collect::<Vec<_>>());
            assert!(packed.iter().map(|b| b.open()).eq(comes.map(block)));
            let a = disk.opener.iter().flat_map(|o| &o.ahead).flatten();
            assert!(a.map(|b| b.open()).eq(ahead.map(block)));
            disk.stored(stored);
        }
        // everything was dropped meanwhile
        disk.stored(5);
        assert!(disk.blocks.is_empty());
    }

    // only so that a mistake cannot make a test wait forever
    const LIMIT: Duration = Duration::from_secs(20);

    fn until(what: &str, f: impl Fn() -> bool) {
        let end = std::time::Instant::now() + LIMIT;
        while !f() {
            assert!(std::time::Instant::now() < end, "never {what}");
            thread::yield_now();
        }
    }

    /// Nine blocks, whose hashes begin with `tag`.
    fn nine_blocks(tag: u8) -> Vec<Arc<PackedBlock>> {
        (0..9u64)
            .map(|h| CompactBlock {
                height: h,
                hash: [vec![tag], vec![h as u8; 31]].concat(),
                ..Default::default()
            })
            .map(|b| Arc::new(PackedBlock::new(&b).unwrap()))
            .collect()
    }

    /// How many hold each block, apart from `all`.
    fn held(all: &[Arc<PackedBlock>]) -> Vec<usize> {
        all.iter().map(|b| Arc::strong_count(b) - 1).collect()
    }

    /// An opener that says when it begins with a piece, and opens it when it is let go. Once its
    /// thread has ended, the receiver is disconnected.
    fn gated_opener() -> (Opener, mpsc::Receiver<usize>, mpsc::Sender<()>) {
        let (begins, began) = mpsc::channel();
        let (go, may_go) = mpsc::channel();
        let opener = Opener::start(move |blocks| {
            begins.send(blocks.len()).unwrap();
            may_go.recv_timeout(LIMIT).expect("was let go");
            open(blocks)
        });
        (opener, began, go)
    }

    fn assert_ended(began: &mpsc::Receiver<usize>) {
        let gone = began.recv_timeout(LIMIT);
        assert_eq!(gone, Err(mpsc::RecvTimeoutError::Disconnected));
    }

    /// A dropped queue holds none of its blocks, also not those opened ahead: at once if their
    /// answer waits. If the thread is still at work, it holds them until it is through. It ends
    /// in both cases.
    #[test]
    fn a_dropped_queue_gives_up_its_blocks() {
        for ready in [true, false] {
            let all = nine_blocks(1);
            let (opener, began, go) = gated_opener();
            let mut disk = DiskBlocks {
                blocks: all.iter().cloned().collect(),
                opener: Some(opener),
            };
            drop(disk.next(3, 3));
            // the thread has begun and waits: it, the queue and `ahead` hold the three
            assert_eq!(began.recv_timeout(LIMIT), Ok(3));
            assert_eq!(held(&all), [1, 1, 1, 3, 3, 3, 1, 1, 1]);
            if ready {
                go.send(()).unwrap();
                // the thread lets go of a piece after it has sent the answer
                until("opened", || held(&all) == [1, 1, 1, 2, 2, 2, 1, 1, 1]);
                disk.clear();
            } else {
                disk.clear();
                let left = [0, 0, 0, 1, 1, 1, 0, 0, 0];
                assert_eq!(held(&all), left, "thread at work");
                go.send(()).unwrap();
                until("given up", || held(&all) == [0; 9]);
            }
            assert!(disk.blocks.is_empty() && disk.opener.is_none());
            assert_eq!(held(&all), [0; 9], "ready: {ready}");
            assert_ended(&began);
        }
    }

    /// The same thread opens piece after piece. It ends with the last one, or without any.
    #[test]
    fn one_thread_opens_all_pieces_and_ends() {
        let all = nine_blocks(1);
        let (opener, began, go) = gated_opener();
        let mut disk = DiskBlocks {
            blocks: all.iter().cloned().collect(),
            opener: Some(opener),
        };
        for (then, comes) in [(3, 0..3), (3, 3..6), (0, 6..9)] {
            let (_, blocks) = disk.next(3, then);
            assert!(blocks.iter().map(|b| b.height).eq(comes));
            disk.stored(3);
            if then > 0 {
                assert_eq!(began.recv_timeout(LIMIT), Ok(then));
                go.send(()).unwrap();
            }
        }
        assert!(disk.opener.is_none());
        assert_ended(&began);
        assert_eq!(held(&all), [0; 9]);

        let (opener, began, _go) = gated_opener();
        drop(opener);
        assert_ended(&began);
    }

    /// What was opened for a dropped queue never comes out of the next one, whether the answer
    /// was there already or came later.
    #[test]
    fn an_old_answer_does_not_reach_a_new_queue() {
        for ready in [true, false] {
            let (old, new) = (nine_blocks(1), nine_blocks(2));
            let (opener, began, go) = gated_opener();
            let mut disk = DiskBlocks {
                blocks: old.iter().cloned().collect(),
                opener: Some(opener),
            };
            drop(disk.next(3, 3));
            assert_eq!(began.recv_timeout(LIMIT), Ok(3));
            if ready {
                go.send(()).unwrap();
                until("opened", || held(&old) == [1, 1, 1, 2, 2, 2, 1, 1, 1]);
            }
            disk.clear();
            disk.blocks = new.iter().cloned().collect();
            for (then, comes) in [(3, 0..3), (3, 3..6), (0, 6..9)] {
                let (packed, blocks) = disk.next(3, then);
                assert_eq!(blocks, open(&new[comes.clone()]), "ready: {ready}");
                assert!(
                    packed
                        .iter()
                        .zip(&new[comes])
                        .all(|(a, b)| Arc::ptr_eq(a, b))
                );
                disk.stored(3);
                let _ = go.send(()); // the old thread is through only now, if it was at work
            }
            assert_ended(&began);
        }
    }

    /// If the thread is lost, the next piece fails. It is not waited for.
    #[test]
    fn a_lost_opener_is_noticed() {
        let mut disk = DiskBlocks {
            blocks: nine_blocks(1).into(),
            opener: Some(Opener::start(|_| panic!("made for this test"))),
        };
        drop(disk.next(3, 3));
        disk.stored(3);
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let next = std::panic::AssertUnwindSafe(|| drop(disk.next(3, 3)));
            tx.send(std::panic::catch_unwind(next).is_err())
        });
        assert_eq!(rx.recv_timeout(LIMIT), Ok(true));
    }
}

//! Verified data kept on disk, so a restart does not download it again: the header chain
//! ([`HeaderFile`]) and the stored compact blocks with their starting tree state
//! ([`BlockFile`]).
//!
//! Neither file is trusted. On load every header is checked again exactly as when it came
//! from a peer (hash links back to the checkpoint, Equihash, difficulty rules; see
//! `HeaderChain`), and every block goes through the same checks as a block from upstream (see
//! `syncer`). A damaged or edited file therefore loses its bad tail; it cannot add a header or
//! a block the proxy would not accept from the network. Peers can still replace the loaded
//! chain with a branch of more work, as usual.
//!
//! Header file layout: 16-byte magic, checkpoint height (u32 LE), checkpoint hash (32 bytes,
//! protocol order), then the raw 1487-byte headers from the first context header up, one after
//! the other. A partial last record (a crash while writing) is ignored and cut off.
//!
//! Block file layout: 16-byte magic, first height (u32 LE), then records of a u32 LE length and
//! that many bytes of protobuf: first the upstream `TreeState` at first height - 1, then one
//! `CompactBlock` per height from the first height up. Only blocks covered by a checked
//! `hashBlockCommitments` are written.
//!
//! Witness file ([`WitnessFile`]): the transaction digest witnesses of blocks that passed the
//! full-block check (see `zwitness_core::txwitness`), so that a restart can repeat that check
//! without fetching the full blocks again. Layout: 16-byte magic, first height (u32 LE), then
//! records of a u32 LE length and that many bytes: height (u32 LE), block hash (32 bytes,
//! protocol order), encoded witnesses. A witness is only used for the block with that hash, and
//! only after `check_block_witness` passed on it.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use prost::Message;
use zwitness_core::compact::CompactBlock;

use zwitness_core::chain::HeaderChain;
use zwitness_core::daa::CONTEXT_LEN;
use zwitness_core::header::BlockHeader;
use zwitness_core::util::verify_threads;
use zwitness_p2p::sync::Checkpoint;

use crate::rpc::TreeState;
use crate::state::{PackedBlock, Verified, WitnessRecord};

const MAGIC: &[u8; 16] = b"vlc-headers-v1\0\0";
const PREFIX: u64 = 16 + 4 + 32;
const RECORD: u64 = 1487;

pub struct HeaderFile {
    path: PathBuf,
    cp: Checkpoint,
    /// Hashes of the headers in the file, in order (from the first context header).
    hashes: Vec<[u8; 32]>,
}

/// What [`HeaderFile::load`] found.
pub struct Loaded {
    pub chain: HeaderChain,
    /// Records in the file that were dropped (failed a check, or a partial last record).
    pub dropped: u64,
}

impl HeaderFile {
    /// The header file for `cp` in `dir` (one file per checkpoint).
    pub fn new(dir: &Path, cp: &Checkpoint) -> Self {
        HeaderFile {
            path: dir.join(format!("headers-{}.bin", cp.height)),
            cp: *cp,
            hashes: Vec::new(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads and verifies the file. `Ok(None)`: there is no usable chain in it (missing, or
    /// fewer than the context headers survive the checks); it is then rewritten by the next
    /// [`Self::save`]. `Err`: the file belongs to another checkpoint or cannot be read; it is
    /// left alone.
    pub fn load(&mut self) -> Result<Option<Loaded>, String> {
        self.hashes.clear();
        let mut f = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{}: {e}", self.path.display())),
        };
        let mut b = Vec::new();
        f.read_to_end(&mut b)
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        if (b.len() as u64) < PREFIX {
            let mut prefix = Vec::with_capacity(PREFIX as usize);
            prefix.extend_from_slice(MAGIC);
            prefix.extend_from_slice(&self.cp.height.to_le_bytes());
            prefix.extend_from_slice(&self.cp.hash);
            if prefix.starts_with(&b) {
                // cut while its prefix was being written: rewritten by the next save
                return Ok(None);
            }
        }
        if (b.len() as u64) < PREFIX || &b[..16] != MAGIC {
            return Err(format!(
                "{}: not a zwitness header file",
                self.path.display()
            ));
        }
        let height = u32::from_le_bytes(b[16..20].try_into().unwrap());
        if height != self.cp.height || b[20..52] != self.cp.hash {
            return Err(format!(
                "{}: written for another checkpoint (height {height})",
                self.path.display()
            ));
        }
        let records = (b.len() as u64 - PREFIX) / RECORD;
        let partial = !(b.len() as u64 - PREFIX).is_multiple_of(RECORD);
        let mut headers = Vec::with_capacity(records as usize);
        for r in b[PREFIX as usize..].as_chunks::<{ RECORD as usize }>().0 {
            match BlockHeader::parse(r) {
                Ok(h) => headers.push(h),
                Err(_) => break,
            }
        }
        let parsed = headers.len() as u64;
        let dropped_parse = records - parsed + partial as u64;
        if headers.len() < CONTEXT_LEN || headers[0].prev_hash() != self.cp.context_parent {
            return Ok(None);
        }
        let rest = headers.split_off(CONTEXT_LEN);
        let Ok(mut chain) = HeaderChain::from_checkpoint(self.cp.height, self.cp.hash, headers)
        else {
            return Ok(None);
        };
        // checked in pieces so that one bad header keeps everything before it
        let mut kept = CONTEXT_LEN as u64;
        for part in rest.chunks(4096) {
            let before = chain.tip_height();
            let r = chain.extend(part.to_vec(), verify_threads());
            kept += (chain.tip_height() - before) as u64;
            if r.is_err() {
                break;
            }
        }
        let dropped = parsed - kept + dropped_parse;
        self.hashes = (chain.start_height()..=chain.tip_height())
            .map(|h| chain.get(h).unwrap().hash())
            .collect();
        if dropped > 0 {
            // cut the file after the last good header
            let f = OpenOptions::new()
                .write(true)
                .open(&self.path)
                .map_err(|e| format!("{}: {e}", self.path.display()))?;
            set_len(&f, PREFIX + kept * RECORD)
                .map_err(|e| format!("{}: {e}", self.path.display()))?;
        }
        Ok(Some(Loaded { chain, dropped }))
    }

    /// Writes the headers of `chain` the file does not have yet; after a reorg, the file is
    /// first cut back to the last header it shares with `chain`. Returns the number of headers
    /// written.
    pub fn save(&mut self, chain: &HeaderChain) -> Result<usize, String> {
        let err = |e: std::io::Error| format!("{}: {e}", self.path.display());
        let start = chain.start_height();
        // headers the file shares with the chain
        let mut same = self
            .hashes
            .len()
            .min((chain.tip_height() - start + 1) as usize);
        while same > 0
            && chain.get(start + same as u32 - 1).unwrap().hash() != self.hashes[same - 1]
        {
            same -= 1;
        }
        let total = (chain.tip_height() - start + 1) as usize;
        if same == self.hashes.len() && same == total {
            return Ok(0);
        }
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.path)
            .map_err(err)?;
        if self.hashes.is_empty() {
            let mut prefix = Vec::with_capacity(PREFIX as usize);
            prefix.extend_from_slice(MAGIC);
            prefix.extend_from_slice(&self.cp.height.to_le_bytes());
            prefix.extend_from_slice(&self.cp.hash);
            set_len(&f, 0).map_err(err)?;
            Faulty(&mut f).write_all(&prefix).map_err(err)?;
            same = 0;
        }
        let keep = PREFIX + same as u64 * RECORD;
        set_len(&f, keep).map_err(err)?;
        self.hashes.truncate(same);
        let mut out = Vec::with_capacity((total - same) * RECORD as usize);
        let mut added = Vec::with_capacity(total - same);
        for h in start + same as u32..=chain.tip_height() {
            let hd = chain.get(h).unwrap();
            out.extend_from_slice(hd.raw());
            added.push(hd.hash());
        }
        let r = seek(&mut f, keep)
            .and_then(|()| Faulty(&mut f).write_all(&out))
            .and_then(|()| sync(&f));
        if let Err(e) = r {
            // keep the file as `self.hashes` describes it
            let _ = set_len(&f, keep);
            return Err(err(e));
        }
        self.hashes.extend(added);
        Ok(total - same)
    }
}

/// Whether the rest of `r` (shorter than a block or witness file prefix) is the start of the
/// prefix `magic`, `start` would have: a file cut while its prefix was being written.
fn cut_in_prefix(r: &mut impl Read, magic: &[u8; 16], start: u32) -> bool {
    let mut b = Vec::new();
    if r.read_to_end(&mut b).is_err() {
        return false;
    }
    let mut prefix = magic.to_vec();
    prefix.extend_from_slice(&start.to_le_bytes());
    prefix.starts_with(&b)
}

const BLOCKS_MAGIC: &[u8; 16] = b"vlc-blocks-v1\0\0\0";
const BLOCKS_PREFIX: u64 = 16 + 4;
const WITNESS_MAGIC: &[u8; 16] = b"vlc-witness-v1\0\0";
const WITNESS_PREFIX: u64 = 16 + 4;
/// Largest record read back; a compact block of a full 2 MB block is far smaller.
const MAX_RECORD: u32 = 64 << 20;

pub struct BlockFile {
    path: PathBuf,
    start: u32,
    /// The encoded starting tree state in the file, if it has one.
    tree: Option<Vec<u8>>,
    /// For each block in the file, in height order: its hash and where its record starts.
    blocks: Vec<([u8; 32], u64)>,
    /// Length of the file's valid part.
    end: u64,
}

/// What [`BlockFile::load`] found. Nothing in it is checked yet.
pub struct LoadedBlocks {
    pub start_tree: TreeState,
    /// Blocks from the first height up, consecutive heights.
    pub blocks: Vec<Arc<PackedBlock>>,
    /// Bytes cut off the end (a partial or unreadable record, or a height out of order).
    pub cut: u64,
    /// Size of the file as read.
    pub bytes: u64,
}

/// Reads one record; `None` at the end of the file or for a partial or oversized record.
fn read_record(r: &mut impl Read) -> Option<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).ok()?;
    let len = u32::from_le_bytes(len);
    if len > MAX_RECORD {
        return None;
    }
    let mut b = vec![0u8; len as usize];
    r.read_exact(&mut b).ok()?;
    Some(b)
}

/// The writer every file write goes through. In unit tests it can be told to fail after a
/// number of bytes (`FAIL_AFTER`), as a full disk would; otherwise it only passes writes on.
struct Faulty<W>(W);

#[cfg(test)]
thread_local! {
    /// Bytes this thread may still write through [`Faulty`] before writes fail (`None`: no
    /// limit).
    static FAIL_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

impl<W: Write> Write for Faulty<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        #[cfg(test)]
        if let Some(n) = FAIL_AFTER.get() {
            if n == 0 && !buf.is_empty() {
                return Err(std::io::Error::other("injected write fault"));
            }
            let k = self.0.write(&buf[..buf.len().min(n)])?;
            FAIL_AFTER.set(Some(n - k));
            return Ok(k);
        }
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// The other file operations of a save, which unit tests can make fail too (`FAIL_OPS`).
#[derive(Clone, Copy, PartialEq, Debug)]
enum Op {
    SetLen,
    Sync,
    Seek,
}

#[cfg(test)]
thread_local! {
    /// Calls of this operation on this thread to let through, then calls to fail.
    static FAIL_OPS: std::cell::RefCell<Vec<(Op, usize, usize)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn fault(_op: Op) -> std::io::Result<()> {
    #[cfg(test)]
    for (op, pass, fail) in FAIL_OPS.take() {
        let left = match (op == _op, pass, fail) {
            (true, 0, 0) => continue,
            (true, 0, n) => {
                FAIL_OPS.with_borrow_mut(|v| v.push((op, 0, n - 1)));
                return Err(std::io::Error::other(format!("injected {op:?} fault")));
            }
            (true, p, n) => (op, p - 1, n),
            _ => (op, pass, fail),
        };
        FAIL_OPS.with_borrow_mut(|v| v.push(left));
    }
    Ok(())
}

fn set_len(f: &File, n: u64) -> std::io::Result<()> {
    fault(Op::SetLen)?;
    f.set_len(n)
}

fn sync(f: &File) -> std::io::Result<()> {
    fault(Op::Sync)?;
    // the unit tests run thousands of saves, and what they look at does not depend on it
    if cfg!(test) { Ok(()) } else { f.sync_data() }
}

fn seek(f: &mut File, at: u64) -> std::io::Result<()> {
    fault(Op::Seek)?;
    f.seek(SeekFrom::Start(at)).map(|_| ())
}

fn record(out: &mut impl Write, b: &[u8]) -> std::io::Result<u64> {
    out.write_all(&(b.len() as u32).to_le_bytes())?;
    out.write_all(b)?;
    Ok(4 + b.len() as u64)
}

impl BlockFile {
    /// The block file for blocks from `start` in `dir`.
    pub fn new(dir: &Path, start: u32) -> Self {
        BlockFile {
            path: dir.join(format!("blocks-{start}.bin")),
            start,
            tree: None,
            blocks: Vec::new(),
            end: 0,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Blocks in the file.
    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    fn err(&self, e: impl std::fmt::Display) -> String {
        format!("{}: {e}", self.path.display())
    }

    /// Reads the file. `Ok(None)`: nothing usable (missing, or no readable tree state); it is
    /// then rewritten by the next [`Self::save`]. `Err`: the file is not a block file for this
    /// first height, or cannot be read; it is left alone. A bad record ends the read and the
    /// file is cut there.
    pub fn load(&mut self) -> Result<Option<LoadedBlocks>, String> {
        self.tree = None;
        self.blocks.clear();
        self.end = 0;
        let f = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(self.err(e)),
        };
        let bytes = f.metadata().map_err(|e| self.err(e))?.len();
        if bytes == 0 {
            // emptied by `clear`
            return Ok(None);
        }
        let mut r = BufReader::with_capacity(1 << 20, f);
        if bytes < BLOCKS_PREFIX && cut_in_prefix(&mut r, BLOCKS_MAGIC, self.start) {
            // cut while its prefix was being written: rewritten by the next save
            return Ok(None);
        }
        let mut prefix = [0u8; BLOCKS_PREFIX as usize];
        if r.read_exact(&mut prefix).is_err() || &prefix[..16] != BLOCKS_MAGIC {
            return Err(self.err("not a zwitness block file"));
        }
        let first = u32::from_le_bytes(prefix[16..20].try_into().unwrap());
        if first != self.start {
            return Err(self.err(format!("written for blocks from height {first}")));
        }
        self.end = BLOCKS_PREFIX;
        let tree = read_record(&mut r).and_then(|b| {
            let t = TreeState::decode(b.as_slice()).ok()?;
            Some((t, b))
        });
        let Some((start_tree, enc)) = tree else {
            self.cut_to(BLOCKS_PREFIX)?;
            return Ok(None);
        };
        self.end += 4 + enc.len() as u64;
        self.tree = Some(enc);
        let mut blocks = Vec::new();
        while let Some(b) = read_record(&mut r) {
            let Ok(cb) = CompactBlock::decode(b.as_slice()) else {
                break;
            };
            let Some(packed) = PackedBlock::new(&cb) else {
                break;
            };
            if cb.height != (self.start as u64 + blocks.len() as u64) {
                break;
            }
            self.blocks.push((packed.hash(), self.end));
            self.end += 4 + b.len() as u64;
            blocks.push(Arc::new(packed));
        }
        let cut = bytes - self.end;
        if cut > 0 {
            self.cut_to(self.end)?;
        }
        Ok(Some(LoadedBlocks {
            start_tree,
            blocks,
            cut,
            bytes,
        }))
    }

    fn cut_to(&mut self, len: u64) -> Result<(), String> {
        // first of all: if cutting fails, the file has a tail that is no longer described here,
        // and the next save cuts it before writing
        self.end = len;
        let f = OpenOptions::new()
            .write(true)
            .open(&self.path)
            .map_err(|e| self.err(e))?;
        set_len(&f, len).map_err(|e| self.err(e))?;
        sync(&f).map_err(|e| self.err(e))?;
        Ok(())
    }

    /// Drops the blocks from index `i` on (height first + `i`), e.g. after they failed a check
    /// or were replaced by a reorg.
    pub fn cut(&mut self, i: usize) -> Result<(), String> {
        if i >= self.blocks.len() {
            return Ok(());
        }
        let at = self.blocks[i].1;
        self.blocks.truncate(i);
        self.cut_to(at)
    }

    /// Empties the file (its starting tree state failed a check); the next [`Self::save`]
    /// writes it again.
    pub fn clear(&mut self) -> Result<(), String> {
        self.tree = None;
        self.blocks.clear();
        if self.path.exists() {
            self.cut_to(0)?;
        }
        self.end = 0;
        Ok(())
    }

    /// Appends the checked blocks of `v` (up to `checked_tip`) the file does not have yet.
    /// Blocks in the file beyond what `v` holds are kept (they may still be waiting for their
    /// checks); where both hold a height with different hashes, the file is cut there first. A
    /// different starting tree state rewrites the whole file. Returns the blocks written.
    pub fn save(&mut self, v: &Verified) -> Result<usize, String> {
        let Some(ts) = &v.start_tree else {
            return Ok(0);
        };
        if v.start != self.start {
            return Err(self.err(format!("proxy starts at {}", v.start)));
        }
        let enc = ts.encode_to_vec();
        if self.tree.as_ref() != Some(&enc) {
            // From here the old file is gone: if writing the new one fails, the next save
            // starts it again.
            self.tree = None;
            self.blocks.clear();
            self.end = 0;
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&self.path)
                .map_err(|e| self.err(e))?;
            let mut head = Vec::with_capacity(BLOCKS_PREFIX as usize + 4 + enc.len());
            head.extend_from_slice(BLOCKS_MAGIC);
            head.extend_from_slice(&self.start.to_le_bytes());
            record(&mut head, &enc).unwrap();
            Faulty(&mut f).write_all(&head).map_err(|e| self.err(e))?;
            sync(&f).map_err(|e| self.err(e))?;
            self.end = head.len() as u64;
            self.tree = Some(enc);
        }
        // where file and proxy hold the same height, the hashes must agree (blocks are linked
        // by their verified headers, so the last shared height decides)
        let both = self.blocks.len().min(v.blocks.len());
        let mut same = both;
        while same > 0 && self.blocks[same - 1].0 != v.blocks[same - 1].block.hash() {
            same -= 1;
        }
        if same < both {
            self.cut(same)?;
        }
        let checked = v
            .checked_tip
            .map_or(0, |c| (c + 1).saturating_sub(v.start) as usize)
            .min(v.blocks.len());
        if self.blocks.len() >= checked {
            return Ok(0);
        }
        let from = self.blocks.len();
        let mut f = OpenOptions::new()
            .write(true)
            .open(&self.path)
            .map_err(|e| self.err(e))?;
        // a tail is left when an earlier cut or the undoing of a failed save failed
        set_len(&f, self.end).map_err(|e| self.err(e))?;
        seek(&mut f, self.end).map_err(|e| self.err(e))?;
        let mut w = BufWriter::with_capacity(1 << 20, Faulty(f));
        let mut at = self.end;
        let mut added = Vec::with_capacity(checked - from);
        let mut result = Ok(());
        for b in &v.blocks[from..checked] {
            match record(&mut w, b.block.bytes()) {
                Ok(n) => {
                    added.push((b.block.hash(), at));
                    at += n;
                }
                Err(e) => {
                    result = Err(self.err(e));
                    break;
                }
            }
        }
        let flushed = w
            .into_inner()
            .map_err(|e| self.err(e.error()))
            .and_then(|f| sync(&f.0).map_err(|e| self.err(e)));
        if let Err(e) = result.clone().and(flushed) {
            // keep the file as it was before this call
            let _ = self.cut_to(self.end);
            return Err(e);
        }
        let n = added.len();
        self.blocks.extend(added);
        self.end = at;
        Ok(n)
    }
}

/// Witness records of one load: height -> (block hash, encoded witnesses).
type WitnessRecords = HashMap<u32, ([u8; 32], Vec<u8>)>;

pub struct WitnessFile {
    path: PathBuf,
    start: u32,
    /// Length of the file's valid part (0: no file yet).
    end: u64,
}

/// What [`WitnessFile::load`] found. Nothing in it is checked yet.
pub struct LoadedWitnesses {
    /// Height -> encoded witnesses, for the heights whose block hash matched.
    pub witnesses: HashMap<u32, Vec<u8>>,
    /// Records that matched no block (replaced blocks, a height written twice) and were left
    /// out of the rewritten file, or 0 if the file was kept as it was.
    pub dropped: usize,
    /// Bytes cut off the end (a partial or unreadable record).
    pub cut: u64,
    /// Size of the file as read.
    pub bytes: u64,
}

impl WitnessFile {
    /// The witness file for blocks from `start` in `dir`.
    pub fn new(dir: &Path, start: u32) -> Self {
        WitnessFile {
            path: dir.join(format!("witness-{start}.bin")),
            start,
            end: 0,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn err(&self, e: impl std::fmt::Display) -> String {
        format!("{}: {e}", self.path.display())
    }

    /// Reads the file and keeps the records whose height and hash match `blocks` (the block
    /// file's blocks, from the first height up; the last record of a height wins). When at
    /// least a quarter of the file is records that match nothing, the file is rewritten with
    /// only the matching ones. `Err`: not a witness file for this first height, or unreadable;
    /// it is left alone.
    pub fn load(&mut self, blocks: &[Arc<PackedBlock>]) -> Result<LoadedWitnesses, String> {
        self.end = 0;
        let mut out = LoadedWitnesses {
            witnesses: HashMap::new(),
            dropped: 0,
            cut: 0,
            bytes: 0,
        };
        let f = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(self.err(e)),
        };
        out.bytes = f.metadata().map_err(|e| self.err(e))?.len();
        if out.bytes == 0 {
            return Ok(out);
        }
        let mut r = BufReader::with_capacity(1 << 20, f);
        if out.bytes < WITNESS_PREFIX && cut_in_prefix(&mut r, WITNESS_MAGIC, self.start) {
            // cut while its prefix was being written: rewritten by the next append
            return Ok(out);
        }
        let mut prefix = [0u8; WITNESS_PREFIX as usize];
        if r.read_exact(&mut prefix).is_err() || &prefix[..16] != WITNESS_MAGIC {
            return Err(self.err("not a zwitness witness file"));
        }
        let first = u32::from_le_bytes(prefix[16..20].try_into().unwrap());
        if first != self.start {
            return Err(self.err(format!("written for blocks from height {first}")));
        }
        self.end = WITNESS_PREFIX;
        let mut records: WitnessRecords = HashMap::new();
        let mut n_records = 0usize;
        while let Some(b) = read_record(&mut r) {
            if b.len() < 36 {
                break;
            }
            let h = u32::from_le_bytes(b[..4].try_into().unwrap());
            let hash: [u8; 32] = b[4..36].try_into().unwrap();
            self.end += 4 + b.len() as u64;
            n_records += 1;
            records.insert(h, (hash, b[36..].to_vec()));
        }
        out.cut = out.bytes - self.end;
        let mut live_bytes = WITNESS_PREFIX;
        for (h, (hash, w)) in records {
            let i = h.wrapping_sub(self.start) as usize;
            if h >= self.start && blocks.get(i).is_some_and(|b| b.hash() == hash) {
                live_bytes += 4 + 36 + w.len() as u64;
                out.witnesses.insert(h, w);
            }
        }
        if (self.end - live_bytes) * 4 >= self.end && n_records > out.witnesses.len() {
            out.dropped = n_records - out.witnesses.len();
            self.rewrite(blocks, &out.witnesses)?;
        } else if out.cut > 0 {
            let f = OpenOptions::new()
                .write(true)
                .open(&self.path)
                .map_err(|e| self.err(e))?;
            set_len(&f, self.end).map_err(|e| self.err(e))?;
            sync(&f).map_err(|e| self.err(e))?;
        }
        Ok(out)
    }

    /// Writes the file anew (next to it first, then renamed over it) with `witnesses`.
    fn rewrite(
        &mut self,
        blocks: &[Arc<PackedBlock>],
        witnesses: &HashMap<u32, Vec<u8>>,
    ) -> Result<(), String> {
        let tmp = self.path.with_extension("bin.new");
        let f = File::create(&tmp).map_err(|e| self.err(e))?;
        let mut w = BufWriter::with_capacity(1 << 20, Faulty(f));
        let mut end = WITNESS_PREFIX;
        let mut heights: Vec<u32> = witnesses.keys().copied().collect();
        heights.sort_unstable();
        let r = (|| -> std::io::Result<()> {
            w.write_all(WITNESS_MAGIC)?;
            w.write_all(&self.start.to_le_bytes())?;
            for h in heights {
                let hash = blocks[(h - self.start) as usize].hash();
                end += record(&mut w, &witness_record(h, &hash, &witnesses[&h]))?;
            }
            sync(&w.into_inner().map_err(|e| e.into_error())?.0)
        })();
        r.and_then(|()| std::fs::rename(&tmp, &self.path))
            .map_err(|e| self.err(e))?;
        self.end = end;
        Ok(())
    }

    /// Appends records (height, block hash, encoded witnesses). Returns the records written.
    pub fn append(&mut self, recs: &[WitnessRecord]) -> Result<usize, String> {
        if recs.is_empty() {
            return Ok(0);
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.path)
            .map_err(|e| self.err(e))?;
        // drops a tail that the undoing of a failed append could not drop
        set_len(&f, self.end).map_err(|e| self.err(e))?;
        let mut buf = Vec::new();
        if self.end == 0 {
            // no file, or one that was not loaded: start it afresh
            buf.extend_from_slice(WITNESS_MAGIC);
            buf.extend_from_slice(&self.start.to_le_bytes());
        }
        for (h, hash, w) in recs {
            record(&mut buf, &witness_record(*h, hash, w)).unwrap();
        }
        let r = seek(&mut f, self.end)
            .and_then(|()| Faulty(&mut f).write_all(&buf))
            .and_then(|()| sync(&f));
        if let Err(e) = r {
            // keep the file as it was before this call
            let _ = set_len(&f, self.end);
            return Err(self.err(e));
        }
        self.end += buf.len() as u64;
        Ok(recs.len())
    }
}

fn witness_record(h: u32, hash: &[u8], w: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(36 + w.len());
    b.extend_from_slice(&h.to_le_bytes());
    b.extend_from_slice(hash);
    b.extend_from_slice(w);
    b
}

/// Write faults (a full disk) in the middle of a write: an append leaves the file as it was and
/// a later save of the same data completes it; writing a block file anew (another starting
/// tree) leaves a file the next save writes anew again; a witness rewrite leaves the old file.
/// Failures of `set_len`, `sync_data` and `seek` are injected too, once or from some call on, so
/// that undoing a failed write fails as well. What the file then holds is what this process
/// wrote: a crash that loses or reorders writes the system had not yet put on the disk (power
/// loss) is not simulated, nor are faults of opening, reading or renaming files. (The syncer does not retry a failed witness
/// append: those blocks are checked from full blocks again after a restart.)
#[cfg(test)]
mod fault_tests {
    use std::fs;

    use zwitness_core::history::TreeRoots;
    use zwitness_p2p::sync::Checkpoint;

    use super::*;
    use crate::state::{StoredBlock, Verified};

    const FIX: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../zwitness-core/tests/fixtures"
    );

    /// A new directory for one test (left in place afterwards).
    fn dir(name: &str) -> PathBuf {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d =
            std::env::temp_dir().join(format!("zwitness-fault-{name}-{}-{t}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn len(p: &Path) -> u64 {
        fs::metadata(p).unwrap().len()
    }

    /// The NU8 checkpoint's context headers and `extra` headers after them.
    fn chain(extra: usize) -> HeaderChain {
        let hs: Vec<BlockHeader> = fs::read(format!("{FIX}/headers.bin"))
            .unwrap()
            .chunks(RECORD as usize)
            .map(|c| BlockHeader::parse(c).unwrap())
            .collect();
        let cp = Checkpoint::mainnet_nu8();
        let mut c =
            HeaderChain::from_checkpoint(cp.height, cp.hash, hs[..CONTEXT_LEN].to_vec()).unwrap();
        c.extend(hs[CONTEXT_LEN..CONTEXT_LEN + extra].to_vec(), 2)
            .unwrap();
        c
    }

    fn loaded_tip(d: &Path) -> u32 {
        let mut f = HeaderFile::new(d, &Checkpoint::mainnet_nu8());
        f.load().unwrap().unwrap().chain.tip_height()
    }

    #[test]
    fn header_write_fault() {
        let cp = Checkpoint::mainnet_nu8();
        // the fixtures hold seven headers after the context
        let (short, long) = (chain(2), chain(7));
        // a fault in the prefix of a new file: nothing usable is left, the next save writes it all
        let d = dir("hdr-new");
        let mut f = HeaderFile::new(&d, &cp);
        FAIL_AFTER.set(Some(10));
        assert!(f.save(&short).is_err());
        FAIL_AFTER.set(None);
        assert!(f.save(&short).unwrap() > 0);
        assert_eq!(loaded_tip(&d), short.tip_height());
        // a fault in the middle of the third new header: the file keeps the short chain
        let n = len(f.path());
        FAIL_AFTER.set(Some(2 * RECORD as usize + 700));
        assert!(f.save(&long).is_err());
        FAIL_AFTER.set(None);
        assert_eq!(len(f.path()), n);
        assert_eq!(loaded_tip(&d), short.tip_height());
        assert_eq!(f.save(&long).unwrap(), 5);
        assert_eq!(loaded_tip(&d), long.tip_height());
    }

    fn verified(n: usize, checked: usize) -> Verified {
        let z = [0u8; 32];
        Verified {
            start: 1000,
            start_tree: Some(crate::rpc::TreeState {
                height: 999,
                ..Default::default()
            }),
            blocks: (0..n)
                .map(|i| StoredBlock {
                    block: Arc::new(
                        PackedBlock::new(&CompactBlock {
                            height: 1000 + i as u64,
                            hash: vec![i as u8 + 1; 32],
                            ..Default::default()
                        })
                        .unwrap(),
                    ),
                    txids: vec![],
                    roots: TreeRoots {
                        sapling: z,
                        orchard: z,
                        ironwood: z,
                    },
                    sizes: (0, 0, 0),
                    full_checked: false,
                    subtrees: Default::default(),
                })
                .collect(),
            checked_tip: Some(1000 + checked as u32 - 1),
            ..Default::default()
        }
    }

    #[test]
    fn block_write_fault() {
        let d = dir("blk");
        let mut f = BlockFile::new(&d, 1000);
        assert_eq!(f.save(&verified(10, 4)).unwrap(), 4);
        let n = len(f.path());
        FAIL_AFTER.set(Some(60));
        assert!(f.save(&verified(10, 10)).is_err());
        FAIL_AFTER.set(None);
        assert_eq!(len(f.path()), n);
        assert_eq!(f.save(&verified(10, 10)).unwrap(), 6);
        let l = BlockFile::new(&d, 1000).load().unwrap().unwrap();
        let hs: Vec<u64> = l.blocks.iter().map(|b| b.open().height).collect();
        assert_eq!(hs, (1000..1010).collect::<Vec<_>>());
    }

    #[test]
    fn witness_write_fault() {
        let d = dir("wit");
        let mut f = WitnessFile::new(&d, 1000);
        let rec = |h: u32| (h, [h as u8; 32], vec![7u8; 100]);
        assert_eq!(f.append(&[rec(1000), rec(1001)]).unwrap(), 2);
        let n = len(f.path());
        FAIL_AFTER.set(Some(150));
        assert!(f.append(&[rec(1002), rec(1003)]).is_err());
        FAIL_AFTER.set(None);
        assert_eq!(len(f.path()), n);
        assert_eq!(f.append(&[rec(1002), rec(1003)]).unwrap(), 2);
        let blocks: Vec<Arc<PackedBlock>> = (1000..1004u32)
            .map(|h| CompactBlock {
                height: h as u64,
                hash: vec![h as u8; 32],
                ..Default::default()
            })
            .map(|b| Arc::new(PackedBlock::new(&b).unwrap()))
            .collect();
        let l = WitnessFile::new(&d, 1000).load(&blocks).unwrap();
        assert_eq!((l.witnesses.len(), l.dropped, l.cut), (4, 0, 0));
    }

    /// A fault while the block file is written anew for another starting tree: the next save
    /// writes the whole file, also when the starting tree is the old one again.
    #[test]
    fn block_rewrite_fault() {
        let d = dir("blk-tree");
        let mut f = BlockFile::new(&d, 1000);
        assert_eq!(f.save(&verified(10, 4)).unwrap(), 4);
        let mut other = verified(10, 10);
        other.start_tree.as_mut().unwrap().hash = "another tree".into();
        // in the starting tree record, after the 20-byte prefix
        FAIL_AFTER.set(Some(26));
        assert!(f.save(&other).is_err());
        FAIL_AFTER.set(None);
        // the old tree again
        assert_eq!(f.save(&verified(10, 10)).unwrap(), 10);
        let l = BlockFile::new(&d, 1000).load().unwrap().unwrap();
        assert_eq!(l.start_tree, verified(1, 1).start_tree.unwrap());
        let hs: Vec<u64> = l.blocks.iter().map(|b| b.open().height).collect();
        assert_eq!(hs, (1000..1010).collect::<Vec<_>>());
        assert_eq!(l.cut, 0);
    }

    /// A fault while the witness file is rewritten (written next to it, then renamed): the old
    /// file is left as it was, and a later load rewrites it.
    #[test]
    fn witness_rewrite_fault() {
        let d = dir("wit-rw");
        let mut f = WitnessFile::new(&d, 1000);
        let rec = |h: u32| (h, [h as u8; 32], vec![7u8; 100]);
        assert_eq!(
            f.append(&[rec(1000), rec(1001), rec(1002), rec(1003)])
                .unwrap(),
            4
        );
        let old = fs::read(f.path()).unwrap();
        // only the first record's block is still stored: three of four records are dropped
        let blocks: Vec<Arc<PackedBlock>> = (1000..1004u32)
            .map(|h| CompactBlock {
                height: h as u64,
                hash: vec![if h == 1000 { h as u8 } else { 0xee }; 32],
                ..Default::default()
            })
            .map(|b| Arc::new(PackedBlock::new(&b).unwrap()))
            .collect();
        FAIL_AFTER.set(Some(30));
        assert!(WitnessFile::new(&d, 1000).load(&blocks).is_err());
        FAIL_AFTER.set(None);
        assert_eq!(fs::read(f.path()).unwrap(), old);
        let l = WitnessFile::new(&d, 1000).load(&blocks).unwrap();
        assert_eq!((l.witnesses.len(), l.dropped), (1, 3));
        assert!(len(f.path()) < old.len() as u64);
        let l = WitnessFile::new(&d, 1000).load(&blocks).unwrap();
        assert_eq!((l.witnesses.len(), l.dropped, l.cut), (1, 0, 0));
    }

    /// Every fault of the lists below, one per run: `set_len`, `sync_data` or `seek` fails at
    /// its k-th call, or from its k-th call on (so that taking a failed write back fails too),
    /// alone or together with a write fault.
    fn faults() -> Vec<(Op, usize, usize, Option<usize>)> {
        let mut out = Vec::new();
        for op in [Op::SetLen, Op::Sync, Op::Seek] {
            for k in 0..12 {
                for n in [1, 2, 1000] {
                    for w in [None, Some(0), Some(30), Some(90), Some(150), Some(400)] {
                        out.push((op, k, n, w));
                    }
                }
            }
        }
        out
    }

    fn set_fault((op, k, n, w): (Op, usize, usize, Option<usize>)) {
        FAIL_OPS.set(vec![(op, k, n)]);
        FAIL_AFTER.set(w);
    }

    fn no_fault() {
        FAIL_OPS.set(vec![]);
        FAIL_AFTER.set(None);
    }

    /// `v` with other blocks from index `i` on: the same heights and sizes, or longer blocks.
    fn branch(v: &Verified, i: usize, longer: bool) -> Verified {
        let mut out = verified(v.blocks.len(), v.blocks.len());
        for (j, b) in out.blocks.iter_mut().enumerate().skip(i) {
            let mut cb = b.block.open();
            cb.hash = vec![0x80 | j as u8; 32];
            if longer {
                cb.prev_hash = vec![9; 32];
            }
            b.block = Arc::new(PackedBlock::new(&cb).unwrap());
        }
        out
    }

    /// A directory for many runs, whose file is emptied before each.
    fn emptied(d: &Path, name: &str) -> PathBuf {
        fs::write(d.join(name), b"").unwrap();
        d.to_path_buf()
    }

    /// After any one fault during saves, cuts and rewrites, a later save without faults leaves
    /// exactly the file a run without faults leaves, in the same process and after a restart.
    #[test]
    fn block_file_recovers_from_every_fault() {
        let a = verified(10, 10);
        for longer in [false, true] {
            let b = branch(&a, 5, longer);
            let run = |f: &mut BlockFile| {
                let _ = f.save(&verified(10, 4));
                let _ = f.save(&a);
                let _ = f.save(&b); // cuts the file at the fifth block
                let _ = f.cut(7);
                let _ = f.save(&a);
            };
            // the last save is of the branch, or of the first blocks, which can be shorter than
            // what a failed save or cut left behind
            let last = [&b, &a, &verified(6, 6)];
            let want = last.map(|v| {
                let mut f = BlockFile::new(&dir("blk-clean"), 1000);
                run(&mut f);
                f.cut(v.blocks.len()).unwrap();
                f.save(v).unwrap();
                fs::read(f.path()).unwrap()
            });
            let mut bad = Vec::new();
            let d = dir("blk-any");
            for x in faults() {
                for (i, restart) in [(0, false), (0, true), (1, false), (2, false)] {
                    let mut f = BlockFile::new(&emptied(&d, "blocks-1000.bin"), 1000);
                    set_fault(x);
                    run(&mut f);
                    if i == 2 {
                        let _ = f.save(&b);
                        let _ = f.cut(5);
                    }
                    no_fault();
                    if restart {
                        f = BlockFile::new(&d, 1000);
                        f.load().unwrap();
                    }
                    if i == 2 {
                        f.cut(6).unwrap();
                    }
                    f.save(last[i]).unwrap();
                    if fs::read(f.path()).unwrap() != want[i] {
                        bad.push((x, i, restart));
                    }
                }
            }
            assert_eq!(bad, [], "longer {longer}");
        }
    }

    /// The same for the header file.
    #[test]
    fn header_file_recovers_from_every_fault() {
        let cp = Checkpoint::mainnet_nu8();
        let (short, mid, long) = (chain(2), chain(4), chain(7));
        let run = |f: &mut HeaderFile| {
            let _ = f.save(&short);
            let _ = f.save(&long);
            let _ = f.save(&mid); // cuts the file
        };
        let mut f = HeaderFile::new(&dir("hdr-clean"), &cp);
        run(&mut f);
        f.save(&long).unwrap();
        let want = fs::read(f.path()).unwrap();
        let mut bad = Vec::new();
        let d = dir("hdr-any");
        let name = f.path().file_name().unwrap().to_str().unwrap().to_string();
        for x in faults() {
            let mut f = HeaderFile::new(&emptied(&d, &name), &cp);
            set_fault(x);
            run(&mut f);
            no_fault();
            f.save(&long).unwrap();
            if fs::read(f.path()).unwrap() != want {
                bad.push(x);
            }
        }
        assert_eq!(bad, []);
    }

    /// Records of a failed witness append are not in the file, and the next append is complete:
    /// a load finds exactly the records of the calls that succeeded.
    #[test]
    fn witness_file_keeps_what_was_appended_through_every_fault() {
        let rec = |h: u32, n: usize| (h, [h as u8; 32], vec![h as u8; n]);
        let blocks: Vec<Arc<PackedBlock>> = (1000..1010u32)
            .map(|h| CompactBlock {
                height: h as u64,
                hash: vec![h as u8; 32],
                ..Default::default()
            })
            .map(|b| Arc::new(PackedBlock::new(&b).unwrap()))
            .collect();
        let mut bad = Vec::new();
        let d = dir("wit-any");
        for x in faults() {
            let mut f = WitnessFile::new(&emptied(&d, "witness-1000.bin"), 1000);
            let mut want = Vec::new();
            set_fault(x);
            for (i, n) in [(0, 100), (2, 100), (4, 20)] {
                let r = [rec(1000 + i, n), rec(1001 + i, n)];
                if f.append(&r).is_ok() {
                    want.extend([1000 + i, 1001 + i]);
                }
            }
            no_fault();
            f.append(&[rec(1008, 5)]).unwrap();
            want.push(1008);
            let l = WitnessFile::new(f.path().parent().unwrap(), 1000)
                .load(&blocks)
                .unwrap();
            let mut got: Vec<u32> = l.witnesses.keys().copied().collect();
            got.sort_unstable();
            if (got, l.dropped, l.cut) != (want, 0, 0) {
                bad.push(x);
            }
        }
        assert_eq!(bad, []);
    }
}

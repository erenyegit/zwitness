//! Note commitment trees and the ZIP 221 history tree, rebuilt from compact blocks.
//!
//! For every block of an epoch the verifier appends the block's note commitments (Sapling cmu,
//! Orchard cmx, Ironwood cmx, in transaction order) to three frontiers, and appends a ZIP 221
//! leaf built from the verified header and those roots. The header of block N+1 commits to the
//! history root after block N:
//!
//! `hashBlockCommitments = BLAKE2b-256("ZcashBlockCommit", historyRoot || authDataRoot || [0; 32])`
//! (ZIP 244; unchanged by ZIP 248).
//!
//! A server that adds, drops, duplicates or reorders a single note commitment anywhere in the
//! epoch changes a tree root, hence every later history root, so the next checked header fails.
//! The starting tree states (lightwalletd `TreeState` at activation - 1) are untrusted for the
//! same reason: a wrong frontier gives wrong roots. The one exception, a frontier with extra
//! leaves that have the unused-leaf value at its end (same root, larger size), is refused when
//! the epoch starts.
//!
//! Leaf transaction counts follow what matched mainnet (367/367 sampled headers, 2026-12-26):
//! a Sapling transaction has at least one spend or output; an Orchard / Ironwood transaction
//! has at least one action of that pool.
//!
//! This version handles the NU7 and NU8 epochs (ZIP 221 V3 nodes), each from its activation
//! block.

use std::borrow::Borrow;

use incrementalmerkletree::frontier::Frontier;
use incrementalmerkletree::{Hashable, Level, Position};
use orchard::tree::MerkleHashOrchard;
use zcash_history::{Entry, NodeData, NodeDataV2, NodeDataV3, Tree, V3, Version};
use zcash_primitives::merkle_tree::read_commitment_tree;
use zcash_protocol::consensus::NetworkUpgrade;

use crate::compact::CompactBlock;
use crate::error::{Error, Result};
use crate::header::BlockHeader;
use crate::params::{branch_id_at, nu_activation};
use crate::util::{blake2b_personal, expand_bits, work_from_target};

type SaplingFrontier = Frontier<sapling::Node, 32>;
type OrchardFrontier = Frontier<MerkleHashOrchard, 32>;

/// Note commitment tree roots after a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeRoots {
    pub sapling: [u8; 32],
    pub orchard: [u8; 32],
    pub ironwood: [u8; 32],
}

/// What [`EpochHistory::append_many`] produced for one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Appended {
    pub roots: TreeRoots,
    /// Tree sizes (Sapling, Orchard, Ironwood) after the block.
    pub sizes: (u64, u64, u64),
    /// Roots of the subtrees the block completed.
    pub completed: [Vec<[u8; 32]>; 3],
}

/// The note commitment frontiers after a block, with that block's roots: a point
/// [`EpochHistory::restore`] can start from without recomputing the roots of earlier blocks.
#[derive(Clone)]
pub struct TreeMark {
    height: u32,
    sapling: SaplingFrontier,
    orchard: OrchardFrontier,
    ironwood: OrchardFrontier,
    roots: Option<TreeRoots>,
}

impl TreeMark {
    /// Height of the last block in these frontiers.
    pub fn height(&self) -> u32 {
        self.height
    }
}

pub struct EpochHistory {
    branch_id: u32,
    /// First height of the epoch (its activation block).
    epoch_start: u32,
    next_height: u32,
    sapling: SaplingFrontier,
    orchard: OrchardFrontier,
    ironwood: OrchardFrontier,
    tree: Option<Tree<V3>>,
    last: Option<(u32, [u8; 32], NodeDataV3, TreeRoots)>,
    /// Roots of the three frontiers as they are now; a pool's root is recomputed only after
    /// that pool got new commitments (most blocks add none to most pools).
    roots_now: Option<TreeRoots>,
    /// Roots of the 2^16-leaf subtrees (Sapling, Orchard, Ironwood) completed by the last
    /// appended block, in order.
    completed: [Vec<[u8; 32]>; 3],
    /// Where the time of `append_many` went so far.
    timing: AppendTiming,
}

/// Time spent in [`EpochHistory::append_many`] since the history was made, by phase (for logs
/// and benchmarks).
#[derive(Clone, Copy, Debug, Default)]
pub struct AppendTiming {
    /// Parsing the note commitments and appending them to the frontiers (`append_run`:
    /// one batch per pool, Orchard-shaped levels on rayon threads).
    pub commitments: std::time::Duration,
    /// Computing frontier roots (wall time, on several threads).
    pub roots: std::time::Duration,
    /// Root computations per pool (Sapling, Orchard, Ironwood), and their summed time over
    /// all threads.
    pub root_jobs: [u64; 3],
    pub root_cpu: [std::time::Duration; 3],
    /// Adding the history tree leaves and nodes (one thread).
    pub history: std::time::Duration,
}

fn parse_sapling(hex_tree: &str) -> Result<SaplingFrontier> {
    if hex_tree.is_empty() {
        return Ok(Frontier::empty());
    }
    let b = hex::decode(hex_tree).map_err(|_| Error::Malformed("sapling tree hex".into()))?;
    Ok(read_commitment_tree::<sapling::Node, _, 32>(&b[..])
        .map_err(|_| Error::Malformed("sapling tree".into()))?
        .to_frontier())
}

fn parse_orchard(hex_tree: &str) -> Result<OrchardFrontier> {
    if hex_tree.is_empty() {
        return Ok(Frontier::empty());
    }
    let b =
        hex::decode(hex_tree).map_err(|_| Error::Malformed("orchard-shaped tree hex".into()))?;
    Ok(read_commitment_tree::<MerkleHashOrchard, _, 32>(&b[..])
        .map_err(|_| Error::Malformed("orchard-shaped tree".into()))?
        .to_frontier())
}

/// Whether the last leaf of `f` has the value the protocol spec gives unused leaves
/// (`Uncommitted^Sapling` = 1, `Uncommitted^Orchard` = 2). Such a leaf leaves the root as it
/// is, so a frontier that ends in one has the root of a smaller tree: the root does not fix its
/// size. A starting tree like that is refused (a real tree ending in a note commitment with
/// that value would be refused too; whether one can exist is not assessed here).
fn ends_uncommitted<H: Hashable + Clone + PartialEq>(f: &Frontier<H, 32>) -> bool {
    f.value().is_some_and(|v| *v.leaf() == H::empty_leaf())
}

/// Level of the subtrees served by lightwalletd `GetSubtreeRoots` (2^16 leaves each).
pub const SUBTREE_LEVEL: u8 = 16;

/// A shielded pool with a note commitment tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pool {
    Sapling,
    Orchard,
    Ironwood,
}

/// If the last leaf of `f` completed a subtree, that subtree's root.
fn completed_subtree<H: Hashable + Clone>(f: &Frontier<H, 32>) -> Option<H> {
    let v = f.value()?;
    let size = u64::from(v.position()) + 1;
    (size % (1u64 << SUBTREE_LEVEL) == 0).then(|| v.root(Some(Level::from(SUBTREE_LEVEL))))
}

/// Number of complete subtrees in a tree state (lightwalletd `TreeState` format).
pub fn subtree_count(pool: Pool, tree_hex: &str) -> Result<u64> {
    let size = match pool {
        Pool::Sapling => tree_size(&parse_sapling(tree_hex)?),
        Pool::Orchard | Pool::Ironwood => tree_size(&parse_orchard(tree_hex)?),
    };
    Ok(size >> SUBTREE_LEVEL)
}

/// Checks the roots of all subtrees completed up to a tree state against that tree state's
/// frontier. The frontier holds, for every complete block of subtrees left of its last leaf,
/// the Merkle root of that block (an ommer at level >= 16), so the subtree roots must hash to
/// exactly those nodes; and when the last leaf completes a subtree, the frontier gives that
/// subtree's root itself. With a verified tree state this binds every root (the hash is
/// assumed collision resistant). Completing heights and block hashes are not covered.
pub fn check_subtree_roots(pool: Pool, tree_hex: &str, roots: &[[u8; 32]]) -> Result<()> {
    let r = match pool {
        Pool::Sapling => {
            let nodes = roots
                .iter()
                .map(|b| Option::from(sapling::Node::from_bytes(*b)))
                .collect::<Option<Vec<_>>>()
                .ok_or(Error::Malformed("sapling subtree root".into()))?;
            check_subtrees(&parse_sapling(tree_hex)?, &nodes)
        }
        Pool::Orchard | Pool::Ironwood => {
            let nodes = roots
                .iter()
                .map(|b| Option::from(MerkleHashOrchard::from_bytes(b)))
                .collect::<Option<Vec<_>>>()
                .ok_or(Error::Malformed("orchard-shaped subtree root".into()))?;
            check_subtrees(&parse_orchard(tree_hex)?, &nodes)
        }
    };
    r.map_err(|what| Error::Mismatch { height: 0, what })
}

fn check_subtrees<H: Hashable + Clone + PartialEq>(
    f: &Frontier<H, 32>,
    roots: &[H],
) -> std::result::Result<(), &'static str> {
    let Some(v) = f.value() else {
        return if roots.is_empty() {
            Ok(())
        } else {
            Err("subtree roots for an empty tree")
        };
    };
    let p = u64::from(v.position());
    let size = p + 1;
    let complete = (size >> SUBTREE_LEVEL) as usize;
    if roots.len() != complete {
        return Err("number of subtree roots differs from the tree size");
    }
    if size % (1u64 << SUBTREE_LEVEL) == 0
        && v.root(Some(Level::from(SUBTREE_LEVEL))) != roots[complete - 1]
    {
        return Err("root of the subtree completed by the last leaf");
    }
    // ommers[i] is the left sibling at the i-th level (from 0) where the position has a 1 bit
    let ommers = v.ommers();
    for l in SUBTREE_LEVEL..32 {
        if (p >> l) & 1 == 1 {
            let idx = (p & ((1u64 << l) - 1)).count_ones() as usize;
            let ommer = ommers.get(idx).ok_or("frontier has too few ommers")?;
            let n = 1usize << (l - SUBTREE_LEVEL);
            let first = (((p >> l) - 1) as usize) << (l - SUBTREE_LEVEL);
            if merkle(&roots[first..first + n], SUBTREE_LEVEL) != *ommer {
                return Err("subtree roots do not hash to the tree state's frontier");
            }
        }
    }
    Ok(())
}

/// Merkle root of `nodes` (a power of two of them), all at `level`.
fn merkle<H: Hashable + Clone>(nodes: &[H], level: u8) -> H {
    if nodes.len() == 1 {
        return nodes[0].clone();
    }
    let half = nodes.len() / 2;
    let child_level = level + half.trailing_zeros() as u8;
    H::combine(
        Level::from(child_level),
        &merkle(&nodes[..half], level),
        &merkle(&nodes[half..], level),
    )
}

/// ZIP 221 leaf transaction counts (Sapling, Orchard, Ironwood) of a block.
fn leaf_counts(cb: &CompactBlock) -> (u64, u64, u64) {
    let (mut sapling_tx, mut orchard_tx, mut ironwood_tx) = (0u64, 0u64, 0u64);
    for tx in &cb.vtx {
        if !tx.spends.is_empty() || !tx.outputs.is_empty() {
            sapling_tx += 1;
        }
        if !tx.actions.is_empty() {
            orchard_tx += 1;
        }
        if !tx.ironwood_actions.is_empty() {
            ironwood_tx += 1;
        }
    }
    (sapling_tx, orchard_tx, ironwood_tx)
}

fn tree_size<H: Clone>(f: &Frontier<H, 32>) -> u64 {
    f.value().map_or(0, |v| u64::from(v.position()) + 1)
}

/// A 32-byte field (`verify_compact_block` checked the lengths; this keeps a block that did
/// not pass it from panicking).
fn arr32(height: u32, v: &[u8]) -> Result<[u8; 32]> {
    v.try_into().map_err(|_| Error::Mismatch {
        height,
        what: "note commitment length",
    })
}

/// The note commitments of a block, parsed, appended to the three lists (Sapling, Orchard,
/// Ironwood) in transaction order. On error the lists may hold part of the block.
fn parse_leaves(
    height: u32,
    cb: &CompactBlock,
    sapling: &mut Vec<sapling::Node>,
    orchard: &mut Vec<MerkleHashOrchard>,
    ironwood: &mut Vec<MerkleHashOrchard>,
) -> Result<()> {
    for tx in &cb.vtx {
        for o in &tx.outputs {
            sapling.push(
                Option::from(sapling::Node::from_bytes(arr32(height, &o.cmu)?)).ok_or(
                    Error::Mismatch {
                        height,
                        what: "invalid sapling cmu",
                    },
                )?,
            );
        }
        for a in &tx.actions {
            orchard.push(
                Option::from(MerkleHashOrchard::from_bytes(&arr32(height, &a.cmx)?)).ok_or(
                    Error::Mismatch {
                        height,
                        what: "invalid orchard cmx",
                    },
                )?,
            );
        }
        for a in &tx.ironwood_actions {
            ironwood.push(
                Option::from(MerkleHashOrchard::from_bytes(&arr32(height, &a.cmx)?)).ok_or(
                    Error::Mismatch {
                        height,
                        what: "invalid ironwood cmx",
                    },
                )?,
            );
        }
    }
    Ok(())
}

/// The server's own tree sizes, when sent, must agree with `sizes` (the sizes after the block;
/// an early, clearer error: the roots check is what actually protects).
fn check_metadata(height: u32, cb: &CompactBlock, sizes: (u64, u64, u64)) -> Result<()> {
    if let Some(m) = &cb.chain_metadata {
        let claimed = (
            m.sapling_commitment_tree_size as u64,
            m.orchard_commitment_tree_size as u64,
            m.ironwood_commitment_tree_size as u64,
        );
        // a 0 counts as "not sent" (some servers leave a pool's size out)
        let differs = |c: u64, s: u64| c != 0 && c != s;
        if differs(claimed.0, sizes.0) || differs(claimed.1, sizes.1) || differs(claimed.2, sizes.2)
        {
            return Err(Error::Mismatch {
                height,
                what: "chainMetadata tree sizes",
            });
        }
    }
    Ok(())
}

/// What [`append_run`] gives: the frontier after each block that asked for it, and the roots of
/// the subtrees each block completed.
type RunResult<H> = (
    Frontier<H, 32>,
    Vec<Option<Frontier<H, 32>>>,
    Vec<Vec<[u8; 32]>>,
);

/// Appends the leaves of a run of blocks to a copy of `frontier` in one batch, which hashes the
/// new nodes level by level (`append_batch_visiting`; for Orchard-shaped trees each level's
/// hashes run in parallel), instead of leaf by leaf. `ends[b]` is the number of leaves of blocks
/// up to `b`; for each block with `want[b]`, the frontier after that block is put together from
/// the nodes the batch completed and the complete nodes of `frontier` (no hashing), so it equals
/// the frontier that appending the leaves one by one gives after that block.
///
/// Returns the frontier after the run, the frontiers asked for, and per block the roots of the
/// subtrees (level [`SUBTREE_LEVEL`]) it completed. `frontier` is not changed.
fn append_run<H: Hashable + Clone>(
    frontier: &Frontier<H, 32>,
    leaves: &[H],
    ends: &[usize],
    want: &[bool],
    to_bytes: impl Fn(&H) -> [u8; 32],
) -> std::result::Result<RunResult<H>, &'static str> {
    let size = tree_size(frontier);
    let mut after = frontier.clone();
    // the nodes the batch completed, per level: (index of the first, nodes)
    let mut levels: Vec<Option<(u64, Vec<H>)>> = vec![None; 33];
    if !leaves.is_empty() {
        let appended = after.append_batch_visiting(leaves, |addr, nodes| {
            levels[usize::from(u8::from(addr.level()))] = Some((addr.index(), nodes.to_vec()));
            Ok::<(), std::convert::Infallible>(())
        });
        if !matches!(appended, Ok(true)) {
            return Err("tree full");
        }
    }
    // the complete nodes of `frontier` that are left neighbours of new nodes: at each level l
    // where (size >> l) is odd, the node (size >> l) - 1
    let mut left: Vec<Option<H>> = vec![None; 33];
    if let Some(v) = frontier.value() {
        let p = u64::from(v.position());
        let ommers = v.ommers();
        let tz = size.trailing_zeros() as usize;
        if tz < 32 {
            // the bits of p below tz are all 1: the leaf's path up to tz is complete, and the
            // first tz ommers are the levels 0..tz
            let mut cur = v.leaf().clone();
            for (l, ommer) in ommers.iter().enumerate().take(tz) {
                cur = H::combine(Level::from(l as u8), ommer, &cur);
            }
            left[tz] = Some(cur);
        }
        for (l, slot) in left.iter_mut().enumerate().take(32).skip(tz + 1) {
            if (size >> l) & 1 == 1 {
                // above tz, p and size have the same bits: this is p's ommer at level l
                let k = (p & ((1u64 << l) - 1)).count_ones() as usize;
                *slot = Some(ommers.get(k).ok_or("frontier ommers")?.clone());
            }
        }
    }
    let node = |l: usize, j: u64| -> Option<H> {
        if let Some((first, nodes)) = &levels[l]
            && j >= *first
            && j - first < nodes.len() as u64
        {
            return Some(nodes[(j - first) as usize].clone());
        }
        if j + 1 == size >> l {
            return left[l].clone();
        }
        None
    };
    let mut frontiers = Vec::with_capacity(ends.len());
    for (&end, &w) in ends.iter().zip(want) {
        let n = size + end as u64;
        if !w {
            frontiers.push(None);
        } else if n == size {
            frontiers.push(Some(frontier.clone()));
        } else {
            let p = n - 1;
            let leaf = node(0, p).ok_or("missing leaf")?;
            let mut ommers = Vec::new();
            for l in 0..32 {
                if (p >> l) & 1 == 1 {
                    ommers.push(node(l, (p >> l) - 1).ok_or("missing ommer")?);
                }
            }
            frontiers.push(Some(
                Frontier::from_parts(Position::from(p), leaf, ommers)
                    .map_err(|_| "frontier parts")?,
            ));
        }
    }
    let mut completed = vec![Vec::new(); ends.len()];
    if let Some((first, nodes)) = &levels[SUBTREE_LEVEL as usize] {
        let mut b = 0;
        for (k, r) in nodes.iter().enumerate() {
            // completed by the block that holds the subtree's last leaf
            let last = ((first + k as u64 + 1) << SUBTREE_LEVEL) - 1;
            while b < ends.len() && size + ends[b] as u64 <= last {
                b += 1;
            }
            completed
                .get_mut(b)
                .ok_or("subtree past the run")?
                .push(to_bytes(r));
        }
    }
    Ok((after, frontiers, completed))
}

/// For tests: an epoch that begins at a later height than its activation block. The blocks
/// before that height are given as the nodes of the history tree that cover them, so the end of
/// an epoch can be tested with a few real blocks before it. Nothing is relaxed after that: with
/// wrong nodes no later header passes [`EpochHistory::check_next_header`].
#[cfg(feature = "test-util")]
pub mod inside_epoch {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use zcash_history::{Entry, EntryLink, Tree, V3, Version};

    use crate::params::branch_id_at;

    static EARLIER: Mutex<BTreeMap<u32, Vec<u8>>> = Mutex::new(BTreeMap::new());

    /// Lets [`super::EpochHistory::new_epoch`] begin at `height`. `peaks`: the serialized nodes
    /// (ZIP 221, V3) of the complete subtrees of the epoch's blocks before it, in order.
    pub fn allow(height: u32, peaks: &[u8]) {
        EARLIER.lock().unwrap().insert(height, peaks.to_vec());
    }

    pub(super) fn tree_before(height: u32) -> Option<Tree<V3>> {
        let bytes = EARLIER.lock().unwrap().get(&height)?.clone();
        let (mut rest, mut len, mut peaks) = (&bytes[..], 0, Vec::new());
        while !rest.is_empty() {
            let node = V3::read(u32::from(branch_id_at(height - 1)), &mut rest).unwrap();
            // a subtree with n leaves takes 2n - 1 places; its children are never looked at
            len += 2 * (V3::end_height(&node) - V3::start_height(&node) + 1) as u32 - 1;
            let child = EntryLink::Stored(0);
            peaks.push((len - 1, Entry::new(node, child, child)));
        }
        Some(Tree::new(len, peaks, vec![]))
    }
}

impl EpochHistory {
    /// Starts the NU8 epoch from the (untrusted) tree states at NU8 activation - 1, as hex strings
    /// in lightwalletd `TreeState` format (fields saplingTree, orchardTree, ironwoodTree).
    pub fn new_nu8(sapling_tree: &str, orchard_tree: &str, ironwood_tree: &str) -> Result<Self> {
        Self::new_epoch(
            nu_activation(NetworkUpgrade::Nu8),
            sapling_tree,
            orchard_tree,
            ironwood_tree,
        )
    }

    /// Starts the epoch that begins at `activation` (NU7 or NU8) from the (untrusted) tree
    /// states at `activation - 1`, in lightwalletd `TreeState` format.
    pub fn new_epoch(
        activation: u32,
        sapling_tree: &str,
        orchard_tree: &str,
        ironwood_tree: &str,
    ) -> Result<Self> {
        let supported = [
            nu_activation(NetworkUpgrade::Nu7),
            nu_activation(NetworkUpgrade::Nu8),
        ];
        // only tests can begin inside an epoch
        #[cfg(feature = "test-util")]
        let earlier = inside_epoch::tree_before(activation);
        #[cfg(not(feature = "test-util"))]
        let earlier: Option<Tree<V3>> = None;
        if earlier.is_none() && !supported.contains(&activation) {
            return Err(Error::Unsupported(format!(
                "history epochs start at NU7 or NU8 activation, not {activation}"
            )));
        }
        let sapling = parse_sapling(sapling_tree)?;
        let orchard = parse_orchard(orchard_tree)?;
        let ironwood = parse_orchard(ironwood_tree)?;
        if ends_uncommitted(&sapling) || ends_uncommitted(&orchard) || ends_uncommitted(&ironwood) {
            return Err(Error::Mismatch {
                height: activation - 1,
                what: "starting tree ends with an uncommitted leaf (its size is not fixed by its root)",
            });
        }
        Ok(EpochHistory {
            branch_id: u32::from(branch_id_at(activation)),
            epoch_start: activation,
            next_height: activation,
            sapling,
            orchard,
            ironwood,
            tree: earlier,
            last: None,
            roots_now: None,
            completed: Default::default(),
            timing: AppendTiming::default(),
        })
    }

    /// True if the next block to append activates a new network upgrade, so it belongs to the
    /// next epoch. Before moving on, check that block's header with [`Self::check_next_header`]:
    /// the activation block commits to the whole epoch that ends here (zips#1420).
    pub fn at_epoch_end(&self) -> bool {
        u32::from(branch_id_at(self.next_height)) != self.branch_id
    }

    /// Height of the next block to append.
    pub fn next_height(&self) -> u32 {
        self.next_height
    }

    /// First height of this epoch.
    pub fn epoch_start(&self) -> u32 {
        self.epoch_start
    }

    /// The frontiers after the last appended block (the starting ones before any block).
    pub fn mark(&self) -> TreeMark {
        TreeMark {
            height: self.next_height - 1,
            sapling: self.sapling.clone(),
            orchard: self.orchard.clone(),
            ironwood: self.ironwood.clone(),
            roots: self.roots_now,
        }
    }

    /// Rebuilds the state of the epoch that starts at `epoch_start` after its blocks `blocks`
    /// (heights `epoch_start..=to`, in order, each with the roots that [`Self::append`] or
    /// [`Self::append_many`] gave for it), without recomputing the note commitment roots of
    /// the blocks up to `mark`:
    ///
    /// - every block's history leaf is appended again from its header, leaf counts and the given
    ///   roots (BLAKE2b only);
    /// - the commitments of the blocks after `mark` are appended again to the mark's frontiers,
    ///   with the same checks as [`Self::append`].
    ///
    /// `mark` must come from this epoch (from `epoch_start - 1` on) and be at or before `to`,
    /// taken while the same blocks were appended. One root per pool is then computed from the
    /// rebuilt frontiers and must equal the roots given for `to`, so a mark or block list that
    /// does not belong together is an error. With the same inputs as the original appends the
    /// result equals appending the blocks to [`Self::new_epoch`] (with its tree states),
    /// except that [`Self::completed_subtrees`] is empty. Wrong roots for earlier blocks give a
    /// different history root, which the next [`Self::check_next_header`] rejects.
    ///
    /// The blocks are taken one at a time, so the caller need not hold them all.
    pub fn restore<'a>(
        epoch_start: u32,
        mark: &TreeMark,
        blocks: impl ExactSizeIterator<
            Item = (u32, &'a BlockHeader, impl Borrow<CompactBlock>, TreeRoots),
        >,
    ) -> Result<Self> {
        let supported = [
            nu_activation(NetworkUpgrade::Nu7),
            nu_activation(NetworkUpgrade::Nu8),
        ];
        if !supported.contains(&epoch_start) {
            return Err(Error::Unsupported(format!(
                "history epochs start at NU7 or NU8 activation, not {epoch_start}"
            )));
        }
        let to = epoch_start + blocks.len() as u32 - 1;
        if mark.height < epoch_start - 1 || mark.height > to {
            return Err(Error::Unsupported(format!(
                "restore: mark at {} is outside {}..={to}",
                mark.height,
                epoch_start - 1
            )));
        }
        let mut h = EpochHistory {
            branch_id: u32::from(branch_id_at(epoch_start)),
            epoch_start,
            next_height: epoch_start,
            sapling: mark.sapling.clone(),
            orchard: mark.orchard.clone(),
            ironwood: mark.ironwood.clone(),
            tree: None,
            last: None,
            roots_now: mark.roots,
            completed: Default::default(),
            timing: AppendTiming::default(),
        };
        for (k, (height, header, cb, roots)) in blocks.enumerate() {
            let cb = cb.borrow();
            if height != epoch_start + k as u32 {
                return Err(Error::Mismatch {
                    height,
                    what: "restore: blocks must be consecutive from the epoch start",
                });
            }
            if u32::from(branch_id_at(height)) != h.branch_id {
                return Err(Error::Unsupported(format!(
                    "height {height} is outside this epoch"
                )));
            }
            let counts = if height <= mark.height {
                leaf_counts(cb)
            } else {
                h.add_commitments(height, cb)?
            };
            h.add_history(height, header, counts, roots)?;
            h.roots_now = Some(roots);
        }
        h.completed = Default::default();
        // also when nothing was appended after the mark: the mark's frontiers must give the
        // roots of the last block (no roots to compare only with no blocks and a mark without
        // them)
        let now = TreeRoots {
            sapling: h.sapling.root().to_bytes(),
            orchard: h.orchard.root().to_bytes(),
            ironwood: h.ironwood.root().to_bytes(),
        };
        if h.roots_now.is_some_and(|r| r != now) {
            return Err(Error::Mismatch {
                height: to,
                what: "restore: the rebuilt frontiers do not give the roots of the last block",
            });
        }
        Ok(h)
    }

    /// Starts the next epoch from where this one ends: same note commitment trees (they do not
    /// reset at network upgrades), new branch id, empty history tree. Only valid at the end of
    /// an epoch ([`Self::at_epoch_end`]).
    pub fn next_epoch(&self) -> Result<Self> {
        if !self.at_epoch_end() {
            return Err(Error::Unsupported(format!(
                "height {} does not start a new epoch",
                self.next_height
            )));
        }
        Ok(EpochHistory {
            branch_id: u32::from(branch_id_at(self.next_height)),
            epoch_start: self.next_height,
            next_height: self.next_height,
            sapling: self.sapling.clone(),
            orchard: self.orchard.clone(),
            ironwood: self.ironwood.clone(),
            tree: None,
            last: None,
            roots_now: self.roots_now,
            completed: Default::default(),
            timing: AppendTiming::default(),
        })
    }

    /// Appends block `height`. `cb` must already have passed `verify_compact_block` against
    /// `header`, with all pool types requested.
    pub fn append(
        &mut self,
        height: u32,
        header: &BlockHeader,
        cb: &CompactBlock,
    ) -> Result<TreeRoots> {
        if height != self.next_height {
            return Err(Error::Mismatch {
                height,
                what: "history: blocks must be appended in order",
            });
        }
        if u32::from(branch_id_at(height)) != self.branch_id {
            return Err(Error::Unsupported(format!(
                "height {height} is outside this epoch"
            )));
        }
        let sizes_before = self.tree_sizes();
        let counts = self.add_commitments(height, cb)?;
        let sizes_after = self.tree_sizes();
        let roots = match self.roots_now {
            Some(r) => TreeRoots {
                sapling: if sizes_after.0 != sizes_before.0 {
                    self.sapling.root().to_bytes()
                } else {
                    r.sapling
                },
                orchard: if sizes_after.1 != sizes_before.1 {
                    self.orchard.root().to_bytes()
                } else {
                    r.orchard
                },
                ironwood: if sizes_after.2 != sizes_before.2 {
                    self.ironwood.root().to_bytes()
                } else {
                    r.ironwood
                },
            },
            None => TreeRoots {
                sapling: self.sapling.root().to_bytes(),
                orchard: self.orchard.root().to_bytes(),
                ironwood: self.ironwood.root().to_bytes(),
            },
        };
        self.roots_now = Some(roots);
        self.add_history(height, header, counts, roots)?;
        Ok(roots)
    }

    /// Appends the block's note commitments to the three frontiers and records the subtrees
    /// it completes. Returns the leaf transaction counts (Sapling, Orchard, Ironwood). On error
    /// the frontiers may hold part of the block.
    fn add_commitments(&mut self, height: u32, cb: &CompactBlock) -> Result<(u64, u64, u64)> {
        self.completed = Default::default();
        let (mut sl, mut ol, mut il) = (Vec::new(), Vec::new(), Vec::new());
        parse_leaves(height, cb, &mut sl, &mut ol, &mut il)?;
        for node in sl {
            if !self.sapling.append(node) {
                return Err(Error::Mismatch {
                    height,
                    what: "sapling tree full",
                });
            }
            if let Some(r) = completed_subtree(&self.sapling) {
                self.completed[0].push(r.to_bytes());
            }
        }
        for node in ol {
            if !self.orchard.append(node) {
                return Err(Error::Mismatch {
                    height,
                    what: "orchard tree full",
                });
            }
            if let Some(r) = completed_subtree(&self.orchard) {
                self.completed[1].push(r.to_bytes());
            }
        }
        for node in il {
            if !self.ironwood.append(node) {
                return Err(Error::Mismatch {
                    height,
                    what: "ironwood tree full",
                });
            }
            if let Some(r) = completed_subtree(&self.ironwood) {
                self.completed[2].push(r.to_bytes());
            }
        }
        check_metadata(height, cb, self.tree_sizes())?;
        Ok(leaf_counts(cb))
    }

    /// Appends the ZIP 221 leaf of block `height` built from its header, leaf transaction
    /// counts and tree roots.
    fn add_history(
        &mut self,
        height: u32,
        header: &BlockHeader,
        counts: (u64, u64, u64),
        roots: TreeRoots,
    ) -> Result<()> {
        let (sapling_tx, orchard_tx, ironwood_tx) = counts;
        let target = expand_bits(header.bits()).ok_or(Error::BadPow {
            height: Some(height),
            reason: "invalid nBits",
        })?;
        let leaf = NodeDataV3 {
            v2: NodeDataV2 {
                v1: NodeData {
                    consensus_branch_id: self.branch_id,
                    subtree_commitment: header.hash(),
                    start_time: header.time(),
                    end_time: header.time(),
                    start_target: header.bits(),
                    end_target: header.bits(),
                    start_sapling_root: roots.sapling,
                    end_sapling_root: roots.sapling,
                    subtree_total_work: work_from_target(target),
                    start_height: height as u64,
                    end_height: height as u64,
                    sapling_tx,
                },
                start_orchard_root: roots.orchard,
                end_orchard_root: roots.orchard,
                orchard_tx,
            },
            start_ironwood_root: roots.ironwood,
            end_ironwood_root: roots.ironwood,
            ironwood_tx,
        };
        match self.tree.as_mut() {
            None => self.tree = Some(Tree::new(1, vec![(0, Entry::new_leaf(leaf))], vec![])),
            Some(t) => {
                t.append_leaf(leaf)
                    .map_err(|e| Error::Malformed(format!("history tree: {e:?}")))?;
            }
        }
        let root_node = self
            .tree
            .as_ref()
            .unwrap()
            .root_node()
            .map_err(|e| Error::Malformed(format!("history tree root: {e:?}")))?
            .data()
            .clone();
        let root = V3::hash(&root_node);
        self.last = Some((height, root, root_node, roots));
        self.next_height = height + 1;
        Ok(())
    }

    /// Appends consecutive blocks like [`Self::append`] (same results), faster:
    ///
    /// * the note commitments of all blocks are appended per pool in one batch
    ///   (`append_run`: level by level, Orchard-shaped levels hashed in parallel on rayon
    ///   threads), and the frontier after every block that changed a pool is put together from
    ///   the batch's nodes;
    /// * the roots of those frontiers (about 1 to 3 ms per pool per block, 32 Pedersen or
    ///   Sinsemilla hashes each) are computed on up to `threads` threads;
    /// * the history leaves are then appended in order.
    ///
    /// Returns what each appended block produced, and the error of the first block that
    /// failed (the blocks before it are appended; the frontiers hold none of the failing
    /// block's commitments). After an error, rebuild: blocks after a failing history append
    /// may be in the frontiers.
    pub fn append_many(
        &mut self,
        blocks: &[(u32, &BlockHeader, &CompactBlock)],
        threads: usize,
    ) -> (Vec<Appended>, Option<Error>) {
        struct Step {
            counts: (u64, u64, u64),
            sizes: (u64, u64, u64),
            completed: [Vec<[u8; 32]>; 3],
            sapling: Option<SaplingFrontier>,
            orchard: Option<OrchardFrontier>,
            ironwood: Option<OrchardFrontier>,
        }
        let t_commit = std::time::Instant::now();
        let mut err = None;
        let start = self.tree_sizes();
        // first every block's commitments, parsed and checked, in lists per pool; `ends` is the
        // list length after each block, `want` whether its frontier is needed for a root
        let (mut sl, mut ol, mut il) = (Vec::new(), Vec::new(), Vec::new());
        let mut ends: [Vec<usize>; 3] = Default::default();
        let mut want: [Vec<bool>; 3] = Default::default();
        let mut counts = Vec::with_capacity(blocks.len());
        let mut before = start;
        // with no roots yet, the first block computes all three
        let mut all = self.roots_now.is_none();
        for (i, (height, _, cb)) in blocks.iter().enumerate() {
            let height = *height;
            if height != self.next_height + i as u32 {
                err = Some(Error::Mismatch {
                    height,
                    what: "history: blocks must be appended in order",
                });
                break;
            }
            if u32::from(branch_id_at(height)) != self.branch_id {
                err = Some(Error::Unsupported(format!(
                    "height {height} is outside this epoch"
                )));
                break;
            }
            let mark = (sl.len(), ol.len(), il.len());
            let checked = parse_leaves(height, cb, &mut sl, &mut ol, &mut il).and_then(|()| {
                let after = (
                    start.0 + sl.len() as u64,
                    start.1 + ol.len() as u64,
                    start.2 + il.len() as u64,
                );
                let full = |what| Err(Error::Mismatch { height, what });
                if after.0 > 1 << 32 {
                    return full("sapling tree full");
                }
                if after.1 > 1 << 32 {
                    return full("orchard tree full");
                }
                if after.2 > 1 << 32 {
                    return full("ironwood tree full");
                }
                check_metadata(height, cb, after)?;
                Ok(after)
            });
            let after = match checked {
                Ok(a) => a,
                Err(e) => {
                    sl.truncate(mark.0);
                    ol.truncate(mark.1);
                    il.truncate(mark.2);
                    err = Some(e);
                    break;
                }
            };
            ends[0].push(sl.len());
            ends[1].push(ol.len());
            ends[2].push(il.len());
            want[0].push(all || after.0 != before.0);
            want[1].push(all || after.1 != before.1);
            want[2].push(all || after.2 != before.2);
            counts.push(leaf_counts(cb));
            before = after;
            all = false;
        }
        // then the three batches, on copies: nothing changes unless all three succeed
        let runs =
            append_run(&self.sapling, &sl, &ends[0], &want[0], |n| n.to_bytes()).and_then(|s| {
                let o = append_run(&self.orchard, &ol, &ends[1], &want[1], |n| n.to_bytes())?;
                let i = append_run(&self.ironwood, &il, &ends[2], &want[2], |n| n.to_bytes())?;
                Ok((s, o, i))
            });
        let ((sap, mut sapf, mut sapc), (orc, mut orcf, mut orcc), (irw, mut irwf, mut irwc)) =
            match runs {
                Ok(r) => r,
                Err(what) => {
                    self.timing.commitments += t_commit.elapsed();
                    return (
                        Vec::new(),
                        Some(Error::Mismatch {
                            height: self.next_height,
                            what,
                        }),
                    );
                }
            };
        self.sapling = sap;
        self.orchard = orc;
        self.ironwood = irw;
        let mut steps: Vec<Step> = Vec::with_capacity(counts.len());
        for (k, c) in counts.into_iter().enumerate() {
            steps.push(Step {
                counts: c,
                sizes: (
                    start.0 + ends[0][k] as u64,
                    start.1 + ends[1][k] as u64,
                    start.2 + ends[2][k] as u64,
                ),
                completed: [
                    std::mem::take(&mut sapc[k]),
                    std::mem::take(&mut orcc[k]),
                    std::mem::take(&mut irwc[k]),
                ],
                sapling: sapf[k].take(),
                orchard: orcf[k].take(),
                ironwood: irwf[k].take(),
            });
        }

        self.timing.commitments += t_commit.elapsed();
        let t_roots = std::time::Instant::now();
        // the roots of all copies, in parallel: jobs are (step, pool)
        let jobs: Vec<(usize, usize)> = steps
            .iter()
            .enumerate()
            .flat_map(|(i, st)| {
                [
                    st.sapling.as_ref().map(|_| (i, 0)),
                    st.orchard.as_ref().map(|_| (i, 1)),
                    st.ironwood.as_ref().map(|_| (i, 2)),
                ]
                .into_iter()
                .flatten()
            })
            .collect();
        let mut computed: Vec<[Option<[u8; 32]>; 3]> = vec![[None; 3]; steps.len()];
        let n = threads.max(1).min(jobs.len().max(1));
        let next = std::sync::atomic::AtomicUsize::new(0);
        let root_of = |(i, pool): (usize, usize)| -> [u8; 32] {
            let st = &steps[i];
            match pool {
                0 => st.sapling.as_ref().unwrap().root().to_bytes(),
                1 => st.orchard.as_ref().unwrap().root().to_bytes(),
                _ => st.ironwood.as_ref().unwrap().root().to_bytes(),
            }
        };
        type Part = (Vec<(usize, usize, [u8; 32])>, [std::time::Duration; 3]);
        let parts: Vec<Part> = std::thread::scope(|sc| {
            let handles: Vec<_> = (0..n)
                .map(|_| {
                    sc.spawn(|| {
                        let mut out = Vec::new();
                        let mut cpu = [std::time::Duration::ZERO; 3];
                        loop {
                            let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let Some(&job) = jobs.get(k) else { break };
                            let t = std::time::Instant::now();
                            out.push((job.0, job.1, root_of(job)));
                            cpu[job.1] += t.elapsed();
                        }
                        (out, cpu)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for (part, cpu) in parts {
            for (i, pool, r) in part {
                computed[i][pool] = Some(r);
                self.timing.root_jobs[pool] += 1;
            }
            for (total, c) in self.timing.root_cpu.iter_mut().zip(cpu) {
                *total += c;
            }
        }
        self.timing.roots += t_roots.elapsed();
        let t_history = std::time::Instant::now();

        // the history leaves, in order
        let mut out = Vec::with_capacity(steps.len());
        for (i, st) in steps.into_iter().enumerate() {
            let (height, header, _) = blocks[i];
            let prev = self.roots_now;
            let pick = |k: usize, old: Option<[u8; 32]>| computed[i][k].or(old).unwrap();
            let roots = TreeRoots {
                sapling: pick(0, prev.map(|r| r.sapling)),
                orchard: pick(1, prev.map(|r| r.orchard)),
                ironwood: pick(2, prev.map(|r| r.ironwood)),
            };
            self.roots_now = Some(roots);
            self.completed = st.completed.clone();
            if let Err(e) = self.add_history(height, header, st.counts, roots) {
                self.timing.history += t_history.elapsed();
                return (out, Some(e));
            }
            out.push(Appended {
                roots,
                sizes: st.sizes,
                completed: st.completed,
            });
        }
        self.timing.history += t_history.elapsed();
        (out, err)
    }

    /// Where the time of [`Self::append_many`] went since this history was made.
    pub fn append_timing(&self) -> AppendTiming {
        self.timing
    }

    /// Roots of the subtrees (Sapling, Orchard, Ironwood; level [`SUBTREE_LEVEL`]) that the last
    /// appended block completed, computed from the verified trees.
    pub fn completed_subtrees(&self) -> &[Vec<[u8; 32]>; 3] {
        &self.completed
    }

    /// Note commitment tree sizes (Sapling, Orchard, Ironwood) after the last appended block,
    /// or of the starting tree states before the first block.
    pub fn tree_sizes(&self) -> (u64, u64, u64) {
        (
            tree_size(&self.sapling),
            tree_size(&self.orchard),
            tree_size(&self.ironwood),
        )
    }

    /// Height of the last appended block.
    pub fn tip_height(&self) -> Option<u32> {
        self.last.as_ref().map(|l| l.0)
    }

    /// History root after the last appended block.
    pub fn history_root(&self) -> Option<[u8; 32]> {
        self.last.as_ref().map(|l| l.1)
    }

    /// Checks `hashBlockCommitments` of the header right after the last appended block.
    /// `auth_data_root` must come from that block's full transactions
    /// ([`crate::fullblock::FullBlock::auth_data_root`]), after its txids were checked against
    /// the same header.
    pub fn check_next_header(&self, next: &BlockHeader, auth_data_root: [u8; 32]) -> Result<()> {
        let (h, root, node, roots) = self
            .last
            .as_ref()
            .ok_or(Error::Unsupported("empty history".into()))?;
        let height = h + 1;
        // `next` must be the header at `height` from the verified header chain; its link to the
        // previous block is checked there, not here.
        let c = blake2b_personal(b"ZcashBlockCommit", &[root, &auth_data_root, &[0u8; 32]]);
        if c != next.block_commitments() {
            return Err(Error::Mismatch {
                height,
                what: "hashBlockCommitments (note trees or history tree differ)",
            });
        }
        // sanity: the root node carries the latest roots and height
        if node.v2.v1.end_sapling_root != roots.sapling
            || node.v2.end_orchard_root != roots.orchard
            || node.end_ironwood_root != roots.ironwood
            || node.v2.v1.end_height != *h as u64
        {
            return Err(Error::Mismatch {
                height,
                what: "history root node end fields",
            });
        }
        Ok(())
    }
}

/// Roots of tree states given in lightwalletd `TreeState` format (hex `saplingTree`,
/// `orchardTree`, `ironwoodTree`; empty string = empty tree). Used to check a server's
/// `TreeState` against the roots this crate computed for the same height.
/// Sizes (number of leaves) of the trees in a lightwalletd `TreeState`. Needed besides the
/// roots: appending the empty-leaf value moves the size but leaves the root unchanged.
pub fn tree_state_sizes(
    sapling_tree: &str,
    orchard_tree: &str,
    ironwood_tree: &str,
) -> Result<(u64, u64, u64)> {
    Ok((
        tree_size(&parse_sapling(sapling_tree)?),
        tree_size(&parse_orchard(orchard_tree)?),
        tree_size(&parse_orchard(ironwood_tree)?),
    ))
}

pub fn tree_state_roots(
    sapling_tree: &str,
    orchard_tree: &str,
    ironwood_tree: &str,
) -> Result<TreeRoots> {
    Ok(TreeRoots {
        sapling: parse_sapling(sapling_tree)?.root().to_bytes(),
        orchard: parse_orchard(orchard_tree)?.root().to_bytes(),
        ironwood: parse_orchard(ironwood_tree)?.root().to_bytes(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cheap, order- and level-sensitive stand-in for the tree hashes, so the batch can be
    /// checked against leaf-by-leaf appends over millions of leaves.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct H64(u64);

    impl Hashable for H64 {
        fn empty_leaf() -> Self {
            H64(0x5555)
        }
        fn combine(level: Level, a: &Self, b: &Self) -> Self {
            let mut x = a.0.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                ^ b.0.rotate_left(17)
                ^ u64::from(u8::from(level)).wrapping_mul(0xC2B2_AE3D_27D4_EB4F);
            x ^= x >> 29;
            x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
            x ^= x >> 32;
            H64(x)
        }
    }

    fn bytes(h: &H64) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&h.0.to_le_bytes());
        b
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0 >> 11
        }
    }

    /// The batch must give, after every block, exactly the frontier and completed subtrees of
    /// appending the leaves one by one: from empty and from trees whose size sits on and next
    /// to power-of-two and subtree boundaries, with empty blocks, single-leaf blocks, and runs
    /// that complete one or several subtrees.
    #[test]
    fn append_run_equals_leaf_by_leaf_appends() {
        let sub = 1u64 << SUBTREE_LEVEL;
        let starts = [
            0,
            1,
            2,
            3,
            5,
            7,
            8,
            9,
            255,
            256,
            1023,
            sub - 1,
            sub,
            sub + 1,
            2 * sub - 3,
            3 * sub,
            4 * sub - 1,
            1_000_003,
        ];
        let mut rng = Rng(7);
        let mut leaf_id = 1u64;
        let (mut subtrees, mut asked) = (0, 0);
        for &start in &starts {
            let mut prior = Frontier::<H64, 32>::empty();
            for _ in 0..start {
                assert!(prior.append(H64(leaf_id)));
                leaf_id += 1;
            }
            for round in 0..6 {
                let blocks = 1 + rng.next() % 40;
                let mut leaves = Vec::new();
                let mut ends = Vec::new();
                let mut want = Vec::new();
                for b in 0..blocks {
                    let n = match rng.next() % 10 {
                        0..=2 => 0,
                        3 => 1,
                        // a block that may complete a subtree or more
                        4 if round % 2 == 1 && b % 7 == 3 => sub + rng.next() % 5,
                        _ => rng.next() % 30,
                    };
                    for _ in 0..n {
                        leaves.push(H64(leaf_id));
                        leaf_id += 1;
                    }
                    ends.push(leaves.len());
                    want.push(round == 0 || !rng.next().is_multiple_of(3));
                }
                let (after, frontiers, completed) =
                    append_run(&prior, &leaves, &ends, &want, bytes).unwrap();
                let mut seq = prior.clone();
                let mut k = 0;
                for b in 0..ends.len() {
                    let mut done = Vec::new();
                    while k < ends[b] {
                        assert!(seq.append(leaves[k].clone()));
                        if let Some(r) = completed_subtree(&seq) {
                            done.push(bytes(&r));
                        }
                        k += 1;
                    }
                    assert_eq!(completed[b], done, "start {start} round {round} block {b}");
                    subtrees += done.len();
                    if want[b] {
                        asked += 1;
                        assert_eq!(
                            frontiers[b].as_ref(),
                            Some(&seq),
                            "start {start} round {round} block {b}"
                        );
                        assert_eq!(frontiers[b].as_ref().unwrap().root(), seq.root());
                    } else {
                        assert!(frontiers[b].is_none());
                    }
                }
                assert_eq!(after, seq, "start {start} round {round}");
                prior = after;
            }
        }
        // the cases above did happen
        assert!(
            subtrees >= 20 && asked >= 500,
            "{subtrees} subtrees, {asked} frontiers"
        );
    }
}

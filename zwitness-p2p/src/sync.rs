//! Header sync from one or more peers into a verified [`HeaderChain`].
//!
//! Every header a peer sends is fully verified (link, Equihash, target, difficulty adjustment,
//! time rules). When a peer offers a branch that forks from our chain, the branch is verified on
//! a copy and adopted only if its headers carry more work than ours above the fork point (the
//! usual most-work rule). A peer can therefore only make us follow a chain with valid proof of
//! work and more of it; it cannot make us accept anything else. As in BIP157 clients, the
//! guarantee is "at least one honest peer": a client cut off from all honest peers can be kept
//! on an old (but valid) chain, which is why tips are compared across several peers.

use std::time::{Duration, Instant};

use zwitness_core::Error;
use zwitness_core::chain::HeaderChain;
use zwitness_core::daa::CONTEXT_LEN;
use zwitness_core::error::Result;
use zwitness_core::header::BlockHeader;
use zwitness_core::util::verify_threads;

use crate::codec::MAX_HEADERS_PER_MESSAGE;
use crate::peer::Peer;

/// Longest competing branch we are willing to download and verify from one peer. A branch is
/// taken only if it gets more work than ours within this many headers after the fork, so "the
/// chain with the most work" holds for forks up to this depth (20,000 blocks are about 5.8 days
/// at 25 s per block).
pub const MAX_BRANCH_LEN: usize = 20_000;

/// A trusted starting point: block `height` with `hash`, plus the hash of block
/// `height - CONTEXT_LEN` used as the `getheaders` locator for the context headers.
#[derive(Clone, Copy, Debug)]
pub struct Checkpoint {
    pub height: u32,
    pub hash: [u8; 32],
    pub context_parent: [u8; 32],
}

fn h32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}

impl Checkpoint {
    /// NU7 activation + 112 (3,543,517): its difficulty context starts at the NU7 activation
    /// block, the first block whose note commitments can be checked. Hashes in protocol byte
    /// order; identical from zec.rocks lightwalletd (GetBlock) and from five P2P peers of
    /// different operators, whose headers linked from the parent and agreed, 2026-12-26.
    pub fn mainnet_nu7() -> Self {
        Checkpoint {
            height: 3_543_517,
            hash: h32("5d1eca65497ad1f099828acb7bc90aede5df323be1b1d9397ae6270000000000"),
            context_parent: h32("b420eba879fc9309510c5bdd83a07a314b11792a847f924056db100000000000"),
        }
    }

    /// NU8 activation + 112 (the first height whose difficulty context lies inside NU8 is
    /// 3,685,113). Hashes in protocol byte order. Both values were seen identically in P2P headers
    /// from a Zebra 8.0.1 peer and in zec.rocks lightwalletd data (compact block / TreeState),
    /// 2026-12-26.
    pub fn mainnet_nu8() -> Self {
        Checkpoint {
            height: 3_685_112,
            hash: h32("0d0cb589f20ee961672bee881cef985f1a7eb088b01949ff3817ce0000000000"),
            context_parent: h32("61645a873359f2fc2180ba71e31116bfc0888acef40e1c44efaa700000000000"),
        }
    }
}

/// Downloads the checkpoint context from `peer` and returns a chain whose tip is the checkpoint
/// or later.
pub fn bootstrap(peer: &mut Peer, cp: &Checkpoint) -> Result<HeaderChain> {
    let hs = peer.get_headers(&[cp.context_parent])?;
    if hs.len() < CONTEXT_LEN {
        return Err(Error::Malformed(format!(
            "peer sent {} headers for the checkpoint context",
            hs.len()
        )));
    }
    if hs[0].prev_hash() != cp.context_parent {
        return Err(Error::BadLink {
            height: cp.height + 1 - CONTEXT_LEN as u32,
            reason: "context does not start at the checkpoint parent",
        });
    }
    let mut chain = HeaderChain::from_checkpoint(cp.height, cp.hash, hs[..CONTEXT_LEN].to_vec())?;
    chain.extend(hs[CONTEXT_LEN..].to_vec(), verify_threads())?;
    peer.more = hs.len() >= MAX_HEADERS_PER_MESSAGE;
    Ok(chain)
}

/// What one sync round with a peer did.
#[derive(Debug, Default, Clone)]
pub struct SyncReport {
    /// Headers appended on our current branch.
    pub added: usize,
    /// Set when we switched to the peer's branch: (fork height, our old tip height).
    pub reorg: Option<(u32, u32)>,
    /// Set when the peer offered a branch with less work, which we kept away from: fork height.
    pub rejected_weaker_branch: Option<u32>,
    /// The turn of [`sync_from_peer_for`] ended before the peer's headers on top of our tip did.
    pub more: bool,
    /// The turn ended before a competing branch did, which has less work than ours so far: fork
    /// height and headers of it so far. The next call with this peer goes on from there.
    pub unfinished_branch: Option<(u32, usize)>,
    /// `rejected_weaker_branch` was given up after [`MAX_BRANCH_LEN`] headers, though the peer
    /// has more of it: with all of them it might have more work than ours.
    pub branch_limit: bool,
}

/// A peer's headers past the ones we already have.
struct PastShared {
    /// Height of the last header the peer is known to share with our chain.
    shared: u32,
    /// Its headers after that one (none: it told us of nothing after it).
    new: Vec<BlockHeader>,
    /// Whether the message was full, so that the peer may have more.
    full: bool,
}

/// Most questions to one peer about where its chain leaves ours. Each one narrows the range
/// by a factor of 64, so four are enough for any chain length.
const MAX_FORK_QUESTIONS: usize = 6;

/// Asks `peer` for headers and leaves out the ones we already have.
///
/// A peer answers with at most 160 headers after the newest locator hash it knows (Zebra:
/// `find_chain_intersection`, `MAX_FIND_BLOCK_HEADERS_RESULTS`). A locator gets sparse going
/// down, so if we are on a long stale branch that hash can be more than 160 blocks below the
/// fork, and a full answer then holds only headers we have. That does not mean the peer is
/// behind: the fork is between those headers and the lowest locator hash it did not know, so
/// ask again with a locator for that range.
fn headers_after_shared(peer: &mut Peer, chain: &HeaderChain) -> Result<PastShared> {
    let mut locator = chain.locator();
    let mut shared = None;
    // lowest height of our chain the peer is known not to have
    let mut not_known: Option<u32> = None;
    for _ in 0..MAX_FORK_QUESTIONS {
        let mut hs = peer.get_headers(&locator)?;
        let Some(first) = hs.first() else {
            break;
        };
        let parent = first.prev_hash();
        let from = chain.height_of(&parent).ok_or(Error::BadLink {
            height: chain.tip_height() + 1,
            reason: "peer headers do not connect to our chain",
        })?;
        let full = hs.len() >= MAX_HEADERS_PER_MESSAGE;
        let known = hs
            .iter()
            .zip(from + 1..)
            .take_while(|(h, x)| chain.get(*x).is_some_and(|ours| ours.hash() == h.hash()))
            .count();
        hs.drain(..known);
        let upto = from + known as u32;
        shared = Some(upto);
        // the lowest hash of the locator above the one the answer starts from; if there is none
        // (the peer knows the first one), the bound of the question before still holds
        not_known = locator
            .iter()
            .position(|h| *h == parent)
            .and_then(|i| i.checked_sub(1))
            .and_then(|i| chain.height_of(&locator[i]))
            .or(not_known);
        match not_known {
            Some(high) if hs.is_empty() && full && upto < high => {
                locator = chain.locator_between(upto, high);
            }
            _ => {
                return Ok(PastShared {
                    shared: upto,
                    new: hs,
                    full,
                });
            }
        }
    }
    Ok(PastShared {
        shared: shared.unwrap_or(chain.tip_height()),
        new: Vec::new(),
        full: false,
    })
}

/// Pulls headers from `peer` until it has nothing more for us.
pub fn sync_from_peer(peer: &mut Peer, chain: &mut HeaderChain) -> Result<SyncReport> {
    sync_from_peer_for(peer, chain, Duration::MAX)
}

/// Like [`sync_from_peer`], but asks for no further headers once `turn` has passed, and says in
/// the report that the peer has more (`more`, `unfinished_branch`). What it sent is kept, so the
/// caller can go on with another peer: one slow peer does not set the pace of a long sync.
///
/// `turn` is not a deadline. It is looked at between requests, so a call can take longer by what
/// is under way then: one search for the fork (at most `MAX_FORK_QUESTIONS` requests, each with
/// the peer's timeout for sending it and again for the answer) and the verification of at most 160 headers.
///
/// A competing branch is verified next to our chain and replaces it as soon as its verified
/// headers have more work, never before. Until then it stays with the peer (`Peer::branch`),
/// and the next call goes on where this one stopped; it is lost with the connection.
pub fn sync_from_peer_for(
    peer: &mut Peer,
    chain: &mut HeaderChain,
    turn: Duration,
) -> Result<SyncReport> {
    let t0 = Instant::now();
    let mut report = SyncReport::default();
    loop {
        // the peer's branch, its next headers, and whether that message was full
        let (mut alt, mut batch, mut full) = match next_of_kept_branch(peer, chain)? {
            Some(x) => x,
            None => {
                let PastShared { shared, new, full } = headers_after_shared(peer, chain)?;
                peer.more = false; // until these are taken
                if new.is_empty() {
                    return Ok(report);
                }
                if shared == chain.tip_height() {
                    let before = chain.tip_height();
                    let r = chain.extend(new, verify_threads());
                    report.added += (chain.tip_height() - before) as usize;
                    r?;
                    peer.more = full;
                    if !full {
                        return Ok(report);
                    }
                    if t0.elapsed() >= turn {
                        report.more = true;
                        return Ok(report);
                    }
                    continue;
                }
                let mut alt = chain.clone();
                alt.truncate(shared)?;
                (alt, new, full)
            }
        };
        let fork = last_shared(chain, &alt);
        loop {
            let r = alt.extend(batch, verify_threads());
            if alt.work_after(fork) > chain.work_after(fork) {
                report.reorg = Some((fork, chain.tip_height()));
                *chain = alt;
                r?;
                peer.more = full;
                if full && t0.elapsed() < turn {
                    break; // what follows extends our tip
                }
                report.more = full;
                return Ok(report);
            }
            r?;
            let len = (alt.tip_height() - fork) as usize;
            if full && len >= MAX_BRANCH_LEN {
                report.rejected_weaker_branch = Some(fork);
                report.branch_limit = true;
                return Ok(report);
            }
            if full && t0.elapsed() >= turn {
                report.unfinished_branch = Some((fork, len));
                peer.branch = Some(alt);
                return Ok(report);
            }
            batch = if full {
                peer.get_headers(&alt.locator())?
            } else {
                Vec::new()
            };
            full = batch.len() >= MAX_HEADERS_PER_MESSAGE;
            let Some(first) = batch.first() else {
                report.rejected_weaker_branch = Some(fork);
                peer.branch = Some(alt);
                return Ok(report);
            };
            if first.prev_hash() != alt.tip().hash() {
                return Err(Error::BadLink {
                    height: alt.tip_height() + 1,
                    reason: "peer branch is not contiguous",
                });
            }
        }
    }
}

/// The branch kept from an earlier call with this peer, and what the peer has after it (maybe
/// nothing). `None`: there is none, or the peer has left it, or it is part of our chain now.
fn next_of_kept_branch(
    peer: &mut Peer,
    chain: &HeaderChain,
) -> Result<Option<(HeaderChain, Vec<BlockHeader>, bool)>> {
    let Some(alt) = peer.branch.take() else {
        return Ok(None);
    };
    if chain.get(alt.tip_height()).map(BlockHeader::hash) == Some(alt.tip().hash()) {
        return Ok(None);
    }
    let hs = peer.get_headers(&alt.locator())?;
    let goes_on = hs.first().is_none_or(|h| h.prev_hash() == alt.tip().hash());
    let full = hs.len() >= MAX_HEADERS_PER_MESSAGE;
    Ok(goes_on.then_some((alt, hs, full)))
}

/// Height of the last header two chains from the same checkpoint share.
fn last_shared(a: &HeaderChain, b: &HeaderChain) -> u32 {
    let mut h = a.tip_height().min(b.tip_height());
    while a.get(h).map(BlockHeader::hash) != b.get(h).map(BlockHeader::hash) {
        h -= 1;
    }
    h
}

/// How a peer's best chain relates to ours, after syncing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerView {
    /// The peer has no headers we lack. Its best chain contains the newest locator hash it
    /// recognised; with `getheaders` alone this cannot be told apart from "behind us by a few
    /// blocks", so it means "nothing new from this peer", not "same tip".
    NothingNew,
    /// The peer is on our chain but behind; its last header is at this height.
    Behind(u32),
    /// The peer has headers we do not have yet (connecting to our tip).
    Ahead,
    /// The peer follows a different branch from this fork height.
    Diverged(u32),
}

/// Asks `peer` for headers after our tip and classifies the answer, without changing `chain`.
pub fn compare_with_peer(peer: &mut Peer, chain: &HeaderChain) -> Result<PeerView> {
    let PastShared { shared, new, .. } = headers_after_shared(peer, chain)?;
    Ok(if new.is_empty() {
        if shared == chain.tip_height() {
            PeerView::NothingNew
        } else {
            PeerView::Behind(shared)
        }
    } else if shared == chain.tip_height() {
        PeerView::Ahead
    } else {
        PeerView::Diverged(shared)
    })
}

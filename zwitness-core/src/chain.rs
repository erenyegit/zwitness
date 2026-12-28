//! A contiguous chain of verified headers, grown from a trusted checkpoint.
//!
//! Trust assumption: the checkpoint `(height, hash)` is correct. It plays the same role as the
//! checkpoints wallets already ship. The context headers before it are authenticated by hash
//! linkage back from the checkpoint; every header after it is fully checked.
//!
//! Competing branches (reorgs) are compared by the work their verified headers represent:
//! [`HeaderChain::work_after`] sums the work of the headers above a height, so two chains that
//! share everything up to a fork height can be compared directly.

use std::sync::Arc;

use primitive_types::U256;

use crate::daa::{CONTEXT_LEN, PrevBlock, check_header_rules};
use crate::error::{Error, Result};
use crate::header::BlockHeader;
use crate::params::MAX_FUTURE_BLOCK_TIME;
use crate::util::work_from_target;

/// The block version rule of the protocol spec (section 7.6, "The block version number MUST be
/// greater than or equal to 4"), with Zebra's reading of a set high bit as invalid too
/// (`check_version` in zebra-chain `block/serialize.rs`).
pub fn check_version(height: u32, version: u32) -> Result<()> {
    if version >> 31 != 0 || version < 4 {
        return Err(Error::Malformed(format!(
            "block {height}: header version {version:#x} (must be at least 4)"
        )));
    }
    Ok(())
}

/// Rejects a header time more than [`MAX_FUTURE_BLOCK_TIME`] after `now` (seconds since the
/// Unix epoch, the local clock).
pub fn check_future_time(height: u32, time: u32, now: u64) -> Result<()> {
    if u64::from(time) > now.saturating_add(MAX_FUTURE_BLOCK_TIME) {
        return Err(Error::BadTime {
            height,
            reason: "more than two hours ahead of the local clock",
        });
    }
    Ok(())
}

#[derive(Clone)]
pub struct HeaderChain {
    start_height: u32,
    checkpoint_height: u32,
    // Arc: cloning a chain (branch checks, snapshots for readers) copies pointers, not headers.
    headers: Vec<Arc<BlockHeader>>,
}

impl HeaderChain {
    /// `context` must be the `CONTEXT_LEN` headers ending with the checkpoint block itself.
    pub fn from_checkpoint(height: u32, hash: [u8; 32], context: Vec<BlockHeader>) -> Result<Self> {
        if context.len() < CONTEXT_LEN {
            return Err(Error::Unsupported(format!(
                "checkpoint needs {CONTEXT_LEN} context headers"
            )));
        }
        if context.last().unwrap().hash() != hash {
            return Err(Error::BadLink {
                height,
                reason: "checkpoint hash",
            });
        }
        let start_height = height + 1 - context.len() as u32;
        for (i, pair) in context.windows(2).enumerate() {
            if pair[1].prev_hash() != pair[0].hash() {
                return Err(Error::BadLink {
                    height: start_height + i as u32 + 1,
                    reason: "previous-block hash",
                });
            }
        }
        for (i, h) in context.iter().enumerate() {
            h.verify_pow()
                .map_err(|e| with_height(e, start_height + i as u32))?;
        }
        Ok(HeaderChain {
            start_height,
            checkpoint_height: height,
            headers: context.into_iter().map(Arc::new).collect(),
        })
    }

    pub fn checkpoint_height(&self) -> u32 {
        self.checkpoint_height
    }

    /// Lowest height held (start of the checkpoint context).
    pub fn start_height(&self) -> u32 {
        self.start_height
    }

    pub fn tip_height(&self) -> u32 {
        self.start_height + self.headers.len() as u32 - 1
    }

    pub fn tip(&self) -> &BlockHeader {
        self.headers.last().unwrap()
    }

    /// Shared handle to the header at `height`.
    pub fn get_arc(&self, height: u32) -> Option<Arc<BlockHeader>> {
        height
            .checked_sub(self.start_height)
            .and_then(|i| self.headers.get(i as usize))
            .cloned()
    }

    pub fn get(&self, height: u32) -> Option<&BlockHeader> {
        height
            .checked_sub(self.start_height)
            .and_then(|i| self.headers.get(i as usize))
            .map(|h| h.as_ref())
    }

    /// Height of the block with this hash, if it is in the chain.
    pub fn height_of(&self, hash: &[u8; 32]) -> Option<u32> {
        self.headers
            .iter()
            .rposition(|h| h.hash() == *hash)
            .map(|i| self.start_height + i as u32)
    }

    /// Verifies `header` as the next block and appends it.
    pub fn push(&mut self, header: BlockHeader) -> Result<()> {
        let pow = header.verify_pow();
        self.push_with_pow(header, pow)
    }

    /// Verifies `headers` as the next blocks and appends them, like calling [`Self::push`] for
    /// each in turn (same checks, same result): the Equihash solutions, which are independent
    /// of each other and most of the cost, are checked on up to `threads` threads first; links
    /// and difficulty rules are then checked in order. Stops at the first bad header, keeping
    /// the ones before it.
    pub fn extend(&mut self, headers: Vec<BlockHeader>, threads: usize) -> Result<()> {
        let n = threads.max(1).min(headers.len().max(1));
        let size = headers.len().div_ceil(n).max(1);
        let pow: Vec<Result<()>> = std::thread::scope(|s| {
            let parts: Vec<_> = headers
                .chunks(size)
                .map(|part| {
                    s.spawn(move || part.iter().map(|h| h.verify_pow()).collect::<Vec<_>>())
                })
                .collect();
            parts.into_iter().flat_map(|p| p.join().unwrap()).collect()
        });
        for (h, p) in headers.into_iter().zip(pow) {
            self.push_with_pow(h, p)?;
        }
        Ok(())
    }

    /// [`Self::push`] with the header's own Equihash check already done (`pow`).
    fn push_with_pow(&mut self, header: BlockHeader, pow: Result<()>) -> Result<()> {
        let height = self.tip_height() + 1;
        if header.prev_hash() != self.tip().hash() {
            return Err(Error::BadLink {
                height,
                reason: "previous-block hash",
            });
        }
        check_version(height, header.version())?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        check_future_time(height, header.time(), now)?;
        pow.map_err(|e| with_height(e, height))?;
        let n = self.headers.len();
        let prev: Vec<PrevBlock> = self.headers[n - CONTEXT_LEN..]
            .iter()
            .map(|h| PrevBlock {
                time: h.time(),
                bits: h.bits(),
            })
            .collect();
        check_header_rules(height, header.time(), header.bits(), &prev)?;
        self.headers.push(Arc::new(header));
        Ok(())
    }

    /// Appends `header` without any check, for tests that need a branch nobody mined.
    #[cfg(feature = "test-util")]
    pub fn push_unchecked(&mut self, header: BlockHeader) {
        self.headers.push(Arc::new(header));
    }

    /// Drops every header above `height`. The checkpoint itself can never be dropped.
    pub fn truncate(&mut self, height: u32) -> Result<()> {
        if height < self.checkpoint_height {
            return Err(Error::Unsupported(format!(
                "cannot roll back below the checkpoint {}",
                self.checkpoint_height
            )));
        }
        if height < self.tip_height() {
            self.headers
                .truncate((height - self.start_height + 1) as usize);
        }
        Ok(())
    }

    /// Total work of the headers above `height` (exclusive) up to the tip.
    pub fn work_after(&self, height: u32) -> U256 {
        let mut w = U256::zero();
        for h in (height + 1)..=self.tip_height() {
            if let Ok(t) = self.get(h).unwrap().target() {
                w += work_from_target(t);
            }
        }
        w
    }

    /// Block locator for `getheaders`: the tip, then exponentially sparser hashes back to the
    /// checkpoint (included last).
    pub fn locator(&self) -> Vec<[u8; 32]> {
        let mut out = Vec::new();
        let mut h = self.tip_height();
        let mut step = 1u32;
        loop {
            out.push(self.get(h).unwrap().hash());
            if h <= self.checkpoint_height || out.len() >= 32 {
                break;
            }
            if out.len() >= 10 {
                step *= 2;
            }
            h = h.saturating_sub(step).max(self.checkpoint_height);
        }
        if *out.last().unwrap() != self.get(self.checkpoint_height).unwrap().hash() {
            out.push(self.get(self.checkpoint_height).unwrap().hash());
        }
        out
    }

    /// Locator for finding where a peer leaves our chain between two heights: up to 65 hashes
    /// spread evenly from below `high` down to `low` (included last).
    pub fn locator_between(&self, low: u32, high: u32) -> Vec<[u8; 32]> {
        let step = (high - low).div_ceil(64).max(1);
        let mut out = Vec::new();
        let mut h = high.saturating_sub(step);
        while h > low {
            out.push(self.get(h).unwrap().hash());
            h = h.saturating_sub(step);
        }
        out.push(self.get(low).unwrap().hash());
        out
    }
}

fn with_height(e: Error, height: u32) -> Error {
    match e {
        Error::BadPow { reason, .. } => Error::BadPow {
            height: Some(height),
            reason,
        },
        other => other,
    }
}

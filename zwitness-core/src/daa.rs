//! Difficulty adjustment and block time rules for heights after NU7 (ZIP 218), following Zebra's
//! `AdjustedDifficulty` (`zebra-state/src/service/check/difficulty.rs`).
//!
//! Only candidates whose whole 113-block context is after NU7 activation are supported, so the
//! pre-NU7 parameters and any transition handling are never needed.

use primitive_types::U256;
use zcash_protocol::consensus::NetworkUpgrade;

use crate::error::{Error, Result};
use crate::params::*;
use crate::util::{expand_bits, to_compact};

/// Number of previous blocks the rules look at: averaging window + median span.
pub const CONTEXT_LEN: usize = POST_NU7_AVERAGING_WINDOW + POW_MEDIAN_BLOCK_SPAN;

/// One previous block as seen by the rules.
#[derive(Clone, Copy, Debug)]
pub struct PrevBlock {
    pub time: u32,
    pub bits: u32,
}

fn median(mut xs: Vec<u32>) -> u32 {
    xs.sort_unstable();
    xs[xs.len() / 2]
}

/// Median of the last 11 block times. `prev` is in chain order (oldest first).
pub fn median_time_past(prev: &[PrevBlock]) -> u32 {
    let n = prev.len();
    median(
        prev[n - POW_MEDIAN_BLOCK_SPAN..]
            .iter()
            .map(|p| p.time)
            .collect(),
    )
}

fn check_supported(height: u32, prev: &[PrevBlock]) -> Result<()> {
    let min = nu_activation(NetworkUpgrade::Nu7) + CONTEXT_LEN as u32;
    if height < min {
        return Err(Error::Unsupported(format!(
            "difficulty rules before height {min}"
        )));
    }
    if prev.len() < CONTEXT_LEN {
        return Err(Error::Unsupported(format!(
            "need {CONTEXT_LEN} previous blocks, got {}",
            prev.len()
        )));
    }
    Ok(())
}

/// Expected `nBits` for the block at `height`, given the previous blocks in chain order.
pub fn expected_bits(height: u32, prev: &[PrevBlock]) -> Result<u32> {
    check_supported(height, prev)?;
    // most recent first, as in Zebra's context
    let ctx: Vec<PrevBlock> = prev[prev.len() - CONTEXT_LEN..]
        .iter()
        .rev()
        .copied()
        .collect();
    let w = POST_NU7_AVERAGING_WINDOW;

    // floor(sum(targets) / w), summing quotients and remainders separately as Zebra does
    let divisor = U256::from(w);
    let (mut q, mut r) = (U256::zero(), U256::zero());
    for p in &ctx[..w] {
        let t = expand_bits(p.bits).ok_or(Error::BadDifficulty {
            height,
            expected: 0,
            got: p.bits,
        })?;
        let (qq, rr) = t.div_mod(divisor);
        q += qq;
        r += rr;
    }
    let mean = q + r / divisor;

    let timespan = w as i64 * POST_NU7_TARGET_SPACING; // 2550 s
    let newer = median(
        ctx[..POW_MEDIAN_BLOCK_SPAN]
            .iter()
            .map(|p| p.time)
            .collect(),
    ) as i64;
    let older = median(
        ctx[w..w + POW_MEDIAN_BLOCK_SPAN]
            .iter()
            .map(|p| p.time)
            .collect(),
    ) as i64;
    // Rust integer division truncates toward zero, as the spec requires
    let damped = timespan + (newer - older - timespan) / POW_DAMPING_FACTOR;
    let min_ts = timespan * (100 - POW_MAX_ADJUST_UP_PERCENT) / 100;
    let max_ts = timespan * (100 + POW_MAX_ADJUST_DOWN_PERCENT) / 100;
    let bounded = damped.clamp(min_ts, max_ts);

    let threshold = (mean / U256::from(timespan as u64)) * U256::from(bounded as u64);
    Ok(to_compact(threshold.min(pow_limit())))
}

/// Checks `nBits` and the median-time-past rules for the block at `height`.
pub fn check_header_rules(height: u32, time: u32, bits: u32, prev: &[PrevBlock]) -> Result<()> {
    let expected = expected_bits(height, prev)?;
    if expected != bits {
        return Err(Error::BadDifficulty {
            height,
            expected,
            got: bits,
        });
    }
    let mtp = median_time_past(prev);
    if time <= mtp {
        return Err(Error::BadTime {
            height,
            reason: "not after median time past",
        });
    }
    if time > mtp + BLOCK_MAX_TIME_SINCE_MEDIAN {
        return Err(Error::BadTime {
            height,
            reason: "more than 90 minutes after median time past",
        });
    }
    Ok(())
}

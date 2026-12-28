//! Mainnet consensus constants used by the verifier.
//!
//! Network upgrade heights and branch ids come from `zcash_protocol` (see [`nu_activation`]); the
//! unit tests pin them to the values in Zebra's `zebra-chain/src/parameters/constants.rs`
//! (checked 2026-12-26) so that a dependency change cannot silently move them.
//!
//! Difficulty constants follow Zebra's `difficulty.rs` / `network_upgrade.rs` for heights after
//! NU7 (ZIP 218): 25 s spacing, averaging window 102, median span 11, damping 4, max adjustment
//! up 16 % / down 32 %, max time since median 90 minutes.

use primitive_types::U256;
use zcash_protocol::consensus::{BlockHeight, BranchId, MainNetwork, NetworkUpgrade, Parameters};

/// Serialized block header size on mainnet: 140-byte Equihash input + nonce, then
/// compactSize(1344) (3 bytes) + 1344-byte solution.
pub const HEADER_SIZE: usize = 1487;
/// Equihash input: version .. nBits (108 bytes), followed by the 32-byte nonce.
pub const EQUIHASH_INPUT_LEN: usize = 108;
pub const EQUIHASH_N: u32 = 200;
pub const EQUIHASH_K: u32 = 9;
pub const SOLUTION_SIZE: usize = 1344;

pub const POST_NU7_TARGET_SPACING: i64 = 25;
pub const POST_NU7_AVERAGING_WINDOW: usize = 102;
pub const POW_MEDIAN_BLOCK_SPAN: usize = 11;
pub const POW_DAMPING_FACTOR: i64 = 4;
pub const POW_MAX_ADJUST_UP_PERCENT: i64 = 16;
pub const POW_MAX_ADJUST_DOWN_PERCENT: i64 = 32;
pub const BLOCK_MAX_TIME_SINCE_MEDIAN: u32 = 90 * 60;
/// A header more than this far ahead of the local clock is not accepted (yet): zcashd
/// `CheckBlockHeader`, Zebra `Header::time_is_valid_at` (two hours).
pub const MAX_FUTURE_BLOCK_TIME: u64 = 2 * 60 * 60;

/// Mainnet proof-of-work limit, 2^243 - 1.
pub fn pow_limit() -> U256 {
    (U256::one() << 243) - U256::one()
}

/// Activation height of a network upgrade on mainnet, from `zcash_protocol`.
pub fn nu_activation(nu: NetworkUpgrade) -> u32 {
    let h: BlockHeight = MainNetwork
        .activation_height(nu)
        .expect("upgrade is scheduled on mainnet");
    u32::from(h)
}

/// First height of the history epoch (NU7 or NU8 activation) that holds `height`; heights
/// before NU8 count as the NU7 epoch.
pub fn epoch_start(height: u32) -> u32 {
    let nu8 = nu_activation(NetworkUpgrade::Nu8);
    if height >= nu8 {
        nu8
    } else {
        nu_activation(NetworkUpgrade::Nu7)
    }
}

/// The consensus branch id that applies at `height` on mainnet.
pub fn branch_id_at(height: u32) -> BranchId {
    BranchId::for_height(&MainNetwork, BlockHeight::from_u32(height))
}

/// First height whose note commitments this version can verify: NU7 activation. Its epoch
/// uses ZIP 221 V3 history nodes (as do NU6.3 and NU8, per Zebra `history_tree.rs`), and the
/// difficulty rules are checked from NU7 activation + 113.
pub fn first_supported_height() -> u32 {
    nu_activation(NetworkUpgrade::Nu7)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_heights_match_zebra() {
        // zebra-chain/src/parameters/constants.rs, mod mainnet (zebra main 6321853, 2026-12-18)
        assert_eq!(nu_activation(NetworkUpgrade::Nu6_3), 3_428_143);
        assert_eq!(nu_activation(NetworkUpgrade::Nu7), 3_543_405);
        assert_eq!(nu_activation(NetworkUpgrade::Nu8), 3_685_000);
    }

    #[test]
    fn branch_ids_match_zebra() {
        // zebra-chain/src/parameters/network_upgrade.rs CONSENSUS_BRANCH_IDS
        assert_eq!(u32::from(branch_id_at(3_428_143)), 0x37a5_165b);
        assert_eq!(u32::from(branch_id_at(3_543_405)), 0x7719_0ad9);
        assert_eq!(u32::from(branch_id_at(3_684_999)), 0x7719_0ad9);
        assert_eq!(u32::from(branch_id_at(3_685_000)), 0x42e1_3092);
    }

    #[test]
    fn pow_limit_value() {
        let mut be = [0u8; 32];
        pow_limit().to_big_endian(&mut be);
        assert_eq!(be[0], 0x00);
        assert_eq!(be[1], 0x07);
        assert!(be[2..].iter().all(|b| *b == 0xff));
    }
}

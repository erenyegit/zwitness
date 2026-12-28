//! Block header parsing and proof-of-work checks.

use primitive_types::U256;

use crate::error::{Error, Result};
use crate::params::{
    EQUIHASH_INPUT_LEN, EQUIHASH_K, EQUIHASH_N, HEADER_SIZE, SOLUTION_SIZE, pow_limit,
};
use crate::util::{expand_bits, sha256d};

/// A mainnet block header (1487 bytes). All hashes are in protocol (internal) byte order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    raw: Vec<u8>,
    hash: [u8; 32],
}

impl BlockHeader {
    /// Parses a serialized header. The solution length must be exactly 1344 bytes.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() != HEADER_SIZE {
            return Err(Error::Malformed(format!(
                "header is {} bytes, expected {HEADER_SIZE}",
                raw.len()
            )));
        }
        // compactSize(1344) = fd 40 05
        if raw[140..143] != [0xfd, 0x40, 0x05] {
            return Err(Error::Malformed("solution length is not 1344".into()));
        }
        debug_assert_eq!(raw.len() - 143, SOLUTION_SIZE);
        Ok(BlockHeader {
            raw: raw.to_vec(),
            hash: sha256d(raw),
        })
    }

    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    /// Block hash (SHA-256d of the header), protocol byte order.
    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }
    pub fn version(&self) -> u32 {
        u32::from_le_bytes(self.raw[0..4].try_into().unwrap())
    }
    pub fn prev_hash(&self) -> [u8; 32] {
        self.raw[4..36].try_into().unwrap()
    }
    pub fn merkle_root(&self) -> [u8; 32] {
        self.raw[36..68].try_into().unwrap()
    }
    /// `hashBlockCommitments` (NU5 onward).
    pub fn block_commitments(&self) -> [u8; 32] {
        self.raw[68..100].try_into().unwrap()
    }
    pub fn time(&self) -> u32 {
        u32::from_le_bytes(self.raw[100..104].try_into().unwrap())
    }
    pub fn bits(&self) -> u32 {
        u32::from_le_bytes(self.raw[104..108].try_into().unwrap())
    }

    /// Target from `nBits`; rejects invalid encodings and targets above the pow limit.
    pub fn target(&self) -> Result<U256> {
        let t = expand_bits(self.bits()).ok_or(Error::BadPow {
            height: None,
            reason: "invalid nBits encoding",
        })?;
        if t > pow_limit() {
            return Err(Error::BadPow {
                height: None,
                reason: "target above pow limit",
            });
        }
        Ok(t)
    }

    /// Checks the Equihash (200, 9) solution and that the hash meets the header's own target.
    /// The target itself must still be checked against the difficulty adjustment (see `daa`).
    pub fn verify_pow(&self) -> Result<()> {
        let target = self.target()?;
        if U256::from_little_endian(&self.hash) > target {
            return Err(Error::BadPow {
                height: None,
                reason: "hash above target",
            });
        }
        equihash::is_valid_solution(
            EQUIHASH_N,
            EQUIHASH_K,
            &self.raw[..EQUIHASH_INPUT_LEN],
            &self.raw[EQUIHASH_INPUT_LEN..140],
            &self.raw[143..],
        )
        .map_err(|_| Error::BadPow {
            height: None,
            reason: "invalid Equihash solution",
        })
    }
}

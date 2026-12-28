//! lightwalletd compact blocks and their check against a verified header.
//!
//! Message definitions mirror `walletrpc/compact_formats.proto` in zcash/lightwallet-protocol
//! (main d55cc638, 2026-12-15). Field numbers are copied from that file.
//!
//! Byte order: `CompactBlock.hash`, `CompactBlock.prevHash` and `CompactTx.txid` are in protocol
//! order (checked on 30,461 mainnet blocks from zec.rocks, 2026-12-26), so they compare directly
//! with [`BlockHeader::hash`] and the header fields.
//!
//! A compact block only lists every transaction if it was requested with all pool types
//! (TRANSPARENT, SAPLING, ORCHARD, IRONWOOD, PQ_TRANSPARENT); otherwise the txid merkle check
//! fails. Wallets such as Zodl send an empty pool list (shielded only), so a verifying proxy must
//! ask the server for all pools and filter the answer itself.

use prost::Message;

use crate::error::{Error, Result};
use crate::header::BlockHeader;
use crate::merkle::txid_merkle_root;

#[derive(Clone, PartialEq, Message)]
pub struct ChainMetadata {
    #[prost(uint32, tag = "1")]
    pub sapling_commitment_tree_size: u32,
    #[prost(uint32, tag = "2")]
    pub orchard_commitment_tree_size: u32,
    #[prost(uint32, tag = "3")]
    pub ironwood_commitment_tree_size: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct CompactBlock {
    #[prost(uint64, tag = "2")]
    pub height: u64,
    #[prost(bytes = "vec", tag = "3")]
    pub hash: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub prev_hash: Vec<u8>,
    #[prost(uint32, tag = "5")]
    pub time: u32,
    #[prost(bytes = "vec", tag = "6")]
    pub header: Vec<u8>,
    #[prost(message, repeated, tag = "7")]
    pub vtx: Vec<CompactTx>,
    #[prost(message, optional, tag = "8")]
    pub chain_metadata: Option<ChainMetadata>,
}

#[derive(Clone, PartialEq, Message)]
pub struct CompactTx {
    #[prost(uint64, tag = "1")]
    pub index: u64,
    #[prost(bytes = "vec", tag = "2")]
    pub txid: Vec<u8>,
    #[prost(uint32, tag = "3")]
    pub fee: u32,
    #[prost(message, repeated, tag = "4")]
    pub spends: Vec<CompactSaplingSpend>,
    #[prost(message, repeated, tag = "5")]
    pub outputs: Vec<CompactSaplingOutput>,
    #[prost(message, repeated, tag = "6")]
    pub actions: Vec<CompactOrchardAction>,
    #[prost(message, repeated, tag = "7")]
    pub vin: Vec<CompactTxIn>,
    #[prost(message, repeated, tag = "8")]
    pub vout: Vec<TxOut>,
    #[prost(message, repeated, tag = "9")]
    pub ironwood_actions: Vec<CompactOrchardAction>,
    #[prost(message, repeated, tag = "10")]
    pub pq_vin: Vec<CompactTxIn>,
    #[prost(message, repeated, tag = "11")]
    pub pq_vout: Vec<CompactPqTxOut>,
}

#[derive(Clone, PartialEq, Message)]
pub struct CompactTxIn {
    #[prost(bytes = "vec", tag = "1")]
    pub prevout_txid: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub prevout_index: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct TxOut {
    #[prost(uint64, tag = "1")]
    pub value: u64,
    #[prost(bytes = "vec", tag = "2")]
    pub script_pub_key: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct CompactPqTxOut {
    #[prost(uint64, tag = "1")]
    pub value: u64,
    #[prost(uint32, tag = "2")]
    pub format: u32,
    #[prost(uint32, tag = "3")]
    pub scheme: u32,
    #[prost(bytes = "vec", tag = "4")]
    pub commitment: Vec<u8>,
    #[prost(uint32, tag = "5")]
    pub index: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct CompactSaplingSpend {
    #[prost(bytes = "vec", tag = "1")]
    pub nf: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct CompactSaplingOutput {
    #[prost(bytes = "vec", tag = "1")]
    pub cmu: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub ephemeral_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct CompactOrchardAction {
    #[prost(bytes = "vec", tag = "1")]
    pub nullifier: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub cmx: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub ephemeral_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub ciphertext: Vec<u8>,
}

impl CompactBlock {
    pub fn decode_bytes(raw: &[u8]) -> Result<Self> {
        CompactBlock::decode(raw).map_err(|e| Error::Malformed(format!("compact block: {e}")))
    }
}

fn len_is(height: u32, v: &[u8], n: usize, what: &'static str) -> Result<()> {
    if v.len() == n {
        Ok(())
    } else {
        Err(Error::Mismatch { height, what })
    }
}

/// Checks a compact block against the verified header at `height`:
/// height, block hash, previous hash, time, transaction indexes, field lengths, and the txid
/// merkle root. Returns the txids in block order.
///
/// What this does NOT prove: that the list holds the block's transactions (a list of inner
/// nodes of the block's merkle tree gives the same root; the full block or the txid digest
/// witnesses rule that out), and that the shielded fields inside each compact transaction are
/// the ones the txid commits to. Note commitments are covered later by the history-tree check
/// ([`crate::history`]); nullifiers, ephemeral keys and ciphertexts need
/// [`crate::fullblock::compare_compact`] (or the ZIP 244/248 digests of each transaction).
pub fn verify_compact_block(
    cb: &CompactBlock,
    header: &BlockHeader,
    height: u32,
) -> Result<Vec<[u8; 32]>> {
    if cb.height != height as u64 {
        return Err(Error::Mismatch {
            height,
            what: "compact block height",
        });
    }
    if cb.hash != header.hash() {
        return Err(Error::BadLink {
            height,
            reason: "compact block hash differs from verified header",
        });
    }
    if cb.prev_hash != header.prev_hash() {
        return Err(Error::BadLink {
            height,
            reason: "compact block prevHash differs from verified header",
        });
    }
    if cb.time != header.time() {
        return Err(Error::Mismatch {
            height,
            what: "compact block time",
        });
    }
    if !cb.header.is_empty() && cb.header != header.raw() {
        return Err(Error::Mismatch {
            height,
            what: "compact block header bytes",
        });
    }
    let mut txids = Vec::with_capacity(cb.vtx.len());
    for (i, tx) in cb.vtx.iter().enumerate() {
        if tx.index != i as u64 {
            return Err(Error::Mismatch {
                height,
                what: "compact tx index out of order",
            });
        }
        len_is(height, &tx.txid, 32, "txid length")?;
        for s in &tx.spends {
            len_is(height, &s.nf, 32, "sapling nullifier length")?;
        }
        for o in &tx.outputs {
            len_is(height, &o.cmu, 32, "sapling cmu length")?;
            len_is(height, &o.ephemeral_key, 32, "sapling epk length")?;
            len_is(height, &o.ciphertext, 52, "sapling ciphertext length")?;
        }
        for a in tx.actions.iter().chain(&tx.ironwood_actions) {
            len_is(height, &a.nullifier, 32, "action nullifier length")?;
            len_is(height, &a.cmx, 32, "action cmx length")?;
            len_is(height, &a.ephemeral_key, 32, "action epk length")?;
            len_is(height, &a.ciphertext, 52, "action ciphertext length")?;
        }
        txids.push(tx.txid.as_slice().try_into().unwrap());
    }
    if txid_merkle_root(height, &txids)? != header.merkle_root() {
        return Err(Error::Mismatch {
            height,
            what: "txid merkle root (missing pools or altered transaction list)",
        });
    }
    Ok(txids)
}

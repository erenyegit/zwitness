//! Full blocks (e.g. fetched with P2P `getdata`): check against the verified header, compute the
//! ZIP 244 auth data root, and compare a compact block with it field by field.

use std::io::Cursor;

use zcash_primitives::transaction::{Transaction, TxVersion};

use crate::compact::CompactBlock;
use crate::error::{Error, Result};
use crate::header::BlockHeader;
use crate::merkle::txid_merkle_root;
use crate::params::{HEADER_SIZE, branch_id_at};
use crate::util::{blake2b_personal, read_compact_size};

pub struct FullBlock {
    pub height: u32,
    pub header: BlockHeader,
    pub txs: Vec<Transaction>,
    pub txids: Vec<[u8; 32]>,
}

/// Parses a serialized block. Every byte must be consumed.
pub fn parse_full_block(raw: &[u8], height: u32) -> Result<FullBlock> {
    if raw.len() < HEADER_SIZE + 1 {
        return Err(Error::Malformed("block too short".into()));
    }
    let header = BlockHeader::parse(&raw[..HEADER_SIZE])?;
    let mut c = Cursor::new(raw);
    c.set_position(HEADER_SIZE as u64);
    let n = read_compact_size(&mut c)? as usize;
    let branch = branch_id_at(height);
    let mut txs = Vec::with_capacity(n.min(10_000));
    let mut txids = Vec::with_capacity(n.min(10_000));
    for i in 0..n {
        let tx = Transaction::read(&mut c, branch)
            .map_err(|e| Error::Malformed(format!("tx {i} at {height}: {e}")))?;
        txids.push(*tx.txid().as_ref());
        txs.push(tx);
    }
    if c.position() as usize != raw.len() {
        return Err(Error::Malformed(format!(
            "trailing bytes after block {height}"
        )));
    }
    Ok(FullBlock {
        height,
        header,
        txs,
        txids,
    })
}

impl FullBlock {
    /// The block must carry exactly the verified header and its txids must match its merkle root.
    pub fn verify_against(&self, header: &BlockHeader) -> Result<()> {
        if self.header != *header {
            return Err(Error::BadLink {
                height: self.height,
                reason: "full block header differs from verified header",
            });
        }
        if txid_merkle_root(self.height, &self.txids)? != header.merkle_root() {
            return Err(Error::Mismatch {
                height: self.height,
                what: "full block txid merkle root",
            });
        }
        Ok(())
    }

    /// ZIP 244 `authDataRoot`: binary tree over each transaction's auth digest (`[0xFF; 32]` for
    /// v4 and earlier), padded with zero leaves to a power of two, personalization
    /// "ZcashAuthDatHash".
    pub fn auth_data_root(&self) -> Result<[u8; 32]> {
        let mut level: Vec<[u8; 32]> = Vec::with_capacity(self.txs.len());
        for tx in &self.txs {
            let a = match tx.version() {
                TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4 => [0xFF; 32],
                _ => tx
                    .auth_commitment(&())
                    .map_err(|e| {
                        Error::Malformed(format!("auth commitment at {}: {e:?}", self.height))
                    })?
                    .as_bytes()
                    .try_into()
                    .unwrap(),
            };
            level.push(a);
        }
        level.resize(level.len().next_power_of_two(), [0u8; 32]);
        while level.len() > 1 {
            level = level
                .chunks(2)
                .map(|p| blake2b_personal(b"ZcashAuthDatHash", &[&p[0], &p[1]]))
                .collect();
        }
        Ok(level[0])
    }
}

fn eq(height: u32, a: &[u8], b: &[u8], what: &'static str) -> Result<()> {
    if a == b {
        Ok(())
    } else {
        Err(Error::Mismatch { height, what })
    }
}

/// Checks that every field of a compact block equals the corresponding data of the verified full
/// block: txids, Sapling nullifiers / cmu / epk / ciphertext prefix, Orchard and Ironwood action
/// nullifiers / cmx / epk / ciphertext prefix, transparent prevouts and outputs.
///
/// Expects the compact block to have been requested with all pool types. PQ transparent fields
/// (`pqVin`, `pqVout`) are not compared in this version.
pub fn compare_compact(cb: &CompactBlock, full: &FullBlock) -> Result<()> {
    let h = full.height;
    if cb.vtx.len() != full.txs.len() {
        return Err(Error::Mismatch {
            height: h,
            what: "compact tx count",
        });
    }
    for (ctx, (tx, txid)) in cb.vtx.iter().zip(full.txs.iter().zip(&full.txids)) {
        eq(h, &ctx.txid, txid, "txid")?;

        let (sp, outs): (Vec<_>, Vec<_>) = match tx.sapling_bundle() {
            Some(b) => (
                b.shielded_spends().iter().collect(),
                b.shielded_outputs().iter().collect(),
            ),
            None => (vec![], vec![]),
        };
        if sp.len() != ctx.spends.len() || outs.len() != ctx.outputs.len() {
            return Err(Error::Mismatch {
                height: h,
                what: "sapling spend/output count",
            });
        }
        for (c, s) in ctx.spends.iter().zip(sp) {
            eq(h, &c.nf, &s.nullifier().0, "sapling nullifier")?;
        }
        for (c, o) in ctx.outputs.iter().zip(outs) {
            eq(h, &c.cmu, &o.cmu().to_bytes(), "sapling cmu")?;
            eq(h, &c.ephemeral_key, &o.ephemeral_key().0, "sapling epk")?;
            eq(
                h,
                &c.ciphertext,
                &o.enc_ciphertext()[..52],
                "sapling ciphertext",
            )?;
        }

        for (cacts, bundle, what) in [
            (&ctx.actions, tx.orchard_bundle(), "orchard"),
            (&ctx.ironwood_actions, tx.ironwood_bundle(), "ironwood"),
        ] {
            let acts: Vec<_> = bundle
                .map(|b| b.actions().iter().collect())
                .unwrap_or_default();
            if acts.len() != cacts.len() {
                return Err(Error::Mismatch {
                    height: h,
                    what: if what == "orchard" {
                        "orchard action count"
                    } else {
                        "ironwood action count"
                    },
                });
            }
            for (c, a) in cacts.iter().zip(acts) {
                let en = a.encrypted_note();
                eq(
                    h,
                    &c.nullifier,
                    &a.nullifier().to_bytes(),
                    "action nullifier",
                )?;
                eq(h, &c.cmx, &a.cmx().to_bytes(), "action cmx")?;
                eq(h, &c.ephemeral_key, &en.epk_bytes, "action epk")?;
                eq(
                    h,
                    &c.ciphertext,
                    &en.enc_ciphertext.0[..52],
                    "action ciphertext",
                )?;
            }
        }

        compare_transparent(h, ctx, tx)?;
    }
    Ok(())
}

fn compare_transparent(h: u32, ctx: &crate::compact::CompactTx, tx: &Transaction) -> Result<()> {
    let (vin, vout) = match tx.transparent_bundle() {
        Some(b) => (b.vin(), b.vout()),
        None => (&[][..], &[][..]),
    };
    if vout.len() != ctx.vout.len() {
        return Err(Error::Mismatch {
            height: h,
            what: "transparent output count",
        });
    }
    for (c, o) in ctx.vout.iter().zip(vout) {
        if c.value != u64::from(o.value()) {
            return Err(Error::Mismatch {
                height: h,
                what: "transparent output value",
            });
        }
        eq(
            h,
            &c.script_pub_key,
            &o.script_pubkey().0.0,
            "transparent output script",
        )?;
    }
    // lightwalletd leaves out the inputs of the first (coinbase) transaction of a block
    // (parser/transaction.go `ToCompact`: "we don't need to store the vin (transparent inputs)
    // of a coinbase tx", `vinLen` stays 0 for index 0). A pre-v7 coinbase has a single
    // input with a null prevout (all-zero hash, index 0xFFFFFFFF); v7 coinbases use a coinbase
    // bundle and have no transparent input at all.
    let is_null_coinbase =
        vin.len() == 1 && *vin[0].prevout().hash() == [0u8; 32] && vin[0].prevout().n() == u32::MAX;
    if is_null_coinbase && ctx.vin.is_empty() {
        return Ok(());
    }
    if ctx.vin.len() != vin.len() {
        return Err(Error::Mismatch {
            height: h,
            what: "transparent input count",
        });
    }
    for (c, i) in ctx.vin.iter().zip(vin) {
        eq(
            h,
            &c.prevout_txid,
            i.prevout().hash(),
            "transparent prevout txid",
        )?;
        if c.prevout_index != i.prevout().n() {
            return Err(Error::Mismatch {
                height: h,
                what: "transparent prevout index",
            });
        }
    }
    Ok(())
}

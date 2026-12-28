//! Checks for a transaction returned by lightwalletd `GetTransaction`.

use std::io::Cursor;

use zcash_primitives::transaction::Transaction;

use crate::error::{Error, Result};
use crate::params::branch_id_at;

/// Accepts `raw` as the transaction `requested` mined at `height` only if it parses completely,
/// its txid is `requested`, and `requested` is one of `block_txids`, the txids of the block at
/// `height` already verified against its header (see `compact::verify_compact_block`).
///
/// This closes two gaps seen in wallet code: trusting the server's height for the "mined" status,
/// and not checking that the returned transaction is the one that was asked for.
///
/// For v5 and later transactions the txid covers the effecting data only (ZIP 244 / 248):
/// signatures, proofs and scripts (the authorizing data) are not bound by it, so they are not
/// verified here.
pub fn verify_raw_transaction(
    raw: &[u8],
    requested: &[u8; 32],
    height: u32,
    block_txids: &[[u8; 32]],
) -> Result<Transaction> {
    let mut c = Cursor::new(raw);
    let tx = Transaction::read(&mut c, branch_id_at(height))
        .map_err(|e| Error::Malformed(format!("transaction: {e}")))?;
    if c.position() as usize != raw.len() {
        return Err(Error::Malformed("trailing bytes after transaction".into()));
    }
    if tx.txid().as_ref() != requested {
        return Err(Error::Mismatch {
            height,
            what: "returned transaction has a different txid",
        });
    }
    if !block_txids.contains(requested) {
        return Err(Error::Mismatch {
            height,
            what: "transaction is not in the verified block at this height",
        });
    }
    Ok(tx)
}

/// Parses `raw` completely under the consensus rules of `height` and returns its txid
/// (protocol byte order). Says nothing about whether or where the transaction is mined.
pub fn parse_txid(raw: &[u8], height: u32) -> Result<[u8; 32]> {
    let mut c = Cursor::new(raw);
    let tx = Transaction::read(&mut c, branch_id_at(height))
        .map_err(|e| Error::Malformed(format!("transaction: {e}")))?;
    if c.position() as usize != raw.len() {
        return Err(Error::Malformed("trailing bytes after transaction".into()));
    }
    Ok(*tx.txid().as_ref())
}

/// A transparent input's previous output (txid in protocol byte order, output index).
pub type Prevout = ([u8; 32], u32);

/// The transparent inputs (previous outputs) and output scripts of a raw transaction, parsed
/// with the branch of `height`. The txid commits to both: a v4 txid hashes the whole
/// transaction, a v5 txid the `transparent_digest` of ZIP 244 (prevouts and outputs).
pub fn transparent_io(raw: &[u8], height: u32) -> Result<(Vec<Prevout>, Vec<Vec<u8>>)> {
    let mut c = Cursor::new(raw);
    let tx = Transaction::read(&mut c, branch_id_at(height))
        .map_err(|e| Error::Malformed(format!("transaction: {e}")))?;
    Ok(match tx.transparent_bundle() {
        Some(b) => (
            b.vin()
                .iter()
                .map(|i| (*i.prevout().hash(), i.prevout().n()))
                .collect(),
            b.vout()
                .iter()
                .map(|o| o.script_pubkey().0.0.to_vec())
                .collect(),
        ),
        None => (Vec::new(), Vec::new()),
    })
}

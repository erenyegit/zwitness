//! Verification core for a trust-minimized Zcash light client.
//!
//! A light wallet normally trusts its lightwalletd server for everything. This crate checks what
//! such a server returns against block headers whose proof of work the client verifies itself:
//!
//! * [`header`] / [`daa`] / [`chain`]: Equihash, target, difficulty adjustment, time rules and
//!   hash linkage of block headers, starting from a trusted checkpoint.
//! * [`compact`]: compact blocks must match their header (hash, previous hash, time) and their
//!   txids must hash to the header's merkle root.
//! * [`history`]: the note commitment trees and the ZIP 221 history tree are rebuilt from compact
//!   blocks; the result must match `hashBlockCommitments` in a later header.
//! * [`fullblock`]: a full block (e.g. from the P2P network) is checked against its header, and a
//!   compact block can be checked field by field against it.
//! * [`txwitness`]: the parts of a transaction's txid digest tree that a compact block does not
//!   carry, so a compact block can be checked against its txids without the full block.
//! * [`txcheck`]: a transaction returned by `GetTransaction` must have the requested txid and be in
//!   the verified block at the claimed height.
//!
//! Scope of this first version: Zcash mainnet, heights from the NU7 activation (3,543,405) onward.
//! Anything outside that scope returns [`Error::Unsupported`] instead of guessing.
//!
//! Security rests on the hash functions Zcash itself relies on (SHA-256d for txids and the merkle
//! tree of v4 transactions, BLAKE2b for ZIP 244/248 digests and ZIP 221 nodes) and on the trusted
//! checkpoint. This crate does not add cryptographic assumptions of its own.
//!
//! This crate turns on the feature `runtime-precomputation` of `orchard`: lookup tables, kept until
//! the process ends, for the Sinsemilla hash. Here they are used for the nodes of the Orchard and
//! Ironwood trees, which are public. Cargo joins the features of all users of a crate, so a program
//! that depends on this one gets the tables in all its uses of `orchard`, also when it derives
//! incoming viewing keys: the table entries read then depend on the secret `nk`. The README of
//! `orchard` 0.17.0 advises against the feature on hardware signers and where memory is scarce.

pub mod chain;
pub mod compact;
pub mod daa;
pub mod error;
pub mod fullblock;
pub mod header;
pub mod history;
pub mod merkle;
pub mod params;
pub mod taddr;
pub mod txcheck;
pub mod txwitness;
pub mod util;

pub use error::Error;

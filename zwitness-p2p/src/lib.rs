//! Minimal Zcash mainnet P2P client for a verifying light client.
//!
//! It only does what the verifier needs: handshake, `getheaders` / `headers`, `getdata` /
//! `block`, and answering `ping`. Everything a peer sends is untrusted; headers go through
//! [`zwitness_core::chain::HeaderChain`] and blocks through [`zwitness_core::fullblock`].
//!
//! Protocol details follow Zebra (`zebra-network`, main 6321853): magic 24e92764, protocol
//! version 170210, 24-byte message header with a SHA-256d checksum, at most 2 MiB per message
//! and 160 headers per `headers` message.
//!
//! Blocking `std::net` I/O with timeouts; one thread per peer is enough for this use.

pub mod codec;
pub mod peer;
pub mod seeds;
pub mod sync;

pub use peer::Peer;

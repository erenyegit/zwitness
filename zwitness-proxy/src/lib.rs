//! Verifying lightwalletd proxy.
//!
//! A wallet connects to this proxy exactly as it would to lightwalletd. The proxy gets block
//! headers from Zcash P2P peers (verified with zwitness-core: Equihash, difficulty, time rules, most
//! work), takes compact blocks from an untrusted upstream lightwalletd, and serves a block to the
//! wallet only after it was checked against those headers:
//!
//! 1. transaction list: the txids rebuild the header's merkle root. The header does not commit
//!    to the number of transactions, so on its own this does not rule out a list made of inner
//!    nodes of the merkle tree (same root); check 3 does, by comparing the txids with the full
//!    block's;
//! 2. note commitments: the proxy rebuilds the note commitment trees and the ZIP 221 history
//!    tree from every compact block since the starting activation height, and a later header's
//!    `hashBlockCommitments` must match (a single added, dropped or changed commitment fails).
//!    That fixes the trees after each block, but not where the starting tree ends and the
//!    first block's commitments begin, so the first block is always compared with its full
//!    block (as in check 3) before anything is served;
//! 3. everything else the wallet reads (txids, nullifiers, ephemeral keys, ciphertexts,
//!    transparent outputs and prevouts): compared with the full block fetched from P2P peers
//!    and checked against the same header (on by default; `full_block_check`). Without it,
//!    only checks 1 and 2 hold. With a data dir, a block that passed this check keeps its
//!    transaction digest witnesses (`zwitness_core::txwitness`); after a restart the check is
//!    repeated from them instead of the full block: every txid must come out of the block's
//!    compact fields and its witness, which covers the same fields.
//!
//! Fields that cannot be verified are not served: `fee` is zeroed, PQ fields are removed, and
//! the tree sizes in `chainMetadata` are the proxy's own. Methods whose answers cannot be
//! verified return `UNIMPLEMENTED` instead of passing upstream data through (mempool, balances,
//! fee advice). The exception is `GetLightdInfo`: the served and estimated heights and the
//! branch id are the proxy's own and the chain name is checked, but the rest (activation and
//! upgrade heights, versions, donation address) is passed on as upstream sent it. Subtree roots
//! are served: the ones completed in the verified range are computed by the proxy; earlier ones
//! come from upstream and are checked against the verified starting tree, but their completing
//! heights and block hashes are upstream's (checked only for order).
//! Answers that can be partly checked (transaction lookup, address transactions and UTXOs) are
//! checked against the verified chain, which proves that what is returned is real and where it
//! is mined, but not that nothing was left out (a UTXO upstream lists is not proven unspent).
//! A raw transaction is bound by its txid, which for v5 and later covers the effecting data but
//! not signatures, proofs and scripts: those parts of a `GetTransaction` answer are upstream's.
//!
//! Scope: mainnet, from NU7 activation (3,543,405) or from NU8 activation (3,685,000), chosen at
//! start ([`Start`]).
//!
//! What it rests on:
//!
//! - The checkpoint in the source ([`zwitness_p2p::sync::Checkpoint`]).
//! - Peers. "Verified" means: committed to by the chain with the most work among the branches
//!   the connected peers sent, starting at the checkpoint. That is the network's chain only if
//!   at least one connected peer follows it and answers in time. An honest peer that exists but
//!   is not connected does not help: with only dishonest ones connected, the proxy can be kept
//!   behind, or follow a branch they mined themselves at the difficulty the rules ask for.
//! - Forks of limited depth: a branch replaces the current one only if it has more work within
//!   `zwitness_p2p::sync::MAX_BRANCH_LEN` (20,000) headers after the fork, and never below the
//!   checkpoint. A longer one is given up with a warning in the log.
//! - Consensus rules beyond proof of work, difficulty, time and the commitments in the header
//!   are not checked (scripts, signatures, proofs, amounts, double spends): that is left to the
//!   miners of the chain, unlike in a full node.
//!
//! What the proxy does not guarantee:
//!
//! - Completeness. Upstream can leave things out: transactions of an address, UTXOs (or list
//!   spent ones), and blocks at the tip (it can stop sending new blocks). Nothing it leaves out
//!   is made up, but a wallet can miss a payment or see a stale balance.
//! - Freshness. The served tip is the last block upstream sent that passed the checks; when
//!   upstream falls behind the P2P header tip the proxy logs it, and `GetLightdInfo` reports
//!   the header tip as `estimatedHeight`, but blocks are still served up to the old tip.
//!   [`health`] reports ages and signs of trouble, to an operator and not to the wallet, and
//!   changes nothing about what is served. If the connected peers stall or all of
//!   them are dishonest, the header tip itself can be behind the network, and the proxy cannot
//!   see that.
//! - Anything before the starting activation height: requests below it are refused, and
//!   transparent history that spends older outputs is refused rather than guessed
//!   (`FAILED_PRECONDITION`).
//! - The parts of a raw transaction its txid does not cover (signatures, proofs, scripts of
//!   v5+ transactions), see above.
//! - Waiting times. One thread does the headers, reorgs, commitment checks and new blocks in
//!   turn, and a whole round has no time limit of its own. Its parts do: a request to a peer has
//!   the peer timeout (10 s, for sending and again for the answer); a peer is asked for no more
//!   headers after 5 s of its turn, which is looked at between requests; an upstream call and
//!   one batch of blocks have `upstream_stall` (60 s). Verification time is not limited.
//! - Every wallet. It was tried with zcash-devtool (`zcash_client_backend`); how other wallets
//!   take its refusals, `UNIMPLEMENTED` methods and retryable errors has not been tried.
//! - Resources. [`limits`] bounds how many requests have full blocks checked at once and how
//!   many pieces are fetched at the same moment; not bytes, connections or requests that need
//!   no check. Concurrent requests for the same blocks share one full-block fetch. It is meant
//!   for one user or a few trusted ones, not as a public server.

pub mod health;
pub mod limits;
pub mod peers;
pub mod service;
pub mod state;
pub mod store;
pub mod syncer;

#[allow(clippy::all)]
pub mod rpc {
    tonic::include_proto!("cash.z.wallet.sdk.rpc");
}

use std::net::SocketAddr;
use std::time::Duration;

use zwitness_p2p::sync::Checkpoint;

#[derive(Clone, Debug)]
pub enum PeerSource {
    /// Public DNS seeders (Zebra's list).
    Seeds,
    /// Fixed addresses only.
    Fixed(Vec<SocketAddr>),
}

/// Where verification starts. Earlier means older wallet birthdays are supported, at the cost
/// of downloading and checking more blocks at start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// NU7 activation, 3,543,405 (the NU8 tree states are then derived, not taken from upstream).
    Nu7,
    /// NU8 activation, 3,685,000.
    Nu8,
}

#[derive(Clone, Debug)]
pub struct Config {
    /// Upstream lightwalletd, e.g. `https://zec.rocks:443`.
    pub upstream: String,
    pub checkpoint: Checkpoint,
    pub peers: PeerSource,
    /// Peers to keep connected.
    pub target_peers: usize,
    pub peer_timeout: Duration,
    /// Longest wait for an answer from upstream, for one batch of blocks of the syncer, and for
    /// the next message of an address stream. An upstream that keeps the connection alive but
    /// sends nothing (or a block now and then) would otherwise hold the syncer, and with it the
    /// headers and reorg handling, for as long as it likes.
    pub upstream_stall: Duration,
    /// An answer of upstream that does not fit our blocks is called retryable only less than
    /// this many blocks below our newest one. From here on it is called lost data, and upstream
    /// is not asked which block it has.
    ///
    /// This is how zwitness sorts errors, not a proof that upstream is wrong: an honest upstream
    /// can have another block this deep, for example if its node stays on another branch, or if
    /// our peers are on the wrong one. The number is a choice. A difference between branches that
    /// passes by itself is a matter of a few blocks, and trying again helps with that only.
    pub retryable_depth: u32,
    /// Time between sync rounds.
    pub poll: Duration,
    /// Compare served blocks with full blocks from P2P (level 3 above).
    pub full_block_check: bool,
    /// Blocks per piece of a full-block check; each piece goes to one peer, pieces go to
    /// several peers at once.
    pub full_check_piece: usize,
    /// Requests that may have full blocks checked at the same time, in all and from one
    /// connection (`limits`).
    pub max_checks: usize,
    pub max_checks_per_client: usize,
    /// How many more may wait for a place, and how long, before they are refused with a
    /// retryable error. This is the wait for a place only, not a deadline for the request. It is
    /// shorter than the shortest deadline seen in a wallet (10 s for single calls in Zodl's
    /// Android SDK), so that a wallet refused here gets the reason.
    pub max_checks_waiting: usize,
    pub check_wait: Duration,
    /// Directory for the header, block and witness files (`store`); `None`: keep nothing on
    /// disk.
    pub data_dir: Option<std::path::PathBuf>,
    /// Blocks read from the data dir that are checked and stored in one piece. Up to as many
    /// more are opened meanwhile.
    pub disk_piece: usize,
}

impl Config {
    pub fn mainnet(upstream: &str, start: Start) -> Self {
        Config {
            upstream: upstream.to_string(),
            checkpoint: match start {
                Start::Nu7 => Checkpoint::mainnet_nu7(),
                Start::Nu8 => Checkpoint::mainnet_nu8(),
            },
            peers: PeerSource::Seeds,
            target_peers: 8,
            peer_timeout: Duration::from_secs(10),
            upstream_stall: Duration::from_secs(60),
            retryable_depth: 1_000,
            poll: Duration::from_secs(15),
            full_block_check: true,
            full_check_piece: 64,
            max_checks: 32,
            max_checks_per_client: 16,
            max_checks_waiting: 256,
            check_wait: Duration::from_secs(8),
            data_dir: None,
            disk_piece: 1_000,
        }
    }

    /// First verified height: the start of the checkpoint's difficulty context, which is the
    /// activation block of the epoch the checkpoint sits in.
    pub fn start_height(&self) -> u32 {
        self.checkpoint.height + 1 - zwitness_core::daa::CONTEXT_LEN as u32
    }
}

/// Server TLS from PEM files (for wallets that only connect over TLS, such as Zodl on iOS).
pub fn server_tls(cert_pem: &[u8], key_pem: &[u8]) -> tonic::transport::ServerTlsConfig {
    tonic::transport::ServerTlsConfig::new()
        .identity(tonic::transport::Identity::from_pem(cert_pem, key_pem))
}

/// Connects to the upstream lightwalletd (TLS with webpki roots for `https://`).
pub async fn connect_upstream(
    url: &str,
) -> Result<
    rpc::compact_tx_streamer_client::CompactTxStreamerClient<tonic::transport::Channel>,
    String,
> {
    connect_upstream_with(url, Duration::from_secs(20)).await
}

/// Like [`connect_upstream`], with the HTTP/2 and TCP keepalive interval given. All calls share
/// one HTTP/2 connection; without keepalive a connection that the far side or a middlebox
/// dropped silently (seen with zec.rocks on 2026-12-26: nothing received for 10 minutes, TCP
/// retransmitting) stalls every call until TCP gives up. With it the connection is declared
/// dead after about two intervals, pending calls fail, and the channel reconnects.
pub async fn connect_upstream_with(
    url: &str,
    keepalive: Duration,
) -> Result<
    rpc::compact_tx_streamer_client::CompactTxStreamerClient<tonic::transport::Channel>,
    String,
> {
    let mut ep =
        tonic::transport::Endpoint::from_shared(url.to_string()).map_err(|e| e.to_string())?;
    if url.starts_with("https://") {
        ep = ep
            .tls_config(tonic::transport::ClientTlsConfig::new().with_webpki_roots())
            .map_err(|e| e.to_string())?;
    }
    let ch = ep
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(600))
        .http2_keep_alive_interval(keepalive)
        .keep_alive_timeout(keepalive)
        .keep_alive_while_idle(true)
        .tcp_keepalive(Some(keepalive))
        .connect()
        .await
        .map_err(|e| format!("upstream {url}: {e}"))?;
    Ok(
        rpc::compact_tx_streamer_client::CompactTxStreamerClient::new(ch)
            .max_decoding_message_size(64 * 1024 * 1024),
    )
}

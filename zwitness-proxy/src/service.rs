//! The lightwalletd `CompactTxStreamer` service as seen by wallets.

use std::collections::HashSet;
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio_stream::Stream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;
use tonic::{Request, Response, Status, Streaming};
use zwitness_core::compact::{CompactBlock, CompactOrchardAction, CompactTx};
use zwitness_core::history::{
    Pool, check_subtree_roots, subtree_count, tree_state_roots, tree_state_sizes,
};
use zwitness_core::params::branch_id_at;
use zwitness_core::taddr;
use zwitness_core::txcheck::{parse_txid, transparent_io, verify_raw_transaction};

use crate::rpc::compact_tx_streamer_client::CompactTxStreamerClient;
use crate::rpc::compact_tx_streamer_server::CompactTxStreamer;
use crate::rpc::*;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::limits::{Check, Client};
use crate::state::{
    FullCheckError, Shared, StoredBlock, ensure_full_checked_at, ensure_full_checked_ordered,
    needs_full_check, no_place, servable,
};

/// Stops a check when the request it belongs to is dropped: the wallet went away.
struct StopWithRequest(Arc<AtomicBool>);

impl Drop for StopWithRequest {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// What [`ProxyService::check_tx`] found.
enum TxAt {
    /// The height to report (0: not mined in the verified chain yet).
    Height(u64),
    /// Full-check this block, then ask again.
    CheckBlock(u32),
    /// Upstream says it is mined at this height, and it is not in our block there.
    NotIn(u32),
}

/// The gRPC status for a failed full-block check.
fn full_check_status(e: FullCheckError) -> Status {
    match e {
        // retryable: wallets try again
        FullCheckError::Unavailable(m) => Status::unavailable(m),
        FullCheckError::Mismatch(m) => Status::data_loss(format!("UPSTREAM DATA REJECTED: {m}")),
    }
}

const TRANSPARENT: i32 = 1;
const SAPLING: i32 = 2;
const ORCHARD: i32 = 3;
const IRONWOOD: i32 = 4;
const PQ_TRANSPARENT: i32 = 5;
type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send>>;

/// True for a failure of the connection to upstream (not an answer upstream sent).
fn transport_failure(e: &Status) -> bool {
    e.code() == tonic::Code::Unavailable && std::error::Error::source(e).is_some()
}

/// Calls an upstream read method, once more after a transport failure: when keepalive finds a
/// dropped connection, the call in flight fails and the channel reconnects for the next one.
macro_rules! up {
    ($self:ident . $method:ident ( $arg:expr )) => {{
        let arg = $arg;
        match $self.upstream.clone().$method(arg.clone()).await {
            Err(e) if transport_failure(&e) => {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                $self.upstream.clone().$method(arg).await
            }
            r => r,
        }
    }};
}

pub struct ProxyService {
    shared: Arc<Shared>,
    upstream: CompactTxStreamerClient<Channel>,
}

impl ProxyService {
    pub fn new(shared: Arc<Shared>, upstream: CompactTxStreamerClient<Channel>) -> Self {
        ProxyService { shared, upstream }
    }

    /// First verified height.
    fn start(&self) -> u32 {
        self.shared.cfg.start_height()
    }

    /// The newest block as wallets are told it (see [`newest_of`]).
    fn newest(&self) -> Result<u32, Status> {
        newest_of(&self.shared.v.read().unwrap())
    }

    /// Roots of the subtrees completed before the verified range, from upstream, checked
    /// against the verified starting tree state (cached per starting tree).
    async fn prior_subtrees(&self, pool: Pool, idx: usize) -> Result<Vec<SubtreeRoot>, Status> {
        let (tree, start) = {
            let v = self.shared.v.read().unwrap();
            let ts = v
                .start_tree
                .as_ref()
                .filter(|_| v.checked_tip.is_some())
                .ok_or_else(|| Status::unavailable("zwitness has no verified tree state yet"))?;
            let t = match pool {
                Pool::Sapling => ts.sapling_tree.clone(),
                Pool::Orchard => ts.orchard_tree.clone(),
                Pool::Ironwood => ts.ironwood_tree.clone(),
            };
            (t, v.start)
        };
        if let Some((t, list)) = &self.shared.prior_subtrees.lock().unwrap()[idx]
            && *t == tree
        {
            return Ok(list.clone());
        }
        let bad = |w: &str| {
            Status::data_loss(format!(
                "UPSTREAM DATA REJECTED: {pool:?} subtree roots: {w}"
            ))
        };
        let count = subtree_count(pool, &tree).map_err(|e| Status::internal(e.to_string()))?;
        let mut list = Vec::new();
        if count > 0 {
            let mut s = up!(self.get_subtree_roots(GetSubtreeRootsArg {
                start_index: 0,
                shielded_protocol: idx as i32,
                max_entries: count as u32,
            }))?
            .into_inner();
            while let Some(r) = s.message().await? {
                list.push(r);
                if list.len() as u64 == count {
                    break;
                }
            }
        }
        if list.len() as u64 != count {
            return Err(bad(&format!(
                "{} roots, the verified tree state has {count} subtrees",
                list.len()
            )));
        }
        let mut prev = 0;
        for r in &list {
            if r.completing_block_height < prev || r.completing_block_height >= start as u64 {
                return Err(bad(
                    "completing heights out of order or not before the verified range",
                ));
            }
            prev = r.completing_block_height;
        }
        let roots = list
            .iter()
            .map(|r| <[u8; 32]>::try_from(r.root_hash.as_slice()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| bad("a root is not 32 bytes"))?;
        check_subtree_roots(pool, &tree, &roots).map_err(|e| bad(&e.to_string()))?;
        self.shared.prior_subtrees.lock().unwrap()[idx] = Some((tree, list.clone()));
        Ok(list)
    }

    /// Range check shared by the block methods.
    fn check_height(&self, h: u64) -> Result<u32, Status> {
        let start = self.start();
        let (tip, newest) = {
            let v = self.shared.v.read().unwrap();
            (served_tip_of(&v)?, newest_of(&v))
        };
        if h < start as u64 {
            return Err(Status::failed_precondition(format!(
                "zwitness verifies heights from {start} on; block {h} is before that"
            )));
        }
        if h > tip as u64 {
            newest?;
            return Err(Status::out_of_range(format!(
                "block {h} is newer than the latest verified block {tip}"
            )));
        }
        Ok(h as u32)
    }

    /// A place among the checks under way, if one of these heights still needs its check;
    /// waits a while for one. Refusing is retryable, and nothing unchecked is served instead.
    async fn place(
        &self,
        client: Client,
        heights: impl Iterator<Item = u32>,
    ) -> Result<Option<Check>, Status> {
        if !needs_full_check(&self.shared, heights) {
            return Ok(None);
        }
        let s = &self.shared;
        match s.checks.admit(client, s.cfg.check_wait).await {
            Ok(c) => Ok(Some(c)),
            Err(e) => Err(full_check_status(no_place(&e))),
        }
    }

    /// Full-block checks these heights for `client`, all at once (several peers in parallel).
    async fn full_check(&self, client: Client, heights: Vec<u32>) -> Result<(), Status> {
        let place = self.place(client, heights.iter().copied()).await?;
        let shared = self.shared.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let _stop = StopWithRequest(cancel.clone());
        tokio::task::spawn_blocking(move || {
            ensure_full_checked_at(&shared, place, heights, &cancel)
        })
        .await
        .map_err(|e| Status::internal(e.to_string()))?
        .map_err(full_check_status)
    }

    /// A verified block, only if it also passed the full-block check (when that is on). The
    /// callers check first; this is the last guard, and catches a block replaced by a reorg
    /// after its check.
    fn block(&self, h: u32) -> Result<CompactBlock, Status> {
        let v = self.shared.v.read().unwrap();
        let b = v
            .served(h)
            // it was served when the request was checked: a reorg lowered the tip since
            .ok_or_else(|| {
                Status::unavailable("verified blocks changed meanwhile (reorg); try again")
            })?;
        if self.shared.cfg.full_block_check && !b.full_checked {
            return Err(Status::unavailable(format!(
                "block {h} has not passed the full-block check yet"
            )));
        }
        Ok(servable(b))
    }

    /// Streams verified blocks `start..=end` (either direction), each passed through `f`.
    fn stream_blocks(
        &self,
        client: Client,
        start: u32,
        end: u32,
        f: impl Fn(CompactBlock) -> CompactBlock + Send + 'static,
    ) -> BoxStream<CompactBlock> {
        let (tx, rx) = mpsc::channel(64);
        let me = ProxyService {
            shared: self.shared.clone(),
            upstream: self.upstream.clone(),
        };
        tokio::spawn(async move {
            let (lo, hi) = (start.min(end), start.max(end));
            let reverse = start > end;
            let total = hi - lo + 1;
            // the whole range is checked by several peers at once; blocks are sent as soon as
            // every block before them (in stream order) is checked
            let place = tokio::select! {
                p = me.place(client, lo..=hi) => p,
                () = tx.closed() => return,
            };
            let place = match place {
                Ok(p) => p,
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    return;
                }
            };
            let (ptx, mut prx) = mpsc::unbounded_channel::<u32>();
            let cancel = Arc::new(AtomicBool::new(false));
            let checker = {
                let shared = me.shared.clone();
                let cancel = cancel.clone();
                tokio::task::spawn_blocking(move || {
                    ensure_full_checked_ordered(&shared, place, lo, hi, reverse, &cancel, |n| {
                        let _ = ptx.send(n);
                    })
                })
            };
            let mut sent = 0u32;
            // hash and previous hash of the block sent last
            let mut last: Option<(Vec<u8>, Vec<u8>)> = None;
            while sent < total {
                let ready = tokio::select! {
                    r = prx.recv() => r,
                    // the wallet went away: do not check the rest of the range for nobody
                    () = tx.closed() => {
                        cancel.store(true, Ordering::Relaxed);
                        return;
                    }
                };
                let Some(ready) = ready else {
                    // the checker ended before covering the range: report why
                    let e = match checker.await {
                        Ok(Err(e)) => full_check_status(e),
                        Ok(Ok(())) => Status::internal("full-block check ended early"),
                        Err(e) => Status::internal(e.to_string()),
                    };
                    let _ = tx.send(Err(e)).await;
                    return;
                };
                while sent < ready {
                    let h = if reverse { hi - sent } else { lo + sent };
                    // Each block is read under its own lock: a reorg between two of them would
                    // join two branches (lightwalletd's block cache checks the same link).
                    let r = me.block(h).and_then(|b| {
                        let linked = last.as_ref().is_none_or(|(hash, prev)| {
                            if reverse {
                                *prev == b.hash
                            } else {
                                b.prev_hash == *hash
                            }
                        });
                        if !linked {
                            return Err(Status::unavailable(
                                "verified blocks changed meanwhile (reorg); try again",
                            ));
                        }
                        last = Some((b.hash.clone(), b.prev_hash.clone()));
                        Ok(f(b))
                    });
                    let stop = r.is_err();
                    if tx.send(r).await.is_err() || stop {
                        // the wallet went away (or the block is gone): stop fetching
                        cancel.store(true, Ordering::Relaxed);
                        return;
                    }
                    sent += 1;
                }
            }
            let _ = checker.await;
        });
        Box::pin(ReceiverStream::new(rx))
    }

    fn range(&self, r: Option<BlockRange>) -> Result<(u32, u32, Vec<i32>), Status> {
        let r = r.ok_or_else(|| Status::invalid_argument("must specify start and end heights"))?;
        let (Some(s), Some(e)) = (r.start, r.end) else {
            return Err(Status::invalid_argument(
                "must specify start and end heights",
            ));
        };
        if !s.hash.is_empty() || !e.hash.is_empty() {
            return Err(Status::invalid_argument(
                "block hash specifiers are not supported",
            ));
        }
        let start = self.check_height(s.height)?;
        let end = self.check_height(e.height)?;
        Ok((start, end, r.pool_types))
    }

    /// Verifies a transaction answer from upstream; returns the height to report.
    ///
    /// When upstream names a verified height but the transaction is not among that block's
    /// stored txids, the block is full-checked before saying so: without that check the stored
    /// txid list could be a list of inner nodes of the block's merkle tree, which gives the same
    /// root.
    async fn checked_tx(
        &self,
        client: Client,
        raw: &RawTransaction,
        want: Option<[u8; 32]>,
        on: Option<&RangeEnd>,
        since: Option<&RangeEnd>,
    ) -> Result<u64, Status> {
        let mut at = self.check_tx(raw, want, on, false)?;
        if let TxAt::CheckBlock(c) = at {
            self.full_check(client, vec![c]).await?;
            at = self.check_tx(raw, want, on, true)?;
        }
        match at {
            TxAt::Height(h) => Ok(h),
            TxAt::CheckBlock(_) => unreachable!("not asked for after the check"),
            TxAt::NotIn(c) => {
                let e = Status::data_loss(format!(
                    "upstream says this transaction is mined at {c}, but it is not in the verified chain"
                ));
                Err(self.contradiction(c, since, e).await)
            }
        }
    }

    /// The error for an answer of upstream that does not fit our block at `at`: `lost` if it is
    /// about that very block, a retryable one if upstream may be on another branch. `since` is
    /// a block we served before upstream was asked.
    ///
    /// Upstream and our peers do not switch branches at the same moment, so what an honest
    /// upstream says can be true on its branch and not on ours. Upstream is therefore asked once
    /// which block it has at that height. That says nothing about which branch is right, and
    /// no data is served because of it: an upstream that lies here only turns one error into
    /// the other, as it could by not answering at all. The question is `GetTreeState`, because
    /// lightwalletd passes it on to its node, like the calls it is about; `GetBlock` comes from
    /// a cache that follows the node with a delay.
    ///
    /// From `Config::retryable_depth` on upstream is not asked, and the error is `lost`.
    async fn contradiction(&self, at: u32, since: Option<&RangeEnd>, lost: Status) -> Status {
        // our block at `at`, if we are still on the chain that upstream's answer came to
        let ours = || {
            let v = self.shared.v.read().unwrap();
            since.ok_or_else(RangeEnd::changed)?.still_there(&v)?;
            let b = v.served(at).ok_or_else(RangeEnd::changed)?;
            Ok::<_, Status>((b.block.hash(), v.checked_tip.unwrap_or(at)))
        };
        match ours() {
            Err(changed) => return changed,
            Ok((_, tip)) if tip.saturating_sub(at) >= self.shared.cfg.retryable_depth => {
                return lost;
            }
            Ok(_) => {}
        }
        let id = BlockId {
            height: at as u64,
            hash: vec![],
        };
        let theirs = tokio::time::timeout(self.shared.cfg.upstream_stall, async {
            up!(self.get_tree_state(id))
        })
        .await
        .unwrap_or_else(|_| Err(Status::deadline_exceeded("")));
        let mut ours = match ours() {
            Err(changed) => return changed,
            Ok((hash, _)) => hash,
        };
        ours.reverse(); // display order, as in a tree state
        let t = match theirs {
            Ok(t) => t.into_inner(),
            Err(e) => {
                return Status::unavailable(format!(
                    "upstream's answer does not fit the verified block {at}, and it does not say which block it has there ({:?}); try again",
                    e.code()
                ));
            }
        };
        match hex::decode(&t.hash) {
            Ok(theirs) if theirs.len() == 32 && t.height == at as u64 => {
                if theirs == ours {
                    return lost;
                }
                Status::unavailable(format!(
                    "upstream's block {at} is {}, the verified one is {}; try again",
                    hex::encode(theirs),
                    hex::encode(ours)
                ))
            }
            // no answer to the question
            _ => lost,
        }
    }

    fn check_tx(
        &self,
        raw: &RawTransaction,
        want: Option<[u8; 32]>,
        on: Option<&RangeEnd>,
        block_checked: bool,
    ) -> Result<TxAt, Status> {
        let start = self.start();
        let v = self.shared.v.read().unwrap();
        // under the lock of the lookup, so that the transaction is looked up on that chain
        if let Some(end) = on {
            end.still_there(&v)?;
        }
        let tip = v.checked_tip;
        let parse_height = |h: u64| -> u32 {
            if h == 0 || h == u64::MAX || h > u32::MAX as u64 {
                tip.map_or(start, |t| t + 1)
            } else {
                h as u32
            }
        };
        let txid = parse_txid(&raw.data, parse_height(raw.height))
            .map_err(|e| Status::data_loss(format!("upstream transaction: {e}")))?;
        if want.is_some_and(|w| w != txid) {
            return Err(Status::data_loss(
                "upstream returned a different transaction than requested",
            ));
        }
        match v.txid_index.get(&txid).copied() {
            Some(h) if tip.is_some_and(|t| h <= t) => {
                let b = v.served(h).unwrap();
                verify_raw_transaction(&raw.data, &txid, h, &b.txids)
                    .map_err(|e| Status::data_loss(e.to_string()))?;
                Ok(TxAt::Height(h as u64))
            }
            // stored but not yet covered by a checked commitment: report as not yet mined
            Some(_) => newest_of(&v).map(|_| TxAt::Height(0)),
            None => {
                let claimed = raw.height;
                if claimed == 0 || claimed == u64::MAX {
                    newest_of(&v).map(|_| TxAt::Height(claimed))
                } else if claimed < start as u64 {
                    Err(Status::failed_precondition(format!(
                        "upstream says this transaction is mined at {claimed}, before the verified range (from {start})"
                    )))
                } else if tip.is_none_or(|t| claimed > t as u64) {
                    newest_of(&v).map(|_| TxAt::Height(0))
                } else if !block_checked {
                    Ok(TxAt::CheckBlock(claimed as u32))
                } else {
                    Ok(TxAt::NotIn(claimed as u32))
                }
            }
        }
    }

    async fn checked_utxos(
        &self,
        client: Client,
        arg: GetAddressUtxosArg,
    ) -> Result<Vec<GetAddressUtxosReply>, Status> {
        utxo_addresses_supported(&arg.addresses)?;
        let (tip, since) = {
            let v = self.shared.v.read().unwrap();
            let tip = newest_of(&v)?;
            (tip, RangeEnd::of(&v, tip)?)
        };
        let start = self.start();
        let (addresses, min_height, max_entries) =
            (arg.addresses.clone(), arg.start_height, arg.max_entries);
        let list = up!(self.get_address_utxos(arg))?.into_inner().address_utxos;
        // lightwalletd applies startHeight and maxEntries again to what the node sent
        // (frontend/service.go `getAddressUtxos`)
        if max_entries > 0 && list.len() > max_entries as usize {
            return Err(Status::data_loss(format!(
                "upstream sent {} UTXOs for maxEntries {max_entries}",
                list.len()
            )));
        }
        let mut seen = HashSet::new();
        let mut heights: Vec<u32> = Vec::new();
        for u in &list {
            // A real output of the chain is still a wrong answer when it belongs to another
            // address: its script must be what one of the requested addresses pays to, and its
            // label that address. Only t1 and t3 addresses are asked for, and a post-quantum
            // output pays none of them.
            let for_request = u.pq.is_none()
                && taddr::address_of(&u.script)
                    .is_some_and(|a| a == u.address && addresses.contains(&a));
            if !for_request {
                return Err(Status::data_loss(format!(
                    "upstream UTXO {}:{} (labelled {:?}) is not an output of a requested address",
                    hex::encode(&u.txid),
                    u.index,
                    u.address
                )));
            }
            if u.height < min_height {
                return Err(Status::data_loss(format!(
                    "upstream UTXO {}:{} at height {} is below the requested start height {min_height}",
                    hex::encode(&u.txid),
                    u.index,
                    u.height
                )));
            }
            if !seen.insert((u.txid.clone(), u.index)) {
                return Err(Status::data_loss(format!(
                    "upstream sent UTXO {}:{} twice",
                    hex::encode(&u.txid),
                    u.index
                )));
            }
            if u.height < start as u64 {
                return Err(Status::failed_precondition(format!(
                    "UTXO at height {} is before the verified range (from {start})",
                    u.height
                )));
            }
            if u.height <= tip as u64 {
                heights.push(u.height as u32);
            }
        }
        // mined above the verified tip: left out like any transaction not yet mined there
        let list: Vec<GetAddressUtxosReply> = list
            .into_iter()
            .filter(|u| u.height <= tip as u64)
            .collect();
        // A spend is taken from compact `vin`, which only the full-block check verifies:
        // check the spending blocks too before calling a UTXO spent.
        let spends: Vec<u32> = {
            let v = self.shared.v.read().unwrap();
            list.iter()
                .filter_map(|u| {
                    let t: [u8; 32] = u.txid.as_slice().try_into().ok()?;
                    v.spent.get(&(t, u.index as u32))
                })
                .flatten()
                .copied()
                .filter(|h| *h <= tip)
                .collect()
        };
        // the UTXO blocks and the spending blocks in one check, fetched in parallel
        heights.extend(spends);
        self.full_check(client, heights).await?;
        match self.compare_utxos(&list, tip) {
            Ok(()) => Ok(list),
            Err((None, e)) => Err(e),
            Err((Some(at), e)) => Err(self.contradiction(at, Some(&since), e).await),
        }
    }

    /// Compares UTXOs with our blocks up to `tip`. An error comes with a height if it holds only
    /// for our block there: another branch can have the output, or not have the spend.
    fn compare_utxos(
        &self,
        list: &[GetAddressUtxosReply],
        tip: u32,
    ) -> Result<(), (Option<u32>, Status)> {
        let full = self.shared.cfg.full_block_check;
        let changed = || (None, RangeEnd::changed());
        let v = self.shared.v.read().unwrap();
        let mut open = LastOpen::default();
        for u in list {
            let h = u.height as u32;
            let txid: [u8; 32] = u
                .txid
                .as_slice()
                .try_into()
                .map_err(|_| (None, Status::data_loss("upstream UTXO txid length")))?;
            if v.txid_index.get(&txid) != Some(&h) {
                let e = format!(
                    "upstream UTXO {} is not in the verified block {h}",
                    hex::encode(txid)
                );
                return Err((Some(h), Status::data_loss(e)));
            }
            let b = v.served(h).ok_or_else(changed)?;
            if full && !b.full_checked {
                return Err(changed());
            }
            let k = b.txids.iter().position(|id| *id == txid).unwrap();
            let tx = &open.at(h, b).vtx[k];
            let out = usize::try_from(u.index).ok().and_then(|i| tx.vout.get(i));
            let ok =
                out.is_some_and(|o| o.value as i64 == u.value_zat && o.script_pub_key == u.script);
            if !ok {
                let e = format!(
                    "upstream UTXO {}:{} does not match the verified output",
                    hex::encode(txid),
                    u.index
                );
                return Err((None, Status::data_loss(e)));
            }
            // a spend above the verified tip counts as not mined yet
            if let Some(&sh) = v
                .spent
                .get(&(txid, u.index as u32))
                .and_then(|hs| hs.iter().filter(|&&sh| sh <= tip).min())
            {
                let b = v.served(sh).ok_or_else(changed)?;
                if full && !b.full_checked {
                    return Err(changed());
                }
                let e = format!(
                    "upstream UTXO {}:{} is spent in the verified chain",
                    hex::encode(txid),
                    u.index
                );
                return Err((Some(sh), Status::data_loss(e)));
            }
        }
        Ok(())
    }
}

/// Keeps the last block it opened open, for a look at many transactions: neighbours in the same
/// block open it once.
#[derive(Default)]
struct LastOpen(Option<(u32, CompactBlock)>);

impl LastOpen {
    fn at(&mut self, h: u32, b: &StoredBlock) -> &CompactBlock {
        if self.0.as_ref().is_none_or(|(at, _)| *at != h) {
            self.0 = Some((h, b.block.open()));
        }
        &self.0.as_ref().unwrap().1
    }
}

/// Whether the UTXOs of all these addresses can be asked for and checked. Decided from the
/// request alone, before upstream is asked: an empty answer says nothing about an address that
/// this proxy cannot check. As in lightwalletd, a broken address is named before an
/// unsupported one.
fn utxo_addresses_supported(addresses: &[String]) -> Result<(), Status> {
    let mut unsupported = None;
    for a in addresses {
        if taddr::script_of(a).is_some() {
            continue;
        }
        if !taddr::is_pq_lookup(a) {
            return Err(Status::invalid_argument(format!(
                "{a:?} is not a mainnet t1/t3 address or post-quantum lookup address"
            )));
        }
        unsupported.get_or_insert(a);
    }
    match unsupported {
        None => Ok(()),
        Some(a) => Err(Status::unimplemented(format!(
            "{a:?} is a post-quantum address; zwitness does not support its UTXOs (pqTransparentSupport = false)"
        ))),
    }
}

/// The last block of an address history's range when the request began (for the other calls
/// that are compared with our blocks: the newest block then). Its hash commits to
/// every block before it, so transactions looked up while it is served are all on one chain.
/// Blocks after it do not matter. (An output that a transaction spends is fixed by the id it
/// names, on any chain.)
///
/// It is looked at with each transaction and once more after upstream has ended its answer, not
/// in between: a block that is dropped and is back by the next look goes unnoticed. Nothing of
/// another chain is sent then, because no transaction was looked up while it was gone.
///
/// Transactions are sent as they are checked and cannot be taken back. A wallet may keep them
/// only when the call ended with OK, which says that this block was served at the last look. What
/// happens later, also before the wallet has read the answer, is not covered, and neither is
/// what upstream left out.
struct RangeEnd {
    height: u32,
    hash: [u8; 32],
}

impl RangeEnd {
    fn of(v: &crate::state::Verified, height: u32) -> Result<Self, Status> {
        let b = v.served(height).ok_or_else(Self::changed)?;
        Ok(RangeEnd {
            height,
            hash: b.block.hash(),
        })
    }

    fn still_there(&self, v: &crate::state::Verified) -> Result<(), Status> {
        match v.served(self.height) {
            Some(b) if b.block.hash() == self.hash => Ok(()),
            _ => Err(Self::changed()),
        }
    }

    /// `Unavailable`, as for a block range that no longer links: the same request can be sent
    /// again from its beginning.
    fn changed() -> Status {
        Status::unavailable("verified blocks changed meanwhile (reorg); try again")
    }
}

/// The highest served height (`Unavailable` before the first checked commitment).
fn served_tip_of(v: &crate::state::Verified) -> Result<u32, Status> {
    v.checked_tip.ok_or_else(|| {
        Status::unavailable(format!(
            "zwitness has no verified blocks yet{}",
            last_problem(v)
        ))
    })
}

/// The highest served height, for answers that say or imply that nothing newer is known:
/// `Unavailable` also while the proxy is still catching up, after a start or after a block that
/// was served failed its full-block check. Blocks that are already checked can be asked for by
/// height meanwhile.
fn newest_of(v: &crate::state::Verified) -> Result<u32, Status> {
    let tip = served_tip_of(v)?;
    if v.caught_up {
        return Ok(tip);
    }
    Err(Status::unavailable(format!(
        "zwitness is still catching up (verified up to {tip} so far); try again{}",
        last_problem(v)
    )))
}

fn last_problem(v: &crate::state::Verified) -> String {
    v.last_error
        .as_ref()
        .map(|e| format!(" (last problem: {e})"))
        .unwrap_or_default()
}

/// lightwalletd `FilterTxPool`: keep the requested parts, drop transactions left empty.
fn filter_pools(mut b: CompactBlock, pools: &[i32]) -> CompactBlock {
    let keep: Vec<CompactTx> = std::mem::take(&mut b.vtx)
        .into_iter()
        .filter_map(|mut tx| {
            if !pools.contains(&TRANSPARENT) {
                tx.vin.clear();
                tx.vout.clear();
            }
            if !pools.contains(&SAPLING) {
                tx.spends.clear();
                tx.outputs.clear();
            }
            if !pools.contains(&ORCHARD) {
                tx.actions.clear();
            }
            if !pools.contains(&IRONWOOD) {
                tx.ironwood_actions.clear();
            }
            let any = !(tx.vin.is_empty()
                && tx.vout.is_empty()
                && tx.spends.is_empty()
                && tx.outputs.is_empty()
                && tx.actions.is_empty()
                && tx.ironwood_actions.is_empty());
            any.then_some(tx)
        })
        .collect();
    b.vtx = keep;
    b
}

/// lightwalletd `pruneCompactBlockToNullifiers`.
fn nullifiers_only(mut b: CompactBlock) -> CompactBlock {
    for tx in &mut b.vtx {
        for a in tx.actions.iter_mut().chain(tx.ironwood_actions.iter_mut()) {
            *a = CompactOrchardAction {
                nullifier: std::mem::take(&mut a.nullifier),
                ..Default::default()
            };
        }
        tx.outputs.clear();
        tx.vin.clear();
        tx.vout.clear();
    }
    if let Some(m) = b.chain_metadata.as_mut() {
        *m = Default::default();
    }
    b
}

/// lightwalletd `CanonicalPoolTypes` plus the request checks of `GetBlockRange`.
fn canonical_pools(p: Vec<i32>) -> Result<Vec<i32>, Status> {
    let mut out: Vec<i32> = Vec::new();
    for x in p {
        if !(1..=5).contains(&x) {
            return Err(Status::invalid_argument("invalid pool type requested"));
        }
        if x == PQ_TRANSPARENT {
            // lightwallet-protocol: MUST return UNIMPLEMENTED when pqCompactSupport is false
            return Err(Status::unimplemented(
                "PQ_TRANSPARENT compact data is not served (pqCompactSupport = false)",
            ));
        }
        if !out.contains(&x) {
            out.push(x);
        }
    }
    if out.is_empty() {
        out = vec![SAPLING, ORCHARD, IRONWOOD];
    }
    Ok(out)
}

fn not_verifiable<T>(what: &str) -> Result<T, Status> {
    Err(Status::unimplemented(format!(
        "{what}: zwitness cannot verify this answer, so it does not serve it"
    )))
}

#[tonic::async_trait]
impl CompactTxStreamer for ProxyService {
    async fn get_latest_block(&self, _: Request<ChainSpec>) -> Result<Response<BlockId>, Status> {
        // one lock: the hash must be that of the served tip, also during a reorg
        let v = self.shared.v.read().unwrap();
        let tip = newest_of(&v)?;
        let hash = v
            .chain
            .as_ref()
            .and_then(|c| c.get(tip))
            .map(|h| h.hash())
            .ok_or_else(|| Status::internal("missing header"))?;
        Ok(Response::new(BlockId {
            height: tip as u64,
            hash: hash.to_vec(),
        }))
    }

    async fn get_block(&self, req: Request<BlockId>) -> Result<Response<CompactBlock>, Status> {
        let client = req.remote_addr();
        let id = req.into_inner();
        if id.height == 0 && id.hash.is_empty() {
            return Err(Status::invalid_argument(
                "GetBlock: request for unspecified identifier",
            ));
        }
        if !id.hash.is_empty() {
            return Err(Status::invalid_argument(
                "GetBlock: block hash specifier is not supported",
            ));
        }
        let h = self.check_height(id.height)?;
        self.full_check(client, vec![h]).await?;
        Ok(Response::new(self.block(h)?))
    }

    async fn get_block_nullifiers(
        &self,
        req: Request<BlockId>,
    ) -> Result<Response<CompactBlock>, Status> {
        let b = self.get_block(req).await?.into_inner();
        Ok(Response::new(nullifiers_only(filter_pools(
            b,
            &[SAPLING, ORCHARD, IRONWOOD],
        ))))
    }

    type GetBlockRangeStream = BoxStream<CompactBlock>;
    async fn get_block_range(
        &self,
        req: Request<BlockRange>,
    ) -> Result<Response<Self::GetBlockRangeStream>, Status> {
        let client = req.remote_addr();
        let (s, e, pools) = self.range(Some(req.into_inner()))?;
        let pools = canonical_pools(pools)?;
        Ok(Response::new(self.stream_blocks(client, s, e, move |b| {
            filter_pools(b, &pools)
        })))
    }

    type GetBlockRangeNullifiersStream = BoxStream<CompactBlock>;
    async fn get_block_range_nullifiers(
        &self,
        req: Request<BlockRange>,
    ) -> Result<Response<Self::GetBlockRangeNullifiersStream>, Status> {
        let client = req.remote_addr();
        let (s, e, pools) = self.range(Some(req.into_inner()))?;
        // lightwallet-protocol: MUST ignore TRANSPARENT and PQ_TRANSPARENT here
        let pools = canonical_pools(
            pools
                .into_iter()
                .filter(|p| *p != TRANSPARENT && *p != PQ_TRANSPARENT)
                .collect(),
        )?;
        Ok(Response::new(self.stream_blocks(client, s, e, move |b| {
            nullifiers_only(filter_pools(b, &pools))
        })))
    }

    async fn get_transaction(
        &self,
        req: Request<TxFilter>,
    ) -> Result<Response<RawTransaction>, Status> {
        let client = req.remote_addr();
        let f = req.into_inner();
        let want: [u8; 32] = f.hash.as_slice().try_into().map_err(|_| {
            Status::invalid_argument("GetTransaction: only a 32-byte txid is supported")
        })?;
        let since = {
            let v = self.shared.v.read().unwrap();
            v.checked_tip.and_then(|t| RangeEnd::of(&v, t).ok())
        };
        let raw = match up!(self.get_transaction(TxFilter {
            block: None,
            index: 0,
            hash: want.to_vec(),
        })) {
            Err(e) if e.code() == tonic::Code::NotFound => {
                // it may be in a block that is not checked yet
                self.newest()?;
                return Err(e);
            }
            r => r?.into_inner(),
        };
        let height = self
            .checked_tx(client, &raw, Some(want), None, since.as_ref())
            .await?;
        Ok(Response::new(RawTransaction {
            data: raw.data,
            height,
        }))
    }

    async fn send_transaction(
        &self,
        req: Request<RawTransaction>,
    ) -> Result<Response<SendResponse>, Status> {
        // Broadcasting needs no trust in the upstream beyond not censoring.
        self.upstream
            .clone()
            .send_transaction(req.into_inner())
            .await
    }

    type GetTaddressTxidsStream = BoxStream<RawTransaction>;
    async fn get_taddress_txids(
        &self,
        req: Request<TransparentAddressBlockFilter>,
    ) -> Result<Response<Self::GetTaddressTxidsStream>, Status> {
        self.taddress_txs(req.remote_addr(), req.into_inner(), false)
            .await
    }

    type GetTaddressTransactionsStream = BoxStream<RawTransaction>;
    async fn get_taddress_transactions(
        &self,
        req: Request<TransparentAddressBlockFilter>,
    ) -> Result<Response<Self::GetTaddressTransactionsStream>, Status> {
        self.taddress_txs(req.remote_addr(), req.into_inner(), true)
            .await
    }

    async fn get_taddress_balance(
        &self,
        _: Request<AddressList>,
    ) -> Result<Response<Balance>, Status> {
        not_verifiable("GetTaddressBalance")
    }

    async fn get_taddress_balance_stream(
        &self,
        _: Request<Streaming<Address>>,
    ) -> Result<Response<Balance>, Status> {
        not_verifiable("GetTaddressBalanceStream")
    }

    type GetMempoolTxStream = BoxStream<CompactTx>;
    async fn get_mempool_tx(
        &self,
        _: Request<GetMempoolTxRequest>,
    ) -> Result<Response<Self::GetMempoolTxStream>, Status> {
        not_verifiable("GetMempoolTx")
    }

    type GetMempoolStreamStream = BoxStream<RawTransaction>;
    async fn get_mempool_stream(
        &self,
        _: Request<Empty>,
    ) -> Result<Response<Self::GetMempoolStreamStream>, Status> {
        not_verifiable("GetMempoolStream")
    }

    async fn get_tree_state(&self, req: Request<BlockId>) -> Result<Response<TreeState>, Status> {
        let id = req.into_inner();
        let a = self.start();
        if id.height == 0 && id.hash.is_empty() {
            return Err(Status::invalid_argument(
                "GetTreeState: must specify a block height or ID (hash)",
            ));
        }
        // lightwalletd uses the height when it is set, the hash otherwise
        let h: u32 = if id.height == 0 {
            let mut want: [u8; 32] = id.hash.as_slice().try_into().map_err(|_| {
                Status::invalid_argument("GetTreeState: block hash must be 32 bytes")
            })?;
            want.reverse(); // lightwalletd takes this hash in display order
            let v = self.shared.v.read().unwrap();
            let chain = v
                .chain
                .as_ref()
                .ok_or_else(|| Status::unavailable("no header chain yet"))?;
            chain.height_of(&want).ok_or_else(|| {
                // the newest headers may be missing until the proxy has caught up
                newest_of(&v)
                    .err()
                    .unwrap_or_else(|| Status::not_found("block hash is not in the verified chain"))
            })?
        } else {
            id.height
                .try_into()
                .map_err(|_| Status::out_of_range("height"))?
        };
        let (tip, newest) = {
            let v = self.shared.v.read().unwrap();
            (served_tip_of(&v)?, newest_of(&v))
        };
        if h > tip {
            newest?;
        }
        if h.saturating_add(1) < a || h > tip {
            return Err(Status::failed_precondition(format!(
                "tree states are verified for heights {}..={tip} only",
                a - 1
            )));
        }
        let ts = up!(self.get_tree_state(BlockId {
            height: h as u64,
            hash: vec![],
        }))?
        .into_inner();
        let v = self.shared.v.read().unwrap();
        let bad = |what: &str| Status::data_loss(format!("upstream TreeState at {h}: {what}"));
        if ts.network != "main" || ts.height != h as u64 {
            return Err(bad("network or height"));
        }
        if h + 1 == a {
            // the start state itself: must be byte-identical to the one the history check covered
            // and still covered (it may have been dropped while upstream was asked)
            if v.checked_tip.is_none() {
                return Err(Status::unavailable(
                    "zwitness has no verified tree state yet",
                ));
            }
            if v.start_tree.as_ref() != Some(&ts) {
                return Err(bad("differs from the verified starting tree state"));
            }
        } else {
            // checked_tip may have moved down (reorg) while upstream was asked
            let changed =
                || Status::unavailable("verified blocks changed meanwhile (reorg); try again");
            let chain = v.chain.as_ref().ok_or_else(changed)?;
            let hd = chain.get(h).ok_or_else(changed)?;
            let b = v.served(h).ok_or_else(changed)?;
            let mut disp = hd.hash();
            disp.reverse();
            if ts.hash != hex::encode(disp) {
                // normal for a moment around a reorg at the tip: upstream and our peers do not
                // switch branches at the same time
                return Err(Status::unavailable(format!(
                    "upstream's block {h} is {}, the verified one is {}; try again",
                    ts.hash,
                    hex::encode(disp)
                )));
            }
            if ts.time != hd.time() {
                return Err(bad("block time"));
            }
            let roots = tree_state_roots(&ts.sapling_tree, &ts.orchard_tree, &ts.ironwood_tree)
                .map_err(|e| bad(&e.to_string()))?;
            if roots != b.roots {
                return Err(bad(
                    "note commitment tree roots differ from the verified ones",
                ));
            }
            let sizes = tree_state_sizes(&ts.sapling_tree, &ts.orchard_tree, &ts.ironwood_tree)
                .map_err(|e| bad(&e.to_string()))?;
            if sizes != (b.sizes.0 as u64, b.sizes.1 as u64, b.sizes.2 as u64) {
                return Err(bad(
                    "note commitment tree sizes differ from the verified ones",
                ));
            }
        }
        Ok(Response::new(ts))
    }

    async fn get_latest_tree_state(
        &self,
        _: Request<Empty>,
    ) -> Result<Response<TreeState>, Status> {
        let tip = self.newest()?;
        self.get_tree_state(Request::new(BlockId {
            height: tip as u64,
            hash: vec![],
        }))
        .await
    }

    type GetSubtreeRootsStream = BoxStream<SubtreeRoot>;
    async fn get_subtree_roots(
        &self,
        req: Request<GetSubtreeRootsArg>,
    ) -> Result<Response<Self::GetSubtreeRootsStream>, Status> {
        // Wallets built on zcash_client_backend's `sync::run` stop when this call fails, so it
        // is served: roots completed before the verified range come from upstream and are
        // checked against the verified starting tree; later ones are computed here. Completing
        // heights before the verified range are upstream's (checked only for order).
        let arg = req.into_inner();
        let (pool, idx) = match arg.shielded_protocol {
            0 => (Pool::Sapling, 0),
            1 => (Pool::Orchard, 1),
            2 => (Pool::Ironwood, 2),
            p => {
                return Err(Status::invalid_argument(format!(
                    "unknown shielded protocol {p}"
                )));
            }
        };
        let tip = self.newest()?;
        let mut all = self.prior_subtrees(pool, idx).await?;
        {
            let v = self.shared.v.read().unwrap();
            for h in v.start..=tip {
                // the tip was read before upstream was asked: a reorg may have lowered it since,
                // and a list that ends early would look complete
                let b = v.served(h).ok_or_else(|| {
                    Status::unavailable("verified blocks changed meanwhile (reorg); try again")
                })?;
                for r in &b.subtrees[idx] {
                    let mut hash = b.block.hash().to_vec();
                    hash.reverse(); // lightwalletd sends this hash in display order
                    all.push(SubtreeRoot {
                        root_hash: r.to_vec(),
                        completing_block_hash: hash,
                        completing_block_height: h as u64,
                    });
                }
            }
        }
        let n = if arg.max_entries == 0 {
            usize::MAX
        } else {
            arg.max_entries as usize
        };
        let out: Vec<_> = all
            .into_iter()
            .skip(arg.start_index as usize)
            .take(n)
            .map(Ok)
            .collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(out))))
    }

    async fn get_address_utxos(
        &self,
        req: Request<GetAddressUtxosArg>,
    ) -> Result<Response<GetAddressUtxosReplyList>, Status> {
        let list = self
            .checked_utxos(req.remote_addr(), req.into_inner())
            .await?;
        Ok(Response::new(GetAddressUtxosReplyList {
            address_utxos: list,
        }))
    }

    type GetAddressUtxosStreamStream = BoxStream<GetAddressUtxosReply>;
    async fn get_address_utxos_stream(
        &self,
        req: Request<GetAddressUtxosArg>,
    ) -> Result<Response<Self::GetAddressUtxosStreamStream>, Status> {
        let list = self
            .checked_utxos(req.remote_addr(), req.into_inner())
            .await?;
        Ok(Response::new(Box::pin(tokio_stream::iter(
            list.into_iter().map(Ok),
        ))))
    }

    async fn get_lightd_info(&self, _: Request<Empty>) -> Result<Response<LightdInfo>, Status> {
        let tip = self.newest()?;
        let mut info = up!(self.get_lightd_info(Empty {}))?.into_inner();
        if info.chain_name != "main" {
            return Err(Status::failed_precondition("upstream is not on mainnet"));
        }
        info.vendor = format!("{} (verified by zwitness)", info.vendor);
        info.block_height = tip as u64;
        // lightwalletd passes on the node's estimate of the network tip (getblockchaininfo
        // `estimatedheight`, common/common.go); here the PoW-checked P2P header tip, so blocks
        // that upstream has not delivered (or that are not verified yet) show as a gap between
        // the two heights instead of being hidden
        let header_tip = self
            .shared
            .v
            .read()
            .unwrap()
            .chain
            .as_ref()
            .map(|c| c.tip_height());
        info.estimated_height = header_tip.map_or(tip, |h| h.max(tip)) as u64;
        // lightwalletd takes getblockchaininfo `consensus.chaintip`: the branch of the tip
        // block itself (zebra-rpc `get_blockchain_info`, zcashd `getblockchaininfo`)
        info.consensus_branch_id = format!("{:08x}", u32::from(branch_id_at(tip)));
        info.pq_compact_support = false;
        info.pq_transparent_support = false;
        Ok(Response::new(info))
    }

    async fn get_standard_fee(&self, _: Request<Empty>) -> Result<Response<StandardFee>, Status> {
        not_verifiable("GetStandardFee")
    }

    async fn ping(&self, _: Request<Duration>) -> Result<Response<PingResponse>, Status> {
        Err(Status::unimplemented("Ping is not supported"))
    }
}

impl ProxyService {
    async fn taddress_txs(
        &self,
        client: Client,
        f: TransparentAddressBlockFilter,
        full: bool,
    ) -> Result<Response<BoxStream<RawTransaction>>, Status> {
        let mut f = f;
        // lightwalletd: End is optional, and an unset or zero End means the chain tip (here
        // the verified tip, also in the request sent upstream)
        if let Some(r) = f.range.as_mut()
            && r.end.as_ref().is_none_or(|e| e.height == 0)
        {
            r.end = Some(BlockId {
                height: self.newest()? as u64,
                hash: vec![],
            });
        }
        let (s, e, _) = self.range(f.range.clone())?;
        let (lo, hi) = (s.min(e), s.max(e));
        // every transaction in the answer must pay this script or spend an output that did
        let addr = f.address.clone();
        let script = taddr::script_of(&addr).ok_or_else(|| {
            Status::invalid_argument(format!(
                "{addr:?} is not a mainnet t1/t3 address (the only kind zwitness verifies)"
            ))
        })?;
        // The answer is about the chain that holds this block now. Taken before upstream is asked.
        let end = RangeEnd::of(&self.shared.v.read().unwrap(), hi)?;
        let mut stream = if full {
            up!(self.get_taddress_transactions(f))?.into_inner()
        } else {
            up!(self.get_taddress_txids(f))?.into_inner()
        };
        // Each transaction is sent once it is checked, so a busy address is not held in
        // memory whole; a bad one ends the stream with the error.
        let (tx, rx) = mpsc::channel(64);
        let me = ProxyService {
            shared: self.shared.clone(),
            upstream: self.upstream.clone(),
        };
        let mut work = async move |tx: &mpsc::Sender<Result<RawTransaction, Status>>| {
            let stall = me.shared.cfg.upstream_stall;
            loop {
                let next = tokio::time::timeout(stall, stream.message()).await;
                let next = next.unwrap_or_else(|_| {
                    Err(Status::unavailable(format!(
                        "upstream sent nothing for {} s",
                        stall.as_secs()
                    )))
                });
                let r = match next {
                    // The answer is complete only now: still the same chain?
                    Ok(None) => match end.still_there(&me.shared.v.read().unwrap()) {
                        Ok(()) => return,
                        Err(e) => Err(e),
                    },
                    Err(e) => Err(e),
                    Ok(Some(raw)) => match me
                        .checked_tx(client, &raw, None, Some(&end), Some(&end))
                        .await
                    {
                        Err(e) => Err(e),
                        Ok(h) if h == 0 || h == u64::MAX || h < lo as u64 || h > hi as u64 => {
                            let e = Status::data_loss(format!(
                                "upstream returned a transaction that is not mined in the verified range {lo}..={hi}"
                            ));
                            // where upstream says it is mined, if that is in the range at all
                            let said = u32::try_from(raw.height).ok();
                            let at = said.filter(|h| (lo..=hi).contains(h)).unwrap_or(hi);
                            Err(me.contradiction(at, Some(&end), e).await)
                        }
                        Ok(h) => me
                            .involves(client, &raw.data, h as u32, &script, &addr, &end)
                            .await
                            .map(|()| RawTransaction {
                                data: raw.data,
                                height: h,
                            }),
                    },
                };
                let stop = r.is_err();
                if tx.send(r).await.is_err() || stop {
                    return;
                }
            }
        };
        tokio::spawn(async move {
            tokio::select! {
                () = work(&tx) => {}
                // the wallet went away: end the upstream call and a check under way too
                () = tx.closed() => {}
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    /// Checks that a transaction verified at height `h` pays `script` or spends an output that
    /// paid it: what the address index behind lightwalletd lists (Zebra: transactions that
    /// "sent or received funds"). Outputs and inputs come from the raw transaction, which
    /// `checked_tx` tied to the block; a spent output's script comes from its verified block,
    /// after that block's full-block check (with the check off, from upstream's compact block).
    async fn involves(
        &self,
        client: Client,
        raw: &[u8],
        h: u32,
        script: &[u8],
        addr: &str,
        end: &RangeEnd,
    ) -> Result<(), Status> {
        let (mut prevouts, outs) = transparent_io(raw, h)
            .map_err(|e| Status::data_loss(format!("upstream transaction: {e}")))?;
        if outs.iter().any(|s| s == script) {
            return Ok(());
        }
        // a pre-v7 coinbase input spends nothing
        prevouts.retain(|(t, i)| !(*t == [0u8; 32] && *i == u32::MAX));
        let at: Vec<Option<u32>> = {
            let v = self.shared.v.read().unwrap();
            // an output that went away with its block is not one from before the range
            end.still_there(&v)?;
            prevouts
                .iter()
                .map(|(t, _)| v.txid_index.get(t).copied())
                .collect()
        };
        self.full_check(client, at.iter().flatten().copied().collect())
            .await?;
        let full = self.shared.cfg.full_block_check;
        let changed =
            || Status::unavailable("verified blocks changed meanwhile (reorg); try again");
        {
            let v = self.shared.v.read().unwrap();
            let mut open = LastOpen::default();
            for ((t, i), ph) in prevouts.iter().zip(&at) {
                let Some(ph) = ph else { continue };
                let b = v.served(*ph).ok_or_else(changed)?;
                if full && !b.full_checked {
                    return Err(changed());
                }
                let k = b.txids.iter().position(|id| id == t);
                let tx = &open.at(*ph, b).vtx[k.ok_or_else(changed)?];
                let paid = usize::try_from(*i)
                    .ok()
                    .and_then(|i| tx.vout.get(i))
                    .is_some_and(|o| o.script_pub_key == script);
                if paid {
                    return Ok(());
                }
            }
        }
        if at.iter().any(Option::is_none) {
            Err(Status::failed_precondition(format!(
                "a transaction in block {h} spends outputs from before the verified range (from {}); zwitness cannot show that it involves {addr}",
                self.start()
            )))
        } else {
            Err(Status::data_loss(format!(
                "upstream returned a transaction in block {h} that neither pays nor spends {addr}"
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::PackedBlock;
    use zwitness_core::fullblock::parse_full_block;

    /// The block kept open belongs to the height that is asked for, in any order.
    #[test]
    fn the_open_block_is_the_one_asked_for() {
        let stored = |h: u64| StoredBlock {
            block: Arc::new(
                PackedBlock::new(&CompactBlock {
                    height: h,
                    hash: vec![h as u8; 32],
                    ..Default::default()
                })
                .unwrap(),
            ),
            txids: vec![],
            roots: zwitness_core::history::TreeRoots {
                sapling: [0; 32],
                orchard: [0; 32],
                ironwood: [0; 32],
            },
            sizes: (0, 0, 0),
            full_checked: false,
            subtrees: Default::default(),
        };
        let mut open = LastOpen::default();
        for h in [5, 5, 6, 5, 7, 7] {
            assert_eq!(open.at(h, &stored(h as u64)).height, h as u64);
        }
    }

    /// The blocks go away between the check of a transaction and the look at what it spends: its
    /// outputs are missing then because of that, not because they are older than the range.
    #[tokio::test]
    async fn outputs_that_went_away_are_not_taken_for_old_ones() {
        let h = 3_685_010;
        let raw = include_bytes!("../../zwitness-core/tests/fixtures/full_3685010.bin");
        let raws = parse_full_block(raw, h).unwrap().txs.into_iter().map(|t| {
            let mut b = Vec::new();
            t.write(&mut b).unwrap();
            b
        });
        let spends = |b: &Vec<u8>| {
            let (ins, _) = transparent_io(b, h).unwrap();
            ins.iter().any(|(t, _)| *t != [0; 32])
        };
        let raw = raws.into_iter().find(spends).unwrap();

        let mut cfg = crate::Config::mainnet("http://127.0.0.1:1", crate::Start::Nu8);
        cfg.peers = crate::PeerSource::Fixed(vec![]);
        let up = Channel::from_static("http://127.0.0.1:1").connect_lazy();
        let me = ProxyService::new(Shared::new(cfg), CompactTxStreamerClient::new(up));
        let end = RangeEnd {
            height: h,
            hash: [7; 32],
        };
        let e = me.involves(None, &raw, h, b"none", "t1", &end).await;
        assert_eq!(e.unwrap_err().code(), tonic::Code::Unavailable);
    }
}

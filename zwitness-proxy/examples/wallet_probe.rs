//! Acts like a wallet against a running zwitness and compares every answer with the same call
//! made directly to the upstream lightwalletd.
//!
//! Usage: wallet_probe <proxy-url> <upstream-url> [blocks=100] [first-height, default tip-blocks+1]
//!        [below-height, default 3,684,999: a block the proxy must refuse]
use std::time::{Duration, Instant};

use zwitness_core::compact::CompactBlock;
use zwitness_proxy::connect_upstream;
use zwitness_proxy::rpc::{BlockId, BlockRange, ChainSpec, Empty, TxFilter};

type C = zwitness_proxy::rpc::compact_tx_streamer_client::CompactTxStreamerClient<
    tonic::transport::Channel,
>;

async fn range(c: &mut C, s: u64, e: u64) -> Vec<CompactBlock> {
    let r = BlockRange {
        start: Some(BlockId {
            height: s,
            hash: vec![],
        }),
        end: Some(BlockId {
            height: e,
            hash: vec![],
        }),
        pool_types: vec![],
    };
    let mut st = c.get_block_range(r).await.expect("range").into_inner();
    let mut out = Vec::new();
    while let Some(b) = st.message().await.expect("range msg") {
        out.push(b);
    }
    out
}

/// What the proxy is expected to make of an upstream block: no fee, no PQ fields,
/// transactions left empty by that dropped.
fn normalise(mut b: CompactBlock) -> CompactBlock {
    for t in &mut b.vtx {
        t.fee = 0;
        t.pq_vin.clear();
        t.pq_vout.clear();
    }
    b.vtx.retain(|t| {
        !(t.vin.is_empty()
            && t.vout.is_empty()
            && t.spends.is_empty()
            && t.outputs.is_empty()
            && t.actions.is_empty()
            && t.ironwood_actions.is_empty())
    });
    b
}

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let n: u64 = a.get(3).map(|x| x.parse().unwrap()).unwrap_or(100);
    let mut p = connect_upstream(&a[1]).await.unwrap();
    let mut u = connect_upstream(&a[2]).await.unwrap();
    let t0 = Instant::now();
    let tip = loop {
        match p.get_latest_block(ChainSpec {}).await {
            Ok(r) => break r.into_inner(),
            Err(e) if t0.elapsed() < Duration::from_secs(1800) => {
                if t0.elapsed().as_secs() % 60 < 5 {
                    println!("[wait] {:.0?}: {}", t0.elapsed(), e.message());
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            Err(e) => panic!("proxy never became ready: {e}"),
        }
    };
    let up_tip = u.get_latest_block(ChainSpec {}).await.unwrap().into_inner();
    println!(
        "[tip] proxy verified tip {} (ready after {:.0?}); upstream tip {}",
        tip.height,
        t0.elapsed(),
        up_tip.height
    );

    let s: u64 = a
        .get(4)
        .map(|x| x.parse().unwrap())
        .unwrap_or(tip.height + 1 - n);
    let e = (s + n - 1).min(tip.height);
    println!("[range] comparing blocks {s}..={e}");
    let t = Instant::now();
    let pb = range(&mut p, s, e).await;
    let pt = t.elapsed();
    let ub = range(&mut u, s, e).await;
    let (mut same, mut diff, mut meta_same, mut txs) = (0, 0, 0, 0);
    for (x, y) in pb.iter().zip(&ub) {
        txs += x.vtx.len();
        let mut yn = normalise(y.clone());
        if x.chain_metadata == yn.chain_metadata {
            meta_same += 1;
        }
        yn.chain_metadata = x.chain_metadata.clone();
        if *x == yn {
            same += 1;
        } else {
            diff += 1;
            println!("[range] block {} differs", x.height);
        }
    }
    println!(
        "[range] {s}..={e}: proxy {} blocks in {pt:.1?} (full-block checked), equal to upstream after removing fee/PQ: {same}, differ {diff}; proxy's own tree sizes equal upstream chainMetadata: {meta_same}/{}; {txs} txs",
        pb.len(),
        pb.len()
    );

    let pts = p
        .get_tree_state(BlockId {
            height: tip.height,
            hash: vec![],
        })
        .await
        .unwrap()
        .into_inner();
    let uts = u
        .get_tree_state(BlockId {
            height: tip.height,
            hash: vec![],
        })
        .await
        .unwrap()
        .into_inner();
    println!(
        "[treestate] at {}: proxy == upstream: {}",
        tip.height,
        pts == uts
    );
    let lts = p
        .get_latest_tree_state(Empty {})
        .await
        .map(|r| r.into_inner().height);
    println!("[treestate] latest via proxy: {lts:?}");

    let (mut ok, mut tried) = (0, 0);
    for b in pb.iter().rev().take(10) {
        for tx in b.vtx.iter().take(2) {
            tried += 1;
            let r = p
                .get_transaction(TxFilter {
                    block: None,
                    index: 0,
                    hash: tx.txid.clone(),
                })
                .await;
            match r {
                Ok(r) if r.get_ref().height == b.height => ok += 1,
                Ok(r) => println!("[gettx] height {} != {}", r.get_ref().height, b.height),
                Err(e) => println!("[gettx] {e}"),
            }
        }
    }
    println!("[gettx] {ok}/{tried} transactions returned with the verified height");

    let pi = p.get_lightd_info(Empty {}).await.unwrap().into_inner();
    println!(
        "[info] vendor {:?} height {} estimated {} branch {} pqCompact {}",
        pi.vendor,
        pi.block_height,
        pi.estimated_height,
        pi.consensus_branch_id,
        pi.pq_compact_support
    );
    for (name, r) in [
        (
            "GetMempoolStream",
            p.get_mempool_stream(Empty {}).await.map(|_| ()),
        ),
        (
            "GetSubtreeRoots",
            p.get_subtree_roots(zwitness_proxy::rpc::GetSubtreeRootsArg::default())
                .await
                .map(|_| ()),
        ),
    ] {
        println!("[refused] {name}: {:?}", r.map_err(|e| e.code()));
    }
    let below = p
        .get_block(BlockId {
            height: a.get(5).map(|x| x.parse().unwrap()).unwrap_or(3_684_999),
            hash: vec![],
        })
        .await
        .map(|_| ())
        .map_err(|e| e.code());
    println!("[range-check] block below the verified range: {below:?}");
}

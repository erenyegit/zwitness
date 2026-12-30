//! Could full-block checks get their transactions from upstream `GetTransaction` instead of P2P
//! `getdata`? Takes stored compact blocks from the data dir (txids verified against the header
//! merkle root when stored), fetches every transaction by txid from upstream with N calls in
//! flight, and checks each parses completely to its txid. Prints throughput and failures.
//!
//! Result 2026-12-26 against zec.rocks: about 400 tx/s (2 MB/s) with 8 in flight; with 32 or
//! more, most calls fail with ResourceExhausted (rate limit). Not a usable source for full-block
//! checks; do not run it with many calls in flight against a public server.
//!
//! cargo run --release -p zwitness-proxy --example tx_fetch_bench -- DATA_DIR UPSTREAM FIRST COUNT CONC...
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::Semaphore;
use zwitness_core::txcheck::parse_txid;
use zwitness_proxy::connect_upstream;
use zwitness_proxy::rpc::TxFilter;
use zwitness_proxy::store::BlockFile;
use zwitness_proxy::{Config, Start};

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let dir = std::path::PathBuf::from(&a[1]);
    let first: u32 = a[3].parse().unwrap();
    let count: u32 = a[4].parse().unwrap();
    let concs: Vec<usize> = a[5..].iter().map(|x| x.parse().unwrap()).collect();
    let cfg = Config::mainnet("http://unused", Start::Nu7);
    let start = cfg.start_height();
    let l = BlockFile::new(&dir, start)
        .load()
        .unwrap()
        .expect("block file");
    let c = connect_upstream(&a[2]).await.unwrap();
    let mut off = first;
    for conc in concs {
        let mut txs: Vec<(u32, Vec<u8>)> = Vec::new();
        for h in off..off + count {
            for t in &l.blocks[(h - start) as usize].open().vtx {
                txs.push((h, t.txid.clone()));
            }
        }
        let n = txs.len();
        let sem = Arc::new(Semaphore::new(conc));
        let t0 = Instant::now();
        let mut js = Vec::new();
        for (h, id) in txs {
            let mut c = c.clone();
            let sem = sem.clone();
            js.push(tokio::spawn(async move {
                let _p = sem.acquire().await.unwrap();
                let r = c
                    .get_transaction(TxFilter {
                        block: None,
                        index: 0,
                        hash: id.clone(),
                    })
                    .await;
                match r {
                    Ok(r) => {
                        let r = r.into_inner();
                        let ok = parse_txid(&r.data, h)
                            .map(|x| x[..] == id[..])
                            .unwrap_or(false)
                            && r.height == h as u64;
                        (r.data.len(), ok, None)
                    }
                    Err(e) => (0, false, Some(e.code())),
                }
            }));
        }
        let (mut bytes, mut bad, mut errs) = (0usize, 0, std::collections::BTreeMap::new());
        for j in js {
            let (b, ok, e) = j.await.unwrap();
            bytes += b;
            if let Some(e) = e {
                *errs.entry(format!("{e:?}")).or_insert(0) += 1;
            } else if !ok {
                bad += 1;
            }
        }
        let s = t0.elapsed().as_secs_f64();
        println!(
            "{count} blocks from {off}, {n} txs, {conc} in flight: {:.1} MB in {s:.1} s = {:.1} MB/s, {:.0} tx/s; bad {bad}, errors {errs:?}",
            bytes as f64 / 1e6,
            bytes as f64 / 1e6 / s,
            n as f64 / s
        );
        off += count;
    }
}

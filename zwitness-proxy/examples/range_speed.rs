//! How fast a lightwalletd (or a zwitness) streams a block range, with nothing done to the
//! blocks: the serving side's share of a wallet sync.
//!
//! Usage: range_speed <url> <start> <end> [pieces=1]
//! With pieces > 1, the range is split and the pieces are streamed at the same time (wallets
//! that download ahead do this).
use std::time::Instant;

use prost::Message;
use zwitness_proxy::connect_upstream;
use zwitness_proxy::rpc::{BlockId, BlockRange};

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let url = a[1].clone();
    let (s, e): (u64, u64) = (a[2].parse().unwrap(), a[3].parse().unwrap());
    let pieces: u64 = a.get(4).map_or(1, |p| p.parse().unwrap());
    let t = Instant::now();
    let step = (e - s + 1).div_ceil(pieces);
    let mut tasks = Vec::new();
    for k in 0..pieces {
        let (ps, pe) = (s + k * step, (s + (k + 1) * step - 1).min(e));
        if ps > e {
            break;
        }
        let url = url.clone();
        tasks.push(tokio::spawn(async move {
            let mut c = connect_upstream(&url).await.expect("connect");
            let r = BlockRange {
                start: Some(BlockId {
                    height: ps,
                    hash: vec![],
                }),
                end: Some(BlockId {
                    height: pe,
                    hash: vec![],
                }),
                pool_types: vec![],
            };
            let mut st = c.get_block_range(r).await.expect("range").into_inner();
            let (mut n, mut bytes, mut first) = (0u64, 0u64, None);
            while let Some(b) = st.message().await.expect("range msg") {
                if first.is_none() {
                    first = Some(Instant::now());
                }
                n += 1;
                bytes += b.encoded_len() as u64;
            }
            (n, bytes, first)
        }));
    }
    let (mut n, mut bytes) = (0, 0);
    let mut first_any: Option<Instant> = None;
    for t in tasks {
        let (a, b, f) = t.await.unwrap();
        n += a;
        bytes += b;
        if let Some(f) = f {
            first_any = Some(first_any.map_or(f, |x| x.min(f)));
        }
    }
    let secs = t.elapsed().as_secs_f64();
    println!(
        "{n} blocks, {:.0} MB in {secs:.1} s ({:.0} blocks/s, {:.1} MB/s); first block after {:.2} s",
        bytes as f64 / 1e6,
        n as f64 / secs,
        bytes as f64 / 1e6 / secs,
        first_any.map_or(f64::NAN, |f| (f - t).as_secs_f64())
    );
}

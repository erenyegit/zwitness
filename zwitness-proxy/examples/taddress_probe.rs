//! Compares the transparent-address answers of a running zwitness with the same calls made
//! directly to the upstream lightwalletd: GetTaddressTransactions, GetTaddressTxids and
//! GetAddressUtxos, for the address paid by the first coinbase output of a recent block.
//!
//! Usage: taddress_probe <proxy-url> <upstream-url> [blocks=50]

use std::time::Instant;

use zwitness_proxy::connect_upstream;
use zwitness_proxy::rpc::{
    BlockId, BlockRange, ChainSpec, GetAddressUtxosArg, RawTransaction,
    TransparentAddressBlockFilter,
};

type C = zwitness_proxy::rpc::compact_tx_streamer_client::CompactTxStreamerClient<
    tonic::transport::Channel,
>;

fn base58(b: &[u8]) -> String {
    const A: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut digits: Vec<u8> = Vec::new();
    for &x in b {
        let mut carry = x as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let zeros = b.iter().take_while(|&&x| x == 0).count();
    let mut s: String = std::iter::repeat_n('1', zeros).collect();
    s.extend(digits.iter().rev().map(|&d| A[d as usize] as char));
    s
}

/// Mainnet t-address of a P2PKH or P2SH script.
fn t_address(script: &[u8]) -> Option<String> {
    let (prefix, hash) = match script {
        [0x76, 0xa9, 0x14, h @ .., 0x88, 0xac] if h.len() == 20 => ([0x1c, 0xb8], h),
        [0xa9, 0x14, h @ .., 0x87] if h.len() == 20 => ([0x1c, 0xbd], h),
        _ => return None,
    };
    let mut v = prefix.to_vec();
    v.extend_from_slice(hash);
    let check = zwitness_core::util::sha256d(&v);
    v.extend_from_slice(&check[..4]);
    Some(base58(&v))
}

fn filter(addr: &str, s: u64, e: u64) -> TransparentAddressBlockFilter {
    TransparentAddressBlockFilter {
        address: addr.into(),
        range: Some(BlockRange {
            start: Some(BlockId {
                height: s,
                hash: vec![],
            }),
            end: Some(BlockId {
                height: e,
                hash: vec![],
            }),
            pool_types: vec![],
        }),
    }
}

async fn txs(c: &mut C, f: TransparentAddressBlockFilter, full: bool) -> Vec<(u64, Vec<u8>)> {
    let mut st = if full {
        c.get_taddress_transactions(f).await
    } else {
        #[allow(deprecated)]
        c.get_taddress_txids(f).await
    }
    .expect("taddress call")
    .into_inner();
    let mut out = Vec::new();
    while let Some(RawTransaction { data, height }) = st.message().await.expect("taddress msg") {
        out.push((height, data));
    }
    out.sort();
    out
}

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let n: u64 = a.get(3).map(|x| x.parse().unwrap()).unwrap_or(50);
    let mut p = connect_upstream(&a[1]).await.unwrap();
    let mut u = connect_upstream(&a[2]).await.unwrap();
    let tip = p
        .get_latest_block(ChainSpec {})
        .await
        .unwrap()
        .into_inner()
        .height;
    let (s, e) = (tip - n + 1, tip);
    // the first coinbase output of the newest block in the range that pays a t-address
    let mut addr = None;
    for h in (s..=e).rev() {
        let b = p
            .get_block(BlockId {
                height: h,
                hash: vec![],
            })
            .await
            .unwrap()
            .into_inner();
        if let Some(x) = b
            .vtx
            .first()
            .and_then(|t| t.vout.first())
            .and_then(|o| t_address(&o.script_pub_key))
        {
            addr = Some(x);
            break;
        }
    }
    let addr = addr.expect("no coinbase paying a t-address in the range");
    println!("[addr] {addr} (proxy tip {tip}, range {s}..={e})");

    for full in [true, false] {
        let name = if full { "transactions" } else { "txids" };
        let t0 = Instant::now();
        let pv = txs(&mut p, filter(&addr, s, e), full).await;
        let dt = t0.elapsed();
        let uv = txs(&mut u, filter(&addr, s, e), full).await;
        println!(
            "[{name}] proxy {} in {:.1?}, upstream {}: equal {}",
            pv.len(),
            dt,
            uv.len(),
            pv == uv
        );
    }

    let arg = GetAddressUtxosArg {
        addresses: vec![addr.clone()],
        start_height: s,
        max_entries: 0,
    };
    let key = |x: &zwitness_proxy::rpc::GetAddressUtxosReply| {
        (
            x.height,
            x.txid.clone(),
            x.index,
            x.value_zat,
            x.script.clone(),
        )
    };
    let t0 = Instant::now();
    let pr = p.get_address_utxos(arg.clone()).await;
    let dt = t0.elapsed();
    let ur = u.get_address_utxos(arg).await.unwrap().into_inner();
    match pr {
        Ok(pl) => {
            let mut pv: Vec<_> = pl.into_inner().address_utxos.iter().map(key).collect();
            // the proxy leaves out what is above its verified tip
            let mut uv: Vec<_> = ur
                .address_utxos
                .iter()
                .filter(|x| x.height <= tip)
                .map(key)
                .collect();
            pv.sort();
            uv.sort();
            println!(
                "[utxos] proxy {} in {:.1?}, upstream {} (at or below {tip}): equal {}",
                pv.len(),
                dt,
                uv.len(),
                pv == uv
            );
        }
        Err(e) => println!("[utxos] proxy error after {dt:.1?}: {e}"),
    }
}

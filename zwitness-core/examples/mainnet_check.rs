//! Double check of zwitness-core on real mainnet data (NU8 epoch), with negative controls.
//!
//! Usage: mainnet_check <data-dir>
//! The data dir holds research captures, all from untrusted sources:
//!   headers.txt        "height hash rawhex" per line, P2P headers 3,685,000..
//!   compact_raw.bin    [u32 height][u32 len][CompactBlock bytes], lightwalletd, pools 1..5
//!   treestate.json     lightwalletd TreeState at 3,684,999 (sapling/orchard/ironwood hex)
//!   blocks/<h>.bin     full blocks from P2P getdata (sample heights)
//!   gettx.in/.meta     GetTransaction answers: "height rawhex" / "height txid served_height=.."
use std::collections::BTreeMap;
use std::fs;
use std::time::Instant;

use zwitness_core::chain::HeaderChain;
use zwitness_core::compact::{CompactBlock, verify_compact_block};
use zwitness_core::daa::CONTEXT_LEN;
use zwitness_core::fullblock::{compare_compact, parse_full_block};
use zwitness_core::header::BlockHeader;
use zwitness_core::history::EpochHistory;
use zwitness_core::txcheck::verify_raw_transaction;

fn field(json: &str, key: &str) -> String {
    // tiny extractor for the flat treestate.json written by dump_compact.py
    let k = format!("\"{key}\": \"");
    let i = json.find(&k).expect("key") + k.len();
    json[i..i + json[i..].find('"').unwrap()].to_string()
}

fn load_compact(dir: &str) -> BTreeMap<u32, Vec<u8>> {
    let b = fs::read(format!("{dir}/compact_raw.bin")).unwrap();
    let (mut m, mut i) = (BTreeMap::new(), 0);
    while i < b.len() {
        let h = u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let n = u32::from_le_bytes(b[i + 4..i + 8].try_into().unwrap()) as usize;
        m.insert(h, b[i + 8..i + 8 + n].to_vec());
        i += 8 + n;
    }
    m
}

/// Runs the history check; `tamper` = Some((height, "omit"|"inject")) changes one Ironwood
/// commitment. Returns (checked, ok, first_failure, any_ok_after_tamper).
fn run_history(
    dir: &str,
    chain: &HeaderChain,
    cbs: &BTreeMap<u32, CompactBlock>,
    fulls: &BTreeMap<u32, Vec<u8>>,
    tamper: Option<(u32, &str)>,
) -> (usize, usize, Option<u32>, bool) {
    let ts = fs::read_to_string(format!("{dir}/treestate.json")).unwrap();
    let mut hist = EpochHistory::new_nu8(
        &field(&ts, "sapling"),
        &field(&ts, "orchard"),
        &field(&ts, "ironwood"),
    )
    .unwrap();
    let (mut checked, mut ok, mut first_bad, mut ok_after) = (0, 0, None, false);
    let mut first_iw: Option<Vec<u8>> = None;
    let mut done = false;
    for (&h, cb) in cbs {
        let mut cb = cb.clone();
        if first_iw.is_none() {
            first_iw = cb
                .vtx
                .iter()
                .flat_map(|t| t.ironwood_actions.first())
                .next()
                .map(|a| a.cmx.clone());
        }
        if let Some((th, mode)) = tamper
            && h == th
            && !done
        {
            {
                let tx = cb
                    .vtx
                    .iter_mut()
                    .find(|t| !t.ironwood_actions.is_empty())
                    .expect("ironwood tx at tamper height");
                if mode == "omit" {
                    tx.ironwood_actions.pop();
                } else {
                    let mut a = tx.ironwood_actions[0].clone();
                    a.cmx = first_iw.clone().unwrap();
                    tx.ironwood_actions.push(a);
                }
                done = true;
            }
        }
        if tamper.is_some() {
            // a careful attacker also drops chainMetadata, so only the commitment check can see it
            cb.chain_metadata = None;
        }
        if let Err(e) = hist.append(h, chain.get(h).unwrap(), &cb) {
            println!("[history] append failed at {h}: {e}");
            break;
        }
        if let Some(raw) = fulls.get(&(h + 1)) {
            let next = chain.get(h + 1).unwrap();
            let fb = parse_full_block(raw, h + 1).unwrap();
            fb.verify_against(next).unwrap();
            checked += 1;
            match hist.check_next_header(next, fb.auth_data_root().unwrap()) {
                Ok(()) => {
                    ok += 1;
                    if tamper.is_some_and(|(th, _)| h + 1 > th) {
                        ok_after = true;
                    }
                }
                Err(_) => {
                    if first_bad.is_none() {
                        first_bad = Some(h + 1);
                    }
                }
            }
        }
    }
    (checked, ok, first_bad, ok_after)
}

fn main() {
    let dir = std::env::args().nth(1).expect("data dir");

    // ---- 1. headers ------------------------------------------------------------------------
    let t = Instant::now();
    let mut headers: Vec<(u32, BlockHeader)> = Vec::new();
    for l in fs::read_to_string(format!("{dir}/headers.txt"))
        .unwrap()
        .lines()
    {
        let p: Vec<&str> = l.split(' ').collect();
        headers.push((
            p[0].parse().unwrap(),
            BlockHeader::parse(&hex::decode(p[2]).unwrap()).unwrap(),
        ));
    }
    let (cp_h, cp) = (
        headers[CONTEXT_LEN - 1].0,
        headers[CONTEXT_LEN - 1].1.hash(),
    );
    let context: Vec<BlockHeader> = headers[..CONTEXT_LEN].iter().map(|x| x.1.clone()).collect();
    let mut chain = HeaderChain::from_checkpoint(cp_h, cp, context).unwrap();
    let mut pushed = 0;
    for (h, hd) in &headers[CONTEXT_LEN..] {
        chain
            .push(hd.clone())
            .unwrap_or_else(|e| panic!("header {h}: {e}"));
        pushed += 1;
    }
    println!(
        "[headers] checkpoint {cp_h}; verified {pushed} headers after it (PoW + target + nBits + time + link), tip {} in {:.1?}",
        chain.tip_height(),
        t.elapsed()
    );

    // negative controls on a fresh chain one block before a real header
    {
        let ctx: Vec<BlockHeader> = headers[..CONTEXT_LEN].iter().map(|x| x.1.clone()).collect();
        let next = headers[CONTEXT_LEN].1.raw().to_vec();
        let try_push = |raw: Vec<u8>| -> String {
            let mut c = HeaderChain::from_checkpoint(cp_h, cp, ctx.clone()).unwrap();
            match BlockHeader::parse(&raw) {
                Ok(hd) => match c.push(hd) {
                    Ok(()) => "ACCEPTED".into(),
                    Err(e) => format!("rejected: {e}"),
                },
                Err(e) => format!("rejected: {e}"),
            }
        };
        let mut sol = next.clone();
        sol[1000] ^= 1;
        let mut bits = next.clone();
        bits[104] ^= 1;
        let mut prev = next.clone();
        prev[10] ^= 1;
        let mut time = next.clone();
        time[100..104].copy_from_slice(&(chain.get(cp_h).unwrap().time() - 4000).to_le_bytes());
        println!("[headers] control solution byte flipped: {}", try_push(sol));
        println!("[headers] control nBits changed:        {}", try_push(bits));
        println!("[headers] control prev hash changed:    {}", try_push(prev));
        println!("[headers] control time moved back:      {}", try_push(time));
        println!(
            "[headers] control unchanged header:     {}",
            try_push(next.clone())
        );
        // A changed header also breaks its PoW, so test the difficulty and time rules directly.
        use zwitness_core::daa::{PrevBlock, check_header_rules};
        let prev: Vec<PrevBlock> = ctx
            .iter()
            .map(|h| PrevBlock {
                time: h.time(),
                bits: h.bits(),
            })
            .collect();
        let real = BlockHeader::parse(&next).unwrap();
        let h1 = cp_h + 1;
        let show = |r: zwitness_core::error::Result<()>| match r {
            Ok(()) => "ACCEPTED".to_string(),
            Err(e) => format!("rejected: {e}"),
        };
        println!(
            "[headers] rules real header:            {}",
            show(check_header_rules(h1, real.time(), real.bits(), &prev))
        );
        println!(
            "[headers] rules nBits - 1:              {}",
            show(check_header_rules(h1, real.time(), real.bits() - 1, &prev))
        );
        println!(
            "[headers] rules time = median past:     {}",
            show(check_header_rules(
                h1,
                zwitness_core::daa::median_time_past(&prev),
                real.bits(),
                &prev
            ))
        );
        println!(
            "[headers] rules time = median + 91 min: {}",
            show(check_header_rules(
                h1,
                zwitness_core::daa::median_time_past(&prev) + 91 * 60,
                real.bits(),
                &prev
            ))
        );
    }

    // ---- 2. compact blocks vs headers ------------------------------------------------------
    let t = Instant::now();
    let raw_cbs = load_compact(&dir);
    let mut cbs: BTreeMap<u32, CompactBlock> = BTreeMap::new();
    let mut txid_sets: BTreeMap<u32, Vec<[u8; 32]>> = BTreeMap::new();
    let mut ntx = 0;
    for (&h, raw) in &raw_cbs {
        let cb = CompactBlock::decode_bytes(raw).unwrap();
        let txids = verify_compact_block(&cb, chain.get(h).unwrap(), h)
            .unwrap_or_else(|e| panic!("compact {h}: {e}"));
        ntx += txids.len();
        txid_sets.insert(h, txids);
        cbs.insert(h, cb);
    }
    println!(
        "[compact] {} compact blocks match their verified headers (hash, prevHash, time, txid merkle root), {ntx} txs, in {:.1?}",
        cbs.len(),
        t.elapsed()
    );
    {
        let h = *cbs.iter().find(|(_, c)| c.vtx.len() >= 3).unwrap().0;
        let hd = chain.get(h).unwrap();
        let base = cbs[&h].clone();
        let check = |cb: CompactBlock| match verify_compact_block(&cb, hd, h) {
            Ok(_) => "ACCEPTED".to_string(),
            Err(e) => format!("rejected: {e}"),
        };
        let mut drop = base.clone();
        drop.vtx.pop();
        let mut dup = base.clone();
        let last = dup.vtx.last().unwrap().clone();
        let mut l2 = last.clone();
        l2.index = dup.vtx.len() as u64;
        dup.vtx.push(l2);
        let mut alt = base.clone();
        alt.vtx[1].txid[0] ^= 1;
        let mut hash = base.clone();
        hash.hash[0] ^= 1;
        println!(
            "[compact] control (block {h}) last tx dropped:      {}",
            check(drop)
        );
        println!(
            "[compact] control (block {h}) last tx duplicated:   {}",
            check(dup)
        );
        println!(
            "[compact] control (block {h}) one txid altered:     {}",
            check(alt)
        );
        println!(
            "[compact] control (block {h}) block hash altered:   {}",
            check(hash)
        );
    }

    // ---- 3. note trees + ZIP 221 history tree vs hashBlockCommitments -----------------------
    let mut fulls: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    for e in fs::read_dir(format!("{dir}/blocks")).unwrap() {
        let p = e.unwrap().path();
        fulls.insert(
            p.file_stem().unwrap().to_str().unwrap().parse().unwrap(),
            fs::read(&p).unwrap(),
        );
    }
    let t = Instant::now();
    let (checked, ok, first_bad, _) = run_history(&dir, &chain, &cbs, &fulls, None);
    println!(
        "[history] {} blocks appended; hashBlockCommitments checked at {checked} sampled headers: {ok} match, first failure {:?}, in {:.1?}",
        cbs.len(),
        first_bad,
        t.elapsed()
    );
    {
        let ts = fs::read_to_string(format!("{dir}/treestate.json")).unwrap();
        let mut hist = EpochHistory::new_nu8(
            &field(&ts, "sapling"),
            &field(&ts, "orchard"),
            &field(&ts, "ironwood"),
        )
        .unwrap();
        let mut res = String::new();
        for (&h, cb) in cbs.range(..=3_700_000) {
            let mut cb = cb.clone();
            if h == 3_700_000 {
                cb.vtx
                    .iter_mut()
                    .find(|t| !t.ironwood_actions.is_empty())
                    .unwrap()
                    .ironwood_actions
                    .pop();
            }
            if let Err(e) = hist.append(h, chain.get(h).unwrap(), &cb) {
                res = format!("rejected: {e}");
                break;
            }
        }
        println!(
            "[history] control naive omit (chainMetadata kept): {}",
            if res.is_empty() {
                "ACCEPTED".into()
            } else {
                res
            }
        );
    }
    for mode in ["omit", "inject"] {
        let (checked, ok, first_bad, ok_after) =
            run_history(&dir, &chain, &cbs, &fulls, Some((3_700_000, mode)));
        println!(
            "[history] control {mode} one Ironwood commitment at 3700000: {ok}/{checked} match, first failure {:?}, any match after it: {ok_after}",
            first_bad
        );
    }

    // ---- 4. compact fields vs full blocks (level 2) -----------------------------------------
    let (mut cmp_ok, mut cmp_n) = (0, 0);
    let mut caught = [0usize; 4];
    let mut tries = [0usize; 4];
    for (&h, raw) in &fulls {
        let fb = parse_full_block(raw, h).unwrap();
        fb.verify_against(chain.get(h).unwrap()).unwrap();
        let cb = &cbs[&h];
        cmp_n += 1;
        match compare_compact(cb, &fb) {
            Ok(()) => cmp_ok += 1,
            Err(e) => println!("[full] {h}: {e}"),
        }
        // tampering that the history tree cannot see: epk, ciphertext, nullifier, moved nullifier
        if let Some(i) = cb.vtx.iter().position(|t| !t.ironwood_actions.is_empty()) {
            for k in 0..4 {
                let mut t = cb.clone();
                let a = &mut t.vtx[i].ironwood_actions[0];
                match k {
                    0 => a.ephemeral_key[0] ^= 1,
                    1 => a.ciphertext[0] ^= 1,
                    2 => a.nullifier[0] ^= 1,
                    _ => {
                        // move this nullifier into another tx (a fake "mined" signal)
                        let nf = a.nullifier.clone();
                        let j = (i + 1) % t.vtx.len();
                        if j == i || t.vtx[j].ironwood_actions.is_empty() {
                            continue;
                        }
                        t.vtx[j].ironwood_actions[0].nullifier = nf;
                    }
                }
                tries[k] += 1;
                if compare_compact(&t, &fb).is_err() {
                    caught[k] += 1;
                }
            }
        }
    }
    println!("[full] compact blocks equal to verified full blocks: {cmp_ok}/{cmp_n}");
    println!(
        "[full] controls caught: epk {}/{}, ciphertext {}/{}, nullifier {}/{}, moved nullifier {}/{}",
        caught[0], tries[0], caught[1], tries[1], caught[2], tries[2], caught[3], tries[3]
    );

    // ---- 5. GetTransaction answers ---------------------------------------------------------
    let meta = fs::read_to_string(format!("{dir}/gettx.meta")).unwrap();
    let ins = fs::read_to_string(format!("{dir}/gettx.in")).unwrap();
    let (mut ok, mut n, mut neg_wrong_id, mut neg_wrong_h) = (0, 0, 0, 0);
    for (m, i) in meta.lines().zip(ins.lines()) {
        let mp: Vec<&str> = m.split(' ').collect();
        let ip: Vec<&str> = i.split(' ').collect();
        let h: u32 = mp[0].parse().unwrap();
        assert_eq!(mp[0], ip[0]);
        let served: u32 = mp[2].trim_start_matches("served_height=").parse().unwrap();
        let txid: [u8; 32] = hex::decode(mp[1]).unwrap().try_into().unwrap();
        let raw = hex::decode(ip[1]).unwrap();
        n += 1;
        if let Some(ids) = txid_sets.get(&served)
            && verify_raw_transaction(&raw, &txid, served, ids).is_ok()
        {
            ok += 1;
        }
        let mut other = txid;
        other[0] ^= 1;
        if verify_raw_transaction(&raw, &other, h, &txid_sets[&h]).is_err() {
            neg_wrong_id += 1;
        }
        let wrong_h = h + 1;
        if let Some(ids) = txid_sets.get(&wrong_h) {
            if verify_raw_transaction(&raw, &txid, wrong_h, ids).is_err() {
                neg_wrong_h += 1;
            }
        } else {
            neg_wrong_h += 1;
        }
    }
    println!(
        "[gettx] {ok}/{n} answers accepted (txid as requested, in verified block at served height)"
    );
    println!(
        "[gettx] controls rejected: other txid requested {neg_wrong_id}/{n}, height moved by one {neg_wrong_h}/{n}"
    );
}

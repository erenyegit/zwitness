//! Transaction digest witnesses on real mainnet blocks: every txid comes out of the compact
//! fields and the witness, and changing any field that `compare_compact` checks makes the
//! witness check fail.
//!
//! Fixtures: the NU8 blocks of `mainnet_fixtures.rs`, and in `fixtures/witness/` four blocks
//! with other transaction shapes, two from the NU7 epoch and two from NU8 (`<h>.block` raw full
//! block from P2P, checked against the verified header chain when captured by the
//! `witness_check` example on 2026-12-26; `<h>.compact` the zec.rocks compact block): 3,601,082
//! (v5 Sapling spends and outputs), 3,601,205 (v6 Sapling), 3,700,459 (v7 Orchard), 3,701,261
//! (v6 Orchard and Ironwood).

use std::collections::BTreeMap;

use zwitness_core::compact::{
    CompactBlock, CompactOrchardAction, CompactSaplingOutput, CompactSaplingSpend, CompactTx,
    CompactTxIn, TxOut,
};
use zwitness_core::fullblock::{FullBlock, compare_compact, parse_full_block};
use zwitness_core::txwitness::{
    TxWitness, block_witness, check_block_witness, decode_block, encode_block, txid_of, witness_tx,
};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
const H0: u32 = 3_685_000;
const NU7_ERA: [u32; 4] = [3_601_082, 3_601_205, 3_700_459, 3_701_261];

fn nu8_compact() -> BTreeMap<u32, CompactBlock> {
    let b = std::fs::read(format!("{DIR}/compact.bin")).unwrap();
    let (mut m, mut i) = (BTreeMap::new(), 0);
    while i < b.len() {
        let h = u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let n = u32::from_le_bytes(b[i + 4..i + 8].try_into().unwrap()) as usize;
        m.insert(h, CompactBlock::decode_bytes(&b[i + 8..i + 8 + n]).unwrap());
        i += 8 + n;
    }
    m
}

/// Every fixture block with its full block: (height, compact, full).
fn blocks() -> Vec<(u32, CompactBlock, FullBlock)> {
    let mut out = Vec::new();
    let cbs = nu8_compact();
    for h in H0..=H0 + 119 {
        if let Ok(raw) = std::fs::read(format!("{DIR}/full_{h}.bin")) {
            out.push((h, cbs[&h].clone(), parse_full_block(&raw, h).unwrap()));
        }
    }
    for h in NU7_ERA {
        let raw = std::fs::read(format!("{DIR}/witness/{h}.block")).unwrap();
        let cb = std::fs::read(format!("{DIR}/witness/{h}.compact")).unwrap();
        out.push((
            h,
            CompactBlock::decode_bytes(&cb).unwrap(),
            parse_full_block(&raw, h).unwrap(),
        ));
    }
    out
}

fn shape(w: &TxWitness) -> String {
    let t = w.transparent.as_ref();
    format!(
        "v{} t{}{}{} s{}{} o{} i{} cb{}",
        w.version,
        t.is_some() as u8,
        if t.is_some_and(|t| t.null_input) {
            "n"
        } else {
            ""
        },
        if t.is_some_and(|t| t.lock_time.is_some()) {
            "l"
        } else {
            ""
        },
        w.sapling_spends.is_some() as u8,
        w.sapling_outputs.is_some() as u8,
        w.orchard.is_some() as u8,
        w.ironwood.is_some() as u8,
        w.coinbase.is_some() as u8,
    )
}

#[test]
fn every_txid_comes_out_of_compact_fields_and_witness() {
    let mut shapes = BTreeMap::new();
    let mut n = 0;
    for (h, cb, fb) in blocks() {
        compare_compact(&cb, &fb).unwrap_or_else(|e| panic!("{h}: {e}"));
        let w = block_witness(&cb, &fb).unwrap_or_else(|| panic!("no witness for {h}"));
        check_block_witness(&cb, h, &w).unwrap_or_else(|e| panic!("{h}: {e}"));
        let ws = decode_block(&w).unwrap();
        assert_eq!(encode_block(&ws), w, "{h}: encoding round trip");
        for (tx, tw) in fb.txs.iter().zip(&ws) {
            // the header digest equals the library's own
            assert_eq!(
                tx.txid_digests(&()).unwrap().header_digest().as_bytes(),
                tw.header,
                "{h}"
            );
            *shapes.entry(shape(tw)).or_insert(0) += 1;
            n += 1;
        }
    }
    let have: Vec<&str> = shapes.keys().map(String::as_str).collect();
    for want in [
        "v5 t1 s11 o0 i0 cb0",  // Sapling spends and outputs
        "v5 t1n s00 o0 i0 cb0", // coinbase input left out by lightwalletd
        "v6 t0 s11 o0 i0 cb0",
        "v6 t0 s00 o1 i1 cb0",  // Orchard and Ironwood (v6)
        "v7 t1 s00 o1 i0 cb0",  // Orchard (v7)
        "v7 t1 s00 o0 i0 cb1",  // coinbase bundle
        "v7 t1l s00 o0 i0 cb0", // transparent inputs: lock time in the digest
        "v7 t1 s00 o0 i1 cb0",  // Ironwood (v7)
    ] {
        assert!(have.contains(&want), "no {want} in {have:?}");
    }
    assert!(n > 100, "{n} transactions");
}

fn fake_action() -> CompactOrchardAction {
    CompactOrchardAction {
        nullifier: vec![1; 32],
        cmx: vec![2; 32],
        ephemeral_key: vec![3; 32],
        ciphertext: vec![4; 52],
    }
}

/// Every single change of a compact field that `compare_compact` compares, applied to the
/// first transaction that has the field.
fn mutations(cb: &CompactBlock) -> Vec<(&'static str, CompactBlock)> {
    type Edit = fn(&mut CompactTx) -> bool;
    let edits: [(&str, Edit); 35] = [
        ("txid", |t| {
            t.txid[0] ^= 1;
            true
        }),
        ("sapling nf", |t| {
            t.spends.first_mut().map(|s| s.nf[31] ^= 1).is_some()
        }),
        ("sapling cmu", |t| {
            t.outputs.first_mut().map(|o| o.cmu[5] ^= 1).is_some()
        }),
        ("sapling epk", |t| {
            t.outputs
                .first_mut()
                .map(|o| o.ephemeral_key[0] ^= 1)
                .is_some()
        }),
        ("sapling ct", |t| {
            t.outputs
                .first_mut()
                .map(|o| o.ciphertext[51] ^= 1)
                .is_some()
        }),
        ("sapling spend dropped", |t| t.spends.pop().is_some()),
        ("sapling output dropped", |t| t.outputs.pop().is_some()),
        ("orchard nf", |t| {
            t.actions.first_mut().map(|a| a.nullifier[1] ^= 1).is_some()
        }),
        ("orchard cmx", |t| {
            t.actions.first_mut().map(|a| a.cmx[2] ^= 1).is_some()
        }),
        ("orchard epk", |t| {
            t.actions
                .first_mut()
                .map(|a| a.ephemeral_key[3] ^= 1)
                .is_some()
        }),
        ("orchard ct", |t| {
            t.actions
                .first_mut()
                .map(|a| a.ciphertext[0] ^= 1)
                .is_some()
        }),
        ("orchard action dropped", |t| t.actions.pop().is_some()),
        ("ironwood nf", |t| {
            t.ironwood_actions
                .first_mut()
                .map(|a| a.nullifier[1] ^= 1)
                .is_some()
        }),
        ("ironwood cmx", |t| {
            t.ironwood_actions
                .first_mut()
                .map(|a| a.cmx[2] ^= 1)
                .is_some()
        }),
        ("ironwood epk", |t| {
            t.ironwood_actions
                .first_mut()
                .map(|a| a.ephemeral_key[3] ^= 1)
                .is_some()
        }),
        ("ironwood ct", |t| {
            t.ironwood_actions
                .first_mut()
                .map(|a| a.ciphertext[0] ^= 1)
                .is_some()
        }),
        ("ironwood action dropped", |t| {
            t.ironwood_actions.pop().is_some()
        }),
        ("vin txid", |t| {
            t.vin.first_mut().map(|i| i.prevout_txid[9] ^= 1).is_some()
        }),
        ("vin index", |t| {
            t.vin.first_mut().map(|i| i.prevout_index ^= 1).is_some()
        }),
        ("vin dropped", |t| t.vin.pop().is_some()),
        ("vin added", |t| {
            t.vin.push(CompactTxIn {
                prevout_txid: vec![7; 32],
                prevout_index: 1,
            });
            true
        }),
        ("vout value", |t| {
            t.vout.first_mut().map(|o| o.value ^= 1).is_some()
        }),
        ("vout script", |t| {
            t.vout
                .iter_mut()
                .find(|o| !o.script_pub_key.is_empty())
                .map(|o| o.script_pub_key[0] ^= 1)
                .is_some()
        }),
        ("vout script longer", |t| {
            t.vout
                .first_mut()
                .map(|o| o.script_pub_key.push(0))
                .is_some()
        }),
        ("vout dropped", |t| t.vout.pop().is_some()),
        // a field moved from one transaction's list to its neighbour's
        ("sapling nf shorter", |t| {
            t.spends.first_mut().map(|s| s.nf.truncate(31)).is_some()
        }),
        ("action ct longer", |t| {
            t.actions
                .iter_mut()
                .chain(t.ironwood_actions.iter_mut())
                .next()
                .map(|a| a.ciphertext.push(0))
                .is_some()
        }),
        // a byte moved from one field to the next: the bytes hashed back to back stay the same
        ("cmu byte moved into epk", |t| {
            t.outputs
                .first_mut()
                .map(|o| {
                    let b = o.cmu.pop().unwrap();
                    o.ephemeral_key.insert(0, b);
                })
                .is_some()
        }),
        ("action nf byte moved into cmx", |t| {
            t.actions
                .iter_mut()
                .chain(t.ironwood_actions.iter_mut())
                .next()
                .map(|a| {
                    let b = a.nullifier.pop().unwrap();
                    a.cmx.insert(0, b);
                })
                .is_some()
        }),
        ("action epk byte moved into ct", |t| {
            t.actions
                .iter_mut()
                .chain(t.ironwood_actions.iter_mut())
                .next()
                .map(|a| {
                    let b = a.ephemeral_key.pop().unwrap();
                    a.ciphertext.insert(0, b);
                })
                .is_some()
        }),
        // an entry added to a transaction that has none of that kind
        ("sapling spend added", |t| {
            t.spends.is_empty() && {
                t.spends.push(CompactSaplingSpend { nf: vec![5; 32] });
                true
            }
        }),
        ("sapling output added", |t| {
            t.outputs.is_empty() && {
                t.outputs.push(CompactSaplingOutput {
                    cmu: vec![5; 32],
                    ephemeral_key: vec![6; 32],
                    ciphertext: vec![7; 52],
                });
                true
            }
        }),
        ("orchard action added", |t| {
            t.actions.is_empty() && {
                t.actions.push(fake_action());
                true
            }
        }),
        ("ironwood action added", |t| {
            t.ironwood_actions.is_empty() && {
                t.ironwood_actions.push(fake_action());
                true
            }
        }),
        ("vout added", |t| {
            t.vout.is_empty() && {
                t.vout.push(TxOut {
                    value: 1,
                    script_pub_key: vec![0x51],
                });
                true
            }
        }),
    ];
    let mut out = Vec::new();
    for (what, edit) in edits {
        let mut c = cb.clone();
        if c.vtx.iter_mut().any(edit) {
            out.push((what, c));
        }
    }
    if cb.vtx.len() >= 2 {
        let mut c = cb.clone();
        c.vtx.swap(0, 1);
        out.push(("transactions swapped", c));
        let mut c = cb.clone();
        c.vtx.pop();
        out.push(("transaction dropped", c));
    }
    out
}

#[test]
fn every_change_to_a_checked_compact_field_is_caught() {
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for (h, cb, fb) in blocks() {
        let w = block_witness(&cb, &fb).unwrap();
        for (what, bad) in mutations(&cb) {
            // only changes the full-block comparison notices are expected to be caught
            if compare_compact(&bad, &fb).is_ok() {
                continue;
            }
            assert!(
                check_block_witness(&bad, h, &w).is_err(),
                "{h}: {what} not caught"
            );
            *seen.entry(what).or_insert(0) += 1;
        }
    }
    // every kind of change was tried somewhere
    assert_eq!(seen.len(), 37, "{seen:?}");
}

#[test]
fn witness_of_another_block_or_height_does_not_fit() {
    let bs = blocks();
    let (h1, cb1, fb1) = &bs[0];
    let (h2, cb2, fb2) = &bs[1];
    let w1 = block_witness(cb1, fb1).unwrap();
    let w2 = block_witness(cb2, fb2).unwrap();
    assert!(check_block_witness(cb1, *h1, &w2).is_err());
    assert!(check_block_witness(cb2, *h2, &w1).is_err());
    // another consensus branch (an NU7-era height): every txid personalization differs
    let (h7, cb7, fb7) = bs.iter().find(|(h, _, _)| *h < H0).unwrap();
    let w7 = block_witness(cb7, fb7).unwrap();
    check_block_witness(cb7, *h7, &w7).unwrap();
    assert!(check_block_witness(cb7, H0, &w7).is_err());
}

#[test]
fn damaged_witness_bytes_are_rejected() {
    let (h, cb, fb) = blocks()
        .into_iter()
        .find(|(_, cb, _)| cb.vtx.len() >= 3)
        .unwrap();
    let w = block_witness(&cb, &fb).unwrap();
    // any single changed byte: wrong txid, wrong shape, or a malformed encoding
    for i in 0..w.len() {
        for bit in [0x01u8, 0x80] {
            let mut bad = w.clone();
            bad[i] ^= bit;
            assert!(
                check_block_witness(&cb, h, &bad).is_err(),
                "byte {i} bit {bit}"
            );
        }
    }
    // truncated anywhere, or with trailing bytes
    for n in 0..w.len() {
        assert!(check_block_witness(&cb, h, &w[..n]).is_err(), "cut at {n}");
    }
    let mut long = w.clone();
    long.push(0);
    assert!(check_block_witness(&cb, h, &long).is_err());
    // a count far beyond the data
    let mut big = w.clone();
    big[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(decode_block(&big).is_err());
}

#[test]
fn witness_built_in_memory_must_fit_its_version() {
    let (h, cb, fb) = blocks()
        .into_iter()
        .find(|(_, cb, fb)| {
            fb.txs.iter().any(|t| t.ironwood_bundle().is_some()) && cb.vtx.len() > 1
        })
        .unwrap();
    let branch = u32::from(zwitness_core::params::branch_id_at(h));
    let (i, tx) = fb
        .txs
        .iter()
        .enumerate()
        .find(|(_, t)| t.ironwood_bundle().is_some())
        .unwrap();
    let ctx = &cb.vtx[i];
    let w = witness_tx(ctx, tx).unwrap();
    assert_eq!(txid_of(ctx, &w, branch).unwrap(), fb.txids[i]);
    // v5 has no Ironwood bundle
    let mut v5 = w.clone();
    v5.version = 5;
    assert!(txid_of(ctx, &v5, branch).is_err());
    // the value balance belongs to v5/v6 actions only
    let mut vb = w.clone();
    let iw = vb.ironwood.as_mut().unwrap();
    iw.value_balance = if iw.value_balance.is_some() {
        None
    } else {
        Some(0)
    };
    assert!(txid_of(ctx, &vb, branch).is_err());
    // the witness says there are no Ironwood actions, the compact transaction has some
    let mut none = w.clone();
    none.ironwood = None;
    assert!(txid_of(ctx, &none, branch).is_err());
}

//! Transaction digest witnesses: the parts of a transaction's txid digest tree that a compact
//! block does not carry, so that the compact fields can be checked against the txid without the
//! full block.
//!
//! The txid of a v5 or later transaction is a tree of BLAKE2b digests (ZIP 244 for v5, ZIP 229
//! for v6, ZIP 248 for v7). Each shielded bundle splits its data into a *compact* digest (exactly
//! the fields a compact block carries: Sapling nullifiers, Sapling `cmu`/`epk`/first 52 ciphertext
//! bytes, Orchard and Ironwood action nullifier/`cmx`/`epk`/first 52 ciphertext bytes) and digests
//! of the rest (memos, non-compact fields). Transparent prevouts and outputs have digests of their
//! own. A [`TxWitness`] keeps the digests of the rest; [`txid_of`] hashes the compact fields
//! together with them, exactly as the txid is built, and the result must equal the txid.
//!
//! When the txid list of a compact block matches the verified header's merkle root and
//! [`check_block_witness`] passes, every field that [`crate::fullblock::compare_compact`] compares
//! is bound by the txid: changing any of them changes the recomputed txid (unless BLAKE2b-256 has
//! a second preimage). So a witness that was taken from a checked full block can stand in for
//! fetching that full block again. The witness itself is not trusted: a wrong one only fails the
//! check.
//!
//! Not covered, as in `compare_compact`: `fee`, `pqVin`, `pqVout` (the proxy does not serve
//! them). Transactions before v5 have a SHA-256d txid over the whole encoding and get no witness,
//! nor do transactions with bundles this library does not interpret.

use blake2b_simd::{Params, State};
use zcash_primitives::transaction::bytes::{CoinbaseBundleBytes, PqOutputBytes};
use zcash_primitives::transaction::components::transparent::write_outpoint;
use zcash_primitives::transaction::{Transaction, TxVersion};

use crate::compact::{CompactBlock, CompactOrchardAction, CompactTx};
use crate::error::{Error, Result};
use crate::fullblock::FullBlock;
use crate::params::branch_id_at;

/// Orchard-shaped action digests of one transaction (Orchard or Ironwood pool).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionsWitness {
    /// Digest of `enc_ciphertext[52..564]` of every action.
    pub memos: [u8; 32],
    /// Digest of `cv`, `rk`, `enc_ciphertext[564..]`, `out_ciphertext` of every action.
    pub noncompact: [u8; 32],
    pub flags: u8,
    /// Value balance (v5 and v6; v7 commits it in the value pool deltas).
    pub value_balance: Option<i64>,
    /// Anchor (v5 Orchard only; later versions commit it with the authorizing data).
    pub anchor: Option<[u8; 32]>,
}

/// Transparent bundle digests that compact `vin`/`vout` do not give.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransparentWitness {
    /// The bundle's one input is a coinbase null prevout that the compact block leaves out
    /// (lightwalletd does; see `compare_compact`).
    pub null_input: bool,
    /// Digest of the inputs' sequence numbers.
    pub sequence: [u8; 32],
    /// v7: digest of the count-prefixed PQ input and output lists.
    pub pq_effects: Option<[u8; 32]>,
    /// v7: lock time, present exactly when the bundle has inputs.
    pub lock_time: Option<u32>,
}

/// The digests of one transaction that its compact form does not determine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxWitness {
    /// Transaction version: 5, 6 or 7.
    pub version: u8,
    /// Header digest (version, version group, branch, lock time (not v7), expiry).
    pub header: [u8; 32],
    /// Present exactly when the transaction has a transparent bundle.
    pub transparent: Option<TransparentWitness>,
    /// Non-compact Sapling spends digest; present exactly when there are Sapling spends.
    pub sapling_spends: Option<[u8; 32]>,
    /// Sapling outputs memos and non-compact digests; present exactly when there are outputs.
    pub sapling_outputs: Option<([u8; 32], [u8; 32])>,
    /// Sapling value balance (v5 and v6, when there are spends or outputs).
    pub sapling_value_balance: Option<i64>,
    /// Present exactly when there are Orchard actions.
    pub orchard: Option<ActionsWitness>,
    /// Present exactly when there are Ironwood actions (v6 and v7).
    pub ironwood: Option<ActionsWitness>,
    /// v7: value pool deltas digest.
    pub vp_deltas: Option<[u8; 32]>,
    /// v7: coinbase bundle digest, when the transaction has one.
    pub coinbase: Option<[u8; 32]>,
}

/// BLAKE2b personalizations of one Orchard-shaped bundle digest.
struct Pool {
    bundle: &'static [u8; 16],
    compact: &'static [u8; 16],
    memos: &'static [u8; 16],
    noncompact: &'static [u8; 16],
}

const ORCHARD_V5: Pool = Pool {
    bundle: b"ZTxIdOrchardHash",
    compact: b"ZTxIdOrcActCHash",
    memos: b"ZTxIdOrcActMHash",
    noncompact: b"ZTxIdOrcActNHash",
};
const ORCHARD_V6: Pool = Pool {
    bundle: b"ZTxIdOrchardH_v6",
    ..ORCHARD_V5
};
const ORCHARD_V7: Pool = Pool {
    bundle: b"ZTxIdOrchardH_v7",
    ..ORCHARD_V5
};
const IRONWOOD_V6: Pool = Pool {
    bundle: b"ZTxIdIronwd_H_v6",
    compact: b"ZTxIdIrnActCH_v6",
    memos: b"ZTxIdIrnActMH_v6",
    noncompact: b"ZTxIdIrnActNH_v6",
};
const IRONWOOD_V7: Pool = Pool {
    bundle: b"ZTxIdIronwd_Hash",
    ..IRONWOOD_V6
};

fn hasher(personal: &[u8; 16]) -> State {
    Params::new().hash_length(32).personal(personal).to_state()
}

fn fin(h: State) -> [u8; 32] {
    h.finalize().as_bytes().try_into().unwrap()
}

fn empty(personal: &[u8; 16]) -> [u8; 32] {
    fin(hasher(personal))
}

fn compact_size(h: &mut State, n: u64) {
    if n < 0xfd {
        h.update(&[n as u8]);
    } else if n <= 0xffff {
        h.update(&[0xfd]);
        h.update(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        h.update(&[0xfe]);
        h.update(&(n as u32).to_le_bytes());
    } else {
        h.update(&[0xff]);
        h.update(&n.to_le_bytes());
    }
}

fn pools(version: u8) -> (&'static Pool, &'static Pool) {
    match version {
        5 => (&ORCHARD_V5, &IRONWOOD_V6),
        6 => (&ORCHARD_V6, &IRONWOOD_V6),
        _ => (&ORCHARD_V7, &IRONWOOD_V7),
    }
}

fn actions_witness<A: orchard::bundle::Authorization>(
    b: &orchard::Bundle<A, zcash_protocol::value::ZatBalance>,
    pool: &Pool,
    version: u8,
    with_anchor: bool,
) -> Option<ActionsWitness> {
    let mut m = hasher(pool.memos);
    let mut n = hasher(pool.noncompact);
    for a in b.actions().iter() {
        let en = a.encrypted_note();
        m.update(&en.enc_ciphertext.0[52..564]);
        n.update(&a.cv_net().to_bytes());
        n.update(&<[u8; 32]>::from(a.rk()));
        n.update(&en.enc_ciphertext.0[564..]);
        n.update(&en.out_ciphertext);
    }
    let anchor = if with_anchor {
        let a: Option<orchard::Anchor> = (*b.anchor()).into();
        Some(a?.to_bytes())
    } else {
        None
    };
    Some(ActionsWitness {
        memos: fin(m),
        noncompact: fin(n),
        flags: b.flag_byte(),
        value_balance: (version != 7).then(|| i64::from(*b.value_balance())),
        anchor,
    })
}

/// Takes the witness of `tx` whose compact form is `ctx`. `None` for transactions before v5,
/// with uninterpreted bundles, or of a shape this module does not handle. The caller must still
/// check the result with [`txid_of`] (see [`block_witness`]).
pub fn witness_tx(ctx: &CompactTx, tx: &Transaction) -> Option<TxWitness> {
    let version: u8 = match tx.version() {
        TxVersion::V5 => 5,
        TxVersion::V6 => 6,
        TxVersion::V7 => 7,
        _ => return None,
    };
    if !tx.uninterpreted_bundles().is_empty() {
        return None;
    }
    let tv = tx.version();
    let branch = u32::from(tx.consensus_branch_id());
    let header = {
        let mut h = hasher(if version == 7 {
            b"ZTxIdHeadersH_v7"
        } else {
            b"ZTxIdHeadersHash"
        });
        h.update(&tv.header().to_le_bytes());
        h.update(&tv.version_group_id().to_le_bytes());
        h.update(&branch.to_le_bytes());
        if version != 7 {
            h.update(&tx.lock_time().to_le_bytes());
        }
        h.update(&u32::from(tx.expiry_height()).to_le_bytes());
        fin(h)
    };

    let transparent = tx.transparent_bundle().map(|b| {
        let vin = b.vin();
        let null_input = ctx.vin.is_empty()
            && vin.len() == 1
            && *vin[0].prevout().hash() == [0u8; 32]
            && vin[0].prevout().n() == u32::MAX;
        let mut s = hasher(b"ZTxIdSequencHash");
        for i in vin {
            s.update(&i.sequence().to_le_bytes());
        }
        let (pq_effects, lock_time) = if version == 7 {
            let mut pq = hasher(b"ZTxIdPqTrnspHash");
            compact_size(&mut pq, b.pq_inputs().len() as u64);
            for i in b.pq_inputs() {
                write_outpoint(&mut pq, i.prevout()).unwrap();
                pq.update(&i.sequence().to_le_bytes());
            }
            compact_size(&mut pq, b.pq_outputs().len() as u64);
            for o in b.pq_outputs() {
                PqOutputBytes::from(o).write(&mut pq).unwrap();
            }
            (Some(fin(pq)), b.has_inputs().then(|| tx.lock_time()))
        } else {
            (None, None)
        };
        TransparentWitness {
            null_input,
            sequence: fin(s),
            pq_effects,
            lock_time,
        }
    });

    let (mut sapling_spends, mut sapling_outputs, mut sapling_value_balance) = (None, None, None);
    if let Some(b) = tx.sapling_bundle() {
        let spends = b.shielded_spends();
        let outputs = b.shielded_outputs();
        if !spends.is_empty() {
            let mut n = hasher(if version == 5 {
                b"ZTxIdSSpendNHash"
            } else {
                b"ZTxIdSSpendNH_v6"
            });
            for s in spends {
                n.update(&s.cv().to_bytes());
                if version == 5 {
                    n.update(&s.anchor().to_bytes());
                }
                n.update(&<[u8; 32]>::from(*s.rk()));
            }
            sapling_spends = Some(fin(n));
        }
        if !outputs.is_empty() {
            let mut m = hasher(b"ZTxIdSOutM__Hash");
            let mut n = hasher(b"ZTxIdSOutN__Hash");
            for o in outputs {
                m.update(&o.enc_ciphertext()[52..564]);
                n.update(&o.cv().to_bytes());
                n.update(&o.enc_ciphertext()[564..]);
                n.update(o.out_ciphertext());
            }
            sapling_outputs = Some((fin(m), fin(n)));
        }
        if version != 7 && !(spends.is_empty() && outputs.is_empty()) {
            sapling_value_balance = Some(i64::from(*b.value_balance()));
        }
    }

    let (opool, ipool) = pools(version);
    let orchard = match tx.orchard_bundle() {
        Some(b) => Some(actions_witness(b, opool, version, version == 5)?),
        None => None,
    };
    let ironwood = match tx.ironwood_bundle() {
        Some(_) if version == 5 => return None,
        Some(b) => Some(actions_witness(b, ipool, version, false)?),
        None => None,
    };

    let (vp_deltas, coinbase) = if version == 7 {
        let mut h = hasher(b"ZTxIdVPDeltaHash");
        for e in tx.value_pool_deltas().to_wire_entries() {
            e.write(&mut h).unwrap();
        }
        let cb = tx.coinbase_bundle().map(|c| {
            let mut h = hasher(b"ZTxIdCoinbasHash");
            CoinbaseBundleBytes::from(c).write(&mut h).unwrap();
            fin(h)
        });
        (Some(fin(h)), cb)
    } else {
        if tx.coinbase_bundle().is_some() {
            return None;
        }
        (None, None)
    };

    Some(TxWitness {
        version,
        header,
        transparent,
        sapling_spends,
        sapling_outputs,
        sapling_value_balance,
        orchard,
        ironwood,
        vp_deltas,
        coinbase,
    })
}

fn len_is(v: &[u8], n: usize, what: &'static str) -> std::result::Result<(), &'static str> {
    if v.len() == n { Ok(()) } else { Err(what) }
}

fn actions_digest(acts: &[CompactOrchardAction], w: &ActionsWitness, pool: &Pool) -> [u8; 32] {
    let mut c = hasher(pool.compact);
    for a in acts {
        c.update(&a.nullifier);
        c.update(&a.cmx);
        c.update(&a.ephemeral_key);
        c.update(&a.ciphertext);
    }
    let mut h = hasher(pool.bundle);
    h.update(fin(c).as_slice());
    h.update(&w.memos);
    h.update(&w.noncompact);
    h.update(&[w.flags]);
    if let Some(v) = w.value_balance {
        h.update(&v.to_le_bytes());
    }
    if let Some(a) = w.anchor {
        h.update(&a);
    }
    fin(h)
}

/// Fields that must be present exactly for some versions (see [`TxWitness`]); `decode` enforces
/// this for data read back, and [`txid_of`] checks it again for witnesses built in memory.
fn shape_ok(w: &TxWitness) -> bool {
    let v = w.version;
    let actions_ok = |a: &Option<ActionsWitness>, anchor: bool| {
        a.as_ref().is_none_or(|a| {
            a.value_balance.is_some() == (v != 7) && a.anchor.is_some() == (anchor && v == 5)
        })
    };
    let sapling_any = w.sapling_spends.is_some() || w.sapling_outputs.is_some();
    matches!(v, 5..=7)
        && w.transparent
            .as_ref()
            .is_none_or(|t| t.pq_effects.is_some() == (v == 7) && (v == 7 || t.lock_time.is_none()))
        && w.sapling_value_balance.is_some() == (sapling_any && v != 7)
        && actions_ok(&w.orchard, true)
        && actions_ok(&w.ironwood, false)
        && !(v == 5 && w.ironwood.is_some())
        && w.vp_deltas.is_some() == (v == 7)
        && (v == 7 || w.coinbase.is_none())
}

/// Recomputes the txid of the transaction whose compact form is `ctx` from its compact fields
/// and witness `w`, under consensus branch `branch`. Errors name a compact field that does not
/// fit the witness (wrong length, or present where the witness has no such bundle).
pub fn txid_of(
    ctx: &CompactTx,
    w: &TxWitness,
    branch: u32,
) -> std::result::Result<[u8; 32], &'static str> {
    if !shape_ok(w) {
        return Err("witness fields do not fit its version");
    }
    // The compact parts are hashed back to back, so each must have its fixed size.
    for s in &ctx.spends {
        len_is(&s.nf, 32, "sapling nullifier length")?;
    }
    for o in &ctx.outputs {
        len_is(&o.cmu, 32, "sapling cmu length")?;
        len_is(&o.ephemeral_key, 32, "sapling epk length")?;
        len_is(&o.ciphertext, 52, "sapling ciphertext length")?;
    }
    for a in ctx.actions.iter().chain(&ctx.ironwood_actions) {
        len_is(&a.nullifier, 32, "action nullifier length")?;
        len_is(&a.cmx, 32, "action cmx length")?;
        len_is(&a.ephemeral_key, 32, "action epk length")?;
        len_is(&a.ciphertext, 52, "action ciphertext length")?;
    }
    for i in &ctx.vin {
        len_is(&i.prevout_txid, 32, "transparent prevout txid length")?;
    }
    if w.sapling_spends.is_some() == ctx.spends.is_empty() {
        return Err("sapling spends");
    }
    if w.sapling_outputs.is_some() == ctx.outputs.is_empty() {
        return Err("sapling outputs");
    }
    if w.orchard.is_some() == ctx.actions.is_empty() {
        return Err("orchard actions");
    }
    if w.ironwood.is_some() == ctx.ironwood_actions.is_empty() {
        return Err("ironwood actions");
    }

    // transparent: prevouts, sequences, outputs
    let t_parts = match &w.transparent {
        None => {
            if !ctx.vin.is_empty() || !ctx.vout.is_empty() {
                return Err("transparent inputs or outputs without a transparent bundle");
            }
            None
        }
        Some(t) => {
            let mut p = hasher(b"ZTxIdPrevoutHash");
            if t.null_input {
                if !ctx.vin.is_empty() {
                    return Err("transparent inputs next to a left-out coinbase input");
                }
                p.update(&[0u8; 32]);
                p.update(&u32::MAX.to_le_bytes());
            }
            for i in &ctx.vin {
                p.update(&i.prevout_txid);
                p.update(&i.prevout_index.to_le_bytes());
            }
            let mut o = hasher(b"ZTxIdOutputsHash");
            for out in &ctx.vout {
                o.update(&out.value.to_le_bytes());
                compact_size(&mut o, out.script_pub_key.len() as u64);
                o.update(&out.script_pub_key);
            }
            Some((fin(p), t, fin(o)))
        }
    };

    // Sapling spends and outputs digests (shared by every version)
    let sapling_parts = (w.sapling_spends.is_some() || w.sapling_outputs.is_some()).then(|| {
        let mut sp = hasher(b"ZTxIdSSpendsHash");
        if let Some(nc) = &w.sapling_spends {
            let mut c = hasher(b"ZTxIdSSpendCHash");
            for s in &ctx.spends {
                c.update(&s.nf);
            }
            sp.update(fin(c).as_slice());
            sp.update(nc);
        }
        let mut op = hasher(b"ZTxIdSOutputHash");
        if let Some((m, nc)) = &w.sapling_outputs {
            let mut c = hasher(b"ZTxIdSOutC__Hash");
            for o in &ctx.outputs {
                c.update(&o.cmu);
                c.update(&o.ephemeral_key);
                c.update(&o.ciphertext);
            }
            op.update(fin(c).as_slice());
            op.update(m);
            op.update(nc);
        }
        (fin(sp), fin(op))
    });

    let (opool, ipool) = pools(w.version);
    let orchard = w
        .orchard
        .as_ref()
        .map(|a| actions_digest(&ctx.actions, a, opool));
    let ironwood = w
        .ironwood
        .as_ref()
        .map(|a| actions_digest(&ctx.ironwood_actions, a, ipool));

    let mut personal = *b"ZcashTxHash_\0\0\0\0";
    personal[12..].copy_from_slice(&branch.to_le_bytes());
    let mut h = hasher(&personal);
    h.update(&w.header);
    if w.version == 7 {
        let mut entries: Vec<(u8, [u8; 32])> = Vec::with_capacity(5);
        if let Some((p, t, o)) = t_parts {
            let mut d = hasher(b"ZTxIdTranspaH_v7");
            d.update(&p);
            d.update(&t.sequence);
            d.update(&o);
            d.update(t.pq_effects.as_ref().unwrap());
            if let Some(l) = t.lock_time {
                d.update(&l.to_le_bytes());
            }
            entries.push((0, fin(d)));
        }
        if let Some(c) = w.coinbase {
            entries.push((1, c));
        }
        if let Some((sp, op)) = sapling_parts {
            let mut d = hasher(b"ZTxIdSaplingH_v7");
            d.update(&sp);
            d.update(&op);
            entries.push((2, fin(d)));
        }
        if let Some(d) = orchard {
            entries.push((3, d));
        }
        if let Some(d) = ironwood {
            entries.push((4, d));
        }
        // (bundleType, bundleVariant = 0, digest), in increasing bundleType order
        let mut e = hasher(b"ZTxIdEffBnd_Hash");
        for (bt, d) in entries {
            e.update(&[bt, 0]);
            e.update(&d);
        }
        h.update(w.vp_deltas.as_ref().unwrap());
        h.update(fin(e).as_slice());
    } else {
        let mut t = hasher(b"ZTxIdTranspaHash");
        if let Some((p, tw, o)) = t_parts {
            t.update(&p);
            t.update(&tw.sequence);
            t.update(&o);
        }
        h.update(fin(t).as_slice());
        let mut s = hasher(b"ZTxIdSaplingHash");
        if let Some((sp, op)) = sapling_parts {
            s.update(&sp);
            s.update(&op);
            s.update(&w.sapling_value_balance.unwrap().to_le_bytes());
        }
        h.update(fin(s).as_slice());
        h.update(&orchard.unwrap_or_else(|| empty(opool.bundle)));
        if w.version == 6 {
            h.update(&ironwood.unwrap_or_else(|| empty(ipool.bundle)));
        }
    }
    Ok(fin(h))
}

const F_TRANSPARENT: u8 = 1;
const F_NULL_INPUT: u8 = 2;
const F_SPENDS: u8 = 4;
const F_OUTPUTS: u8 = 8;
const F_ORCHARD: u8 = 16;
const F_IRONWOOD: u8 = 32;
const F_COINBASE: u8 = 64;
const F_LOCK_TIME: u8 = 128;

impl TxWitness {
    /// Appends the encoding: version, flags, then the present fields in a fixed order.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let t = self.transparent.as_ref();
        let flags = [
            (t.is_some(), F_TRANSPARENT),
            (t.is_some_and(|t| t.null_input), F_NULL_INPUT),
            (self.sapling_spends.is_some(), F_SPENDS),
            (self.sapling_outputs.is_some(), F_OUTPUTS),
            (self.orchard.is_some(), F_ORCHARD),
            (self.ironwood.is_some(), F_IRONWOOD),
            (self.coinbase.is_some(), F_COINBASE),
            (t.is_some_and(|t| t.lock_time.is_some()), F_LOCK_TIME),
        ]
        .iter()
        .fold(0u8, |f, (on, bit)| if *on { f | bit } else { f });
        out.push(self.version);
        out.push(flags);
        out.extend_from_slice(&self.header);
        if let Some(t) = t {
            out.extend_from_slice(&t.sequence);
            if let Some(p) = &t.pq_effects {
                out.extend_from_slice(p);
            }
            if let Some(l) = t.lock_time {
                out.extend_from_slice(&l.to_le_bytes());
            }
        }
        if let Some(n) = &self.sapling_spends {
            out.extend_from_slice(n);
        }
        if let Some((m, n)) = &self.sapling_outputs {
            out.extend_from_slice(m);
            out.extend_from_slice(n);
        }
        if let Some(v) = self.sapling_value_balance {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for a in [&self.orchard, &self.ironwood].into_iter().flatten() {
            out.extend_from_slice(&a.memos);
            out.extend_from_slice(&a.noncompact);
            out.push(a.flags);
            if let Some(v) = a.value_balance {
                out.extend_from_slice(&v.to_le_bytes());
            }
            if let Some(x) = &a.anchor {
                out.extend_from_slice(x);
            }
        }
        if let Some(v) = &self.vp_deltas {
            out.extend_from_slice(v);
        }
        if let Some(c) = &self.coinbase {
            out.extend_from_slice(c);
        }
    }

    /// Reads one witness from the front of `b`, advancing it.
    pub fn decode(b: &mut &[u8]) -> Result<TxWitness> {
        fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
            if b.len() < n {
                return Err(Error::Malformed("witness: truncated".into()));
            }
            let (x, rest) = b.split_at(n);
            *b = rest;
            Ok(x)
        }
        fn h32(b: &mut &[u8]) -> Result<[u8; 32]> {
            Ok(take(b, 32)?.try_into().unwrap())
        }
        fn i64le(b: &mut &[u8]) -> Result<i64> {
            Ok(i64::from_le_bytes(take(b, 8)?.try_into().unwrap()))
        }
        let vf = take(b, 2)?;
        let (version, flags) = (vf[0], vf[1]);
        let bad = |what: &str| Err(Error::Malformed(format!("witness: {what}")));
        if !(5..=7).contains(&version) {
            return bad("version");
        }
        let on = |bit: u8| flags & bit != 0;
        if (on(F_NULL_INPUT) || on(F_LOCK_TIME)) && !on(F_TRANSPARENT)
            || on(F_LOCK_TIME) && version != 7
            || on(F_COINBASE) && version != 7
            || on(F_IRONWOOD) && version == 5
        {
            return bad("flags do not fit the version");
        }
        let header = h32(b)?;
        let transparent = if on(F_TRANSPARENT) {
            let sequence = h32(b)?;
            let pq_effects = if version == 7 { Some(h32(b)?) } else { None };
            let lock_time = if on(F_LOCK_TIME) {
                Some(u32::from_le_bytes(take(b, 4)?.try_into().unwrap()))
            } else {
                None
            };
            Some(TransparentWitness {
                null_input: on(F_NULL_INPUT),
                sequence,
                pq_effects,
                lock_time,
            })
        } else {
            None
        };
        let sapling_spends = if on(F_SPENDS) { Some(h32(b)?) } else { None };
        let sapling_outputs = if on(F_OUTPUTS) {
            Some((h32(b)?, h32(b)?))
        } else {
            None
        };
        let sapling_value_balance = if version != 7 && (on(F_SPENDS) || on(F_OUTPUTS)) {
            Some(i64le(b)?)
        } else {
            None
        };
        let mut actions = |present: bool, anchor: bool| -> Result<Option<ActionsWitness>> {
            if !present {
                return Ok(None);
            }
            let memos = h32(b)?;
            let noncompact = h32(b)?;
            let flags = take(b, 1)?[0];
            let value_balance = if version != 7 { Some(i64le(b)?) } else { None };
            let anchor = if anchor && version == 5 {
                Some(h32(b)?)
            } else {
                None
            };
            Ok(Some(ActionsWitness {
                memos,
                noncompact,
                flags,
                value_balance,
                anchor,
            }))
        };
        let orchard = actions(on(F_ORCHARD), true)?;
        let ironwood = actions(on(F_IRONWOOD), false)?;
        let vp_deltas = if version == 7 { Some(h32(b)?) } else { None };
        let coinbase = if on(F_COINBASE) { Some(h32(b)?) } else { None };
        Ok(TxWitness {
            version,
            header,
            transparent,
            sapling_spends,
            sapling_outputs,
            sapling_value_balance,
            orchard,
            ironwood,
            vp_deltas,
            coinbase,
        })
    }
}

/// Encodes the witnesses of a block: count (u32 LE), then each witness.
pub fn encode_block(ws: &[TxWitness]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + ws.len() * 160);
    out.extend_from_slice(&(ws.len() as u32).to_le_bytes());
    for w in ws {
        w.encode(&mut out);
    }
    out
}

/// Decodes [`encode_block`] output. Every byte must be used.
pub fn decode_block(mut b: &[u8]) -> Result<Vec<TxWitness>> {
    if b.len() < 4 {
        return Err(Error::Malformed("witness: truncated".into()));
    }
    let n = u32::from_le_bytes(b[..4].try_into().unwrap()) as usize;
    b = &b[4..];
    // every witness has at least 34 bytes
    if n > b.len() / 34 {
        return Err(Error::Malformed(
            "witness: count larger than the data".into(),
        ));
    }
    let mut ws = Vec::with_capacity(n);
    for _ in 0..n {
        ws.push(TxWitness::decode(&mut b)?);
    }
    if !b.is_empty() {
        return Err(Error::Malformed("witness: trailing bytes".into()));
    }
    Ok(ws)
}

/// The encoded witnesses of a block whose compact form `cb` matched `full`
/// (`compare_compact`), each checked with [`txid_of`] against the full block's txid. `None` when
/// some transaction gets no witness or a witness does not reproduce its txid.
pub fn block_witness(cb: &CompactBlock, full: &FullBlock) -> Option<Vec<u8>> {
    if cb.vtx.len() != full.txs.len() {
        return None;
    }
    let branch = u32::from(branch_id_at(full.height));
    let mut ws = Vec::with_capacity(full.txs.len());
    for ((ctx, tx), txid) in cb.vtx.iter().zip(&full.txs).zip(&full.txids) {
        let w = witness_tx(ctx, tx)?;
        if txid_of(ctx, &w, branch).ok()? != *txid {
            return None;
        }
        ws.push(w);
    }
    Some(encode_block(&ws))
}

/// Checks the compact block `cb` at `height` against the encoded witnesses `witness`: every
/// transaction's txid must come out of its compact fields and witness. Together with
/// `verify_compact_block` (the txids match the verified header) this binds the same fields as
/// `compare_compact` does with a full block.
pub fn check_block_witness(cb: &CompactBlock, height: u32, witness: &[u8]) -> Result<()> {
    let ws = decode_block(witness)?;
    if ws.len() != cb.vtx.len() {
        return Err(Error::Mismatch {
            height,
            what: "witness transaction count",
        });
    }
    let branch = u32::from(branch_id_at(height));
    for (ctx, w) in cb.vtx.iter().zip(&ws) {
        match txid_of(ctx, w, branch) {
            Ok(id) if id.as_slice() == ctx.txid.as_slice() => {}
            Ok(_) => {
                return Err(Error::Mismatch {
                    height,
                    what: "txid recomputed from compact fields and witness",
                });
            }
            Err(what) => return Err(Error::Mismatch { height, what }),
        }
    }
    Ok(())
}

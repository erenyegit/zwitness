//! Prints the note commitment tree roots a wallet DB holds at a checkpoint height. Works on a
//! copy of the DB (the tree accessors take a write transaction).
//!
//! Usage: tree_roots <data.sqlite> <height>

use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zcash_client_backend::data_api::WalletCommitmentTrees;
use zcash_client_sqlite::{util::SystemClock, WalletDb};
use zcash_protocol::consensus::{BlockHeight, MainNetwork};

fn main() -> anyhow::Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let h = BlockHeight::from_u32(a[2].parse()?);
    let mut db = WalletDb::for_path(&a[1], MainNetwork, SystemClock, UnwrapErr(SysRng))?;
    let s = db.with_sapling_tree_mut(|t| t.root_at_checkpoint_id(&h).map_err(anyhow::Error::from))?;
    println!("sapling  {:?}", s.map(|n| hex::encode(n.to_bytes())));
    let o = db.with_orchard_tree_mut(|t| t.root_at_checkpoint_id(&h).map_err(anyhow::Error::from))?;
    println!("orchard  {:?}", o.map(|n| hex::encode(n.to_bytes())));
    let i = db.with_ironwood_tree_mut(|t| t.root_at_checkpoint_id(&h).map_err(anyhow::Error::from))?;
    println!("ironwood {:?}", i.flatten().map(|n| hex::encode(n.to_bytes())));
    Ok(())
}

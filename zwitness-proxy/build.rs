// The lightwalletd service is generated from the official proto files (zcash/lightwallet-protocol
// main d55cc638, MIT). The compact block messages are NOT generated: they map to the zwitness-core
// types, so the bytes the proxy verified are exactly the structures it serves.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let compact = [
        "ChainMetadata",
        "CompactBlock",
        "CompactTx",
        "CompactTxIn",
        "TxOut",
        "CompactPqTxOut",
        "CompactSaplingSpend",
        "CompactSaplingOutput",
        "CompactOrchardAction",
    ];
    let mut cfg = tonic_prost_build::configure();
    for m in compact {
        cfg = cfg.extern_path(
            format!(".cash.z.wallet.sdk.rpc.{m}"),
            format!("::zwitness_core::compact::{m}"),
        );
    }
    cfg.compile_protos(&["proto/service.proto"], &["proto"])?;
    println!("cargo:rerun-if-changed=proto");
    Ok(())
}

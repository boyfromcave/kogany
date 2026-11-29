//! The block and proof weight bounds W2 – W5 (spec §16.2; ycash6 `CheckBlock`,
//! `LEAF_PROOF_MAX_A`/`_B`, `LEAF_RESERVE`). W2 and W3 here (package Y4); W5's run term with the
//! bundle rules (Y8).

use crate::{
    params::{BLOCK_BYTES_MAX, BLOCK_WEIGHT_MAX, LEAF_BYTES_RESERVE, LEAF_RESERVE},
    reject::Reject,
};

/// A bundle transaction's serialized size, at most (`BLOCK_BYTES_MAX - LEAF_BYTES_RESERVE`;
/// ycash6 `CheckLeafTransferStructure`).
pub const BUNDLE_BYTES_MAX: usize = 1_981_520;

// W2 (the block without its sidecar is at most `BLOCK_BYTES_MAX`) is the stock block size limit:
// kogany's block decoder reads the header and transactions under `MAX_BLOCK_BYTES` and the
// sidecar separately (ycash6 `CheckBlock`, `SER_DISK`).

/// The W3 weight: the block's bytes without its sidecar plus the bytes of every sidecar proof
/// (ycash6 `yugen::ConnectBlock` `w3_weight`).
pub fn w3_weight(block_bytes_without_sidecar: u64, sidecar_proof_bytes: u64) -> u64 {
    block_bytes_without_sidecar.saturating_add(sidecar_proof_bytes)
}

/// W3: the weight is at most `BLOCK_WEIGHT_MAX`. It counts leaf proofs and the sidecar, which no
/// hash covers: a refusal with corruption possible (N-D8), never a verdict.
pub fn check_w3(weight: u64) -> Result<(), Reject> {
    if weight > BLOCK_WEIGHT_MAX {
        return Err(Reject::corruption_possible("bad-yugen-block-weight"));
    }
    Ok(())
}

/// W5 (ycash6 `ApplyBlockInner`): the block's bundles, their transactions and sidecar proofs
/// (`bundle_weight`) and their transactions alone (`bundle_bytes`), each with the record run's
/// bytes, leave the leaf reserves free: at most `BLOCK_WEIGHT_MAX - LEAF_RESERVE` and
/// `BLOCK_BYTES_MAX - LEAF_BYTES_RESERVE`. A verdict (DoS 100), as ycashd has it.
pub fn check_w5(bundle_weight: u64, bundle_bytes: u64, run_bytes: u64) -> Result<(), Reject> {
    // `as u64`: both reserves are constants below 2^21.
    let weight_room = BLOCK_WEIGHT_MAX.saturating_sub(LEAF_RESERVE as u64);
    let byte_room = BLOCK_BYTES_MAX.saturating_sub(LEAF_BYTES_RESERVE as u64);
    if bundle_weight.saturating_add(run_bytes) > weight_room
        || bundle_bytes.saturating_add(run_bytes) > byte_room
    {
        return Err(Reject::consensus("bad-yugen-bundle-weight-w5", 100));
    }
    Ok(())
}

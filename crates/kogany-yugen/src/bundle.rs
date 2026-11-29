//! Bundle decoding and the B0 – B9 decisions (ycash6 `DecodeBundleTransfers`,
//! `src/yugen/state.cpp`). Filled by package Y8.

use crate::reject::Reject;

/// §15.1 decoding of a bundle encoding (ycash6 `DecodeBundleTransfers`), the first of
/// `CheckLeafTransferStructure`'s bundle rules.
///
/// Until package Y8 decodes bundles, every bundle is refused here, without a score and before
/// any other bundle rule (ycashd's order): kogany then never accepts a bundle that ycashd would
/// refuse. No network schedules Yugen until the bundle rules land.
pub fn check_encoding(_transfer: &[u8]) -> Result<(), Reject> {
    Err(Reject::consensus("bad-yugen-bundle-unsupported", 0))
}

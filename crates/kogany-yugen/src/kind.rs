//! Leaf or bundle, decided by the committed bytes only: a bundle iff the transfer's first byte
//! is `0x80` (ycash6 `IsBundleEncoding`, N-D8, spec 0.5.3 §15.1). A leaf transfer begins with
//! its fee class (at most 3), so no honest leaf reads as a bundle; the proof fields, which the
//! txid does not cover, never decide the kind.

/// The first byte of a bundle encoding (§15.1 `bundle_version`).
pub const BUNDLE_VERSION: u8 = 0x80;

/// The kind of a Yugen transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// One leaf transfer (§7.1) with its two inline proofs.
    Leaf,
    /// A bundle (§15.1): transfers whose root proofs travel in the block's sidecar.
    Bundle,
}

/// Is the Yugen field's transfer bytes a bundle encoding (ycash6 `IsBundleEncoding`)?
pub fn is_bundle_encoding(transfer: &[u8]) -> bool {
    transfer.first() == Some(&BUNDLE_VERSION)
}

/// The kind of a Yugen transaction from its transfer bytes.
pub fn kind(transfer: &[u8]) -> Kind {
    if is_bundle_encoding(transfer) {
        Kind::Bundle
    } else {
        Kind::Leaf
    }
}

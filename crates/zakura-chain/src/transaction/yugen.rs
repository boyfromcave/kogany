//! The Yugen field of a Yugen transaction (kogany Yugen M5, package Y3; decision M5-D3).
//!
//! A Yugen transaction is a `Transaction::V4` under the Yugen version group
//! ([`YUGEN_VERSION_GROUP_ID`], `"YGNG"`): the v4 layout, then this field, serialized last
//! (ycash6 `src/primitives/transaction.h` `YugenField`). The field holds the transfer bytes
//! (a leaf transfer, spec 0.5.1 §7.1, or a bundle encoding, §15.1) and the two wallet proofs a
//! leaf carries inline; a bundle's proof fields are empty (its root proofs travel in the block's
//! sidecar, [`crate::block::YugenSidecar`]).
//!
//! The txid of a Yugen transaction covers no proof byte (decision N-D7): it is SHA-256d of the
//! serialization with both proof fields written empty. The kind of the transaction is read from
//! the committed transfer bytes only (N-D8, spec 0.5.3 §15.1): a bundle iff the first byte is
//! [`BUNDLE_VERSION`].

use std::io;

use crate::serialization::{
    zcash_serialize_bytes, SerializationError, ZcashDeserialize, ZcashReader, ZcashSerialize,
};

/// The version group of a Yugen transaction (`"YGNG"`; ycash6 `YUGEN_VERSION_GROUP_ID`,
/// common fork `zcash_protocol::constants::YUGEN_VERSION_GROUP_ID`).
pub const YUGEN_VERSION_GROUP_ID: u32 = 0x5947_4E47;

/// The first byte of a bundle encoding (spec 0.5.3 §15.1 `bundle_version`); a leaf transfer
/// begins with its fee class, at most 3 (ycash6 `yugen::IsBundleEncoding`).
pub const BUNDLE_VERSION: u8 = 0x80;

/// The Yugen field: the transfer bytes and the two inline proofs, each a CompactSize-prefixed
/// byte string (ycashd `std::vector<unsigned char>`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(any(test, feature = "proptest-impl"), derive(serde::Serialize))]
pub struct YugenField {
    /// The leaf transfer (§7.1) or the bundle encoding (§15.1).
    #[cfg_attr(any(test, feature = "proptest-impl"), serde(with = "hex"))]
    pub transfer: Vec<u8>,
    /// Proof A of a leaf (System A); empty for a bundle.
    #[cfg_attr(any(test, feature = "proptest-impl"), serde(with = "hex"))]
    pub proof_a: Vec<u8>,
    /// Proof B of a leaf (System B); empty for a bundle.
    #[cfg_attr(any(test, feature = "proptest-impl"), serde(with = "hex"))]
    pub proof_b: Vec<u8>,
}

impl YugenField {
    /// Is this a bundle transaction? Decided by the committed transfer bytes only (N-D8).
    pub fn is_bundle(&self) -> bool {
        self.transfer.first() == Some(&BUNDLE_VERSION)
    }

    /// Does either inline proof field carry bytes?
    pub fn has_inline_proofs(&self) -> bool {
        !self.proof_a.is_empty() || !self.proof_b.is_empty()
    }

    /// Are both inline proof fields present (a leaf always has both)?
    pub fn has_both_proofs(&self) -> bool {
        !self.proof_a.is_empty() && !self.proof_b.is_empty()
    }

    /// The bytes of the two inline proofs (without their length prefixes).
    pub fn inline_proof_bytes(&self) -> usize {
        self.proof_a.len().saturating_add(self.proof_b.len())
    }

    /// The serialized length of the two proof fields, with their CompactSize prefixes.
    pub fn serialized_proofs_len(&self) -> usize {
        compact_size_len(self.proof_a.len())
            .saturating_add(self.proof_a.len())
            .saturating_add(compact_size_len(self.proof_b.len()))
            .saturating_add(self.proof_b.len())
    }

    /// Writes the field with both proof fields empty: the form the txid hashes (N-D7).
    pub fn zcash_serialize_without_proofs<W: io::Write + ?Sized>(
        &self,
        writer: &mut W,
    ) -> Result<(), io::Error> {
        zcash_serialize_bytes(&self.transfer, writer)?;
        zcash_serialize_bytes(&Vec::new(), writer)?;
        zcash_serialize_bytes(&Vec::new(), writer)
    }
}

impl ZcashSerialize for YugenField {
    fn zcash_serialize<W: io::Write + ?Sized>(&self, writer: &mut W) -> Result<(), io::Error> {
        zcash_serialize_bytes(&self.transfer, writer)?;
        zcash_serialize_bytes(&self.proof_a, writer)?;
        zcash_serialize_bytes(&self.proof_b, writer)
    }
}

impl ZcashDeserialize for YugenField {
    fn zcash_deserialize_from<R: io::Read>(
        reader: &mut ZcashReader<R>,
    ) -> Result<Self, SerializationError> {
        Ok(YugenField {
            transfer: reader.read_value()?,
            proof_a: reader.read_value()?,
            proof_b: reader.read_value()?,
        })
    }
}

/// The length of the CompactSize encoding of `n`.
pub(crate) fn compact_size_len(n: usize) -> usize {
    match n {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

//! The Yugen proof sidecar of a block (kogany Yugen M5, package Y4; mapping M5-I4).
//!
//! The proofs a bundle transaction commits to are block data beside the transactions (spec
//! 0.5.1 §15.1, §16.2; ycash6 decision N-D4). Wire form, after the transactions, only when
//! non-empty (ycash6 `src/primitives/block.h` `YugenProofEntry`, yolo's `proof_section`):
//!
//! ```text
//! compactsize(n) || n x [txid(32) || compactsize(k) || k x (compactsize(len) || proof)]
//! ```
//!
//! Network and RPC streams carry it; stored blocks do not, and neither the block hash nor the
//! merkle root covers it (a bundle's txid commits to its proofs' hashes). It is read only from
//! bytes whose end is known ([`YugenSidecar::read_trailing`]); bytes after the transactions
//! that do not read as a sidecar are ignored, as upstream ignores trailing bytes. Before Yugen
//! activates nothing reads the sidecar at all.

use std::io::{self, Read};

use crate::{
    serialization::{
        CompactSize64, ReadZcashExt, SerializationError, ZcashDeserialize, ZcashReader,
        ZcashSerialize,
    },
    transaction,
};

/// One sidecar entry: the proofs of one bundle transaction, in order (proof A, proof B).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(any(test, feature = "proptest-impl"), derive(serde::Serialize))]
pub struct YugenProofEntry {
    /// The txid of the bundle transaction the proofs belong to.
    pub txid: transaction::Hash,
    /// The proofs, each a CompactSize-prefixed byte string on the wire.
    pub proofs: Vec<Vec<u8>>,
}

/// The proof sidecar of a block: empty for every block that carries none (and for every block
/// read from storage).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(any(test, feature = "proptest-impl"), derive(serde::Serialize))]
pub struct YugenSidecar {
    /// The entries, in wire order.
    pub entries: Vec<YugenProofEntry>,
}

impl YugenSidecar {
    /// Is the sidecar empty (no entry)? An empty sidecar is not written at all.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The bytes of every proof in the sidecar, without length prefixes or txids: the sidecar
    /// term of the W3 weight (ycash6 `CBlock::YugenSidecarProofBytes`, spec §16.2).
    pub fn proof_bytes(&self) -> u64 {
        self.entries
            .iter()
            .flat_map(|entry| entry.proofs.iter())
            .fold(0u64, |sum, proof| {
                sum.saturating_add(u64::try_from(proof.len()).unwrap_or(u64::MAX))
            })
    }

    /// The proofs the sidecar holds for `txid`, if it has an entry for it (the first one).
    pub fn proofs_for(&self, txid: &transaction::Hash) -> Option<&[Vec<u8>]> {
        self.entries
            .iter()
            .find(|entry| &entry.txid == txid)
            .map(|entry| entry.proofs.as_slice())
    }

    /// Reads a sidecar from the bytes left after a block's transactions, as ycashd does: if no
    /// bytes are left, or they do not read as a sidecar, the sidecar is empty (the bytes are
    /// ignored). The slice advances past what was read.
    pub fn read_trailing(rest: &mut &[u8]) -> YugenSidecar {
        if rest.is_empty() {
            return YugenSidecar::default();
        }
        let mut reader = ZcashReader::from_slice(rest);
        reader.read_value::<YugenSidecar>().unwrap_or_default()
    }
}

/// Reads a CompactSize count and refuses one that cannot fit in the known remaining bytes
/// when each item needs at least `min_item_bytes` (ycashd would hit the end of its stream).
fn read_bounded_count<R: Read>(
    reader: &mut ZcashReader<R>,
    min_item_bytes: u64,
) -> Result<usize, SerializationError> {
    let count = u64::from(reader.read_value::<CompactSize64>()?);
    let remaining = reader
        .remaining_bytes()
        .ok_or(SerializationError::Parse(
            "the Yugen sidecar is read only from bytes whose end is known",
        ))
        .and_then(|remaining| {
            u64::try_from(remaining)
                .map_err(|_| SerializationError::Parse("remaining length overflows u64"))
        })?;
    if count.saturating_mul(min_item_bytes) > remaining {
        return Err(SerializationError::Parse(
            "Yugen sidecar count exceeds the remaining bytes",
        ));
    }
    usize::try_from(count).map_err(|_| SerializationError::Parse("count overflows usize"))
}

impl ZcashDeserialize for YugenSidecar {
    fn zcash_deserialize_from<R: Read>(
        reader: &mut ZcashReader<R>,
    ) -> Result<Self, SerializationError> {
        // An entry is at least a txid and a one-byte proof count.
        let n = read_bounded_count(reader, 33)?;
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            let txid = transaction::Hash(reader.read_32_bytes()?);
            // A proof is at least its one-byte length.
            let k = read_bounded_count(reader, 1)?;
            let mut proofs = Vec::with_capacity(k);
            for _ in 0..k {
                let len = read_bounded_count(reader, 1)?;
                let mut proof = vec![0u8; len];
                reader.read_exact(&mut proof)?;
                proofs.push(proof);
            }
            entries.push(YugenProofEntry { txid, proofs });
        }
        Ok(YugenSidecar { entries })
    }
}

impl ZcashSerialize for YugenSidecar {
    fn zcash_serialize<W: io::Write + ?Sized>(&self, writer: &mut W) -> Result<(), io::Error> {
        CompactSize64::from(u64::try_from(self.entries.len()).unwrap_or(u64::MAX))
            .zcash_serialize(writer)?;
        for entry in &self.entries {
            writer.write_all(&entry.txid.0)?;
            CompactSize64::from(u64::try_from(entry.proofs.len()).unwrap_or(u64::MAX))
                .zcash_serialize(writer)?;
            for proof in &entry.proofs {
                CompactSize64::from(u64::try_from(proof.len()).unwrap_or(u64::MAX))
                    .zcash_serialize(writer)?;
                writer.write_all(proof)?;
            }
        }
        Ok(())
    }
}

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
    memory::{vec_capacity_bytes, AttributedMemorySize},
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

impl AttributedMemorySize for YugenSidecar {
    fn attributed_memory_size_bytes(&self) -> u64 {
        self.entries
            .iter()
            .flat_map(|entry| {
                std::iter::once(vec_capacity_bytes(&entry.proofs))
                    .chain(entry.proofs.iter().map(vec_capacity_bytes))
            })
            .fold(vec_capacity_bytes(&self.entries), u64::saturating_add)
    }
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

/// kogany (Yugen, ycash6 doc/yugen-node.md N-D19): the most bytes of one bundle proof (spec
/// §16.2 W1, yugen-ref `PROOF_BYTES_MAX`; zakura-consensus tests that the two agree).
pub const RELAY_PROOF_BYTES_MAX: usize = 1_835_008;

/// Are these a bundle's relayed root proofs as a `tx` message may carry them: two proofs of 1 to
/// [`RELAY_PROOF_BYTES_MAX`] bytes (ycashd `yugen::RelayProofsWellFormed`)?
pub fn relay_proofs_well_formed(proofs: &[Vec<u8>]) -> bool {
    proofs.len() == 2
        && proofs
            .iter()
            .all(|p| !p.is_empty() && p.len() <= RELAY_PROOF_BYTES_MAX)
}

/// Reads a bundle's relayed root proofs from the bytes left after the transaction of a `tx`
/// message: `CompactSize(n)`, then `n` CompactSize-prefixed byte strings (ycashd's
/// `std::vector<std::vector<unsigned char>>`). `None` if no bytes are left; `Some(Err)` if they do
/// not read as two well-formed proofs.
pub fn read_relay_proofs(rest: &mut &[u8]) -> Option<Result<Vec<Vec<u8>>, SerializationError>> {
    if rest.is_empty() {
        return None;
    }
    let mut reader = ZcashReader::from_slice(rest);
    let read = (|| {
        let n = read_bounded_count(&mut reader, 1)?;
        let mut proofs = Vec::with_capacity(n);
        for _ in 0..n {
            let len = read_bounded_count(&mut reader, 1)?;
            let mut proof = vec![0u8; len];
            reader.read_exact(&mut proof)?;
            proofs.push(proof);
        }
        Ok(proofs)
    })();
    Some(read.and_then(|proofs| {
        if relay_proofs_well_formed(&proofs) {
            Ok(proofs)
        } else {
            Err(SerializationError::Parse(
                "relayed Yugen bundle proofs are not two proofs of 1 to PROOF_BYTES_MAX bytes",
            ))
        }
    }))
}

/// Writes a bundle's relayed root proofs after its transaction (the inverse of
/// [`read_relay_proofs`]).
pub fn write_relay_proofs<W: io::Write + ?Sized>(
    proofs: &[Vec<u8>],
    writer: &mut W,
) -> Result<(), io::Error> {
    CompactSize64::from(u64::try_from(proofs.len()).unwrap_or(u64::MAX)).zcash_serialize(writer)?;
    for proof in proofs {
        CompactSize64::from(u64::try_from(proof.len()).unwrap_or(u64::MAX))
            .zcash_serialize(writer)?;
        writer.write_all(proof)?;
    }
    Ok(())
}

/// The bytes [`write_relay_proofs`] writes.
pub fn relay_proofs_len(proofs: &[Vec<u8>]) -> usize {
    fn compact(n: usize) -> usize {
        match n {
            0..=0xfc => 1,
            0xfd..=0xffff => 3,
            0x10000..=0xffff_ffff => 5,
            _ => 9,
        }
    }
    compact(proofs.len())
        + proofs
            .iter()
            .map(|p| compact(p.len()) + p.len())
            .sum::<usize>()
}

#[cfg(test)]
mod relay_proofs_tests {
    use super::*;

    #[test]
    fn relay_proofs_round_trip_and_refusals() {
        let proofs = vec![vec![1u8; 300], vec![2u8; 70_000]];
        let mut bytes = Vec::new();
        write_relay_proofs(&proofs, &mut bytes).unwrap();
        assert_eq!(bytes.len(), relay_proofs_len(&proofs));
        let mut rest = bytes.as_slice();
        assert_eq!(read_relay_proofs(&mut rest).unwrap().unwrap(), proofs);
        assert!(read_relay_proofs(&mut &[][..]).is_none());
        // One proof, an empty proof, a truncated proof: refused.
        for bad in [vec![vec![1u8]], vec![vec![1u8], vec![]]] {
            let mut b = Vec::new();
            write_relay_proofs(&bad, &mut b).unwrap();
            assert!(read_relay_proofs(&mut b.as_slice()).unwrap().is_err());
        }
        assert!(read_relay_proofs(&mut &bytes[..bytes.len() - 1])
            .unwrap()
            .is_err());
    }
}

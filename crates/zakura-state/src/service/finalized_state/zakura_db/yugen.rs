//! The Yugen pool state in the finalized database (kogany Yugen M5, package Y6; plan §2.7,
//! M5-D5, mapping M5-I7).
//!
//! ycash6 keeps `PoolState` in memory and in `<datadir>/yugen/state.dat`, replays blocks when
//! the file is missing, and undoes a block from its `BlockRecord`. Here the state is column
//! families written in the block's batch, computed in the write path itself
//! ([`DiskWriteBatch::prepare_yugen_batch`]) so checkpoint and contextually verified commits share
//! it (M24-13); there is no finalized undo, and the offline `rollback` refuses to cross the
//! Yugen activation height (K-14).
//!
//! | column family | key | value |
//! |---|---|---|
//! | `yugen_pool` | `"tip"` | [`PoolTip`]: height, hash, frontier, `B` (tagged; K-1 fields join it) |
//! | `yugen_block` | height (BE32) | [`BlockRecord`] (tagged) |
//! | `yugen_anchor` | grid height (BE32) | [`AnchorRecord`] |
//! | `yugen_nullifier` | nullifier | height (BE32) |
//! | `yugen_commitment` | position (BE64; cm* at 0) | commitment |
//! | `yugen_proofs` | block hash | the block's proof sidecar (wire form) |

use kogany_yugen::{
    leaf::decode_transfer,
    reject::Reject,
    state::{
        AnchorRecord, BlockRecord, Nullifier, PoolRead, PoolTip, Root, Transition, YugenBlock,
    },
};
use zakura_chain::{
    block::{self, Block, Height, YugenSidecar},
    parameters::Network,
    serialization::{ZcashDeserialize, ZcashSerialize},
    transaction,
};

use crate::{
    request::FinalizedBlock,
    service::finalized_state::{
        disk_db::DiskWriteBatch, disk_format::RawBytes, zakura_db::ZakuraDb, TypedColumnFamily,
    },
};

/// The pool tip.
pub const YUGEN_POOL: &str = "yugen_pool";
/// The per-block records.
pub const YUGEN_BLOCK: &str = "yugen_block";
/// The anchors.
pub const YUGEN_ANCHOR: &str = "yugen_anchor";
/// The nullifier set.
pub const YUGEN_NULLIFIER: &str = "yugen_nullifier";
/// The note commitments in tree order.
pub const YUGEN_COMMITMENT: &str = "yugen_commitment";
/// The blocks' proof sidecars.
pub const YUGEN_PROOFS: &str = "yugen_proofs";

/// Every Yugen column family.
pub const YUGEN_COLUMN_FAMILIES: [&str; 6] = [
    YUGEN_POOL,
    YUGEN_BLOCK,
    YUGEN_ANCHOR,
    YUGEN_NULLIFIER,
    YUGEN_COMMITMENT,
    YUGEN_PROOFS,
];

const TIP_KEY: &[u8] = b"tip";

type YugenCf<'cf> = TypedColumnFamily<'cf, RawBytes, RawBytes>;

fn raw(bytes: impl Into<Vec<u8>>) -> RawBytes {
    RawBytes::new_raw_bytes(bytes.into())
}

/// A block's Yugen transition over its parent's state, in block order.
///
/// `strict`: the first refused transfer refuses the block (contextual validation). Otherwise
/// the transition is total (the finalized write path, M24-13): a refused transfer applies
/// nothing and is returned in the list of skipped transactions. `Ok(None)` below activation.
///
/// Leaves follow ycash6 `ApplyBlockInner`'s leaf rules ([`Transition::apply_leaf`], package
/// Y7): the anchor on this chain, the nullifiers, `K`, the turnstile and `cap(h)`, in that
/// order. Their proofs are the semantic block verifier's (M5-D4). Bundles: the semantic verifier
/// refuses them until the bundle rules (Y8), which pass each bundle's applied transfers and its
/// mask through the same [`Transition`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn block_transition(
    network: &Network,
    view: &impl YugenChainRead,
    parent: Option<&PoolTip>,
    parent_root: Option<Root>,
    block: &Block,
    height: Height,
    hash: block::Hash,
    transaction_hashes: &[transaction::Hash],
    strict: bool,
) -> Result<(Option<YugenBlock>, Vec<(transaction::Hash, Reject)>), TransitionError> {
    let Some(activation) = network.yugen_activation_height() else {
        return Ok((None, Vec::new()));
    };
    if height < activation {
        return Ok((None, Vec::new()));
    }
    let mut t = Transition::begin(parent, height.0, hash.0, activation.0)
        .map_err(|e| TransitionError::State(format!("{e:?}")))?;
    let mut skipped = Vec::new();
    for (tx, txid) in block.transactions.iter().zip(transaction_hashes) {
        let Some(field) = tx.yugen() else { continue };
        if field.is_bundle() {
            continue;
        }
        let applied = decode_transfer(&field.transfer).and_then(|transfer| {
            t.apply_leaf(view, &transfer, |ha| view.has_block_record(Height(ha)))
            // K-1 hook (package YK1, ycash6 WP-1 `ClassifyAndLock`): a withdrawal's outputs
            // (this transaction's, all of `vb`, §7.9 rule 1b) are classified and locked here.
        });
        if let Err(reject) = applied {
            if strict {
                return Err(TransitionError::Rejected(*txid, reject));
            }
            skipped.push((*txid, reject));
        }
    }
    Ok((Some(t.finish(parent_root)), skipped))
}

/// What the leaf rules read from a chain: the nullifier set and the per-block records (a
/// transfer's anchor block must be on the chain, ycash6 `s.blocks.count(ha)`).
pub(crate) trait YugenChainRead: PoolRead {
    /// Does the chain hold the Yugen record of its block at `height`?
    fn has_block_record(&self, height: Height) -> bool;
}

/// Why a block's Yugen transition failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TransitionError {
    /// A transfer of the block is refused (a verdict on the block).
    Rejected(transaction::Hash, Reject),
    /// The parent's pool state does not fit the block (node-local).
    State(String),
}

impl ZakuraDb {
    fn yugen_cf(&self, name: &str) -> YugenCf<'_> {
        YugenCf::new(&self.db, name)
            .expect("the Yugen column families are created with the database")
    }

    /// The pool state at the finalized tip, if a Yugen block is finalized.
    pub fn yugen_tip(&self) -> Option<PoolTip> {
        let bytes = self.yugen_cf(YUGEN_POOL).zs_get(&raw(TIP_KEY))?;
        Some(
            PoolTip::decode(bytes.raw_bytes())
                .expect("the pool tip is written by this code in its own form"),
        )
    }

    /// The record of the finalized block at `height`.
    pub fn yugen_block_record(&self, height: Height) -> Option<BlockRecord> {
        let bytes = self
            .yugen_cf(YUGEN_BLOCK)
            .zs_get(&raw(height.0.to_be_bytes()))?;
        Some(
            BlockRecord::decode(bytes.raw_bytes())
                .expect("block records are written by this code in their own form"),
        )
    }

    /// The anchor at the finalized grid height `height`.
    pub fn yugen_anchor(&self, height: Height) -> Option<AnchorRecord> {
        let bytes = self
            .yugen_cf(YUGEN_ANCHOR)
            .zs_get(&raw(height.0.to_be_bytes()))?;
        Some(
            AnchorRecord::decode(bytes.raw_bytes())
                .expect("anchors are written by this code in their own form"),
        )
    }

    /// The height of the finalized block that added `nf`.
    pub fn yugen_nullifier_height(&self, nf: &Nullifier) -> Option<Height> {
        let bytes = self.yugen_cf(YUGEN_NULLIFIER).zs_get(&raw(nf.to_vec()))?;
        let height: [u8; 4] = bytes.raw_bytes().as_slice().try_into().ok()?;
        Some(Height(u32::from_be_bytes(height)))
    }

    /// The finalized commitment at tree position `position` (cm* at 0).
    pub fn yugen_commitment(&self, position: u64) -> Option<[u8; 48]> {
        let bytes = self
            .yugen_cf(YUGEN_COMMITMENT)
            .zs_get(&raw(position.to_be_bytes()))?;
        bytes.raw_bytes().as_slice().try_into().ok()
    }

    /// The proof sidecar stored with the finalized block `hash` (empty when it has none).
    pub fn yugen_sidecar(&self, hash: block::Hash) -> YugenSidecar {
        self.yugen_cf(YUGEN_PROOFS)
            .zs_get(&raw(hash.0.to_vec()))
            .and_then(|bytes| YugenSidecar::zcash_deserialize(bytes.raw_bytes().as_slice()).ok())
            .unwrap_or_default()
    }

    /// Does the database hold any Yugen state?
    pub fn has_yugen_state(&self) -> bool {
        YUGEN_COLUMN_FAMILIES
            .iter()
            .any(|name| !self.yugen_cf(name).zs_is_empty())
    }
}

/// The finalized state as the transition reads it.
pub(crate) struct FinalizedYugen<'a>(pub(crate) &'a ZakuraDb);

impl PoolRead for FinalizedYugen<'_> {
    fn nullifier_height(&self, nf: &Nullifier) -> Option<u32> {
        self.0.yugen_nullifier_height(nf).map(|h| h.0)
    }
}

impl YugenChainRead for FinalizedYugen<'_> {
    fn has_block_record(&self, height: Height) -> bool {
        self.0.yugen_block_record(height).is_some()
    }
}

impl DiskWriteBatch {
    /// The block's Yugen transition over the finalized tip's state, written in this batch.
    /// Total, never an error (M24-13): a refused transfer applies nothing and is logged.
    pub fn prepare_yugen_batch(
        &mut self,
        zakura_db: &ZakuraDb,
        network: &Network,
        finalized: &FinalizedBlock,
    ) {
        let parent = zakura_db.yugen_tip();
        let parent_root = parent.as_ref().and_then(|p| {
            zakura_db
                .yugen_block_record(Height(p.height))
                .map(|r| r.root_after)
        });
        let result = block_transition(
            network,
            &FinalizedYugen(zakura_db),
            parent.as_ref(),
            parent_root,
            &finalized.block,
            finalized.height,
            finalized.hash,
            &finalized.transaction_hashes,
            false,
        );
        match result {
            Ok((Some(yugen), skipped)) => {
                for (txid, reject) in skipped {
                    tracing::warn!(
                        height = ?finalized.height,
                        hash = %finalized.hash,
                        %txid,
                        %reject,
                        "yugen: a finalized block's transfer was not applied",
                    );
                }
                self.prepare_yugen_block_batch(zakura_db, &yugen);
                if !finalized.block.yugen_proofs.is_empty() {
                    let sidecar = finalized
                        .block
                        .yugen_proofs
                        .zcash_serialize_to_vec()
                        .expect("serializing to a vector never fails");
                    let _ = zakura_db
                        .yugen_cf(YUGEN_PROOFS)
                        .with_batch_for_writing(self)
                        .zs_insert(&raw(finalized.hash.0.to_vec()), &raw(sidecar));
                }
            }
            Ok((None, _)) => {}
            Err(error) => panic!(
                "the Yugen pool state cannot take finalized block {:?} {}: {error:?}; \
                 delete the state and resync",
                finalized.height, finalized.hash
            ),
        }
    }

    /// Adds a computed block transition's writes to this batch.
    pub fn prepare_yugen_block_batch(&mut self, zakura_db: &ZakuraDb, yugen: &YugenBlock) {
        let height = yugen.height();
        let _ = zakura_db
            .yugen_cf(YUGEN_POOL)
            .with_batch_for_writing(self)
            .zs_insert(&raw(TIP_KEY), &raw(yugen.tip.encode()));
        let _ = zakura_db
            .yugen_cf(YUGEN_BLOCK)
            .with_batch_for_writing(self)
            .zs_insert(&raw(height.to_be_bytes()), &raw(yugen.record.encode()));
        if let Some(anchor) = &yugen.anchor {
            let _ = zakura_db
                .yugen_cf(YUGEN_ANCHOR)
                .with_batch_for_writing(self)
                .zs_insert(&raw(height.to_be_bytes()), &raw(anchor.encode()));
        }
        for nf in &yugen.record.nfs_added {
            let _ = zakura_db
                .yugen_cf(YUGEN_NULLIFIER)
                .with_batch_for_writing(self)
                .zs_insert(&raw(nf.to_vec()), &raw(height.to_be_bytes()));
        }
        // At activation the tree starts with cm* at position 0.
        let mut position = yugen.record.tree_size_before;
        if yugen.record.tree_size_before == 0 {
            let _ = zakura_db
                .yugen_cf(YUGEN_COMMITMENT)
                .with_batch_for_writing(self)
                .zs_insert(
                    &raw(0u64.to_be_bytes()),
                    &raw(kogany_yugen::state::canary_commitment().to_vec()),
                );
            position = 1;
        }
        for cm in &yugen.commitments {
            let _ = zakura_db
                .yugen_cf(YUGEN_COMMITMENT)
                .with_batch_for_writing(self)
                .zs_insert(&raw(position.to_be_bytes()), &raw(cm.to_vec()));
            position = position.saturating_add(1);
        }
    }
}

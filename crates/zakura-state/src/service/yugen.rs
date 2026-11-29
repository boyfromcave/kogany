//! The Yugen pool state's reads (kogany Yugen M5, package Y6; plan §2.7): the state at the best
//! chain tip or after any block of a non-finalized chain or the finalized tip, and the anchors a
//! block's transfers name, read fork-aware from the block's parent (M5-D4).

use std::sync::Arc;

use kogany_yugen::state::{AnchorRecord, BlockRecord, PoolTip};
use zakura_chain::block::{self, Height};

use crate::service::{
    finalized_state::ZakuraDb,
    non_finalized_state::{Chain, ChainYugenView},
};

/// The pool state after a block: the response to
/// [`ReadRequest::YugenSnapshot`](crate::ReadRequest::YugenSnapshot).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YugenSnapshot {
    /// The pool state after the block (`None` below the activation height).
    pub tip: Option<PoolTip>,
    /// That block's record.
    pub record: Option<BlockRecord>,
}

fn snapshot_of_view(view: &ChainYugenView<'_>) -> YugenSnapshot {
    let tip = view.tip();
    let record = tip
        .as_ref()
        .and_then(|t| view.block_record(Height(t.height)));
    YugenSnapshot { tip, record }
}

/// The pool state at the best chain's tip, or the finalized tip without one.
pub fn tip_yugen_snapshot(best: Option<&Arc<Chain>>, db: &ZakuraDb) -> YugenSnapshot {
    match best {
        Some(chain) => snapshot_of_view(&ChainYugenView { chain, db }),
        None => {
            let tip = db.yugen_tip();
            let record = tip
                .as_ref()
                .and_then(|t| db.yugen_block_record(Height(t.height)));
            YugenSnapshot { tip, record }
        }
    }
}

/// The pool state after the block `hash`: a block of any non-finalized chain or the finalized
/// tip; `None` for any other block.
pub fn yugen_snapshot_by_hash<'a>(
    chains: impl IntoIterator<Item = &'a Arc<Chain>>,
    db: &ZakuraDb,
    hash: block::Hash,
) -> Option<YugenSnapshot> {
    for chain in chains {
        let Some(height) = chain.height_by_hash(hash) else {
            continue;
        };
        let block = chain.yugen_state.block(height);
        return Some(YugenSnapshot {
            tip: block.map(|b| b.tip.clone()),
            record: block.map(|b| b.record.clone()),
        });
    }
    (db.tip()?.1 == hash).then(|| tip_yugen_snapshot(None, db))
}

/// The anchor at `height` on the chain through `parent_hash` (a block of a non-finalized chain
/// or the finalized tip), for a block or a transaction built on `parent_hash`. `None` when the
/// parent is unknown, `height` is above it or is no anchor height.
pub fn yugen_anchor_by_parent<'a>(
    chains: impl IntoIterator<Item = &'a Arc<Chain>>,
    db: &ZakuraDb,
    parent_hash: block::Hash,
    height: Height,
) -> Option<AnchorRecord> {
    for chain in chains {
        let Some(parent) = chain.height_by_hash(parent_hash) else {
            continue;
        };
        return (height <= parent)
            .then(|| ChainYugenView { chain, db }.anchor(height))
            .flatten();
    }
    let (tip, tip_hash) = db.tip()?;
    (tip_hash == parent_hash && height <= tip)
        .then(|| db.yugen_anchor(height))
        .flatten()
}

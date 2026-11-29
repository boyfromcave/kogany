//! The Yugen pool state in a non-finalized [`Chain`] (kogany Yugen M5, package Y6; M5-D5).
//!
//! ycash6 undoes a block's pool changes from its `BlockRecord`. A Zakura fork is an in-memory
//! [`Chain`] above the finalized tip, reverted block by block through [`UpdateWith`], so each
//! [`ContextuallyVerifiedBlock`](crate::ContextuallyVerifiedBlock) carries its block's
//! [`YugenDelta`] (the whole [`YugenBlock`]), and the chain keeps its blocks' transitions by
//! height and their nullifiers. Pushing a block adds both; popping the tip (a reorg) or the root
//! (finalization, the database now holds it) removes exactly what that block added, since a
//! nullifier is added at most once per chain.

use std::{collections::BTreeMap, sync::Arc};

use kogany_yugen::state::{AnchorRecord, BlockRecord, Nullifier, PoolRead, PoolTip, YugenBlock};
use zakura_chain::block::Height;

use crate::{service::finalized_state::ZakuraDb, ValidateContextError};

use super::{Chain, RevertPosition, UpdateWith};

/// A block's Yugen transition over its parent's state (`None` below the activation height).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct YugenDelta(pub Option<Arc<YugenBlock>>);

/// The Yugen transitions of a chain's blocks, over the finalized state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainYugenState {
    blocks: Arc<BTreeMap<u32, Arc<YugenBlock>>>,
    nullifiers: Arc<BTreeMap<Nullifier, u32>>,
}

impl ChainYugenState {
    /// The newest block's transition, if a block of the chain is at or above activation.
    pub fn tip(&self) -> Option<&Arc<YugenBlock>> {
        self.blocks.values().next_back()
    }

    /// The transition of the chain's block at `height`.
    pub fn block(&self, height: Height) -> Option<&Arc<YugenBlock>> {
        self.blocks.get(&height.0)
    }

    /// The height of the chain's block that added `nf`.
    pub fn nullifier_height(&self, nf: &Nullifier) -> Option<Height> {
        self.nullifiers.get(nf).copied().map(Height)
    }

    /// The number of the chain's blocks with a transition.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    /// No block of the chain has a transition.
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    fn push(&mut self, yugen: &Arc<YugenBlock>) {
        let height = yugen.height();
        let nullifiers = Arc::make_mut(&mut self.nullifiers);
        for nf in &yugen.record.nfs_added {
            nullifiers.insert(*nf, height);
        }
        Arc::make_mut(&mut self.blocks).insert(height, yugen.clone());
    }

    fn pop(&mut self, yugen: &YugenBlock) {
        let nullifiers = Arc::make_mut(&mut self.nullifiers);
        for nf in &yugen.record.nfs_added {
            nullifiers.remove(nf);
        }
        Arc::make_mut(&mut self.blocks).remove(&yugen.height());
    }
}

impl UpdateWith<YugenDelta> for Chain {
    fn update_chain_tip_with(&mut self, delta: &YugenDelta) -> Result<(), ValidateContextError> {
        if let Some(yugen) = &delta.0 {
            self.yugen_state.push(yugen);
        }
        Ok(())
    }

    fn revert_chain_with(&mut self, delta: &YugenDelta, _position: RevertPosition) {
        if let Some(yugen) = &delta.0 {
            self.yugen_state.pop(yugen);
        }
    }
}

/// The pool state of a chain over the finalized state: what a block on top of the chain's tip
/// reads (its parent's state).
pub struct ChainYugenView<'a> {
    /// The chain (its blocks' transitions).
    pub chain: &'a Chain,
    /// The finalized state below it.
    pub db: &'a ZakuraDb,
}

impl ChainYugenView<'_> {
    /// The pool state after the chain's tip.
    pub fn tip(&self) -> Option<PoolTip> {
        match self.chain.yugen_state.tip() {
            Some(block) => Some(block.tip.clone()),
            None => self.db.yugen_tip(),
        }
    }

    /// The record of the block at `height` on this chain.
    pub fn block_record(&self, height: Height) -> Option<BlockRecord> {
        match self.chain.yugen_state.block(height) {
            Some(block) => Some(block.record.clone()),
            None if self.chain.is_below_root(height) => self.db.yugen_block_record(height),
            None => None,
        }
    }

    /// The anchor at the grid height `height` on this chain.
    pub fn anchor(&self, height: Height) -> Option<AnchorRecord> {
        match self.chain.yugen_state.block(height) {
            Some(block) => block.anchor,
            None if self.chain.is_below_root(height) => self.db.yugen_anchor(height),
            None => None,
        }
    }
}

impl PoolRead for ChainYugenView<'_> {
    fn nullifier_height(&self, nf: &Nullifier) -> Option<u32> {
        self.chain
            .yugen_state
            .nullifier_height(nf)
            .or_else(|| self.db.yugen_nullifier_height(nf))
            .map(|h| h.0)
    }
}

impl crate::service::finalized_state::yugen::YugenChainRead for ChainYugenView<'_> {
    fn has_block_record(&self, height: Height) -> bool {
        self.block_record(height).is_some()
    }
}

impl Chain {
    /// Is `height` below this chain's root (so in the finalized state)?
    fn is_below_root(&self, height: Height) -> bool {
        height < self.non_finalized_root_height()
    }
}

#[cfg(test)]
mod tests;

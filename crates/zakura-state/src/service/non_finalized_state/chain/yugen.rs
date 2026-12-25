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
use zakura_chain::{block::Height, transparent};

use crate::{
    service::finalized_state::{yugen::BundleCoins, ZakuraDb},
    ValidateContextError,
};

use super::{Chain, ChainSpend, RevertPosition, UpdateWith};

/// A block's Yugen transition over its parent's state (`None` below the activation height),
/// and its bundles' coin movements (package Y8: record outputs created, deposit coins spent).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct YugenDelta(pub Option<Arc<YugenBlock>>, pub Arc<Vec<BundleCoins>>);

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
        for bundle in delta.1.iter() {
            self.update_chain_tip_with(&(bundle, delta.height()))?;
        }
        Ok(())
    }

    fn revert_chain_with(&mut self, delta: &YugenDelta, position: RevertPosition) {
        for bundle in delta.1.iter().rev() {
            self.revert_chain_with(&(bundle, delta.height()), position);
        }
        if let Some(yugen) = &delta.0 {
            self.yugen_state.pop(yugen);
        }
    }
}

impl YugenDelta {
    /// The height of a block that has bundles.
    fn height(&self) -> Height {
        let block = self
            .0
            .as_ref()
            .expect("a block with bundles has a transition");
        Height(block.height())
    }

    /// The record output at `outpoint`, if the block's bundles created it.
    pub(crate) fn record_output(
        &self,
        outpoint: &transparent::OutPoint,
    ) -> Option<&transparent::OrderedUtxo> {
        self.record_outputs()
            .find_map(|(created, utxo)| (created == outpoint).then_some(utxo))
    }

    /// The record outputs the block's bundles created.
    pub(crate) fn record_outputs(
        &self,
    ) -> impl Iterator<Item = (&transparent::OutPoint, &transparent::OrderedUtxo)> {
        self.1.iter().flat_map(|bundle| {
            bundle
                .created
                .iter()
                .map(|(outpoint, utxo)| (outpoint, utxo))
        })
    }
}

/// Package Y8: the coins a bundle's deposits took join the chain's spent ones, as a transaction's
/// inputs do (ycash6 `ConnectBundleCoins`). Its record outputs are read from the block's
/// [`YugenDelta`] ([`Chain::created_ordered_utxo`]) and the address index is built with the
/// block's ([`super::index::BlockTransparentTransfers`]).
impl UpdateWith<(&BundleCoins, Height)> for Chain {
    fn update_chain_tip_with(
        &mut self,
        &(bundle, height): &(&BundleCoins, Height),
    ) -> Result<(), ValidateContextError> {
        for (outpoint, _utxo, _script_sig) in &bundle.spent {
            let spend = ChainSpend {
                height,
                #[cfg(feature = "indexer")]
                spending_transaction: bundle.txid,
                #[cfg(not(feature = "indexer"))]
                spending_transaction: (),
            };
            let prior = self.spent_utxos.insert(*outpoint, spend);
            assert!(
                prior.is_none_or(|prior| {
                    prior.height
                        < self
                            .blocks
                            .first_key_value()
                            .map_or(height, |(root, _)| *root)
                }),
                "a deposit coin is unspent where the bundle stands"
            );
        }
        Ok(())
    }

    fn revert_chain_with(
        &mut self,
        &(bundle, _height): &(&BundleCoins, Height),
        position: RevertPosition,
    ) {
        // A finalized root's spends stay until `sweep_finalized_entries`, as its inputs' do.
        if position == RevertPosition::Root {
            return;
        }
        for (outpoint, _utxo, _script_sig) in bundle.spent.iter().rev() {
            let removed = self.spent_utxos.remove(outpoint).is_some();
            assert!(removed, "a deposit coin's spend is reverted once");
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
    fn record(&self, height: Height) -> Option<BlockRecord> {
        self.block_record(height)
    }
}

impl Chain {
    /// Is `height` below this chain's root (so in the finalized state)? An empty chain (the
    /// first block above the finalized tip, say after a checkpoint sync) has no root: every
    /// height is in the finalized state.
    fn is_below_root(&self, height: Height) -> bool {
        self.blocks
            .first_key_value()
            .is_none_or(|(root, _)| height < *root)
    }
}

#[cfg(test)]
mod tests;

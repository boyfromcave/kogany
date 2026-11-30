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

use super::{Chain, RevertPosition, UpdateWith};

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
            self.update_chain_tip_with(bundle)?;
        }
        Ok(())
    }

    fn revert_chain_with(&mut self, delta: &YugenDelta, position: RevertPosition) {
        for bundle in delta.1.iter().rev() {
            self.revert_chain_with(bundle, position);
        }
        if let Some(yugen) = &delta.0 {
            self.yugen_state.pop(yugen);
        }
    }
}

/// A deposit coin's spend as a transparent input (the address index records spends by input).
fn deposit_input(outpoint: &transparent::OutPoint, script_sig: &[u8]) -> transparent::Input {
    transparent::Input::PrevOut {
        outpoint: *outpoint,
        unlock_script: transparent::Script::new(script_sig),
        sequence: u32::MAX,
    }
}

/// Package Y8: a bundle's coins move in the chain as a transaction's do (ycash6
/// `ConnectBundleCoins`): its record outputs join the created UTXOs at the bundle's txid, the
/// coins its deposits took join the spent ones, and the address index follows both (M5-Q5:
/// kogany indexes record coins).
impl UpdateWith<BundleCoins> for Chain {
    fn update_chain_tip_with(&mut self, bundle: &BundleCoins) -> Result<(), ValidateContextError> {
        for (outpoint, utxo) in &bundle.created {
            let previous = self.created_utxos.insert(*outpoint, Arc::new(utxo.clone()));
            assert_eq!(previous, None, "a record output is created once");
            if let Some(address) = utxo.utxo.output.address(&self.network) {
                self.partial_transparent_transfers
                    .get_or_insert_mut(address)
                    .update_chain_tip_with(&(outpoint, utxo))?;
            }
        }
        for (outpoint, utxo, script_sig) in &bundle.spent {
            #[cfg(feature = "indexer")]
            let value = bundle.txid;
            #[cfg(not(feature = "indexer"))]
            let value = ();
            let fresh = self.spent_utxos.insert(*outpoint, value).is_none();
            assert!(fresh, "a deposit coin is unspent where the bundle stands");
            if let Some(address) = utxo.utxo.output.address(&self.network) {
                let input = deposit_input(outpoint, script_sig);
                self.partial_transparent_transfers
                    .get_or_insert_mut(address)
                    .update_chain_tip_with(&(&input, &bundle.txid, utxo))?;
            }
        }
        Ok(())
    }

    fn revert_chain_with(&mut self, bundle: &BundleCoins, position: RevertPosition) {
        for (outpoint, utxo, script_sig) in bundle.spent.iter().rev() {
            let removed = self.spent_utxos.remove(outpoint).is_some();
            assert!(removed, "a deposit coin's spend is reverted once");
            if let Some(address) = utxo.utxo.output.address(&self.network) {
                let input = deposit_input(outpoint, script_sig);
                let transfers = self
                    .partial_transparent_transfers
                    .get_mut(&address)
                    .expect("the bundle has been applied to the chain");
                transfers.revert_chain_with(&(&input, &bundle.txid, utxo), position);
                if transfers.is_empty() {
                    self.partial_transparent_transfers.remove(&address);
                }
            }
        }
        for (outpoint, utxo) in bundle.created.iter().rev() {
            let removed = self.created_utxos.remove(outpoint);
            assert!(removed.is_some(), "a record output is reverted once");
            if let Some(address) = utxo.utxo.output.address(&self.network) {
                let transfers = self
                    .partial_transparent_transfers
                    .get_mut(&address)
                    .expect("the bundle has been applied to the chain");
                transfers.revert_chain_with(&(outpoint, utxo), position);
                if transfers.is_empty() {
                    self.partial_transparent_transfers.remove(&address);
                }
            }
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
            .keys()
            .next()
            .map_or(true, |root| height < *root)
    }
}

#[cfg(test)]
mod tests;

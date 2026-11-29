//! The Yugen pool transition of a block on a non-finalized chain (kogany Yugen M5, package Y6;
//! M5-D4, M5-D5): computed over the parent fork's state, sequentially in block order, as the
//! Vault and YED transitions are (M24-15).

use std::sync::Arc;

use zakura_chain::parameters::Network;

use crate::{
    service::{
        finalized_state::{
            yugen::{block_transition, TransitionError},
            ZakuraDb,
        },
        non_finalized_state::{Chain, ChainYugenView, YugenDelta},
    },
    ContextuallyVerifiedBlock, ValidateContextError,
};

/// The block's Yugen transition over `parent_chain`'s state (the chain the block extends). A
/// refused transfer rejects the block (ycash6 DoS 100). Below activation, the empty delta.
pub fn block_yugen_delta(
    network: &Network,
    parent_chain: &Chain,
    db: &ZakuraDb,
    block: &ContextuallyVerifiedBlock,
) -> Result<YugenDelta, ValidateContextError> {
    let view = ChainYugenView {
        chain: parent_chain,
        db,
    };
    let parent = view.tip();
    let parent_root = parent.as_ref().and_then(|p| {
        view.block_record(zakura_chain::block::Height(p.height))
            .map(|r| r.root_after)
    });
    match block_transition(
        network,
        &view,
        parent.as_ref(),
        parent_root,
        &block.block,
        block.height,
        block.hash,
        &block.transaction_hashes,
        true,
    ) {
        Ok((yugen, _)) => Ok(YugenDelta(yugen.map(Arc::new))),
        Err(TransitionError::Rejected(_txid, reject)) => Err(ValidateContextError::YugenRejected {
            reason: reject.reason.to_owned(),
            height: block.height,
            hash: block.hash,
        }),
        // Every block of a chain at or above activation has a transition, so the parent's state
        // is always at the parent's height: a mismatch is a corrupt state, not a block verdict.
        Err(TransitionError::State(e)) => panic!(
            "the Yugen pool state cannot take block {:?} {}: {e}; delete the state and resync",
            block.height, block.hash
        ),
    }
}

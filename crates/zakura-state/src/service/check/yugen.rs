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

/// kogany (Yugen M5, package Y7): what a Yugen leaf gives to its transaction's value, ycash6's
/// `Transfer::TransparentDelta` (its value balance plus its fee): a withdrawal and the fee
/// count as inputs do (`GetShieldedValueIn`), a deposit beyond the fee as outputs do
/// (`GetValueOut`). Zero for any other transaction, and for a transfer that does not decode
/// or is out of range (the structural rules refuse it with ycashd's reason). Bundles' fees are
/// package Y8's (bundles are refused until then).
///
/// The amount adds to the transaction's *fee* only: the pool balance `B` is Yugen state, not a
/// chain value pool (M5-D5), so the chain value pools still move by the transparent inputs and
/// outputs alone.
pub fn leaf_value_contribution(
    tx: &zakura_chain::transaction::Transaction,
) -> zakura_chain::amount::Amount<zakura_chain::amount::NegativeAllowed> {
    tx.yugen()
        .filter(|field| !field.is_bundle())
        .and_then(|field| kogany_yugen::leaf::decode_transfer(&field.transfer).ok())
        .and_then(|t| kogany_yugen::leaf::transparent_delta(&t))
        .and_then(|delta| delta.try_into().ok())
        .unwrap_or_else(zakura_chain::amount::Amount::zero)
}

/// A transaction's value balance with its Yugen leaf's contribution in the transparent
/// component, for computing its remaining value (its fee) only (ycash6 `GetValueIn` −
/// `GetValueOut` with the Yugen terms).
pub fn with_leaf_value(
    tx: &zakura_chain::transaction::Transaction,
    value_balance: zakura_chain::value_balance::ValueBalance<zakura_chain::amount::NegativeAllowed>,
) -> Result<
    zakura_chain::value_balance::ValueBalance<zakura_chain::amount::NegativeAllowed>,
    zakura_chain::value_balance::ValueBalanceError,
> {
    value_balance
        + zakura_chain::value_balance::ValueBalance::from_transparent_amount(
            leaf_value_contribution(tx),
        )
}

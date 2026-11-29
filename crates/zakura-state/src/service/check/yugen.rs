//! The Yugen pool transition of a block on a non-finalized chain (kogany Yugen M5, package Y6;
//! M5-D4, M5-D5): computed over the parent fork's state, sequentially in block order, as the
//! Vault and YED transitions are (M24-15).

use std::sync::Arc;

use kogany_yugen::yugen_ref::bundle::Outpoint;
use zakura_chain::{parameters::Network, transparent};

use crate::{
    service::{
        finalized_state::{
            yugen::{block_transition, TransitionError, YugenCoinsRead},
            ZakuraDb,
        },
        non_finalized_state::{Chain, ChainYugenView, YugenDelta},
    },
    ContextuallyVerifiedBlock, ValidateContextError,
};

/// The parent fork's transparent state as a block's bundles read it (package Y8): the chain's
/// unspent coins over the finalized UTXO set, and the YED state after the chain's tip.
struct ChainCoins<'a> {
    chain: &'a Chain,
    db: &'a ZakuraDb,
}

impl YugenCoinsRead for ChainCoins<'_> {
    fn parent_utxo(&self, outpoint: &transparent::OutPoint) -> Option<transparent::OrderedUtxo> {
        if self.chain.spent_utxos.contains_key(outpoint) {
            return None;
        }
        match self.chain.created_utxos.get(outpoint) {
            Some(utxo) => Some(utxo.as_ref().clone()),
            None => self.db.utxo(outpoint),
        }
    }

    fn module_tracks(&self, outpoints: &[Outpoint]) -> Vec<bool> {
        let yed = crate::service::yed::chain_tip_yed_snapshot(self.chain, self.db);
        outpoints
            .iter()
            .map(|p| {
                yed.tracks(&kogany_vault::OutPoint {
                    txid: kogany_vault::Hash32(p.txid),
                    n: p.index,
                })
            })
            .collect()
    }
}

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
        &ChainCoins {
            chain: parent_chain,
            db,
        },
        parent.as_ref(),
        parent_root,
        &block.block,
        block.height,
        block.hash,
        &block.transaction_hashes,
        true,
    ) {
        Ok(transition) => {
            // ycash6 `MoneyDeltaRange(transparentValueDelta)`.
            let delta = transition.transparent_delta();
            if delta.unsigned_abs() > zakura_chain::amount::MAX_MONEY.unsigned_abs() {
                return Err(ValidateContextError::YugenRejected {
                    reason: "bad-transparent-value-delta-out-of-range".to_owned(),
                    height: block.height,
                    hash: block.hash,
                });
            }
            Ok(YugenDelta(
                transition.yugen.map(Arc::new),
                Arc::new(transition.bundles),
            ))
        }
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

/// kogany (Yugen M5, package Y8): the chain value pools' change by a block's bundles, the
/// record outputs created less the deposit coins spent (transparent; ycash6
/// `transparentValueDelta`).
pub fn bundle_value_pool_change(
    delta: &YugenDelta,
) -> zakura_chain::value_balance::ValueBalance<zakura_chain::amount::NegativeAllowed> {
    let sum = delta
        .1
        .iter()
        .fold(0i64, |acc, b| acc.saturating_add(b.transparent_delta));
    zakura_chain::value_balance::ValueBalance::from_transparent_amount(
        sum.try_into()
            .expect("the delta is checked to be within MAX_MONEY"),
    )
}

/// kogany (Yugen M5, package Y7): what a Yugen leaf gives to its transaction's value, ycash6's
/// `Transfer::TransparentDelta` (its value balance plus its fee): a withdrawal and the fee
/// count as inputs do (`GetShieldedValueIn`), a deposit beyond the fee as outputs do
/// (`GetValueOut`). Zero for any other transaction, and for a transfer that does not decode
/// or is out of range (the structural rules refuse it with ycashd's reason). A bundle gives the
/// sum of its transfers' fees (package Y8).
///
/// The amount adds to the transaction's *fee* only: the pool balance `B` is Yugen state, not a
/// chain value pool (M5-D5), so the chain value pools still move by the transparent inputs and
/// outputs alone.
pub fn leaf_value_contribution(
    tx: &zakura_chain::transaction::Transaction,
) -> zakura_chain::amount::Amount<zakura_chain::amount::NegativeAllowed> {
    let Some(field) = tx.yugen() else {
        return zakura_chain::amount::Amount::zero();
    };
    let value = if field.is_bundle() {
        // Package Y8, ycash6 `GetShieldedValueIn`: a bundle's transfers give their fees, as
        // inputs do; the fees of the transfers a block skips are taken back at the block.
        kogany_yugen::bundle::decode(&field.transfer)
            .ok()
            .and_then(|b| {
                b.records.iter().try_fold(0i64, |acc, r| {
                    acc.checked_add(i64::try_from(r.transfer.fee()).ok()?)
                })
            })
    } else {
        kogany_yugen::leaf::decode_transfer(&field.transfer)
            .ok()
            .and_then(|t| kogany_yugen::leaf::transparent_delta(&t))
    };
    value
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

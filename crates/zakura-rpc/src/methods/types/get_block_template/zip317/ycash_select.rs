//! Ycash: the template's transaction selection by ycashd's rules, in the place of the
//! ancestor-package selection of [`super`] (kogany's `qa/UPSTREAM_DECISIONS.md`): the vault and
//! YED filter, the Yugen run, no unpaid-action limit, no bytes left empty, a parent before its
//! child. A child of this module's file `zip317.rs`, for its limits.

use std::collections::{HashMap, HashSet};

use rand_10::{
    distr::{weighted::WeightedIndex, Distribution},
    rng as thread_rng,
};

use super::*;
use crate::methods::types::get_block_template::ycash;

/// [`select_mempool_transactions_filtered`] without a filter, for tests.
#[allow(dead_code)]
pub fn select_mempool_transactions(
    net: &Network,
    height: Height,
    miner_params: &MinerParams,
    nsm_value_balance: Option<Amount<amount::NonNegative>>,
    mempool_txs: Vec<VerifiedUnminedTx>,
    mempool_tx_deps: TransactionDependencies,
) -> Result<Vec<SelectedMempoolTx>, TransactionError> {
    select_mempool_transactions_filtered(
        net,
        height,
        miner_params,
        nsm_value_balance,
        mempool_txs,
        mempool_tx_deps,
        None,
    )
}

/// Selects mempool transactions for a block at `height`, by weighted random choice, with the
/// template filter `filter` (the vault and YED checks of ycashd's `TestForBlock`) asked about
/// each candidate that fits the limits.
#[allow(clippy::too_many_arguments, clippy::unwrap_in_result)]
pub fn select_mempool_transactions_filtered(
    net: &Network,
    height: Height,
    miner_params: &MinerParams,
    nsm_value_balance: Option<Amount<amount::NonNegative>>,
    mempool_txs: Vec<VerifiedUnminedTx>,
    mempool_tx_deps: TransactionDependencies,
    filter: Option<ycash::TemplateFilter>,
) -> Result<Vec<SelectedMempoolTx>, TransactionError> {
    let coinbase_resources =
        TransactionTemplate::coinbase_resource_usage(net, height, miner_params, nsm_value_balance)?;

    let tx_dependencies = mempool_tx_deps.dependencies();
    let (independent_mempool_txs, mut dependent_mempool_txs): (HashMap<_, _>, HashMap<_, _>) =
        mempool_txs
            .into_iter()
            .map(|tx| (tx.transaction.id().mined_id(), tx))
            .partition(|(tx_id, _tx)| !tx_dependencies.contains_key(tx_id));

    // Setup the transaction lists.
    let (mut conventional_fee_txs, mut low_fee_txs): (Vec<_>, Vec<_>) = independent_mempool_txs
        .into_values()
        .partition(VerifiedUnminedTx::pays_conventional_fee);

    let mut selected_txs = Vec::new();

    // Set up limit tracking.
    #[cfg_attr(not(feature = "yugen"), allow(unused_mut))]
    let mut filter = filter;
    let mut limits = BlockTemplateLimits::initial(net, height, coinbase_resources);
    // kogany (Yugen, template policy): the Yugen size tests start from the bytes reserved.
    #[cfg(feature = "yugen")]
    if let Some(filter) = filter.as_mut() {
        let reserved = MAX_BLOCK_BYTES
            .saturating_sub(u64::try_from(limits.remaining_bytes).unwrap_or_default());
        filter.reserve(
            reserved,
            MAX_BLOCK_SIGOPS.saturating_sub(limits.remaining_sigops),
        );
    }
    // Ycash: ycashd's `-blockunpaidactionlimit`, no limit by default (`SIZE_MAX`,
    // `ycash6` at `65cb4ae0f`, `src/zip317.h:42`, `src/miner.cpp:304,685-702`), where
    // Zakura's limit is 0: a transaction that pays the size-based Ycash relay fee but less
    // than the conventional fee, as a post-quantum owner spend whose large scriptSig counts
    // as many logical actions, is mined.
    limits.remaining_unpaid_actions = miner_params.block_unpaid_action_limit();
    let mut limits = YcashLimits { limits, filter };

    // > Repeat while there is any candidate transaction
    // > that pays at least the conventional fee:
    let mut conventional_fee_tx_weights = setup_fee_weighted_index(&conventional_fee_txs);

    while let Some(tx_weights) = conventional_fee_tx_weights {
        conventional_fee_tx_weights = checked_add_transaction_weighted_random(
            &mut conventional_fee_txs,
            &mut dependent_mempool_txs,
            tx_weights,
            &mut selected_txs,
            &mempool_tx_deps,
            &mut limits,
        );
    }

    // > Repeat while there is any candidate transaction:
    let mut low_fee_tx_weights = setup_fee_weighted_index(&low_fee_txs);

    while let Some(tx_weights) = low_fee_tx_weights {
        low_fee_tx_weights = checked_add_transaction_weighted_random(
            &mut low_fee_txs,
            &mut dependent_mempool_txs,
            tx_weights,
            &mut selected_txs,
            &mempool_tx_deps,
            &mut limits,
        );
    }

    Ok(selected_txs)
}

/// The block limits, with the sigops of the post-quantum signatures and the template filter.
struct YcashLimits {
    limits: BlockTemplateLimits,
    filter: Option<ycash::TemplateFilter>,
}

impl YcashLimits {
    /// [`BlockTemplateLimits::try_add`], then the vault and YED checks, as ycashd's
    /// `TestForBlock`. Leaves the limits unchanged if it returns `false`.
    fn try_add(&mut self, tx: &VerifiedUnminedTx) -> bool {
        // ycashd charges 20 per OP_CHECKPQSIG against the block's sigop limit.
        let pq_sigops = ycash::pq_sigops(tx);
        let mut limits = self.limits.clone();

        if tx.block_sigop_count().saturating_add(pq_sigops) > limits.remaining_sigops
            || !limits.try_add(tx)
        {
            tracing::debug!(
                txid = ?tx.transaction.id().mined_id(),
                size = tx.transaction.size(),
                tx_block_sigops = tx.block_sigop_count().saturating_add(pq_sigops),
                unpaid_actions = tx.unpaid_actions,
                "template: skipping a candidate over the block limits"
            );
            return false;
        }

        if self.filter.as_mut().is_some_and(|filter| !filter.keep(tx)) {
            return false;
        }

        limits.remaining_sigops -= pq_sigops;
        self.limits = limits;

        true
    }
}

/// Returns a fee-weighted index and the total weight of `transactions`.
///
/// Returns `None` if there are no transactions, or if the weights are invalid.
fn setup_fee_weighted_index(transactions: &[VerifiedUnminedTx]) -> Option<WeightedIndex<f32>> {
    if transactions.is_empty() {
        return None;
    }

    let tx_weights: Vec<f32> = transactions.iter().map(|tx| tx.fee_weight_ratio).collect();

    // Setup the transaction weights.
    WeightedIndex::new(tx_weights).ok()
}

/// Checks if every item in `candidate_tx_deps` is present in `selected_txs`.
///
/// Requires items in `selected_txs` to be unique to work correctly.
fn has_direct_dependencies(
    candidate_tx_deps: Option<&HashSet<transaction::Hash>>,
    selected_txs: &Vec<SelectedMempoolTx>,
) -> bool {
    let Some(deps) = candidate_tx_deps else {
        return true;
    };

    if selected_txs.len() < deps.len() {
        return false;
    }

    let mut num_available_deps = 0;
    for tx in selected_txs {
        #[cfg(test)]
        let (_, tx) = tx;
        if deps.contains(&tx.transaction.id().mined_id()) {
            num_available_deps += 1;
        } else {
            continue;
        }

        if num_available_deps == deps.len() {
            return true;
        }
    }

    false
}

/// Returns the depth of a transaction's dependencies in the block for a candidate
/// transaction with the provided dependencies.
#[cfg(test)]
fn dependencies_depth(
    dependent_tx_id: &transaction::Hash,
    mempool_tx_deps: &TransactionDependencies,
) -> InBlockTxDependenciesDepth {
    let mut current_level = 0;
    let mut current_level_deps = mempool_tx_deps.direct_dependencies(dependent_tx_id);
    while !current_level_deps.is_empty() {
        current_level += 1;
        current_level_deps = current_level_deps
            .iter()
            .flat_map(|dep_id| mempool_tx_deps.direct_dependencies(dep_id))
            .collect();
    }

    current_level
}

/// Chooses a random transaction from `txs` using the weighted index `tx_weights`,
/// and tries to add it to `selected_txs`.
///
/// If it fits in the supplied limits, adds it to `selected_txs`, and updates the limits.
///
/// Updates the weights of chosen transactions to zero, even if they weren't added,
/// so they can't be chosen again.
///
/// Returns the updated transaction weights.
/// If all transactions have been chosen, returns `None`.
// TODO: Refactor these arguments into a struct and this function into a method.
#[allow(clippy::too_many_arguments)]
fn checked_add_transaction_weighted_random(
    candidate_txs: &mut Vec<VerifiedUnminedTx>,
    dependent_txs: &mut HashMap<transaction::Hash, VerifiedUnminedTx>,
    tx_weights: WeightedIndex<f32>,
    selected_txs: &mut Vec<SelectedMempoolTx>,
    mempool_tx_deps: &TransactionDependencies,
    limits: &mut YcashLimits,
) -> Option<WeightedIndex<f32>> {
    // > Pick one of those transactions at random with probability in direct proportion
    // > to its weight_ratio, and remove it from the set of candidate transactions
    let (new_tx_weights, candidate_tx) =
        choose_transaction_weighted_random(candidate_txs, tx_weights);

    if !limits.try_add(&candidate_tx) {
        return new_tx_weights;
    }

    let tx_dependencies = mempool_tx_deps.dependencies();
    let selected_tx_id = &candidate_tx.transaction.id().mined_id();
    debug_assert!(
        !tx_dependencies.contains_key(selected_tx_id),
        "all candidate transactions should be independent"
    );

    #[cfg(not(test))]
    selected_txs.push(candidate_tx);

    #[cfg(test)]
    selected_txs.push((0, candidate_tx));

    // Try adding any dependent transactions if all of their dependencies have been selected.

    let mut current_level_dependents = mempool_tx_deps.direct_dependents(selected_tx_id);
    while !current_level_dependents.is_empty() {
        let mut next_level_dependents = HashSet::new();

        for dependent_tx_id in &current_level_dependents {
            // ## Note
            //
            // A necessary condition for adding the dependent tx is that it spends unmined outputs coming only from
            // the selected txs, which come from the mempool. If the tx also spends in-chain outputs, it won't
            // be added. This behavior is not specified by consensus rules and can be changed at any time,
            // meaning that such txs could be added.
            if has_direct_dependencies(tx_dependencies.get(dependent_tx_id), selected_txs) {
                let Some(candidate_tx) = dependent_txs.remove(dependent_tx_id) else {
                    continue;
                };

                // As ycashd's `CreateNewBlock` (ycash6 `src/miner.cpp`), a dependent is taken after
                // its parents whatever its fee: a child that pays only the Ycash floor (a YED
                // mint off an equivocation proof's change) is not dropped here.
                if !limits.try_add(&candidate_tx) {
                    continue;
                }

                #[cfg(not(test))]
                selected_txs.push(candidate_tx);

                #[cfg(test)]
                selected_txs.push((
                    dependencies_depth(dependent_tx_id, mempool_tx_deps),
                    candidate_tx,
                ));

                next_level_dependents.extend(mempool_tx_deps.direct_dependents(dependent_tx_id));
            }
        }

        current_level_dependents = next_level_dependents;
    }

    new_tx_weights
}

/// Chooses a random transaction from `candidate_txs` using the weighted index `weighted_index`,
/// and returns it with the weights of the others, or `None` if it was the last.
fn choose_transaction_weighted_random(
    candidate_txs: &mut Vec<VerifiedUnminedTx>,
    weighted_index: WeightedIndex<f32>,
) -> (Option<WeightedIndex<f32>>, VerifiedUnminedTx) {
    let candidate_position = weighted_index.sample(&mut thread_rng());
    let candidate_tx = candidate_txs.swap_remove(candidate_position);

    // The index is built again each time: a floating-point error in its sums could leave a chosen
    // transaction a small weight and choose it twice.
    (setup_fee_weighted_index(candidate_txs), candidate_tx)
}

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

/// The record of the best chain's block at `height` (the finalized state's without a
/// non-finalized chain); `None` below the activation height or above the tip (package Y11:
/// `yugen_getblockdata`, the `yugen` value pool of `getblock`).
pub fn best_block_record(
    best: Option<&Arc<Chain>>,
    db: &ZakuraDb,
    height: Height,
) -> Option<BlockRecord> {
    match best {
        Some(chain) => ChainYugenView { chain, db }.block_record(height),
        None => db.yugen_block_record(height),
    }
}

/// The height at which the best chain spent the nullifier `nf` (package Y11:
/// `gettransferstatus`).
pub fn best_nullifier_height(
    best: Option<&Arc<Chain>>,
    db: &ZakuraDb,
    nf: &kogany_yugen::state::Nullifier,
) -> Option<u32> {
    match best {
        Some(chain) => {
            kogany_yugen::state::PoolRead::nullifier_height(&ChainYugenView { chain, db }, nf)
        }
        None => db.yugen_nullifier_height(nf).map(|h| h.0),
    }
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

pub use crate::service::finalized_state::yugen::BundleCoins;

/// How the mempool's trial of a Yugen candidate at the next height ended (package Y9; ycash6
/// `PreCheckMempoolTx` and the state half of `CheckMempoolTx`'s `CoinsAtTip` and `Trial`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum YugenTrialOutcome {
    /// Not a Yugen transaction, or Yugen is not active at the next height.
    NotYugen,
    /// ycash6 `PreCheckMempoolTx`: an anchor that does not resolve on the chain
    /// (`bad-yugen-anchor`) or a nullifier the chain spent (`bad-yugen-nullifier-spent`); cheap,
    /// before any verification token.
    PreCheck(&'static str),
    /// A refusal by the pool rules at the tip (the leaf rules, a bundle's decisions,
    /// `bad-yugen-bundle-skips`).
    Refused(kogany_yugen::reject::Reject),
    /// The pool state could not take the candidate (node-local, never a verdict).
    NodeFault(String),
    /// The pool rules pass; the proofs are next.
    Pass {
        /// A leaf's anchor height and record (its proofs verify against it).
        leaf_anchor: Option<(u32, AnchorRecord)>,
        /// A bundle's decision (every record applied).
        bundle: Option<Box<BundleCoins>>,
    },
}

/// The response to [`ReadRequest::YugenMempoolTrial`](crate::ReadRequest::YugenMempoolTrial):
/// the best chain tip the trial ran on and its outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YugenMempoolTrial {
    /// The state's network (the proofs' context reads it).
    pub network: zakura_chain::parameters::Network,
    /// The best chain tip (`None`: an empty state).
    pub tip: Option<(Height, block::Hash)>,
    /// The outcome at the height after `tip`.
    pub outcome: YugenTrialOutcome,
}

/// The Yugen transfers of a transaction (a leaf's one, a bundle's records') and the anchor
/// slots it names (a leaf's, a bundle's table); `None` if it is not Yugen, `Some(Err)` if they
/// do not decode.
fn transfers_and_slots(
    tx: &zakura_chain::transaction::Transaction,
) -> Option<
    Result<
        (Vec<kogany_yugen::yugen_ref::transfer::Transfer>, Vec<u8>),
        kogany_yugen::reject::Reject,
    >,
> {
    let field = tx.yugen()?;
    Some(if field.is_bundle() {
        kogany_yugen::bundle::decode(&field.transfer).map(|b| {
            (
                b.records.into_iter().map(|r| r.transfer).collect(),
                b.anchors.iter().map(|a| a.slot).collect(),
            )
        })
    } else {
        kogany_yugen::leaf::decode_transfer(&field.transfer).map(|t| {
            let slot = t.anchor_slot;
            (vec![t], vec![slot])
        })
    })
}

/// The trial over one chain view (see [`mempool_trial`]).
#[allow(clippy::too_many_arguments)]
pub(crate) fn trial_over(
    network: &zakura_chain::parameters::Network,
    view: &impl crate::service::finalized_state::yugen::YugenChainRead,
    coins: &impl crate::service::finalized_state::yugen::YugenCoinsRead,
    pool_tip: Option<PoolTip>,
    anchor: impl Fn(Height) -> Option<AnchorRecord>,
    tip: (Height, block::Hash),
    tx: &Arc<zakura_chain::transaction::Transaction>,
) -> YugenTrialOutcome {
    use crate::service::finalized_state::yugen::{transactions_transition, TransitionError};
    use kogany_yugen::{envelope::resolve_anchor, reject::Reject};

    let (Some(activation), Ok(height)) = (network.yugen_activation_height(), tip.0.next()) else {
        return YugenTrialOutcome::NotYugen;
    };
    if height < activation {
        return YugenTrialOutcome::NotYugen;
    }
    let (transfers, slots) = match transfers_and_slots(tx) {
        None => return YugenTrialOutcome::NotYugen,
        Some(Err(reject)) => return YugenTrialOutcome::Refused(reject),
        Some(Ok(parts)) => parts,
    };
    // ycash6 `PreCheckMempoolTx`: the anchors, then the chain's nullifiers.
    let mut leaf_height = None;
    for slot in slots {
        match resolve_anchor(slot, height.0, activation.0)
            .filter(|ha| view.has_block_record(Height(*ha)))
        {
            Some(ha) => leaf_height = Some(ha),
            None => return YugenTrialOutcome::PreCheck("bad-yugen-anchor"),
        }
    }
    if transfers
        .iter()
        .flat_map(|t| t.nf.iter())
        .any(|nf| view.nullifier_height(nf).is_some())
    {
        return YugenTrialOutcome::PreCheck("bad-yugen-nullifier-spent");
    }
    let parent_root = pool_tip
        .as_ref()
        .and_then(|p| view.record(Height(p.height)).map(|r| r.root_after));
    let txid = tx.hash();
    let is_bundle = tx.yugen().is_some_and(|f| f.is_bundle());
    match transactions_transition(
        network,
        view,
        coins,
        pool_tip.as_ref(),
        parent_root,
        std::slice::from_ref(tx),
        height,
        // A trial's own block: no anchor reads its record (ycash6 `Trial`, review M-4).
        block::Hash([0; 32]),
        &[txid],
        true,
    ) {
        Ok(transition) if is_bundle => match transition.bundles.into_iter().next() {
            // ycash6: every transfer must apply in the pool.
            Some(bundle) if bundle.applied.iter().all(|a| *a) => YugenTrialOutcome::Pass {
                leaf_anchor: None,
                bundle: Some(Box::new(bundle)),
            },
            Some(_) => YugenTrialOutcome::Refused(Reject::consensus("bad-yugen-bundle-skips", 0)),
            None => YugenTrialOutcome::NodeFault("no bundle decision".to_owned()),
        },
        Ok(_) => match leaf_height.and_then(|ha| anchor(Height(ha)).map(|a| (ha, a))) {
            Some(leaf_anchor) => YugenTrialOutcome::Pass {
                leaf_anchor: Some(leaf_anchor),
                bundle: None,
            },
            None => YugenTrialOutcome::NodeFault("anchor record missing".to_owned()),
        },
        Err(TransitionError::Rejected(_, reject)) => YugenTrialOutcome::Refused(reject),
        Err(TransitionError::State(why)) => YugenTrialOutcome::NodeFault(why),
    }
}

/// kogany (Yugen M5, package Y9): the pool rules of a mempool candidate `tx` at the height
/// after the best chain tip.
///
/// Four-part check (AGENTS.md rule 4): ycashd checks a Yugen candidate's anchors and the
/// chain's nullifiers early (`PreCheckMempoolTx`), and its pool rules, a bundle's coins and
/// masks included, as a one-transaction block at the next height (`CoinsAtTip`, `Trial`),
/// refusing a bundle with any skip (ycash6 `src/yugen/state.cpp:1369-1551` at `upgrade/yugen`
/// `2e17f797b`). Zakura's mempool verifier reads no Yugen state. So the adaptation is the block
/// transition of package Y8 over the best chain, strict, for that one transaction; the proofs
/// follow in the caller (`zakura-consensus`). Rung: policy over the existing rules.
pub fn mempool_trial(
    network: &zakura_chain::parameters::Network,
    best: Option<&Arc<Chain>>,
    db: &ZakuraDb,
    tx: &Arc<zakura_chain::transaction::Transaction>,
) -> YugenMempoolTrial {
    use crate::service::{
        check::yugen::ChainCoins,
        finalized_state::yugen::{FinalizedCoins, FinalizedYugen},
    };
    let (tip, outcome) = match best {
        Some(chain) => {
            let view = ChainYugenView { chain, db };
            let tip = (
                chain.non_finalized_tip_height(),
                chain.non_finalized_tip_hash(),
            );
            let outcome = trial_over(
                network,
                &view,
                &ChainCoins { chain, db },
                view.tip(),
                |h| view.anchor(h),
                tip,
                tx,
            );
            (Some(tip), outcome)
        }
        None => match db.tip() {
            Some(tip) => (
                Some(tip),
                trial_over(
                    network,
                    &FinalizedYugen(db),
                    &FinalizedCoins(db),
                    db.yugen_tip(),
                    |h| db.yugen_anchor(h),
                    tip,
                    tx,
                ),
            ),
            None => (None, YugenTrialOutcome::NotYugen),
        },
    };
    YugenMempoolTrial {
        network: network.clone(),
        tip,
        outcome,
    }
}

/// kogany (Yugen M5, package Y10): the record run a template at the height after the best chain
/// tip owes its bundles' provers.
///
/// Four-part check (AGENTS.md rule 4): ycashd's `TemplateRecordRun` runs `Trial` over the
/// template's Yugen transactions as one block at the next height, with their sidecar, and
/// returns the run, or an empty run (logged) when the trial fails (ycash6
/// `src/yugen/state.cpp:1583-1606`, `src/miner.cpp:441-447` at `upgrade/yugen` `60b80b8ae`).
/// Zakura's template builder reads no Yugen state. So the adaptation is the same trial: the
/// Y8 transition over the best chain, strict, then the masked bundle rules, which give the run.
/// Rung: template policy over the existing rules.
pub fn template_run(
    network: &zakura_chain::parameters::Network,
    best: Option<&Arc<Chain>>,
    db: &ZakuraDb,
    transactions: &[Arc<zakura_chain::transaction::Transaction>],
    proofs: zakura_chain::block::YugenSidecar,
) -> Result<Vec<(Vec<u8>, u64)>, String> {
    use crate::service::{
        check::yugen::ChainCoins,
        finalized_state::yugen::{
            transactions_transition, FinalizedCoins, FinalizedYugen, TransitionError,
            YugenChainRead,
        },
    };
    let yugen: Vec<_> = transactions
        .iter()
        .filter(|tx| tx.is_yugen())
        .cloned()
        .collect();
    let Some(activation) = network.yugen_activation_height() else {
        return Ok(Vec::new());
    };
    let txids: Vec<_> = yugen.iter().map(|tx| tx.hash()).collect();
    let run = |tip: (Height, block::Hash),
               transition: Result<
        crate::service::finalized_state::yugen::BlockTransition,
        TransitionError,
    >| {
        let height = tip.0.next().map_err(|_| "no next height".to_owned())?;
        let transition = match transition {
            Ok(transition) => transition,
            Err(TransitionError::Rejected(_, reject)) => return Err(reject.reason.to_owned()),
            Err(TransitionError::State(why)) => return Err(why),
        };
        if transition.bundles.is_empty() {
            return Ok(Vec::new());
        }
        // The trial block: the template's Yugen transactions and their sidecar, no coinbase.
        let header = block::Header {
            version: 4,
            previous_block_hash: tip.1,
            merkle_root: zakura_chain::block::merkle::Root([0; 32]),
            commitment_bytes: zakura_chain::fmt::HexDebug([0; 32]),
            time: chrono::Utc::now(),
            difficulty_threshold: zakura_chain::work::difficulty::CompactDifficulty::from_le_bytes(
                [0; 4],
            ),
            nonce: zakura_chain::fmt::HexDebug([0; 32]),
            solution: zakura_chain::work::equihash::Solution::for_proposal(),
        };
        let trial = zakura_chain::block::Block {
            header: Arc::new(header),
            transactions: yugen.clone(),
            yugen_proofs: proofs.clone(),
        };
        crate::service::check::yugen::bundle_masked_rules_and_run(
            network,
            &trial,
            height,
            &transition.bundles,
        )
        .map(|(_skipped, run)| run)
        .map_err(|reject| reject.reason.to_owned())
    };
    match best {
        Some(chain) => {
            let view = ChainYugenView { chain, db };
            let coins = ChainCoins { chain, db };
            let tip = (
                chain.non_finalized_tip_height(),
                chain.non_finalized_tip_hash(),
            );
            let Ok(height) = tip.0.next() else {
                return Ok(Vec::new());
            };
            if height < activation {
                return Ok(Vec::new());
            }
            let pool_tip = view.tip();
            let parent_root = pool_tip
                .as_ref()
                .and_then(|p| view.record(Height(p.height)).map(|r| r.root_after));
            run(
                tip,
                transactions_transition(
                    network,
                    &view,
                    &coins,
                    pool_tip.as_ref(),
                    parent_root,
                    &yugen,
                    height,
                    block::Hash([0; 32]),
                    &txids,
                    true,
                ),
            )
        }
        None => {
            let Some(tip) = db.tip() else {
                return Ok(Vec::new());
            };
            let Ok(height) = tip.0.next() else {
                return Ok(Vec::new());
            };
            if height < activation {
                return Ok(Vec::new());
            }
            let view = FinalizedYugen(db);
            let pool_tip = db.yugen_tip();
            let parent_root = pool_tip.as_ref().and_then(|p| {
                db.yugen_block_record(Height(p.height))
                    .map(|r| r.root_after)
            });
            run(
                tip,
                transactions_transition(
                    network,
                    &view,
                    &FinalizedCoins(db),
                    pool_tip.as_ref(),
                    parent_root,
                    &yugen,
                    height,
                    block::Hash([0; 32]),
                    &txids,
                    true,
                ),
            )
        }
    }
}

/// kogany (Yugen M5, package Y10): what the template filter reads before selection (ycash6
/// `CreateNewBlock`'s `yugen::Current(chainparams).balance` and `StaleInPool(tx, nHeight, -1)`
/// per candidate, `src/miner.cpp:578-592`): the pool balance after the best chain tip and the
/// candidates that are stale at the next height, and each Yugen candidate's pool debit
/// (`PoolDebit`, the transfers' transparent delta).
pub fn template_filter_state(
    network: &zakura_chain::parameters::Network,
    best: Option<&Arc<Chain>>,
    db: &ZakuraDb,
    transactions: &[Arc<zakura_chain::transaction::Transaction>],
) -> (
    i64,
    Vec<zakura_chain::transaction::Hash>,
    Vec<(zakura_chain::transaction::Hash, i64)>,
) {
    let balance = match best {
        Some(chain) => ChainYugenView { chain, db }.tip().map_or(0, |t| t.balance),
        None => db.yugen_tip().map_or(0, |t| t.balance),
    };
    let debits = transactions
        .iter()
        .filter_map(|tx| match transfers_and_slots(tx) {
            Some(Ok((transfers, _))) => Some((tx.hash(), pool_debit(&transfers))),
            _ => None,
        })
        .collect();
    (
        balance,
        stale_in_pool(network, best, db, transactions, None),
        debits,
    )
}

/// ycash6 `PoolDebit`: what the transfers take from the pool (negative for a deposit).
fn pool_debit(transfers: &[kogany_yugen::yugen_ref::transfer::Transfer]) -> i64 {
    transfers.iter().fold(0i64, |acc, t| {
        acc.saturating_add(t.value_balance)
            .saturating_add(i64::try_from(t.fee()).unwrap_or(i64::MAX))
    })
}

/// ycash6 `StaleInPool` over one chain view (see [`stale_in_pool`]).
pub(crate) fn stale_over(
    network: &zakura_chain::parameters::Network,
    view: &impl crate::service::finalized_state::yugen::YugenChainRead,
    coins: &impl crate::service::finalized_state::yugen::YugenCoinsRead,
    balance: i64,
    next_height: Height,
    disconnected: Option<Height>,
    tx: &zakura_chain::transaction::Transaction,
) -> bool {
    use kogany_yugen::envelope::resolve_anchor;
    let Some(activation) = network.yugen_activation_height() else {
        return false;
    };
    let (transfers, slots) = match transfers_and_slots(tx) {
        None => return false,
        Some(Err(_)) => return true,
        Some(Ok(parts)) => parts,
    };
    if transfers.is_empty() {
        return true;
    }
    for slot in slots {
        let Some(ha) = resolve_anchor(slot, next_height.0, activation.0) else {
            return true;
        };
        // The anchor block left the chain.
        if disconnected.is_some_and(|d| ha >= d.0) {
            return true;
        }
    }
    if transfers
        .iter()
        .flat_map(|t| t.nf.iter())
        .any(|nf| view.nullifier_height(nf).is_some())
    {
        return true;
    }
    // §15.6 S2: a deposit whose coin the next block cannot spend would be skipped; N-D13: a
    // coinbase coin always is. K-1 hook (package YK1, ycash6 WP-1): a coin `LockedAt` the next
    // height is stale too.
    if let Some(field) = tx.yugen().filter(|f| f.is_bundle()) {
        let Ok(bundle) = kogany_yugen::bundle::decode(&field.transfer) else {
            return true;
        };
        for input in bundle.records.iter().flat_map(|r| r.vin.iter()) {
            let outpoint = crate::service::finalized_state::yugen::zakura_outpoint(&input.prevout);
            match coins.parent_utxo(&outpoint) {
                Some(utxo) if !utxo.utxo.from_coinbase => {}
                _ => return true,
            }
        }
    }
    // §13.3.2: after a reorganisation the pool may no longer hold what the transaction takes.
    let debit = pool_debit(&transfers);
    let after = balance.saturating_sub(debit);
    let is_bundle = tx.yugen().is_some_and(|f| f.is_bundle());
    let cap = kogany_yugen::caps::value_cap(next_height.0, activation.0);
    if !is_bundle && debit < 0 && u64::try_from(after).is_ok_and(|a| a > cap) {
        return true;
    }
    !(0..=kogany_yugen::params::MAX_MONEY).contains(&after)
}

/// kogany (Yugen M5, package Y9): the mempool's Yugen transactions the block after the best
/// chain tip cannot hold.
///
/// Four-part check (AGENTS.md rule 4): ycashd removes from its pool, on every connect, the
/// Yugen transactions whose anchor left the window, whose nullifier the chain spent, whose
/// deposit coin the next block cannot spend, or whose pool debit the turnstile or the cap no
/// longer allows; and on a disconnect those anchored at or above the disconnected height
/// (`removeYugenStale` with `StaleInPool`, ycash6 `src/yugen/state.cpp:1553-1581`,
/// `src/main.cpp:4941-5004` at `upgrade/yugen` `2e17f797b`). Zakura re-checks its mempool on a
/// `Grow` only for the vault rules (W6-c), and on a `Reset` re-verifies it. So the adaptation is
/// this rule over the best chain, asked by the mempool on both. Rung: policy only.
pub fn stale_in_pool(
    network: &zakura_chain::parameters::Network,
    best: Option<&Arc<Chain>>,
    db: &ZakuraDb,
    transactions: &[Arc<zakura_chain::transaction::Transaction>],
    disconnected: Option<Height>,
) -> Vec<zakura_chain::transaction::Hash> {
    use crate::service::{
        check::yugen::ChainCoins,
        finalized_state::yugen::{FinalizedCoins, FinalizedYugen},
    };
    let stale =
        |tip: Option<(Height, block::Hash)>,
         balance: i64,
         check: &dyn Fn(i64, Height, &zakura_chain::transaction::Transaction) -> bool| {
            let Some(next) = tip.and_then(|(h, _)| h.next().ok()) else {
                return Vec::new();
            };
            transactions
                .iter()
                .filter(|tx| check(balance, next, tx))
                .map(|tx| tx.hash())
                .collect()
        };
    match best {
        Some(chain) => {
            let view = ChainYugenView { chain, db };
            let coins = ChainCoins { chain, db };
            let balance = view.tip().map_or(0, |t| t.balance);
            stale(
                Some((
                    chain.non_finalized_tip_height(),
                    chain.non_finalized_tip_hash(),
                )),
                balance,
                &|b, next, tx| stale_over(network, &view, &coins, b, next, disconnected, tx),
            )
        }
        None => {
            let balance = db.yugen_tip().map_or(0, |t| t.balance);
            stale(db.tip(), balance, &|b, next, tx| {
                stale_over(
                    network,
                    &FinalizedYugen(db),
                    &FinalizedCoins(db),
                    b,
                    next,
                    disconnected,
                    tx,
                )
            })
        }
    }
}

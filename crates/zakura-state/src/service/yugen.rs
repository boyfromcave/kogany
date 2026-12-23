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

/// What one read of the state finds for an anchor on the chain through a parent block
/// ([`yugen_anchor_by_parent`]). The parent's presence and the anchor are one answer: a caller
/// never learns them from two reads the parent could commit between.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum YugenAnchorRead {
    /// The parent is on no non-finalized chain and is not the finalized tip (not committed
    /// yet, or left behind): nothing is known about its chain's anchors.
    ParentUnknown,
    /// The parent is known and its chain holds no anchor at the height (above the parent, or
    /// no anchor height).
    NoAnchor,
    /// The anchor on the parent's chain.
    Anchor(AnchorRecord),
}

/// The anchor at `height` on the chain through `parent_hash` (a block of a non-finalized chain
/// or the finalized tip), for a block or a transaction built on `parent_hash`.
pub fn yugen_anchor_by_parent<'a>(
    chains: impl IntoIterator<Item = &'a Arc<Chain>>,
    db: &ZakuraDb,
    parent_hash: block::Hash,
    height: Height,
) -> YugenAnchorRead {
    let found = |anchor: Option<AnchorRecord>| {
        anchor.map_or(YugenAnchorRead::NoAnchor, YugenAnchorRead::Anchor)
    };
    for chain in chains {
        let Some(parent) = chain.height_by_hash(parent_hash) else {
            continue;
        };
        return found(
            (height <= parent)
                .then(|| ChainYugenView { chain, db }.anchor(height))
                .flatten(),
        );
    }
    match db.tip() {
        Some((tip, tip_hash)) if tip_hash == parent_hash => {
            found((height <= tip).then(|| db.yugen_anchor(height)).flatten())
        }
        _ => YugenAnchorRead::ParentUnknown,
    }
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
        std::iter::once(tx.as_ref()),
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

/// kogany (Yugen, template policy): what a template's coinbase at the height after the best
/// chain tip owes for its Yugen transactions (ycash6 `yugen::CoinbaseTail`): the record run
/// (§13.3.12 CB-1) and the fees it may not claim, those of the bundled transfers the block
/// skips (§15.6 S1 to S3), which validation takes off the coinbase limit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct YugenTemplateTail {
    /// The record run (script, value), the coinbase's last outputs.
    pub run: Vec<(Vec<u8>, u64)>,
    /// The skipped bundled transfers' fees (ycashd `withheldFees`).
    pub withheld_fees: u64,
    /// The same fees by bundle, for the bundles that have any (ycashd `withheldByTx`): a
    /// bundle's fee in a template is its mempool fee less these.
    pub withheld_by_tx: Vec<(zakura_chain::transaction::Hash, u64)>,
    /// The template transactions left out because the trial failed with them in (only when the
    /// request asked to leave them out): the refused Yugen transaction, or every Yugen
    /// transaction, each time with every transaction spending from one.
    pub left_out: Vec<zakura_chain::transaction::Hash>,
}

impl YugenTemplateTail {
    /// The run's total, in zatoshi (`None` beyond 64 bits).
    pub fn run_total(&self) -> Option<u64> {
        self.run
            .iter()
            .try_fold(0u64, |acc, (_, v)| acc.checked_add(*v))
    }
}

/// kogany (Yugen, template policy): the template transactions that leave with `drop` (ycash6
/// `BlockAssembler::RemoveFromTemplate`): those named, and transitively every transaction that
/// spends from one, by an input of its own or by a bundled deposit's input.
pub fn template_leaving(
    transactions: &[Arc<zakura_chain::transaction::Transaction>],
    drop: impl IntoIterator<Item = zakura_chain::transaction::Hash>,
) -> std::collections::HashSet<zakura_chain::transaction::Hash> {
    let mut out: std::collections::HashSet<_> = drop.into_iter().collect();
    loop {
        let before = out.len();
        for tx in transactions {
            let txid = tx.hash();
            if out.contains(&txid) {
                continue;
            }
            let mut spends = tx
                .inputs()
                .iter()
                .filter_map(|input| input.outpoint())
                .any(|outpoint| out.contains(&outpoint.hash));
            if let Some(field) = tx.yugen().filter(|f| f.is_bundle()) {
                if let Ok(bundle) = kogany_yugen::bundle::decode(&field.transfer) {
                    spends = spends
                        || bundle.records.iter().flat_map(|r| r.vin.iter()).any(|i| {
                            out.contains(&zakura_chain::transaction::Hash(i.prevout.txid))
                        });
                }
            }
            if spends {
                out.insert(txid);
            }
        }
        if out.len() == before {
            return out;
        }
    }
}

/// kogany (Yugen, template policy): the coinbase tail of a template's `transactions` at the
/// height after the best chain tip (ycash6 `TemplateCoinbaseTail`, and with `leave_out`
/// `BlockAssembler::YugenTemplateTail`, `b5/free-movement` `007870cf7`).
///
/// The Yugen transactions are tried as one block. `Err(reason)`: the trial failed and no
/// coinbase over these transactions is valid (`reason` is the reject reason, or
/// `yugen-state: <detail>`). With `leave_out` a failed trial does not end the call: the
/// transaction a verdict named leaves the template (each at most once); for a failure that
/// names none (a refusal of the block as a whole: W5, the run count; a fault), the bundle
/// selected last leaves, twice at most, and only then every Yugen transaction (ycash6
/// `YugenTemplateTail`, second fix pass: a culprit, never "all of them" first); each time
/// with every transaction spending from a removed one, and the trial runs again; the tail
/// lists them in `left_out`. Nothing is remembered between calls.
pub fn template_tail(
    network: &zakura_chain::parameters::Network,
    best: Option<&Arc<Chain>>,
    db: &ZakuraDb,
    transactions: &[Arc<zakura_chain::transaction::Transaction>],
    proofs: zakura_chain::block::YugenSidecar,
    leave_out: bool,
) -> Result<YugenTemplateTail, String> {
    template_tail_with(transactions, proofs, leave_out, |kept, sidecar| {
        template_trial(network, best, db, kept, sidecar)
    })
}

/// [`template_tail`] over `trial`, the trial of a set of template transactions as one block.
pub(crate) fn template_tail_with(
    transactions: &[Arc<zakura_chain::transaction::Transaction>],
    proofs: zakura_chain::block::YugenSidecar,
    leave_out: bool,
    trial: impl Fn(
        &[Arc<zakura_chain::transaction::Transaction>],
        zakura_chain::block::YugenSidecar,
    ) -> Result<TrialTail, TrialFailure>,
) -> Result<YugenTemplateTail, String> {
    let mut kept: Vec<_> = transactions.to_vec();
    // A verdict names a transaction of the trial, Yugen or not (a plain one that spends a
    // coin a bundle's deposit took); each is named at most once.
    let named_max = kept.len();
    let mut left_out = Vec::new();
    let mut tries = 0usize;
    let mut unnamed = 0usize;
    loop {
        let entries = proofs
            .entries
            .iter()
            .filter(|e| kept.iter().any(|tx| tx.hash() == e.txid))
            .cloned()
            .collect();
        let sidecar = zakura_chain::block::YugenSidecar { entries };
        let (reason, refused) = match trial(&kept, sidecar) {
            Ok((run, withheld_fees, withheld_by_tx)) => {
                return Ok(YugenTemplateTail {
                    run,
                    withheld_fees,
                    withheld_by_tx,
                    left_out,
                })
            }
            Err(failed) => failed,
        };
        tracing::info!(%reason, ?refused, "yugen: template trial failed");
        if !leave_out {
            return Err(reason);
        }
        let last_bundle = kept.iter().rev().find(|tx| tx.is_yugen_bundle());
        let drop: Vec<_> = match (refused, last_bundle) {
            (Some(txid), _) if tries < named_max => vec![txid],
            (None, Some(bundle)) if unnamed < 2 => {
                unnamed = unnamed.saturating_add(1);
                vec![bundle.hash()]
            }
            _ => kept
                .iter()
                .filter(|tx| tx.is_yugen())
                .map(|tx| tx.hash())
                .collect(),
        };
        let leaving = template_leaving(&kept, drop);
        let before = kept.len();
        kept.retain(|tx| !leaving.contains(&tx.hash()));
        if kept.len() == before {
            // No transaction is left to remove: the failure is not theirs.
            return Err(reason);
        }
        left_out.extend(leaving);
        tries = tries.saturating_add(1);
    }
}

/// kogany (Yugen M5, package Y10): the record run a template at the height after the best chain
/// tip owes its bundles' provers, and the skipped bundled transfers' fees; or why the trial
/// failed, with the transaction a verdict named.
///
/// Four-part check (AGENTS.md rule 4): ycashd's `TemplateRecordRun` runs `Trial` over the
/// template's Yugen transactions as one block at the next height, with their sidecar, and
/// returns the run, or an empty run (logged) when the trial fails (ycash6
/// `src/yugen/state.cpp:1583-1606`, `src/miner.cpp:441-447` at `upgrade/yugen` `60b80b8ae`).
/// Zakura's template builder reads no Yugen state. So the adaptation is the same trial: the
/// Y8 transition over the best chain, strict, then the masked bundle rules, which give the run.
/// Rung: template policy over the existing rules.
fn template_trial(
    network: &zakura_chain::parameters::Network,
    best: Option<&Arc<Chain>>,
    db: &ZakuraDb,
    transactions: &[Arc<zakura_chain::transaction::Transaction>],
    proofs: zakura_chain::block::YugenSidecar,
) -> Result<TrialTail, TrialFailure> {
    use crate::service::{
        check::yugen::ChainCoins,
        finalized_state::yugen::{FinalizedCoins, FinalizedYugen, YugenChainRead},
    };
    match best {
        Some(chain) => {
            let view = ChainYugenView { chain, db };
            let tip = (
                chain.non_finalized_tip_height(),
                chain.non_finalized_tip_hash(),
            );
            let pool_tip = view.tip();
            let parent_root = pool_tip
                .as_ref()
                .and_then(|p| view.record(Height(p.height)).map(|r| r.root_after));
            template_trial_over(
                network,
                &view,
                &ChainCoins { chain, db },
                pool_tip.as_ref(),
                parent_root,
                tip,
                transactions,
                proofs,
            )
        }
        None => {
            let Some(tip) = db.tip() else {
                return Ok((Vec::new(), 0, Vec::new()));
            };
            let pool_tip = db.yugen_tip();
            let parent_root = pool_tip.as_ref().and_then(|p| {
                db.yugen_block_record(Height(p.height))
                    .map(|r| r.root_after)
            });
            template_trial_over(
                network,
                &FinalizedYugen(db),
                &FinalizedCoins(db),
                pool_tip.as_ref(),
                parent_root,
                tip,
                transactions,
                proofs,
            )
        }
    }
}

/// A passed trial: the record run, the skipped bundled transfers' fees and those fees by bundle.
type TrialTail = (
    Vec<(Vec<u8>, u64)>,
    u64,
    Vec<(zakura_chain::transaction::Hash, u64)>,
);
/// A failed trial: the reason, and the transaction a verdict named.
type TrialFailure = (String, Option<zakura_chain::transaction::Hash>);

/// [`template_trial`] over one chain view whose tip is `tip` (its pool state `pool_tip`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn template_trial_over(
    network: &zakura_chain::parameters::Network,
    view: &impl crate::service::finalized_state::yugen::YugenChainRead,
    coins: &impl crate::service::finalized_state::yugen::YugenCoinsRead,
    pool_tip: Option<&kogany_yugen::state::PoolTip>,
    parent_root: Option<kogany_yugen::state::Root>,
    tip: (Height, block::Hash),
    transactions: &[Arc<zakura_chain::transaction::Transaction>],
    proofs: zakura_chain::block::YugenSidecar,
) -> Result<TrialTail, TrialFailure> {
    use crate::service::finalized_state::yugen::{transactions_transition, TransitionError};
    let Some(activation) = network.yugen_activation_height() else {
        return Ok((Vec::new(), 0, Vec::new()));
    };
    let Ok(height) = tip.0.next() else {
        return Ok((Vec::new(), 0, Vec::new()));
    };
    if !transactions.iter().any(|tx| tx.is_yugen()) || height < activation {
        return Ok((Vec::new(), 0, Vec::new()));
    }
    // Every template transaction, in template order, Yugen or not: a plain transaction's
    // inputs decide a later bundle's deposits (S2) and may not spend a coin an earlier
    // bundle's deposit took, exactly as in the block (ycashd `TestBlockValidity` over the
    // assembled block).
    let txids: Vec<_> = transactions.iter().map(|tx| tx.hash()).collect();
    let transition = match transactions_transition(
        network,
        view,
        coins,
        pool_tip,
        parent_root,
        transactions.iter().map(Arc::as_ref),
        height,
        block::Hash([0; 32]),
        &txids,
        true,
    ) {
        Ok(transition) => transition,
        // A refusal names its transaction only when it is a verdict on it.
        Err(TransitionError::Rejected(txid, reject)) => {
            return Err((
                reject.reason.to_owned(),
                reject.is_verdict().then_some(txid),
            ))
        }
        Err(TransitionError::State(why)) => return Err((format!("yugen-state: {why}"), None)),
    };
    if transition.bundles.is_empty() {
        return Ok((Vec::new(), 0, Vec::new()));
    }
    let withheld_by_tx = transition
        .bundles
        .iter()
        .filter(|b| b.skipped_fees > 0)
        .map(|b| (b.txid, b.skipped_fees))
        .collect();
    // The trial block: the template's transactions and their sidecar, no coinbase.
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
        transactions: transactions.to_vec(),
        yugen_proofs: proofs,
    };
    crate::service::check::yugen::bundle_masked_rules_and_run(
        network,
        &trial,
        height,
        &transition.bundles,
    )
    // The skipped transfers' fees are in their transactions' fees but not the block's
    // (validation takes them off the coinbase limit), so the template withholds them.
    .map(|(skipped, run)| (run, skipped, withheld_by_tx))
    .map_err(|reject| (reject.reason.to_owned(), None))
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
    // §13.3.6: a deposit (value balance below 0, whatever its fee) that would take the pool
    // above the cap of the next height, the transaction's transfers taken in order from the
    // pool balance at the tip: a leaf's makes the block invalid, a bundle's would be skipped
    // (S3), so neither is kept (ycash6 `StaleInPool`, review M-2).
    let cap = network.yugen_pool_cap(next_height);
    let mut running = balance;
    for t in &transfers {
        running = running.saturating_sub(pool_debit(std::slice::from_ref(t)));
        if t.value_balance < 0 && running > cap {
            return true;
        }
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
         pool: Option<i64>,
         check: &dyn Fn(i64, Height, &zakura_chain::transaction::Transaction) -> bool| {
            let Some(next) = tip.and_then(|(h, _)| h.next().ok()) else {
                return Vec::new();
            };
            // A tip at or above activation without a pool state: the state is unavailable,
            // and nothing is judged stale against an empty one (it would evict every
            // withdrawal; ycash6 `StaleInPool`, second fix pass B-4). Below activation the
            // pool is empty by definition.
            let active_at_tip = tip.is_some_and(|(h, _)| network.is_yugen_active(h));
            let balance = match pool {
                Some(balance) => balance,
                None if active_at_tip => return Vec::new(),
                None => 0,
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
            let balance = view.tip().map(|t| t.balance);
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
            let balance = db.yugen_tip().map(|t| t.balance);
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

// ---- node faults ---------------------------------------------------------------------------

/// ycash6 `HELPER_RETRIES_MAX`: the failures of one block body after which the node's reason
/// is [`VERIFIER_GAVE_UP`].
pub const NODE_FAULT_TRIES_MAX: u32 = 5;
/// ycash6's reason once a body failed [`NODE_FAULT_TRIES_MAX`] times on this node.
pub const VERIFIER_GAVE_UP: &str = "yugen-verifier-gave-up";
/// The bodies whose failures are remembered (ycash6 `BoundedMap(1000)`).
const NODE_FAULT_BODIES_MAX: usize = 1000;

/// ycash6 `HELPER_GIVEUP_SECONDS`: how long a body that failed [`NODE_FAULT_TRIES_MAX`] times
/// keeps the reason [`VERIFIER_GAVE_UP`]; a failure after that starts a new count.
pub const NODE_FAULT_GIVE_UP: std::time::Duration = std::time::Duration::from_secs(600);

/// A body's failures on this node: their number, and when it reached the limit.
type NodeFaults = std::collections::HashMap<[u8; 32], (u32, Option<std::time::Instant>)>;

fn node_faults() -> std::sync::MutexGuard<'static, NodeFaults> {
    static FAULTS: std::sync::OnceLock<std::sync::Mutex<NodeFaults>> = std::sync::OnceLock::new();
    FAULTS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What identifies a block body for the fault count: the block hash and every byte of the
/// block no hash covers, its proof sidecar and its leaves' proofs. Two deliveries of one block
/// hash with other proof bytes are two bodies: a failure of one never counts against the other.
pub fn yugen_body_key(hash: block::Hash, block: &zakura_chain::block::BlockRef) -> [u8; 32] {
    use std::io::Write;
    use zakura_chain::serialization::ZcashSerialize;
    let mut w = zakura_chain::serialization::sha256d::Writer::default();
    let mut put = |bytes: &[u8]| {
        // Length-prefixed, so two byte strings never run together.
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        w.write_all(&len.to_le_bytes())
            .and_then(|()| w.write_all(bytes))
            .expect("hashing never fails")
    };
    put(&hash.0);
    put(&block
        .yugen_proofs()
        .zcash_serialize_to_vec()
        .expect("serializing to a vector never fails"));
    for field in block.transactions().filter_map(|tx| tx.yugen()) {
        put(&field.proof_a);
        put(&field.proof_b);
    }
    w.finish()
}

/// kogany (Yugen; ycash6 `yugen::NodeFault`, addendum A-2): counts a failure of this node to
/// judge the block body `body` and returns the reject reason, `yugen-verifier-failed` or,
/// from the [`NODE_FAULT_TRIES_MAX`]th failure of that body, `yugen-verifier-gave-up`.
///
/// Never a verdict: the caller's error stays unscored and retryable, the block is not marked
/// invalid, and no peer is scored. The count is per body and in memory: another delivery of
/// the same block hash starts at zero, a restart forgets every count, and a body that
/// connects is forgotten ([`yugen_node_fault_cleared`]). A body that reached the limit keeps
/// `yugen-verifier-gave-up` for [`NODE_FAULT_GIVE_UP`] and then starts a new count (ycash6
/// pauses the block's requests for that time, second fix pass B-3). Whether the body is
/// asked for again is the block sync's retry policy, which this count does not replace.
pub fn yugen_node_fault(body: [u8; 32]) -> &'static str {
    yugen_node_fault_at(body, std::time::Instant::now())
}

/// [`yugen_node_fault`] at the time `now`.
pub(crate) fn yugen_node_fault_at(body: [u8; 32], now: std::time::Instant) -> &'static str {
    let mut faults = node_faults();
    if faults.len() >= NODE_FAULT_BODIES_MAX && !faults.contains_key(&body) {
        faults.clear();
    }
    let (n, gave_up) = faults.entry(body).or_insert((0, None));
    if gave_up.is_some_and(|at| now.saturating_duration_since(at) >= NODE_FAULT_GIVE_UP) {
        (*n, *gave_up) = (0, None);
    }
    *n = n.saturating_add(1);
    if *n >= NODE_FAULT_TRIES_MAX {
        gave_up.get_or_insert(now);
        VERIFIER_GAVE_UP
    } else {
        kogany_yugen::verify::VERIFIER_FAILED
    }
}

/// The body `body` passed its Yugen checks: its failures are forgotten.
pub fn yugen_node_fault_cleared(body: &[u8; 32]) {
    node_faults().remove(body);
}

static TEST_CONNECT_FAULTS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// TEST ONLY, regtest (ycash6 `-yugentestfault=coins:<n>`): the next `n` blocks at or above
/// Yugen's activation find the pool state unavailable when their Yugen transition is computed.
/// The node's `yugen.test_connect_faults` sets it; it is read on a regtest network only.
pub fn set_yugen_test_connect_faults(n: u32) {
    TEST_CONNECT_FAULTS.store(n, std::sync::atomic::Ordering::SeqCst);
}

/// Takes one of the test faults, if any is left and `network` is a regtest.
pub(crate) fn take_yugen_test_connect_fault(network: &zakura_chain::parameters::Network) -> bool {
    use std::sync::atomic::Ordering::SeqCst;
    network.is_regtest()
        && TEST_CONNECT_FAULTS
            .try_update(SeqCst, SeqCst, |n| n.checked_sub(1))
            .is_ok()
}

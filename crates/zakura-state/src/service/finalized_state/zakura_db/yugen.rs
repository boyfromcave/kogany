//! The Yugen pool state in the finalized database (kogany Yugen M5, package Y6; plan §2.7,
//! M5-D5, mapping M5-I7).
//!
//! ycash6 keeps `PoolState` in memory and in `<datadir>/yugen/state.dat`, replays blocks when
//! the file is missing, and undoes a block from its `BlockRecord`. Here the state is column
//! families written in the block's batch, computed in the write path itself
//! ([`DiskWriteBatch::prepare_yugen_batch`]) so checkpoint and contextually verified commits share
//! it (M24-13); there is no finalized undo, and the offline `rollback` refuses to cross the
//! Yugen activation height (K-14).
//!
//! | column family | key | value |
//! |---|---|---|
//! | `yugen_pool` | `"tip"` | [`PoolTip`]: height, hash, frontier, `B` (tagged; K-1 fields join it) |
//! | `yugen_block` | height (BE32) | [`BlockRecord`] (tagged) |
//! | `yugen_anchor` | grid height (BE32) | [`AnchorRecord`] |
//! | `yugen_nullifier` | nullifier | height (BE32) |
//! | `yugen_commitment` | position (BE64; cm* at 0) | commitment |
//! | `yugen_proofs` | block hash | the block's proof sidecar (wire form) |

use std::collections::{HashMap, HashSet};

use kogany_yugen::{
    bundle::{
        decide, decode as decode_bundle, record_outputs, Coin, DecideError, DepositCoins,
        ModuleAnswer,
    },
    leaf::decode_transfer,
    reject::Reject,
    state::{
        AnchorRecord, BlockRecord, BundleApplyError, Nullifier, PoolRead, PoolTip, Root,
        Transition, YugenBlock,
    },
    yugen_ref::bundle::Outpoint,
};
use zakura_chain::{
    amount::Amount,
    block::{self, BlockRef, Height, YugenSidecar},
    parameters::Network,
    serialization::{ZcashDeserialize, ZcashSerialize},
    transaction, transparent,
};

use crate::{
    request::FinalizedBlock,
    service::finalized_state::{
        disk_db::DiskWriteBatch, disk_format::RawBytes, zakura_db::ZakuraDb, TypedColumnFamily,
    },
};

/// The pool tip.
pub const YUGEN_POOL: &str = "yugen_pool";
/// The per-block records.
pub const YUGEN_BLOCK: &str = "yugen_block";
/// The anchors.
pub const YUGEN_ANCHOR: &str = "yugen_anchor";
/// The nullifier set.
pub const YUGEN_NULLIFIER: &str = "yugen_nullifier";
/// The note commitments in tree order.
pub const YUGEN_COMMITMENT: &str = "yugen_commitment";
/// The blocks' proof sidecars.
pub const YUGEN_PROOFS: &str = "yugen_proofs";

/// Every Yugen column family.
pub const YUGEN_COLUMN_FAMILIES: [&str; 6] = [
    YUGEN_POOL,
    YUGEN_BLOCK,
    YUGEN_ANCHOR,
    YUGEN_NULLIFIER,
    YUGEN_COMMITMENT,
    YUGEN_PROOFS,
];

const TIP_KEY: &[u8] = b"tip";

type YugenCf<'cf> = TypedColumnFamily<'cf, RawBytes, RawBytes>;

fn raw(bytes: impl Into<Vec<u8>>) -> RawBytes {
    RawBytes::new_raw_bytes(bytes.into())
}

/// One bundle's coin movements where it stands in its block (ycash6 `ConnectBundleCoins`,
/// package Y8; mapping rows B6, "coins move at the bundle's place").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleCoins {
    /// The bundle's txid.
    pub txid: transaction::Hash,
    /// Its index in the block.
    pub tx_index: usize,
    /// The applied mask (B9), one flag a record.
    pub applied: Vec<bool>,
    /// The resolved anchor heights, in table order (the bundle verifier's input, B5).
    pub anchor_heights: Vec<u32>,
    /// The record outputs created at the bundle's txid, indexed across every record in list
    /// order; a skipped record's indices are not created (§15.5).
    pub created: Vec<(transparent::OutPoint, transparent::OrderedUtxo)>,
    /// The coins the applied deposits spent, in record and input order, with the deposit
    /// input's `scriptSig`.
    pub spent: Vec<(transparent::OutPoint, transparent::OrderedUtxo, Vec<u8>)>,
    /// The fees of the skipped transfers (ycash6 `skippedFees`: not fees of the block).
    pub skipped_fees: u64,
    /// The transparent value the bundle moves: record outputs created less coins spent.
    pub transparent_delta: i64,
}

/// A block's Yugen transition and its bundles' coin movements.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockTransition {
    /// The pool transition (`None` below activation).
    pub yugen: Option<YugenBlock>,
    /// The bundles' coin movements, in block order.
    pub bundles: Vec<BundleCoins>,
    /// The transfers not applied (the total write path only).
    pub skipped: Vec<(transaction::Hash, Reject)>,
}

impl BlockTransition {
    /// The transparent value the block's bundles move (ycash6 `transparentValueDelta`).
    pub fn transparent_delta(&self) -> i64 {
        self.bundles
            .iter()
            .fold(0i64, |acc, b| acc.saturating_add(b.transparent_delta))
    }
}

/// What a block's bundles read of the transparent state (package Y8): the parent chain's
/// unspent coins, and the YED module's answer (N-D12), always known here (M5-D9).
pub(crate) trait YugenCoinsRead {
    /// The parent chain's unspent coin at `outpoint` (the block's own coins are not asked).
    fn parent_utxo(&self, outpoint: &transparent::OutPoint) -> Option<transparent::OrderedUtxo>;
    /// One flag per outpoint: does the YED module track it after the parent?
    fn module_tracks(&self, outpoints: &[Outpoint]) -> Vec<bool>;
}

/// No coins and no module: a test of the leaf rules.
#[cfg(test)]
pub(crate) struct NoCoins;

#[cfg(test)]
impl YugenCoinsRead for NoCoins {
    fn parent_utxo(&self, _: &transparent::OutPoint) -> Option<transparent::OrderedUtxo> {
        None
    }
    fn module_tracks(&self, outpoints: &[Outpoint]) -> Vec<bool> {
        vec![false; outpoints.len()]
    }
}

/// The Yugen outpoint as Zakura's (both carry the txid in internal byte order).
pub(crate) fn zakura_outpoint(p: &Outpoint) -> transparent::OutPoint {
    transparent::OutPoint {
        hash: transaction::Hash(p.txid),
        index: p.index,
    }
}

/// ycash6 `BundleFailure`'s N-D12 shapes: a record output the vault primitive or the YED module
/// would read (an act, a V- or an I-shaped script, malformed or not).
fn reads_output(script: &[u8]) -> bool {
    use kogany_vault::template::{match_intent, match_vault, Shape};
    kogany_vault::act::is_act_output(script)
        || !matches!(match_vault(script), Shape::NotTemplate)
        || !matches!(match_intent(script), Shape::NotTemplate)
}

/// ycashd's `CScript::IsUnspendable` (`src/script/script.h`): the script begins with
/// `OP_RETURN` (0x6a) or is longer than `MAX_SCRIPT_SIZE` (10,000 bytes). ycashd's coins view
/// never holds such an output (`CCoins::FromTx` and the record outputs of a bundle both end in
/// `ClearUnspendable`), so a bundled deposit naming one names a missing coin there.
fn provably_unspendable(script: &[u8]) -> bool {
    const OP_RETURN: u8 = 0x6a;
    const MAX_SCRIPT_SIZE: usize = 10_000;
    script.first() == Some(&OP_RETURN) || script.len() > MAX_SCRIPT_SIZE
}

/// The coins a deposit may spend where the bundle stands: the parent chain's, less those the
/// block's earlier transactions and bundles spent. A coin the block created is missing here,
/// an S2 skip either way (ycash6 skips a coin of this block whatever it is). A provably
/// unspendable output is missing too ([`provably_unspendable`]): Zakura's UTXO set keeps
/// every output, ycashd's keeps none of those, and S2 must decide alike on both.
struct AtBundle<'a, C> {
    coins: &'a C,
    spent: &'a HashSet<transparent::OutPoint>,
}

impl<C: YugenCoinsRead> DepositCoins for AtBundle<'_, C> {
    fn coin(&self, p: &Outpoint) -> Option<Coin> {
        let outpoint = zakura_outpoint(p);
        if self.spent.contains(&outpoint) {
            return None;
        }
        let utxo = self.coins.parent_utxo(&outpoint)?.utxo;
        if provably_unspendable(utxo.output.lock_script.as_raw_bytes()) {
            return None;
        }
        Some(Coin {
            value: u64::try_from(i64::from(utxo.output.value)).ok()?,
            script: utxo.output.lock_script.as_raw_bytes().to_vec(),
            height: utxo.height.0,
            coinbase: utxo.from_coinbase,
        })
    }
}

/// One bundle at its place in the block: ycash6 `ConnectBundleCoins` ([`decide`]) then
/// `ApplyBlockInner`'s bundle rules ([`Transition::apply_bundle`]), all or nothing.
#[allow(clippy::too_many_arguments)]
fn connect_bundle(
    t: &mut Transition,
    view: &impl YugenChainRead,
    coins: &impl YugenCoinsRead,
    spent_in_block: &HashSet<transparent::OutPoint>,
    transfer: &[u8],
    txid: transaction::Hash,
    tx_index: usize,
    height: Height,
    mined_below: &mut Option<HashMap<[u8; 32], u32>>,
    activation: Height,
    earlier_in_block: bool,
) -> Result<BundleCoins, BundleApplyError> {
    let bundle = decode_bundle(transfer)?;
    // §15.6 rule B1b (SPEC-234): a bundle transaction is mined at most once, tested before
    // anything of the bundle is decided. A block's record lists its bundles' txids with their
    // masks (B9); a transaction with a bundle's txid is that bundle; heights below Yugen's
    // activation hold no bundle. The records of the window are read once a block, at its first
    // bundle (ycash6 reads them from memory, `MinedWithin`).
    let mined_below = mined_below.get_or_insert_with(|| {
        let lowest = height
            .0
            .saturating_sub(kogany_yugen::bundle::BUNDLE_ONCE_WINDOW)
            .max(activation.0);
        (lowest..height.0)
            .flat_map(|h| {
                let masks = view.record(Height(h)).map(|r| r.masks).unwrap_or_default();
                masks.into_iter().map(move |(id, _)| (id, h))
            })
            .collect()
    });
    kogany_yugen::bundle::check_once(height.0, earlier_in_block, |h| {
        mined_below.get(&txid.0) == Some(&h)
    })?;
    let cap = t.cap();
    let at = AtBundle {
        coins,
        spent: spent_in_block,
    };
    let decision = decide(
        &bundle,
        height.0,
        cap,
        &t.pool_at(view),
        &at,
        &reads_output,
        // K-1 (package YK1, ycash6 WP-1 `LockedAt`): no coin is locked until YK1.
        &|_| false,
        |asked| ModuleAnswer::Known(coins.module_tracks(asked)),
    )
    .map_err(|e| match e {
        DecideError::Rejected(r) => BundleApplyError::Rejected(r),
        // M5-D9: kogany's module answer is always known.
        DecideError::ModuleUnknown => BundleApplyError::State("yugen-module-unknown"),
    })?;
    let anchor_heights = t.apply_bundle(view, txid.0, &bundle, &decision, |ha| {
        view.record(Height(ha)).map(|r| (r.root_after, r.hash))
    })?;

    let mut created = Vec::new();
    for (index, output) in record_outputs(&bundle, &decision.applied)
        .into_iter()
        .enumerate()
    {
        let Some((value, script)) = output else {
            continue;
        };
        let value = i64::try_from(value)
            .ok()
            .and_then(|v| Amount::try_from(v).ok())
            .ok_or(Reject::consensus("bad-txns-vout-toolarge", 100))?;
        created.push((
            transparent::OutPoint {
                hash: txid,
                index: u32::try_from(index).map_err(|_| BundleApplyError::State("record index"))?,
            },
            transparent::OrderedUtxo::new(
                transparent::Output {
                    value,
                    lock_script: transparent::Script::new(&script),
                },
                height,
                tx_index,
            ),
        ));
    }
    let mut spent = Vec::new();
    for (record, coins_spent) in bundle.records.iter().zip(&decision.spent) {
        for ((p, _), input) in coins_spent.iter().zip(&record.vin) {
            let outpoint = zakura_outpoint(p);
            let utxo = coins
                .parent_utxo(&outpoint)
                .ok_or(BundleApplyError::State("yugen-bundle-coins: spent coins"))?;
            spent.push((outpoint, utxo, input.script_sig.clone()));
        }
    }
    Ok(BundleCoins {
        txid,
        tx_index,
        applied: decision.applied,
        anchor_heights,
        created,
        spent,
        skipped_fees: decision.skipped_fees,
        transparent_delta: decision.transparent_delta,
    })
}

/// A block's Yugen transition over its parent's state, in block order.
///
/// `strict`: the first refused transfer refuses the block (contextual validation). Otherwise
/// the transition is total (the finalized write path, M24-13): a refused transfer applies
/// nothing and is returned in the list of skipped transactions. No pool transition below
/// activation.
///
/// Leaves follow ycash6 `ApplyBlockInner`'s leaf rules ([`Transition::apply_leaf`], package
/// Y7): the anchor on this chain, the nullifiers, the turnstile and `cap(h)`, in that
/// order. Their proofs are the semantic block verifier's (M5-D4). A bundle (package Y8) is
/// refused if its txid was mined in the block's earlier transactions or in the 95 blocks below
/// it (rule B1b, SPEC-234, `bad-yugen-bundle-duplicate`), then
/// decided where it stands (ycash6 `ConnectBundleCoins` after `UpdateCoins`): its deposits
/// see the parent chain's coins less those the block's earlier transactions and bundles spent,
/// and a later transaction may not spend a coin a deposit took
/// (`bad-txns-inputs-missingorspent`, ycash6 `CheckTxInputs`). Its proofs, deposit scripts and
/// the record run are not checked here.
#[allow(clippy::too_many_arguments)]
pub(crate) fn block_transition(
    network: &Network,
    view: &impl YugenChainRead,
    coins: &impl YugenCoinsRead,
    parent: Option<&PoolTip>,
    parent_root: Option<Root>,
    block: &BlockRef,
    height: Height,
    hash: block::Hash,
    transaction_hashes: &[transaction::Hash],
    strict: bool,
) -> Result<BlockTransition, TransitionError> {
    transactions_transition(
        network,
        view,
        coins,
        parent,
        parent_root,
        block.transactions(),
        height,
        hash,
        transaction_hashes,
        strict,
    )
}

/// [`block_transition`] over a block's transactions alone (package Y9: the mempool's trial of
/// a candidate at the next height, ycash6 `Trial` of a one-transaction block).
#[allow(clippy::too_many_arguments)]
pub(crate) fn transactions_transition<'a>(
    network: &Network,
    view: &impl YugenChainRead,
    coins: &impl YugenCoinsRead,
    parent: Option<&PoolTip>,
    parent_root: Option<Root>,
    transactions: impl Iterator<Item = &'a zakura_chain::transaction::Transaction>,
    height: Height,
    hash: block::Hash,
    transaction_hashes: &[transaction::Hash],
    strict: bool,
) -> Result<BlockTransition, TransitionError> {
    let Some(activation) = network.yugen_activation_height() else {
        return Ok(BlockTransition::default());
    };
    if height < activation {
        return Ok(BlockTransition::default());
    }
    // §13.3.6: the pool cap of the block's own height, from the network's schedule (ycash6
    // `PoolCap(vYugenPoolCap, h)`).
    let cap = network.yugen_pool_cap(height);
    let mut t = Transition::begin(parent, height.0, hash.0, activation.0, cap)
        .map_err(|e| TransitionError::State(format!("{e:?}")))?;
    let mut out = BlockTransition::default();
    let mut spent_in_block: HashSet<transparent::OutPoint> = HashSet::new();
    let mut deposited: HashSet<transparent::OutPoint> = HashSet::new();
    // Rule B1b's window: the bundle txids of the 95 blocks below, read at the first bundle.
    let mut mined_below: Option<HashMap<[u8; 32], u32>> = None;
    for (tx_index, (tx, txid)) in transactions.zip(transaction_hashes).enumerate() {
        let inputs = tx.inputs().iter().filter_map(|input| input.outpoint());
        for outpoint in inputs {
            if strict && deposited.contains(&outpoint) {
                return Err(TransitionError::Rejected(
                    *txid,
                    Reject::consensus("bad-txns-inputs-missingorspent", 100),
                ));
            }
            spent_in_block.insert(outpoint);
        }
        let Some(field) = tx.yugen() else { continue };
        if field.is_bundle() {
            match connect_bundle(
                &mut t,
                view,
                coins,
                &spent_in_block,
                &field.transfer,
                *txid,
                tx_index,
                height,
                &mut mined_below,
                activation,
                transaction_hashes
                    .get(..tx_index)
                    .is_some_and(|earlier| earlier.contains(txid)),
            ) {
                Ok(bundle) => {
                    for (outpoint, _, _) in &bundle.spent {
                        deposited.insert(*outpoint);
                        spent_in_block.insert(*outpoint);
                    }
                    out.bundles.push(bundle);
                }
                Err(BundleApplyError::Rejected(reject)) if strict => {
                    return Err(TransitionError::Rejected(*txid, reject));
                }
                Err(BundleApplyError::Rejected(reject)) => out.skipped.push((*txid, reject)),
                Err(BundleApplyError::State(why)) => {
                    return Err(TransitionError::State(why.to_owned()))
                }
            }
            continue;
        }
        let applied = decode_transfer(&field.transfer).and_then(|transfer| {
            t.apply_leaf(view, &transfer, |ha| view.has_block_record(Height(ha)))
            // K-1 hook (package YK1, ycash6 WP-1 `ClassifyAndLock`): a withdrawal's outputs
            // (this transaction's, all of `vb`, §7.9 rule 1b) are classified and locked here.
        });
        if let Err(reject) = applied {
            if strict {
                return Err(TransitionError::Rejected(*txid, reject));
            }
            out.skipped.push((*txid, reject));
        }
    }
    out.yugen = Some(t.finish(parent_root));
    Ok(out)
}

/// What the leaf rules read from a chain: the nullifier set and the per-block records (a
/// transfer's anchor block must be on the chain, ycash6 `s.blocks.count(ha)`).
pub(crate) trait YugenChainRead: PoolRead {
    /// Does the chain hold the Yugen record of its block at `height`?
    fn has_block_record(&self, height: Height) -> bool {
        self.record(height).is_some()
    }
    /// The Yugen record of the chain's block at `height` (B2 reads its root and hash).
    fn record(&self, height: Height) -> Option<BlockRecord>;
}

/// Why a block's Yugen transition failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum TransitionError {
    /// A transfer of the block is refused (a verdict on the block).
    Rejected(transaction::Hash, Reject),
    /// The parent's pool state does not fit the block (node-local).
    State(String),
}

impl ZakuraDb {
    fn yugen_cf(&self, name: &str) -> YugenCf<'_> {
        YugenCf::new(&self.db, name)
            .expect("the Yugen column families are created with the database")
    }

    /// The pool state at the finalized tip, if a Yugen block is finalized.
    pub fn yugen_tip(&self) -> Option<PoolTip> {
        let bytes = self.yugen_cf(YUGEN_POOL).zs_get(&raw(TIP_KEY))?;
        Some(
            PoolTip::decode(bytes.raw_bytes())
                .expect("the pool tip is written by this code in its own form"),
        )
    }

    /// The record of the finalized block at `height`.
    pub fn yugen_block_record(&self, height: Height) -> Option<BlockRecord> {
        let bytes = self
            .yugen_cf(YUGEN_BLOCK)
            .zs_get(&raw(height.0.to_be_bytes()))?;
        Some(
            BlockRecord::decode(bytes.raw_bytes())
                .expect("block records are written by this code in their own form"),
        )
    }

    /// The anchor at the finalized grid height `height`.
    pub fn yugen_anchor(&self, height: Height) -> Option<AnchorRecord> {
        let bytes = self
            .yugen_cf(YUGEN_ANCHOR)
            .zs_get(&raw(height.0.to_be_bytes()))?;
        Some(
            AnchorRecord::decode(bytes.raw_bytes())
                .expect("anchors are written by this code in their own form"),
        )
    }

    /// The height of the finalized block that added `nf`.
    pub fn yugen_nullifier_height(&self, nf: &Nullifier) -> Option<Height> {
        let bytes = self.yugen_cf(YUGEN_NULLIFIER).zs_get(&raw(nf.to_vec()))?;
        let height: [u8; 4] = bytes.raw_bytes().as_slice().try_into().ok()?;
        Some(Height(u32::from_be_bytes(height)))
    }

    /// The finalized commitment at tree position `position` (cm* at 0).
    pub fn yugen_commitment(&self, position: u64) -> Option<[u8; 48]> {
        let bytes = self
            .yugen_cf(YUGEN_COMMITMENT)
            .zs_get(&raw(position.to_be_bytes()))?;
        bytes.raw_bytes().as_slice().try_into().ok()
    }

    /// The bytes [`Self::yugen_sidecar`] decodes: the sidecar in its wire form, `None` when the
    /// block has none.
    pub(crate) fn raw_yugen_sidecar(&self, hash: block::Hash) -> Option<RawBytes> {
        self.yugen_cf(YUGEN_PROOFS).zs_get(&raw(hash.0.to_vec()))
    }

    /// The proof sidecar stored with the finalized block `hash` (empty when it has none).
    ///
    /// kogany (beta6.1): read as a slice. The sidecar's decoder bounds its counts by the bytes
    /// left, which a stream reader does not know, so `zcash_deserialize` refused every stored
    /// sidecar and this returned an empty one: a finalized Yugen block was served, rolled back
    /// and resurrected without its proofs.
    pub fn yugen_sidecar(&self, hash: block::Hash) -> YugenSidecar {
        self.raw_yugen_sidecar(hash)
            .and_then(|bytes| {
                YugenSidecar::zcash_deserialize_from_slice(&mut bytes.raw_bytes().as_slice()).ok()
            })
            .unwrap_or_default()
    }

    /// Does the database hold any Yugen state?
    pub fn has_yugen_state(&self) -> bool {
        YUGEN_COLUMN_FAMILIES
            .iter()
            .any(|name| !self.yugen_cf(name).zs_is_empty())
    }
}

/// The finalized state as the transition reads it.
pub(crate) struct FinalizedYugen<'a>(pub(crate) &'a ZakuraDb);

impl PoolRead for FinalizedYugen<'_> {
    fn nullifier_height(&self, nf: &Nullifier) -> Option<u32> {
        self.0.yugen_nullifier_height(nf).map(|h| h.0)
    }
}

impl YugenChainRead for FinalizedYugen<'_> {
    fn record(&self, height: Height) -> Option<BlockRecord> {
        self.0.yugen_block_record(height)
    }
}

/// The finalized state as a block's bundles read it, the finalized tip being the block's
/// parent: its UTXO set and the YED state after it.
pub(crate) struct FinalizedCoins<'a>(pub(crate) &'a ZakuraDb);

impl YugenCoinsRead for FinalizedCoins<'_> {
    fn parent_utxo(&self, outpoint: &transparent::OutPoint) -> Option<transparent::OrderedUtxo> {
        self.0.utxo(outpoint)
    }

    fn module_tracks(&self, outpoints: &[Outpoint]) -> Vec<bool> {
        let yed = crate::service::yed::finalized_yed_snapshot(self.0);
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

/// The block's Yugen transition over the finalized tip's state, computed once per commit: the
/// bundles' coins join the block's UTXO changes before the batch is prepared, and the pool
/// writes use the same transition.
///
/// - A checkpoint-verified block (M24-13): total. A transfer the rules refuse applies nothing
///   and is listed in `skipped` (logged by the batch). The checkpoint fixes the block's hash,
///   not this node's reading of its Yugen transfers, so a block the network connected under
///   other rules does not stop the sync; its skipped transfers are a visible warning, and
///   the pool state then differs from a node's that applied them.
/// - A block that passed contextual validation: strict. Its transition here must refuse
///   nothing; a refusal means the finalized state and the chain the block was validated on
///   disagree, and the write fails (the state writer stops) instead of committing a pool state
///   that leaves a validated transfer out.
/// - Either: a pool state that cannot take the block (not at the block's parent) is an error
///   of this node, returned, never a panic and never a verdict.
pub fn finalized_block_transition(
    zakura_db: &ZakuraDb,
    finalized: &FinalizedBlock,
) -> Result<BlockTransition, crate::ValidateContextError> {
    let parent = zakura_db.yugen_tip();
    let parent_root = parent.as_ref().and_then(|p| {
        zakura_db
            .yugen_block_record(Height(p.height))
            .map(|r| r.root_after)
    });
    match block_transition(
        &zakura_db.network(),
        &FinalizedYugen(zakura_db),
        &FinalizedCoins(zakura_db),
        parent.as_ref(),
        parent_root,
        &finalized.block,
        finalized.height,
        finalized.hash,
        &finalized.transaction_hashes,
        finalized.yugen_contextual,
    ) {
        Ok(transition) => Ok(transition),
        Err(error) => {
            tracing::error!(
                height = ?finalized.height,
                hash = %finalized.hash,
                ?error,
                contextual = finalized.yugen_contextual,
                "the Yugen pool state cannot take a finalized block; if this repeats, \
                 delete the state and resync",
            );
            Err(crate::ValidateContextError::YugenNotAVerdict {
                reason: match error {
                    TransitionError::State(why) => format!("yugen-state-unavailable: {why}"),
                    TransitionError::Rejected(txid, reject) => format!(
                        "yugen-state-unavailable: the finalized state refuses {txid} of a \
                         validated block ({reject})"
                    ),
                },
                height: finalized.height,
                hash: finalized.hash,
            })
        }
    }
}

impl DiskWriteBatch {
    /// The block's Yugen transition over the finalized tip's state, written in this batch: the
    /// one the write path computed ([`finalized_block_transition`], whose error ends the write
    /// before any batch), a refused transfer of a checkpoint-verified block logged.
    ///
    /// # Panics
    ///
    /// When the block carries no transition (a direct caller, never the write path) and the
    /// pool state cannot take it.
    pub fn prepare_yugen_batch(
        &mut self,
        zakura_db: &ZakuraDb,
        _network: &Network,
        finalized: &FinalizedBlock,
    ) {
        let computed;
        let transition = match &finalized.yugen {
            Some(transition) => transition.as_ref(),
            None => {
                computed = finalized_block_transition(zakura_db, finalized)
                    .expect("a direct caller prepares blocks its pool state can take");
                &computed
            }
        };
        let Some(yugen) = &transition.yugen else {
            return;
        };
        for (txid, reject) in &transition.skipped {
            tracing::warn!(
                height = ?finalized.height,
                hash = %finalized.hash,
                %txid,
                %reject,
                "yugen: a finalized block's transfer was not applied",
            );
        }
        self.prepare_yugen_block_batch(zakura_db, yugen);
        if !finalized.block.yugen_proofs().is_empty() {
            let sidecar = finalized
                .block
                .yugen_proofs()
                .zcash_serialize_to_vec()
                .expect("serializing to a vector never fails");
            let _ = zakura_db
                .yugen_cf(YUGEN_PROOFS)
                .with_batch_for_writing(self)
                .zs_insert(&raw(finalized.hash.0.to_vec()), &raw(sidecar));
        }
    }

    /// Writes `tip` as the pool tip (tests of the format upgrades).
    #[cfg(test)]
    pub fn put_yugen_tip_for_tests(&mut self, zakura_db: &ZakuraDb, tip: &PoolTip) {
        let _ = zakura_db
            .yugen_cf(YUGEN_POOL)
            .with_batch_for_writing(self)
            .zs_insert(&raw(TIP_KEY), &raw(tip.encode()));
    }

    /// Adds a computed block transition's writes to this batch.
    pub fn prepare_yugen_block_batch(&mut self, zakura_db: &ZakuraDb, yugen: &YugenBlock) {
        let height = yugen.height();
        let _ = zakura_db
            .yugen_cf(YUGEN_POOL)
            .with_batch_for_writing(self)
            .zs_insert(&raw(TIP_KEY), &raw(yugen.tip.encode()));
        let _ = zakura_db
            .yugen_cf(YUGEN_BLOCK)
            .with_batch_for_writing(self)
            .zs_insert(&raw(height.to_be_bytes()), &raw(yugen.record.encode()));
        if let Some(anchor) = &yugen.anchor {
            let _ = zakura_db
                .yugen_cf(YUGEN_ANCHOR)
                .with_batch_for_writing(self)
                .zs_insert(&raw(height.to_be_bytes()), &raw(anchor.encode()));
        }
        for nf in &yugen.record.nfs_added {
            let _ = zakura_db
                .yugen_cf(YUGEN_NULLIFIER)
                .with_batch_for_writing(self)
                .zs_insert(&raw(nf.to_vec()), &raw(height.to_be_bytes()));
        }
        // At activation the tree starts with cm* at position 0.
        let mut position = yugen.record.tree_size_before;
        if yugen.record.tree_size_before == 0 {
            let _ = zakura_db
                .yugen_cf(YUGEN_COMMITMENT)
                .with_batch_for_writing(self)
                .zs_insert(
                    &raw(0u64.to_be_bytes()),
                    &raw(kogany_yugen::state::canary_commitment().to_vec()),
                );
            position = 1;
        }
        for cm in &yugen.commitments {
            let _ = zakura_db
                .yugen_cf(YUGEN_COMMITMENT)
                .with_batch_for_writing(self)
                .zs_insert(&raw(position.to_be_bytes()), &raw(cm.to_vec()));
            position = position.saturating_add(1);
        }
    }
}

//! The Yugen pool transition of a block on a non-finalized chain (kogany Yugen M5, package Y6;
//! M5-D4, M5-D5): computed over the parent fork's state, sequentially in block order, as the
//! Vault and YED transitions are (M24-15).

use std::sync::Arc;

use kogany_yugen::yugen_ref::bundle::Outpoint;
use zakura_chain::{parameters::Network, transparent};

use crate::{
    service::{
        finalized_state::{
            yugen::{block_transition, BundleCoins, TransitionError, YugenCoinsRead},
            ZakuraDb,
        },
        non_finalized_state::{Chain, ChainYugenView, YugenDelta},
    },
    ContextuallyVerifiedBlock, SemanticallyVerifiedBlock, ValidateContextError,
};

/// The parent fork's transparent state as a block's bundles read it (package Y8): the chain's
/// unspent coins over the finalized UTXO set, and the YED state after the chain's tip.
pub(crate) struct ChainCoins<'a> {
    pub(crate) chain: &'a Chain,
    pub(crate) db: &'a ZakuraDb,
}

impl YugenCoinsRead for ChainCoins<'_> {
    fn parent_utxo(&self, outpoint: &transparent::OutPoint) -> Option<transparent::OrderedUtxo> {
        if self.chain.spent_utxo(outpoint).is_some() {
            return None;
        }
        match self.chain.created_ordered_utxo(outpoint) {
            Some(utxo) => Some(utxo.clone()),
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
    block: &SemanticallyVerifiedBlock,
) -> Result<YugenDelta, ValidateContextError> {
    let node_fault = |why: &str| {
        let reason = crate::service::yugen::yugen_node_fault(
            crate::service::yugen::yugen_body_key(block.hash, &block.block),
        );
        tracing::error!(
            height = ?block.height,
            hash = %block.hash,
            error = %why,
            reason,
            "the Yugen pool state cannot take the block: a node fault, not a verdict"
        );
        ValidateContextError::YugenNotAVerdict {
            reason: reason.to_owned(),
            height: block.height,
            hash: block.hash,
        }
    };
    // TEST ONLY, regtest (`yugen.test_connect_faults`, ycash6 `-yugentestfault`).
    if network.is_yugen_active(block.height)
        && crate::service::yugen::take_yugen_test_connect_fault(network)
    {
        return Err(node_fault("test fault (yugen.test_connect_faults)"));
    }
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
            // The block's leaves pass the pool rules; their proofs must have been verified
            // against the anchors those rules read (never accepted otherwise).
            if let Err(why) = leaf_proofs_verified(network, &view, block) {
                return Err(node_fault(&why));
            }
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
        // The pool state cannot take the block (the parent's state is not at the parent's
        // height, or a bundle's coin decisions disagree with the pool): a fault of this node,
        // never a verdict on the block. ycashd takes its one fault path there
        // (`yugen::NodeFault`, addendum A-2: `yugen-verifier-failed`, the block not marked
        // invalid and fetched again, `yugen-verifier-gave-up` after 5 failures).
        Err(TransitionError::State(e)) => Err(node_fault(&e)),
    }
}

/// The evidence that the proofs of every Yugen leaf of `block` were verified against the
/// anchor the leaf rules read on `view`, the chain the block extends.
///
/// Four-part check (AGENTS.md rule 4): ycashd verifies a leaf's proofs in
/// `yugen::ConnectBlock`, in the same pass and under the same lock as the anchor rule, against
/// the anchor block that pass reads from the pool state (ycash6 `src/yugen/state.cpp`,
/// `ApplyBlockInner`: `s.blocks.count(ha)`, then `VerifyProofs` over that record). Zakura
/// verifies the proofs in the semantic verifier, in another task and before the block is
/// queued for its parent, against an anchor read from the state at that time; the leaf rule
/// here (`Transition::apply_leaf`) tests only that the chain holds a record at the anchor
/// height. So the adaptation is: the semantic verifier hands over, with the block, each
/// verified leaf and the anchor it verified against ([`crate::YugenLeafProofs`]), and a leaf
/// is accepted here only when that anchor is the chain's. Anything else (no evidence, another
/// anchor) is a fault of this node, never a verdict and never an accepted leaf: the block is
/// verified again. Rung: no new rule, the reference node's proof rule made to hold across
/// Zakura's two stages.
fn leaf_proofs_verified(
    network: &Network,
    view: &ChainYugenView<'_>,
    block: &SemanticallyVerifiedBlock,
) -> Result<(), String> {
    use crate::request::YugenLeafProofs;
    let Some(activation) = network.yugen_activation_height() else {
        return Ok(());
    };
    if block.height < activation {
        return Ok(());
    }
    let verified = match &block.yugen_leaf_proofs {
        YugenLeafProofs::Trusted => return Ok(()),
        YugenLeafProofs::Verified(verified) => verified.as_ref(),
        YugenLeafProofs::Unverified => &[],
    };
    for (index, tx) in block.block.view().transactions().enumerate() {
        let Some(field) = tx.yugen().filter(|field| !field.is_bundle()) else {
            continue;
        };
        // The leaf rules passed, so the transfer decodes and its anchor resolves on the chain.
        let anchor = kogany_yugen::leaf::decode_transfer(&field.transfer)
            .ok()
            .and_then(|t| {
                kogany_yugen::envelope::resolve_anchor(t.anchor_slot, block.height.0, activation.0)
            })
            .and_then(|ha| Some((ha, view.anchor(zakura_chain::block::Height(ha))?)));
        let Some((ha, anchor)) = anchor else {
            return Err(format!(
                "the anchor of the Yugen leaf at index {index} is not on the chain"
            ));
        };
        if !verified.contains(&(index, ha, anchor)) {
            return Err(format!(
                "the proofs of the Yugen leaf at index {index} were not verified against the \
                 chain's anchor at height {ha}"
            ));
        }
    }
    Ok(())
}

/// [`bundle_block_rules`] for a block's bundles in `delta`, as a contextual refusal.
pub fn check_bundle_block_rules(
    network: &Network,
    block: &ContextuallyVerifiedBlock,
    delta: &YugenDelta,
) -> Result<(), ValidateContextError> {
    if delta.0.is_none() {
        return Ok(());
    }
    let body = crate::service::yugen::yugen_body_key(block.hash, &block.block);
    if delta.1.is_empty() {
        crate::service::yugen::yugen_node_fault_cleared(&body);
        return Ok(());
    }
    // A refusal of class `CorruptionPossible` (a helper fault of the masked pass, the sidecar's
    // proof-dependent refusals) is never a verdict on the block (M5-D7; ycash6 `state.Error`,
    // no score, the block retried). A helper fault takes the node-fault count (ycash6
    // `yugen::NodeFault`); a proof-dependent refusal keeps its reason.
    match bundle_block_rules(network, block, &delta.1) {
        Ok(()) => {
            crate::service::yugen::yugen_node_fault_cleared(&body);
            Ok(())
        }
        Err(reject) if reject.is_verdict() => Err(ValidateContextError::YugenRejected {
            reason: reject.reason.to_owned(),
            height: block.height,
            hash: block.hash,
        }),
        Err(reject) => Err(ValidateContextError::YugenNotAVerdict {
            reason: if reject.reason == kogany_yugen::verify::VERIFIER_FAILED {
                crate::service::yugen::yugen_node_fault(body).to_owned()
            } else {
                reject.reason.to_owned()
            },
            height: block.height,
            hash: block.hash,
        }),
    }
}

/// kogany (Yugen M5, package Y8): the block's own transparent outputs with the record outputs
/// its bundles created (ycash6 `ConnectBundleCoins` creates them in the coins view at the
/// bundle's place, so a later transaction of the block may spend them; a skipped record's are
/// never created). `None` when the block's bundles created none.
pub fn outputs_with_record_outputs(
    block: &SemanticallyVerifiedBlock,
    delta: &YugenDelta,
) -> Option<SemanticallyVerifiedBlock> {
    if delta.1.iter().all(|b| b.created.is_empty()) {
        return None;
    }
    let mut view = block.clone();
    let new_outputs = Arc::make_mut(&mut view.new_outputs);
    for bundle in delta.1.iter() {
        for (outpoint, utxo) in &bundle.created {
            new_outputs.insert(*outpoint, utxo.clone());
        }
    }
    Some(view)
}

/// ycash6's network byte in the proofs' and the deposit sighash's context (`NetworkByte`).
fn network_byte(network: &Network) -> u8 {
    match network.kind() {
        zakura_chain::parameters::NetworkKind::Mainnet => 0,
        zakura_chain::parameters::NetworkKind::Regtest => 2,
        zakura_chain::parameters::NetworkKind::Testnet => 1,
    }
}

/// kogany (Yugen M5, package Y8): the bundle rules of ycash6 `ApplyBlockInner`'s verify pass
/// that need the applied masks, over the block's bundle decisions (`bundles`, block order):
/// each bundle's pay for its mask (B8, the helper's second pass, proofs not checked), the
/// script check of every input of each applied deposit (B6, §15.5) signing the transfer hash
/// (B3), the record run and the coinbase's last outputs (§13.3.12), W5 (§16.2) and the coinbase
/// bound without the skipped transfers' fees (`nFees -= skippedFees`).
///
/// Four-part check (AGENTS.md rule 4): ycashd checks these in `yugen::ConnectBlock` after
/// `ConnectBundleCoins` decided the masks, then bounds the coinbase by the fees less the skipped
/// fees (ycash6 `src/yugen/state.cpp:950-1027`, `src/main.cpp:4465` at `upgrade/yugen`
/// `2e17f797b`). Zakura's semantic block verifier checks the coinbase and the scripts before
/// any mask exists (the masks read the parent fork's coins and pool, M5-D4), and B5's proofs
/// do not depend on the mask. So the adaptation is: B5 in the semantic verifier
/// (`zakura_consensus::block::yugen::verify_bundle_proofs`), everything that reads a mask here,
/// in contextual validation, the semantic coinbase bound (all fees) tightened by the skipped
/// fees. Rung: no new rule, the reference node's own.
pub fn bundle_block_rules(
    network: &Network,
    block: &ContextuallyVerifiedBlock,
    bundles: &[BundleCoins],
) -> Result<(), kogany_yugen::reject::Reject> {
    let skipped_fees = bundle_masked_rules(network, &block.block, block.height, bundles)?;
    if skipped_fees > 0 {
        check_coinbase_without_skipped_fees(network, block, skipped_fees)?;
    }
    Ok(())
}

/// [`bundle_block_rules`] without the coinbase bound, over `block` at `height` (package Y9: the
/// mempool's trial block, whose first transaction is the candidate, not a coinbase, so the
/// coinbase's records are not checked, as in ycash6's `Trial`). Returns the skipped fees.
pub fn bundle_masked_rules(
    network: &Network,
    block: &zakura_chain::block::BlockRef,
    height: zakura_chain::block::Height,
    bundles: &[BundleCoins],
) -> Result<u64, kogany_yugen::reject::Reject> {
    bundle_masked_rules_and_run(network, block, height, bundles).map(|(skipped, _run)| skipped)
}

/// kogany (Yugen M5, Y10): [`bundle_masked_rules`], also returning the block's record run
/// (ycash6 `BlockResult::run`, what `TemplateRecordRun` puts at the coinbase's tail).
pub fn bundle_masked_rules_and_run(
    network: &Network,
    block: &zakura_chain::block::BlockRef,
    height: zakura_chain::block::Height,
    bundles: &[BundleCoins],
) -> Result<(u64, Vec<(Vec<u8>, u64)>), kogany_yugen::reject::Reject> {
    use kogany_yugen::{
        reject::Reject,
        verify::{bundle::BundleInput, root::RootConfig, Outcome, VERIFIER_FAILED},
        yugen_ref::bundle::{deposit_sighash, Outpoint},
    };
    use zakura_chain::{
        parameters::NetworkUpgrade, serialization::ZcashSerialize, transaction::Transaction,
    };

    let activation = network
        .yugen_activation_height()
        .expect("a block with bundles is at or above activation");
    let branch_id = NetworkUpgrade::current(network, height)
        .branch_id_on(network)
        .map(u32::from)
        .unwrap_or_default();
    let net = network_byte(network);
    let flags = zakura_script::deposit_script_flags(network, height);
    // Never run: the masked pass checks no proof.
    let no_root = RootConfig {
        program: std::path::PathBuf::new(),
        prefix_args: Vec::new(),
        plan: None,
    };
    let fault = || Reject::corruption_possible(VERIFIER_FAILED);
    let (mut w5_weight, mut w5_bytes, mut skipped_fees) = (0u64, 0u64, 0u64);
    let mut pays: Vec<(Vec<u8>, u64)> = Vec::new();
    for coins in bundles {
        let tx = block.transaction_at(coins.tx_index).ok_or_else(fault)?;
        let Transaction::V4 {
            yugen: Some(field), ..
        } = tx
        else {
            return Err(fault());
        };
        let bundle = kogany_yugen::bundle::decode(&field.transfer)?;
        // The semantic verifier found this bundle's proofs in the block's sidecar (B5).
        let proofs = block
            .yugen_proofs()
            .entries
            .iter()
            .find(|e| e.txid == coins.txid)
            .map(|e| e.proofs.clone())
            .ok_or(Reject::corruption_possible(
                "bad-yugen-bundle-proofs-missing",
            ))?;
        let [proof_a, proof_b] = <[Vec<u8>; 2]>::try_from(proofs)
            .map_err(|_| Reject::corruption_possible("bad-yugen-bundle-proof-count"))?;
        let proof_bytes = u64::try_from(proof_a.len() + proof_b.len()).unwrap_or(u64::MAX);
        let tx_bytes = u64::try_from(tx.zcash_serialized_size()).unwrap_or(u64::MAX);
        let accept = match kogany_yugen::verify::bundle::verify(
            &BundleInput {
                bundle: field.transfer.clone(),
                height: height.0,
                branch_id,
                network: net,
                activation: activation.0,
                mode: 0,
                proof_a,
                proof_b,
                check_proofs: false,
                stub: false,
                applied: Some(coins.applied.clone()),
            },
            &no_root,
            kogany_yugen::verify::DEFAULT_VERIFY_TIMEOUT,
        ) {
            Outcome::Accept(accept) => accept,
            // B1 – B4 were judged with the proofs (semantic); a refusal here is this node's.
            Outcome::Reject(_) | Outcome::Failure(_) => return Err(fault()),
        };
        if accept.transfers.len() != bundle.records.len() {
            return Err(fault());
        }
        // B6: every input of each applied deposit, against the coins it spent (in record and
        // input order in `coins.spent`).
        let mut spent = coins.spent.iter();
        for (i, record) in bundle.records.iter().enumerate() {
            if !coins.applied.get(i).copied().unwrap_or(false) || record.vin.is_empty() {
                continue;
            }
            let prevouts: Vec<Outpoint> = record.vin.iter().map(|input| input.prevout).collect();
            let transfer_hash = accept.transfers[i].transfer_hash;
            for (k, input) in record.vin.iter().enumerate() {
                let (_, utxo, _) = spent.next().ok_or_else(fault)?;
                let output = &utxo.utxo.output;
                let amount = u64::try_from(i64::from(output.value)).map_err(|_| fault())?;
                let k = u32::try_from(k).map_err(|_| fault())?;
                let sighash = |script_code: &[u8]| {
                    deposit_sighash(
                        branch_id,
                        net,
                        &transfer_hash,
                        &prevouts,
                        k,
                        amount,
                        script_code,
                    )
                };
                zakura_script::verify_deposit_input(
                    &input.script_sig,
                    output.lock_script.as_raw_bytes(),
                    flags,
                    &sighash,
                )
                .map_err(|_| Reject::consensus("bad-yugen-bundle-deposit-script", 100))?;
            }
        }
        pays.extend(accept.records.into_iter().map(|r| (r.script, r.pay)));
        w5_weight = w5_weight
            .saturating_add(tx_bytes)
            .saturating_add(proof_bytes);
        w5_bytes = w5_bytes.saturating_add(tx_bytes);
        skipped_fees = skipped_fees.saturating_add(coins.skipped_fees);
    }
    // §13.3.3, §13.3.12: the record run; §16.2 W5; the coinbase's last outputs.
    let run = kogany_yugen::bundle::record_run(pays.iter().map(|(s, p)| (s.as_slice(), *p)))?;
    kogany_yugen::weight::check_w5(
        w5_weight,
        w5_bytes,
        kogany_yugen::bundle::record_run_bytes(&run),
    )?;
    let coinbase = block.transaction_at(0).ok_or_else(fault)?;
    if coinbase.is_coinbase() {
        let outputs = coinbase.outputs();
        kogany_yugen::bundle::check_coinbase(
            outputs
                .iter()
                .map(|o| (i64::from(o.value), o.lock_script.as_raw_bytes())),
            &run,
        )?;
    }
    Ok((skipped_fees, run))
}

/// ycash6 `nFees -= skippedFees` before the coinbase bound: the coinbase pays at most the
/// subsidy plus the fees of the block's transactions less those of the transfers the block
/// skipped (the semantic verifier bounded it by all the fees). Ycash has no deferred pool.
fn check_coinbase_without_skipped_fees(
    network: &Network,
    block: &ContextuallyVerifiedBlock,
    skipped_fees: u64,
) -> Result<(), kogany_yugen::reject::Reject> {
    use kogany_yugen::reject::Reject;
    let fault = || Reject::corruption_possible(kogany_yugen::verify::VERIFIER_FAILED);
    let mut fees: i128 = 0;
    for tx in block
        .block
        .view()
        .transactions()
        .filter(|tx| !tx.is_coinbase())
    {
        let value = tx
            .value_balance_from_ordered_utxos(&block.spent_outputs)
            .and_then(|vb| with_leaf_value(tx, vb))
            .map_err(|_| fault())?;
        fees += i128::from(i64::from(
            value.remaining_transaction_value().map_err(|_| fault())?,
        ));
    }
    let subsidy = zakura_chain::parameters::subsidy::block_subsidy(block.height, network, None)
        .map_err(|_| fault())?;
    let coinbase = block.block.transaction_at(0).ok_or_else(fault)?;
    let mut paid: i128 = 0;
    for output in coinbase.outputs() {
        paid += i128::from(i64::from(output.value));
    }
    paid -= i128::from(i64::from(coinbase.sapling_value_balance().sapling_amount()));
    paid -= i128::from(i64::from(coinbase.orchard_value_balance().orchard_amount()));
    if paid > i128::from(i64::from(subsidy)) + fees - i128::from(skipped_fees) {
        return Err(Reject::consensus("bad-cb-amount", 100));
    }
    Ok(())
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

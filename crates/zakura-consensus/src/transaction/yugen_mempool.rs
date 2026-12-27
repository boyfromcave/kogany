//! kogany (Yugen M5, package Y9): ycashd's mempool check of a Yugen candidate
//! (`yugen::PreCheckMempoolTx` and `yugen::CheckMempoolTx`), run by the mempool's download task
//! after the transaction verifier passed the candidate's cheap rules, inputs and scripts.
//!
//! Four-part check (AGENTS.md rule 4): ycashd checks a Yugen candidate's anchors and the
//! chain's nullifiers before its inputs, then, after the scripts, answers a peer's candidate from
//! a refusal cache keyed by the tip and every byte it carries, proofs included, takes a token of
//! the shared verification budget, and runs the pool rules and the helper on a one-transaction
//! block at the next height; every refusal there is DoS 0 and "corruption possible", a bundle
//! with any skip is refused, and the refusal, the helper failure and the token decide what is
//! remembered and whether the relaying peer backs off (ycash6 `src/yugen/state.cpp:1369-1551`,
//! `src/main.cpp:9017-9128` at `upgrade/yugen` `2e17f797b`). Zakura's transaction verifier is a
//! service that knows neither the relaying peer nor the Yugen pool. So the adaptation is this
//! check in the downloader, after the verifier, with the peer it knows: the pool rules through
//! [`zs::ReadRequest::YugenMempoolTrial`], the proofs through the verifiers the block verifier
//! uses (in-process for System A, a child process for System B's root: nothing is held while
//! they run, so ycash6's K-4, proofs under `cs_main`, does not arise, M5-I8), the policy from
//! [`kogany_yugen::relay`]. Rung: policy over the existing rules.

use std::{
    net::IpAddr,
    sync::{Arc, Mutex, OnceLock},
};

use chrono::Utc;
use kogany_yugen::{
    cache::{BoundedMap, Context, RefusalCache, REFUSED_CACHE_MAX},
    relay::{judge, CheckEnd, VerifyBudget, VERIFY_DEFERRED},
    verify::{bundle::BundleInput, leaf::LeafInput, Fault, Outcome, VERIFIER_FAILED},
};
use tower::{Service, ServiceExt};
use zakura_chain::{
    block::{self, merkle, Block, Header, Height, YugenProofEntry, YugenSidecar},
    fmt::HexDebug,
    parameters::{Network, NetworkKind, NetworkUpgrade, PqFeature},
    serialization::ZcashSerialize,
    transaction::{self, UnminedTx},
    work::{difficulty::CompactDifficulty, equihash::Solution},
};
use zakura_state as zs;

use crate::{
    block::yugen::{network_byte, verifiers},
    error::TransactionError,
    BoxError,
};

/// The bundle proofs a node holds for bundles not yet in a block (ycashd's proof store,
/// `PutProofs`/`GetProofs`), filled by `yugen_submitbundle` (package Y11b).
const PROOF_STORE_MAX: usize = kogany_yugen::cache::BUNDLE_OK_MAX;

/// Why the Yugen mempool check refused a candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The refusal (always a [`TransactionError::YugenRejected`] with score 0).
    pub error: TransactionError,
    /// The relaying peer's back-off counts it (ycashd `PeerVerifyScope::Judged`).
    pub judged: bool,
    /// No verification token: not a refusal, asked for again (`yugen-verify-deferred`).
    pub deferred: bool,
}

impl Refusal {
    fn new(reason: &'static str, corruption_possible: bool, judged: bool) -> Self {
        Refusal {
            error: TransactionError::YugenRejected {
                reason,
                score: 0,
                corruption_possible,
            },
            judged,
            deferred: false,
        }
    }
}

/// The refusals at one tip (ycashd `g_refused`, emptied when the tip moves).
#[derive(Debug)]
struct Refused {
    tip: Option<block::Hash>,
    map: BoundedMap<[u8; 32], &'static str>,
}

/// The mempool's Yugen policy state, shared by every download task.
struct Policy {
    refused: Refused,
    budget: VerifyBudget<IpAddr>,
    proofs: BoundedMap<transaction::Hash, Vec<Vec<u8>>>,
}

fn policy() -> &'static Mutex<Policy> {
    static POLICY: OnceLock<Mutex<Policy>> = OnceLock::new();
    POLICY.get_or_init(|| {
        Mutex::new(Policy {
            refused: Refused {
                tip: None,
                map: BoundedMap::new(REFUSED_CACHE_MAX),
            },
            budget: VerifyBudget::new(),
            proofs: BoundedMap::new(PROOF_STORE_MAX),
        })
    })
}

fn with_policy<T>(f: impl FnOnce(&mut Policy) -> T) -> T {
    let mut guard = policy()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    f(&mut guard)
}

/// Keeps a bundle's proofs for the mempool (ycashd `PutProofs`).
pub fn put_proofs(txid: transaction::Hash, proofs: Vec<Vec<u8>>) {
    with_policy(|p| p.proofs.put(txid, proofs));
}

/// The sizes of a bundle's two proofs the mempool holds, without copying them (ycashd
/// `GetProofSizes`; the RPCs' `yugen` object).
pub fn proof_sizes(txid: &transaction::Hash) -> Option<(usize, usize)> {
    with_policy(|p| match p.proofs.get(txid).map(Vec::as_slice) {
        Some([a, b]) => Some((a.len(), b.len())),
        _ => None,
    })
}

/// A bundle's proofs the mempool holds (ycashd `GetProofs`).
pub fn proofs(txid: &transaction::Hash) -> Option<Vec<Vec<u8>>> {
    with_policy(|p| p.proofs.get(txid).cloned())
}

/// A candidate bundle's proofs (ycashd `CandidateProofsScope`, N-D19): the ones it was relayed with,
/// else the store's. A peer's proofs are judged with the candidate and kept only if it passes.
fn candidate_proofs(tx: &UnminedTx) -> Option<Vec<Vec<u8>>> {
    match tx.yugen_bundle_proofs() {
        Some(p) => Some(p.as_ref().clone()),
        None => proofs(&tx.id().mined_id()),
    }
}

/// The room a template keeps free for the coinbase beside W5's bound (ycash6
/// `yugen::TEMPLATE_COINBASE_RESERVE`, N-D20): the template, the mempool, `submitbundle` and the
/// bundler use the same budget.
pub const TEMPLATE_COINBASE_RESERVE: u64 = 50_000;

/// A bundle of `size` transaction bytes, `proof_bytes` proof bytes and a record run of at most
/// `run` bytes fits a template on its own (ycash6 `yugen::FitsTemplateBudget`, N-D20).
pub fn fits_template_budget(size: u64, proof_bytes: u64, run: u64) -> bool {
    use kogany_yugen::params::{
        BLOCK_BYTES_MAX, BLOCK_WEIGHT_MAX, LEAF_BYTES_RESERVE, LEAF_RESERVE,
    };
    size + proof_bytes + run + TEMPLATE_COINBASE_RESERVE <= BLOCK_WEIGHT_MAX - LEAF_RESERVE as u64
        && size + run <= BLOCK_BYTES_MAX - LEAF_BYTES_RESERVE as u64
}

/// Does every script of the bundle's payee table pass `pred` (ycashd `TxRunScriptsAll(tx,
/// pred)`)? `true` for a transaction that is no bundle. The table is walked byte by byte as
/// ycashd walks it ([`run_scripts_all`]), not decoded, so a malformed table is judged as on
/// ycashd: the scripts that can be read are tested, a truncated last one as the bytes that are
/// left (which no post-quantum test passes), and a table cut off before its payees passes.
fn payees_all(tx: &UnminedTx, pred: impl Fn(&zakura_chain::transparent::Script) -> bool) -> bool {
    let Some(field) = tx.transaction().yugen().filter(|f| f.is_bundle()) else {
        return true;
    };
    run_scripts_all(&field.transfer, |script| {
        pred(&zakura_chain::transparent::Script::new(script))
    })
}

/// The PQ coinbase rule's policy over a Yugen bundle's payee table for a block at `next` (ycashd
/// `yugen::PayeePolicyRefusal`): the record run is coinbase outputs, so
///
/// - from step 2 a bundle with a payee script that is not post-quantum has no valid block
///   (`bad-cb-pq-only-output-not-pq`): `yugen-bundle-payee-not-pq`;
/// - from step 1 a bundle with a payee script of a post-quantum scheme that is not active at
///   `next` has none either (`bad-cb-pq-scheme-inactive`): `yugen-bundle-payee-scheme-inactive`.
///   The same for a scheme that is not in use yet
///   ([`Network::is_pq_coinbase_scheme_unusable`], ycashd `IsPQCoinbaseSchemeUnusable`).
///
/// `None` for anything else, and for every transaction that is no bundle. The mempool refuses
/// such a bundle at admission and removes it when the tip moves to where it is refused
/// ([`payee_policy_refusal`] at each new tip), so that its nullifiers are freed.
pub fn payee_policy_refusal(
    tx: &UnminedTx,
    network: &Network,
    next: block::Height,
) -> Option<&'static str> {
    payee_policy_refusal_if(tx, network, next, PqFeature::is_built)
}

/// [`payee_policy_refusal`] with `built` in place of [`PqFeature::is_built`] for the scheme in
/// use, for tests.
fn payee_policy_refusal_if(
    tx: &UnminedTx,
    network: &Network,
    next: block::Height,
    built: fn(PqFeature) -> bool,
) -> Option<&'static str> {
    let step = network.pq_coinbase_step(next);
    if step >= 2 && !payees_all(tx, |script| script.is_pq_coinbase_eligible(network, next)) {
        return Some("yugen-bundle-payee-not-pq");
    }
    if step >= 1
        && !payees_all(tx, |script| {
            !network.is_pq_coinbase_scheme_unusable_if(next, script, built)
        })
    {
        return Some("yugen-bundle-payee-scheme-inactive");
    }
    None
}

/// ycashd `yugen::TxRunScriptsAll`'s walk of a bundle's transfer bytes (`ycash6
/// src/yugen/state.cpp`): version, count `n`, `n` entries of 129 bytes, the payee count (2 bytes,
/// little endian), then `<len> <script>` per payee. Stops at the end of the bytes; a length that
/// runs past the end gives the bytes that are left.
pub(crate) fn run_scripts_all(b: &[u8], mut pred: impl FnMut(&[u8]) -> bool) -> bool {
    if b.len() < 2 {
        return true;
    }
    let mut o = 2 + 129 * usize::from(b[1]);
    if o + 2 > b.len() {
        return true;
    }
    let payees = usize::from(b[o]) | (usize::from(b[o + 1]) << 8);
    o += 2;
    let mut i = 0;
    while i < payees && o < b.len() {
        let len = usize::from(b[o]).min(b.len() - o - 1);
        if !pred(&b[o + 1..o + 1 + len]) {
            return false;
        }
        o += 1 + usize::from(b[o]);
        i += 1;
    }
    true
}

/// ycashd `TxRunBytesMax` of a bundle (0 for anything else, or a field that does not decode,
/// which the rules refuse on their own).
fn run_bytes_max(tx: &UnminedTx) -> u64 {
    match tx.transaction().yugen() {
        Some(field) if field.is_bundle() => kogany_yugen::bundle::decode(&field.transfer)
            .map(|b| kogany_yugen::bundle::run_bytes_max(&b))
            .unwrap_or(0),
        _ => 0,
    }
}

/// The active tip moved: the refusal cache is emptied (ycashd `TipChanged`). A check also
/// empties it when it finds another tip than the cache's.
pub fn tip_changed(tip: block::Hash) {
    with_policy(|p| {
        if p.refused.tip != Some(tip) {
            p.refused.map.clear();
            p.refused.tip = Some(tip);
        }
    });
}

/// The refusal key: the tip and every byte the candidate carries, proofs included (ycashd
/// `RefusalKey`; M5-D8: a copy with other proofs is judged on its own).
fn refusal_key(tip: &block::Hash, tx: &UnminedTx, bundle_proofs: &[Vec<u8>]) -> [u8; 32] {
    let field = tx.transaction().yugen();
    let mut proofs: Vec<&[u8]> = Vec::new();
    if let Some(field) = field {
        proofs.push(&field.proof_a);
        proofs.push(&field.proof_b);
    }
    proofs.extend(bundle_proofs.iter().map(Vec::as_slice));
    let auth = tx
        .id()
        .auth_digest()
        .map(|d| d.0.to_vec())
        .unwrap_or_else(|| vec![0xff; 32]);
    RefusalCache::key(&tip.0, &tx.id().mined_id().0, &auth, &proofs)
}

/// Is this exact candidate refused at `tip` (ycashd `KnownRefused`, cheap)? A peer's candidate
/// that is, is not judged again; the peer's back-off counts it.
pub fn known_refused(tip: &block::Hash, tx: &UnminedTx) -> Option<&'static str> {
    if !tx.transaction().is_yugen() {
        return None;
    }
    let bundle = candidate_proofs(tx).unwrap_or_default();
    let key = refusal_key(tip, tx, &bundle);
    with_policy(|p| {
        (p.refused.tip == Some(*tip))
            .then(|| p.refused.map.get(&key).copied())
            .flatten()
    })
}

/// A trial block at `height` on `parent` holding `tx` alone, with a bundle's proofs as its
/// sidecar (ycashd `CheckMempoolTx`'s `one`). Never verified as a block: only its
/// transactions and sidecar are read.
fn trial_block(parent: block::Hash, tx: &UnminedTx, bundle_proofs: Option<Vec<Vec<u8>>>) -> Block {
    let header = Header {
        version: 4,
        previous_block_hash: parent,
        merkle_root: merkle::Root([0; 32]),
        commitment_bytes: HexDebug([0; 32]),
        time: Utc::now(),
        difficulty_threshold: CompactDifficulty::from_le_bytes([0; 4]),
        nonce: HexDebug([0; 32]),
        solution: Solution::for_proposal(),
    };
    Block {
        header: Arc::new(header),
        transactions: vec![tx.transaction().clone()],
        yugen_proofs: YugenSidecar {
            entries: bundle_proofs
                .map(|proofs| {
                    vec![YugenProofEntry {
                        txid: tx.id().mined_id(),
                        proofs,
                    }]
                })
                .unwrap_or_default(),
        },
    }
}

/// The current time in microseconds (ycashd `GetTimeMicros`).
fn now_micros() -> i64 {
    Utc::now().timestamp_micros()
}

/// ycashd's Yugen mempool check of `tx` (on the state's network), relayed by `peer` (`None`: the node's own, from
/// `sendrawtransaction` or the wallet, never answered from the cache and never budgeted),
/// at the height after the best chain tip. `per_minute` is the verification budget
/// (`-yugenpeerverifyrate`, 0 for none).
pub async fn check<S>(
    state: S,
    tx: &UnminedTx,
    peer: Option<IpAddr>,
    per_minute: i64,
) -> Result<(), Refusal>
where
    S: Service<zs::ReadRequest, Response = zs::ReadResponse, Error = BoxError> + Send + 'static,
    S::Future: Send + 'static,
{
    if !tx.transaction().is_yugen() {
        return Ok(());
    }
    let trial = match state
        .oneshot(zs::ReadRequest::YugenMempoolTrial(tx.transaction().clone()))
        .await
    {
        Ok(zs::ReadResponse::YugenMempoolTrial(trial)) => trial,
        _ => return Err(Refusal::new("yugen-state-unavailable", false, false)),
    };
    let network = &trial.network;
    let Some((tip_height, tip)) = trial.tip else {
        return Err(Refusal::new("yugen-state-unavailable", false, false));
    };
    let outcome = match trial.outcome {
        zs::yugen::YugenTrialOutcome::NotYugen => return Ok(()),
        // ycashd `PreCheckMempoolTx`: DoS 0, no token, not corruption possible.
        zs::yugen::YugenTrialOutcome::PreCheck(reason) => {
            return Err(Refusal::new(reason, false, false))
        }
        outcome => outcome,
    };
    let is_bundle = tx.transaction().yugen().is_some_and(|f| f.is_bundle());
    let bundle_proofs = if is_bundle {
        match candidate_proofs(tx) {
            Some(p) => {
                // N-D20: a bundle no template would select is refused, loudly.
                let pb = p.iter().map(|x| x.len() as u64).sum::<u64>();
                if !fits_template_budget(tx.size() as u64, pb, run_bytes_max(tx)) {
                    return Err(Refusal::new(
                        "yugen-bundle-over-template-budget",
                        true,
                        false,
                    ));
                }
                // The PQ coinbase rule's payee policy at the next height (DoS 0).
                if let Some(reason) = tip_height
                    .next()
                    .ok()
                    .and_then(|next| payee_policy_refusal(tx, network, next))
                {
                    return Err(Refusal::new(reason, false, false));
                }
                Some(p)
            }
            // N-D19: a copy without its proofs must not keep out the copy that brings them.
            None => return Err(Refusal::new("bad-yugen-bundle-proofs-missing", true, false)),
        }
    } else {
        None
    };
    tip_changed(tip);
    let key = refusal_key(&tip, tx, bundle_proofs.as_deref().unwrap_or_default());
    if let Some(peer) = peer {
        if let Some(reason) = with_policy(|p| p.refused.map.get(&key).copied()) {
            return Err(Refusal::new(reason, true, true));
        }
        if !with_policy(|p| p.budget.take(now_micros(), per_minute, peer)) {
            let mut refusal = Refusal::new(VERIFY_DEFERRED, true, false);
            refusal.deferred = true;
            return Err(refusal);
        }
    }
    let Ok(height) = tip_height.next() else {
        return Err(Refusal::new("yugen-state-unavailable", false, false));
    };
    let ended = match outcome {
        zs::yugen::YugenTrialOutcome::Refused(reject) => Err((CheckEnd::Refused, reject.reason)),
        zs::yugen::YugenTrialOutcome::NodeFault(_) => {
            Err((CheckEnd::NodeFault, "yugen-state-unavailable"))
        }
        zs::yugen::YugenTrialOutcome::Pass {
            leaf_anchor: Some((ha, anchor)),
            ..
        } => verify_leaf(network, height, tx, ha, anchor).await,
        zs::yugen::YugenTrialOutcome::Pass {
            bundle: Some(coins),
            ..
        } => {
            let block = trial_block(tip, tx, bundle_proofs);
            verify_bundle(network, height, &block, *coins).await
        }
        zs::yugen::YugenTrialOutcome::Pass { .. } => {
            Err((CheckEnd::NodeFault, "yugen-state-unavailable"))
        }
        zs::yugen::YugenTrialOutcome::NotYugen | zs::yugen::YugenTrialOutcome::PreCheck(_) => {
            unreachable!("answered above")
        }
    };
    let Err((end, reason)) = ended else {
        // N-D19: a relayed bundle's proofs are kept once they verified with it.
        if let Some(p) = tx.yugen_bundle_proofs() {
            put_proofs(tx.id().mined_id(), p.as_ref().clone());
        }
        return Ok(());
    };
    let judgement = judge(&end, peer.is_some());
    if judgement.remembered {
        with_policy(|p| {
            if p.refused.tip == Some(tip) {
                p.refused.map.put(key, reason);
            }
        });
    }
    // Every refusal here may follow from the proofs: corruption possible (M5-D7).
    Err(Refusal::new(reason, true, judgement.judged))
}

type Ended = Result<(), (CheckEnd, &'static str)>;

fn branch_id(network: &Network, height: Height) -> u32 {
    NetworkUpgrade::current(network, height)
        .branch_id_on(network)
        .map(u32::from)
        .unwrap_or_default()
}

fn helper_end<T>(outcome: Outcome<T>, refused: &'static str) -> Ended {
    match outcome {
        Outcome::Accept(_) => Ok(()),
        Outcome::Reject(_) => Err((CheckEnd::Refused, refused)),
        Outcome::Failure(f) => Err((CheckEnd::HelperFailed(f.fault), VERIFIER_FAILED)),
    }
}

/// A leaf's proofs against its anchor (§7.9 rules 5 and 6, as the block verifier checks them).
async fn verify_leaf(
    network: &Network,
    height: Height,
    tx: &UnminedTx,
    anchor_height: u32,
    anchor: kogany_yugen::state::AnchorRecord,
) -> Ended {
    let transaction::Transaction::V4 {
        outputs,
        yugen: Some(field),
        ..
    } = tx.transaction().as_ref()
    else {
        return Err((CheckEnd::NodeFault, "yugen-state-unavailable"));
    };
    let input = LeafInput {
        transfer: field.transfer.clone(),
        branch_id: branch_id(network, height),
        network: network_byte(network),
        anchor_height,
        anchor_root: anchor.root,
        anchor_block_hash: anchor.block_hash,
        reg_root: anchor.reg_root,
        vout: outputs
            .zcash_serialize_to_vec()
            .expect("serializing to a vector never fails"),
        auth_mode: 0,
        proof_a: field.proof_a.clone(),
        proof_b: field.proof_b.clone(),
    };
    match tokio::task::spawn_blocking(move || verifiers().verify_leaf(&input)).await {
        Ok(outcome) => helper_end(outcome, "bad-yugen-proof"),
        Err(_) => Err((CheckEnd::HelperFailed(Fault::None), VERIFIER_FAILED)),
    }
}

/// A bundle's proofs (B5) and its masked rules (B6, B8, the record run, W5) for its decision.
async fn verify_bundle(
    network: &Network,
    height: Height,
    block: &Block,
    coins: zs::yugen::BundleCoins,
) -> Ended {
    let (Some(activation), Some(tx), Some(entry)) = (
        network.yugen_activation_height(),
        block.transactions.first(),
        block.yugen_proofs.entries.first(),
    ) else {
        return Err((CheckEnd::NodeFault, "yugen-state-unavailable"));
    };
    let Some(field) = tx.yugen() else {
        return Err((CheckEnd::NodeFault, "yugen-state-unavailable"));
    };
    let [proof_a, proof_b] = entry.proofs.as_slice() else {
        return Err((CheckEnd::Refused, "bad-yugen-bundle-proof-count"));
    };
    let max = kogany_yugen::yugen_ref::params::PROOF_BYTES_MAX;
    if [proof_a, proof_b]
        .iter()
        .any(|p| p.is_empty() || u64::try_from(p.len()).unwrap_or(u64::MAX) > max)
    {
        return Err((CheckEnd::Refused, "bad-yugen-proof-too-long"));
    }
    let input = BundleInput {
        bundle: field.transfer.clone(),
        height: height.0,
        branch_id: branch_id(network, height),
        network: network_byte(network),
        activation: activation.0,
        mode: 0,
        proof_a: proof_a.clone(),
        proof_b: proof_b.clone(),
        check_proofs: true,
        stub: crate::block::yugen::stub_proofs() && network.kind() == NetworkKind::Regtest,
        applied: None,
    };
    let outcome = match tokio::task::spawn_blocking(move || {
        verifiers().verify_bundle(&input, Context::Mempool)
    })
    .await
    {
        Ok(outcome) => outcome,
        Err(_) => return Err((CheckEnd::HelperFailed(Fault::None), VERIFIER_FAILED)),
    };
    match outcome {
        Outcome::Accept(_) => {}
        Outcome::Reject(reject) if reject.proofs_bound => {
            return Err((CheckEnd::Refused, "bad-yugen-bundle-proof"))
        }
        Outcome::Reject(_) => return Err((CheckEnd::Refused, "bad-yugen-bundle-proof-unbound")),
        Outcome::Failure(f) => return Err((CheckEnd::HelperFailed(f.fault), VERIFIER_FAILED)),
    }
    let network = network.clone();
    let block = block.clone();
    match tokio::task::spawn_blocking(move || {
        zs::check::yugen::bundle_masked_rules(
            &network,
            &block,
            height,
            std::slice::from_ref(&coins),
        )
    })
    .await
    {
        Ok(Ok(_)) => Ok(()),
        // The masked pass's own helper failure (ycashd `fail` after the transfer hashes).
        Ok(Err(reject)) if reject.reason == VERIFIER_FAILED => {
            Err((CheckEnd::HelperFailed(Fault::None), VERIFIER_FAILED))
        }
        Ok(Err(reject)) => Err((CheckEnd::Refused, reject.reason)),
        Err(_) => Err((CheckEnd::HelperFailed(Fault::None), VERIFIER_FAILED)),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use kogany_yugen::reject::Reject;
    use zakura_chain::{
        parameters::testnet::{ConfiguredActivationHeights, RegtestParameters},
        serialization::ZcashDeserializeInto,
    };
    use zs::yugen::{YugenMempoolTrial, YugenTrialOutcome};

    use super::*;

    fn network() -> Network {
        Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
            vault: Some(16),
            yugen: Some(32),
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            ..Default::default()
        }))
    }

    fn leaf() -> UnminedTx {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/yugen/yv/transactions.json");
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
        let v = doc["transactions"]
            .as_array()
            .expect("transactions")
            .iter()
            .find(|v| v["name"] == "leaf-plain")
            .expect("the vector exists")
            .clone();
        let tx: transaction::Transaction = hex::decode(v["encoding"].as_str().expect("hex"))
            .expect("hex")
            .zcash_deserialize_into()
            .expect("the vector parses");
        UnminedTx::from(tx)
    }

    /// A read state answering every trial with `outcome` at tip `tip` (height 40), counting
    /// the trials.
    fn state(
        tip: u8,
        outcome: YugenTrialOutcome,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    ) -> impl Service<
        zs::ReadRequest,
        Response = zs::ReadResponse,
        Error = BoxError,
        Future = futures::future::Ready<Result<zs::ReadResponse, BoxError>>,
    > + Send
           + 'static {
        tower::service_fn(move |request| {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            futures::future::ready(match request {
                zs::ReadRequest::YugenMempoolTrial(_) => {
                    Ok(zs::ReadResponse::YugenMempoolTrial(YugenMempoolTrial {
                        network: network(),
                        tip: Some((Height(40), block::Hash([tip; 32]))),
                        outcome: outcome.clone(),
                    }))
                }
                _ => Err("unexpected request".into()),
            })
        })
    }

    fn peer(n: u8) -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::new(10, 9, 0, n)))
    }

    fn reason(refusal: &Refusal) -> &'static str {
        match refusal.error {
            TransactionError::YugenRejected { reason, .. } => reason,
            _ => panic!("not a Yugen refusal"),
        }
    }

    /// The policy state is the process's (one tip at a time): these tests take turns.
    async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
        static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        LOCK.lock().await
    }

    fn calls() -> Arc<std::sync::atomic::AtomicUsize> {
        Arc::new(std::sync::atomic::AtomicUsize::new(0))
    }

    /// ycash6 `PreCheckMempoolTx`: cheap, no token, not judged, not corruption possible.
    #[tokio::test]
    async fn precheck_refusals_are_not_judged() {
        let _serial = serial().await;
        let refusal = check(
            state(1, YugenTrialOutcome::PreCheck("bad-yugen-anchor"), calls()),
            &leaf(),
            peer(1),
            0,
        )
        .await
        .unwrap_err();
        assert_eq!(reason(&refusal), "bad-yugen-anchor");
        assert!(!refusal.judged && !refusal.deferred);
        assert!(matches!(
            refusal.error,
            TransactionError::YugenRejected {
                score: 0,
                corruption_possible: false,
                ..
            }
        ));
    }

    /// ycash6 `Yugen.MempoolBundleSkipsIsRemembered` (a refusal by the pool rules): remembered
    /// at this tip, judged, answered from the cache for a peer, never for the node's own.
    #[tokio::test]
    async fn a_refusal_is_remembered_at_its_tip_for_peers_only() {
        let _serial = serial().await;
        let outcome = YugenTrialOutcome::Refused(Reject::consensus("bad-yugen-bundle-skips", 0));
        let refusal = check(state(2, outcome.clone(), calls()), &leaf(), peer(2), 0)
            .await
            .unwrap_err();
        assert_eq!(reason(&refusal), "bad-yugen-bundle-skips");
        assert!(refusal.judged);
        assert_eq!(
            known_refused(&block::Hash([2; 32]), &leaf()),
            Some("bad-yugen-bundle-skips")
        );
        // Another peer's copy is answered from the cache, and counts in its back-off.
        let cached = check(
            state(2, YugenTrialOutcome::NodeFault(String::new()), calls()),
            &leaf(),
            peer(3),
            0,
        )
        .await
        .unwrap_err();
        assert_eq!(reason(&cached), "bad-yugen-bundle-skips");
        assert!(cached.judged);
        // The node's own copy is checked again (here, a node fault: not remembered).
        let own = check(
            state(2, YugenTrialOutcome::NodeFault(String::new()), calls()),
            &leaf(),
            None,
            0,
        )
        .await
        .unwrap_err();
        assert_eq!(reason(&own), "yugen-state-unavailable");
        assert!(!own.judged);
        // A copy with other proofs has another key (M5-D8).
        let mut other = leaf().transaction().as_ref().clone();
        if let transaction::Transaction::V4 {
            yugen: Some(field), ..
        } = &mut other
        {
            field.proof_a[0] ^= 1;
        }
        assert_eq!(
            known_refused(&block::Hash([2; 32]), &UnminedTx::from(other)),
            None
        );
        // The tip moves: the cache is emptied.
        tip_changed(block::Hash([0x22; 32]));
        assert_eq!(known_refused(&block::Hash([2; 32]), &leaf()), None);
    }

    /// A bundle from ycash6's shared block vectors.
    fn bundle() -> UnminedTx {
        use zakura_chain::serialization::ZcashDeserialize;
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/yugen/yv/blocks.json");
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
        let v = doc["blocks"]
            .as_array()
            .expect("blocks")
            .iter()
            .find(|v| v["name"] == "block-leaves-and-bundles")
            .expect("the vector exists")
            .clone();
        let bytes = hex::decode(v["network_encoding"].as_str().expect("hex")).expect("hex");
        // The sidecar after the transactions is left unread.
        let block = Block::zcash_deserialize(&bytes[..]).expect("the vector parses");
        let tx = block
            .transactions
            .iter()
            .find(|tx| tx.yugen().is_some_and(|f| f.is_bundle()))
            .expect("a bundle")
            .clone();
        UnminedTx::from(tx)
    }

    /// ycash6 PR #172 review 2: the proofs are outside the txid and wtxid, so a peer's copy of an
    /// honest bundle with proofs padded over the template budget is refused as corruption
    /// possible (not kept on the rejected list, not remembered, not judged), and the same
    /// transaction with fitting proofs from another peer is still checked (here it reaches the
    /// trial outcome, a node fault, instead of a cached refusal).
    #[tokio::test]
    async fn a_padded_over_budget_copy_keeps_no_honest_copy_out() {
        let _serial = serial().await;
        let outcome = YugenTrialOutcome::NodeFault(String::new());
        let padded = bundle().with_yugen_bundle_proofs(Some(Arc::new(vec![
            vec![1u8; 1_800_000],
            vec![2u8; 630_000],
        ])));
        let refusal = check(state(6, outcome.clone(), calls()), &padded, peer(6), 0)
            .await
            .unwrap_err();
        assert_eq!(reason(&refusal), "yugen-bundle-over-template-budget");
        assert!(!refusal.judged && !refusal.deferred);
        assert!(matches!(
            refusal.error,
            TransactionError::YugenRejected {
                score: 0,
                corruption_possible: true,
                ..
            }
        ));
        let valid = bundle()
            .with_yugen_bundle_proofs(Some(Arc::new(vec![vec![1u8; 1500], vec![2u8; 900_000]])));
        assert_eq!(known_refused(&block::Hash([6; 32]), &valid), None);
        let checked = check(state(6, outcome, calls()), &valid, peer(7), 0)
            .await
            .unwrap_err();
        assert_eq!(reason(&checked), "yugen-state-unavailable");
    }

    /// The PQ coinbase rule, step 2 (policy; ycashd `yugen-bundle-payee-not-pq`): where the next
    /// block is under step 2, a bundle whose payee table names a script that is not
    /// post-quantum is refused, DoS 0 and not as corruption; one whose payees are post-quantum,
    /// and any bundle below step 2, goes on to the trial.
    #[tokio::test]
    async fn a_bundle_with_a_legacy_payee_is_refused_from_step2() {
        let _serial = serial().await;
        // The YV bundle with records, each claimed by `payee`, with proofs within the budget.
        let bundle_paying = |payee: &[u8]| {
            use kogany_yugen::yugen_ref::bundle::Node;
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../testdata/yugen/yv/transactions.json");
            let doc: serde_json::Value =
                serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
            let v = doc["transactions"]
                .as_array()
                .expect("transactions")
                .iter()
                .find(|v| v["name"] == "bundle-records")
                .expect("the vector exists")
                .clone();
            let mut tx: transaction::Transaction =
                hex::decode(v["encoding"].as_str().expect("hex"))
                    .expect("hex")
                    .zcash_deserialize_into()
                    .expect("the vector parses");
            if let transaction::Transaction::V4 {
                yugen: Some(field), ..
            } = &mut tx
            {
                let mut b = kogany_yugen::bundle::decode(&field.transfer).expect("decodes");
                let (Node::Sub { recs, .. } | Node::Merge { recs, .. }) = &mut b.tree;
                assert!(!recs.is_empty(), "the vector has a payee table");
                for rec in recs.iter_mut() {
                    *rec = payee.to_vec();
                }
                field.transfer = b.encode();
            }
            UnminedTx::from(tx)
                .with_yugen_bundle_proofs(Some(Arc::new(vec![vec![1u8; 8], vec![2u8; 8]])))
        };
        let mut p2pkh = vec![0x76, 0xa9, 0x14];
        p2pkh.extend_from_slice(&[0x12; 20]);
        p2pkh.extend_from_slice(&[0x88, 0xac]);
        let mut pqpkh = vec![0x20];
        pqpkh.extend_from_slice(&[0x13; 32]);
        pqpkh.extend_from_slice(&[0x51, 0xc2]);

        // The tip is at 40: step 2 at 41 binds the next block, step 2 at 42 does not yet.
        let state_with_step2 = |tip: u8, step2: u32| {
            let network =
                Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
                    vault: Some(16),
                    yugen: Some(32),
                    pq_coinbase_step2: Some(step2),
                    overwinter: Some(1),
                    sapling: Some(1),
                    blossom: Some(1),
                    heartwood: Some(1),
                    canopy: Some(1),
                    ..Default::default()
                }));
            tower::service_fn(move |request| {
                futures::future::ready(match request {
                    zs::ReadRequest::YugenMempoolTrial(_) => {
                        Ok(zs::ReadResponse::YugenMempoolTrial(YugenMempoolTrial {
                            network: network.clone(),
                            tip: Some((Height(40), block::Hash([tip; 32]))),
                            outcome: YugenTrialOutcome::NodeFault(String::new()),
                        }))
                    }
                    _ => Err::<_, BoxError>("unexpected request".into()),
                })
            })
        };

        let legacy = bundle_paying(&p2pkh);
        let refusal = check(state_with_step2(0x51, 41), &legacy, peer(8), 0)
            .await
            .unwrap_err();
        assert_eq!(reason(&refusal), "yugen-bundle-payee-not-pq");
        assert!(matches!(
            refusal.error,
            TransactionError::YugenRejected {
                score: 0,
                corruption_possible: false,
                ..
            }
        ));
        // A post-quantum payee, and the legacy one a block earlier, reach the trial.
        for (tip, step2, tx) in [
            (0x52, 41, bundle_paying(&pqpkh)),
            (0x53, 42, bundle_paying(&p2pkh)),
        ] {
            let checked = check(state_with_step2(tip, step2), &tx, peer(8), 0)
                .await
                .unwrap_err();
            assert_eq!(reason(&checked), "yugen-state-unavailable");
        }

        // From step 1 (here PQREADY's height, 16, Regtest's default) a payee script of a
        // post-quantum scheme that is not active at the next height is refused too, DoS 0
        // (ycashd `yugen-bundle-payee-scheme-inactive`): FN-DSA-512 on a Regtest with no
        // Falcon height, in the grace period and under step 2.
        let mut falcon = pqpkh.clone();
        falcon[33] = 0x52;
        for (tip, step2) in [(0x54, 41), (0x55, 42)] {
            let refusal = check(
                state_with_step2(tip, step2),
                &bundle_paying(&falcon),
                peer(8),
                0,
            )
            .await
            .unwrap_err();
            assert_eq!(reason(&refusal), "yugen-bundle-payee-scheme-inactive");
            assert!(matches!(
                refusal.error,
                TransactionError::YugenRejected {
                    score: 0,
                    corruption_possible: false,
                    ..
                }
            ));
        }

        // A Bonsai payee, with Bonsai built (as this node is): refused until the first-use
        // height (ycashd `IsPQCoinbaseSchemeUnusable`), also where the scheme is active. From
        // there the policy passes it and the bundle verifier refuses it (`payout_template_ok`
        // takes schemes 1 and 2 only: `bad-yugen-bundle-proof`, as ycash6). Not built: an
        // ordinary script, which the grace period takes.
        let all: fn(PqFeature) -> bool = |_| true;
        let no_bonsai: fn(PqFeature) -> bool = |f| f != PqFeature::Bonsai;
        let network = Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
            vault: Some(16),
            yugen: Some(32),
            pq_bonsai: Some(40),
            pq_features_use: Some(48),
            overwinter: Some(1),
            sapling: Some(1),
            blossom: Some(1),
            heartwood: Some(1),
            canopy: Some(1),
            ..Default::default()
        }));
        let mut bonsai = pqpkh.clone();
        bonsai[33] = 0x53;
        let bonsai = bundle_paying(&bonsai);
        for next in [39, 40, 47, 48] {
            assert_eq!(
                payee_policy_refusal_if(&bonsai, &network, Height(next), all),
                (next < 48).then_some("yugen-bundle-payee-scheme-inactive"),
                "{next}"
            );
            assert_eq!(
                payee_policy_refusal(&bonsai, &network, Height(next)),
                (next < 48).then_some("yugen-bundle-payee-scheme-inactive"),
                "{next}"
            );
            assert_eq!(
                payee_policy_refusal_if(&bonsai, &network, Height(next), no_bonsai),
                None,
                "{next}"
            );
        }
    }

    /// ycash6 `Yugen.MempoolModuleFaultIsNotJudged`: a node-local fault is neither remembered
    /// nor judged.
    #[tokio::test]
    async fn a_node_fault_is_not_judged() {
        let _serial = serial().await;
        let refusal = check(
            state(
                4,
                YugenTrialOutcome::NodeFault("module".to_owned()),
                calls(),
            ),
            &leaf(),
            peer(4),
            0,
        )
        .await
        .unwrap_err();
        assert!(!refusal.judged);
        assert_eq!(known_refused(&block::Hash([4; 32]), &leaf()), None);
    }

    /// ycash6 `Yugen.PeerVerifyBudget` in the check: without a token a peer's candidate is
    /// deferred, not refused; the node's own is never budgeted.
    #[tokio::test]
    async fn no_token_defers() {
        let _serial = serial().await;
        let outcome = YugenTrialOutcome::NodeFault(String::new());
        let peer = peer(5);
        let mut deferred = None;
        for _ in 0..3 {
            let refusal = check(state(5, outcome.clone(), calls()), &leaf(), peer, 1)
                .await
                .unwrap_err();
            if refusal.deferred {
                deferred = Some(refusal);
                break;
            }
        }
        let deferred = deferred.expect("one token a minute runs out");
        assert_eq!(reason(&deferred), VERIFY_DEFERRED);
        assert!(!deferred.judged);
        let own = check(state(5, outcome, calls()), &leaf(), None, 1)
            .await
            .unwrap_err();
        assert!(!own.deferred);
    }
}

#[cfg(test)]
mod relay_budget_tests {
    use super::*;

    /// N-D19: the relayed-proof bound zakura-chain checks is yugen-ref's `PROOF_BYTES_MAX`.
    #[test]
    fn yugen_relay_proof_bound_is_proof_bytes_max() {
        assert_eq!(
            zakura_chain::block::yugen::RELAY_PROOF_BYTES_MAX as u64,
            kogany_yugen::yugen_ref::params::PROOF_BYTES_MAX
        );
    }

    /// N-D20: the template budget is W5 less the coinbase reserve, and W5's byte bound.
    #[test]
    fn yugen_template_budget_is_w5_less_the_reserve() {
        use kogany_yugen::params::{
            BLOCK_BYTES_MAX, BLOCK_WEIGHT_MAX, LEAF_BYTES_RESERVE, LEAF_RESERVE,
        };
        let w5 = BLOCK_WEIGHT_MAX - LEAF_RESERVE as u64;
        let room = w5 - TEMPLATE_COINBASE_RESERVE;
        assert!(fits_template_budget(10_000, room - 10_000 - 500, 500));
        assert!(!fits_template_budget(10_000, room - 10_000 - 500 + 1, 500));
        // Within W5 but not the reserve: refused.
        assert!(!fits_template_budget(10_000, w5 - 10_000 - 500, 500));
        let bytes = BLOCK_BYTES_MAX - LEAF_BYTES_RESERVE as u64;
        assert!(!fits_template_budget(bytes, 0, 1));
    }
}

#[cfg(test)]
mod payee_walk_tests {
    use super::run_scripts_all;

    /// TX_PQPKH `0x20 <keyHash:32> OP_<scheme> OP_CHECKPQSIG`.
    fn pq(scheme: u8) -> Vec<u8> {
        let mut script = vec![0x20];
        script.extend([0x11; 32]);
        script.extend([0x50 + scheme, 0xc2]);
        script
    }

    fn p2pkh() -> Vec<u8> {
        let mut script = vec![0x76, 0xa9, 0x14];
        script.extend([0x22; 20]);
        script.extend([0x88, 0xac]);
        script
    }

    fn is_pq(script: &[u8]) -> bool {
        zakura_chain::transparent::Script::new(script).is_pq_coinbase_eligible(
            &zakura_chain::parameters::Network::Mainnet,
            zakura_chain::block::Height(0),
        )
    }

    /// ycash6 `pq_coinbase_run_scripts_all`'s table: version, count 1, one 129-byte entry, the
    /// payee count, then `<len> <script>` per payee.
    fn table(payees: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![1, 0x01, 0x02];
        b.extend([0xaa; 128]);
        b.push((payees.len() & 0xff) as u8);
        b.push((payees.len() >> 8) as u8);
        for script in payees {
            b.push(script.len() as u8);
            b.extend(script);
        }
        b
    }

    /// ycash6 `pq_coinbase_run_scripts_all`, case by case: the same walk gives the same answers,
    /// malformed tables included.
    #[test]
    fn the_walk_answers_as_ycashd() {
        let (slh, falcon, legacy) = (pq(1), pq(2), p2pkh());
        assert!(run_scripts_all(
            &table(&[slh.clone(), falcon.clone()]),
            is_pq
        ));
        assert!(!run_scripts_all(
            &table(&[slh.clone(), legacy.clone()]),
            is_pq
        ));
        assert!(!run_scripts_all(
            &table(&[legacy.clone(), slh.clone()]),
            is_pq
        ));
        assert!(run_scripts_all(&table(&[]), is_pq));
        assert!(run_scripts_all(&table(&[]), |_| false));
        let mut seen = 0;
        assert!(run_scripts_all(
            &table(&[slh.clone(), legacy.clone(), falcon.clone()]),
            |_| {
                seen += 1;
                true
            }
        ));
        assert_eq!(seen, 3);
        assert!(!run_scripts_all(
            &table(&[slh.clone(), falcon.clone()]),
            |s| s != falcon.as_slice()
        ));
        // Truncated tables: after the version byte, inside the entries, before the payee count.
        for len in [1, 2, 60, 131, 132] {
            let mut b = table(std::slice::from_ref(&legacy));
            b.truncate(len);
            assert!(run_scripts_all(&b, |_| false), "length {len}");
        }
        // The payee count says two, the bytes hold one: the one is read, nothing past the end.
        let mut b = table(std::slice::from_ref(&slh));
        b[131] = 2;
        let mut seen = 0;
        assert!(run_scripts_all(&b, |_| {
            seen += 1;
            true
        }));
        assert_eq!(seen, 1);
        // A length byte that runs past the end: the script is what is left.
        let mut b = table(std::slice::from_ref(&slh));
        b[133] = 200;
        let mut got = Vec::new();
        assert!(run_scripts_all(&b, |s| {
            got = s.to_vec();
            true
        }));
        assert_eq!(got, slh);
        assert!(!run_scripts_all(&b[..b.len() - 5], is_pq));
        b.truncate(134);
        assert!(run_scripts_all(&b, |s| {
            got = s.to_vec();
            true
        }));
        assert!(got.is_empty());
    }
}

//! kogany (Yugen M5, package Y4): the block weight bound W3 (spec §16.2).
//!
//! Four-part check (AGENTS.md rule 4): ycashd bounds a Yugen block's bytes without the sidecar
//! by the stock `MAX_BLOCK_SIZE` (W2, `CheckBlock` with `SER_DISK`) and the block plus its
//! sidecar proofs by `BLOCK_WEIGHT_MAX` (W3, `yugen::ConnectBlock`, `bad-yugen-block-weight`,
//! `BodyCorruption::Possible`; ycash6 `src/main.cpp:6209`, `src/yugen/state.cpp:1005` at
//! `upgrade/yugen` `2e17f797b`). Zakura's block decoder already bounds the header and
//! transactions by `MAX_BLOCK_BYTES` (W2) and reads the sidecar separately, but knows no
//! weight. So the adaptation is W3 in semantic block verification from Yugen's activation, as
//! a proof-dependent refusal (M5-D7: the proofs are outside every hash, the body is fetched
//! again, nothing is scored). W5 comes with the bundle rules (Y8). Rung: no new rule.

use std::{collections::BTreeMap, sync::OnceLock};

use kogany_yugen::{
    cache::{Config, Context, Verifiers},
    verify::{bundle::BundleInput, leaf::LeafInput, root::RootConfig, Outcome},
};
use tower::{Service, ServiceExt};
use zakura_chain::{
    block::{Block, Height},
    parameters::{Network, NetworkKind, NetworkUpgrade},
    serialization::ZcashSerialize,
    transaction::Transaction,
};
use zakura_state as zs;

use crate::{
    error::{BlockError, TransactionError},
    BoxError,
};

/// W3 for a block at `height`: nothing before Yugen; from Yugen, the block's bytes without its
/// sidecar plus every sidecar proof's bytes are at most `BLOCK_WEIGHT_MAX`.
pub fn check_weight(
    network: &Network,
    height: zakura_chain::block::Height,
    block: &Block,
) -> Result<(), BlockError> {
    if !network.is_yugen_active(height) {
        return Ok(());
    }
    let bytes = u64::try_from(block.serialized_size_without_sidecar()).unwrap_or(u64::MAX);
    let weight = kogany_yugen::weight::w3_weight(bytes, block.yugen_proofs.proof_bytes());
    kogany_yugen::weight::check_w3(weight).map_err(|reject| {
        // A block-level Yugen refusal travels as a transaction-class Yugen refusal, which
        // carries the corruption-possible classification (M5-D7).
        BlockError::Transaction(TransactionError::YugenRejected {
            reason: reject.reason,
            score: reject.misbehavior_score(),
            corruption_possible: !reject.is_verdict(),
        })
    })
}

/// §15.6 rule B1b clause (a) (SPEC-234) where Zakura's duplicate-transaction check stands: the
/// refusal of a block at `height` whose transactions repeat a txid, `stock` being that check's.
///
/// Four-part check (AGENTS.md rule 4): ycashd refuses a block whose Merkle tree pairs two
/// equal nodes in `CheckBlock` (`bad-txns-duplicate`, the body may be corrupt); any other
/// repeated transaction reaches `ConnectBlock`, where a bundle's second copy is refused first
/// thing in `ConnectBundleCoins` (`bad-yugen-bundle-duplicate`, DoS 100; ycash6
/// `src/main.cpp:6206-6210`, `src/yugen/state.cpp:591-596` at `b5/free-movement`). Zakura
/// refuses every repeated txid here, before the state sees the block, so the state's B1b test
/// never meets the same-block case. So the adaptation is ycashd's reason at this place: from
/// Yugen's activation, when the first repeated transaction ycashd's coins pass stops at is a
/// bundle (a mutated tree never comes here: `merkle_root_validity` refuses it first, as a
/// body). A repeated leaf without transparent inputs passes that pass (its nullifiers are
/// only collected there), so a bundle repeated after it is still the reason, as in
/// `[c, L, T, L, T]`; any other repeated transaction stops it first (its inputs are spent).
/// The verdict is Zakura's own either way. Rung: no new rule, a reject reason.
pub fn duplicate_reason(
    network: &Network,
    height: zakura_chain::block::Height,
    block: &Block,
    hashes: &[zakura_chain::transaction::Hash],
    stock: BlockError,
) -> BlockError {
    if !matches!(stock, BlockError::DuplicateTransaction) || !network.is_yugen_active(height) {
        return stock;
    }
    let stops_ycashd = (0..hashes.len())
        .filter(|&i| hashes[..i].contains(&hashes[i]))
        .filter_map(|i| block.transactions.get(i))
        .find(|tx| !(tx.is_yugen() && !tx.is_yugen_bundle() && tx.inputs().is_empty()));
    match stops_ycashd {
        Some(tx) if tx.is_yugen_bundle() => {
            BlockError::Transaction(TransactionError::YugenRejected {
                reason: "bad-yugen-bundle-duplicate",
                score: 100,
                corruption_possible: false,
            })
        }
        _ => stock,
    }
}

/// kogany (Yugen M5, plan §2.12): the node's `[yugen]` configuration section, ycashd's
/// `-yugenbplan`, `-yugenverifytimeout`, `-yugenmempoolverifytimeout`, `-yugenpeerverifyrate`
/// and the regtest-only `-yugenteststubproofs`, with ycashd's defaults (ycash6 `src/init.cpp:
/// 554-557`, `src/yugen/state.h:154-155` at `upgrade/yugen`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct YugenConfig {
    /// The System B verifying plan directory (`-yugenbplan`); without it every root
    /// verification is a node failure, never a verdict.
    pub b_plan: Option<std::path::PathBuf>,
    /// Seconds before a root verification of a block is a node failure (`-yugenverifytimeout`).
    pub verify_timeout: u64,
    /// The same for a mempool candidate (`-yugenmempoolverifytimeout`).
    pub mempool_verify_timeout: u64,
    /// Yugen transactions from peers judged per minute at most, shared fairly between peers
    /// (`-yugenpeerverifyrate`; 0: no limit).
    pub peer_verify_rate: i64,
    /// Bytes of leaf transactions (transfers and deposits; bundles are not counted) the mempool
    /// holds at most (`-yugenleafpoolbytes`; 0: no cap). Mempool policy.
    pub leaf_pool_bytes: u64,
    /// `yugen_checktransfer` `"cheap"` calls served per minute (a token bucket, burst the same;
    /// an empty one answers `-25` `busy`), ycashd's `-yugencheckcheaprate`. RPC policy only.
    pub check_cheap_rate: i64,
    /// `yugen_checktransfer` `"proofs"` calls verified at once (a bounded worker pool; full
    /// answers `-25` `busy`; 0 disables them), ycashd's `-yugencheckworkers`. A worker is held
    /// until its verification ends, even when the call is cancelled. RPC policy only.
    pub check_workers: u32,
    /// Regtest only: System B proofs are stubs (`-yugenteststubproofs`).
    pub test_stub_proofs: bool,
    /// Long-lived System B root verifiers (`-yugenbundleworkers`), each holding the plan
    /// (about 9.6 GB) loaded once at startup instead of a child per root verification; at most
    /// 8. 0 (the default): a child per root verification, as before. Needs `b_plan`.
    pub bundle_workers: usize,
    /// Regtest only, for tests: the next this many blocks at or above Yugen's activation find
    /// the pool state unavailable when they connect, a node fault and never a verdict
    /// (ycashd's `-yugentestfault=coins:<n>`).
    pub test_connect_faults: u32,
}

impl Default for YugenConfig {
    fn default() -> Self {
        YugenConfig {
            b_plan: None,
            verify_timeout: kogany_yugen::verify::DEFAULT_VERIFY_TIMEOUT.as_secs(),
            mempool_verify_timeout: kogany_yugen::verify::DEFAULT_MEMPOOL_VERIFY_TIMEOUT.as_secs(),
            peer_verify_rate: kogany_yugen::relay::DEFAULT_PEER_VERIFY_RATE,
            leaf_pool_bytes: kogany_yugen::relay::DEFAULT_LEAF_POOL_BYTES,
            check_cheap_rate: DEFAULT_CHECK_CHEAP_RATE,
            check_workers: DEFAULT_CHECK_WORKERS,
            test_stub_proofs: false,
            bundle_workers: 0,
            test_connect_faults: 0,
        }
    }
}

impl YugenConfig {
    /// Whether every key is at its default (the section is then omitted from generated configs).
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// The configuration in force: the verifiers' (root, timeouts), the stub switch, the peer rate.
#[derive(Debug)]
pub(crate) struct NodeYugen {
    pub(crate) verifiers: Config,
    pub(crate) stub_proofs: bool,
    pub(crate) peer_verify_rate: i64,
    pub(crate) leaf_pool_bytes: u64,
    pub(crate) check_cheap_rate: i64,
    pub(crate) check_workers: u32,
}

static CONFIG: OnceLock<NodeYugen> = OnceLock::new();

/// Sets the node's Yugen configuration from its `[yugen]` section, once at startup before the
/// first block or mempool candidate is verified. The first call wins; returns whether it was
/// this one. Refuses `test_stub_proofs` and `test_connect_faults` off regtest, as ycashd does.
pub fn configure(network: &Network, config: &YugenConfig) -> Result<bool, BoxError> {
    if config.test_stub_proofs && network.kind() != NetworkKind::Regtest {
        return Err("yugen.test_stub_proofs is regtest only".into());
    }
    if config.test_connect_faults > 0 {
        if network.kind() != NetworkKind::Regtest {
            return Err("yugen.test_connect_faults is regtest only".into());
        }
        zs::yugen::set_yugen_test_connect_faults(config.test_connect_faults);
    }
    if config.bundle_workers > 0 && config.b_plan.is_none() {
        return Err("yugen.bundle_workers needs yugen.b_plan".into());
    }
    if config.bundle_workers > kogany_yugen::verify::root::pool::MAX_WORKERS {
        return Err("yugen.bundle_workers is at most 8".into());
    }
    let root = RootConfig::own_binary(config.b_plan.clone())?;
    let mut verifiers = Config::new(root.clone());
    verifiers.verify_timeout = std::time::Duration::from_secs(config.verify_timeout);
    verifiers.mempool_verify_timeout =
        std::time::Duration::from_secs(config.mempool_verify_timeout);
    let first = CONFIG
        .set(NodeYugen {
            verifiers,
            stub_proofs: config.test_stub_proofs,
            peer_verify_rate: config.peer_verify_rate,
            leaf_pool_bytes: config.leaf_pool_bytes,
            check_cheap_rate: config.check_cheap_rate,
            check_workers: config.check_workers,
        })
        .is_ok();
    if first {
        // The workers load their plans in the background, one at a time.
        kogany_yugen::verify::root::pool::start_node_pool(
            root,
            config.bundle_workers,
            kogany_yugen::verify::root::pool::WARM_LOAD_TIMEOUT,
        );
    }
    Ok(first)
}

pub(crate) fn node_config() -> &'static NodeYugen {
    CONFIG.get_or_init(|| {
        let root = RootConfig::own_binary(None).unwrap_or(RootConfig {
            program: std::path::PathBuf::new(),
            prefix_args: Vec::new(),
            plan: None,
        });
        NodeYugen {
            verifiers: Config::new(root),
            stub_proofs: false,
            peer_verify_rate: kogany_yugen::relay::DEFAULT_PEER_VERIFY_RATE,
            leaf_pool_bytes: kogany_yugen::relay::DEFAULT_LEAF_POOL_BYTES,
            check_cheap_rate: DEFAULT_CHECK_CHEAP_RATE,
            check_workers: DEFAULT_CHECK_WORKERS,
        }
    })
}

/// Whether System B proofs are stubs (regtest's `yugen.test_stub_proofs`).
pub(crate) fn stub_proofs() -> bool {
    node_config().stub_proofs
}

/// The configured `yugen.peer_verify_rate`.
pub fn peer_verify_rate() -> i64 {
    node_config().peer_verify_rate
}

/// ycashd's `-yugencheckcheaprate` default.
pub const DEFAULT_CHECK_CHEAP_RATE: i64 = 6000;
/// ycashd's `-yugencheckworkers` default.
pub const DEFAULT_CHECK_WORKERS: u32 = 2;

/// The configured `yugen.check_cheap_rate` (ycashd `-yugencheckcheaprate`).
pub fn check_cheap_rate() -> i64 {
    node_config().check_cheap_rate
}

/// The configured `yugen.check_workers` (ycashd `-yugencheckworkers`).
pub fn check_workers() -> u32 {
    node_config().check_workers
}

/// The configured mempool verification timeout (ycashd `-yugenmempoolverifytimeout`): the
/// bound on how long `yugen_checktransfer` waits for its proofs.
pub fn mempool_verify_timeout() -> std::time::Duration {
    node_config().verifiers.mempool_verify_timeout
}

/// The configured `yugen.leaf_pool_bytes` (ycashd `-yugenleafpoolbytes`).
pub fn leaf_pool_bytes() -> u64 {
    node_config().leaf_pool_bytes
}

/// The node's leaf and bundle verifiers and their verified-proof cache (Y5), shared by every
/// block verification.
pub(crate) fn verifiers() -> &'static Verifiers {
    static VERIFIERS: OnceLock<Verifiers> = OnceLock::new();
    VERIFIERS.get_or_init(|| Verifiers::new(node_config().verifiers.clone()))
}

/// A Yugen refusal as the block verifier reports it (M5-D7: proof-dependent, never a verdict).
fn not_a_verdict(reason: &'static str) -> BlockError {
    BlockError::Transaction(TransactionError::YugenRejected {
        reason,
        score: 0,
        corruption_possible: true,
    })
}

/// ycash6's network byte in the proofs' context (`NetworkByte`: 0 mainnet, 2 regtest, 1 any
/// testnet).
pub(crate) fn network_byte(network: &Network) -> u8 {
    match network.kind() {
        NetworkKind::Mainnet => 0,
        NetworkKind::Regtest => 2,
        NetworkKind::Testnet => 1,
    }
}

/// kogany (Yugen M5, package Y7): §7.9 rules 5 and 6, the proofs of a block's leaves, verified
/// in-process (M5-D1) against the anchor each transfer names on the block's own chain, read
/// from its parent (M5-D4).
///
/// Four-part check (AGENTS.md rule 4): ycashd verifies each leaf's proofs in
/// `yugen::ConnectBlock` through `yugen-leafverify verify`, with the branch ID at the block's
/// height, the network byte, the anchor height, the root after the anchor block and its hash,
/// the registry root and the serialized outputs (`VerifyProofs`; a refusal is `bad-yugen-proof`
/// with `BodyCorruption::Possible`, any other outcome a verifier failure, never a verdict;
/// ycash6 `src/yugen/state.cpp:251,975` at `upgrade/yugen` `2e17f797b`). Zakura's semantic
/// verifier reads no Yugen state and knows no Yugen proof. So the adaptation is this stage in
/// the semantic block verifier, after the block's transaction checks and before the coinbase
/// bound, reading each anchor through [`zs::Request::YugenAnchor`]; the anchor, nullifier,
/// `K`, turnstile and cap rules stay contextual (`Transition::apply_leaf`). Rung: no new rule.
///
/// A leaf whose transfer does not decode, whose anchor slot does not resolve, or whose anchor
/// block is not on the parent's chain is not verified here: the structural and contextual
/// rules refuse it with ycashd's verdict. A parent the state does not know yet is a failure
/// (one read answers both, [`zs::yugen::YugenAnchorRead`]).
///
/// Returns the evidence the contextual check requires for every leaf it accepts
/// ([`zs::YugenLeafProofs::Verified`]): each verified leaf by its index in the block, with the
/// anchor height and the anchor its proofs verified against. A leaf not verified here is not
/// in it, so the contextual check cannot accept it.
pub async fn verify_leaf_proofs<S>(
    network: &Network,
    height: Height,
    block: &Block,
    state: S,
) -> Result<zs::YugenLeafProofs, BlockError>
where
    S: Service<zs::Request, Response = zs::Response, Error = BoxError> + Send + Clone + 'static,
    S::Future: Send + 'static,
{
    let none = zs::YugenLeafProofs::Verified(Vec::new().into());
    let Some(activation) = network.yugen_activation_height() else {
        return Ok(none);
    };
    if !network.is_yugen_active(height) {
        return Ok(none);
    }
    let parent = block.header.previous_block_hash;
    let branch_id = NetworkUpgrade::current(network, height)
        .branch_id_on(network)
        .map(u32::from)
        .unwrap_or_default();
    let net = network_byte(network);
    let mut anchors: BTreeMap<u32, Option<kogany_yugen::state::AnchorRecord>> = BTreeMap::new();
    let mut inputs = Vec::new();
    let mut evidence = Vec::new();
    for (index, tx) in block.transactions.iter().enumerate() {
        let Transaction::V4 {
            outputs,
            yugen: Some(field),
            ..
        } = tx.as_ref()
        else {
            continue;
        };
        if field.is_bundle() {
            continue;
        }
        let Ok(t) = kogany_yugen::leaf::decode_transfer(&field.transfer) else {
            continue;
        };
        let Some(ha) =
            kogany_yugen::envelope::resolve_anchor(t.anchor_slot, height.0, activation.0)
        else {
            continue;
        };
        let anchor = match anchors.get(&ha) {
            Some(anchor) => *anchor,
            None => {
                let request = zs::Request::YugenAnchor {
                    parent_hash: parent,
                    height: Height(ha),
                };
                let anchor = match state.clone().oneshot(request).await {
                    Ok(zs::Response::YugenAnchor(zs::yugen::YugenAnchorRead::Anchor(a))) => Some(a),
                    Ok(zs::Response::YugenAnchor(zs::yugen::YugenAnchorRead::NoAnchor)) => None,
                    // The parent has not committed (or the read failed): nothing is known
                    // of its chain's anchors, and the leaf may not go unverified.
                    _ => return Err(not_a_verdict(kogany_yugen::verify::VERIFIER_FAILED)),
                };
                anchors.insert(ha, anchor);
                anchor
            }
        };
        let Some(anchor) = anchor else {
            continue;
        };
        evidence.push((index, ha, anchor));
        inputs.push(LeafInput {
            transfer: field.transfer.clone(),
            branch_id,
            network: net,
            anchor_height: ha,
            anchor_root: anchor.root,
            anchor_block_hash: anchor.block_hash,
            reg_root: anchor.reg_root,
            vout: outputs
                .zcash_serialize_to_vec()
                .expect("serializing to a vector never fails"),
            auth_mode: 0,
            proof_a: field.proof_a.clone(),
            proof_b: field.proof_b.clone(),
        });
    }
    // CPU-heavy: each leaf on a blocking thread, all at once; the first refusal in block order
    // is reported, as ycashd's loop reports it.
    let tasks: Vec<_> = inputs
        .into_iter()
        .map(|input| tokio::task::spawn_blocking(move || verifiers().verify_leaf(&input)))
        .collect();
    let mut first = None;
    for task in tasks {
        let outcome = task.await;
        if first.is_some() {
            continue;
        }
        first = match outcome {
            Ok(Outcome::Accept(())) => None,
            Ok(Outcome::Reject(_)) => Some(not_a_verdict("bad-yugen-proof")),
            Ok(Outcome::Failure(_)) | Err(_) => {
                Some(not_a_verdict(kogany_yugen::verify::VERIFIER_FAILED))
            }
        };
    }
    // Every listed leaf was accepted by the verifier: one refusal or failure refuses the block.
    first.map_or(Ok(zs::YugenLeafProofs::Verified(evidence.into())), Err)
}

/// kogany (Yugen M5, package Y8): adds every record output of the block's bundles, as if every
/// record applied, to the block's own outputs the transaction verifier reads, and returns their
/// outpoints (the caller removes them again before the block goes to the state).
///
/// Four-part check (AGENTS.md rule 4): ycashd creates a bundle's record outputs in the coins
/// view at the bundle's place (`ConnectBundleCoins`), so a later transaction of the same block
/// spends one like any earlier output (ycash6 `src/yugen/state.cpp:676` at `upgrade/yugen`
/// `2e17f797b`). Zakura's semantic verifier looks up a spend in the block's outputs
/// (`new_ordered_outputs`, from `tx.outputs()` only) or waits for the parent's, and a record
/// output is in neither. So the adaptation is: the semantic verifier sees every record output
/// (its scripts and values are in the bundle), and the contextual check, which knows the
/// applied mask, admits a spend only of a record output the bundle created (a skipped record's
/// is missing there, as in ycashd). Rung: no new rule.
pub fn add_record_outputs(
    network: &Network,
    height: Height,
    block: &Block,
    transaction_hashes: &[zakura_chain::transaction::Hash],
    outputs: &mut std::collections::HashMap<
        zakura_chain::transparent::OutPoint,
        zakura_chain::transparent::OrderedUtxo,
    >,
) -> Vec<zakura_chain::transparent::OutPoint> {
    use zakura_chain::{amount::Amount, transparent};
    let mut added = Vec::new();
    if !network.is_yugen_active(height) {
        return added;
    }
    for (tx_index, (tx, txid)) in block
        .transactions
        .iter()
        .zip(transaction_hashes)
        .enumerate()
    {
        let Some(field) = tx.yugen() else { continue };
        if !field.is_bundle() {
            continue;
        }
        let Ok(bundle) = kogany_yugen::bundle::decode(&field.transfer) else {
            continue;
        };
        let all = vec![true; bundle.records.len()];
        for (index, output) in kogany_yugen::bundle::record_outputs(&bundle, &all)
            .into_iter()
            .enumerate()
        {
            let Some((value, script)) = output else {
                continue;
            };
            let (Ok(index), Some(value)) = (
                u32::try_from(index),
                i64::try_from(value)
                    .ok()
                    .and_then(|v| Amount::try_from(v).ok()),
            ) else {
                continue;
            };
            let outpoint = transparent::OutPoint { hash: *txid, index };
            if outputs.contains_key(&outpoint) {
                continue;
            }
            outputs.insert(
                outpoint,
                transparent::OrderedUtxo::new(
                    transparent::Output {
                        value,
                        lock_script: transparent::Script::new(&script),
                    },
                    height,
                    tx_index,
                ),
            );
            added.push(outpoint);
        }
    }
    added
}

/// A proof-dependent Yugen refusal with ycashd's score (M5-D7: corruption possible).
fn possible(reason: &'static str, score: u32) -> BlockError {
    BlockError::Transaction(TransactionError::YugenRejected {
        reason,
        score,
        corruption_possible: true,
    })
}

/// kogany (Yugen M5, package Y8): §15.6 B5 and §16.2 W1, a block's bundle proofs from its
/// sidecar, verified in-process (M5-D1; System B's root by koganyd itself, M5-D2).
///
/// Four-part check (AGENTS.md rule 4): ycashd takes each bundle's two proofs from the block's
/// sidecar (`bad-yugen-bundle-proofs-missing`, `-proof-count`, `bad-yugen-proof-too-long`, all
/// body-replaceable), verifies them through `yugen-leafverify bundle` with every transfer
/// applied, refuses as a verdict only when the helper confirmed the proofs are the ones the
/// bundle commits to (`bad-yugen-bundle-proof`, else `-proof-unbound`, review H-1), and
/// refuses a sidecar entry no bundle used (`bad-yugen-sidecar-entry`) (ycash6
/// `src/yugen/state.cpp:950-976,1000` at `upgrade/yugen` `2e17f797b`). Zakura's semantic
/// verifier knows no sidecar rule. So the adaptation is this stage beside the leaves' proofs;
/// B5 does not depend on the applied mask, and the rules that do (the masked pay, the deposit
/// scripts, the record run, W5, the skipped fees) are contextual
/// (`zakura_state::check::yugen::bundle_block_rules`). Rung: no new rule.
///
/// A bundle that does not decode is left to the structural rules (ycashd's verdict). The proof
/// store fallback of ycashd (a bundle's proofs relayed before the block) is the mempool's
/// (package Y9): a block's own sidecar carries every bundle's proofs here.
pub async fn verify_bundle_proofs(
    network: &Network,
    height: Height,
    block: &Block,
) -> Result<(), BlockError> {
    let Some(activation) = network.yugen_activation_height() else {
        return Ok(());
    };
    if !network.is_yugen_active(height) {
        return Ok(());
    }
    let branch_id = NetworkUpgrade::current(network, height)
        .branch_id_on(network)
        .map(u32::from)
        .unwrap_or_default();
    let net = network_byte(network);
    let stub = stub_proofs() && network.kind() == NetworkKind::Regtest;
    let entries = &block.yugen_proofs.entries;
    let mut used = 0usize;
    let mut inputs = Vec::new();
    for tx in &block.transactions {
        let Some(field) = tx.yugen() else { continue };
        if !field.is_bundle() || kogany_yugen::bundle::decode(&field.transfer).is_err() {
            continue;
        }
        let txid = tx.hash();
        let Some(entry) = entries.iter().find(|e| e.txid == txid) else {
            return Err(possible("bad-yugen-bundle-proofs-missing", 10));
        };
        used += 1;
        let [proof_a, proof_b] = entry.proofs.as_slice() else {
            return Err(possible("bad-yugen-bundle-proof-count", 100));
        };
        let max = kogany_yugen::yugen_ref::params::PROOF_BYTES_MAX;
        if [proof_a, proof_b]
            .iter()
            .any(|p| p.is_empty() || u64::try_from(p.len()).unwrap_or(u64::MAX) > max)
        {
            return Err(possible("bad-yugen-proof-too-long", 100));
        }
        inputs.push(BundleInput {
            bundle: field.transfer.clone(),
            height: height.0,
            branch_id,
            network: net,
            activation: activation.0,
            mode: 0,
            proof_a: proof_a.clone(),
            proof_b: proof_b.clone(),
            check_proofs: true,
            stub,
            applied: None,
        });
    }
    // CPU-heavy: each bundle on a blocking thread (root verifications take one slot at a time,
    // M5-D2); the first refusal in block order is reported, as ycashd's loop reports it.
    let tasks: Vec<_> = inputs
        .into_iter()
        .map(|input| {
            tokio::task::spawn_blocking(move || verifiers().verify_bundle(&input, Context::Block))
        })
        .collect();
    let mut first = None;
    for task in tasks {
        let outcome = task.await;
        if first.is_some() {
            continue;
        }
        first = match outcome {
            Ok(Outcome::Accept(_)) => None,
            Ok(Outcome::Reject(reject)) if reject.proofs_bound => {
                Some(BlockError::Transaction(TransactionError::YugenRejected {
                    reason: "bad-yugen-bundle-proof",
                    score: 100,
                    corruption_possible: false,
                }))
            }
            Ok(Outcome::Reject(_)) => Some(possible("bad-yugen-bundle-proof-unbound", 100)),
            Ok(Outcome::Failure(_)) | Err(_) => {
                Some(not_a_verdict(kogany_yugen::verify::VERIFIER_FAILED))
            }
        };
    }
    if let Some(error) = first {
        return Err(error);
    }
    if used != entries.len() {
        return Err(possible("bad-yugen-sidecar-entry", 100));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use zakura_chain::{
        block::{Height, YugenProofEntry, YugenSidecar},
        parameters::testnet::{ConfiguredActivationHeights, RegtestParameters},
    };
    use zakura_header_chain::{BodyCommitmentKind, BodyVerificationClass};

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

    /// ycash6's shared vector block with leaves, bundles and a sidecar.
    fn vector_block() -> Block {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/yugen/yv/blocks.json");
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
        let bytes =
            hex::decode(doc["blocks"][0]["network_encoding"].as_str().expect("hex")).expect("hex");
        Block::zcash_deserialize_with_sidecar(&mut bytes.as_slice()).expect("parses")
    }

    #[test]
    fn w3_bounds_the_block_with_its_sidecar_from_yugen_on() {
        let network = network();
        let block = vector_block();
        assert!(check_weight(&network, Height(40), &block).is_ok());

        // 4,000,000 proof bytes beyond the block: over W3 by the sidecar, never a verdict.
        let mut heavy = block.clone();
        heavy.yugen_proofs = YugenSidecar {
            entries: vec![YugenProofEntry {
                txid: block.transactions[1].hash(),
                proofs: vec![vec![0u8; 4_000_000]],
            }],
        };
        let error = check_weight(&network, Height(40), &heavy).expect_err("over W3");
        let BlockError::Transaction(error) = error else {
            panic!("a Yugen refusal")
        };
        assert_eq!(
            error.body_verification_class(),
            BodyVerificationClass::PayloadMismatch(BodyCommitmentKind::Other("yugen_proofs"))
        );
        assert_eq!(error.mempool_misbehavior_score(), 0);

        // Before Yugen nothing reads the sidecar.
        assert!(check_weight(&network, Height(31), &heavy).is_ok());
    }

    /// A block at 40 over a parent at 39 carrying ycash6's `leaf-plain` vector anchored at 32
    /// (activation), its dummy proofs as the vector has them.
    fn leaf_block() -> Block {
        let doc: serde_json::Value = serde_json::from_slice(
            &std::fs::read(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../testdata/yugen/yv/transactions.json"),
            )
            .expect("read"),
        )
        .expect("JSON");
        let v = doc["transactions"]
            .as_array()
            .expect("transactions")
            .iter()
            .find(|v| v["name"] == "leaf-plain")
            .expect("the vector exists");
        let mut tx: Transaction =
            zakura_chain::serialization::ZcashDeserializeInto::zcash_deserialize_into(
                hex::decode(v["encoding"].as_str().expect("hex"))
                    .expect("hex")
                    .as_slice(),
            )
            .expect("parses");
        if let Transaction::V4 {
            yugen: Some(field), ..
        } = &mut tx
        {
            field.transfer[1] = 2; // anchor slot 2: height 32
        }
        let mut block = vector_block();
        block.transactions = vec![block.transactions[0].clone(), std::sync::Arc::new(tx)];
        block.yugen_proofs = YugenSidecar::default();
        block
    }

    /// A state that answers the anchor read with `read` and nothing else: the parent's
    /// presence and the anchor are one answer, so no second read can race the parent's commit.
    fn state(
        read: zs::yugen::YugenAnchorRead,
    ) -> impl Service<
        zs::Request,
        Response = zs::Response,
        Error = BoxError,
        Future = impl Send + 'static,
    > + Clone
           + Send
           + 'static {
        tower::service_fn(move |request: zs::Request| async move {
            match request {
                zs::Request::YugenAnchor { height, .. } => {
                    assert_eq!(height, Height(32));
                    Ok(zs::Response::YugenAnchor(read))
                }
                other => panic!("unexpected request {other:?}"),
            }
        })
    }

    fn outcome<T>(result: Result<T, BlockError>) -> Option<(&'static str, u32, bool)> {
        match result {
            Ok(_) => None,
            Err(BlockError::Transaction(TransactionError::YugenRejected {
                reason,
                score,
                corruption_possible,
            })) => Some((reason, score, corruption_possible)),
            Err(other) => panic!("not a Yugen refusal: {other}"),
        }
    }

    /// Package Y7: a leaf's proofs are verified against the anchor read from the parent; a
    /// refusal is proof-dependent (never a verdict, M5-D7); an anchor not on the parent's chain
    /// is left to the contextual rule (ycashd's verdict `bad-yugen-anchor`); a parent the state
    /// does not know yet is a failure, never a skip. Review H-1: a leaf that was not verified
    /// is never in the evidence the contextual check requires, so it cannot be accepted there
    /// (the state's `a_leaf_is_accepted_only_with_proofs_verified_against_the_chains_anchor`).
    #[tokio::test]
    async fn leaf_proofs_are_verified_against_the_parents_anchor() {
        use zs::yugen::YugenAnchorRead::{Anchor, NoAnchor, ParentUnknown};
        let network = network();
        let block = leaf_block();
        let anchor = kogany_yugen::state::AnchorRecord {
            root: [7; 48],
            block_hash: [8; 32],
            reg_root: kogany_yugen::state::registry_root(),
        };
        let height = Height(40);
        assert_eq!(
            outcome(verify_leaf_proofs(&network, height, &block, state(Anchor(anchor))).await),
            Some(("bad-yugen-proof", 0, true))
        );
        // The parent is known and its chain has no such anchor: the leaf is not verified and
        // the evidence does not list it.
        assert_eq!(
            verify_leaf_proofs(&network, height, &block, state(NoAnchor))
                .await
                .expect("left to the contextual rule"),
            zs::YugenLeafProofs::Verified(Vec::new().into())
        );
        assert_eq!(
            outcome(verify_leaf_proofs(&network, height, &block, state(ParentUnknown)).await),
            Some((kogany_yugen::verify::VERIFIER_FAILED, 0, true))
        );
        // Below activation nothing is read.
        assert_eq!(
            outcome(verify_leaf_proofs(&network, Height(31), &block, state(ParentUnknown)).await),
            None
        );
    }
    /// Package Y8: W5 counts each bundle's bytes and its sidecar proofs as ycash6's vector
    /// does; B5 reads the bundle's proofs from the sidecar, and a stripped sidecar or an extra
    /// entry is body-replaceable, never a verdict.
    #[tokio::test]
    async fn bundle_proofs_come_from_the_sidecar() {
        let network = network();
        let doc: serde_json::Value = serde_json::from_slice(
            &std::fs::read(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../testdata/yugen/yv/blocks.json"),
            )
            .expect("read"),
        )
        .expect("JSON");
        let block = vector_block();
        let (mut weight, mut bytes) = (0u64, 0u64);
        for tx in &block.transactions {
            let Some(field) = tx.yugen() else { continue };
            if !field.is_bundle() {
                continue;
            }
            let size = tx.zcash_serialized_size() as u64;
            let proofs: u64 = block
                .yugen_proofs
                .entries
                .iter()
                .filter(|e| e.txid == tx.hash())
                .flat_map(|e| e.proofs.iter())
                .map(|p| p.len() as u64)
                .sum();
            weight += size + proofs;
            bytes += size;
        }
        assert_eq!(weight, doc["blocks"][0]["w5_weight"].as_u64().unwrap());
        assert_eq!(bytes, doc["blocks"][0]["w5_bytes"].as_u64().unwrap());

        let mut stripped = block.clone();
        stripped.yugen_proofs = YugenSidecar::default();
        assert_eq!(
            outcome(verify_bundle_proofs(&network, Height(40), &stripped).await),
            Some(("bad-yugen-bundle-proofs-missing", 10, true))
        );
        let mut extra = block.clone();
        extra.yugen_proofs.entries.push(YugenProofEntry {
            txid: block.transactions[0].hash(),
            proofs: vec![vec![1], vec![2]],
        });
        let extra = outcome(verify_bundle_proofs(&network, Height(40), &extra).await);
        assert!(
            matches!(
                extra,
                Some((_, _, true)) | Some(("bad-yugen-bundle-proof", 100, false))
            ),
            "{extra:?}"
        );
        // The vector's proofs are not proofs of its statement: refused, a verdict only when
        // they are the proofs the bundle commits to.
        let full = outcome(verify_bundle_proofs(&network, Height(40), &block).await);
        // (ycash6's corpus proofs do not hash to the committed proof hashes: unbound.)
        assert_eq!(full, Some(("bad-yugen-bundle-proof-unbound", 100, true)));
        // Before Yugen nothing reads the sidecar.
        assert_eq!(
            outcome(verify_bundle_proofs(&network, Height(31), &stripped).await),
            None
        );
    }

    /// Rule B1b clause (a) at the duplicate-transaction check: `[coinbase, T, T]` with `T` a
    /// bundle is `bad-yugen-bundle-duplicate` (a verdict, DoS 100) as on ycashd; a block whose
    /// Merkle tree is mutated (`[.., T, T]` paired), a repeated leaf and a block before Yugen
    /// keep Zakura's reason.
    #[test]
    fn a_bundle_twice_in_a_block_is_refused_with_ycashds_reason() {
        let network = network();
        let block = vector_block();
        let bundle = block
            .transactions
            .iter()
            .find(|tx| tx.is_yugen_bundle())
            .expect("a bundle")
            .clone();
        let leaf = block
            .transactions
            .iter()
            .find(|tx| tx.is_yugen() && !tx.is_yugen_bundle())
            .expect("a leaf")
            .clone();
        let coinbase = block.transactions[0].clone();
        let reason = |txs: Vec<std::sync::Arc<Transaction>>, height: u32| {
            let hashes: Vec<_> = txs.iter().map(|tx| tx.hash()).collect();
            let mut b = block.clone();
            b.transactions = txs;
            // The block's own check first: the header commits to this transaction list.
            let mut header = *b.header;
            header.merkle_root = hashes.iter().copied().collect();
            b.header = std::sync::Arc::new(header);
            let stock = crate::block::check::merkle_root_validity(&network, &b, &hashes)
                .expect_err("a repeated transaction");
            match duplicate_reason(&network, Height(height), &b, &hashes, stock) {
                BlockError::DuplicateTransaction => "stock",
                BlockError::MutatedMerkleTree => "mutated",
                BlockError::Transaction(TransactionError::YugenRejected {
                    reason,
                    score: 100,
                    corruption_possible: false,
                }) => reason,
                other => panic!("unexpected: {other}"),
            }
        };
        let twice = vec![coinbase.clone(), bundle.clone(), bundle.clone()];
        assert_eq!(reason(twice.clone(), 40), "bad-yugen-bundle-duplicate");
        assert_eq!(reason(twice, 31), "stock");
        // (leaf, T), (T, T): the second pair is two equal nodes, ycashd's `bad-txns-duplicate`,
        // a refusal of the body; so is `[coinbase, T, T, T]`.
        assert_eq!(
            reason(
                vec![
                    coinbase.clone(),
                    leaf.clone(),
                    bundle.clone(),
                    bundle.clone()
                ],
                40
            ),
            "mutated"
        );
        assert_eq!(
            reason(
                vec![
                    coinbase.clone(),
                    bundle.clone(),
                    bundle.clone(),
                    bundle.clone()
                ],
                40
            ),
            "mutated"
        );
        // The first repeated transaction is a leaf.
        assert_eq!(
            reason(vec![coinbase.clone(), leaf.clone(), leaf.clone()], 40),
            "stock"
        );
        // `[c, L, T, L, T]`: ycashd's coins pass does not stop at a repeated leaf without
        // transparent inputs, and refuses the bundle's copy; a repeated leaf that spends
        // coins stops it first (`bad-txns-inputs-missingorspent` there, Zakura's reason here).
        let mut bare = (*leaf).clone();
        if let Transaction::V4 { inputs, .. } = &mut bare {
            inputs.clear();
        }
        let bare = std::sync::Arc::new(bare);
        let interleaved = |l: &std::sync::Arc<Transaction>| {
            vec![
                coinbase.clone(),
                l.clone(),
                bundle.clone(),
                l.clone(),
                bundle.clone(),
            ]
        };
        assert_eq!(reason(interleaved(&bare), 40), "bad-yugen-bundle-duplicate");
        let mut spending = (*bare).clone();
        if let Transaction::V4 { inputs, .. } = &mut spending {
            inputs.push(zakura_chain::transparent::Input::PrevOut {
                outpoint: zakura_chain::transparent::OutPoint {
                    hash: zakura_chain::transaction::Hash([9; 32]),
                    index: 0,
                },
                unlock_script: zakura_chain::transparent::Script::new(&[]),
                sequence: u32::MAX,
            });
        }
        assert_eq!(
            reason(interleaved(&std::sync::Arc::new(spending)), 40),
            "stock"
        );
        // Another error is never rewritten.
        assert!(matches!(
            duplicate_reason(
                &network,
                Height(40),
                &block,
                &[],
                BlockError::NoTransactions
            ),
            BlockError::NoTransactions
        ));
    }

    /// CVE-2012-2459 with a bundle: `[c, x, t, t]` has the Merkle root, and so the block hash,
    /// of the honest `[c, x, t]`. It is refused as a body (ycashd `bad-txns-duplicate`,
    /// `BodyCorruption::Possible`), before rule B1b and never as a verdict on the hash; the
    /// honest block then passes the same check.
    #[test]
    fn a_mutated_merkle_tree_is_a_refused_body_never_a_verdict_on_the_hash() {
        let network = network();
        let vector = vector_block();
        let bundle = vector
            .transactions
            .iter()
            .find(|tx| tx.is_yugen_bundle())
            .expect("a bundle")
            .clone();
        let mut honest = vector.clone();
        honest.transactions = vec![
            vector.transactions[0].clone(),
            vector.transactions[1].clone(),
            bundle.clone(),
        ];
        let hashes = |b: &Block| {
            b.transactions
                .iter()
                .map(|tx| tx.hash())
                .collect::<Vec<_>>()
        };
        let mut header = *honest.header;
        header.merkle_root = hashes(&honest).into_iter().collect();
        honest.header = std::sync::Arc::new(header);
        let mut mutated = honest.clone();
        mutated.transactions.push(bundle);
        let root: zakura_chain::block::merkle::Root = hashes(&mutated).into_iter().collect();
        assert_eq!(root, honest.header.merkle_root);
        assert_eq!(mutated.hash(), honest.hash());

        let refused =
            crate::block::check::merkle_root_validity(&network, &mutated, &hashes(&mutated))
                .expect_err("the mutated body");
        assert_eq!(refused, BlockError::MutatedMerkleTree);
        // The Yugen reason does not replace it.
        let refused = duplicate_reason(&network, Height(40), &mutated, &hashes(&mutated), refused);
        assert_eq!(refused, BlockError::MutatedMerkleTree);
        assert_eq!(
            crate::VerifyBlockError::from(refused).body_verification_class(),
            BodyVerificationClass::PayloadMismatch(BodyCommitmentKind::TransactionMerkleRoot)
        );
        assert_eq!(
            crate::block::check::merkle_root_validity(&network, &honest, &hashes(&honest)),
            Ok(())
        );
    }
}

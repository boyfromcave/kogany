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
    cache::{Config, Verifiers},
    verify::{leaf::LeafInput, root::RootConfig, Outcome},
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

/// The node's leaf verifiers and their verified-proof cache (Y5), shared by every block
/// verification. Root verification (bundles, Y8) is configured by the node there; leaves need
/// none.
fn verifiers() -> &'static Verifiers {
    static VERIFIERS: OnceLock<Verifiers> = OnceLock::new();
    VERIFIERS.get_or_init(|| {
        Verifiers::new(Config::new(RootConfig {
            program: std::path::PathBuf::new(),
            prefix_args: Vec::new(),
            plan: None,
        }))
    })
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
fn network_byte(network: &Network) -> u8 {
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
/// rules refuse it with ycashd's verdict. An unread anchor while the parent has not committed
/// is a failure (never skipped: the contextual check would then find the anchor unverified).
pub async fn verify_leaf_proofs<S>(
    network: &Network,
    height: Height,
    block: &Block,
    state: S,
) -> Result<(), BlockError>
where
    S: Service<zs::Request, Response = zs::Response, Error = BoxError> + Send + Clone + 'static,
    S::Future: Send + 'static,
{
    let Some(activation) = network.yugen_activation_height() else {
        return Ok(());
    };
    if !network.is_yugen_active(height) {
        return Ok(());
    }
    let parent = block.header.previous_block_hash;
    let branch_id = NetworkUpgrade::current(network, height)
        .branch_id_on(network)
        .map(u32::from)
        .unwrap_or_default();
    let net = network_byte(network);
    let mut anchors: BTreeMap<u32, Option<kogany_yugen::state::AnchorRecord>> = BTreeMap::new();
    let mut parent_committed: Option<bool> = None;
    let mut inputs = Vec::new();
    for tx in &block.transactions {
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
                    Ok(zs::Response::YugenAnchor(anchor)) => anchor,
                    _ => return Err(not_a_verdict(kogany_yugen::verify::VERIFIER_FAILED)),
                };
                anchors.insert(ha, anchor);
                anchor
            }
        };
        let Some(anchor) = anchor else {
            if parent_committed.is_none() {
                let committed = matches!(
                    state.clone().oneshot(zs::Request::BlockInfo(parent)).await,
                    Ok(zs::Response::BlockInfo(Some(_)))
                );
                parent_committed = Some(committed);
            }
            if parent_committed == Some(false) {
                return Err(not_a_verdict(kogany_yugen::verify::VERIFIER_FAILED));
            }
            continue;
        };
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
    first.map_or(Ok(()), Err)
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

    /// A state that answers the anchor read with `anchor` and the parent's commit with
    /// `committed`.
    fn state(
        anchor: Option<kogany_yugen::state::AnchorRecord>,
        committed: bool,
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
                    Ok(zs::Response::YugenAnchor(anchor))
                }
                zs::Request::BlockInfo(_) => {
                    Ok(zs::Response::BlockInfo(committed.then(|| {
                        zakura_chain::block_info::BlockInfo::new(Default::default(), 0)
                    })))
                }
                other => panic!("unexpected request {other:?}"),
            }
        })
    }

    fn outcome(result: Result<(), BlockError>) -> Option<(&'static str, u32, bool)> {
        match result {
            Ok(()) => None,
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
    /// is left to the contextual rule (ycashd's verdict `bad-yugen-anchor`); an unread anchor
    /// before the parent commits is a failure, never a skip.
    #[tokio::test]
    async fn leaf_proofs_are_verified_against_the_parents_anchor() {
        let network = network();
        let block = leaf_block();
        let anchor = kogany_yugen::state::AnchorRecord {
            root: [7; 48],
            block_hash: [8; 32],
            reg_root: kogany_yugen::state::registry_root(),
        };
        let height = Height(40);
        assert_eq!(
            outcome(verify_leaf_proofs(&network, height, &block, state(Some(anchor), true)).await),
            Some(("bad-yugen-proof", 0, true))
        );
        assert_eq!(
            outcome(verify_leaf_proofs(&network, height, &block, state(None, true)).await),
            None
        );
        assert_eq!(
            outcome(verify_leaf_proofs(&network, height, &block, state(None, false)).await),
            Some((kogany_yugen::verify::VERIFIER_FAILED, 0, true))
        );
        // Below activation nothing is read.
        assert_eq!(
            outcome(verify_leaf_proofs(&network, Height(31), &block, state(None, false)).await),
            None
        );
    }
}

//! Guards for Ycash's block rules that an upstream sync must not drop: every block goes through
//! [`SemanticBlockVerifier`] with the real transaction verifier. Only the state is a stand-in; it
//! records each block the verifier submits for commit.
//!
//! The reason ycashd gives is named beside each refusal; `zakura-rpc`'s `ycash_reject` maps to it.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

use std::sync::Mutex;

use zakura_chain::{
    block::genesis::regtest_genesis_block, parameters::testnet::RegtestParameters,
    transparent::Script,
};

use super::*;

/// The hash the test blocks name as their parent.
const PARENT: block::Hash = block::Hash([7; 32]);

fn network(heights: ConfiguredActivationHeights) -> Network {
    Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        ..heights
    }))
}

fn output(value: i64, script: &[u8]) -> transparent::Output {
    transparent::Output::new(
        Amount::try_from(value).expect("an amount"),
        Script::new(script),
    )
}

fn transaction(
    inputs: Vec<transparent::Input>,
    outputs: Vec<transparent::Output>,
) -> Arc<Transaction> {
    Arc::new(Transaction::V4 {
        inputs,
        outputs,
        lock_time: LockTime::unlocked(),
        expiry_height: Height(0),
        joinsplit_data: None,
        sapling_shielded_data: None,
        yugen: None,
    })
}

/// A block at `height` of a coinbase with `coinbase_outputs`, then `transactions`.
fn block_of(
    height: Height,
    coinbase_outputs: Vec<transparent::Output>,
    transactions: Vec<Arc<Transaction>>,
) -> Block {
    let coinbase = transaction(
        vec![transparent::Input::Coinbase {
            height,
            data: vec![0],
            sequence: u32::MAX,
        }],
        coinbase_outputs,
    );
    let mut block = (*regtest_genesis_block()).clone();
    block.transactions = std::iter::once(coinbase).chain(transactions).collect();
    let header = Arc::make_mut(&mut block.header);
    header.previous_block_hash = PARENT;
    header.merkle_root = block.transactions.iter().collect();
    block
}

/// Commits `block`: the block the verifier submits to the state, or its refusal. No output exists
/// at the parent.
async fn commit(
    network: &Network,
    block: Block,
) -> Result<zs::SemanticallyVerifiedBlock, VerifyBlockError> {
    verify(network, Request::Commit(Arc::new(block).into())).await
}

/// The verifier's answer to `request`, as in [`commit`].
async fn verify(
    network: &Network,
    request: Request,
) -> Result<zs::SemanticallyVerifiedBlock, VerifyBlockError> {
    let submitted = Arc::new(Mutex::new(None));
    let state = {
        let submitted = submitted.clone();
        service_fn(move |request: zs::Request| {
            let submitted = submitted.clone();
            async move {
                Ok::<_, BoxError>(match request {
                    zs::Request::KnownBlock(_) => zs::Response::KnownBlock(None),
                    zs::Request::AwaitVaultSnapshot { .. } => zs::Response::VaultSnapshot(None),
                    zs::Request::CheckParentInputs { outpoints, .. } => {
                        zs::Response::ParentInputs(zs::ParentInputs::Missing(outpoints[0]))
                    }
                    zs::Request::CommitSemanticallyVerifiedBlock(block) => {
                        let hash = block.hash;
                        *submitted.lock().expect("not poisoned") = Some(block);
                        zs::Response::Committed(hash)
                    }
                    other => panic!("unexpected request {other:?}"),
                })
            }
        })
    };
    // As the router builds it.
    let transactions = Buffer::new(
        BoxService::new(tx::Verifier::new_for_tests(network, state.clone())),
        1,
    );
    let verifier = SemanticBlockVerifier::new(
        network,
        crate::transaction::boxed_state(state),
        crate::transaction::boxed_transaction_verifier(transactions),
    );
    let hash = request.block().hash();
    let committed = verifier.oneshot(request).await;
    let submitted = submitted.lock().expect("not poisoned").take();
    match committed {
        Ok(committed) => {
            assert_eq!(committed, hash);
            Ok(submitted.expect("the block was submitted for commit"))
        }
        Err(error) => {
            assert!(submitted.is_none(), "a refused block is never submitted");
            Err(error)
        }
    }
}

/// PQ coinbase step 2: a legacy coinbase output with a value is refused from the step 2 height on
/// (ycashd `bad-cb-pq-only-output-not-pq`, DoS 100).
#[tokio::test]
async fn sync_guard_a_block_with_a_legacy_coinbase_output_is_refused_from_step_2() {
    let _init_guard = zakura_test::init();
    let step2 = Height(20);
    let network = network(ConfiguredActivationHeights {
        pqready: Some(10),
        pq_coinbase_step1: Some(10),
        pq_coinbase_step2: Some(step2.0),
        ..Default::default()
    });
    let p2pkh = [&[0x76, 0xa9, 0x14][..], &[0x22; 20], &[0x88, 0xac]].concat();
    // `<key hash> OP_1 OP_CHECKPQSIG`
    let pq = [&[0x20][..], &[0x11; 32], &[0x51, 0xc2]].concat();

    let below = block_of(Height(step2.0 - 1), vec![output(1, &p2pkh)], vec![]);
    commit(&network, below).await.expect("allowed below step 2");
    let paid_to_pq = vec![output(1, &pq), output(0, &p2pkh)];
    commit(&network, block_of(step2, paid_to_pq, vec![]))
        .await
        .expect("a post-quantum output and an empty legacy output are allowed");

    let legacy = block_of(step2, vec![output(1, &pq), output(1, &p2pkh)], vec![]);
    let error = commit(&network, legacy).await.expect_err("a legacy output");
    assert!(
        matches!(
            error,
            VerifyBlockError::Transaction(TransactionError::CoinbaseOutputNotPq { index: 1 })
        ),
        "{error:?}"
    );
    assert_eq!(error.misbehavior_score(), 100);
}

/// The outputs whose scripts count `sigops` signature operations (`OP_CHECKMULTISIG`: 20).
fn sigop_outputs(sigops: u32) -> Vec<transparent::Output> {
    let mut script = vec![0xae; (sigops / 20) as usize];
    script.resize(script.len() + (sigops % 20) as usize, 0xac);
    vec![output(0, &script)]
}

fn assert_too_many_sigops(error: VerifyBlockError, expected: u32) {
    assert!(
        matches!(
            error,
            VerifyBlockError::Block {
                source: BlockError::TooManyTransparentSignatureOperations { sigops, .. }
            } if sigops == expected
        ),
        "{error:?}"
    );
    assert_eq!(error.misbehavior_score(), 100);
}

/// A block has at most 20,000 signature operations (ycashd `bad-blk-sigops`, DoS 100).
#[tokio::test]
async fn sync_guard_a_block_over_the_signature_operation_limit_is_refused() {
    let _init_guard = zakura_test::init();
    let network = network(Default::default());
    let block = |sigops| block_of(Height(10), sigop_outputs(sigops), vec![]);

    commit(&network, block(20_000)).await.expect("at the limit");
    let error = commit(&network, block(20_001))
        .await
        .expect_err("over the limit");
    assert_too_many_sigops(error, 20_001);
}

/// A block with one coin spent twice and an expired or locked transaction is refused for the latter,
/// as in ycashd (`tx-overwinter-expired`, `bad-txns-nonfinal`), whatever their order.
#[tokio::test]
async fn sync_guard_an_expired_or_locked_transaction_is_refused_before_a_double_spend() {
    let _init_guard = zakura_test::init();
    let network = network(Default::default());
    let height = Height(10);
    let time = regtest_genesis_block().header.time;
    // Two spends of one coin; `last` changes the second.
    let refusal = |last: fn(&mut Transaction, DateTime<Utc>), proposal: bool| {
        let mut transactions: Vec<_> = [1, 2]
            .map(|value| {
                transaction(
                    vec![transparent::Input::PrevOut {
                        outpoint: transparent::OutPoint {
                            hash: zakura_chain::transaction::Hash([1; 32]),
                            index: 0,
                        },
                        unlock_script: Script::new(&[]),
                        sequence: 0,
                    }],
                    vec![output(value, &[0x51])],
                )
            })
            .into();
        last(Arc::make_mut(&mut transactions[1]), time);
        let block = Arc::new(block_of(height, vec![output(1, &[0x51])], transactions)).into();
        let request = if proposal {
            Request::CheckProposal(block)
        } else {
            Request::Commit(block)
        };
        let network = network.clone();
        async move {
            verify(&network, request)
                .await
                .expect_err("one coin spent twice")
        }
    };

    for proposal in [false, true] {
        // The last block and the last second that forbid the lock, and the last height of the expiry.
        let error = refusal(|tx, _| *tx.expiry_height_mut() = Height(9), proposal).await;
        assert!(
            matches!(
                error,
                VerifyBlockError::Transaction(TransactionError::ExpiredTransaction {
                    expiry_height: Height(9),
                    ..
                })
            ),
            "{error:?}"
        );
        // It expired one block ago: ycashd's score is 0 too.
        assert_eq!(error.misbehavior_score(), 0);
        let locked = |lock_time| {
            move |error: VerifyBlockError| {
                assert!(
                    matches!(&error, VerifyBlockError::Transaction(error) if *error == lock_time),
                    "{error:?}"
                );
            }
        };
        locked(TransactionError::LockedUntilAfterBlockHeight(height))(
            refusal(
                |tx, _| set_lock_time(tx, LockTime::Height(Height(10))),
                proposal,
            )
            .await,
        );
        locked(TransactionError::LockedUntilAfterBlockTime(time))(
            refusal(|tx, time| set_lock_time(tx, LockTime::Time(time)), proposal).await,
        );

        // One less of each: the double spend is the reason.
        for last in [
            (|tx, _| *tx.expiry_height_mut() = Height(10)) as fn(&mut Transaction, DateTime<Utc>),
            |tx, _| set_lock_time(tx, LockTime::Height(Height(9))),
            |tx, time| set_lock_time(tx, LockTime::Time(time - chrono::Duration::seconds(1))),
        ] {
            let error = refusal(last, proposal).await;
            assert!(
                matches!(
                    &error,
                    VerifyBlockError::Commit(zs::CommitBlockError::ValidateContextError(error))
                        if matches!(
                            **error,
                            zs::ValidateContextError::DuplicateTransparentSpend { .. }
                        )
                ),
                "{error:?}"
            );
            assert_eq!(error.misbehavior_score(), 100);
        }
    }
}

fn set_lock_time(transaction: &mut Transaction, to: LockTime) {
    let Transaction::V4 { lock_time, .. } = transaction else {
        unreachable!("a version 4 transaction");
    };
    *lock_time = to;
}

#[cfg(feature = "yugen")]
mod yugen {
    use kogany_yugen::{
        cache::{Config, Context, Verifiers},
        verify::{
            bundle::BundleInput,
            root::RootConfig,
            stub::{self, STUB_A, STUB_B},
            Outcome,
        },
        yugen_ref::bundle::{proof_hash, Bundle},
    };
    use zakura_chain::{
        block::{YugenProofEntry, YugenSidecar},
        transaction::YugenField,
    };
    use zakura_header_chain::{BodyCommitmentKind, BodyVerificationClass};

    use crate::block::yugen::{configure, stub_proofs, YugenConfig};

    use super::*;

    /// The height ycash6's stub bundles are made for, one above Yugen's activation.
    const HEIGHT: Height = Height(33);
    const ACTIVATION: u32 = 32;

    /// The network of ycash6's bundle vectors, with this process's node set to accept the stub
    /// proofs of regtest (`-yugenteststubproofs`).
    fn yugen_network() -> Network {
        let network = network(ConfiguredActivationHeights {
            vault: Some(16),
            yugen: Some(ACTIVATION),
            ..Default::default()
        });
        let config = YugenConfig {
            test_stub_proofs: true,
            ..Default::default()
        };
        configure(&network, &config).expect("regtest accepts stub proofs");
        assert!(
            stub_proofs(),
            "another test configured this process: run with nextest, one process a test"
        );
        network
    }

    /// The bundle of ycash6's verifier vector `name`, which its `yugen-leafverify` accepts, and
    /// the vector's proofs.
    fn vector(name: &str) -> (Bundle, [Vec<u8>; 2]) {
        let doc: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../testdata/yugen/yv/verifier.json"
        )))
        .expect("JSON");
        let case = doc["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .find(|case| case["name"] == name)
            .expect("the vector exists");
        let request: serde_json::Value =
            serde_json::from_str(case["request"].as_str().expect("a string")).expect("JSON");
        let bytes = |key: &str| hex::decode(request[key].as_str().expect("a string")).expect("hex");
        assert_eq!(request["height"], HEIGHT.0);
        assert_eq!(request["activation"], ACTIVATION);
        (
            Bundle::decode(&bytes("bundle")).expect("decodes"),
            [bytes("proof_a"), bytes("proof_b")],
        )
    }

    /// Stub proofs for `bundle`, whose records may differ from its vector's.
    fn stub_proofs_for(bundle: &Bundle) -> [Vec<u8>; 2] {
        let root = RootConfig::own_binary(None).expect("the test's own path");
        let accepted = Verifiers::new(Config::new(root)).verify_bundle(
            &BundleInput {
                bundle: bundle.encode(),
                height: HEIGHT.0,
                branch_id: 0x5947_4e30,
                network: stub::REGTEST_NETWORK,
                activation: ACTIVATION,
                mode: 0,
                proof_a: vec![],
                proof_b: vec![],
                check_proofs: false,
                stub: true,
                applied: None,
            },
            Context::Block,
        );
        let Outcome::Accept(accepted) = accepted else {
            panic!("the bundle is valid but for its proofs: {accepted:?}");
        };
        [
            stub::stub(STUB_A, &accepted.stmt),
            stub::stub(STUB_B, &accepted.stmt),
        ]
    }

    /// The transaction of `bundle`, which commits to `proofs`, and its sidecar entry.
    fn with_proofs(
        mut bundle: Bundle,
        proofs: [Vec<u8>; 2],
    ) -> (Arc<Transaction>, YugenProofEntry) {
        bundle.proof_hash = [proof_hash(1, &proofs[0]), proof_hash(2, &proofs[1])];
        let tx = Arc::new(Transaction::V4 {
            inputs: vec![],
            outputs: vec![],
            lock_time: LockTime::unlocked(),
            expiry_height: Height(ACTIVATION + 96),
            joinsplit_data: None,
            sapling_shielded_data: None,
            yugen: Some(Box::new(YugenField {
                transfer: bundle.encode(),
                proof_a: vec![],
                proof_b: vec![],
            })),
        });
        let entry = YugenProofEntry {
            txid: tx.hash(),
            proofs: proofs.into(),
        };
        (tx, entry)
    }

    /// The outputs of a coinbase that is not the test's subject.
    fn coinbase_pay() -> Vec<transparent::Output> {
        vec![output(1, &[0x51])]
    }

    /// A block at [`HEIGHT`] with the bundles' sidecar.
    fn yugen_block(
        coinbase_outputs: Vec<transparent::Output>,
        transactions: Vec<Arc<Transaction>>,
        entries: Vec<YugenProofEntry>,
    ) -> Block {
        let mut block = block_of(HEIGHT, coinbase_outputs, transactions);
        block.yugen_proofs = YugenSidecar { entries };
        block
    }

    /// ycashd's reason, its DoS score, and whether the refusal is a verdict on the block.
    fn refusal(error: VerifyBlockError) -> (&'static str, u32, bool) {
        let score = error.misbehavior_score();
        let verdict = match error.body_verification_class() {
            BodyVerificationClass::ConsensusInvalid(_) => true,
            BodyVerificationClass::PayloadMismatch(BodyCommitmentKind::Other("yugen_proofs")) => {
                false
            }
            other => panic!("{other:?}"),
        };
        match error {
            VerifyBlockError::Transaction(TransactionError::YugenRejected { reason, .. })
            | VerifyBlockError::Block {
                source: BlockError::Transaction(TransactionError::YugenRejected { reason, .. }),
            } => (reason, score, verdict),
            other => panic!("not a Yugen refusal: {other:?}"),
        }
    }

    /// Rules B5 and W1: a bundle's proofs come from the block's sidecar and are verified. A proof
    /// that is not the one the bundle commits to is never a verdict on the block; a false proof
    /// the bundle commits to is (ycashd `bad-yugen-bundle-proof`, DoS 100).
    #[tokio::test]
    async fn sync_guard_yugen_a_block_with_a_forged_bundle_proof_is_refused() {
        let _init_guard = zakura_test::init();
        let network = yugen_network();
        let (bundle, proofs) = vector("bundle-stub-accept");
        let (tx, entry) = with_proofs(bundle.clone(), proofs.clone());
        let block = |tx: &Arc<Transaction>, entry: &YugenProofEntry| {
            yugen_block(coinbase_pay(), vec![tx.clone()], vec![entry.clone()])
        };
        let honest = block(&tx, &entry);

        let submitted = commit(&network, honest.clone()).await.expect("valid");
        assert_eq!(submitted.block.yugen_proofs(), &honest.yugen_proofs);

        for proof in 0..2 {
            // Another proof in the sidecar: the same block hash.
            let mut forged = entry.clone();
            *forged.proofs[proof].last_mut().expect("a proof") ^= 1;
            let swapped = block(&tx, &forged);
            assert_eq!(swapped.hash(), honest.hash());
            assert_eq!(
                refusal(commit(&network, swapped).await.expect_err("another proof")),
                ("bad-yugen-bundle-proof-unbound", 100, false)
            );

            // The bundle commits to the false proof.
            let mut false_proofs = proofs.clone();
            *false_proofs[proof].last_mut().expect("a proof") ^= 1;
            let (tx, entry) = with_proofs(bundle.clone(), false_proofs);
            assert_eq!(
                refusal(
                    commit(&network, block(&tx, &entry))
                        .await
                        .expect_err("a false proof")
                ),
                ("bad-yugen-bundle-proof", 100, true)
            );
        }

        let stripped = yugen_block(coinbase_pay(), vec![tx], vec![]);
        assert_eq!(
            refusal(commit(&network, stripped).await.expect_err("no proofs")),
            ("bad-yugen-bundle-proofs-missing", 10, false)
        );
    }

    /// Rule W3: a block and its sidecar's proofs weigh at most 4,000,000 (ycashd
    /// `bad-yugen-block-weight`, never a verdict). Zero bytes pad a stub proof.
    #[tokio::test]
    async fn sync_guard_yugen_a_block_over_the_weight_limit_is_refused() {
        let _init_guard = zakura_test::init();
        let network = yugen_network();
        let bundles = ["bundle-stub-accept", "bundle-stub-records-accept"].map(vector);

        // Three proofs of `each` bytes; the fourth fills the block up to `weight`.
        let each = 1_000_000;
        let block = |weight: usize| {
            let mut last = 100;
            loop {
                let mut transactions = vec![];
                let mut entries = vec![];
                for (i, (bundle, proofs)) in bundles.iter().enumerate() {
                    let [mut a, mut b] = proofs.clone();
                    a.resize(each, 0);
                    b.resize(if i == 0 { each } else { last }, 0);
                    let (tx, entry) = with_proofs(bundle.clone(), [a, b]);
                    transactions.push(tx);
                    entries.push(entry);
                }
                let block = yugen_block(coinbase_pay(), transactions, entries);
                let bytes =
                    BlockHandle::from(Arc::new(block.clone())).serialized_size_without_sidecar();
                let proof_bytes: usize = block
                    .yugen_proofs
                    .entries
                    .iter()
                    .flat_map(|entry| &entry.proofs)
                    .map(Vec::len)
                    .sum();
                if bytes + proof_bytes == weight {
                    return block;
                }
                last += weight - bytes - proof_bytes;
            }
        };

        commit(&network, block(4_000_000))
            .await
            .expect("at the limit");
        assert_eq!(
            refusal(
                commit(&network, block(4_000_001))
                    .await
                    .expect_err("over the limit")
            ),
            ("bad-yugen-block-weight", 0, false)
        );
    }

    /// Rule B1b (a): a block with one bundle twice is refused with ycashd's reason
    /// (`bad-yugen-bundle-duplicate`, DoS 100). Before Yugen it is a duplicate transaction.
    #[tokio::test]
    async fn sync_guard_yugen_a_block_with_a_bundle_twice_is_refused_as_ycashd_does() {
        let _init_guard = zakura_test::init();
        let network = yugen_network();
        let (bundle, proofs) = vector("bundle-stub-accept");
        let (tx, entry) = with_proofs(bundle, proofs);

        let once = yugen_block(coinbase_pay(), vec![tx.clone()], vec![entry.clone()]);
        commit(&network, once).await.expect("the bundle once");

        let twice = yugen_block(coinbase_pay(), vec![tx.clone(), tx.clone()], vec![entry]);
        assert_eq!(
            refusal(commit(&network, twice).await.expect_err("the bundle twice")),
            ("bad-yugen-bundle-duplicate", 100, true)
        );

        let before = block_of(Height(ACTIVATION - 1), coinbase_pay(), vec![tx.clone(), tx]);
        let error = commit(&network, before).await.expect_err("twice");
        assert!(
            matches!(
                error,
                VerifyBlockError::Block {
                    source: BlockError::DuplicateTransaction
                }
            ),
            "{error:?}"
        );
    }

    /// ycash6's bundle with a withdrawal of 400,000 and a deposit, each with one record output,
    /// after `edit` of the withdrawal's 25-byte script; and the output index of the withdrawal.
    fn records(edit: impl Fn(&mut [u8])) -> (Arc<Transaction>, YugenProofEntry, u32) {
        let (mut bundle, _) = vector("bundle-stub-records-accept");
        let vout = bundle
            .records
            .iter_mut()
            .find(|record| record.transfer.value_balance == 400_000)
            .and_then(|record| record.vout.as_mut())
            .expect("the withdrawal pays an output");
        // One output: the count, the value, the script's length, the script.
        assert_eq!((vout.len(), vout[0], vout[9]), (35, 1, 25));
        edit(&mut vout[10..]);
        let outputs =
            kogany_yugen::bundle::record_outputs(&bundle, &vec![true; bundle.records.len()]);
        assert_eq!(outputs.iter().flatten().count(), 2);
        let index = outputs
            .iter()
            .position(|output| matches!(output, Some((400_000, _))))
            .expect("the withdrawal's output");
        let proofs = stub_proofs_for(&bundle);
        let (tx, entry) = with_proofs(bundle, proofs);
        (tx, entry, index as u32)
    }

    /// A later transaction of the block may spend a bundle's record output, which the state
    /// creates: the block submitted for commit does not list it. An output the bundle does not
    /// have is missing (ycashd `bad-txns-inputs-missingorspent`, DoS 100).
    #[tokio::test]
    async fn sync_guard_yugen_a_block_may_spend_the_record_outputs_of_its_bundles() {
        let _init_guard = zakura_test::init();
        let network = yugen_network();
        // Anyone can spend a script of 25 times `OP_1`.
        let (bundle, entry, index) = records(|script| script.fill(0x51));
        let hash = bundle.hash();
        let block = |index| {
            let spend = transaction(
                vec![transparent::Input::PrevOut {
                    outpoint: transparent::OutPoint { hash, index },
                    unlock_script: Script::new(&[]),
                    sequence: u32::MAX,
                }],
                vec![output(400_000, &[0x51])],
            );
            let transactions = vec![bundle.clone(), spend];
            yugen_block(coinbase_pay(), transactions, vec![entry.clone()])
        };

        let valid = block(index);
        let submitted = commit(&network, valid.clone()).await.expect("valid");
        let mut created: Vec<_> = submitted.new_outputs.keys().copied().collect();
        created.sort_by_key(|outpoint| outpoint.hash != valid.transactions[0].hash());
        assert_eq!(
            created,
            [0, 2].map(|i: usize| transparent::OutPoint {
                hash: valid.transactions[i].hash(),
                index: 0,
            })
        );

        let missing = transparent::OutPoint { hash, index: 1_000 };
        let error = commit(&network, block(missing.index))
            .await
            .expect_err("the bundle has no such output");
        assert!(
            matches!(
                error,
                VerifyBlockError::MissingTransparentInput { parent: PARENT, outpoint }
                    if outpoint == missing
            ),
            "{error:?}"
        );
        assert_eq!(error.misbehavior_score(), 100);
    }

    /// A bundle's record outputs count to the block's 20,000 signature operations (ycashd
    /// `bad-blk-sigops`, DoS 100): here one for each of the two.
    #[tokio::test]
    async fn sync_guard_yugen_the_record_outputs_count_to_the_signature_operation_limit() {
        let _init_guard = zakura_test::init();
        let network = yugen_network();
        let (bundle, entry, _) = records(|_| ());
        let block = |sigops| {
            yugen_block(
                sigop_outputs(sigops),
                vec![bundle.clone()],
                vec![entry.clone()],
            )
        };

        commit(&network, block(19_998)).await.expect("at the limit");
        let error = commit(&network, block(19_999))
            .await
            .expect_err("over the limit");
        assert_too_many_sigops(error, 20_001);
    }
}

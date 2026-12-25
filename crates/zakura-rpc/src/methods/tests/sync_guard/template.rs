//! Guards for Ycash's rules in `getblocktemplate`: the post-quantum miner address, the filters of
//! the vault, YED and Yugen rules, and the Yugen trial.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

use std::{collections::HashSet, sync::Arc};

use tokio::sync::watch;
use tower::{buffer::Buffer, service_fn};

use zakura_chain::{
    amount::Amount,
    block::{self, Height},
    chain_sync_status::MockSyncStatus,
    chain_tip::mock::{MockChainTip, MockChainTipSender},
    parameters::{
        testnet::{ConfiguredActivationHeights, RegtestParameters},
        Network,
    },
    transaction::{self, LockTime, Transaction, UnminedTx, VerifiedUnminedTx},
    transparent::{self, OutPoint},
    work::difficulty::{CompactDifficulty, ExpandedDifficulty, U256},
};
use zakura_node_services::{
    mempool::{self, TransactionDependencies},
    BoxError,
};
use zakura_state::{GetBlockTemplateChainInfo, ReadRequest, ReadResponse};
use zakura_test::mock_service::MockService;

use super::REQUEST_DELAY;
use crate::{
    config::mining,
    methods::{
        tests::utils::fake_history_tree,
        types::get_block_template::{
            ycash::{refuse_template_block_check, YcashMining, YedTemplateFilter, YellowbackMiner},
            zip317::select_mempool_transactions,
            BlockTemplateResponse, GetBlockTemplateParameters, GetBlockTemplateRequestMode,
            MinerParams,
        },
        GetBlockTemplateResponse, RpcServer,
    },
    server::jsonrpc::ErrorObject,
    tests::test_rpc::TestRpcImpl,
};

/// From this height a coinbase pays post-quantum addresses only.
const STEP2: Height = Height(40);

fn network() -> Network {
    Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        ycash: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        pqready: Some(8),
        vault: Some(16),
        #[cfg(feature = "yugen")]
        yugen: Some(32),
        pq_coinbase_step1: Some(20),
        pq_coinbase_step2: Some(STEP2.0),
        ..Default::default()
    }))
}

fn legacy_miner() -> transparent::Address {
    transparent::Address::from_pub_key_hash(network().t_addr_kind(), [0x7e; 20])
}

fn post_quantum_miner() -> transparent::Address {
    transparent::Address::PayToPqKeyHash {
        network_kind: network().kind(),
        scheme: 1,
        key_hash: [0x5a; 32],
    }
}

fn mining_config(address: &transparent::Address) -> mining::Config {
    mining::Config {
        miner_address: Some(address.to_string().parse().expect("a miner address")),
        ..Default::default()
    }
}

/// The Yugen trial the state answers.
#[cfg(feature = "yugen")]
type Trial = Option<zakura_state::yugen::YugenTemplateTail>;
#[cfg(not(feature = "yugen"))]
type Trial = Option<std::convert::Infallible>;

/// A mining node whose tip the test moves.
struct Node {
    rpc: TestRpcImpl,
    chain_info: watch::Sender<GetBlockTemplateChainInfo>,
    tip: MockChainTipSender,
    /// How often the mempool was asked.
    mempool_calls: watch::Receiver<usize>,
}

impl Node {
    /// A node at the tip `height`, whose mempool holds `transactions`.
    fn new(
        miner: &transparent::Address,
        height: Height,
        transactions: Vec<VerifiedUnminedTx>,
        #[cfg_attr(not(feature = "yugen"), allow(unused_variables))] trial: Trial,
    ) -> Self {
        let network = network();
        let mut dependencies = TransactionDependencies::default();
        for transaction in &transactions {
            let spent = transaction.transaction.transaction().inputs().iter();
            let spent: Vec<_> = spent
                .filter_map(|input| input.outpoint())
                .filter(|coin| transactions.iter().any(|parent| txid(parent) == coin.hash))
                .collect();
            if !spent.is_empty() {
                dependencies.add(txid(transaction), spent);
            }
        }

        let (chain_info, chain) = watch::channel(GetBlockTemplateChainInfo {
            value_pools: Default::default(),
            expected_difficulty: CompactDifficulty::from(ExpandedDifficulty::from(U256::one())),
            tip_height: height,
            tip_hash: hash(height),
            cur_time: 1654008617.into(),
            min_time: 1654008606.into(),
            max_time: 1654008728.into(),
            chain_history_root: fake_history_tree(&network).hash(),
        });
        let (calls, mempool_calls) = watch::channel(0);
        let mempool_tip = chain.clone();
        let mempool = service_fn(move |request| {
            assert!(matches!(request, mempool::Request::FullTransactions));
            calls.send_modify(|calls| *calls += 1);
            let answer = mempool::Response::FullTransactions {
                transactions: transactions.clone(),
                transaction_dependencies: dependencies.clone(),
                last_seen_tip_hash: mempool_tip.borrow().tip_hash,
            };
            async move { Ok::<_, BoxError>(answer) }
        });
        let read_state = service_fn(move |request| {
            let answer: Result<_, BoxError> = match request {
                ReadRequest::ChainInfo => Ok(ReadResponse::ChainInfo(chain.borrow().clone())),
                #[cfg(feature = "yugen")]
                ReadRequest::YugenTemplateFilter(candidates) => {
                    Ok(ReadResponse::YugenTemplateFilter {
                        balance: 1_000_000_000,
                        stale: Vec::new(),
                        debits: candidates.iter().map(|tx| (tx.hash(), 0)).collect(),
                    })
                }
                #[cfg(feature = "yugen")]
                ReadRequest::YugenTemplateRun { .. } => trial
                    .clone()
                    .map(|tail| ReadResponse::YugenTemplateRun(Ok(tail)))
                    .ok_or_else(|| BoxError::from("the state does not answer")),
                other => panic!("unexpected state request: {other:?}"),
            };
            async move { answer }
        });
        let verifier = service_fn(|_: zakura_consensus::Request| async {
            Err::<block::Hash, BoxError>("no verifier in this test".into())
        });
        let state: MockService<_, _, _, BoxError> = MockService::build().for_unit_tests();

        let (latest_tip, tip) = MockChainTip::new();
        tip.send_estimated_distance_to_network_chain_tip(Some(0));
        tip.send_best_tip_block_time(chrono::Utc::now());
        let mut sync = MockSyncStatus::default();
        sync.set_is_close_to_tip(true);
        let (_, last_event) = watch::channel(None);
        let rpc = TestRpcImpl::new_for_tests(
            network,
            mining_config(miner),
            false,
            "0.0.1",
            "template test",
            Buffer::new(mempool, 1),
            Buffer::new(state, 1),
            Buffer::new(read_state, 1),
            Buffer::new(verifier, 1),
            sync,
            latest_tip,
            Default::default(),
            last_event,
            None,
        )
        .0;
        let node = Self {
            rpc,
            chain_info,
            tip,
            mempool_calls,
        };
        node.set_tip(height);
        node
    }

    fn set_tip(&self, height: Height) {
        self.chain_info.send_modify(|info| {
            info.tip_height = height;
            info.tip_hash = hash(height);
        });
        self.tip.send_best_tip_height(height);
        self.tip.send_best_tip_hash(hash(height));
    }

    async fn template(&self) -> Result<BlockTemplateResponse, ErrorObject> {
        answer(self.rpc.get_block_template(None).await)
    }

    /// The template's transactions.
    async fn selected(&self) -> HashSet<transaction::Hash> {
        let template = self.template().await.expect("a template");
        template.transactions.iter().map(|tx| tx.hash).collect()
    }
}

fn answer(
    answer: Result<GetBlockTemplateResponse, ErrorObject>,
) -> Result<BlockTemplateResponse, ErrorObject> {
    answer.map(|answer| answer.try_into_template().expect("a template"))
}

fn hash(height: Height) -> block::Hash {
    let mut hash = [0xb1; 32];
    hash[..4].copy_from_slice(&height.0.to_le_bytes());
    block::Hash(hash)
}

fn txid(transaction: &VerifiedUnminedTx) -> transaction::Hash {
    transaction.transaction.id().mined_id()
}

fn verified(transaction: Transaction, spent: Vec<transparent::Output>) -> VerifiedUnminedTx {
    VerifiedUnminedTx::new(
        UnminedTx::from(transaction),
        Amount::try_from(10_000_000).expect("a fee"),
        0,
        0,
        Arc::new(spent),
    )
    .expect("the fee is enough")
}

/// A payment that spends `coins`, each locked by `script`.
fn payment(coins: &[OutPoint], script: &[u8]) -> VerifiedUnminedTx {
    let output = |script: &[u8]| transparent::Output {
        value: Amount::try_from(1_000).expect("an amount"),
        lock_script: transparent::Script::new(script),
    };
    let transaction = Transaction::V4 {
        inputs: coins
            .iter()
            .map(|coin| transparent::Input::PrevOut {
                outpoint: *coin,
                unlock_script: transparent::Script::new(&[]),
                sequence: u32::MAX,
            })
            .collect(),
        outputs: vec![output(&[0x51])],
        lock_time: LockTime::unlocked(),
        expiry_height: Height(0),
        joinsplit_data: None,
        sapling_shielded_data: None,
        yugen: None,
    };
    verified(transaction, vec![output(script); coins.len()])
}

fn coin(seed: u8, index: usize) -> OutPoint {
    OutPoint::from_usize(transaction::Hash([seed; 32]), index)
}

fn plain(seed: u8) -> VerifiedUnminedTx {
    payment(&[coin(seed, 0)], &[0x51])
}

/// A long poll over the block before PQ coinbase step 2: a legacy miner is refused with ycashd's
/// text and code, a post-quantum miner gets the template of step 2: the poll that waited for the
/// block, the one that names the tip before it, and a new request.
#[tokio::test]
async fn sync_guard_a_long_poll_into_step2_refuses_a_legacy_miner() {
    let _init_guard = zakura_test::init();
    let before = Height(STEP2.0 - 2);
    let last = Height(STEP2.0 - 1);
    for (miner, refused) in [(legacy_miner(), true), (post_quantum_miner(), false)] {
        let mut node = Node::new(&miner, before, vec![], Default::default());
        let initial = node
            .template()
            .await
            .expect("the next block pays any miner");
        assert_eq!(initial.height, last.0);
        let long_poll = || {
            let rpc = node.rpc.clone();
            let parameters = GetBlockTemplateParameters::new(
                GetBlockTemplateRequestMode::Template,
                None,
                vec![],
                Some(initial.long_poll_id),
                None,
            );
            async move { answer(rpc.get_block_template(Some(parameters)).await) }
        };

        let waiting = tokio::spawn(long_poll());
        tokio::time::timeout(
            REQUEST_DELAY,
            node.mempool_calls.wait_for(|calls| *calls > 1),
        )
        .await
        .expect("the poll reads the mempool before it waits")
        .expect("the mempool runs");
        node.set_tip(last);
        let woken = tokio::time::timeout(REQUEST_DELAY, waiting)
            .await
            .expect("the new tip answers the poll")
            .expect("no panic");
        let late = long_poll().await;
        let new = node.template().await;

        for answer in [woken, late, new] {
            if refused {
                let error = answer.expect_err("no coinbase may pay a legacy address");
                assert_eq!(error.code(), -1);
                assert!(
                    error.message().starts_with(
                        "pq-coinbase-miner-address: from height 40 a coinbase pays post-quantum \
                         addresses only"
                    ),
                    "{}",
                    error.message()
                );
            } else {
                assert_eq!(answer.expect("a template").height, STEP2.0);
            }
        }
    }
}

/// Every `OP_CHECKPQSIG` costs 20 of the block's 20,000 sigops: of two transactions with 600 each,
/// one fits.
#[test]
fn sync_guard_post_quantum_signatures_count_against_the_block() {
    let _init_guard = zakura_test::init();
    let network = network();
    let miner = MinerParams::new(&network, mining_config(&post_quantum_miner())).expect("a miner");
    let script = [&[0x20][..], &[0x13; 32], &[0x51, 0xc2]].concat();
    let transactions = |seeds: &[u8], signatures: usize| -> Vec<_> {
        let coins = |seed| -> Vec<_> { (0..signatures).map(|index| coin(seed, index)).collect() };
        let transactions = seeds.iter().map(|seed| payment(&coins(*seed), &script));
        transactions.collect()
    };
    for (transactions, selected) in [
        (transactions(&[1, 2], 400), 2),
        (transactions(&[1, 2], 600), 1),
        (transactions(&[1], 1_001), 0),
    ] {
        let template = select_mempool_transactions(
            &network,
            Height(30),
            &miner,
            None,
            transactions,
            TransactionDependencies::default(),
        )
        .expect("a template");
        assert_eq!(template.len(), selected);
    }
}

/// The hooks of a node with Yellowback.
struct Yellowback {
    unhealthy: bool,
    /// The transaction the YED rules refuse.
    refused: transaction::Hash,
    /// The filter keeps it, and the template's own block check gives this reject.
    fault: Option<&'static str>,
}

#[async_trait::async_trait]
impl YcashMining for Yellowback {
    async fn yellowback_miner(&self) -> Result<Option<YellowbackMiner>, String> {
        if self.unhealthy {
            return Err("storage failure".into());
        }
        Ok(None)
    }

    async fn yed_template_filter(
        &self,
        height: Height,
        parent: block::Hash,
    ) -> Option<Box<dyn YedTemplateFilter>> {
        assert_eq!((height, parent), (Height(36), hash(Height(35))));
        Some(Box::new(Filter(self.refused, self.fault)))
    }
}

struct Filter(transaction::Hash, Option<&'static str>);

impl YedTemplateFilter for Filter {
    fn keep(&mut self, tx: &VerifiedUnminedTx) -> bool {
        if txid(tx) != self.0 {
            return true;
        }
        if let Some(reject) = self.1 {
            refuse_template_block_check(reject.into());
        }
        self.1.is_some()
    }
}

/// The YED rules in a template: an unhealthy index refuses it, a refused transaction leaves it with
/// its child, a refused child leaves it alone, and a reject of the template's own block check refuses it.
#[tokio::test]
async fn sync_guard_a_template_follows_the_yed_rules() {
    let _init_guard = zakura_test::init();
    let (parent, kept) = (plain(1), plain(2));
    let child = payment(&[OutPoint::from_usize(txid(&parent), 0)], &[0x51]);
    let node = |refused, unhealthy, fault| {
        let pool = vec![parent.clone(), child.clone(), kept.clone()];
        let mut node = Node::new(&legacy_miner(), Height(35), pool, Default::default());
        node.rpc = node.rpc.with_ycash_mining(Arc::new(Yellowback {
            unhealthy,
            refused: txid(refused),
            fault,
        }));
        node
    };

    assert_eq!(
        node(&parent, false, None).selected().await,
        [txid(&kept)].into(),
        "the refused transaction and its child stay out"
    );
    assert_eq!(
        node(&child, false, None).selected().await,
        [&parent, &kept].map(txid).into(),
        "the refused child stays out"
    );
    for (node, code, message) in [
        (
            node(&parent, true, None),
            -26,
            "yellowback-unhealthy: storage failure; restart with -reindex-yellowback",
        ),
        (
            node(&parent, false, Some("yed-mint-price")),
            -1,
            "CreateNewBlock: TestNewBlockAtTipValidity failed: yed-mint-price (code 16)",
        ),
    ] {
        let error = node.template().await.expect_err("no template");
        assert_eq!((error.code(), error.message()), (code, message));
    }
}

/// The trial of a template's Yugen transactions: those it refuses leave the template; if it cannot
/// be run, all of them and what spends from them do; else the coinbase pays its record run.
#[cfg(feature = "yugen")]
#[tokio::test]
async fn sync_guard_yugen_a_template_holds_what_its_trial_accepts() {
    use zakura_chain::serialization::ZcashDeserializeInto as _;
    use zakura_state::yugen::YugenTemplateTail;

    let _init_guard = zakura_test::init();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/yugen/yv/transactions.json");
    let vectors: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
    let leaf = |name: &str| {
        let mut vectors = vectors["transactions"].as_array().expect("array").iter();
        let vector = vectors.find(|v| v["name"] == name).expect("the vector");
        let bytes = hex::decode(vector["encoding"].as_str().expect("hex")).expect("hex");
        let mut transaction: Transaction = bytes.zcash_deserialize_into().expect("parses");
        let Transaction::V4 { outputs, .. } = &mut transaction else {
            panic!("a version 4 transaction");
        };
        outputs.push(transparent::Output {
            value: Amount::try_from(1_000).expect("an amount"),
            lock_script: transparent::Script::new(&[0x51]),
        });
        verified(transaction, vec![])
    };
    let (good, bad, kept) = (leaf("leaf-plain"), leaf("leaf-packages"), plain(1));
    let child = payment(&[OutPoint::from_usize(txid(&bad), 0)], &[0x51]);
    let pool = vec![good.clone(), bad.clone(), child.clone(), kept.clone()];
    let node = |trial| Node::new(&legacy_miner(), Height(35), pool.clone(), trial);

    let run = vec![(vec![0x51, 0x51], 7)];
    let template = node(Some(YugenTemplateTail {
        run: run.clone(),
        ..Default::default()
    }))
    .template()
    .await
    .expect("a template");
    let selected: HashSet<_> = template.transactions.iter().map(|tx| tx.hash).collect();
    assert_eq!(selected, pool.iter().map(txid).collect());
    let coinbase = template.coinbase_txn.data.as_ref();
    let coinbase: Transaction = coinbase.zcash_deserialize_into().expect("parses");
    let last = coinbase.outputs().last().expect("an output");
    assert_eq!(
        (last.lock_script.as_raw_bytes(), i64::from(last.value)),
        (&run[0].0[..], 7)
    );

    let refused = node(Some(YugenTemplateTail {
        left_out: vec![txid(&bad), txid(&child)],
        ..Default::default()
    }));
    assert_eq!(refused.selected().await, [&good, &kept].map(txid).into());
    assert_eq!(node(None).selected().await, [txid(&kept)].into());
}

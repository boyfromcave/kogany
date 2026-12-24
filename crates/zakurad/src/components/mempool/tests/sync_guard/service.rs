//! Guards for Ycash's rules in the mempool service: what a new tip and a reorg do, which peers are
//! scored, what is verified again, and what the template and the gossip task are handed.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::Utc;
use tower::{
    service_fn,
    util::{BoxCloneService, BoxCloneSyncService, BoxService},
};

use zakura_chain::{
    amount::Amount,
    block,
    parameters::testnet::{ConfiguredActivationHeights, RegtestParameters},
    transaction::{self, LockTime, Transaction, UnminedTx, VerifiedUnminedTx},
    transparent::{self, OutPoint},
};
use zakura_consensus::transaction as tx;
use zakura_node_services::block_memory::TransactionHandle;
use zakura_test::mock_service::{MockService, PanicAssertion, ResponseSender};

use crate::components::{
    mempool::{downloads::MAX_INBOUND_CONCURRENCY_PER_PEER, *},
    sync::SyncStatus,
    test_misbehavior::{self, reported_score},
};

/// Only bounds a hang.
const HANG: Duration = Duration::from_secs(30);

/// The tip every test starts at.
const START: Height = Height(75);

/// From this height a coinbase pays post-quantum scripts only.
const PQ_COINBASE_STEP2: Height = Height(77);

/// From this height a transaction may not add value to Sapling.
#[cfg(feature = "yugen")]
const SAPLING_NO_DEPOSIT: Height = Height(82);

/// The last upgrade activated more than `UPGRADE_GRACE_PERIOD_BLOCKS` before [`START`].
fn network() -> Network {
    Network::new_regtest(RegtestParameters::from(ConfiguredActivationHeights {
        overwinter: Some(1),
        sapling: Some(1),
        blossom: Some(1),
        heartwood: Some(1),
        canopy: Some(1),
        pqready: Some(8),
        vault: Some(16),
        #[cfg(feature = "yugen")]
        yugen: Some(32),
        pq_coinbase_step1: Some(20),
        pq_coinbase_step2: Some(PQ_COINBASE_STEP2.0),
        #[cfg(feature = "yugen")]
        sapling_no_deposit: Some(SAPLING_NO_DEPOSIT.0),
        ..Default::default()
    }))
}

/// What the state answers.
#[derive(Default)]
struct Chain {
    tip: Option<(Height, block::Hash)>,
    /// Blocks off the best chain.
    disconnected: HashSet<block::Hash>,
    /// The transactions the YED rules refuse at the tip.
    yed_refused: HashSet<transaction::Hash>,
    /// The Yugen transactions a disconnected block leaves without their anchor.
    #[cfg(feature = "yugen")]
    yugen_stale: HashSet<transaction::Hash>,
}

impl Chain {
    fn answer(&self, request: zs::ReadRequest) -> zs::ReadResponse {
        match request {
            zs::ReadRequest::Transaction(_) => zs::ReadResponse::Transaction(None),
            zs::ReadRequest::Tip => zs::ReadResponse::Tip(self.tip),
            zs::ReadRequest::Depth(hash) => {
                zs::ReadResponse::Depth((!self.disconnected.contains(&hash)).then_some(0))
            }
            zs::ReadRequest::Block(_) => zs::ReadResponse::Block(None),
            zs::ReadRequest::OffChainBlock(_) => zs::ReadResponse::OffChainBlock(None),
            zs::ReadRequest::BestChainVaultSnapshot => {
                zs::ReadResponse::VaultSnapshot(Some(zs::vault::VaultSnapshot {
                    tip: self.tip,
                    state: Arc::new(Default::default()),
                    yed_params: None,
                }))
            }
            zs::ReadRequest::BestChainYedMempoolCheck(transactions) => {
                zs::ReadResponse::YedMempoolCheck {
                    tip: self.tip,
                    reasons: transactions
                        .iter()
                        .map(|(transaction, _)| {
                            self.yed_refused
                                .contains(&transaction::Hash(transaction.txid.0))
                                .then(|| "mempool-expiry".into())
                        })
                        .collect(),
                }
            }
            #[cfg(feature = "yugen")]
            zs::ReadRequest::YugenStale { transactions, .. } => zs::ReadResponse::YugenStale(
                transactions
                    .iter()
                    .map(|transaction| transaction.hash())
                    .filter(|txid| self.yugen_stale.contains(txid))
                    .collect(),
            ),
            other => panic!("unexpected state request: {other:?}"),
        }
    }
}

type Verification = ResponseSender<tx::Request, tx::Response, TransactionError>;

/// A mempool on a chain the test grows and reorganizes, with a verifier the test answers.
struct Node {
    mempool: Mempool,
    chain: Arc<Mutex<Chain>>,
    tip: zs::ChainTipSender,
    verifier: MockService<tx::Request, tx::Response, PanicAssertion, TransactionError>,
    /// The transactions the peers serve.
    served: Arc<Mutex<HashMap<UnminedTxId, UnminedTx>>>,
    /// The mempool needs a listener for its changes.
    _changes: tokio::sync::broadcast::Receiver<MempoolChange>,
}

impl Node {
    async fn new() -> Self {
        let network = network();
        let chain = Arc::new(Mutex::new(Chain::default()));
        let answers = chain.clone();
        let read_state = BoxCloneService::new(service_fn(move |request| {
            let answer = answers.lock().expect("not poisoned").answer(request);
            async move { Ok::<_, BoxError>(answer) }
        }));
        let state = Buffer::new(
            BoxService::new(service_fn(|request: zs::Request| async move {
                panic!("unexpected state request: {request:?}")
            })),
            1,
        );
        let served = Arc::new(Mutex::new(HashMap::<UnminedTxId, UnminedTx>::new()));
        let peers = served.clone();
        let outbound = BoxCloneSyncService::new(service_fn(move |request| {
            let answer = match request {
                zn::Request::TransactionsById(ids)
                | zn::Request::TransactionsByIdFrom { ids, .. } => {
                    let served = peers.lock().expect("not poisoned");
                    ids.iter()
                        .map(|id| zn::InventoryResponse::Available((served[id].clone(), None)))
                        .collect()
                }
                other => panic!("unexpected network request: {other:?}"),
            };
            async move { Ok::<_, BoxError>(zn::Response::Transactions(answer)) }
        }));
        let verifier = MockService::build()
            .with_max_request_delay(HANG * 2)
            .for_unit_tests();
        let (tip, latest_chain_tip, chain_tip_change) = zs::ChainTipSender::new(None, &network);
        let (sync_status, mut recent_syncs) = SyncStatus::new();
        SyncStatus::sync_close_to_tip(&mut recent_syncs);
        let (mempool, subscriber) = Mempool::new(
            &Config {
                debug_enable_at_height: Some(0),
                ..Default::default()
            },
            false,
            outbound,
            state,
            read_state,
            Buffer::new(BoxService::new(verifier.clone()), 1),
            sync_status,
            latest_chain_tip,
            chain_tip_change,
            test_misbehavior::reporter(),
            Vec::new(),
            zn::UnconditionalPeers::default(),
        );
        let mut node = Self {
            mempool,
            chain,
            tip,
            verifier,
            served,
            _changes: subscriber.subscribe(),
        };
        node.connect(START, hash(START, 0), hash(START, 1), vec![]);
        node.poll().await;
        assert!(node.mempool.is_enabled());
        node
    }

    /// Makes the block `hash` with `transactions` the best tip.
    fn connect(
        &mut self,
        height: Height,
        hash: block::Hash,
        previous: block::Hash,
        transactions: Vec<Arc<Transaction>>,
    ) {
        self.chain.lock().expect("not poisoned").tip = Some((height, hash));
        self.tip.set_finalized_tip(zs::ChainTipBlock {
            hash,
            height,
            time: Utc::now(),
            transaction_hashes: transactions.iter().map(|tx| tx.hash()).collect(),
            transactions: transactions
                .into_iter()
                .map(TransactionHandle::from)
                .collect(),
            previous_block_hash: previous,
        });
    }

    /// Adds a block with `transactions` to the tip, and lets the mempool see it.
    async fn grow(&mut self, transactions: Vec<Arc<Transaction>>) {
        let (height, tip) = self.tip();
        let next = (height + 1).expect("a height");
        self.connect(next, hash(next, 0), tip, transactions);
        self.poll().await;
    }

    fn tip(&self) -> (Height, block::Hash) {
        let chain = self.chain.lock().expect("not poisoned");
        chain.tip.expect("a tip")
    }

    async fn poll(&mut self) {
        self.mempool.dummy_call().await;
    }

    async fn call(&mut self, request: Request) -> Response {
        let mempool = self.mempool.ready().await.expect("ready");
        mempool.call(request).await.expect("an answer")
    }

    /// Polls the mempool until `done`.
    async fn until(&mut self, what: &str, mut done: impl FnMut(&mut Mempool) -> bool) {
        let wait = async {
            loop {
                self.poll().await;
                if done(&mut self.mempool) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(HANG, wait)
            .await
            .unwrap_or_else(|_| panic!("the mempool never reached: {what}"));
    }

    /// Polls the mempool until no verification runs.
    async fn finish(&mut self) {
        self.until("no verification runs", |mempool| {
            mempool.tx_downloads().in_flight() == 0
        })
        .await;
    }

    /// Stores `transaction`, which spends `spent` of the stored ones.
    fn store(&mut self, transaction: &VerifiedUnminedTx, spent: Vec<OutPoint>) {
        self.mempool
            .storage()
            .insert(transaction.clone(), spent, None)
            .expect("stored");
    }

    fn stored(&mut self) -> HashSet<transaction::Hash> {
        let storage = self.mempool.storage();
        storage.transactions().keys().copied().collect()
    }

    /// The next verification, which is the one of `what`.
    async fn verification(&mut self, what: &str) -> Verification {
        let verification = self.verifier.expect_request_that(|_| true);
        tokio::time::timeout(HANG, verification)
            .await
            .unwrap_or_else(|_| panic!("not verified: {what}"))
    }

    /// The next `count` verifications, those of `what`, each accepted; returns what was verified.
    async fn accept(&mut self, what: &str, count: usize) -> HashSet<transaction::Hash> {
        let mut accepted = HashSet::new();
        for _ in 0..count {
            let verification = self.verification(what).await;
            let transaction = verification.request().clone();
            let transaction = transaction
                .mempool_transaction()
                .expect("a mempool request");
            accepted.insert(transaction.id().mined_id());
            verification.respond(tx::Response::Mempool {
                transaction: verified(transaction.transaction().as_ref().clone()),
                spent_mempool_outpoints: Vec::new(),
            });
        }
        accepted
    }

    /// `transaction` pushed by `peer`.
    async fn push(&mut self, transaction: &VerifiedUnminedTx, peer: PeerSocketAddr) {
        self.call(Request::QueueFromPeer {
            transactions: vec![transaction.transaction.clone().into()],
            source: source(peer),
        })
        .await;
    }

    /// `transaction` pushed by `peer`, or the node's own, and refused with `error`; returns whether
    /// the mempool remembers the refusal.
    async fn refuse(
        &mut self,
        transaction: &VerifiedUnminedTx,
        peer: Option<PeerSocketAddr>,
        error: TransactionError,
    ) -> bool {
        if let Some(peer) = peer {
            self.push(transaction, peer).await;
        } else {
            self.call(Request::Queue(vec![transaction.transaction.clone().into()]))
                .await;
        }
        let what = format!("pushed by {peer:?}, to be refused with {error:?}");
        let verification = self.verification(&what).await;
        assert_eq!(verification.request().tx_id(), transaction.transaction.id());
        verification.respond(Err(error));
        self.finish().await;
        self.mempool
            .storage()
            .contains_rejected(&transaction.transaction.id())
    }
}

/// The hash of block `height` of `fork`.
fn hash(height: Height, fork: u8) -> block::Hash {
    let mut hash = [fork; 32];
    hash[..4].copy_from_slice(&height.0.to_le_bytes());
    hash[31] = 0xb1;
    block::Hash(hash)
}

fn source(peer: PeerSocketAddr) -> QueueSource {
    QueueSource::LegacySocket(peer.remove_socket_addr_privacy())
}

fn peer(last: u8) -> PeerSocketAddr {
    PeerSocketAddr::from(([203, 0, 114, last], 8833))
}

fn verified(transaction: Transaction) -> VerifiedUnminedTx {
    VerifiedUnminedTx::new(
        UnminedTx::from(transaction),
        Amount::try_from(100_000).expect("a fee"),
        0,
        0,
        Arc::default(),
    )
    .expect("the fee is enough")
}

/// A payment of `input` that expires at `expiry` (0: never).
fn payment(input: OutPoint, expiry: Height) -> VerifiedUnminedTx {
    verified(Transaction::V4 {
        inputs: vec![transparent::Input::PrevOut {
            outpoint: input,
            unlock_script: transparent::Script::new(&[]),
            sequence: u32::MAX,
        }],
        outputs: vec![transparent::Output {
            value: Amount::try_from(1_000_000).expect("an amount"),
            lock_script: p2pkh(),
        }],
        lock_time: LockTime::unlocked(),
        expiry_height: expiry,
        joinsplit_data: None,
        sapling_shielded_data: None,
        yugen: None,
    })
}

fn p2pkh() -> transparent::Script {
    transparent::Script::new(&[&[0x76, 0xa9, 0x14][..], &[0x12; 20], &[0x88, 0xac]].concat())
}

/// A payment of a coin of the chain.
fn plain(seed: u8) -> VerifiedUnminedTx {
    payment(
        OutPoint::from_usize(transaction::Hash([seed; 32]), 0),
        Height(0),
    )
}

fn output_of(transaction: &VerifiedUnminedTx) -> OutPoint {
    OutPoint::from_usize(txid(transaction), 0)
}

fn txid(transaction: &VerifiedUnminedTx) -> transaction::Hash {
    transaction.transaction.id().mined_id()
}

fn arc(transaction: &VerifiedUnminedTx) -> Arc<Transaction> {
    transaction.transaction.transaction().clone()
}

/// A new tip evicts what its YED state refuses, with the descendants.
#[tokio::test]
async fn sync_guard_a_new_tip_rechecks_the_mempool() {
    let _init_guard = zakura_test::init();
    let mut node = Node::new().await;
    let (refused, kept) = (plain(1), plain(2));
    let child = payment(output_of(&refused), Height(0));
    node.store(&refused, vec![]);
    node.store(&child, vec![output_of(&refused)]);
    node.store(&kept, vec![]);
    let chain = node.chain.clone();
    chain.lock().unwrap().yed_refused = [txid(&refused)].into();

    node.grow(vec![]).await;
    node.until("the refused transaction is gone", |mempool| {
        mempool.storage().transaction_count() < 3
    })
    .await;
    assert_eq!(node.stored(), [txid(&kept)].into());
}

/// A new tip removes the transactions no later block can carry: a bundle that pays a legacy script
/// before PQ coinbase step 2, and a Sapling deposit before the no-deposit height.
#[cfg(feature = "yugen")]
#[tokio::test]
async fn sync_guard_a_new_tip_sweeps_payees_and_sapling_deposits() {
    let _init_guard = zakura_test::init();
    let mut node = Node::new().await;
    let deposit = {
        let mut transaction = sapling_deposit();
        if let Transaction::V4 {
            outputs,
            expiry_height,
            ..
        } = &mut transaction
        {
            *expiry_height = Height(0);
            outputs.push(transparent::Output {
                value: Amount::try_from(1_000_000).expect("an amount"),
                lock_script: p2pkh(),
            });
        }
        verified(transaction)
    };
    let child = payment(output_of(&deposit), Height(0));
    let legacy = bundle_paying(p2pkh().as_raw_bytes());
    let (no_payee, kept) = (verified(yugen_vector("bundle-plain")), plain(1));
    node.store(&deposit, vec![]);
    node.store(&child, vec![output_of(&deposit)]);
    for transaction in [&legacy, &no_payee, &kept] {
        node.store(transaction, vec![]);
    }

    assert_eq!(START.0 + 2, PQ_COINBASE_STEP2.0);
    node.grow(vec![]).await;
    let mut expected: HashSet<_> = [&deposit, &child, &no_payee, &kept].map(txid).into();
    assert_eq!(node.stored(), expected, "the next block is step 2");

    while node.tip().0 .0 + 2 < SAPLING_NO_DEPOSIT.0 {
        node.grow(vec![]).await;
        assert_eq!(node.stored(), expected, "at tip {:?}", node.tip().0);
    }
    node.grow(vec![]).await;
    expected.remove(&txid(&deposit));
    expected.remove(&txid(&child));
    assert_eq!(node.stored(), expected, "the next block refuses deposits");
}

/// After a reorg the disconnected blocks' transactions, the stored ones and the orphans are
/// verified at the new tip. The mempool is not settled before.
#[tokio::test]
async fn sync_guard_a_reorg_returns_the_disconnected_transactions() {
    let _init_guard = zakura_test::init();
    let mut node = Node::new().await;
    let (first, second, pooled) = (plain(1), plain(2), plain(3));
    let orphan = plain(4);
    let fork = node.tip().1;
    node.grow(vec![arc(&first)]).await;
    node.grow(vec![arc(&second)]).await;
    node.store(&pooled, vec![]);
    let missing = TransactionError::TransparentInputNotFound;
    assert!(node.refuse(&orphan, Some(peer(1)), missing).await);

    let disconnected = [1, 2].map(|above| hash((START + above).expect("a height"), 0));
    node.chain.lock().unwrap().disconnected = disconnected.into();
    let next = (START + 1).expect("a height");
    node.connect(next, hash(next, 7), fork, vec![]);

    // The lookup of the disconnected blocks has not run: this thread runs it when a call waits.
    let settled = node
        .mempool
        .ready()
        .now_or_never()
        .expect("ready")
        .expect("ready")
        .call(Request::Settled)
        .now_or_never()
        .expect("answered at once");
    assert!(matches!(settled, Ok(Response::Settled(false))));

    let poll = async {
        loop {
            node.mempool.dummy_call().await;
            tokio::task::yield_now().await;
        }
    };
    let mut verified_again = HashSet::new();
    let mut verifier = node.verifier.clone();
    let collect = async {
        while verified_again.len() < 4 {
            let verification = verifier.expect_request_that(|_| true).await;
            let transaction = verification.request().clone();
            let transaction = transaction
                .mempool_transaction()
                .expect("a mempool request");
            assert_eq!(verification.request().height(), (START + 2).unwrap());
            verified_again.insert(transaction.id().mined_id());
            verification.respond(tx::Response::Mempool {
                transaction: verified(transaction.transaction().as_ref().clone()),
                spent_mempool_outpoints: Vec::new(),
            });
        }
    };
    tokio::time::timeout(HANG, async {
        tokio::select! { () = poll => unreachable!(), () = collect => () }
    })
    .await
    .unwrap_or_else(|_| panic!("not all were verified again: {verified_again:?}"));
    let expected: HashSet<_> = [&first, &second, &pooled, &orphan].map(txid).into();
    assert_eq!(verified_again, expected);
    node.finish().await;
    assert_eq!(node.stored(), expected);
    assert!(matches!(
        node.call(Request::Settled).await,
        Response::Settled(true)
    ));
}

/// The mempool is not settled while it looks for the transactions of the disconnected blocks, even
/// if it verifies nothing.
#[tokio::test]
async fn sync_guard_a_reorg_with_an_empty_mempool_is_not_settled_at_once() {
    let _init_guard = zakura_test::init();
    let mut node = Node::new().await;
    let mined = plain(1);
    let fork = node.tip().1;
    node.grow(vec![arc(&mined)]).await;
    let (height, disconnected) = node.tip();
    node.chain.lock().unwrap().disconnected = [disconnected].into();
    node.connect(height, hash(height, 7), fork, vec![]);

    assert!(matches!(
        node.call(Request::Settled).await,
        Response::Settled(false)
    ));
    node.until("the lookup is done", |mempool| {
        mempool.reorg_resurrect.is_idle()
    })
    .await;
    assert_eq!(
        node.accept("the disconnected one", 1).await,
        [txid(&mined)].into()
    );
    node.finish().await;
    assert!(matches!(
        node.call(Request::Settled).await,
        Response::Settled(true)
    ));
}

/// An orphan is verified again as soon as its parent is stored, at the same tip.
#[tokio::test]
async fn sync_guard_an_orphan_follows_its_parent() {
    let _init_guard = zakura_test::init();
    let mut node = Node::new().await;
    let parent = plain(1);
    let child = payment(output_of(&parent), Height(0));
    let unrelated = plain(2);
    for orphan in [&child, &unrelated] {
        let error = TransactionError::TransparentInputNotFound;
        assert!(node.refuse(orphan, Some(peer(1)), error).await);
    }

    node.push(&parent, peer(1)).await;
    assert_eq!(node.accept("the parent", 1).await, [txid(&parent)].into());
    node.until("the parent is stored", |mempool| {
        mempool.storage().transaction_count() == 1
    })
    .await;
    assert_eq!(node.accept("the orphan", 1).await, [txid(&child)].into());
    node.finish().await;
    assert_eq!(node.stored(), [&parent, &child].map(txid).into());
}

/// A verification that waits for the output of a transaction gets it from the block that has it.
#[tokio::test]
async fn sync_guard_a_block_answers_a_wait_for_its_outputs() {
    let _init_guard = zakura_test::init();
    let mut node = Node::new().await;
    let parent = plain(1);
    let wait = Request::AwaitOutput(output_of(&parent));
    let mempool = node.mempool.ready().await.expect("ready");
    let wait = mempool.call(wait);

    node.grow(vec![arc(&parent)]).await;
    let answer = wait.now_or_never().expect("answered by the block");
    assert!(matches!(
        answer,
        Ok(Response::UnspentOutput(output)) if output == arc(&parent).outputs()[0]
    ));
}

/// An announcement over the per-peer download limit waits for a free slot.
#[tokio::test]
async fn sync_guard_a_burst_of_announcements_is_downloaded() {
    let _init_guard = zakura_test::init();
    let mut node = Node::new().await;
    let count = MAX_INBOUND_CONCURRENCY_PER_PEER + 3;
    let burst: Vec<_> = (1..=count).map(|n| plain(n as u8)).collect();
    let ids: Vec<_> = burst.iter().map(|tx| tx.transaction.id()).collect();
    node.served.lock().unwrap().extend(
        burst
            .iter()
            .map(|tx| (tx.transaction.id(), tx.transaction.clone())),
    );
    node.call(Request::QueueFromPeer {
        transactions: ids.into_iter().map(Gossip::Id).collect(),
        source: source(peer(1)),
    })
    .await;
    node.accept("the first ones", MAX_INBOUND_CONCURRENCY_PER_PEER)
        .await;
    node.until("the first ones are stored", |mempool| {
        mempool.storage().transaction_count() == MAX_INBOUND_CONCURRENCY_PER_PEER
    })
    .await;
    node.accept("the ones over the limit", 3).await;
    node.finish().await;
    assert_eq!(node.stored(), burst.iter().map(txid).collect());
}

/// ycashd's scores: 10 for a byte-level act failure and the Yugen rule's own, for a peer that is
/// not exempt; a refusal by the tip's state costs nothing, and none of them starts a cooldown.
#[tokio::test]
async fn sync_guard_a_refusal_scores_the_peer_as_ycashd_does() {
    let _init_guard = zakura_test::init();
    let mut node = Node::new().await;
    let exempt = peer(100);
    let cools_down = |node: &Node, peer: PeerSocketAddr| {
        let cooldowns = &node.mempool.peer_cooldowns;
        cooldowns.is_cooling_down(peer.ip(), Instant::now())
    };
    let config: zn::Config =
        toml::from_str("unconditional_peers = ['203.0.114.100']").expect("a configuration");
    node.mempool.unconditional_peers = config.unconditional_peers;
    let vault = |byte_level| TransactionError::VaultRejected {
        reason: "bad-txns-vault-release".into(),
        height: START,
        byte_level,
    };
    let yugen = |score, corruption_possible| TransactionError::YugenRejected {
        reason: "bad-yugen-transfer",
        score,
        corruption_possible,
    };
    let cases = [
        (peer(1), vault(true), 10),
        (peer(2), vault(false), 0),
        (peer(3), yugen(10, false), 10),
        (peer(4), yugen(0, true), 0),
        (exempt, vault(true), 0),
    ];
    for (seed, (peer, error, score)) in cases.into_iter().enumerate() {
        let transaction = plain(seed as u8 + 1);
        node.refuse(&transaction, Some(peer), error.clone()).await;
        assert_eq!(
            reported_score(&node.mempool.misbehavior, peer),
            score,
            "{error:?}"
        );
        assert!(!cools_down(&node, peer), "{error:?}");
    }
    let error = TransactionError::SaplingNoDeposit;
    node.refuse(&plain(9), Some(peer(6)), error).await;
    assert!(cools_down(&node, peer(6)), "another refusal does");
}

/// The node's own refused transaction is verified again when a peer pushes it; a peer's is not.
#[tokio::test]
async fn sync_guard_a_local_refusal_does_not_stand_for_a_peer() {
    let _init_guard = zakura_test::init();
    let mut node = Node::new().await;
    let (own, relayed) = (plain(1), plain(2));
    let refusal = || TransactionError::VaultRejected {
        reason: "bad-txns-vault-release".into(),
        height: START,
        byte_level: true,
    };
    assert!(node.refuse(&own, None, refusal()).await);
    assert!(node.refuse(&relayed, Some(peer(1)), refusal()).await);

    node.push(&relayed, peer(2)).await;
    assert_eq!(node.mempool.tx_downloads().in_flight(), 0);
    assert!(node.refuse(&own, Some(peer(2)), refusal()).await);
    assert_eq!(reported_score(&node.mempool.misbehavior, peer(2)), 10);
    node.push(&own, peer(3)).await;
    assert_eq!(node.mempool.tx_downloads().in_flight(), 0);
}

/// A transaction whose expiry is the tip stays stored, but the template is not handed it. Its
/// child keeps the dependency, so the template leaves it out too.
#[tokio::test]
async fn sync_guard_a_template_gets_no_transaction_expiring_at_the_tip() {
    let _init_guard = zakura_test::init();
    let mut node = Node::new().await;
    let coin = |seed| OutPoint::from_usize(transaction::Hash([seed; 32]), 0);
    let expiring = payment(coin(1), START);
    let child = payment(output_of(&expiring), Height(0));
    let next = payment(coin(2), (START + 1).expect("a height"));
    node.store(&expiring, vec![]);
    node.store(&child, vec![output_of(&expiring)]);
    node.store(&next, vec![]);

    let Response::FullTransactions {
        transactions,
        transaction_dependencies,
        ..
    } = node.call(Request::FullTransactions).await
    else {
        panic!("another answer");
    };
    let offered: HashSet<_> = transactions.iter().map(txid).collect();
    assert_eq!(offered, [&child, &next].map(txid).into());
    assert_eq!(
        transaction_dependencies.direct_dependencies(&txid(&child)),
        [txid(&expiring)].into()
    );
    assert_eq!(node.stored(), [&expiring, &child, &next].map(txid).into());
}

/// Yugen transactions: a parent is announced before its child; a deferred one is verified again
/// when it is due; the node's own copy of a bundle is judged after a peer's came without proofs.
#[cfg(feature = "yugen")]
#[tokio::test]
async fn sync_guard_yugen_relay_order_and_retries() {
    let _init_guard = zakura_test::init();
    let mut node = Node::new().await;

    // The relay order.
    let parent = verified(yugen_vector("leaf-withdrawal"));
    let child = verified(spending(yugen_vector("leaf-plain"), output_of(&parent)));
    node.store(&parent, vec![]);
    node.store(&child, vec![output_of(&parent)]);
    let ActiveState::Enabled {
        pending_gossip_tx_ids,
        ..
    } = &mut node.mempool.active_state
    else {
        panic!("enabled");
    };
    pending_gossip_tx_ids.extend([&parent, &child].map(|tx| tx.transaction.id()));
    for expected in [&parent, &child] {
        let request = Request::TakePendingGossipTransactionIds { limit: 10 };
        let Response::TransactionIds(ids) = node.call(request).await else {
            panic!("another answer");
        };
        assert_eq!(ids, [expected.transaction.id()].into());
    }

    // The deferral.
    let deferred = plain(1);
    let kept = (deferred.transaction.clone(), Some(source(peer(1))));
    let long_ago = Instant::now()
        .checked_sub(Duration::from_secs(600))
        .expect("the clock is far enough from its start");
    node.mempool.state_retries.keep_deferred(kept, long_ago);
    node.poll().await;
    assert_eq!(
        node.accept("the deferred one", 1).await,
        [txid(&deferred)].into()
    );
    node.finish().await;

    // The node's own copy.
    let bundle = verified(yugen_vector("bundle-plain"));
    let missing = TransactionError::YugenRejected {
        reason: "bad-yugen-bundle-proofs-missing",
        score: 0,
        corruption_possible: false,
    };
    assert!(node.refuse(&bundle, Some(peer(1)), missing.clone()).await);
    node.refuse(&bundle, None, missing).await;
}

/// The leaves a bundle carries leave the pool with it, and are reported.
#[cfg(feature = "yugen")]
#[tokio::test]
async fn sync_guard_yugen_a_bundle_reports_the_leaves_it_replaces() {
    let _init_guard = zakura_test::init();
    let mut node = Node::new().await;
    let bundle = verified(yugen_vector("bundle-plain"));
    let field = bundle.transaction.transaction().yugen().expect("a bundle");
    let carried = kogany_yugen::bundle::decode(&field.transfer).expect("decodes");
    let mut leaf = yugen_vector("leaf-plain");
    if let Transaction::V4 {
        yugen: Some(field), ..
    } = &mut leaf
    {
        field.transfer = carried.records[0].transfer.encode();
    }
    let (leaf, kept) = (verified(leaf), plain(1));
    node.store(&leaf, vec![]);
    node.store(&kept, vec![]);

    let storage = node.mempool.storage();
    let (result, removed) = storage.insert_with_evicted_ids(bundle.clone(), vec![], None);
    assert_eq!(result, Ok(bundle.transaction.id()));
    assert_eq!(removed, [leaf.transaction.id()].into());
    assert_eq!(node.stored(), [&bundle, &kept].map(txid).into());
}

/// A reorg: a stored Yugen transaction waits for the lookup of the disconnected blocks, and is
/// dropped if its anchor was in one of them.
#[cfg(feature = "yugen")]
#[tokio::test]
async fn sync_guard_yugen_a_reorg_drops_the_transactions_without_their_anchor() {
    let _init_guard = zakura_test::init();
    let mut node = Node::new().await;
    let stale = verified(yugen_vector("leaf-plain"));
    let pooled = plain(1);
    let fork = node.tip().1;
    node.grow(vec![]).await;
    node.store(&stale, vec![]);
    node.store(&pooled, vec![]);
    {
        let mut chain = node.chain.lock().unwrap();
        chain.disconnected = [chain.tip.unwrap().1].into();
        chain.yugen_stale = [txid(&stale)].into();
    }
    let next = (START + 1).expect("a height");
    node.connect(next, hash(next, 7), fork, vec![]);
    node.until("the lookup is done", |mempool| {
        mempool.reorg_resurrect.is_idle()
    })
    .await;
    assert_eq!(node.mempool.tx_downloads().in_flight(), 1);
    assert_eq!(
        node.accept("the pooled one", 1).await,
        [txid(&pooled)].into()
    );
    node.finish().await;
    assert_eq!(node.stored(), [txid(&pooled)].into());
}

/// A transaction of `testdata/yugen/yv/transactions.json`.
#[cfg(feature = "yugen")]
fn yugen_vector(name: &str) -> Transaction {
    let vectors = json("yugen/yv/transactions.json");
    let vector = find(&vectors["transactions"], name);
    parse(vector["encoding"].as_str().expect("hex"))
}

#[cfg(feature = "yugen")]
fn sapling_deposit() -> Transaction {
    let vectors = json("yellowback/sapling_no_deposit_vectors.json");
    parse(
        find(&vectors["cases"], "deposit")["hex"]
            .as_str()
            .expect("hex"),
    )
}

#[cfg(feature = "yugen")]
fn json(path: &str) -> serde_json::Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(path);
    serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON")
}

#[cfg(feature = "yugen")]
fn find<'a>(vectors: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    let mut vectors = vectors.as_array().expect("an array").iter();
    vectors.find(|v| v["name"] == name).expect("the vector")
}

#[cfg(feature = "yugen")]
fn parse(hex: &str) -> Transaction {
    use zakura_chain::serialization::ZcashDeserializeInto as _;
    let bytes = hex::decode(hex).expect("hex");
    bytes.zcash_deserialize_into().expect("the vector parses")
}

#[cfg(feature = "yugen")]
fn spending(mut transaction: Transaction, coin: OutPoint) -> Transaction {
    if let Transaction::V4 { inputs, .. } = &mut transaction {
        inputs.push(transparent::Input::PrevOut {
            outpoint: coin,
            unlock_script: transparent::Script::new(&[]),
            sequence: u32::MAX,
        });
    }
    transaction
}

/// The bundle vector with records that pay `payee`.
#[cfg(feature = "yugen")]
fn bundle_paying(payee: &[u8]) -> VerifiedUnminedTx {
    use kogany_yugen::yugen_ref::bundle::Node;
    let mut transaction = yugen_vector("bundle-records");
    let Transaction::V4 {
        yugen: Some(field), ..
    } = &mut transaction
    else {
        panic!("a Yugen transaction");
    };
    let mut bundle = kogany_yugen::bundle::decode(&field.transfer).expect("decodes");
    let (Node::Sub { recs, .. } | Node::Merge { recs, .. }) = &mut bundle.tree;
    for rec in recs.iter_mut() {
        *rec = payee.to_vec();
    }
    field.transfer = bundle.encode();
    verified(transaction)
}

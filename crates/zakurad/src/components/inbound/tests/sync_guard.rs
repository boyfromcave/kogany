//! Guards for Ycash's rules in the inbound service: a refused block scores its advertiser at once,
//! a gap wakes the syncer, a bundle goes out with its proofs.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::Utc;
use tokio::sync::{oneshot, Notify};
use tower::{
    buffer::Buffer,
    service_fn,
    util::{BoxCloneSyncService, BoxService},
    Service, ServiceExt as _,
};

use zakura_chain::{
    block::{self, Block, Height},
    parameters::Network,
    serialization::ZcashDeserializeInto as _,
    transaction::UnminedTx,
};
use zakura_consensus::{BlockError, RouterError, VerifyBlockError};
use zakura_network::{
    self as zn, constants::DEFAULT_MAX_CONNS_PER_IP, AddressBook, InventoryResponse,
    PeerSocketAddr, PeerSource,
};
use zakura_node_services::mempool;
use zakura_state as zs;

use crate::{
    components::{
        inbound::{downloads::MAX_INBOUND_CONCURRENCY, Inbound, InboundSetupData},
        test_misbehavior::{self, reported_score},
    },
    BoxError,
};

/// Only bounds a hang.
const HANG: Duration = Duration::from_secs(30);

struct Node {
    inbound: Inbound,
    misbehavior: zn::MisbehaviorReporter,
    gossip_gap: Arc<Notify>,
    _tip: zs::ChainTipSender,
}

/// An inbound service at the genesis tip. The peers serve `blocks`, whose parents the state does
/// not have, the verifier refuses every block, and the mempool holds `transactions`.
fn node(blocks: Vec<Arc<Block>>, transactions: Vec<UnminedTx>) -> Node {
    let genesis: Arc<Block> = zakura_test::vectors::BLOCK_MAINNET_GENESIS_BYTES
        .zcash_deserialize_into()
        .expect("the vector parses");
    let genesis = genesis.hash();
    let (mut tip, latest_chain_tip, _tip_change) = zs::ChainTipSender::new(None, &Network::Mainnet);
    tip.set_finalized_tip(zs::ChainTipBlock {
        hash: genesis,
        height: Height(0),
        time: Utc::now(),
        transactions: Vec::new(),
        transaction_hashes: Arc::new([]),
        previous_block_hash: block::Hash([0; 32]),
    });

    let peers = service_fn(move |request| {
        let (zn::Request::BlocksByHashFrom { hashes, .. } | zn::Request::BlocksByHash(hashes)) =
            request
        else {
            panic!("unexpected network request: {request:?}");
        };
        let block = blocks.iter().find(|block| hashes.contains(&block.hash()));
        let block = block.expect("a served block").clone();
        async move {
            Ok::<_, BoxError>(zn::Response::Blocks(vec![InventoryResponse::Available((
                block.into(),
                Some(advertiser()),
            ))]))
        }
    });
    let state = service_fn(move |request| {
        let response = match request {
            zs::Request::KnownBlock(hash) => {
                zs::Response::KnownBlock((hash == genesis).then_some(zs::KnownBlock::BestChain))
            }
            zs::Request::AnyChainBlock(_) => zs::Response::Block(None),
            request => panic!("unexpected state request: {request:?}"),
        };
        async move { Ok::<_, zs::BoxError>(response) }
    });
    let verifier = service_fn(|_: zakura_consensus::Request| async {
        Err::<block::Hash, _>(RouterError::Block {
            source: Box::new(VerifyBlockError::Block {
                source: BlockError::NoTransactions,
            }),
        })
    });
    let mempool = service_fn(move |request| {
        assert!(matches!(request, mempool::Request::TransactionsById(_)));
        let transactions = transactions.clone();
        async move { Ok::<_, BoxError>(mempool::Response::Transactions(transactions)) }
    });

    let (setup, receiver) = oneshot::channel();
    let misbehavior = test_misbehavior::reporter();
    let gossip_gap = Arc::new(Notify::new());
    let sent = setup.send(InboundSetupData {
        address_book: Arc::new(Mutex::new(AddressBook::new(
            ([0, 0, 0, 0], 0).into(),
            &Network::Mainnet,
            DEFAULT_MAX_CONNS_PER_IP,
            tracing::Span::none(),
        ))),
        block_download_peer_set: BoxCloneSyncService::new(peers),
        block_verifier: Buffer::new(BoxService::new(verifier), 1),
        mempool: Buffer::new(BoxService::new(mempool), 1),
        state: Buffer::new(BoxService::new(state), 1),
        latest_chain_tip,
        network: Network::Mainnet,
        misbehavior: misbehavior.clone(),
        gossip_gap: Some(gossip_gap.clone()),
    });
    assert!(sent.is_ok());
    Node {
        inbound: Inbound::new(MAX_INBOUND_CONCURRENCY, false, None, Vec::new(), receiver),
        misbehavior,
        gossip_gap,
        _tip: tip,
    }
}

fn advertiser() -> PeerSocketAddr {
    PeerSocketAddr::from(([203, 0, 114, 1], 8833))
}

fn vector(bytes: &[u8]) -> Block {
    bytes.zcash_deserialize_into().expect("the vector parses")
}

impl Node {
    /// `block` advertised by [`advertiser`]. The inbound service is not asked again.
    async fn advertise(&mut self, block: &Block) {
        let block = zn::AdvertisedBlock {
            hash: block.hash(),
            size: None,
        };
        let source = PeerSource::LegacySocket(advertiser());
        let request = zn::Request::AdvertiseBlock(block, Some(source));
        let inbound = self.inbound.ready().await.expect("ready");
        inbound.call(request).await.expect("an answer");
    }
}

/// The download task scores the advertiser of a refused block: no later peer request is needed.
#[tokio::test]
async fn sync_guard_a_refused_block_scores_its_advertiser_at_once() {
    let _init_guard = zakura_test::init();
    let block = Arc::new(vector(&zakura_test::vectors::BLOCK_MAINNET_1_BYTES));
    let mut node = node(vec![block.clone()], vec![]);
    node.advertise(&block).await;
    tokio::time::timeout(HANG, async {
        while reported_score(&node.misbehavior, advertiser()) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the advertiser is scored");
    assert_eq!(
        reported_score(&node.misbehavior, advertiser()),
        zn::constants::MAX_PEER_MISBEHAVIOR_SCORE
    );
}

/// A gossiped block that cannot connect wakes the syncer: one far ahead of the tip, and one whose
/// parent is missing and not fetched (its proof of work is invalid).
#[tokio::test]
async fn sync_guard_a_gap_in_the_gossip_wakes_the_syncer() {
    let _init_guard = zakura_test::init();
    let far = vector(&zakura_test::vectors::BLOCK_MAINNET_419201_BYTES);
    let mut orphan = vector(&zakura_test::vectors::BLOCK_MAINNET_2_BYTES);
    Arc::make_mut(&mut orphan.header).nonce = [7; 32].into();
    for block in [far, orphan] {
        let block = Arc::new(block);
        let mut node = node(vec![block.clone()], vec![]);
        node.advertise(&block).await;
        tokio::time::timeout(HANG, node.gossip_gap.notified())
            .await
            .unwrap_or_else(|_| panic!("no wake for {:?}", block.coinbase_height()));
    }
}

/// A bundle goes out with the two proofs the mempool holds for it; without them it goes alone.
#[cfg(feature = "yugen")]
#[tokio::test]
async fn sync_guard_yugen_a_bundle_is_relayed_with_its_proofs() {
    use zakura_consensus::transaction::yugen_mempool::put_proofs;

    let _init_guard = zakura_test::init();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/yugen/yv/transactions.json");
    let vectors: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
    let transaction = |name: &str| -> UnminedTx {
        let mut vectors = vectors["transactions"].as_array().expect("array").iter();
        let vector = vectors.find(|v| v["name"] == name).expect("the vector");
        let bytes = hex::decode(vector["encoding"].as_str().expect("hex")).expect("hex");
        let transaction: zakura_chain::transaction::Transaction =
            bytes.zcash_deserialize_into().expect("the vector parses");
        transaction.into()
    };
    let (proved, bare) = (transaction("bundle-plain"), transaction("bundle-records"));
    let proofs = vec![vec![1; 10], vec![2; 20]];
    put_proofs(proved.id().mined_id(), proofs.clone());

    let ids = [&proved, &bare].map(UnminedTx::id).into_iter().collect();
    let mut node = node(vec![], vec![proved.clone(), bare.clone()]);
    let request = zn::Request::TransactionsById(ids);
    let inbound = node.inbound.ready().await.expect("ready");
    let answer = inbound.call(request).await.expect("an answer");
    let zn::Response::Transactions(answer) = answer else {
        panic!("another answer: {answer:?}");
    };
    let sent: Vec<_> = answer
        .iter()
        .map(|transaction| {
            let (transaction, _) = transaction.available().expect("sent");
            let proofs = transaction.yugen_bundle_proofs();
            (transaction.id(), proofs.map(|proofs| proofs.to_vec()))
        })
        .collect();
    assert_eq!(sent, [(proved.id(), Some(proofs)), (bare.id(), None)]);
}

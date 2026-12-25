//! Block `getdata` routing around connections that are awaiting a transaction response.
//!
//! A legacy connection handles one outbound request at a time. While it awaits a response, it
//! reads peer messages but does not take the next request from its client channel. These tests use
//! real connections, so they observe when a routed block request is actually written to a peer.

use std::{
    collections::HashSet,
    iter,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    task::{Context, Wake, Waker},
    time::Duration,
};

use futures::{
    channel::mpsc,
    future::BoxFuture,
    stream::{self, BoxStream},
    FutureExt, SinkExt, StreamExt,
};
use tower::{discover::Change, util::BoxCloneSyncService, Service, ServiceExt};

use zakura_chain::{
    block::{self, Block},
    chain_tip::mock::{MockChainTip, MockChainTipSender},
    parameters::Network,
    serialization::ZcashDeserializeInto,
    transaction::{self, UnminedTx, UnminedTxId},
};

use crate::{
    peer::{
        ClientTestHarness, ConnectedAddr, ConnectedClient, LoadTrackedClient, MinimumPeerVersion,
    },
    peer_set::{inventory_registry::InventoryStatus, InventoryChange, PeerSet},
    protocol::external::{types::PeerServices, InventoryHash, Message},
    BoxError, PeerSocketAddr, Request, Response,
};

use zakura_test::mock_service::{MockService, PanicAssertion};

use super::{
    super::tx_retry::{PeerResponse, Retry},
    PeerSetBuilder, PeerSetGuard,
};

/// The block that peers advertise in these tests.
const BLOCK_HASH: block::Hash = block::Hash([0x77; 32]);

/// A peer connection under test: the peer set's service plus the remote peer's channels.
struct TestPeer {
    addr: PeerSocketAddr,
    /// The peer's service, until it is handed to the peer set.
    client: Option<LoadTrackedClient>,
    peer_inbound: mpsc::Sender<Result<Message, zakura_chain::serialization::SerializationError>>,
    peer_outbound: mpsc::Receiver<Message>,
    inbound_service: MockService<Request, Response, PanicAssertion>,
}

impl TestPeer {
    fn spawn(port: u16) -> Self {
        Self::spawn_with_services(port, PeerServices::NODE_NETWORK, None)
    }

    fn spawn_with_services(
        port: u16,
        services: PeerServices,
        inventory: Option<tokio::sync::broadcast::Sender<InventoryChange>>,
    ) -> Self {
        let addr: PeerSocketAddr = format!("127.0.0.1:{port}")
            .parse()
            .expect("test peer address is valid");
        let ConnectedClient {
            mut client,
            peer_inbound,
            peer_outbound,
            inbound_service,
        } = ConnectedClient::spawn_with_services(addr, services);
        if let Some(inventory) = inventory {
            client.inv_collector = inventory;
        }

        TestPeer {
            addr,
            client: Some(client.into()),
            peer_inbound,
            peer_outbound,
            inbound_service,
        }
    }

    /// Hands this peer's service to the peer set.
    fn discovered(&mut self) -> (PeerSocketAddr, LoadTrackedClient) {
        let client = self.client.take().expect("peer is discovered once");
        (self.addr, client)
    }

    /// Returns the next message the connection has already written to the peer, if any.
    async fn written_now(&mut self) -> Option<Message> {
        // Let the connection task run without advancing the paused clock.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        self.peer_outbound.try_recv().ok()
    }

    /// Sends a request through this peer's own load-tracked client, outside the peer set, and
    /// waits until the connection writes it.
    async fn send_direct(
        &mut self,
        request: Request,
    ) -> (
        impl std::future::Future<Output = Result<Response, crate::SharedPeerError>>,
        Message,
    ) {
        let response = self
            .client
            .as_mut()
            .expect("peer is not yet in the peer set")
            .ready()
            .await
            .expect("test connection is ready")
            .call(request);
        let written = self
            .peer_outbound
            .next()
            .await
            .expect("connection writes the request");
        (response, written)
    }
}

/// Returns a transaction to use as the delayed response.
fn test_transaction() -> UnminedTx {
    let block: Arc<Block> = zakura_test::vectors::BLOCK_MAINNET_1_BYTES
        .zcash_deserialize_into()
        .expect("test vector is a valid block");
    block.transactions[0].clone().into()
}

/// Puts `peers` in a discovery stream for the peer set.
fn discover(peers: Vec<(PeerSocketAddr, LoadTrackedClient)>) -> TestDiscover {
    stream::iter(
        peers
            .into_iter()
            .map(|(addr, client)| Ok(Change::Insert(addr, client))),
    )
    .chain(stream::pending())
    .boxed()
}

/// The peer discovery stream used by these tests.
type TestDiscover = BoxStream<'static, Result<Change<PeerSocketAddr, LoadTrackedClient>, BoxError>>;

/// Tells the peer set that this node has reached the network tip.
///
/// A mock chain tip starts with no distance estimate, which the peer set reads as still syncing.
fn reach_network_tip(tip: &MockChainTipSender) {
    tip.send_best_tip_height(block::Height(1));
    tip.send_estimated_distance_to_network_chain_tip(Some(0));
}

/// Tells the peer set that this node has a chain tip, but is far behind the network tip.
fn fall_behind_network_tip(tip: &MockChainTipSender) {
    tip.send_best_tip_height(block::Height(1));
    tip.send_estimated_distance_to_network_chain_tip(Some(1000));
}

/// An archive and a pruned peer connected through the real request/response machinery.
///
/// The node is still syncing, as its chain tip has no distance estimate.
struct StoragePeers {
    set: PeerSet<TestDiscover, MockChainTip>,
    _guard: PeerSetGuard,
    tip: MockChainTipSender,
    archive: TestPeer,
    pruned: TestPeer,
    inventory: tokio::sync::broadcast::Sender<InventoryChange>,
}

impl StoragePeers {
    async fn new() -> Self {
        let (inventory, receiver) = tokio::sync::broadcast::channel(16);
        let mut archive =
            TestPeer::spawn_with_services(1, PeerServices::NODE_NETWORK, Some(inventory.clone()));
        let mut pruned = TestPeer::spawn_with_services(
            2,
            PeerServices::NODE_NETWORK | PeerServices::NODE_PRUNED,
            Some(inventory.clone()),
        );
        let (minimum, tip) = MinimumPeerVersion::with_mock_chain_tip(&Network::Mainnet);
        let mut builder = PeerSetBuilder::new();
        builder.inv_stream = Some(receiver);
        let (mut set, guard) = builder
            .with_discover(discover(vec![archive.discovered(), pruned.discovered()]))
            .with_minimum_peer_version(minimum)
            .max_conns_per_ip(2)
            .build();
        set.ready().await.expect("both peers are ready");
        assert_eq!(set.ready_services.len(), 2);
        Self {
            set,
            _guard: guard,
            tip,
            archive,
            pruned,
            inventory,
        }
    }

    async fn next_message(peer: &mut TestPeer) -> Message {
        tokio::time::timeout(Duration::from_secs(1), peer.peer_outbound.next())
            .await
            .expect("the selected peer receives the request promptly")
            .expect("the connection stays open")
    }

    fn block_request() -> Request {
        Self::block_request_for(BLOCK_HASH)
    }

    fn block_request_for(hash: block::Hash) -> Request {
        Request::BlocksByHash(iter::once(hash).collect())
    }

    /// Returns true if the peer set does not become ready to route a request.
    async fn waits_for_a_peer(&mut self) -> bool {
        tokio::time::timeout(Duration::from_secs(1), self.set.ready())
            .await
            .is_err()
    }
}

/// How often a test repeats a choice between two equally loaded peers, so that a random choice
/// cannot pass by chance.
const REPEATS: usize = 16;

#[tokio::test(start_paused = true)]
async fn pruned_routing_prefers_archive_without_an_advertiser() {
    let _init_guard = zakura_test::init();
    for _ in 0..REPEATS {
        let mut peers = StoragePeers::new().await;
        let _response = peers.set.call(StoragePeers::block_request());
        assert_eq!(
            StoragePeers::next_message(&mut peers.archive).await,
            Message::GetData(vec![BLOCK_HASH.into()])
        );
        assert_eq!(peers.pruned.written_now().await, None);
    }
}

#[tokio::test(start_paused = true)]
async fn pruned_routing_falls_back_without_an_archive() {
    let _init_guard = zakura_test::init();
    let mut peers = StoragePeers::new().await;
    peers
        .set
        .call(Request::DisconnectPeer(peers.archive.addr))
        .await
        .unwrap();
    peers.set.ready().await.unwrap();
    let _response = peers.set.call(StoragePeers::block_request());
    assert_eq!(
        StoragePeers::next_message(&mut peers.pruned).await,
        Message::GetData(vec![BLOCK_HASH.into()])
    );
}

#[tokio::test(start_paused = true)]
async fn pruned_routing_batch_prefers_archive_and_falls_back() {
    let _init_guard = zakura_test::init();
    let with_archive = iter::repeat_n(true, REPEATS);
    for archive_present in with_archive.chain([false]) {
        let mut peers = StoragePeers::new().await;
        if !archive_present {
            peers
                .set
                .call(Request::DisconnectPeer(peers.archive.addr))
                .await
                .unwrap();
            peers.set.ready().await.unwrap();
        }
        let hashes = [BLOCK_HASH, block::Hash([0x88; 32])];
        let _response = peers
            .set
            .call(Request::BlocksByHash(hashes.into_iter().collect()));
        let selected = if archive_present {
            &mut peers.archive
        } else {
            &mut peers.pruned
        };
        let Message::GetData(inventory) = StoragePeers::next_message(selected).await else {
            panic!("a batch block request writes getdata");
        };
        assert_eq!(
            inventory.into_iter().collect::<HashSet<_>>(),
            hashes.into_iter().map(Into::into).collect()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn pruned_routing_preserves_advertiser_and_known_source_priority() {
    let _init_guard = zakura_test::init();
    for advertised in [false, true] {
        let mut peers = StoragePeers::new().await;
        if advertised {
            peers
                .inventory
                .send(InventoryStatus::new_available(
                    BLOCK_HASH.into(),
                    peers.pruned.addr,
                ))
                .unwrap();
        }
        let request = if advertised {
            StoragePeers::block_request()
        } else {
            Request::BlocksByHashFrom {
                hashes: iter::once(BLOCK_HASH).collect(),
                source: crate::PeerSource::LegacySocket(peers.pruned.addr),
            }
        };
        let _response = peers.set.ready().await.unwrap().call(request);
        assert_eq!(
            StoragePeers::next_message(&mut peers.pruned).await,
            Message::GetData(vec![BLOCK_HASH.into()])
        );
        assert_eq!(peers.archive.written_now().await, None);
    }
}

#[tokio::test(start_paused = true)]
async fn pruned_routing_notfound_excludes_archive_but_keeps_connection() {
    let _init_guard = zakura_test::init();
    let mut peers = StoragePeers::new().await;
    let response = peers.set.call(StoragePeers::block_request());
    StoragePeers::next_message(&mut peers.archive).await;
    peers
        .archive
        .peer_inbound
        .send(Ok(Message::NotFound(vec![BLOCK_HASH.into()])))
        .await
        .unwrap();
    assert!(response.await.is_err());
    let _retry = peers
        .set
        .ready()
        .await
        .unwrap()
        .call(StoragePeers::block_request());
    assert_eq!(
        StoragePeers::next_message(&mut peers.pruned).await,
        Message::GetData(vec![BLOCK_HASH.into()])
    );
    assert!(
        peers.set.ready_services.contains_key(&peers.archive.addr),
        "notfound does not disconnect the archive"
    );
    assert_eq!(peers.archive.written_now().await, None);
}

/// Catch-up can request blocks a pruned peer still holds. A silent archive must not capture
/// retries forever, including when the downloader cancels before the connection's timeout.
#[tokio::test(start_paused = true)]
async fn pruned_routing_retries_unanswered_archive_with_pruned_peer() {
    let _init_guard = zakura_test::init();
    let first: Arc<Block> = zakura_test::vectors::BLOCK_MAINNET_1_BYTES
        .zcash_deserialize_into()
        .unwrap();
    let second: Arc<Block> = zakura_test::vectors::BLOCK_MAINNET_2_BYTES
        .zcash_deserialize_into()
        .unwrap();

    for cancel in [false, true] {
        for batch in [false, true] {
            let mut peers = StoragePeers::new().await;
            peers.tip.send_best_tip_height(block::Height(3_500_000));
            peers
                .tip
                .send_estimated_distance_to_network_chain_tip(Some(100));
            let blocks = if batch {
                vec![first.clone(), second.clone()]
            } else {
                vec![first.clone()]
            };
            let hashes: HashSet<_> = blocks.iter().map(|block| block.hash()).collect();
            let request = Request::BlocksByHash(hashes.iter().copied().collect());
            let response = peers.set.call(request.clone());
            assert!(matches!(
                StoragePeers::next_message(&mut peers.archive).await,
                Message::GetData(_)
            ));
            if cancel {
                tokio::time::advance(crate::constants::REQUEST_TIMEOUT / 2).await;
                drop(response);
            } else {
                tokio::time::advance(crate::constants::REQUEST_TIMEOUT).await;
                assert!(response.await.is_err());
            }
            // Let the connection process cancellation without advancing the clock.
            assert_eq!(peers.archive.written_now().await, None);

            let retry = peers.set.ready().await.unwrap().call(request);
            let Message::GetData(inventory) = StoragePeers::next_message(&mut peers.pruned).await
            else {
                panic!("the retry asks the pruned peer for the blocks");
            };
            assert_eq!(
                inventory.into_iter().collect::<HashSet<_>>(),
                hashes.iter().copied().map(Into::into).collect()
            );
            for block in blocks {
                peers
                    .pruned
                    .peer_inbound
                    .send(Ok(Message::Block(block.into())))
                    .await
                    .unwrap();
            }
            let Response::Blocks(received) = retry.await.unwrap() else {
                panic!("the retry returns the requested blocks");
            };
            assert_eq!(received.len(), hashes.len());
            assert_eq!(
                received
                    .into_iter()
                    .map(|block| block.available().unwrap().0.hash())
                    .collect::<HashSet<_>>(),
                hashes
            );
            peers.set.ready().await.unwrap();
            assert!(peers.set.ready_services.contains_key(&peers.archive.addr));
            assert_eq!(peers.archive.written_now().await, None);

            // A known source still gets a chance to serve a block. Success restores its
            // archive preference for subsequent requests without a known source.
            for source in [Some(peers.archive.addr), None] {
                let hashes = iter::once(first.hash()).collect();
                let request = match source {
                    Some(addr) => Request::BlocksByHashFrom {
                        hashes,
                        source: crate::PeerSource::LegacySocket(addr),
                    },
                    None => Request::BlocksByHash(hashes),
                };
                let response = peers.set.ready().await.unwrap().call(request);
                assert_eq!(
                    StoragePeers::next_message(&mut peers.archive).await,
                    Message::GetData(vec![first.hash().into()])
                );
                assert_eq!(peers.pruned.written_now().await, None);
                peers
                    .archive
                    .peer_inbound
                    .send(Ok(Message::Block(first.clone().into())))
                    .await
                    .unwrap();
                assert!(matches!(response.await, Ok(Response::Blocks(_))));
            }
        }
    }
}

/// Failed peers remain usable when every candidate has left a block request unanswered.
#[tokio::test(start_paused = true)]
async fn pruned_routing_retries_when_all_candidates_left_blocks_unanswered() {
    let _init_guard = zakura_test::init();
    let mut peers = StoragePeers::new().await;
    for addr in [peers.archive.addr, peers.pruned.addr] {
        let response = peers
            .set
            .ready()
            .await
            .unwrap()
            .call(Request::BlocksByHashFrom {
                hashes: iter::once(BLOCK_HASH).collect(),
                source: crate::PeerSource::LegacySocket(addr),
            });
        let peer = if addr == peers.archive.addr {
            &mut peers.archive
        } else {
            &mut peers.pruned
        };
        StoragePeers::next_message(peer).await;
        tokio::time::advance(crate::constants::REQUEST_TIMEOUT).await;
        assert!(response.await.is_err());
    }

    let _retry = peers
        .set
        .ready()
        .await
        .unwrap()
        .call(StoragePeers::block_request());
    assert_eq!(
        StoragePeers::next_message(&mut peers.archive).await,
        Message::GetData(vec![BLOCK_HASH.into()])
    );
}

impl StoragePeers {
    fn find_blocks_request() -> Request {
        Request::FindBlocks {
            known_blocks: vec![BLOCK_HASH],
            stop: None,
        }
    }

    /// An `inv` with several blocks, which answers `getblocks` without advertising any of them.
    fn find_blocks_reply() -> Message {
        Message::Inv(vec![BLOCK_HASH.into(), block::Hash([0x88; 32]).into()])
    }
}

/// A pruned peer leaves a `getblocks` from below its retained range unanswered, so a syncing
/// node sends `getblocks` to the archive peer.
#[tokio::test(start_paused = true)]
async fn pruned_routing_findblocks_prefers_archive_while_syncing() {
    let _init_guard = zakura_test::init();
    let mut peers = StoragePeers::new().await;
    // kogany: a new peer gets one find request first (S5-K11), pruned or not.
    #[cfg(feature = "ycash")]
    peers.set.fresh_find_peers.clear();

    for _ in 0..REPEATS {
        let response = peers
            .set
            .ready()
            .await
            .unwrap()
            .call(StoragePeers::find_blocks_request());
        assert!(matches!(
            StoragePeers::next_message(&mut peers.archive).await,
            Message::GetBlocks { .. }
        ));
        assert_eq!(peers.pruned.written_now().await, None);
        peers
            .archive
            .peer_inbound
            .send(Ok(StoragePeers::find_blocks_reply()))
            .await
            .unwrap();
        response.await.unwrap();
    }
}

/// kogany (S5-K11): each new peer gets one find request before the ordinary choice, which is the
/// archive peer.
#[cfg(feature = "ycash")]
#[tokio::test(start_paused = true)]
async fn every_new_peer_gets_one_find_request_first() {
    let _init_guard = zakura_test::init();
    let mut peers = StoragePeers::new().await;
    let mut asked = Vec::new();
    for _ in 0..6 {
        let response = peers
            .set
            .ready()
            .await
            .unwrap()
            .call(StoragePeers::find_blocks_request());
        let archive = peers.archive.written_now().await.is_some();
        let pruned = peers.pruned.written_now().await.is_some();
        assert_ne!(archive, pruned, "one peer is asked");
        asked.push(archive);
        let peer = if archive {
            &mut peers.archive
        } else {
            &mut peers.pruned
        };
        peer.peer_inbound
            .send(Ok(StoragePeers::find_blocks_reply()))
            .await
            .unwrap();
        response.await.unwrap();
    }
    assert_ne!(asked[0], asked[1], "both new peers are asked first");
    assert_eq!(asked[2..], [true; 4], "then the archive peer");
}

/// kogany (S5-K11): a block is requested from the peer that named it in a find response, here the
/// pruned one, which gets no block request otherwise.
#[cfg(feature = "ycash")]
#[tokio::test(start_paused = true)]
async fn a_block_is_requested_from_the_peer_that_found_it() {
    let _init_guard = zakura_test::init();
    let mut peers = StoragePeers::new().await;
    let pruned = peers.pruned.addr;
    peers.set.fresh_find_peers.retain(|addr| *addr == pruned);
    let response = peers
        .set
        .ready()
        .await
        .unwrap()
        .call(StoragePeers::find_blocks_request());
    StoragePeers::next_message(&mut peers.pruned).await;
    peers
        .pruned
        .peer_inbound
        .send(Ok(StoragePeers::find_blocks_reply()))
        .await
        .unwrap();
    response.await.unwrap();
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }

    let _response = peers
        .set
        .ready()
        .await
        .unwrap()
        .call(StoragePeers::block_request());
    assert_eq!(
        StoragePeers::next_message(&mut peers.pruned).await,
        Message::GetData(vec![BLOCK_HASH.into()])
    );
    assert_eq!(peers.archive.written_now().await, None);
}

/// With no archive peer connected, a syncing node still sends `getblocks` to a pruned peer.
#[tokio::test(start_paused = true)]
async fn pruned_routing_findblocks_falls_back_without_an_archive() {
    let _init_guard = zakura_test::init();
    let mut peers = StoragePeers::new().await;
    peers
        .set
        .call(Request::DisconnectPeer(peers.archive.addr))
        .await
        .unwrap();
    let _response = peers
        .set
        .ready()
        .await
        .unwrap()
        .call(StoragePeers::find_blocks_request());
    assert!(matches!(
        StoragePeers::next_message(&mut peers.pruned).await,
        Message::GetBlocks { .. }
    ));
}

/// Near the network tip a `getblocks` locator is inside every pruned peer's retained range, so
/// pruned peers share `getblocks` requests with the archive peer.
#[tokio::test(start_paused = true)]
async fn pruned_routing_findblocks_reaches_pruned_peers_near_the_tip() {
    let _init_guard = zakura_test::init();
    const REQUESTS: usize = 32;

    let mut peers = StoragePeers::new().await;
    reach_network_tip(&peers.tip);
    let request = StoragePeers::find_blocks_request();
    let found = StoragePeers::find_blocks_reply();

    // Both peers have the same load, so each request picks one of them at random.
    let mut pruned_requests = 0;
    for _ in 0..REQUESTS {
        let response = peers.set.ready().await.unwrap().call(request.clone());
        let selected = if peers.pruned.written_now().await.is_some() {
            pruned_requests += 1;
            &mut peers.pruned
        } else {
            assert!(matches!(
                StoragePeers::next_message(&mut peers.archive).await,
                Message::GetBlocks { .. }
            ));
            &mut peers.archive
        };
        selected.peer_inbound.send(Ok(found.clone())).await.unwrap();
        response.await.unwrap();
    }

    assert!(
        pruned_requests > 0,
        "the pruned peer received none of {REQUESTS} getblocks requests near the tip"
    );
}

#[tokio::test(start_paused = true)]
async fn pruned_routing_pruned_notfound_retries_archive_without_disconnect() {
    let _init_guard = zakura_test::init();
    let mut peers = StoragePeers::new().await;
    peers
        .inventory
        .send(InventoryStatus::new_available(
            BLOCK_HASH.into(),
            peers.pruned.addr,
        ))
        .unwrap();
    let response = peers
        .set
        .ready()
        .await
        .unwrap()
        .call(StoragePeers::block_request());
    StoragePeers::next_message(&mut peers.pruned).await;
    peers
        .pruned
        .peer_inbound
        .send(Ok(Message::NotFound(vec![BLOCK_HASH.into()])))
        .await
        .unwrap();
    assert!(response.await.is_err());
    let _retry = peers
        .set
        .ready()
        .await
        .unwrap()
        .call(StoragePeers::block_request());
    assert_eq!(
        StoragePeers::next_message(&mut peers.archive).await,
        Message::GetData(vec![BLOCK_HASH.into()])
    );
    assert!(peers.set.ready_services.contains_key(&peers.pruned.addr));
    assert_eq!(peers.pruned.written_now().await, None);
}

/// One archive peer among several pruned peers, all ready and equally loaded.
struct ArchiveAmongPruned {
    set: PeerSet<TestDiscover, MockChainTip>,
    _guard: PeerSetGuard,
    tip: MockChainTipSender,
    archive: PeerSocketAddr,
    candidates: HashSet<PeerSocketAddr>,
    /// The peers' ends of the connections, which keep them open.
    _peers: Vec<TestPeer>,
}

impl ArchiveAmongPruned {
    const PRUNED_PEERS: u16 = 9;

    async fn new() -> Self {
        let mut peers = vec![TestPeer::spawn_with_services(
            1,
            PeerServices::NODE_NETWORK,
            None,
        )];
        peers.extend((0..Self::PRUNED_PEERS).map(|i| {
            TestPeer::spawn_with_services(
                2 + i,
                PeerServices::NODE_NETWORK | PeerServices::NODE_PRUNED,
                None,
            )
        }));
        let archive = peers[0].addr;
        let (minimum, tip) = MinimumPeerVersion::with_mock_chain_tip(&Network::Mainnet);
        let (mut set, guard) = PeerSetBuilder::new()
            .with_discover(discover(
                peers.iter_mut().map(TestPeer::discovered).collect(),
            ))
            .with_minimum_peer_version(minimum)
            .max_conns_per_ip(peers.len())
            .build();
        set.ready().await.expect("all peers are ready");
        let candidates: HashSet<_> = set.ready_services.keys().copied().collect();
        assert_eq!(candidates.len(), peers.len());

        Self {
            set,
            _guard: guard,
            tip,
            archive,
            candidates,
            _peers: peers,
        }
    }

    /// Returns how many of `selections` block body selections pick the archive peer.
    fn archive_selections(&self, selections: usize) -> usize {
        (0..selections)
            .filter(|_| self.set.select_block_body_peer(&self.candidates) == Some(self.archive))
            .count()
    }
}

/// A syncing node can ask for blocks pruned peers have deleted, so an unflagged peer that has
/// not left a block request unanswered keeps priority.
#[tokio::test(start_paused = true)]
async fn pruned_routing_skips_pruned_peers_while_syncing() {
    let _init_guard = zakura_test::init();
    const SELECTIONS: usize = 200;

    let peers = ArchiveAmongPruned::new().await;
    assert_eq!(
        peers.archive_selections(SELECTIONS),
        SELECTIONS,
        "a pruned peer was selected before this node had a chain tip",
    );

    fall_behind_network_tip(&peers.tip);
    assert_eq!(
        peers.archive_selections(SELECTIONS),
        SELECTIONS,
        "a pruned peer was selected while this node was far behind the network tip",
    );
}

/// Near the network tip pruned peers hold every block this node asks for, so they share block
/// requests with the archive peer like any other peer.
#[tokio::test(start_paused = true)]
async fn pruned_routing_treats_pruned_peers_alike_near_the_tip() {
    let _init_guard = zakura_test::init();
    const SELECTIONS: usize = 4000;

    let peers = ArchiveAmongPruned::new().await;
    reach_network_tip(&peers.tip);

    // The archive is one of 10 equally loaded peers, so expect about 400 of 4000 selections.
    // If it also won whenever it was one of the two sampled peers, it would take about 800.
    // The bound is many standard deviations away from both.
    let archive_selections = peers.archive_selections(SELECTIONS);
    assert!(
        archive_selections < SELECTIONS * 3 / 20,
        "the archive took {archive_selections} of {SELECTIONS} selections near the tip"
    );
}

/// While syncing, `getblocks` goes to the one archive peer among many pruned peers.
#[tokio::test(start_paused = true)]
async fn pruned_routing_findblocks_skips_pruned_peers_while_syncing() {
    let _init_guard = zakura_test::init();
    const SELECTIONS: usize = 200;

    let peers = ArchiveAmongPruned::new().await;
    fall_behind_network_tip(&peers.tip);
    let request = StoragePeers::find_blocks_request();
    let archive_selections = (0..SELECTIONS)
        .filter(|_| peers.set.select_ready_p2c_peer(&request) == Some(peers.archive))
        .count();
    assert_eq!(
        archive_selections, SELECTIONS,
        "a pruned peer was selected for getblocks while this node was far behind the network tip",
    );
}

/// Pruned peers keep every header, so `getheaders` has no storage preference even while syncing.
#[tokio::test(start_paused = true)]
async fn pruned_routing_findheaders_reaches_pruned_peers_while_syncing() {
    let _init_guard = zakura_test::init();
    const SELECTIONS: usize = 4000;

    let peers = ArchiveAmongPruned::new().await;
    fall_behind_network_tip(&peers.tip);
    let request = Request::FindHeaders {
        known_blocks: vec![BLOCK_HASH],
        stop: None,
    };

    // The archive is one of 10 equally loaded peers, so expect about 400 of 4000 selections.
    let archive_selections = (0..SELECTIONS)
        .filter(|_| peers.set.select_ready_p2c_peer(&request) == Some(peers.archive))
        .count();
    assert!(
        archive_selections < SELECTIONS * 3 / 20,
        "the archive took {archive_selections} of {SELECTIONS} getheaders selections while syncing"
    );
}

/// While syncing, block requests wait for an archive peer that has no room for another request,
/// although an idle pruned peer is ready: the pruned peer would answer `notfound`.
#[tokio::test(start_paused = true)]
async fn pruned_routing_waits_for_busy_archive_while_syncing() {
    let _init_guard = zakura_test::init();
    let [first, second, third] = [0x01, 0x02, 0x03].map(|byte| block::Hash([byte; 32]));

    let mut peers = StoragePeers::new().await;

    // A connection holds one request it has written and one it has not taken yet.
    let first_response = peers.set.call(StoragePeers::block_request_for(first));
    assert_eq!(
        StoragePeers::next_message(&mut peers.archive).await,
        Message::GetData(vec![first.into()])
    );
    let _second_response = peers
        .set
        .ready()
        .await
        .expect("the archive peer has room for one more request")
        .call(StoragePeers::block_request_for(second));

    assert!(
        peers.waits_for_a_peer().await,
        "requests wait while the only archive peer is full",
    );
    assert_eq!(
        peers.pruned.written_now().await,
        None,
        "the idle pruned peer is not asked for a block",
    );

    // The archive answers its first request, which makes room for the third.
    peers
        .archive
        .peer_inbound
        .send(Ok(Message::NotFound(vec![first.into()])))
        .await
        .expect("connection is open");
    assert!(first_response.await.is_err());
    assert_eq!(
        StoragePeers::next_message(&mut peers.archive).await,
        Message::GetData(vec![second.into()])
    );
    let _third_response = peers
        .set
        .ready()
        .await
        .expect("the archive peer has room again")
        .call(StoragePeers::block_request_for(third));

    assert_eq!(peers.pruned.written_now().await, None);
}

/// A second announcement can finish the original download even before the registry sees it.
#[tokio::test(start_paused = true)]
async fn another_announcer_serves_transaction_after_miss_or_disconnect() {
    for (disconnect, second_has_body) in [(false, true), (true, true), (false, false)] {
        let mut first = TestPeer::spawn(8233);
        let mut second = TestPeer::spawn(8234);
        let (set, mut guard) =
            peer_set_with_peers(&mut [&mut first, &mut second], crate::Config::default());
        let observed = set.tx_announcers.clone();
        let (driver, _adverts) =
            crate::peer_set::driver::spawn(set, zakura_rt::sync::CancellationToken::new());
        let tx = test_transaction();
        let id = tx.id();
        let response = tokio::spawn(driver.clone().oneshot(Request::TransactionsByIdFrom {
            ids: [id].into(),
            source: crate::PeerSource::LegacySocket(first.addr),
        }));
        assert_eq!(
            StoragePeers::next_message(&mut first).await,
            Message::GetData(vec![id.into()])
        );
        second
            .peer_inbound
            .send(Ok(Message::Inv(vec![id.into()])))
            .await
            .unwrap();
        let advert = second
            .inbound_service
            .expect_request(Request::AdvertiseTransactionIds(
                [id].into(),
                Some(crate::PeerSource::LegacySocket(second.addr)),
            ))
            .await;
        // Exercise both delivery orders. On disconnect only the inventory update has arrived.
        if disconnect {
            guard
                .inventory_sender()
                .as_ref()
                .unwrap()
                .send(InventoryStatus::new_available(id.into(), second.addr))
                .unwrap();
        } else {
            observed.observe(advert.request());
        }
        advert.respond(Response::Nil);
        assert_eq!(second.written_now().await, None);
        if disconnect {
            drop(first.peer_inbound);
        } else {
            first
                .peer_inbound
                .send(Ok(Message::NotFound(vec![id.into()])))
                .await
                .unwrap();
        }
        assert_eq!(
            StoragePeers::next_message(&mut second).await,
            Message::GetData(vec![id.into()])
        );
        if !second_has_body {
            second
                .peer_inbound
                .send(Ok(Message::NotFound(vec![id.into()])))
                .await
                .unwrap();
            assert!(response.await.unwrap().is_err());
            assert_eq!(second.written_now().await, None);
            continue;
        }
        second
            .peer_inbound
            .send(Ok(Message::Tx(tx.clone())))
            .await
            .unwrap();
        assert!(
            matches!(response.await.unwrap().unwrap(), Response::Transactions(items)
            if matches!(&items[..], [crate::InventoryResponse::Available((body, _))] if body.id() == id))
        );
    }
}

/// Waiting for an archive peer to serve a block must not delay a transaction that a
/// ready pruned peer can serve after the advertiser wait expires.
#[tokio::test(start_paused = true)]
async fn held_transaction_falls_back_while_archive_readiness_is_pending() {
    let _init_guard = zakura_test::init();
    let mut peers = StoragePeers::new().await;
    reach_network_tip(&peers.tip);

    let [first, second, held] =
        [1, 2, 3].map(|byte| UnminedTxId::Legacy(transaction::Hash([byte; 32])));
    let archive = peers.archive.addr;
    let from_archive = |id| Request::TransactionsByIdFrom {
        ids: [id].into(),
        source: crate::PeerSource::LegacySocket(archive),
    };
    let _first = peers.set.call(from_archive(first));
    assert_eq!(
        StoragePeers::next_message(&mut peers.archive).await,
        Message::GetData(vec![first.into()])
    );
    let _second = peers.set.ready().await.unwrap().call(from_archive(second));
    let _held = peers.set.ready().await.unwrap().call(from_archive(held));
    assert_eq!(peers.set.held_tx_requests.len(), 1);

    fall_behind_network_tip(&peers.tip);
    assert!(peers.set.awaits_archive_block_source());
    let (mut driver, _adverts) =
        crate::peer_set::driver::spawn(peers.set, zakura_rt::sync::CancellationToken::new());
    // Let the idle driver arm the held transaction's deadline before queuing the block.
    assert_eq!(peers.pruned.written_now().await, None);
    let _block = driver
        .ready()
        .await
        .unwrap()
        .call(StoragePeers::block_request());
    assert_eq!(peers.pruned.written_now().await, None);

    tokio::time::advance(Duration::from_millis(1999)).await;
    assert_eq!(peers.pruned.written_now().await, None);
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(
        peers.pruned.written_now().await,
        Some(Message::GetData(vec![held.into()]))
    );
}

/// Near the network tip a full archive peer does not hold requests back: the idle pruned peer
/// keeps the recent blocks, so it takes the next block request.
#[tokio::test(start_paused = true)]
async fn pruned_routing_uses_idle_pruned_peer_near_the_tip() {
    let _init_guard = zakura_test::init();
    let [first, second, third] = [0x01, 0x02, 0x03].map(|byte| block::Hash([byte; 32]));

    let mut peers = StoragePeers::new().await;

    // While this node is syncing, both requests go to the archive peer and fill it.
    let _first_response = peers.set.call(StoragePeers::block_request_for(first));
    assert_eq!(
        StoragePeers::next_message(&mut peers.archive).await,
        Message::GetData(vec![first.into()])
    );
    let _second_response = peers
        .set
        .ready()
        .await
        .expect("the archive peer has room for one more request")
        .call(StoragePeers::block_request_for(second));

    reach_network_tip(&peers.tip);

    assert!(
        !peers.waits_for_a_peer().await,
        "near the tip, requests do not wait for the archive peer",
    );
    let _third_response = peers.set.call(StoragePeers::block_request_for(third));
    assert_eq!(
        StoragePeers::next_message(&mut peers.pruned).await,
        Message::GetData(vec![third.into()])
    );
}

/// A zcashd sidecar that has no block this node lacks is not an archive block source, although
/// it does not advertise the pruned hint: zcashd would leave the request unanswered.
#[tokio::test(start_paused = true)]
async fn pruned_routing_does_not_treat_the_sidecar_as_an_archive() {
    let _init_guard = zakura_test::init();
    const SELECTIONS: usize = 200;

    let sidecar_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let sidecar_addr: PeerSocketAddr = std::net::SocketAddr::new(sidecar_ip, 1).into();
    let archive_addr: PeerSocketAddr = "10.0.0.1:2".parse().expect("valid address");

    let (sidecar, _sidecar_harness) = ClientTestHarness::build()
        .with_version(crate::constants::CURRENT_NETWORK_PROTOCOL_VERSION)
        .with_connected_addr(ConnectedAddr::new_inbound_direct(sidecar_addr))
        .finish();
    let (archive, _archive_harness) = ClientTestHarness::build()
        .with_version(crate::constants::CURRENT_NETWORK_PROTOCOL_VERSION)
        .with_connected_addr(ConnectedAddr::new_outbound_direct(archive_addr))
        .finish();

    let (minimum, _tip) = MinimumPeerVersion::with_mock_chain_tip(&Network::Mainnet);
    let (mut set, _guard) = PeerSetBuilder::new()
        .with_block_gossip_peer_ips(vec![sidecar_ip])
        .with_discover(discover(vec![
            (sidecar_addr, sidecar.into()),
            (archive_addr, archive.into()),
        ]))
        .with_minimum_peer_version(minimum)
        .max_conns_per_ip(2)
        .build();
    set.ready().await.expect("both peers are ready");
    let candidates: HashSet<_> = set.ready_services.keys().copied().collect();
    assert_eq!(candidates.len(), 2);

    let archive_selections = (0..SELECTIONS)
        .filter(|_| set.select_block_body_peer(&candidates) == Some(archive_addr))
        .count();

    assert_eq!(
        archive_selections, SELECTIONS,
        "the sidecar was selected for a block while an archive peer was ready",
    );
}

/// A peer that advertises no services, such as an older Zakura pruned node, lacks the pruned hint,
/// so a syncing node treats it as an archive candidate and asks it instead of a peer with the hint.
#[tokio::test(start_paused = true)]
async fn pruned_routing_treats_peers_without_services_as_archive() {
    let _init_guard = zakura_test::init();
    const SELECTIONS: usize = 200;

    let mut no_services = TestPeer::spawn_with_services(1, PeerServices::empty(), None);
    let mut pruned = TestPeer::spawn_with_services(
        2,
        PeerServices::NODE_NETWORK | PeerServices::NODE_PRUNED,
        None,
    );
    let (minimum, _tip) = MinimumPeerVersion::with_mock_chain_tip(&Network::Mainnet);
    let (mut set, _guard) = PeerSetBuilder::new()
        .with_discover(discover(vec![
            no_services.discovered(),
            pruned.discovered(),
        ]))
        .with_minimum_peer_version(minimum)
        .max_conns_per_ip(2)
        .build();
    set.ready().await.expect("both peers are ready");
    let candidates: HashSet<_> = set.ready_services.keys().copied().collect();
    assert_eq!(candidates.len(), 2);

    let no_services_selections = (0..SELECTIONS)
        .filter(|_| set.select_block_body_peer(&candidates) == Some(no_services.addr))
        .count();

    // While syncing, the peer with the pruned hint is left out of the candidates.
    assert_eq!(
        no_services_selections, SELECTIONS,
        "the peer without services must win every selection against a pruned peer",
    );
}

#[tokio::test(start_paused = true)]
async fn pruned_routing_transactions_still_use_pruned_advertisers() {
    let _init_guard = zakura_test::init();
    let mut peers = StoragePeers::new().await;
    let txid = test_transaction().id();
    peers
        .inventory
        .send(InventoryStatus::new_available(
            txid.into(),
            peers.pruned.addr,
        ))
        .unwrap();
    let _response = peers
        .set
        .ready()
        .await
        .unwrap()
        .call(Request::TransactionsById(iter::once(txid).collect()));
    assert_eq!(
        StoragePeers::next_message(&mut peers.pruned).await,
        Message::GetData(vec![txid.into()])
    );
    assert_eq!(peers.archive.written_now().await, None);
}

/// One source: the only advertiser of a block is awaiting a transaction response.
///
/// The peer set treats that client as ready, because its request channel has capacity. The block
/// request is routed to it, but the connection cannot write the `getdata` until the transaction
/// response arrives. Routing cannot avoid this wait, because no other peer advertised the block,
/// so the peer set falls back to the busy advertiser.
#[tokio::test(start_paused = true)]
async fn block_getdata_waits_behind_tx_response_on_only_advertiser() {
    let _init_guard = zakura_test::init();

    let mut source = TestPeer::spawn(1);
    let tx = test_transaction();

    let (tx_response, tx_getdata) = source
        .send_direct(Request::TransactionsById(iter::once(tx.id()).collect()))
        .await;
    assert_eq!(tx_getdata, Message::GetData(vec![tx.id().into()]));

    // The source advertises a block while its transaction response is outstanding.
    // The connection still reads peer messages, so the advert reaches the inbound service.
    source
        .peer_inbound
        .send(Ok(Message::Inv(vec![BLOCK_HASH.into()])))
        .await
        .expect("connection is open");
    source
        .inbound_service
        .expect_request_that(
            |request| matches!(request, Request::AdvertiseBlock(advert, _) if advert.hash == BLOCK_HASH),
        )
        .await
        .respond(Response::Nil);

    let (minimum_peer_version, _tip) = MinimumPeerVersion::with_mock_chain_tip(&Network::Mainnet);
    let (mut peer_set, mut guard) = PeerSetBuilder::new()
        .with_discover(discover(vec![source.discovered()]))
        .with_minimum_peer_version(minimum_peer_version)
        .build();
    guard
        .inventory_sender()
        .as_mut()
        .expect("guard has an inventory sender")
        .send(InventoryStatus::new_available(
            InventoryHash::Block(BLOCK_HASH),
            source.addr,
        ))
        .expect("peer set receives inventory");

    let peer_set = peer_set.ready().await.expect("peer set is ready");
    assert!(
        peer_set.ready_services.contains_key(&source.addr),
        "a client awaiting a response still reports ready",
    );
    assert!(
        !peer_set.ready_services[&source.addr].can_send_request_now(),
        "but its connection cannot write a request now",
    );

    let _block_response = peer_set.call(Request::BlocksByHash(iter::once(BLOCK_HASH).collect()));

    tokio::time::advance(Duration::from_millis(300)).await;
    assert_eq!(
        source.written_now().await,
        None,
        "block getdata is not written while the transaction response is outstanding",
    );

    source
        .peer_inbound
        .send(Ok(Message::Tx(tx.clone())))
        .await
        .expect("connection is open");
    let tx_response = tx_response.await.expect("transaction response arrives");
    assert!(matches!(tx_response, Response::Transactions(_)));

    assert_eq!(
        source.written_now().await,
        Some(Message::GetData(vec![BLOCK_HASH.into()])),
        "block getdata is written as soon as the transaction response arrives",
    );
}

/// Two connected peers: one awaiting a transaction response, one idle.
struct BusyAndIdleAdvertisers {
    peer_set: PeerSet<TestDiscover, MockChainTip>,
    _guard: PeerSetGuard,
    busy: TestPeer,
    idle: TestPeer,
    /// The transaction the busy peer has not answered yet.
    tx: UnminedTx,
    tx_response: BoxFuture<'static, Result<Response, crate::SharedPeerError>>,
}

/// Connects a busy and an idle advertiser of `inventory`, and adds them to a peer set.
///
/// Both peers have been connected for a while. The idle peer's last response took one second, so
/// its peak-EWMA load is higher than the busy peer's load, even though the busy peer has one request
/// outstanding. Load alone therefore selects the busy peer.
async fn busy_and_idle_advertisers(inventory: InventoryHash) -> BusyAndIdleAdvertisers {
    let mut busy = TestPeer::spawn(1);
    let mut idle = TestPeer::spawn(2);
    let tx = test_transaction();

    // Let the default RTT estimates decay, then give the idle peer a slow round trip.
    tokio::time::advance(Duration::from_secs(1000)).await;
    let nonce = Default::default();
    let (pong, ping) = idle.send_direct(Request::Ping(nonce)).await;
    assert_eq!(ping, Message::Ping(nonce));
    tokio::time::advance(Duration::from_secs(1)).await;
    idle.peer_inbound
        .send(Ok(Message::Pong(nonce)))
        .await
        .expect("connection is open");
    assert!(matches!(pong.await, Ok(Response::Pong(_))));

    let (tx_response, tx_getdata) = busy
        .send_direct(Request::TransactionsById(iter::once(tx.id()).collect()))
        .await;
    assert_eq!(tx_getdata, Message::GetData(vec![tx.id().into()]));

    let (minimum_peer_version, _tip) = MinimumPeerVersion::with_mock_chain_tip(&Network::Mainnet);
    let (mut peer_set, mut guard) = PeerSetBuilder::new()
        .with_discover(discover(vec![busy.discovered(), idle.discovered()]))
        .with_minimum_peer_version(minimum_peer_version)
        .max_conns_per_ip(2)
        .build();

    // The test inventory channel holds one change, so register each advert before the next.
    for addr in [busy.addr, idle.addr] {
        guard
            .inventory_sender()
            .as_mut()
            .expect("guard has an inventory sender")
            .send(InventoryStatus::new_available(inventory, addr))
            .expect("peer set receives inventory");
        peer_set.ready().await.expect("peer set is ready");
    }

    assert_eq!(
        peer_set
            .inventory_registry
            .advertising_peers(inventory)
            .copied()
            .collect::<HashSet<_>>(),
        HashSet::from([busy.addr, idle.addr]),
    );
    assert_eq!(
        peer_set
            .ready_services
            .keys()
            .copied()
            .collect::<HashSet<_>>(),
        HashSet::from([busy.addr, idle.addr]),
        "a client awaiting a response still reports ready",
    );
    assert!(
        peer_set.query_load(&busy.addr) < peer_set.query_load(&idle.addr),
        "load alone prefers the busy peer",
    );
    assert!(!peer_set.ready_services[&busy.addr].can_send_request_now());
    assert!(peer_set.ready_services[&idle.addr].can_send_request_now());

    BusyAndIdleAdvertisers {
        peer_set,
        _guard: guard,
        busy,
        idle,
        tx,
        tx_response: tx_response.boxed(),
    }
}

/// Alternate source: one advertiser is awaiting a transaction response, and another is idle.
///
/// The block `getdata` leaves immediately through the idle advertiser, and the busy peer's
/// transaction response still completes.
#[tokio::test(start_paused = true)]
async fn block_getdata_routes_to_idle_alternate_advertiser() {
    let _init_guard = zakura_test::init();

    let BusyAndIdleAdvertisers {
        mut peer_set,
        _guard,
        mut busy,
        mut idle,
        tx,
        tx_response,
    } = busy_and_idle_advertisers(InventoryHash::Block(BLOCK_HASH)).await;

    let _block_response = peer_set
        .ready()
        .await
        .expect("peer set is ready")
        .call(Request::BlocksByHash(iter::once(BLOCK_HASH).collect()));

    assert_eq!(
        idle.written_now().await,
        Some(Message::GetData(vec![BLOCK_HASH.into()])),
        "block getdata leaves through the idle advertiser without waiting",
    );

    busy.peer_inbound
        .send(Ok(Message::Tx(tx.clone())))
        .await
        .expect("connection is open");
    assert!(matches!(tx_response.await, Ok(Response::Transactions(_))));
    assert_eq!(
        busy.written_now().await,
        None,
        "the busy advertiser never receives the block request",
    );
}

/// A client marks an idle connection's slot busy when it sends a request.
///
/// Once the connection takes the request, the client is ready again, and the peer set can read the
/// slot before the connection task runs its next instruction.
#[tokio::test(start_paused = true)]
async fn sending_a_request_marks_an_idle_connection_busy() {
    let _init_guard = zakura_test::init();

    let mut peer = TestPeer::spawn(1);
    assert_eq!(peer.written_now().await, None);

    let client = peer.client.as_mut().expect("peer is not in a peer set");
    assert!(client.can_send_request_now());

    let _response = client
        .ready()
        .await
        .expect("test connection is ready")
        .call(Request::BlocksByHash(iter::once(BLOCK_HASH).collect()));

    // This test task has not yielded, so the connection task has not run.
    assert!(!client.can_send_request_now());
}

/// A peer that left its last block request unanswered does not win over a busy advertiser.
///
/// The peer's connection is free again after the request times out. Load balancing still applies,
/// and the timeout gave the peer a high load, so the block request goes to the busy advertiser.
#[tokio::test(start_paused = true)]
async fn withholding_advertiser_is_not_preferred_over_busy_advertiser() {
    let _init_guard = zakura_test::init();

    let mut busy = TestPeer::spawn(1);
    let mut withholder = TestPeer::spawn(2);
    let tx = test_transaction();

    // Let the default RTT estimates decay, so the timeout decides the load difference.
    tokio::time::advance(Duration::from_secs(1000)).await;

    let (withheld_response, withheld_getdata) = withholder
        .send_direct(Request::BlocksByHash(iter::once(BLOCK_HASH).collect()))
        .await;
    assert_eq!(withheld_getdata, Message::GetData(vec![BLOCK_HASH.into()]));
    tokio::time::advance(crate::constants::REQUEST_TIMEOUT).await;
    assert!(withheld_response.await.is_err());

    let (tx_response, _tx_getdata) = busy
        .send_direct(Request::TransactionsById(iter::once(tx.id()).collect()))
        .await;

    let inventory = InventoryHash::Block(BLOCK_HASH);
    let (minimum_peer_version, _tip) = MinimumPeerVersion::with_mock_chain_tip(&Network::Mainnet);
    let (mut peer_set, mut guard) = PeerSetBuilder::new()
        .with_discover(discover(vec![busy.discovered(), withholder.discovered()]))
        .with_minimum_peer_version(minimum_peer_version)
        .max_conns_per_ip(2)
        .build();
    for addr in [busy.addr, withholder.addr] {
        guard
            .inventory_sender()
            .as_mut()
            .expect("guard has an inventory sender")
            .send(InventoryStatus::new_available(inventory, addr))
            .expect("peer set receives inventory");
        peer_set.ready().await.expect("peer set is ready");
    }
    assert!(peer_set.ready_services[&withholder.addr].can_send_request_now());
    assert!(!peer_set.ready_services[&busy.addr].can_send_request_now());

    let _block_response = peer_set
        .ready()
        .await
        .expect("peer set is ready")
        .call(Request::BlocksByHash(iter::once(BLOCK_HASH).collect()));

    assert_eq!(
        withholder.written_now().await,
        None,
        "the withholding advertiser does not receive the retry",
    );

    busy.peer_inbound
        .send(Ok(Message::Tx(tx.clone())))
        .await
        .expect("connection is open");
    assert!(matches!(tx_response.await, Ok(Response::Transactions(_))));
    assert_eq!(
        busy.written_now().await,
        Some(Message::GetData(vec![BLOCK_HASH.into()])),
    );
}

/// Transaction requests keep today's load-based routing, so they still use a busy advertiser.
///
/// Only block requests avoid connections that are awaiting a response, so transaction downloads
/// are not pushed onto a smaller set of peers.
#[tokio::test(start_paused = true)]
async fn tx_getdata_routing_ignores_request_slot() {
    let _init_guard = zakura_test::init();

    let other_txid = UnminedTxId::Legacy(transaction::Hash([0x55; 32]));
    let BusyAndIdleAdvertisers {
        mut peer_set,
        _guard,
        mut busy,
        mut idle,
        tx,
        tx_response,
    } = busy_and_idle_advertisers(other_txid.into()).await;

    let _other_tx_response = peer_set
        .ready()
        .await
        .expect("peer set is ready")
        .call(Request::TransactionsById(iter::once(other_txid).collect()));

    assert_eq!(idle.written_now().await, None);

    busy.peer_inbound
        .send(Ok(Message::Tx(tx.clone())))
        .await
        .expect("connection is open");
    assert!(matches!(tx_response.await, Ok(Response::Transactions(_))));
    assert_eq!(
        busy.written_now().await,
        Some(Message::GetData(vec![other_txid.into()])),
        "the transaction request is written after the earlier response",
    );
}

/// Builds a peer set from `peers` with `config`. No peer has announced anything yet.
fn peer_set_with_peers(
    peers: &mut [&mut TestPeer],
    config: crate::Config,
) -> (PeerSet<TestDiscover, MockChainTip>, PeerSetGuard) {
    let (minimum_peer_version, _tip) = MinimumPeerVersion::with_mock_chain_tip(&Network::Mainnet);
    PeerSetBuilder::new()
        .with_config(config)
        .with_discover(discover(
            peers.iter_mut().map(|peer| peer.discovered()).collect(),
        ))
        .with_minimum_peer_version(minimum_peer_version)
        .max_conns_per_ip(peers.len())
        .build()
}

/// Three single-transaction downloads from one advert, with the advertiser busy for the third.
struct BusyTxAdvertiser {
    /// The peer set, run by its owner task as in production, which routes held requests.
    peers: BoxCloneSyncService<Request, Response, BoxError>,
    _guard: PeerSetGuard,
    advertiser: TestPeer,
    other: TestPeer,
    /// The third transaction, which the advertiser can serve.
    tx: UnminedTx,
    txids: [UnminedTxId; 3],
    /// Kept so the advertiser's connection does not see the first two requests cancelled.
    _earlier: [BoxFuture<'static, Result<Response, BoxError>>; 2],
    third: BoxFuture<'static, Result<Response, BoxError>>,
}

/// How the third request in [`busy_tx_advertiser`] knows its advertiser.
#[derive(Clone, Copy)]
enum ThirdTxRequest {
    /// The peer set has seen the advertiser's advert for the third transaction.
    Advertised,
    /// Only the request names the advertiser, as the peer that sent the advert.
    NamesItsSource,
}

/// Connects an advertiser of three transactions and a peer that did not advertise them, then
/// asks for each transaction on its own, as the mempool does.
///
/// The advertiser's connection writes the first `getdata`, and its client holds the second until
/// the first response arrives. So the advertiser is busy when the third request is routed, while
/// the other peer is ready. Checks that the third request has not gone to the other peer.
///
/// With [`ThirdTxRequest::NamesItsSource`], the advert the peer set has seen lists only the first
/// two transactions, and the third request names the advertiser as the peer that sent its advert.
/// This is the mempool's request for a transaction whose advert reached it before the peer set's
/// inventory list.
async fn busy_tx_advertiser(third_request: ThirdTxRequest) -> BusyTxAdvertiser {
    let mut advertiser = TestPeer::spawn(1);
    let mut other = TestPeer::spawn(2);
    let tx = test_transaction();
    let txids = [
        UnminedTxId::Legacy(transaction::Hash([0x51; 32])),
        UnminedTxId::Legacy(transaction::Hash([0x52; 32])),
        tx.id(),
    ];
    let request = |txid: UnminedTxId| Request::TransactionsById(iter::once(txid).collect());

    let (peer_set, mut guard) =
        peer_set_with_peers(&mut [&mut advertiser, &mut other], crate::Config::default());
    let advertised = match third_request {
        ThirdTxRequest::Advertised => &txids[..],
        ThirdTxRequest::NamesItsSource => &txids[..2],
    };
    let advert: Vec<InventoryHash> = advertised.iter().copied().map(Into::into).collect();
    guard
        .inventory_sender()
        .as_mut()
        .expect("guard has an inventory sender")
        .send(
            InventoryChange::new_available_multi(&advert, advertiser.addr)
                .expect("the advert names transactions"),
        )
        .expect("peer set receives inventory");
    let (mut peers, _adverts) =
        crate::peer_set::driver::spawn(peer_set, tokio_util::sync::CancellationToken::new());

    let first = peers
        .ready()
        .await
        .expect("peer set is ready")
        .call(request(txids[0]));
    assert_eq!(
        advertiser.written_now().await,
        Some(Message::GetData(vec![txids[0].into()])),
    );
    let second = peers
        .ready()
        .await
        .expect("peer set is ready")
        .call(request(txids[1]));
    assert_eq!(
        advertiser.written_now().await,
        None,
        "the second request waits behind the first response",
    );
    let third_request = match third_request {
        ThirdTxRequest::Advertised => request(txids[2]),
        ThirdTxRequest::NamesItsSource => Request::TransactionsByIdFrom {
            ids: iter::once(txids[2]).collect(),
            source: crate::PeerSource::LegacySocket(advertiser.addr),
        },
    };
    let third = peers
        .ready()
        .await
        .expect("peer set is ready")
        .call(third_request);
    assert_eq!(
        other.written_now().await,
        None,
        "the third request is not sent to a peer that never advertised it",
    );

    BusyTxAdvertiser {
        peers,
        _guard: guard,
        advertiser,
        other,
        tx,
        txids,
        _earlier: [first, second],
        third,
    }
}

/// A transaction request waits for its busy advertiser instead of going to a peer that never
/// advertised the transaction.
#[tokio::test(start_paused = true)]
async fn tx_getdata_waits_for_busy_advertiser() {
    let _init_guard = zakura_test::init();
    let mut batch = busy_tx_advertiser(ThirdTxRequest::Advertised).await;

    for answered in 0..2 {
        batch
            .advertiser
            .peer_inbound
            .send(Ok(Message::NotFound(vec![batch.txids[answered].into()])))
            .await
            .expect("connection is open");
        assert_eq!(
            batch.advertiser.written_now().await,
            Some(Message::GetData(vec![batch.txids[answered + 1].into()])),
            "the advertiser's connection takes its next request after each response",
        );
    }

    batch
        .advertiser
        .peer_inbound
        .send(Ok(Message::Tx(batch.tx)))
        .await
        .expect("connection is open");
    assert!(
        matches!(batch.third.await, Ok(Response::Transactions(_))),
        "the advertiser serves the held request",
    );
    assert_eq!(batch.other.written_now().await, None);
}

/// A held transaction request is routed as before once it has waited for its advertiser too long.
#[tokio::test(start_paused = true)]
async fn held_tx_getdata_asks_another_peer_after_the_wait() {
    let _init_guard = zakura_test::init();
    let mut batch = busy_tx_advertiser(ThirdTxRequest::Advertised).await;

    // The owner wakes itself at the deadline, without another request.
    tokio::time::advance(super::super::TX_ADVERTISER_WAIT).await;
    assert_eq!(
        batch.other.written_now().await,
        Some(Message::GetData(vec![batch.txids[2].into()])),
    );
    assert_eq!(batch.advertiser.written_now().await, None);
}

/// A held transaction request is routed as before when its only advertiser leaves the peer set.
#[tokio::test(start_paused = true)]
async fn held_tx_getdata_asks_another_peer_when_advertiser_disconnects() {
    let _init_guard = zakura_test::init();
    let mut batch = busy_tx_advertiser(ThirdTxRequest::Advertised).await;

    batch
        .peers
        .ready()
        .await
        .expect("peer set is ready")
        .call(Request::DisconnectPeer(batch.advertiser.addr))
        .await
        .expect("disconnect succeeds");
    assert_eq!(
        batch.other.written_now().await,
        Some(Message::GetData(vec![batch.txids[2].into()])),
    );
}

/// A transaction request waits for the busy peer it names as the advert's sender, even before
/// the peer set has seen that advert, instead of going to a peer that never advertised it.
///
/// Observed on mainnet: a wallet's transaction announced by one peer was asked of another, which
/// answered `notfound`, and the announcing peer never announced it again.
#[tokio::test(start_paused = true)]
async fn tx_getdata_waits_for_busy_request_source() {
    let _init_guard = zakura_test::init();
    let mut batch = busy_tx_advertiser(ThirdTxRequest::NamesItsSource).await;

    for answered in 0..2 {
        batch
            .advertiser
            .peer_inbound
            .send(Ok(Message::NotFound(vec![batch.txids[answered].into()])))
            .await
            .expect("connection is open");
        assert_eq!(
            batch.advertiser.written_now().await,
            Some(Message::GetData(vec![batch.txids[answered + 1].into()])),
            "the advertiser's connection takes its next request after each response",
        );
    }

    batch
        .advertiser
        .peer_inbound
        .send(Ok(Message::Tx(batch.tx)))
        .await
        .expect("connection is open");
    assert!(
        matches!(batch.third.await, Ok(Response::Transactions(_))),
        "the advertiser serves the held request",
    );
    assert_eq!(batch.other.written_now().await, None);
}

/// A request that waits for the peer it names still goes to another peer once it has waited too
/// long, as one that waits for a registered advertiser does.
#[tokio::test(start_paused = true)]
async fn tx_getdata_for_busy_request_source_asks_another_peer_after_the_wait() {
    let _init_guard = zakura_test::init();
    let mut batch = busy_tx_advertiser(ThirdTxRequest::NamesItsSource).await;

    tokio::time::advance(super::super::TX_ADVERTISER_WAIT).await;
    assert_eq!(
        batch.other.written_now().await,
        Some(Message::GetData(vec![batch.txids[2].into()])),
    );
    assert_eq!(batch.advertiser.written_now().await, None);
}

/// A transaction request goes to the ready peer it names as the advert's sender, even before the
/// peer set has seen that advert, rather than to a random ready peer.
#[tokio::test(start_paused = true)]
async fn tx_getdata_goes_to_ready_request_source() {
    let _init_guard = zakura_test::init();
    let mut source = TestPeer::spawn(1);
    let mut others = [TestPeer::spawn(2), TestPeer::spawn(3)];
    let [first, second] = &mut others;
    let (peer_set, guard) =
        peer_set_with_peers(&mut [&mut source, first, second], crate::Config::default());
    let (mut peers, _adverts) =
        crate::peer_set::driver::spawn(peer_set, zakura_rt::sync::CancellationToken::new());

    // With three idle peers, a random choice would miss the source at least once in eight.
    for byte in 0x61..0x69 {
        let txid = UnminedTxId::Legacy(transaction::Hash([byte; 32]));
        let response =
            peers
                .ready()
                .await
                .expect("peer set is ready")
                .call(Request::TransactionsByIdFrom {
                    ids: iter::once(txid).collect(),
                    source: crate::PeerSource::LegacySocket(source.addr),
                });
        assert_eq!(
            source.written_now().await,
            Some(Message::GetData(vec![txid.into()])),
            "the request goes to the peer that sent the advert",
        );
        source
            .peer_inbound
            .send(Ok(Message::NotFound(vec![txid.into()])))
            .await
            .expect("connection is open");
        assert!(response.await.is_err(), "the source did not have it");
    }
    for other in &mut others {
        assert_eq!(other.written_now().await, None);
    }
    drop(guard);
}

/// A request is not sent to the peer it names once that peer has said it does not have the
/// transaction, so a source cannot hold a request it will not answer.
#[tokio::test(start_paused = true)]
async fn tx_getdata_skips_request_source_that_is_missing_it() {
    let _init_guard = zakura_test::init();
    let mut source = TestPeer::spawn(1);
    let mut other = TestPeer::spawn(2);
    let txid = UnminedTxId::Legacy(transaction::Hash([0x71; 32]));
    let (peer_set, mut guard) =
        peer_set_with_peers(&mut [&mut source, &mut other], crate::Config::default());
    guard
        .inventory_sender()
        .as_mut()
        .expect("guard has an inventory sender")
        .send(InventoryStatus::new_missing(txid.into(), source.addr))
        .expect("peer set receives inventory");
    let (mut peers, _adverts) =
        crate::peer_set::driver::spawn(peer_set, zakura_rt::sync::CancellationToken::new());

    let _response =
        peers
            .ready()
            .await
            .expect("peer set is ready")
            .call(Request::TransactionsByIdFrom {
                ids: iter::once(txid).collect(),
                source: crate::PeerSource::LegacySocket(source.addr),
            });
    assert_eq!(
        other.written_now().await,
        Some(Message::GetData(vec![txid.into()])),
    );
    assert_eq!(source.written_now().await, None);
}

/// kogany: a peer set holds at most [`MAX_HELD_TX_REQUESTS`] transaction requests for busy
/// advertisers. The next one goes to a ready peer at once.
///
/// [`MAX_HELD_TX_REQUESTS`]: super::super::MAX_HELD_TX_REQUESTS
#[tokio::test(start_paused = true)]
async fn kogany_tx_getdata_past_the_held_limit_does_not_wait() {
    const LIMIT: u8 = 64;
    assert_eq!(super::super::MAX_HELD_TX_REQUESTS, usize::from(LIMIT));

    let _init_guard = zakura_test::init();
    let mut busy = TestPeer::spawn(1);
    let mut idle = TestPeer::spawn(2);
    let (mut set, _guard) =
        peer_set_with_peers(&mut [&mut busy, &mut idle], crate::Config::default());
    let id = |byte| UnminedTxId::Legacy(transaction::Hash([byte; 32]));
    let busy_addr = busy.addr;
    let request = |byte| Request::TransactionsByIdFrom {
        ids: iter::once(id(byte)).collect(),
        source: crate::PeerSource::LegacySocket(busy_addr),
    };

    // The connection writes one request and its client holds the next, so the peer is busy.
    let mut responses = Vec::new();
    responses.push(set.ready().await.unwrap().call(request(0xf1)));
    assert_eq!(
        StoragePeers::next_message(&mut busy).await,
        Message::GetData(vec![id(0xf1).into()])
    );
    responses.push(set.ready().await.unwrap().call(request(0xf2)));

    for byte in 1..=LIMIT {
        responses.push(set.ready().await.unwrap().call(request(byte)));
    }
    assert_eq!(set.held_tx_requests.len(), usize::from(LIMIT));
    assert_eq!(idle.written_now().await, None);

    responses.push(set.ready().await.unwrap().call(request(LIMIT + 1)));
    assert_eq!(
        set.held_tx_requests.len(),
        usize::from(LIMIT),
        "a request past the limit is not held"
    );
    assert_eq!(
        idle.written_now().await,
        Some(Message::GetData(vec![id(LIMIT + 1).into()])),
    );
}

/// kogany: a transaction download is tracked for its retry until it completes, or until its
/// caller drops it.
#[tokio::test(start_paused = true)]
async fn kogany_a_finished_or_dropped_tx_download_is_forgotten() {
    let _init_guard = zakura_test::init();
    let tx = test_transaction();
    let id = tx.id();

    for completes in [true, false] {
        let mut peer = TestPeer::spawn(1);
        let (set, _guard) = peer_set_with_peers(&mut [&mut peer], crate::Config::default());
        let announcers = set.tx_announcers.clone();
        // Only an untracked transaction can begin a download.
        let is_tracked = || announcers.begin(id, peer.addr, None).is_none();
        let (driver, _adverts) =
            crate::peer_set::driver::spawn(set, zakura_rt::sync::CancellationToken::new());

        // The peer set runs while a caller holds it.
        let mut response = driver
            .clone()
            .oneshot(Request::TransactionsById(iter::once(id).collect()))
            .boxed();
        assert!(futures::poll!(&mut response).is_pending());
        let getdata = tokio::time::timeout(Duration::from_secs(1), peer.peer_outbound.next())
            .await
            .expect("the peer is asked promptly");
        assert_eq!(getdata, Some(Message::GetData(vec![id.into()])));
        // Hand the routed response over to the caller.
        assert!(futures::poll!(&mut response).is_pending());
        assert!(is_tracked(), "an active download is tracked");

        if completes {
            peer.peer_inbound
                .send(Ok(Message::Tx(tx.clone())))
                .await
                .expect("connection is open");
            assert!(matches!(response.await, Ok(Response::Transactions(_))));
        } else {
            drop(response);
        }
        assert!(
            !is_tracked(),
            "a download is forgotten (completes: {completes})"
        );
    }
}

/// kogany (ZS-9): a transaction that a busy peer announces on the wire arrives from that peer,
/// although another peer is idle and the peer set has not seen the announcement.
#[tokio::test(start_paused = true)]
async fn kogany_a_transaction_announced_by_a_busy_peer_arrives_from_it() {
    let _init_guard = zakura_test::init();
    let mut busy = TestPeer::spawn(1);
    let mut idle = TestPeer::spawn(2);
    let tx = test_transaction();
    let earlier = [0x51, 0x52].map(|byte| UnminedTxId::Legacy(transaction::Hash([byte; 32])));

    let (peer_set, _guard) =
        peer_set_with_peers(&mut [&mut busy, &mut idle], crate::Config::default());
    let (peers, _adverts) =
        crate::peer_set::driver::spawn(peer_set, zakura_rt::sync::CancellationToken::new());
    let request = |id, source| Request::TransactionsByIdFrom {
        ids: iter::once(id).collect(),
        source,
    };
    let source = crate::PeerSource::LegacySocket(busy.addr);
    let _first = tokio::spawn(peers.clone().oneshot(request(earlier[0], source.clone())));
    assert_eq!(
        StoragePeers::next_message(&mut busy).await,
        Message::GetData(vec![earlier[0].into()])
    );
    let _second = tokio::spawn(peers.clone().oneshot(request(earlier[1], source)));

    busy.peer_inbound
        .send(Ok(Message::Inv(vec![tx.id().into()])))
        .await
        .expect("connection is open");
    let advert = busy
        .inbound_service
        .expect_request_that(|request| matches!(request, Request::AdvertiseTransactionIds(..)))
        .await;
    let Request::AdvertiseTransactionIds(_, Some(source)) = advert.request().clone() else {
        panic!("the announcement names its sender");
    };
    advert.respond(Response::Nil);
    let response = tokio::spawn(peers.clone().oneshot(request(tx.id(), source)));
    assert_eq!(
        idle.written_now().await,
        None,
        "the idle peer is not asked for a transaction it never announced"
    );

    for (answered, next) in [(earlier[0], earlier[1]), (earlier[1], tx.id())] {
        busy.peer_inbound
            .send(Ok(Message::NotFound(vec![answered.into()])))
            .await
            .expect("connection is open");
        assert_eq!(
            StoragePeers::next_message(&mut busy).await,
            Message::GetData(vec![next.into()])
        );
    }
    busy.peer_inbound
        .send(Ok(Message::Tx(tx.clone())))
        .await
        .expect("connection is open");
    let response = response.await.expect("the request task finishes");
    assert!(
        matches!(
            &response,
            Ok(Response::Transactions(txs)) if matches!(
                &txs[..],
                [crate::InventoryResponse::Available((body, Some(addr)))]
                    if body.id() == tx.id() && *addr == busy.addr
            )
        ),
        "{response:?}"
    );
}

/// Records whether it was woken.
#[derive(Default)]
struct WakeFlag(AtomicBool);

impl Wake for WakeFlag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Two idle peers, and a transaction download that the first one failed.
struct FailedTxDownload {
    set: PeerSet<TestDiscover, MockChainTip>,
    _guard: PeerSetGuard,
    first: TestPeer,
    second: TestPeer,
    id: UnminedTxId,
}

impl FailedTxDownload {
    /// The peer set sees `inventory`, if any, before the retry.
    async fn new(
        inventory: impl FnOnce(InventoryHash, &TestPeer, &TestPeer) -> Option<InventoryChange>,
    ) -> Self {
        let mut first = TestPeer::spawn(1);
        let mut second = TestPeer::spawn(2);
        let id = UnminedTxId::Legacy(transaction::Hash([0x71; 32]));
        let (mut set, mut guard) =
            peer_set_with_peers(&mut [&mut first, &mut second], crate::Config::default());
        if let Some(change) = inventory(id.into(), &first, &second) {
            guard
                .inventory_sender()
                .as_mut()
                .expect("guard has an inventory sender")
                .send(change)
                .expect("peer set receives inventory");
        }
        set.ready().await.expect("both peers are ready");
        assert_eq!(set.ready_services.len(), 2);
        Self {
            set,
            _guard: guard,
            first,
            second,
            id,
        }
    }

    /// Passes the retry to the peer set as its owner does, with `alternate` as the second
    /// announcer. Returns the routed response, if any, and whether the owner was woken.
    fn retry(
        &mut self,
        alternate: Option<PeerSocketAddr>,
        caller_waits: bool,
    ) -> (Option<PeerResponse>, bool) {
        let (retries, mut incoming) = tokio::sync::mpsc::channel(1);
        let (reply, mut routed) = tokio::sync::oneshot::channel();
        let download = self
            .set
            .tx_announcers
            .begin(self.id, self.first.addr, alternate)
            .expect("the transaction has no other download");
        let retry = Retry {
            download,
            first: self.first.addr,
            reply,
        };
        assert!(retries.try_send(retry).is_ok());
        if !caller_waits {
            routed.close();
        }
        let woken = Arc::new(WakeFlag::default());
        let waker = Waker::from(woken.clone());
        self.set
            .poll_transaction_retries(&mut Context::from_waker(&waker), &mut incoming)
            .expect("the peer set runs");
        (routed.try_recv().ok(), woken.0.load(Ordering::SeqCst))
    }
}

/// kogany: a retry goes to the other announcer, and the peer set's owner is woken to poll it.
#[tokio::test(start_paused = true)]
async fn kogany_a_routed_tx_retry_wakes_the_owner() {
    let _init_guard = zakura_test::init();
    let mut download = FailedTxDownload::new(|_, _, _| None).await;
    let (response, woken) = download.retry(Some(download.second.addr), true);
    assert!(response.is_some());
    assert!(woken, "the owner polls the newly busy peer");
    assert_eq!(
        download.second.written_now().await,
        Some(Message::GetData(vec![download.id.into()]))
    );
}

/// kogany: a retry does not ask an announcer that has said it is missing the transaction.
#[tokio::test(start_paused = true)]
async fn kogany_a_tx_retry_skips_an_announcer_that_is_missing_it() {
    let _init_guard = zakura_test::init();
    let mut download = FailedTxDownload::new(|hash, _, second| {
        Some(InventoryStatus::new_missing(hash, second.addr))
    })
    .await;
    let (response, _) = download.retry(Some(download.second.addr), true);
    assert!(response.is_none());
    assert_eq!(download.second.written_now().await, None);
}

/// kogany: a retry does not ask the first peer again, although the inventory registry still lists
/// it as an advertiser.
#[tokio::test(start_paused = true)]
async fn kogany_a_tx_retry_never_asks_the_first_peer_again() {
    let _init_guard = zakura_test::init();
    let mut download = FailedTxDownload::new(|hash, first, _| {
        Some(InventoryStatus::new_available(hash, first.addr))
    })
    .await;
    let (response, _) = download.retry(None, true);
    assert!(response.is_none());
    assert_eq!(download.first.written_now().await, None);
}

/// kogany: a retry whose caller gave up takes no peer.
#[tokio::test(start_paused = true)]
async fn kogany_a_tx_retry_without_a_caller_is_dropped() {
    let _init_guard = zakura_test::init();
    let mut download = FailedTxDownload::new(|_, _, _| None).await;
    let _ = download.retry(Some(download.second.addr), false);
    assert_eq!(download.set.ready_services.len(), 2);
}

/// kogany: a peer that does not answer starts no second request, although another peer announced
/// the transaction.
#[tokio::test(start_paused = true)]
async fn kogany_a_silent_peer_starts_no_tx_retry() {
    let _init_guard = zakura_test::init();
    let mut first = TestPeer::spawn(1);
    let mut second = TestPeer::spawn(2);
    let id = UnminedTxId::Legacy(transaction::Hash([0x71; 32]));
    let (set, _guard) =
        peer_set_with_peers(&mut [&mut first, &mut second], crate::Config::default());
    let announcers = set.tx_announcers.clone();
    let (driver, _adverts) =
        crate::peer_set::driver::spawn(set, zakura_rt::sync::CancellationToken::new());
    let response = tokio::spawn(driver.clone().oneshot(Request::TransactionsByIdFrom {
        ids: [id].into(),
        source: crate::PeerSource::LegacySocket(first.addr),
    }));
    assert_eq!(
        StoragePeers::next_message(&mut first).await,
        Message::GetData(vec![id.into()])
    );
    announcers.observe(&Request::AdvertiseTransactionIds(
        [id].into(),
        Some(crate::PeerSource::LegacySocket(second.addr)),
    ));

    tokio::time::advance(crate::constants::REQUEST_TIMEOUT).await;
    assert_eq!(second.written_now().await, None);
    assert!(response.await.expect("the request task finishes").is_err());
}

/// A peer set that holds one transaction request for a busy advertiser.
struct HeldTx {
    set: PeerSet<TestDiscover, MockChainTip>,
    _guard: PeerSetGuard,
    advertiser: TestPeer,
    other: TestPeer,
    id: UnminedTxId,
    response: BoxFuture<'static, Result<Response, BoxError>>,
    /// Kept so the advertiser's connection does not see its requests cancelled.
    _earlier: Vec<BoxFuture<'static, Result<Response, BoxError>>>,
}

impl HeldTx {
    async fn new() -> Self {
        let mut advertiser = TestPeer::spawn(1);
        let mut other = TestPeer::spawn(2);
        let (mut set, guard) =
            peer_set_with_peers(&mut [&mut advertiser, &mut other], crate::Config::default());
        let earlier = Self::fill(&mut set, &mut advertiser, [0x51, 0x52]).await;
        let id = Self::id(0x71);
        let response = set
            .ready()
            .await
            .expect("the other peer is ready")
            .call(Self::request(id, &advertiser));
        assert_eq!(set.held_tx_requests.len(), 1);
        Self {
            set,
            _guard: guard,
            advertiser,
            other,
            id,
            response,
            _earlier: earlier,
        }
    }

    fn id(byte: u8) -> UnminedTxId {
        UnminedTxId::Legacy(transaction::Hash([byte; 32]))
    }

    fn request(id: UnminedTxId, source: &TestPeer) -> Request {
        Request::TransactionsByIdFrom {
            ids: iter::once(id).collect(),
            source: crate::PeerSource::LegacySocket(source.addr),
        }
    }

    /// Makes `peer` busy: its connection writes one request, and its client holds the next.
    async fn fill(
        set: &mut PeerSet<TestDiscover, MockChainTip>,
        peer: &mut TestPeer,
        bytes: [u8; 2],
    ) -> Vec<BoxFuture<'static, Result<Response, BoxError>>> {
        let ids = bytes.map(Self::id);
        let mut responses = Vec::new();
        for (id, written) in ids.into_iter().zip([Some(ids[0]), None]) {
            let request = Self::request(id, peer);
            responses.push(set.ready().await.expect("a peer is ready").call(request));
            assert_eq!(
                peer.written_now().await,
                written.map(|id| Message::GetData(vec![id.into()]))
            );
        }
        responses
    }

    /// Routes the held requests as the peer set's owner does. Returns whether it was woken.
    fn route(&mut self) -> bool {
        let woken = Arc::new(WakeFlag::default());
        let waker = Waker::from(woken.clone());
        self.set
            .route_held_tx_requests(&mut Context::from_waker(&waker))
            .expect("the peer set runs");
        woken.0.load(Ordering::SeqCst)
    }
}

/// kogany: the peer set's owner is woken after a held request is routed, to poll the newly busy
/// peer.
#[tokio::test(start_paused = true)]
async fn kogany_a_routed_held_tx_request_wakes_the_owner() {
    let _init_guard = zakura_test::init();
    let mut held = HeldTx::new().await;
    tokio::time::advance(super::super::TX_ADVERTISER_WAIT).await;
    assert!(held.route(), "the owner polls the newly busy peer");
    assert!(held.set.held_tx_timer.is_none(), "no timer woke the owner");
    assert_eq!(
        held.other.written_now().await,
        Some(Message::GetData(vec![held.id.into()]))
    );
}

/// kogany: a held request whose caller gave up is dropped, and takes no peer.
#[tokio::test(start_paused = true)]
async fn kogany_a_held_tx_request_without_a_caller_is_dropped() {
    let _init_guard = zakura_test::init();
    let mut held = HeldTx::new().await;
    held.response = futures::future::pending().boxed();
    tokio::time::advance(super::super::TX_ADVERTISER_WAIT).await;
    held.route();
    assert!(held.set.held_tx_requests.is_empty());
    assert!(held.set.ready_services.contains_key(&held.other.addr));
}

/// kogany: a held request that has waited long enough keeps waiting while no peer is ready, and
/// goes to the first peer that is.
#[tokio::test(start_paused = true)]
async fn kogany_an_expired_held_tx_request_waits_for_a_ready_peer() {
    let _init_guard = zakura_test::init();
    let mut held = HeldTx::new().await;
    let _others = HeldTx::fill(&mut held.set, &mut held.other, [0x61, 0x62]).await;
    assert!(held.set.ready_services.is_empty());

    tokio::time::advance(super::super::TX_ADVERTISER_WAIT).await;
    held.route();
    assert_eq!(held.set.held_tx_requests.len(), 1);
    assert!(
        futures::poll!(&mut held.response).is_pending(),
        "the caller gets no error"
    );

    for (answered, next) in [(0x61, HeldTx::id(0x62)), (0x62, held.id)] {
        held.other
            .peer_inbound
            .send(Ok(Message::NotFound(vec![HeldTx::id(answered).into()])))
            .await
            .expect("connection is open");
        assert_eq!(
            StoragePeers::next_message(&mut held.other).await,
            Message::GetData(vec![next.into()])
        );
        if next != held.id {
            held.set.ready().await.expect("the other peer is ready");
            held.route();
        }
    }
    assert_eq!(held.advertiser.written_now().await, None);
}

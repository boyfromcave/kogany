//! Guards for decisions an upstream sync must not change (`qa/UPSTREAM_DECISIONS.md`), at the RPC
//! layer.
//!
//! Copyright (c) 2026 The Ycash developers. Distributed under the MIT software license.

use std::{sync::Arc, time::Duration};

use tower::buffer::Buffer;

use zakura_chain::{
    amount::Amount,
    block::{Block, YugenProofEntry, YugenSidecar, MAX_BLOCK_BYTES},
    chain_tip::NoChainTip,
    parameters::Network,
    serialization::{ZcashDeserializeInto, ZcashSerialize},
    transaction::{self, LockTime, Transaction},
    transparent,
};
use zakura_node_services::{mempool, BoxError};
use zakura_test::mock_service::MockService;

use crate::{
    methods::{
        GetStandardFeeResponse, HexData, RpcServer, SendRawTransactionResponse, SubmitBlockResponse,
    },
    tests::test_rpc::{TestChainTip, TestRpcImpl},
};

/// Block templates.
mod template;
#[cfg(feature = "yugen")]
mod yugen_chain;

type Verifier = MockService<
    zakura_consensus::Request,
    zakura_chain::block::Hash,
    zakura_test::mock_service::PanicAssertion,
    BoxError,
>;
type Mempool = MockService<
    mempool::Request,
    mempool::Response,
    zakura_test::mock_service::PanicAssertion,
    BoxError,
>;

/// How long a mock service waits for a request that must come. Its default, 300 ms, is too short on
/// a loaded machine.
const REQUEST_DELAY: Duration = Duration::from_secs(20);

/// The RPC methods over a real or mock `state`; no peers.
fn rpc_with<State, ReadState>(
    network: Network,
    mempool: Mempool,
    state: State,
    read_state: ReadState,
    verifier: Verifier,
    tip: impl Into<TestChainTip>,
) -> TestRpcImpl
where
    State: zakura_state::State,
    ReadState: zakura_state::ReadState,
{
    let (_, last_event) = tokio::sync::watch::channel(None);
    TestRpcImpl::new_for_tests(
        network,
        Default::default(),
        Default::default(),
        "0.0.1",
        "RPC test",
        Buffer::new(mempool, 1),
        state,
        read_state,
        verifier,
        Default::default(),
        tip,
        Default::default(),
        last_event,
        None,
    )
    .0
}

/// [`rpc_with`] an idle mempool and an idle block verifier.
fn rpc<State, ReadState>(
    network: Network,
    state: State,
    read_state: ReadState,
    tip: impl Into<TestChainTip>,
) -> TestRpcImpl
where
    State: zakura_state::State,
    ReadState: zakura_state::ReadState,
{
    let mempool = MockService::build().for_unit_tests();
    let verifier = MockService::build().for_unit_tests();
    rpc_with(network, mempool, state, read_state, verifier, tip)
}

/// The constant `getstandardfee` answers and its value; a deliberate change edits both. Upstream
/// raises its own to at least 1,000.
const STANDARD_FEE: (u64, u64) = (transaction::ycash_relay::MARGINAL_FEE, 500);

#[tokio::test]
async fn sync_guard_getstandardfee_keeps_its_value() {
    let _init_guard = zakura_test::init();
    let state: MockService<_, _, _, BoxError> = MockService::build().for_unit_tests();
    let read_state: MockService<_, _, _, BoxError> = MockService::build().for_unit_tests();
    let rpc = rpc(
        Network::Mainnet,
        Buffer::new(state, 1),
        Buffer::new(read_state, 1),
        NoChainTip,
    );
    let (constant, value) = STANDARD_FEE;
    assert_eq!(constant, value);
    assert_eq!(
        rpc.get_standard_fee().await.expect("answers"),
        GetStandardFeeResponse {
            standard_fee: value,
            version: 0,
        }
    );
}

/// A block whose own encoding, without a sidecar, is `size` bytes.
fn block_of_size(size: usize) -> Block {
    let mut block: Block = zakura_test::vectors::BLOCK_MAINNET_419201_BYTES
        .zcash_deserialize_into()
        .expect("the vector parses");
    block.transactions.truncate(1);
    let padding = |bytes: usize| {
        Arc::new(Transaction::V1 {
            inputs: vec![],
            outputs: vec![transparent::Output {
                value: Amount::zero(),
                lock_script: transparent::Script::new(&vec![0x6a; bytes]),
            }],
            lock_time: LockTime::unlocked(),
        })
    };
    // Both lengths have a five-byte CompactSize.
    block.transactions.push(padding(1_000_000));
    let rest = size - block.serialized_size_without_sidecar();
    block.transactions[1] = padding(1_000_000 + rest);
    assert_eq!(block.serialized_size_without_sidecar(), size);
    block
}

/// `submitblock` hands the verifier the block with its proof sidecar. The
/// [`MAX_BLOCK_BYTES`] limit is for the block alone.
#[tokio::test(flavor = "multi_thread")]
async fn sync_guard_submitblock_keeps_the_sidecar_and_limits_the_block() {
    let _init_guard = zakura_test::init();
    let sidecar = YugenSidecar {
        entries: vec![YugenProofEntry {
            txid: transaction::Hash([7; 32]),
            proofs: vec![vec![1; 1_000_000], vec![2; 1_000_000]],
        }],
    };
    let max: usize = MAX_BLOCK_BYTES
        .try_into()
        .expect("the block limit fits in memory");
    let mut cases = vec![
        (max, YugenSidecar::default(), true),
        (max + 1, YugenSidecar::default(), false),
    ];
    // Without the feature a block has no sidecar, and the bytes after it are ignored.
    if cfg!(feature = "yugen") {
        cases.push((1_100_000, sidecar.clone(), true));
        cases.push((max, sidecar.clone(), true));
        cases.push((max + 1, sidecar, false));
    }
    for (size, yugen_proofs, accepted) in cases {
        let mut block = block_of_size(size);
        block.yugen_proofs = yugen_proofs;
        let bytes = block.zcash_serialize_to_vec().expect("serializes");

        let state: MockService<_, _, _, BoxError> = MockService::build().for_unit_tests();
        let read_state: MockService<_, _, _, BoxError> = MockService::build().for_unit_tests();
        let verifier = MockService::build();
        let mut verifier: Verifier = if accepted {
            verifier.with_max_request_delay(REQUEST_DELAY)
        } else {
            verifier
        }
        .for_unit_tests();
        let rpc = rpc_with(
            Network::Mainnet,
            MockService::build().for_unit_tests(),
            Buffer::new(state, 1),
            Buffer::new(read_state, 1),
            verifier.clone(),
            NoChainTip,
        );
        let call = tokio::spawn(async move { rpc.submit_block(HexData(bytes), None).await });
        if accepted {
            let hash = block.hash();
            verifier
                .expect_request_that(|request| match request {
                    zakura_consensus::Request::CommitMined {
                        block: received, ..
                    } => **received == block,
                    _ => false,
                })
                .await
                .respond(hash);
            assert_eq!(
                call.await.expect("no panic"),
                Ok(SubmitBlockResponse::Accepted),
                "a block of {size} bytes"
            );
        } else {
            // An accepted block would wait for the verifier's answer.
            let error = tokio::time::timeout(REQUEST_DELAY, call)
                .await
                .expect("the block is refused without the verifier")
                .expect("no panic")
                .expect_err("one byte over the limit is refused");
            assert_eq!(
                (error.code(), error.message()),
                (-22, "Block decode failed")
            );
            verifier.expect_no_requests().await;
        }
    }
}

/// A template is filled up to the block limit, less the header and the coinbase (under 1,000 bytes
/// here), also with transactions that pay ycashd's relay fee but not all their ZIP-317 actions.
#[test]
fn sync_guard_a_template_has_no_reserve_and_no_unpaid_action_limit() {
    use zcash_transparent::address::TransparentAddress;

    use zakura_chain::{
        block::Height,
        transaction::{ycash_relay::min_relay_fee, UnminedTx, VerifiedUnminedTx},
    };
    use zakura_node_services::mempool::TransactionDependencies;

    use crate::methods::types::get_block_template::{
        zip317::select_mempool_transactions, MinerAddress, MinerParams,
    };

    let _init_guard = zakura_test::init();
    let miner = MinerParams::from(MinerAddress::from(TransparentAddress::PublicKeyHash(
        [0x7e; 20],
    )));
    for (size, selected) in [(1_999_000, 1), (2_000_000, 0)] {
        let block = block_of_size(1_100_000);
        let rest =
            block.serialized_size_without_sidecar() - block.transactions[1].zcash_serialized_size();
        let transaction = block_of_size(size + rest).transactions[1].clone();
        assert_eq!(transaction.zcash_serialized_size(), size);
        let fee = i64::try_from(min_relay_fee(size)).expect("a fee");
        let transaction = VerifiedUnminedTx::new(
            UnminedTx::from(transaction),
            Amount::try_from(fee).expect("a fee"),
            0,
            0,
            Arc::default(),
        )
        .expect("the relay fee is paid");
        assert!(transaction.unpaid_actions > 0);
        let template = select_mempool_transactions(
            &Network::Mainnet,
            Height(3_100_000),
            &miner,
            None,
            vec![transaction],
            TransactionDependencies::default(),
        )
        .expect("a template");
        assert_eq!(template.len(), selected, "a transaction of {size} bytes");
    }
}

/// `sendrawtransaction` reads one transaction and ignores the bytes after it, as ycashd does.
#[tokio::test(flavor = "multi_thread")]
async fn sync_guard_sendrawtransaction_ignores_trailing_bytes() {
    let _init_guard = zakura_test::init();
    let transaction = (*block_of_size(1_100_000).transactions[1]).clone();
    let mut bytes = transaction.zcash_serialize_to_vec().expect("serializes");
    bytes.extend([0xff; 3]);

    let mut mempool: Mempool = MockService::build()
        .with_max_request_delay(REQUEST_DELAY)
        .for_unit_tests();
    let state: MockService<_, _, _, BoxError> = MockService::build().for_unit_tests();
    let read_state: MockService<_, _, _, BoxError> = MockService::build().for_unit_tests();
    let rpc = rpc_with(
        Network::Mainnet,
        mempool.clone(),
        Buffer::new(state, 1),
        Buffer::new(read_state, 1),
        MockService::build().for_unit_tests(),
        NoChainTip,
    );
    let call =
        tokio::spawn(async move { rpc.send_raw_transaction(hex::encode(bytes), None).await });
    let (sender, receiver) = tokio::sync::oneshot::channel();
    sender.send(Ok(())).expect("the receiver is alive");
    mempool
        .expect_request(mempool::Request::Queue(vec![mempool::Gossip::Tx(
            transaction.clone().into(),
        )]))
        .await
        .respond(mempool::Response::Queued(vec![Ok(receiver)]));
    assert_eq!(
        call.await.expect("no panic"),
        Ok(SendRawTransactionResponse(transaction.hash()))
    );
}

/// `getblock <block> 0` and the indexer's `GetBlock` return a finalized Yugen block as ycashd
/// returns it: the block, then its proof sidecar, which the state stores apart.
#[cfg(feature = "yugen")]
#[tokio::test(flavor = "multi_thread")]
async fn sync_guard_yugen_a_finalized_block_is_served_with_its_sidecar() {
    use crate::{
        indexer::{self, indexer_client::IndexerClient, BlockRequest},
        methods::GetBlockResponse,
    };
    use zakura_chain::serialization::BytesInDisplayOrder;
    use zakura_node_services::mempool::MempoolTxSubscriber;

    let _init_guard = zakura_test::init();
    let (blocks, expected) = yugen_chain::chain_with_a_sidecar_at_the_tip();
    let tip_block = blocks.last().expect("a block").clone();
    let height = tip_block.coinbase_height().expect("a height");
    let (state, read_state, tip, _) =
        zakura_state::populated_state(blocks, &yugen_chain::network()).await;
    assert_eq!(
        read_state.db().finalized_tip_height(),
        Some(height),
        "the block is finalized"
    );

    let (changes, _) = tokio::sync::broadcast::channel(1);
    let (_server, address) = indexer::server::init(
        "127.0.0.1:0".parse().expect("an address"),
        None,
        read_state.clone(),
        tip.clone(),
        MempoolTxSubscriber::new(changes),
    )
    .await
    .expect("the indexer server starts");
    let mut indexer = IndexerClient::connect(format!("http://{address}"))
        .await
        .expect("the indexer server answers");
    let rpc = rpc(
        yugen_chain::network(),
        state,
        Buffer::new(read_state, 1),
        tip,
    );

    for (rpc_id, indexer_id) in [
        (height.0.to_string(), height.0.to_be_bytes().to_vec()),
        (
            tip_block.hash().to_string(),
            tip_block.hash().bytes_in_display_order().to_vec(),
        ),
    ] {
        let GetBlockResponse::Raw(raw) = rpc.get_block(rpc_id, Some(0)).await.expect("answers")
        else {
            panic!("verbosity 0 returns the bytes");
        };
        assert_eq!(
            hex::encode(raw.as_ref()),
            hex::encode(&expected),
            "getblock 0"
        );
        let block = indexer
            .get_block(BlockRequest {
                hash_or_height: indexer_id,
            })
            .await
            .expect("answers")
            .into_inner();
        assert_eq!(
            hex::encode(block.data),
            hex::encode(&expected),
            "the indexer's GetBlock"
        );
    }
}

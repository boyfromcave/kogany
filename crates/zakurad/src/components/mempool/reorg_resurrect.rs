// Copyright (c) 2026 The Ycash developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php .

//! The Ycash mempool's return of a disconnected block's transactions (kogany finding F-S5-7).
//!
//! ycashd's `DisconnectTip` hands every transaction of the block it disconnects back to
//! `AcceptToMemoryPool` (`ycash6` at `65cb4ae0f`, `src/main.cpp:4723,4750-4760`: "resurrected
//! transactions", coinbases excepted, validation errors ignored), so a reorg or an
//! `invalidateblock` puts the undone transactions back in the mempool, where the next template
//! mines them again. Zakura's mempool, on a `TipAction::Reset`, re-verifies only the transactions
//! it already held (`retry_after_tip_reset`): the transactions of the blocks that left the best
//! chain are lost until a wallet rebroadcasts them.
//!
//! This module keeps the transactions of the recent best-chain blocks the mempool has seen (the
//! blocks of a `Grow`, and on a `Reset` the best chain's blocks read from the state), at most
//! [`KEPT_BLOCKS`] of them, which is the non-finalized depth: a deeper block can no longer be
//! disconnected. On a `Reset` a background task asks the state which of the kept blocks are no
//! longer in the best chain (`ReadRequest::Depth`), and hands their non-coinbase transactions,
//! in chain order, back to `poll_ready`, which queues them for verification at the new tip like
//! any retried transaction. A transaction the new chain also mined, or whose inputs it spent, is
//! refused there as on ycashd; a child queued before its parent waits as an orphan
//! (`state_retry`).
//!
//! kogany (Yugen M5, KY-36): ycashd keeps every connected bundle's proofs in its proof store
//! (`yugen::PutProofs` in `ApplyBlock`, ycash6 `src/yugen/state.cpp:948` at `upgrade/yugen`
//! `49a445320`), so a bundle it only ever saw inside a block passes `CheckMempoolTx`'s
//! `GetProofs` when `DisconnectTip` hands it back (`src/main.cpp:4901-4911`). Zakura's chain tip
//! carries no sidecar and kogany's proof store holds only `yugen_submitbundle`'s proofs. So the
//! reset task reads each disconnected block holding a bundle back from the state with its
//! sidecar (`ReadRequest::OffChainBlock`), and the proofs of the bundles it returns are put in
//! the proof store (`yugen_mempool::put_proofs`) before they are queued: the mempool check then
//! judges them as ycashd does (anchors, nullifiers, the pool's other transactions, the proofs at
//! the new tip). Bundles found stale are neither returned nor stored. Mempool policy only: no
//! block verdict reads the proof store.

use std::{collections::VecDeque, sync::Arc};

use futures::FutureExt;
use tokio::{sync::Notify, task::JoinHandle};
use tower::{Service, ServiceExt};

use crate::BoxError;
use zakura_chain::{
    block::{self, Height},
    transaction::Transaction,
};
use zakura_node_services::block_memory::{is_read_capacity_refusal, TransactionHandle};
use zakura_state as zs;

/// How many recent best-chain blocks are kept: the non-finalized state's depth
/// (`MAX_BLOCK_REORG_HEIGHT` + 1). A block below it is finalized and cannot be disconnected.
pub(super) const KEPT_BLOCKS: usize = zs::MAX_BLOCK_REORG_HEIGHT as usize + 1;

/// How often a read the state refused for lack of capacity is sent again.
const CAPACITY_RETRIES: usize = 50;

/// The pause before such a read is sent again.
const CAPACITY_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(100);

/// One kept best-chain block.
#[derive(Clone, Debug)]
struct KeptBlock {
    height: Height,
    hash: block::Hash,
    transactions: Vec<Arc<Transaction>>,
}

/// What a reset's background task found.
#[derive(Debug, Default)]
pub(super) struct Found {
    /// The kept blocks that left the best chain.
    disconnected: Vec<block::Hash>,
    /// Their non-coinbase transactions, oldest block first, in block order.
    transactions: Vec<Arc<Transaction>>,
    /// The best chain's blocks above the highest kept block still in it, read from the state.
    filled: Vec<KeptBlock>,
    /// kogany (Yugen M5, Y9): the Yugen transactions ycashd's `removeYugenStale` drops after
    /// this reorganisation, among the held ones and the disconnected blocks' ones.
    #[cfg(feature = "yugen")]
    yugen_stale: std::collections::HashSet<zakura_chain::transaction::Hash>,
    /// kogany (Yugen M5, KY-36): the sidecar proofs of the disconnected blocks' bundles.
    #[cfg(feature = "yugen")]
    yugen_proofs: Vec<zakura_chain::block::YugenProofEntry>,
}

/// A transaction the mempool held at a reset, to verify again at the new tip, and the peer
/// that relayed it.
#[cfg(feature = "yugen")]
pub(super) type Held = (
    zakura_chain::transaction::UnminedTx,
    Option<zakura_node_services::mempool::QueueSource>,
);

/// What a finished reset task hands back to the mempool.
#[derive(Debug, Default)]
pub(super) struct Returned {
    /// The disconnected blocks' non-coinbase transactions, in chain order.
    pub(super) transactions: Vec<Arc<Transaction>>,
    /// kogany (Yugen M5, Y9): the Yugen transactions held at the reset that are not stale.
    #[cfg(feature = "yugen")]
    pub(super) held: Vec<Held>,
}

/// The kept blocks and the running reset task, if any.
#[derive(Default)]
pub(super) struct ReorgResurrect {
    kept: VecDeque<KeptBlock>,
    pending: Option<JoinHandle<Found>>,
    /// kogany (Yugen M5, Y9): the pooled Yugen transactions of the last reset, verified again
    /// only once the task knows the lowest disconnected height (ycashd evicts those anchored at or
    /// above it, `src/main.cpp:4941-4945`, even when the same block is connected again).
    #[cfg(feature = "yugen")]
    held: Vec<Held>,
}

impl Drop for ReorgResurrect {
    fn drop(&mut self) {
        if let Some(task) = self.pending.take() {
            task.abort();
        }
    }
}

impl ReorgResurrect {
    /// Keeps the block of a `TipAction::Grow`.
    pub(super) fn grew(
        &mut self,
        height: Height,
        hash: block::Hash,
        transactions: &[TransactionHandle],
    ) {
        self.insert(KeptBlock {
            height,
            hash,
            transactions: transactions.iter().map(own).collect(),
        });
    }

    fn insert(&mut self, block: KeptBlock) {
        if self.kept.iter().any(|kept| kept.hash == block.hash) {
            return;
        }
        // Keep the blocks in height order (a fill can arrive after a later `Grow`).
        let position = self
            .kept
            .iter()
            .rposition(|kept| kept.height <= block.height)
            .map_or(0, |index| index + 1);
        self.kept.insert(position, block);
        while self.kept.len() > KEPT_BLOCKS {
            self.kept.pop_front();
        }
    }

    /// Starts the reset task for the new best tip `tip` (replacing a running one). `finished` is
    /// notified when it is done, so the queue checker polls the mempool.
    ///
    /// `previous_tip` is the tip the mempool last saw: when nothing is kept (a mempool enabled
    /// since the last restart that saw no block grow), the disconnected blocks are read back from
    /// it through the state's off-chain block record.
    pub(super) fn reset<ZS>(
        &mut self,
        tip: (Height, block::Hash),
        previous_tip: Option<block::Hash>,
        read_state: ZS,
        finished: Arc<Notify>,
    ) where
        ZS: Service<zs::ReadRequest, Response = zs::ReadResponse, Error = BoxError>
            + Send
            + Clone
            + 'static,
        ZS::Future: Send,
    {
        if let Some(task) = self.pending.take() {
            task.abort();
        }
        let kept: Vec<KeptBlock> = self.kept.iter().cloned().collect();
        #[cfg(feature = "yugen")]
        let held: Vec<Arc<Transaction>> = self
            .held
            .iter()
            .map(|(tx, _)| tx.transaction().clone())
            .collect();
        #[cfg(not(feature = "yugen"))]
        let held: Vec<Arc<Transaction>> = Vec::new();
        self.pending = Some(tokio::spawn(async move {
            let found = find(tip, previous_tip, kept, held, read_state).await;
            finished.notify_one();
            found
        }));
    }

    /// kogany (Yugen M5, Y9): holds the mempool's Yugen transactions at a reset until the reset
    /// task has judged them (call before [`Self::reset`]).
    #[cfg(feature = "yugen")]
    pub(super) fn hold(&mut self, held: impl IntoIterator<Item = Held>) {
        self.held.extend(held);
    }

    /// Whether no reset task is running or waiting to be collected.
    pub(super) fn is_idle(&self) -> bool {
        self.pending.is_none()
    }

    /// The disconnected transactions of a finished reset task, to queue for verification; `None`
    /// while it runs or when none runs. Forgets the disconnected blocks and keeps the filled ones.
    pub(super) fn poll_disconnected(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> Option<Returned> {
        let task = self.pending.as_mut()?;
        let std::task::Poll::Ready(result) = task.poll_unpin(cx) else {
            return None;
        };
        self.pending = None;
        #[cfg(feature = "yugen")]
        let held = std::mem::take(&mut self.held);
        let found = result.ok()?;
        self.kept
            .retain(|kept| !found.disconnected.contains(&kept.hash));
        for block in found.filled {
            self.insert(block);
        }
        #[cfg(feature = "yugen")]
        {
            let stale = &found.yugen_stale;
            let transactions: Vec<Arc<Transaction>> = found
                .transactions
                .into_iter()
                .filter(|tx| !stale.contains(&tx.hash()))
                .collect();
            // KY-36: the returned bundles' proofs, in the proof store before they are verified.
            let returned: std::collections::HashSet<_> =
                transactions.iter().map(|tx| tx.hash()).collect();
            for entry in found.yugen_proofs {
                if returned.contains(&entry.txid) {
                    zakura_consensus::transaction::yugen_mempool::put_proofs(
                        entry.txid,
                        entry.proofs,
                    );
                }
            }
            Some(Returned {
                transactions,
                held: held
                    .into_iter()
                    .filter(|(tx, _)| !stale.contains(&tx.id().mined_id()))
                    .collect(),
            })
        }
        #[cfg(not(feature = "yugen"))]
        Some(Returned {
            transactions: found.transactions,
        })
    }
}

/// kogany (Yugen M5, KY-36): is `tx` a Yugen bundle?
#[cfg(feature = "yugen")]
fn is_bundle(tx: &Transaction) -> bool {
    tx.yugen().is_some_and(|field| field.is_bundle())
}

/// kogany (Yugen M5, KY-36): the sidecar entries of `block` that belong to one of its bundle
/// transactions (ycashd's `SidecarFits`: none for another transaction).
#[cfg(feature = "yugen")]
fn bundle_proofs(
    block: &zakura_chain::block::BlockRef,
) -> impl Iterator<Item = zakura_chain::block::YugenProofEntry> + '_ {
    let bundles: std::collections::HashSet<_> = block
        .transactions()
        .filter(|tx| is_bundle(tx))
        .map(|tx| tx.hash())
        .collect();
    block
        .yugen_proofs()
        .entries
        .iter()
        .filter(move |entry| bundles.contains(&entry.txid))
        .cloned()
}

/// A transaction without its block's memory charge: the kept blocks outlive every reader, so a
/// handle would hold the shared read and pipeline limits.
fn own(transaction: &TransactionHandle) -> Arc<Transaction> {
    match transaction {
        TransactionHandle::Shared(transaction) => transaction.clone(),
        TransactionHandle::Block { .. } | TransactionHandle::Standalone(_) => {
            Arc::new(Transaction::clone(transaction))
        }
    }
}

/// Reads from the state, again after a pause while it refuses for lack of read capacity, at most
/// [`CAPACITY_RETRIES`] times. Any other error is `None`.
async fn read<ZS>(state: ZS, request: zs::ReadRequest) -> Option<zs::ReadResponse>
where
    ZS: Service<zs::ReadRequest, Response = zs::ReadResponse, Error = BoxError> + Clone,
{
    for _ in 0..=CAPACITY_RETRIES {
        match state.clone().oneshot(request.clone()).await {
            Ok(response) => return Some(response),
            Err(error) if is_read_capacity_refusal(&*error) => {
                tokio::time::sleep(CAPACITY_RETRY_DELAY).await
            }
            Err(_) => return None,
        }
    }
    None
}

/// The reset task (see the module documentation).
async fn find<ZS>(
    tip: (Height, block::Hash),
    previous_tip: Option<block::Hash>,
    kept: Vec<KeptBlock>,
    #[cfg_attr(not(feature = "yugen"), allow(unused_variables))] held: Vec<Arc<Transaction>>,
    read_state: ZS,
) -> Found
where
    ZS: Service<zs::ReadRequest, Response = zs::ReadResponse, Error = BoxError>
        + Send
        + Clone
        + 'static,
    ZS::Future: Send,
{
    let mut found = Found::default();
    let mut highest_connected: Option<Height> = None;
    // kogany (Yugen M5, Y9): the lowest disconnected height.
    #[cfg_attr(not(feature = "yugen"), allow(unused_mut, unused_variables))]
    let mut lowest_disconnected: Option<Height> = None;

    // Nothing kept (a restart): ycashd's `DisconnectTip` reads the block from disk whatever the
    // uptime, so walk back from the previous tip through the blocks off the best chain.
    if kept.is_empty() {
        let mut walked = Vec::new();
        let mut next = previous_tip.filter(|hash| *hash != tip.1);
        while let Some(hash) = next.take() {
            if walked.len() >= KEPT_BLOCKS {
                break;
            }
            let Some(zs::ReadResponse::OffChainBlock(Some((block, _)))) =
                read(read_state.clone(), zs::ReadRequest::OffChainBlock(hash)).await
            else {
                break;
            };
            next = Some(block.header().previous_block_hash);
            #[cfg(feature = "yugen")]
            found.yugen_proofs.extend(bundle_proofs(&block));
            if let Some(height) = block.coinbase_height() {
                lowest_disconnected = Some(lowest_disconnected.map_or(height, |l| l.min(height)));
            }
            // Not the block's handle: up to `KEPT_BLOCKS` of them would use up the read limit.
            let transactions: Vec<_> = block
                .transactions()
                .filter(|transaction| !transaction.is_coinbase())
                .map(|transaction| own(&transaction))
                .collect();
            walked.push(transactions);
        }
        for transactions in walked.into_iter().rev() {
            found.transactions.extend(transactions);
        }
    }
    for block in kept {
        let depth = read(read_state.clone(), zs::ReadRequest::Depth(block.hash)).await;
        match depth {
            Some(zs::ReadResponse::Depth(Some(_))) => {
                highest_connected = highest_connected.max(Some(block.height));
            }
            Some(zs::ReadResponse::Depth(None)) => {
                lowest_disconnected =
                    Some(lowest_disconnected.map_or(block.height, |l| l.min(block.height)));
                found.disconnected.push(block.hash);
                found.transactions.extend(
                    block
                        .transactions
                        .iter()
                        .filter(|transaction| !transaction.is_coinbase())
                        .cloned(),
                );
                // KY-36: the chain tip carries no sidecar; the state's copy of the block does.
                #[cfg(feature = "yugen")]
                if block.transactions.iter().any(|tx| is_bundle(tx)) {
                    if let Some(zs::ReadResponse::OffChainBlock(Some((full, _)))) =
                        read(read_state.clone(), zs::ReadRequest::OffChainBlock(block.hash)).await
                    {
                        found.yugen_proofs.extend(bundle_proofs(&full));
                    }
                }
            }
            // A state that cannot answer: leave the block kept, the next reset asks again.
            _ => {}
        }
    }

    // Keep the best chain's blocks the mempool did not see grow (a reset that skipped blocks),
    // so a later reorg finds their transactions too.
    let lowest = tip
        .0
         .0
        .saturating_sub(u32::try_from(KEPT_BLOCKS).unwrap_or(u32::MAX) - 1);
    let start = highest_connected.map_or(lowest, |height| (height.0 + 1).max(lowest));
    for height in start..=tip.0 .0 {
        let Some(zs::ReadResponse::Block(Some(block))) =
            read(read_state.clone(), zs::ReadRequest::Block(Height(height).into())).await
        else {
            continue;
        };
        found.filled.push(KeptBlock {
            height: Height(height),
            hash: block.hash(),
            transactions: block.transactions().map(|tx| own(&tx)).collect(),
        });
    }

    // kogany (Yugen M5, Y9) ycashd `removeYugenStale` after `DisconnectTip` (ycash6
    // `src/main.cpp:4941-4945` at `upgrade/yugen`): a pooled or returned Yugen transaction
    // anchored at or above the lowest disconnected height loses its anchor, whatever the new chain
    // holds there. A state that cannot answer drops nothing (the verification judges them).
    #[cfg(feature = "yugen")]
    if let Some(disconnected) = lowest_disconnected {
        let yugen: Vec<Arc<Transaction>> = held
            .into_iter()
            .chain(found.transactions.iter().cloned())
            .filter(|tx| tx.is_yugen())
            .collect();
        if !yugen.is_empty() {
            if let Ok(zs::ReadResponse::YugenStale(stale)) = read_state
                .clone()
                .oneshot(zs::ReadRequest::YugenStale {
                    transactions: yugen,
                    disconnected: Some(disconnected),
                })
                .await
            {
                found.yugen_stale = stale.into_iter().collect();
            }
        }
    }

    found
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use tower::service_fn;
    use zakura_chain::{block::Block, parameters::Network, serialization::ZcashDeserializeInto};

    use super::*;

    fn hash(byte: u8) -> block::Hash {
        block::Hash([byte; 32])
    }

    /// With nothing kept (a mempool enabled since a restart), a reset walks back from the
    /// previous tip through the state's off-chain block record and hands back those blocks'
    /// non-coinbase transactions, oldest first (an `invalidateblock` right after a restart).
    #[tokio::test]
    async fn ycash_reset_with_nothing_kept_walks_back_from_the_previous_tip() {
        let _init_guard = zakura_test::init();
        let block_1: Block = zakura_test::vectors::BLOCK_MAINNET_1_BYTES
            .zcash_deserialize_into()
            .expect("the test block deserializes");
        let spends: Vec<Arc<Transaction>> = Network::Mainnet
            .unmined_transactions_in_blocks(..)
            .map(|tx| tx.transaction.transaction().clone())
            .filter(|tx| !tx.is_coinbase())
            .take(2)
            .collect();
        let mut lower = block_1.clone();
        lower.transactions.push(spends[0].clone());
        let lower = Arc::new(lower);
        let mut upper = block_1;
        Arc::make_mut(&mut upper.header).previous_block_hash = lower.hash();
        upper.transactions.push(spends[1].clone());
        let upper = Arc::new(upper);
        let tip = (Height(0), lower.header.previous_block_hash);
        let off_chain = [(lower.hash(), lower.clone()), (upper.hash(), upper.clone())];

        let read_state = service_fn(move |request: zs::ReadRequest| {
            let off_chain = off_chain.clone();
            async move {
                Ok::<_, BoxError>(match request {
                    zs::ReadRequest::OffChainBlock(hash) => zs::ReadResponse::OffChainBlock(
                        off_chain
                            .iter()
                            .find(|(h, _)| *h == hash)
                            .map(|(_, block)| (block.clone().into(), Height(1))),
                    ),
                    zs::ReadRequest::Block(_) => zs::ReadResponse::Block(None),
                    other => panic!("unexpected request {other:?}"),
                })
            }
        });
        let mut resurrect = ReorgResurrect::default();
        let finished = Arc::new(Notify::new());
        resurrect.reset(tip, Some(upper.hash()), read_state, finished.clone());
        finished.notified().await;
        let mut returned = None;
        for _ in 0..100 {
            returned =
                std::future::poll_fn(|cx| std::task::Poll::Ready(resurrect.poll_disconnected(cx)))
                    .await;
            if returned.is_some() {
                break;
            }
            tokio::task::yield_now().await;
        }
        let returned: Vec<_> = returned
            .expect("the reset task finishes")
            .transactions
            .iter()
            .map(|tx| tx.hash())
            .collect();
        assert_eq!(returned, vec![spends[0].hash(), spends[1].hash()]);
    }

    /// A reset hands back the non-coinbase transactions of the kept blocks the state no longer
    /// has in its best chain, oldest first, and forgets those blocks; the connected ones stay.
    #[tokio::test]
    async fn ycash_reset_returns_the_disconnected_blocks_transactions() {
        let _init_guard = zakura_test::init();
        let coinbase: Arc<Block> = zakura_test::vectors::BLOCK_MAINNET_1_BYTES
            .zcash_deserialize_into()
            .expect("the test block deserializes");
        let coinbase = coinbase.transactions[0].clone();
        let spends: Vec<Arc<Transaction>> = Network::Mainnet
            .unmined_transactions_in_blocks(..)
            .map(|tx| tx.transaction.transaction().clone())
            .filter(|tx| !tx.is_coinbase())
            .take(3)
            .collect();
        assert_eq!(spends.len(), 3, "the test vectors hold three transactions");

        let mut resurrect = ReorgResurrect::default();
        resurrect.grew(
            Height(10),
            hash(10),
            &[coinbase.clone().into(), spends[0].clone().into()],
        );
        resurrect.grew(
            Height(11),
            hash(11),
            &[coinbase.clone().into(), spends[1].clone().into()],
        );
        resurrect.grew(
            Height(12),
            hash(12),
            &[coinbase.into(), spends[2].clone().into()],
        );

        // Blocks 11 and 12 left the best chain; the new tip is block 10.
        let connected: HashSet<block::Hash> = [hash(10)].into();
        let read_state = service_fn(move |request: zs::ReadRequest| {
            let connected = connected.clone();
            async move {
                Ok::<_, BoxError>(match request {
                    zs::ReadRequest::Depth(hash) => {
                        zs::ReadResponse::Depth(connected.contains(&hash).then_some(0))
                    }
                    zs::ReadRequest::Block(_) => zs::ReadResponse::Block(None),
                    other => panic!("unexpected request {other:?}"),
                })
            }
        });
        let finished = Arc::new(Notify::new());
        assert!(resurrect.is_idle(), "no reset task before a reset");
        resurrect.reset((Height(10), hash(10)), None, read_state, finished.clone());
        assert!(
            !resurrect.is_idle(),
            "the mempool is not settled while a reset task runs"
        );
        finished.notified().await;

        let returned =
            std::future::poll_fn(|cx| std::task::Poll::Ready(resurrect.poll_disconnected(cx)))
                .await;
        let returned = match returned {
            Some(returned) => returned,
            None => {
                // The task notified just before it returned: poll until it has.
                let mut found = None;
                for _ in 0..100 {
                    tokio::task::yield_now().await;
                    found = std::future::poll_fn(|cx| {
                        std::task::Poll::Ready(resurrect.poll_disconnected(cx))
                    })
                    .await;
                    if found.is_some() {
                        break;
                    }
                }
                found.expect("the reset task finishes")
            }
        };
        let returned: Vec<_> = returned.transactions.iter().map(|tx| tx.hash()).collect();
        assert_eq!(returned, vec![spends[1].hash(), spends[2].hash()]);
        assert!(
            resurrect.is_idle(),
            "a collected reset task leaves the resurrection idle"
        );
        let kept: Vec<_> = resurrect.kept.iter().map(|block| block.hash).collect();
        assert_eq!(
            kept,
            vec![hash(10)],
            "the disconnected blocks are forgotten"
        );
    }

    /// At most [`KEPT_BLOCKS`] blocks are kept, in height order, each once.
    #[test]
    fn ycash_kept_blocks_are_bounded_ordered_and_unique() {
        let mut resurrect = ReorgResurrect::default();
        for height in (0..u32::try_from(KEPT_BLOCKS).expect("fits") + 10).rev() {
            let byte = u8::try_from(height % 251).expect("fits");
            let mut bytes = [byte; 32];
            bytes[..4].copy_from_slice(&height.to_le_bytes());
            resurrect.grew(Height(height), block::Hash(bytes), &[]);
            resurrect.grew(Height(height), block::Hash(bytes), &[]);
        }
        assert_eq!(resurrect.kept.len(), KEPT_BLOCKS);
        assert!(resurrect
            .kept
            .iter()
            .zip(resurrect.kept.iter().skip(1))
            .all(|(a, b)| a.height < b.height));
    }
    /// kogany (Yugen M5, Y9): the Yugen transactions held at a reset are judged against the
    /// lowest disconnected height before they are verified again (ycashd `removeYugenStale`).
    #[cfg(feature = "yugen")]
    #[tokio::test]
    async fn ycash_a_reset_drops_the_yugen_transactions_anchored_on_a_disconnected_block() {
        let _init_guard = zakura_test::init();
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/yugen/yv/transactions.json");
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
        let leaves: Vec<zakura_chain::transaction::UnminedTx> = ["leaf-deposit", "leaf-plain"]
            .iter()
            .map(|name| {
                let v = doc["transactions"]
                    .as_array()
                    .expect("transactions")
                    .iter()
                    .find(|v| v["name"] == *name)
                    .expect("the vector exists");
                let tx: Transaction = hex::decode(v["encoding"].as_str().expect("hex"))
                    .expect("hex")
                    .zcash_deserialize_into()
                    .expect("the vector deserializes");
                assert!(tx.is_yugen());
                tx.into()
            })
            .collect();
        let (stale, kept) = (leaves[0].clone(), leaves[1].clone());
        let stale_hash = stale.id().mined_id();

        let mut resurrect = ReorgResurrect::default();
        resurrect.grew(Height(10), hash(10), &[]);
        resurrect.grew(Height(11), hash(11), &[]);
        resurrect.grew(Height(12), hash(12), &[]);
        resurrect.hold([(stale, None), (kept.clone(), None)]);

        let connected: HashSet<block::Hash> = [hash(10)].into();
        let read_state = service_fn(move |request: zs::ReadRequest| {
            let connected = connected.clone();
            async move {
                Ok::<_, BoxError>(match request {
                    zs::ReadRequest::Depth(hash) => {
                        zs::ReadResponse::Depth(connected.contains(&hash).then_some(0))
                    }
                    zs::ReadRequest::Block(_) => zs::ReadResponse::Block(None),
                    zs::ReadRequest::YugenStale {
                        transactions,
                        disconnected,
                    } => {
                        assert_eq!(disconnected, Some(Height(11)), "the lowest disconnected");
                        assert_eq!(transactions.len(), 2);
                        zs::ReadResponse::YugenStale(vec![stale_hash])
                    }
                    other => panic!("unexpected request {other:?}"),
                })
            }
        });
        let finished = Arc::new(Notify::new());
        resurrect.reset((Height(10), hash(10)), None, read_state, finished.clone());
        finished.notified().await;
        let returned = loop {
            if let Some(returned) =
                std::future::poll_fn(|cx| std::task::Poll::Ready(resurrect.poll_disconnected(cx)))
                    .await
            {
                break returned;
            }
            tokio::task::yield_now().await;
        };
        let held: Vec<_> = returned.held.iter().map(|(tx, _)| tx.id()).collect();
        assert_eq!(
            held,
            vec![kept.id()],
            "the stale leaf is dropped, the other kept"
        );
    }

    /// kogany (Yugen M5, KY-36): the proof store is process-wide; the tests that read or fill it
    /// run one at a time.
    #[cfg(feature = "yugen")]
    static PROOF_STORE_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// kogany (Yugen M5, KY-36): ycash6's vector block with leaves, bundles and a sidecar.
    #[cfg(feature = "yugen")]
    fn yugen_vector_block() -> Arc<Block> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/yugen/yv/blocks.json");
        let doc: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).expect("read")).expect("JSON");
        let bytes =
            hex::decode(doc["blocks"][0]["network_encoding"].as_str().expect("hex")).expect("hex");
        Arc::new(Block::zcash_deserialize_with_sidecar(&mut bytes.as_slice()).expect("parses"))
    }

    /// kogany (Yugen M5, KY-36): runs a reset in which the kept block `block` (at height 11)
    /// left the best chain, the state answering `YugenStale` with `stale`.
    #[cfg(feature = "yugen")]
    async fn disconnect_vector_block(
        block: Arc<Block>,
        stale: Vec<zakura_chain::transaction::Hash>,
    ) -> Returned {
        let mut resurrect = ReorgResurrect::default();
        resurrect.grew(Height(10), hash(10), &[]);
        let transactions: Vec<_> = block.transactions.iter().cloned().map(Into::into).collect();
        resurrect.grew(Height(11), block.hash(), &transactions);
        let connected: HashSet<block::Hash> = [hash(10)].into();
        let read_state = service_fn(move |request: zs::ReadRequest| {
            let connected = connected.clone();
            let block = block.clone();
            let stale = stale.clone();
            async move {
                Ok::<_, BoxError>(match request {
                    zs::ReadRequest::Depth(hash) => {
                        zs::ReadResponse::Depth(connected.contains(&hash).then_some(0))
                    }
                    zs::ReadRequest::Block(_) => zs::ReadResponse::Block(None),
                    // The state's copy of the disconnected block carries its sidecar.
                    zs::ReadRequest::OffChainBlock(hash) => zs::ReadResponse::OffChainBlock(
                        (hash == block.hash()).then(|| (block.clone().into(), Height(11))),
                    ),
                    zs::ReadRequest::YugenStale { disconnected, .. } => {
                        assert_eq!(disconnected, Some(Height(11)));
                        zs::ReadResponse::YugenStale(stale)
                    }
                    other => panic!("unexpected request {other:?}"),
                })
            }
        });
        let finished = Arc::new(Notify::new());
        resurrect.reset((Height(10), hash(10)), None, read_state, finished.clone());
        finished.notified().await;
        loop {
            if let Some(returned) =
                std::future::poll_fn(|cx| std::task::Poll::Ready(resurrect.poll_disconnected(cx)))
                    .await
            {
                break returned;
            }
            tokio::task::yield_now().await;
        }
    }

    /// kogany (Yugen M5, KY-36): a disconnected block's bundles return to the mempool with the
    /// proofs of its sidecar in the proof store, where the mempool check and the block template
    /// (`yugen_mempool::proofs`) find them, as ycashd's `GetProofs` finds the proofs its
    /// `ApplyBlock` stored. A node that only ever saw the bundle in the block no longer refuses
    /// it `bad-yugen-bundle-proofs-missing`.
    #[cfg(feature = "yugen")]
    #[tokio::test]
    async fn ycash_a_disconnected_bundle_returns_with_its_sidecar_proofs() {
        use zakura_consensus::transaction::yugen_mempool;
        let _init_guard = zakura_test::init();
        let _store = PROOF_STORE_TESTS.lock().await;
        let block = yugen_vector_block();
        let bundles: Vec<_> = block
            .transactions
            .iter()
            .filter(|tx| is_bundle(tx))
            .map(|tx| tx.hash())
            .collect();
        assert!(!bundles.is_empty(), "the vector block holds bundles");
        assert!(!block.yugen_proofs.is_empty(), "and a sidecar");
        // (The store is process-wide: another test of this binary may hold these bundles'
        // proofs already, so only the state after the reset is checked.)

        let returned = disconnect_vector_block(block.clone(), Vec::new()).await;
        let hashes: Vec<_> = returned.transactions.iter().map(|tx| tx.hash()).collect();
        let want: Vec<_> = block
            .transactions
            .iter()
            .filter(|tx| !tx.is_coinbase())
            .map(|tx| tx.hash())
            .collect();
        assert_eq!(hashes, want, "every non-coinbase transaction returns");
        for txid in &bundles {
            let entry = block
                .yugen_proofs
                .entries
                .iter()
                .find(|entry| entry.txid == *txid)
                .expect("the sidecar holds the bundle's proofs");
            assert_eq!(
                yugen_mempool::proofs(txid).as_ref(),
                Some(&entry.proofs),
                "the bundle's sidecar proofs are in the proof store"
            );
        }

        // A second reorganisation of the same block stores nothing new: the proof store is keyed
        // by txid (a bounded FIFO map, `BUNDLE_OK_MAX` entries), so repeated reorgs do not grow it.
        let again = disconnect_vector_block(block.clone(), Vec::new()).await;
        assert_eq!(again.transactions.len(), want.len());
        for txid in &bundles {
            assert!(yugen_mempool::proofs(txid).is_some());
        }
    }

    /// kogany (Yugen M5, KY-36): a bundle stale at the new tip (ycashd `StaleInPool`: its
    /// anchor left the chain, a nullifier is spent, a deposit coin is gone) is not returned, and
    /// its proofs are not stored.
    #[cfg(feature = "yugen")]
    #[tokio::test]
    async fn ycash_a_stale_disconnected_bundle_is_not_returned_nor_stored() {
        use zakura_consensus::transaction::yugen_mempool;
        let _init_guard = zakura_test::init();
        let _store = PROOF_STORE_TESTS.lock().await;
        // The vector block with its first bundle's txid made unique to this test (the proof
        // store is process-wide): its expiry height changed, its sidecar entry renamed.
        let mut block = (*yugen_vector_block()).clone();
        let index = block
            .transactions
            .iter()
            .position(|tx| is_bundle(tx))
            .expect("a bundle");
        let old = block.transactions[index].hash();
        let mut tx = (*block.transactions[index]).clone();
        if let Transaction::V4 { expiry_height, .. } = &mut tx {
            *expiry_height = Height(expiry_height.0.wrapping_add(7_919));
        }
        let bundle = tx.hash();
        assert_ne!(bundle, old);
        block.transactions[index] = Arc::new(tx);
        for entry in &mut block.yugen_proofs.entries {
            if entry.txid == old {
                entry.txid = bundle;
            }
        }
        let block = Arc::new(block);
        let returned = disconnect_vector_block(block.clone(), vec![bundle]).await;
        assert!(
            !returned.transactions.iter().any(|tx| tx.hash() == bundle),
            "the stale bundle is not returned"
        );
        assert_eq!(
            returned.transactions.len(),
            block.transactions.len() - 2,
            "the others are (the coinbase never)"
        );
        assert_eq!(
            yugen_mempool::proofs(&bundle),
            None,
            "a stale bundle's proofs are not stored"
        );
    }

    /// kogany (Yugen M5, KY-36): the sidecar entries kept are those of the block's own bundle
    /// transactions (ycashd `SidecarFits`); an entry for any other txid is ignored.
    #[cfg(feature = "yugen")]
    #[test]
    fn ycash_only_the_blocks_bundles_proofs_are_taken() {
        let mut block = (*yugen_vector_block()).clone();
        let foreign = zakura_chain::transaction::Hash([0xab; 32]);
        block
            .yugen_proofs
            .entries
            .push(zakura_chain::block::YugenProofEntry {
                txid: foreign,
                proofs: vec![vec![1], vec![2]],
            });
        let taken: Vec<_> = bundle_proofs(&block).map(|entry| entry.txid).collect();
        assert!(!taken.contains(&foreign));
        assert_eq!(taken.len(), block.yugen_proofs.entries.len() - 1);
    }

    /// kogany (Yugen M5, KY-36): the proof store's bound holds whatever the reorganisations put
    /// in it: at most `BUNDLE_OK_MAX` bundles, the oldest put first out (ycashd keeps
    /// `PROOF_CACHE_MAX` in memory and prunes the files of blocks `MAX_REORG_LENGTH` deep).
    #[cfg(feature = "yugen")]
    #[tokio::test]
    async fn ycash_the_proof_store_stays_bounded() {
        use zakura_consensus::transaction::yugen_mempool;
        let _store = PROOF_STORE_TESTS.lock().await;
        let max = kogany_yugen::cache::BUNDLE_OK_MAX;
        let txid = |i: usize| {
            let mut bytes = [0xee; 32];
            bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
            zakura_chain::transaction::Hash(bytes)
        };
        for i in 0..=max {
            yugen_mempool::put_proofs(txid(i), vec![vec![1], vec![2]]);
        }
        assert_eq!(yugen_mempool::proofs(&txid(0)), None, "the oldest is out");
        assert!(yugen_mempool::proofs(&txid(1)).is_some());
        assert!(yugen_mempool::proofs(&txid(max)).is_some());
        // The same bundle put again takes no second place.
        yugen_mempool::put_proofs(txid(max), vec![vec![3], vec![4]]);
        assert!(
            yugen_mempool::proofs(&txid(1)).is_some(),
            "nothing else pushed out"
        );
    }
}
